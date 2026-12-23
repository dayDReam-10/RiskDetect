#include "agent/engine/common/InlineHook.h"

#include <android/log.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>

namespace {

const char* Tag = "RiskDetectHook";

bool IsThumb32(uint16_t half) {
    const uint16_t top = half & 0xF800u;
    return top == 0xE800u || top == 0xF000u || top == 0xF800u;
}

bool ThumbPcRelative16(uint16_t half) {
    return (half & 0xF800u) == 0x4800u ||  // LDR literal
           (half & 0xF800u) == 0xA000u ||  // ADR
           (half & 0xF000u) == 0xD000u ||  // conditional branch
           (half & 0xF800u) == 0xE000u;    // B
}

bool ThumbPcRelative32(uint16_t first, uint16_t) {
    if ((first & 0xFFF0u) == 0xF8D0u) {
        return true;  // LDR.W literal / PC-relative
    }
    if ((first & 0xF800u) == 0xF000u) {
        const uint16_t family = first & 0xFFF0u;
        return family != 0xF060u && family != 0xF040u;  // allow mvn.w/mov.w
    }
    return (first & 0xF800u) == 0xF800u;
}

bool InstallArm(uintptr_t target, void* replacement, void** original) {
    uint32_t saved[2] = {};
    std::memcpy(saved, reinterpret_cast<const void*>(target), sizeof(saved));
    const auto isPcRelative = [](uint32_t instruction) {
        return (instruction & 0x0E000000u) == 0x0A000000u ||
               (instruction & 0x0E000000u) == 0x04000000u;
    };
    if (isPcRelative(saved[0]) || isPcRelative(saved[1])) {
        __android_log_print(ANDROID_LOG_ERROR, Tag,
                            "unsupported arm PC-relative prologue at 0x%x", target);
        return false;
    }
    const long pageSizeValue = sysconf(_SC_PAGESIZE);
    if (pageSizeValue <= 0) {
        return false;
    }
    const size_t pageSize = static_cast<size_t>(pageSizeValue);
    void* memory = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        return false;
    }
    uint32_t trampoline[4] = {
            saved[0], saved[1], 0xE51FF004u, static_cast<uint32_t>(target + 8)};
    std::memcpy(memory, trampoline, sizeof(trampoline));
    __builtin___clear_cache(static_cast<char*>(memory),
                             static_cast<char*>(memory) + sizeof(trampoline));
    if (mprotect(memory, pageSize, PROT_READ | PROT_EXEC) != 0) {
        munmap(memory, pageSize);
        return false;
    }
    __android_log_print(ANDROID_LOG_INFO, Tag,
                        "v7a arm page=%p target=%p", memory,
                        reinterpret_cast<void*>(target));
    const uintptr_t pageStart = target & ~(static_cast<uintptr_t>(pageSize) - 1);
    const size_t patchSize = static_cast<size_t>((target + sizeof(saved) + pageSize - 1) &
                                                  ~(static_cast<uintptr_t>(pageSize) - 1)) -
                             static_cast<size_t>(pageStart);
    if (mprotect(reinterpret_cast<void*>(pageStart), patchSize,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        munmap(memory, pageSize);
        return false;
    }
    const uintptr_t destination = reinterpret_cast<uintptr_t>(replacement);
    uint32_t patch[2] = {0xE51FF004u, static_cast<uint32_t>(destination)};
    std::memcpy(reinterpret_cast<void*>(target), patch, sizeof(patch));
    __builtin___clear_cache(reinterpret_cast<char*>(target),
                             reinterpret_cast<char*>(target) + sizeof(patch));
    mprotect(reinterpret_cast<void*>(pageStart), patchSize, PROT_READ | PROT_EXEC);
    *original = memory;
    return true;
}

bool InstallThumb(uintptr_t target, void* replacement, void** original) {
    const auto* code = reinterpret_cast<const uint8_t*>(target);
    size_t patchLength = 0;
    while (patchLength < 8) {
        if (patchLength + 2 > 32) {
            return false;
        }
        uint16_t first = 0;
        std::memcpy(&first, code + patchLength, sizeof(first));
        if (IsThumb32(first)) {
            if (patchLength + 4 > 32) {
                return false;
            }
            uint16_t second = 0;
            std::memcpy(&second, code + patchLength + 2, sizeof(second));
            if (ThumbPcRelative32(first, second)) {
                __android_log_print(ANDROID_LOG_ERROR, Tag,
                                    "unsupported thumb PC-relative prologue at 0x%x", target);
                return false;
            }
            patchLength += 4;
        } else {
            if (ThumbPcRelative16(first)) {
                __android_log_print(ANDROID_LOG_ERROR, Tag,
                                    "unsupported thumb PC-relative prologue at 0x%x", target);
                return false;
            }
            patchLength += 2;
        }
    }
    const long pageSizeValue = sysconf(_SC_PAGESIZE);
    if (pageSizeValue <= 0) {
        return false;
    }
    const size_t pageSize = static_cast<size_t>(pageSizeValue);
    void* memory = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        return false;
    }
    uint8_t* trampoline = static_cast<uint8_t*>(memory);
    std::memcpy(trampoline, code, patchLength);
    const size_t jumpOffset = (patchLength + 3) & ~static_cast<size_t>(3);
    for (size_t offset = patchLength; offset < jumpOffset; offset += 2) {
        const uint16_t nop = 0xBF00u;
        std::memcpy(trampoline + offset, &nop, sizeof(nop));
    }
    const uint16_t loadPc = 0xF8DFu;
    const uint16_t loadPcHigh = 0xF000u;
    std::memcpy(trampoline + jumpOffset, &loadPc, sizeof(loadPc));
    std::memcpy(trampoline + jumpOffset + 2, &loadPcHigh, sizeof(loadPcHigh));
    uintptr_t resume = (target + patchLength) | 1u;
    std::memcpy(trampoline + jumpOffset + 4, &resume, sizeof(resume));
    __builtin___clear_cache(reinterpret_cast<char*>(trampoline),
                             reinterpret_cast<char*>(trampoline) + jumpOffset + 8);
    if (mprotect(memory, pageSize, PROT_READ | PROT_EXEC) != 0) {
        munmap(memory, pageSize);
        return false;
    }
    __android_log_print(ANDROID_LOG_INFO, Tag,
                        "v7a thumb page=%p target=%p len=%u", memory,
                        reinterpret_cast<void*>(target),
                        static_cast<unsigned>(patchLength));
    const uintptr_t pageStart = target & ~(static_cast<uintptr_t>(pageSize) - 1);
    const size_t patchEnd = (target + patchLength + pageSize - 1) &
                            ~(static_cast<uintptr_t>(pageSize) - 1);
    const size_t patchSize = static_cast<size_t>(patchEnd - pageStart);
    if (mprotect(reinterpret_cast<void*>(pageStart), patchSize,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        munmap(memory, pageSize);
        return false;
    }
    uint8_t patch[32] = {};
    const uint16_t jump0 = 0xF8DFu;
    const uint16_t jump1 = 0xF000u;
    uintptr_t destination = reinterpret_cast<uintptr_t>(replacement) | 1u;
    std::memcpy(patch, &jump0, sizeof(jump0));
    std::memcpy(patch + 2, &jump1, sizeof(jump1));
    std::memcpy(patch + 4, &destination, sizeof(destination));
    for (size_t offset = 8; offset < patchLength; offset += 2) {
        const uint16_t nop = 0xBF00u;
        std::memcpy(patch + offset, &nop, sizeof(nop));
    }
    std::memcpy(reinterpret_cast<void*>(target), patch, patchLength);
    __builtin___clear_cache(reinterpret_cast<char*>(target),
                             reinterpret_cast<char*>(target) + patchLength);
    mprotect(reinterpret_cast<void*>(pageStart), patchSize, PROT_READ | PROT_EXEC);
    *original = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(memory) | 1u);
    return true;
}

}  // namespace

bool InstallInlineHook(void* target, void* replacement, void** original) {
    if (target == nullptr || replacement == nullptr || original == nullptr) {
        return false;
    }
    const uintptr_t rawTarget = reinterpret_cast<uintptr_t>(target);
    if ((rawTarget & 1u) != 0) {
        return InstallThumb(rawTarget & ~static_cast<uintptr_t>(1), replacement, original);
    }
    if ((rawTarget & 3u) != 0) {
        return false;
    }
    return InstallArm(rawTarget, replacement, original);
}
