#include "agent/engine/common/InlineHook.h"

#include <android/log.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>

#if defined(__aarch64__)
namespace {

const char* Tag = "RiskDetectHook";

// Absolute jump sequence used both at the target entry and at the end of the
// trampoline:
//
//   LDR x16, [PC, #8]   ; load the 64-bit literal stored at PC + 8
//   BR  x16             ; branch to that address
//   .quad destination   ; literal (8 bytes)
// The sequence is 16 bytes, so it replaces exactly four arm64 instructions.
// x16 (IP0) is a caller-saved scratch register in AAPCS64. Using it therefore
// does not disturb arguments x0..x7 or any callee-saved register.
const uint32_t JumpLoad = 0x58000050u;
const uint32_t JumpBranch = 0xD61F0200u;

// Instructions copied to the trampoline execute at a different address. Any
// instruction whose result depends on its own PC would therefore point to the
// wrong place. Frida's interceptor has an instruction relocator for this; this
// minimal engine simply rejects such prologues. Current libc hook targets have
// simple prologues without PC-relative instructions in their first 16 bytes.
bool IsPcRelative(uint32_t instruction) {
    if ((instruction & 0x9F000000u) == 0x10000000u) {
        return true;  // ADR
    }
    if ((instruction & 0x9F000000u) == 0x90000000u) {
        return true;  // ADRP
    }
    if ((instruction & 0x3B000000u) == 0x18000000u) {
        return true;  // LDR literal
    }
    if ((instruction & 0x7C000000u) == 0x14000000u) {
        return true;  // B / BL
    }
    if ((instruction & 0xFF000010u) == 0x54000000u) {
        return true;  // B.cond
    }
    if ((instruction & 0x7E000000u) == 0x34000000u ||
        (instruction & 0x7E000000u) == 0x36000000u) {
        return true;  // CBZ/CBNZ, TBZ/TBNZ
    }
    return false;
}

}  // namespace

bool InstallInlineHook(void* target, void* replacement, void** original) {
    if (target == nullptr || replacement == nullptr || original == nullptr) {
        return false;
    }

    // Remember the instructions that will be overwritten. We keep their raw
    // bytes because arm64 instructions are fixed-width, 4 bytes each.
    uint32_t saved[4];
    std::memcpy(saved, target, sizeof(saved));
    for (uint32_t instruction : saved) {
        if (IsPcRelative(instruction)) {
            __android_log_print(ANDROID_LOG_ERROR, Tag,
                                "unsupported PC-relative instruction at %p", target);
            return false;
        }
    }

    const long pageSizeValue = sysconf(_SC_PAGESIZE);
    if (pageSizeValue <= 0) {
        return false;
    }
    const size_t pageSize = static_cast<size_t>(pageSizeValue);

    // Allocate one private page for the trampoline. It starts writable so we can
    // populate it, then is changed to read+execute before use.
    void* memory = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        __android_log_print(ANDROID_LOG_ERROR, Tag, "trampoline mmap failed: %d", errno);
        return false;
    }

    // Trampoline layout (32 bytes):
    //   [0..3]  original first four instructions
    //   [4]     LDR x16, [PC, #8]
    //   [5]     BR  x16
    //   [6..7]  address of target + 16
    //
    // Calling *original executes the displaced prologue and then continues in
    // the untouched remainder of the real function.
    uint32_t trampoline[8] = {};
    std::memcpy(trampoline, saved, sizeof(saved));
    trampoline[4] = JumpLoad;
    trampoline[5] = JumpBranch;
    const uintptr_t resume = reinterpret_cast<uintptr_t>(target) + sizeof(saved);
    std::memcpy(&trampoline[6], &resume, sizeof(resume));
    std::memcpy(memory, trampoline, sizeof(trampoline));
    // Make the newly written instructions visible to the instruction cache.
    __builtin___clear_cache(static_cast<char*>(memory),
                             static_cast<char*>(memory) + sizeof(trampoline));
    if (mprotect(memory, pageSize, PROT_READ | PROT_EXEC) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, Tag, "trampoline mprotect failed: %d", errno);
        munmap(memory, pageSize);
        return false;
    }

    // Compute the page range covering all 16 patched bytes. The patch may straddle
    // a page boundary, so both pages are opened writable for the short copy.
    const uintptr_t address = reinterpret_cast<uintptr_t>(target);
    const uintptr_t pageStart = address & ~(static_cast<uintptr_t>(pageSize) - 1);
    const uintptr_t pageEnd =
            (address + sizeof(saved) + pageSize - 1) & ~(static_cast<uintptr_t>(pageSize) - 1);
    const size_t patchSize = static_cast<size_t>(pageEnd - pageStart);
    if (mprotect(reinterpret_cast<void*>(pageStart), patchSize,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, Tag, "target mprotect failed: %d", errno);
        munmap(memory, pageSize);
        return false;
    }

    // Entry patch:
    //   target+0x00 : LDR x16, [PC, #8]
    //   target+0x04 : BR  x16
    //   target+0x08 : .quad replacement
    uint32_t patch[4];
    patch[0] = JumpLoad;
    patch[1] = JumpBranch;
    const uintptr_t destination = reinterpret_cast<uintptr_t>(replacement);
    std::memcpy(&patch[2], &destination, sizeof(destination));
    std::memcpy(target, patch, sizeof(patch));
    // ARM64 does not guarantee instruction-cache coherency after writing code
    // through a data mapping. Flush before restoring execute-only permissions.
    __builtin___clear_cache(static_cast<char*>(target),
                             static_cast<char*>(target) + sizeof(patch));

    if (mprotect(reinterpret_cast<void*>(pageStart), patchSize,
                 PROT_READ | PROT_EXEC) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, Tag,
                            "target protection restore failed: %d", errno);
    }

    // The wrapper receives the trampoline as its "real function" pointer.
    // The trampoline page is intentionally kept alive for the process lifetime.
    *original = memory;
    return true;
}
#else
const char* Tag = "RiskDetectHook";

bool InstallInlineHook(void* target, void* replacement, void** original) {
    if (target == nullptr || replacement == nullptr || original == nullptr) {
        return false;
    }
    const uintptr_t rawTarget = reinterpret_cast<uintptr_t>(target);
    if ((rawTarget & 1u) != 0 || (rawTarget & 3u) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, Tag,
                            "unsupported arm target mode/alignment %p", target);
        return false;
    }
    uint32_t saved[2] = {};
    std::memcpy(saved, reinterpret_cast<const void*>(rawTarget), sizeof(saved));
    const auto isPcRelative = [](uint32_t instruction) {
        // Reject ARM branches and PC-relative data loads in the stolen prologue.
        return (instruction & 0x0E000000u) == 0x0A000000u ||
               (instruction & 0x0E000000u) == 0x0A000000u ||
               (instruction & 0x0E000000u) == 0x04000000u ||
               (instruction & 0x0E000000u) == 0x08000000u;
    };
    if (isPcRelative(saved[0]) || isPcRelative(saved[1])) {
        __android_log_print(ANDROID_LOG_ERROR, Tag,
                            "unsupported arm PC-relative prologue at %p", target);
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
        __android_log_print(ANDROID_LOG_ERROR, Tag,
                            "arm trampoline mmap failed: %d", errno);
        return false;
    }
    uint32_t trampoline[4] = {
            saved[0], saved[1],
            // LDR PC, [PC, #-4] loads the destination word at trampoline+12.
            0xE51FF004u, static_cast<uint32_t>(rawTarget + 8)};
    std::memcpy(memory, trampoline, sizeof(trampoline));
    __builtin___clear_cache(static_cast<char*>(memory),
                             static_cast<char*>(memory) + sizeof(trampoline));
    if (mprotect(memory, pageSize, PROT_READ | PROT_EXEC) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, Tag,
                            "arm trampoline mprotect failed: %d", errno);
        munmap(memory, pageSize);
        return false;
    }
    const uintptr_t pageStart = rawTarget & ~(static_cast<uintptr_t>(pageSize) - 1);
    const size_t patchSize = static_cast<size_t>((rawTarget + sizeof(saved) + pageSize - 1) &
                                                  ~(static_cast<uintptr_t>(pageSize) - 1)) -
                             static_cast<size_t>(pageStart);
    if (mprotect(reinterpret_cast<void*>(pageStart), patchSize,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, Tag,
                            "arm target mprotect failed: %d", errno);
        munmap(memory, pageSize);
        return false;
    }
    const uintptr_t replacementAddress = reinterpret_cast<uintptr_t>(replacement);
    uint32_t patch[2] = {0xE51FF004u, static_cast<uint32_t>(replacementAddress)};
    std::memcpy(reinterpret_cast<void*>(rawTarget), patch, sizeof(patch));
    __builtin___clear_cache(reinterpret_cast<char*>(rawTarget),
                             reinterpret_cast<char*>(rawTarget) + sizeof(patch));
    mprotect(reinterpret_cast<void*>(pageStart), patchSize, PROT_READ | PROT_EXEC);
    *original = memory;
    return true;
}
#endif
