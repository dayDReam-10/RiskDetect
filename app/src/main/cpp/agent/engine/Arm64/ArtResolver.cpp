#include "agent/engine/common/InlineHook.h"

#include <dlfcn.h>
#include <elf.h>
#include <link.h>

#include <cstring>

namespace {

int FindLibArt(struct dl_phdr_info* info, size_t, void* data) {
    if (info->dlpi_name != nullptr && std::strstr(info->dlpi_name, "libart.so") != nullptr) {
        *static_cast<uintptr_t*>(data) = static_cast<uintptr_t>(info->dlpi_addr);
        return 1;
    }
    return 0;
}

uintptr_t ArtPointer(uintptr_t value, uintptr_t base) {
    return value >= base ? value : base + value;
}

}  // namespace

uintptr_t ResolveArtSymbol(const char* wanted) {
    uintptr_t base = 0;
    dl_iterate_phdr(FindLibArt, &base);
    if (base == 0) {
        return 0;
    }
    const auto* header = reinterpret_cast<const Elf64_Ehdr*>(base);
    const auto* programs = reinterpret_cast<const Elf64_Phdr*>(base + header->e_phoff);
    const Elf64_Dyn* dynamic = nullptr;
    for (int i = 0; i < header->e_phnum; ++i) {
        if (programs[i].p_type == PT_DYNAMIC) {
            dynamic = reinterpret_cast<const Elf64_Dyn*>(base + programs[i].p_vaddr);
            break;
        }
    }
    if (dynamic == nullptr) {
        return 0;
    }
    uintptr_t symtab = 0;
    uintptr_t strtab = 0;
    uintptr_t gnuHash = 0;
    for (const Elf64_Dyn* entry = dynamic; entry->d_tag != DT_NULL; ++entry) {
        if (entry->d_tag == DT_SYMTAB) {
            symtab = ArtPointer(static_cast<uintptr_t>(entry->d_un.d_ptr), base);
        } else if (entry->d_tag == DT_STRTAB) {
            strtab = ArtPointer(static_cast<uintptr_t>(entry->d_un.d_ptr), base);
        } else if (entry->d_tag == DT_GNU_HASH) {
            gnuHash = ArtPointer(static_cast<uintptr_t>(entry->d_un.d_ptr), base);
        }
    }
    if (symtab == 0 || strtab == 0 || gnuHash == 0) {
        return 0;
    }
    const auto* hashHeader = reinterpret_cast<const uint32_t*>(gnuHash);
    const uint32_t bucketsCount = hashHeader[0];
    const uint32_t symbolOffset = hashHeader[1];
    const uint32_t bloomSize = hashHeader[2];
    const auto* bloom = reinterpret_cast<const uint64_t*>(hashHeader + 4);
    const auto* buckets = reinterpret_cast<const uint32_t*>(bloom + bloomSize);
    const auto* chains = buckets + bucketsCount;
    const auto* symbols = reinterpret_cast<const Elf64_Sym*>(symtab);
    const char* strings = reinterpret_cast<const char*>(strtab);
    uint32_t maxIndex = symbolOffset;
    for (uint32_t bucket = 0; bucket < bucketsCount; ++bucket) {
        uint32_t index = buckets[bucket];
        if (index < symbolOffset) {
            continue;
        }
        while (index >= symbolOffset) {
            if (index > maxIndex) {
                maxIndex = index;
            }
            if ((chains[index - symbolOffset] & 1U) != 0) {
                break;
            }
            ++index;
        }
    }
    for (uint32_t index = symbolOffset; index <= maxIndex; ++index) {
        if (std::strcmp(strings + symbols[index].st_name, wanted) == 0) {
            return base + symbols[index].st_value;
        }
    }
    return 0;
}
