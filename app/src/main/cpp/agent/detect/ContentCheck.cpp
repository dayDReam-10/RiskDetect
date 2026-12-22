#include "ContentCheck.h"
#include "MapsSpoof.h"

#include "../report/Report.h"

#include <pthread.h>

#include <atomic>
#include <cstdio>
#include <cstring>

namespace {

constexpr int MaxEntries = 64;
constexpr size_t MaxTail = 23;

struct ContentEntry {
    bool used = false;
    int fd = -1;
    int kind = 0;
    char type[16] = {};
    char path[192] = {};
    char operation[16] = {};
    char tail[24] = {};
    size_t tailLen = 0;
    off64_t spoofOffset = 0;
};

ContentEntry Entries[MaxEntries];
pthread_mutex_t Lock = PTHREAD_MUTEX_INITIALIZER;
std::atomic<int> Active{0};

int ContentKind(const char* path) {
    if (path == nullptr) {
        return 0;
    }
    if (std::strstr(path, "/proc/self/maps") != nullptr) {
        return 1;
    }
    if (std::strstr(path, "/proc/self/task/") != nullptr ||
        std::strcmp(path, "/proc/self/status") == 0) {
        return 2;
    }
    return 0;
}

bool Contains(const char* data, size_t length, const char* needle) {
    const size_t needleLength = std::strlen(needle);
    if (needleLength == 0 || length < needleLength) {
        return false;
    }
    for (size_t i = 0; i + needleLength <= length; ++i) {
        if (data[i] == needle[0] && std::memcmp(data + i, needle, needleLength) == 0) {
            return true;
        }
    }
    return false;
}

bool Matches(int kind, const char* data, size_t length) {
    if (kind == 1) {
        return Contains(data, length, "frida-agent-32.so") ||
               Contains(data, length, "frida-agent-64.so");
    }
    if (kind == 2) {
        return Contains(data, length, "gum-js-loop") ||
               Contains(data, length, "gmain") ||
               Contains(data, length, "pool-frida");
    }
    return false;
}

}  // namespace

bool HasContentTracks() {
    return Active.load(std::memory_order_relaxed) > 0;
}

void TrackContentFd(int fd, const char* type, const char* path) {
    const int kind = ContentKind(path);
    if (fd < 0 || kind == 0 || type == nullptr) {
        return;
    }
    pthread_mutex_lock(&Lock);
    ContentEntry* slot = nullptr;
    for (ContentEntry& entry : Entries) {
        if (entry.used && entry.fd == fd) {
            slot = &entry;
            break;
        }
        if (!entry.used && slot == nullptr) {
            slot = &entry;
        }
    }
    if (slot != nullptr) {
        if (!slot->used) {
            slot->used = true;
            Active.fetch_add(1, std::memory_order_relaxed);
        }
        slot->fd = fd;
        slot->kind = kind;
        std::snprintf(slot->type, sizeof(slot->type), "%s", type);
        std::snprintf(slot->path, sizeof(slot->path), "%s", path);
        slot->tailLen = 0;
        slot->operation[0] = '\0';
        slot->spoofOffset = 0;
    }
    pthread_mutex_unlock(&Lock);
}

void ForgetContentFd(int fd) {
    if (!HasContentTracks()) {
        return;
    }
    char type[16] = {};
    char path[192] = {};
    char operation[16] = {};
    bool passed = false;
    pthread_mutex_lock(&Lock);
    for (ContentEntry& entry : Entries) {
        if (entry.used && entry.fd == fd) {
            if (entry.operation[0] != '\0') {
                passed = true;
                std::snprintf(type, sizeof(type), "%s", entry.type);
                std::snprintf(path, sizeof(path), "%s", entry.path);
                std::snprintf(operation, sizeof(operation), "%s", entry.operation);
            }
            entry.used = false;
            Active.fetch_sub(1, std::memory_order_relaxed);
            break;
        }
    }
    pthread_mutex_unlock(&Lock);
    if (passed) {
        ReportHook(type, "Native", "Passed", path, operation);
    }
}

void ScanContentRead(int fd, const char* operation, const void* data, size_t size) {
    if (!HasContentTracks() || data == nullptr || size == 0) {
        return;
    }
    const char* bytes = static_cast<const char*>(data);
    char type[16] = {};
    char path[192] = {};
    bool detected = false;
    pthread_mutex_lock(&Lock);
    for (ContentEntry& entry : Entries) {
        if (!entry.used || entry.fd != fd) {
            continue;
        }
        std::snprintf(entry.operation, sizeof(entry.operation), "%s", operation);
        const size_t prefix = size < 24 ? size : 24;
        char boundary[64];
        std::memcpy(boundary, entry.tail, entry.tailLen);
        std::memcpy(boundary + entry.tailLen, bytes, prefix);
        if (Matches(entry.kind, boundary, entry.tailLen + prefix) ||
            Matches(entry.kind, bytes, size)) {
            detected = true;
            std::snprintf(type, sizeof(type), "%s", entry.type);
            std::snprintf(path, sizeof(path), "%s", entry.path);
            entry.used = false;
            Active.fetch_sub(1, std::memory_order_relaxed);
        } else if (size >= MaxTail) {
            std::memcpy(entry.tail, bytes + size - MaxTail, MaxTail);
            entry.tailLen = MaxTail;
        } else {
            char combined[64];
            const size_t total = entry.tailLen + size;
            std::memcpy(combined, entry.tail, entry.tailLen);
            std::memcpy(combined + entry.tailLen, bytes, size);
            const size_t keep = total > MaxTail ? MaxTail : total;
            std::memcpy(entry.tail, combined + total - keep, keep);
            entry.tailLen = keep;
        }
        break;
    }
    pthread_mutex_unlock(&Lock);
    if (detected) {
        ReportHook(type, "Native", "Detected", path, operation);
    }
}

void FinishContentRead(int fd, const char* operation) {
    if (!HasContentTracks()) {
        return;
    }
    char type[16] = {};
    char path[192] = {};
    bool passed = false;
    pthread_mutex_lock(&Lock);
    for (ContentEntry& entry : Entries) {
        if (entry.used && entry.fd == fd) {
            passed = true;
            std::snprintf(type, sizeof(type), "%s", entry.type);
            std::snprintf(path, sizeof(path), "%s", entry.path);
            entry.used = false;
            Active.fetch_sub(1, std::memory_order_relaxed);
            break;
        }
    }
    pthread_mutex_unlock(&Lock);
    if (passed) {
        ReportHook(type, "Native", "Passed", path, operation);
    }
}

bool ReadMapsSpoof(int fd, void* buffer, size_t count, off64_t offset,
                   bool sequential, ssize_t* result) {
    if (result == nullptr || !HasMapsBaseline()) {
        return false;
    }
    pthread_mutex_lock(&Lock);
    for (ContentEntry& entry : Entries) {
        if (!entry.used || entry.fd != fd || entry.kind != 1) {
            continue;
        }
        const off64_t current = sequential ? entry.spoofOffset : offset;
        const size_t taken = ReadMapsBaseline(current, buffer, count);
        if (sequential) {
            entry.spoofOffset += static_cast<off64_t>(taken);
        }
        *result = static_cast<ssize_t>(taken);
        pthread_mutex_unlock(&Lock);
        return true;
    }
    pthread_mutex_unlock(&Lock);
    return false;
}

bool IsMapsSpoofFd(int fd) {
    if (!HasMapsBaseline()) {
        return false;
    }
    bool found = false;
    pthread_mutex_lock(&Lock);
    for (const ContentEntry& entry : Entries) {
        if (entry.used && entry.fd == fd && entry.kind == 1) {
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&Lock);
    return found;
}
