#include "engine/InlineHook.h"
#include "../detect/ContentCheck.h"
#include "../detect/HookFlow.h"

#include <android/log.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstring>

namespace {

const char* Tag = "RiskDetectHook";

thread_local int Depth = 0;

struct NativeHook {
    const char* symbol;
    void* replacement;
    void** original;
};

bool HookSymbol(const char* symbol, void* replacement, void** oldFunction) {
    void* address = dlsym(RTLD_DEFAULT, symbol);
    if (address == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, Tag, "symbol not found: %s", symbol);
        return false;
    }
    return InstallInlineHook(address, replacement, oldFunction);
}

int (*OldOpen)(const char*, int, ...) = nullptr;
int (*OldOpenat)(int, const char*, int, ...) = nullptr;
int (*OldAccess)(const char*, int) = nullptr;
int (*OldStat)(const char*, struct stat*) = nullptr;
int (*OldFstatat)(int, const char*, struct stat*, int) = nullptr;
ssize_t (*OldRead)(int, void*, size_t) = nullptr;
ssize_t (*OldPread64)(int, void*, size_t, off64_t) = nullptr;
int (*OldClose)(int) = nullptr;

int HookOpen(const char* path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
    }
    const HookCall call = Depth == 0 ? OnHookEnter(path, "open", HookCheck::Open) : HookCall{};
    ++Depth;
    const int result = OldOpen(path, flags, mode);
    const int callErrno = errno;
    --Depth;
    if (call.type != nullptr) {
        ++Depth;
        OnHookLeave(call, result, callErrno);
        --Depth;
    }
    errno = callErrno;
    return result;
}

int HookOpenat(int dirfd, const char* path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
    }
    const HookCall call = Depth == 0 ? OnHookEnter(path, "openat", HookCheck::Open) : HookCall{};
    ++Depth;
    const int result = OldOpenat(dirfd, path, flags, mode);
    const int callErrno = errno;
    --Depth;
    if (call.type != nullptr) {
        ++Depth;
        OnHookLeave(call, result, callErrno);
        --Depth;
    }
    errno = callErrno;
    return result;
}

int HookAccess(const char* path, int mode) {
    const HookCall call = Depth == 0 ? OnHookEnter(path, "access", HookCheck::Exists) : HookCall{};
    ++Depth;
    const int result = OldAccess(path, mode);
    const int callErrno = errno;
    --Depth;
    if (call.type != nullptr) {
        ++Depth;
        OnHookLeave(call, result, callErrno);
        --Depth;
    }
    errno = callErrno;
    return result;
}

int HookStat(const char* path, struct stat* info) {
    const HookCall call = Depth == 0 ? OnHookEnter(path, "stat", HookCheck::Exists) : HookCall{};
    ++Depth;
    const int result = OldStat(path, info);
    const int callErrno = errno;
    --Depth;
    if (call.type != nullptr) {
        ++Depth;
        OnHookLeave(call, result, callErrno);
        --Depth;
    }
    errno = callErrno;
    return result;
}

int HookFstatat(int dirfd, const char* path, struct stat* info, int flags) {
    const HookCall call = Depth == 0 ? OnHookEnter(path, "fstatat", HookCheck::Exists) : HookCall{};
    ++Depth;
    const int result = OldFstatat(dirfd, path, info, flags);
    const int callErrno = errno;
    --Depth;
    if (call.type != nullptr) {
        ++Depth;
        OnHookLeave(call, result, callErrno);
        --Depth;
    }
    errno = callErrno;
    return result;
}

ssize_t HookRead(int fd, void* buffer, size_t count) {
    const bool tracked = Depth == 0 && HasContentTracks();
    ++Depth;
    const ssize_t result = OldRead(fd, buffer, count);
    const int callErrno = errno;
    --Depth;
    if (tracked) {
        ++Depth;
        if (result > 0) {
            ScanContentRead(fd, "read", buffer, static_cast<size_t>(result));
        } else if (result == 0) {
            FinishContentRead(fd, "read");
        }
        --Depth;
    }
    errno = callErrno;
    return result;
}

ssize_t HookPread64(int fd, void* buffer, size_t count, off64_t offset) {
    const bool tracked = Depth == 0 && HasContentTracks();
    ++Depth;
    const ssize_t result = OldPread64(fd, buffer, count, offset);
    const int callErrno = errno;
    --Depth;
    if (tracked) {
        ++Depth;
        if (result > 0) {
            ScanContentRead(fd, "pread64", buffer, static_cast<size_t>(result));
        } else if (result == 0) {
            FinishContentRead(fd, "pread64");
        }
        --Depth;
    }
    errno = callErrno;
    return result;
}

int HookClose(int fd) {
    if (Depth == 0) {
        ForgetContentFd(fd);
    }
    return OldClose(fd);
}

const NativeHook NativeHooks[] = {
        {"open", reinterpret_cast<void*>(HookOpen), reinterpret_cast<void**>(&OldOpen)},
        {"openat", reinterpret_cast<void*>(HookOpenat), reinterpret_cast<void**>(&OldOpenat)},
        {"access", reinterpret_cast<void*>(HookAccess), reinterpret_cast<void**>(&OldAccess)},
        {"stat", reinterpret_cast<void*>(HookStat), reinterpret_cast<void**>(&OldStat)},
        {"fstatat", reinterpret_cast<void*>(HookFstatat), reinterpret_cast<void**>(&OldFstatat)},
        {"read", reinterpret_cast<void*>(HookRead), reinterpret_cast<void**>(&OldRead)},
        {"pread64", reinterpret_cast<void*>(HookPread64), reinterpret_cast<void**>(&OldPread64)},
        {"close", reinterpret_cast<void*>(HookClose), reinterpret_cast<void**>(&OldClose)},
        {nullptr, nullptr, nullptr},
};

}  // namespace

bool InstallNativeHooks() {
    bool allInstalled = true;
    for (const NativeHook& hook : NativeHooks) {
        if (hook.symbol == nullptr) {
            break;
        }
        const bool installed = hook.replacement != nullptr && hook.original != nullptr &&
                               HookSymbol(hook.symbol, hook.replacement, hook.original);
        __android_log_print(installed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
                            "RiskDetectHook",
                            installed ? "installed: %s" : "install failed: %s",
                            hook.symbol);
        allInstalled = installed && allInstalled;
    }
    return allInstalled;
}
