#include "engine/InlineHook.h"
#include "../detect/ContentCheck.h"
#include "../detect/HookFlow.h"
#include "../detect/TerminationGuard.h"

#include <android/log.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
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
ssize_t (*OldReadlinkat)(int, const char*, char*, size_t) = nullptr;
int (*OldKill)(int, int) = nullptr;
int (*OldRaise)(int) = nullptr;
void (*OldExit)(int) = nullptr;
void (*OldUnderscoreExit)(int) = nullptr;
void (*OldAbort)() = nullptr;
int (*OldTgkill)(int, int, int) = nullptr;
int (*OldTkill)(int, int) = nullptr;
int (*OldPthreadKill)(pthread_t, int) = nullptr;
int (*OldSigqueue)(int, int, union sigval) = nullptr;
void (*OldQuickExit)(int) = nullptr;
void (*OldExit2)(int) = nullptr;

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
    if (Depth == 0) {
        ssize_t spoofed = 0;
        if (ReadMapsSpoof(fd, buffer, count, 0, true, &spoofed)) {
            return spoofed;
        }
    }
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
    if (Depth == 0) {
        ssize_t spoofed = 0;
        if (ReadMapsSpoof(fd, buffer, count, offset, false, &spoofed)) {
            return spoofed;
        }
    }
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

int ProcFdFromPath(const char* path) {
    if (path == nullptr) {
        return -1;
    }
    const char* number = nullptr;
    if (std::strncmp(path, "/proc/self/fd/", 15) == 0) {
        number = path + 15;
    } else {
        char prefix[32];
        std::snprintf(prefix, sizeof(prefix), "/proc/%d/fd/", static_cast<int>(getpid()));
        const size_t length = std::strlen(prefix);
        if (std::strncmp(path, prefix, length) == 0) {
            number = path + length;
        }
    }
    if (number == nullptr || *number == '\0') {
        return -1;
    }
    for (const char* p = number; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
    }
    return std::atoi(number);
}

ssize_t HookReadlinkat(int dirfd, const char* path, char* buffer, size_t size) {
    if (Depth == 0) {
        const int fd = ProcFdFromPath(path);
        if (fd >= 0 && IsMapsSpoofFd(fd)) {
            char canonical[64];
            const int length = std::snprintf(canonical, sizeof(canonical),
                                             "/proc/%d/maps", static_cast<int>(getpid()));
            if (length > 0) {
                const size_t copied = static_cast<size_t>(length) < size
                        ? static_cast<size_t>(length) : size;
                std::memcpy(buffer, canonical, copied);
                return static_cast<ssize_t>(copied);
            }
        }
    }
    return OldReadlinkat(dirfd, path, buffer, size);
}

void HookExit(int status) {
    ReportBlockedExit("exit", status);
}

void HookUnderscoreExit(int status) {
    ReportBlockedExit("_exit", status);
}

void HookAbort() {
    ReportBlockedExit("abort", SIGABRT);
}

int HookKill(int pid, int signal) {
    if (ShouldBlockKill(pid, signal)) {
        ReportBlockedExit("kill", signal);
        errno = EPERM;
        return -1;
    }
    return OldKill(pid, signal);
}

int HookRaise(int signal) {
    if (ShouldBlockKill(static_cast<int>(getpid()), signal)) {
        ReportBlockedExit("raise", signal);
        errno = EPERM;
        return -1;
    }
    return OldRaise(signal);
}

int HookTgkill(int tgid, int tid, int signal) {
    if (IsFatalSignal(signal) && tgid == static_cast<int>(getpid())) {
        ReportBlockedExit("tgkill", signal);
        errno = EPERM;
        return -1;
    }
    return OldTgkill(tgid, tid, signal);
}

int HookTkill(int tid, int signal) {
    if (IsFatalSignal(signal)) {
        const bool sameProcess =
                tid == static_cast<int>(gettid()) ||
                syscall(__NR_tgkill, getpid(), tid, 0) == 0;
        if (sameProcess) {
            ReportBlockedExit("tkill", signal);
            errno = EPERM;
            return -1;
        }
    }
    return OldTkill(tid, signal);
}

int HookPthreadKill(pthread_t thread, int signal) {
    if (IsFatalSignal(signal)) {
        ReportBlockedExit("pthread_kill", signal);
        return EPERM;
    }
    return OldPthreadKill(thread, signal);
}

int HookSigqueue(int pid, int signal, union sigval value) {
    if (ShouldBlockKill(pid, signal)) {
        ReportBlockedExit("sigqueue", signal);
        errno = EPERM;
        return -1;
    }
    return OldSigqueue(pid, signal, value);
}

void HookQuickExit(int status) {
    ReportBlockedExit("quick_exit", status);
}

void HookExit2(int status) {
    ReportBlockedExit("_Exit", status);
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
        {"readlinkat", reinterpret_cast<void*>(HookReadlinkat),
         reinterpret_cast<void**>(&OldReadlinkat)},
        {"exit", reinterpret_cast<void*>(HookExit), reinterpret_cast<void**>(&OldExit)},
        {"_exit", reinterpret_cast<void*>(HookUnderscoreExit),
         reinterpret_cast<void**>(&OldUnderscoreExit)},
        {"abort", reinterpret_cast<void*>(HookAbort), reinterpret_cast<void**>(&OldAbort)},
        {"kill", reinterpret_cast<void*>(HookKill), reinterpret_cast<void**>(&OldKill)},
        {"raise", reinterpret_cast<void*>(HookRaise), reinterpret_cast<void**>(&OldRaise)},
        {"tgkill", reinterpret_cast<void*>(HookTgkill), reinterpret_cast<void**>(&OldTgkill)},
        {"tkill", reinterpret_cast<void*>(HookTkill), reinterpret_cast<void**>(&OldTkill)},
        {"pthread_kill", reinterpret_cast<void*>(HookPthreadKill),
         reinterpret_cast<void**>(&OldPthreadKill)},
        {"sigqueue", reinterpret_cast<void*>(HookSigqueue), reinterpret_cast<void**>(&OldSigqueue)},
        {"quick_exit", reinterpret_cast<void*>(HookQuickExit),
         reinterpret_cast<void**>(&OldQuickExit)},
        {"_Exit", reinterpret_cast<void*>(HookExit2), reinterpret_cast<void**>(&OldExit2)},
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
