#include "agent/engine/common/InlineHook.h"
#include "report/Report.h"
#include "rules/PathRule.h"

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
#include <cstdint>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>

enum class PathCheck {
    Open,
    Exists,
};

bool LayerEnabled(const char* layer);
bool IsJavaRuntimeCall();
void ReportPath(const char* path, const char* operation, PathCheck check,
                long result, int error);
void OnPropertyLeave(const char* name, const char* value);
void OnCommandEnter(const char* command);
bool IsFatalSignal(int signal);
bool ShouldReportKill(int pid, int signal);
void ReportTermination(const char* operation, int detail);
bool HasContentTracks();
void TrackContentFd(int fd, const char* type, const char* path, const char* layer);
void ForgetContentFd(int fd);
void ScanContentRead(int fd, const char* operation, const void* data, size_t size);
void FinishContentRead(int fd, const char* operation);

namespace {

const char* Tag = "RiskDetectHook";

// To add a Native Hook:
// 1. Declare its Old function pointer below.
// 2. Write HookXxx; simple path hooks can return CallPathHook(...).
// 3. Append REGISTER_HOOK("symbol", HookXxx, OldXxx) to NativeHooks.

thread_local int Depth = 0;
pid_t TargetPid = 0;

bool IsTargetProcess() {
    return TargetPid != 0 && getpid() == TargetPid;
}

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

template <typename... Args>
int CallPathHook(const char* operation, PathCheck check, const char* path,
                 int (*oldFunction)(Args...), Args... args) {
    ++Depth;
    const int result = oldFunction(args...);
    const int callErrno = errno;
    --Depth;
    if (Depth == 0) {
        ++Depth;
        ReportPath(path, operation, check, result, callErrno);
        --Depth;
    }
    errno = callErrno;
    return result;
}

int (*OldOpen)(const char*, int, ...) = nullptr;
int (*OldOpenat)(int, const char*, int, ...) = nullptr;
int (*OldAccess)(const char*, int) = nullptr;
int (*OldStat)(const char*, struct stat*) = nullptr;
int (*OldLstat)(const char*, struct stat*) = nullptr;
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
int (*OldSystemPropertyGet)(const char*, char*) = nullptr;
int (*OldExecve)(const char*, char* const[], char* const[]) = nullptr;

// ================= Frida / Root / Risk detection: path and file access hooks =================
int HookOpen(const char* path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
    }
    ++Depth;
    const int result = OldOpen(path, flags, mode);
    const int callErrno = errno;
    --Depth;
    if (Depth == 0) {
        ++Depth;
        ReportPath(path, "open", PathCheck::Open, result, callErrno);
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
    ++Depth;
    const int result = OldOpenat(dirfd, path, flags, mode);
    const int callErrno = errno;
    --Depth;
    if (Depth == 0) {
        ++Depth;
        ReportPath(path, "openat", PathCheck::Open, result, callErrno);
        --Depth;
    }
    errno = callErrno;
    return result;
}

int HookAccess(const char* path, int mode) {
    return CallPathHook("access", PathCheck::Exists, path, OldAccess, path, mode);
}

int HookStat(const char* path, struct stat* info) {
    return CallPathHook("stat", PathCheck::Exists, path, OldStat, path, info);
}

int HookLstat(const char* path, struct stat* info) {
    return CallPathHook("lstat", PathCheck::Exists, path, OldLstat, path, info);
}

int HookFstatat(int dirfd, const char* path, struct stat* info, int flags) {
    return CallPathHook("fstatat", PathCheck::Exists, path, OldFstatat, dirfd, path, info, flags);
}

// ================= Risk detection: content reading and file tracking =================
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

ssize_t HookReadlinkat(int dirfd, const char* path, char* buffer, size_t size) {
    const ssize_t result = OldReadlinkat(dirfd, path, buffer, size);
    if (Depth == 0 && result > 0 && path != nullptr && buffer != nullptr) {
        const char* type = Classify(path);
        if (type != nullptr) {
            bool deleted = false;
            for (ssize_t i = 0; i + 9 <= result; ++i) {
                if (std::memcmp(buffer + i, "(deleted)", 9) == 0) {
                    deleted = true;
                    break;
                }
            }
            if (deleted) {
                const char* layer = IsJavaRuntimeCall() ? "Java" : "Native";
                if (LayerEnabled(layer)) {
                    ReportHook(type, layer, "Detected", path, "readlinkat");
                }
            }
        }
    }
    return result;
}

// ================= Risk detection: termination signal hooks =================
// Forward terminal calls after reporting; a fake failure leaves anti-tamper paths running.
void HookExit(int status) {
    if (!IsTargetProcess()) {
        OldExit(status);
        return;
    }
    ++Depth;
    ReportTermination("exit", status);
    OldExit(status);
}

void HookUnderscoreExit(int status) {
    if (!IsTargetProcess()) {
        OldUnderscoreExit(status);
        return;
    }
    ++Depth;
    ReportTermination("_exit", status);
    OldUnderscoreExit(status);
}

void HookAbort() {
    if (!IsTargetProcess()) {
        OldAbort();
        return;
    }
    ++Depth;
    ReportTermination("abort", SIGABRT);
    OldAbort();
}

int HookKill(int pid, int signal) {
    if (!IsTargetProcess()) {
        return OldKill(pid, signal);
    }
    if (ShouldReportKill(pid, signal)) {
        ++Depth;
        ReportTermination("kill", signal);
        --Depth;
    }
    return OldKill(pid, signal);
}

int HookRaise(int signal) {
    if (!IsTargetProcess()) {
        return OldRaise(signal);
    }
    if (ShouldReportKill(static_cast<int>(getpid()), signal)) {
        ++Depth;
        ReportTermination("raise", signal);
        --Depth;
    }
    return OldRaise(signal);
}

int HookTgkill(int tgid, int tid, int signal) {
    if (!IsTargetProcess()) {
        return OldTgkill(tgid, tid, signal);
    }
    if (IsFatalSignal(signal) && tgid == static_cast<int>(getpid())) {
        ++Depth;
        ReportTermination("tgkill", signal);
        --Depth;
    }
    return OldTgkill(tgid, tid, signal);
}

int HookTkill(int tid, int signal) {
    if (!IsTargetProcess()) {
        return OldTkill(tid, signal);
    }
    if (IsFatalSignal(signal)) {
        const bool sameProcess =
                tid == static_cast<int>(gettid()) ||
                syscall(__NR_tgkill, getpid(), tid, 0) == 0;
        if (sameProcess) {
            ++Depth;
            ReportTermination("tkill", signal);
            --Depth;
        }
    }
    return OldTkill(tid, signal);
}

int HookPthreadKill(pthread_t thread, int signal) {
    if (!IsTargetProcess()) {
        return OldPthreadKill(thread, signal);
    }
    if (IsFatalSignal(signal)) {
        ++Depth;
        ReportTermination("pthread_kill", signal);
        --Depth;
    }
    return OldPthreadKill(thread, signal);
}

int HookSigqueue(int pid, int signal, union sigval value) {
    if (!IsTargetProcess()) {
        return OldSigqueue(pid, signal, value);
    }
    if (ShouldReportKill(pid, signal)) {
        ++Depth;
        ReportTermination("sigqueue", signal);
        --Depth;
    }
    return OldSigqueue(pid, signal, value);
}

void HookQuickExit(int status) {
    if (!IsTargetProcess()) {
        OldQuickExit(status);
        return;
    }
    ++Depth;
    ReportTermination("quick_exit", status);
    OldQuickExit(status);
}

void HookExit2(int status) {
    if (!IsTargetProcess()) {
        OldExit2(status);
        return;
    }
    ++Depth;
    ReportTermination("_Exit", status);
    OldExit2(status);
}

// ================= Root / Frida detection: system properties and command hooks =================
int HookSystemPropertyGet(const char* name, char* value) {
    if (Depth != 0) {
        return OldSystemPropertyGet(name, value);
    }
    ++Depth;
    const int result = OldSystemPropertyGet(name, value);
    const int callErrno = errno;
    --Depth;
    char captured[128] = {};
    if (value != nullptr) {
        std::snprintf(captured, sizeof(captured), "%s", value);
    }
    ++Depth;
    OnPropertyLeave(name, captured);
    --Depth;
    errno = callErrno;
    return result;
}

int HookExecve(const char* path, char* const argv[], char* const envp[]) {
    if (Depth == 0) {
        char command[256] = {};
        std::snprintf(command, sizeof(command), "%s", path == nullptr ? "" : path);
        if (argv != nullptr) {
            for (int i = 0; i < 16 && argv[i] != nullptr; ++i) {
                const size_t used = std::strlen(command);
                if (used + 2 >= sizeof(command)) {
                    break;
                }
                std::snprintf(command + used, sizeof(command) - used, " %s", argv[i]);
            }
        }
        ++Depth;
        OnCommandEnter(command);
        --Depth;
    }
    return OldExecve(path, argv, envp);
}

// ================= Hook registration =================
#define REGISTER_HOOK(symbol, wrapper, old) \
    {symbol, reinterpret_cast<void*>(wrapper), reinterpret_cast<void**>(&old)}

const NativeHook NativeHooks[] = {
        REGISTER_HOOK("open", HookOpen, OldOpen),
        REGISTER_HOOK("openat", HookOpenat, OldOpenat),
        REGISTER_HOOK("access", HookAccess, OldAccess),
        REGISTER_HOOK("stat", HookStat, OldStat),
        REGISTER_HOOK("lstat", HookLstat, OldLstat),
        REGISTER_HOOK("fstatat", HookFstatat, OldFstatat),
        REGISTER_HOOK("read", HookRead, OldRead),
        REGISTER_HOOK("pread64", HookPread64, OldPread64),
        REGISTER_HOOK("close", HookClose, OldClose),
        REGISTER_HOOK("readlinkat", HookReadlinkat, OldReadlinkat),
        REGISTER_HOOK("exit", HookExit, OldExit),
        REGISTER_HOOK("_exit", HookUnderscoreExit, OldUnderscoreExit),
        REGISTER_HOOK("abort", HookAbort, OldAbort),
        REGISTER_HOOK("kill", HookKill, OldKill),
        REGISTER_HOOK("raise", HookRaise, OldRaise),
        REGISTER_HOOK("tgkill", HookTgkill, OldTgkill),
        REGISTER_HOOK("tkill", HookTkill, OldTkill),
        REGISTER_HOOK("pthread_kill", HookPthreadKill, OldPthreadKill),
        REGISTER_HOOK("sigqueue", HookSigqueue, OldSigqueue),
        REGISTER_HOOK("quick_exit", HookQuickExit, OldQuickExit),
        REGISTER_HOOK("_Exit", HookExit2, OldExit2),
        REGISTER_HOOK("__system_property_get", HookSystemPropertyGet, OldSystemPropertyGet),
        REGISTER_HOOK("execve", HookExecve, OldExecve),
        {nullptr, nullptr, nullptr},
};

#undef REGISTER_HOOK

}  // namespace

bool InstallNativeHooks() {
    TargetPid = getpid();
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


namespace {

// ================= Root / environment detection: system properties =================
const char* PropertyStatus(const char* name, const char* value) {
    if (value == nullptr) {
        return "Observed";
    }
    if (std::strcmp(name, "ro.debuggable") == 0) {
        return std::strcmp(value, "1") == 0 ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "ro.secure") == 0) {
        return std::strcmp(value, "0") == 0 ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "ro.build.tags") == 0) {
        return std::strstr(value, "test-keys") != nullptr ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "ro.build.type") == 0) {
        return std::strcmp(value, "userdebug") == 0 || std::strcmp(value, "eng") == 0
                ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "ro.adb.secure") == 0) {
        return std::strcmp(value, "0") == 0 ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "service.adb.root") == 0) {
        return std::strcmp(value, "1") == 0 ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "ro.boot.verifiedbootstate") == 0) {
        return std::strcmp(value, "green") == 0 ? "Passed" : "Detected";
    }
    if (std::strcmp(name, "ro.boot.flash.locked") == 0) {
        return std::strcmp(value, "1") == 0 ? "Passed" : "Detected";
    }
    if (std::strcmp(name, "ro.build.selinux") == 0) {
        return std::strcmp(value, "0") == 0 ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "init.svc.qemud") == 0 ||
        std::strcmp(name, "init.svc.qemu-props") == 0) {
        return std::strcmp(value, "running") == 0 ? "Detected" : "Passed";
    }
    if (std::strncmp(name, "ro.kernel.qemu", 14) == 0) {
        return std::strcmp(value, "0") == 0 ? "Passed" : "Detected";
    }
    if (std::strcmp(name, "qemu.hw.mainkeys") == 0 ||
        std::strcmp(name, "qemu.sf.fake_camera") == 0 ||
        std::strcmp(name, "qemu.sf.lcd_density") == 0) {
        return value[0] == '\0' ? "Passed" : "Detected";
    }
    if (std::strcmp(name, "service.adb.tcp.port") == 0) {
        return value[0] != '\0' && std::strcmp(value, "0") != 0 ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "ro.hm.device.type") == 0 ||
        std::strcmp(name, "ro.build.product") == 0) {
        return std::strstr(value, "haima_cloudplay") != nullptr ? "Detected" : "Passed";
    }
    if (std::strcmp(name, "ro.cloud.rentable") == 0) {
        return value[0] == '\0' ? "Passed" : "Detected";
    }
    return "Observed";
}

}  // namespace

// ================= Risk detection: path / property / command event entry =================
void ReportPath(const char* path, const char* operation, PathCheck check,
                long result, int error) {
    static_cast<void>(error);
    const char* type = Classify(path);
    const char* layer = IsJavaRuntimeCall() ? "Java" : "Native";
    if (type == nullptr || !LayerEnabled(layer)) {
        return;
    }
    const bool observation = IsObservationPath(path);
    const char* status;
    if (observation) {
        status = "Observed";
    } else {
        const bool exists = check == PathCheck::Open ? result >= 0 : result == 0;
        status = exists ? "Detected" : "Passed";
    }
    ReportHook(type, layer, status, path, operation);
    if (observation && check == PathCheck::Open && result >= 0) {
        TrackContentFd(static_cast<int>(result), type, path, layer);
    }
}

void OnPropertyLeave(const char* name, const char* value) {
    const char* type = ClassifyProperty(name);
    if (type == nullptr) {
        return;
    }
    const char* layer = IsJavaRuntimeCall() ? "Java" : "Native";
    if (!LayerEnabled(layer)) {
        return;
    }
    ReportHook(type, layer, PropertyStatus(name, value), name, "getprop");
}

void OnCommandEnter(const char* command) {
    const char* type = ClassifyCommand(command);
    if (type == nullptr) {
        return;
    }
    const char* layer = IsJavaRuntimeCall() ? "Java" : "Native";
    if (!LayerEnabled(layer)) {
        return;
    }
    ReportHook(type, layer, "Observed", command, "exec");
}


// ================= Risk detection: termination behavior =================
bool IsFatalSignal(int signal) {
    switch (signal) {
        case SIGABRT:
        case SIGALRM:
        case SIGBUS:
        case SIGFPE:
        case SIGHUP:
        case SIGILL:
        case SIGINT:
        case SIGKILL:
        case SIGPIPE:
        case SIGQUIT:
        case SIGSEGV:
        case SIGSYS:
        case SIGTERM:
        case SIGTRAP:
        case SIGUSR1:
        case SIGUSR2:
        case SIGXCPU:
        case SIGXFSZ:
            return true;
        default:
            return false;
    }
}

bool ShouldReportKill(int pid, int signal) {
    if (!IsFatalSignal(signal)) {
        return false;
    }
    return pid == 0 || pid == -1 || pid == static_cast<int>(getpid()) ||
           pid == -static_cast<int>(getpgrp());
}

void ReportTermination(const char* operation, int detail) {
    const char* layer = IsJavaRuntimeCall() ? "Java" : "Native";
    if (!LayerEnabled(layer)) {
        return;
    }
    char context[32];
    if (operation != nullptr &&
        (std::strcmp(operation, "kill") == 0 ||
         std::strcmp(operation, "raise") == 0 ||
         std::strcmp(operation, "tgkill") == 0 ||
         std::strcmp(operation, "tkill") == 0 ||
         std::strcmp(operation, "pthread_kill") == 0 ||
         std::strcmp(operation, "sigqueue") == 0)) {
        std::snprintf(context, sizeof(context), "%s(%d)", operation, detail);
    } else {
        std::snprintf(context, sizeof(context), "%s", operation == nullptr ? "exit" : operation);
    }
    ReportHook("Exit", layer, "Observed", context, "exit");
}


namespace {

// ================= Risk detection: file content scanning =================
constexpr int MaxEntries = 64;
constexpr size_t MaxTail = 23;

// Content kind selects the signature set used for a tracked descriptor.
enum class ContentKind {
    None = 0,
    Maps = 1,
    ThreadStatus = 2,
    Mounts = 3,
    UnixSockets = 4,
    CpuInfo = 5,
    ProcessName = 7,
    Cgroup = 8,
};

struct ContentEntry {
    bool used = false;
    int fd = -1;
    ContentKind kind = ContentKind::None;
    char type[16] = {};
    char layer[16] = {};
    char path[192] = {};
    char operation[16] = {};
    char tail[24] = {};
    size_t tailLen = 0;
};

ContentEntry Entries[MaxEntries];
pthread_mutex_t Lock = PTHREAD_MUTEX_INITIALIZER;
std::atomic<int> Active{0};

ContentKind SelectContentKind(const char* path) {
    if (path == nullptr) {
        return ContentKind::None;
    }
    if (std::strstr(path, "/proc/self/maps") != nullptr) {
        return ContentKind::Maps;
    }
    if (std::strstr(path, "/proc/self/task/") != nullptr ||
        std::strcmp(path, "/proc/self/status") == 0) {
        return ContentKind::ThreadStatus;
    }
    if (std::strstr(path, "/proc/mounts") != nullptr ||
        std::strstr(path, "/proc/self/mounts") != nullptr ||
        std::strstr(path, "/proc/self/mountinfo") != nullptr) {
        return ContentKind::Mounts;
    }
    if (std::strstr(path, "/proc/self/net/unix") != nullptr) {
        return ContentKind::UnixSockets;
    }
    if (std::strstr(path, "/proc/cpuinfo") != nullptr) {
        return ContentKind::CpuInfo;
    }
    if (std::strstr(path, "/proc/self/comm") != nullptr ||
        std::strstr(path, "/proc/self/cmdline") != nullptr) {
        return ContentKind::ProcessName;
    }
    if (std::strstr(path, "/proc/self/cgroup") != nullptr) {
        return ContentKind::Cgroup;
    }
    return ContentKind::None;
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

bool HasTracerPid(const char* data, size_t length) {
    const char* marker = "TracerPid:";
    const size_t markerLength = std::strlen(marker);
    for (size_t i = 0; i + markerLength <= length; ++i) {
        if (std::memcmp(data + i, marker, markerLength) != 0) {
            continue;
        }
        size_t cursor = i + markerLength;
        while (cursor < length && (data[cursor] == ' ' || data[cursor] == '\t')) {
            ++cursor;
        }
        unsigned int value = 0;
        while (cursor < length && data[cursor] >= '0' && data[cursor] <= '9') {
            value = value * 10 + static_cast<unsigned int>(data[cursor] - '0');
            ++cursor;
        }
        if (value != 0) {
            return true;
        }
    }
    return false;
}

const char* MatchType(ContentKind kind, const char* data, size_t length) {
    if (kind == ContentKind::Maps) {
        if (Contains(data, length, "frida-agent-32.so") ||
            Contains(data, length, "frida-agent-64.so")) {
            return "Frida";
        }
        if (Contains(data, length, "libxposed_art.so") ||
            Contains(data, length, "XposedBridge.jar") ||
            Contains(data, length, "app_process32_xposed.so") ||
            Contains(data, length, "riru_lsposed") ||
            Contains(data, length, "riru_edxposed")) {
            return "Xposed";
        }
        if (Contains(data, length, "libSubstrate") ||
            Contains(data, length, "libsubstrate") ||
            Contains(data, length, "substrate")) {
            return "Substrate";
        }
        return nullptr;
    }
    if (kind == ContentKind::ThreadStatus) {
        if (Contains(data, length, "gum-js-loop") ||
            Contains(data, length, "gmain") ||
            Contains(data, length, "pool-frida")) {
            return "Frida";
        }
        if (HasTracerPid(data, length)) {
            return "AntiDebug";
        }
        return nullptr;
    }
    if (kind == ContentKind::Mounts) {
        if (Contains(data, length, "magisk") ||
            Contains(data, length, "Magisk") ||
            Contains(data, length, "KernelSU") ||
            Contains(data, length, "kernelsu") ||
            Contains(data, length, "APatch") ||
            Contains(data, length, "apatch") ||
            Contains(data, length, "zygisk") ||
            Contains(data, length, "Zygisk") ||
            Contains(data, length, "/data/adb/modules") ||
            Contains(data, length, "/data/adb/ksu") ||
            Contains(data, length, "/data/adb/ap")) {
            return "Root";
        }
        return nullptr;
    }
    if (kind == ContentKind::UnixSockets) {
        if (Contains(data, length, "frida") ||
            Contains(data, length, "magisk") ||
            Contains(data, length, "zygisk") ||
            Contains(data, length, "lspd") ||
            Contains(data, length, "kernelsu") ||
            Contains(data, length, "apatch")) {
            return "Root";
        }
        return nullptr;
    }
    if (kind == ContentKind::CpuInfo) {
        if (Contains(data, length, "goldfish") ||
            Contains(data, length, "AuthenticAMD") ||
            Contains(data, length, "Ryzen") ||
            Contains(data, length, "Athlon") ||
            Contains(data, length, "Threadripper")) {
            return "Emulator";
        }
        return nullptr;
    }
    if (kind == ContentKind::ProcessName) {
        if (Contains(data, length, "frida") ||
            Contains(data, length, "frida-server") ||
            Contains(data, length, "gadget") ||
            Contains(data, length, "gdb") ||
            Contains(data, length, "lldb")) {
            return "Frida";
        }
        return nullptr;
    }
    if (kind == ContentKind::Cgroup) {
        if (Contains(data, length, "lxc") ||
            Contains(data, length, "docker") ||
            Contains(data, length, "kubepods") ||
            Contains(data, length, "podman") ||
            Contains(data, length, "haima_cloudplay")) {
            return "CloudPhone";
        }
        return nullptr;
    }
    return nullptr;
}

}  // namespace

bool HasContentTracks() {
    return Active.load(std::memory_order_relaxed) > 0;
}

void TrackContentFd(int fd, const char* type, const char* path, const char* layer) {
    const ContentKind kind = SelectContentKind(path);
    if (fd < 0 || kind == ContentKind::None || type == nullptr) {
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
        std::snprintf(slot->layer, sizeof(slot->layer), "%s", layer == nullptr ? "Native" : layer);
        std::snprintf(slot->path, sizeof(slot->path), "%s", path);
        slot->tailLen = 0;
        slot->operation[0] = '\0';
    }
    pthread_mutex_unlock(&Lock);
}

void ForgetContentFd(int fd) {
    if (!HasContentTracks()) {
        return;
    }
    char type[16] = {};
    char layer[16] = {};
    char path[192] = {};
    char operation[16] = {};
    bool passed = false;
    pthread_mutex_lock(&Lock);
    for (ContentEntry& entry : Entries) {
        if (entry.used && entry.fd == fd) {
            if (entry.operation[0] != '\0') {
                passed = true;
                std::snprintf(type, sizeof(type), "%s", entry.type);
                std::snprintf(layer, sizeof(layer), "%s", entry.layer);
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
        ReportHook(type, layer, "Passed", path, operation);
    }
}

void ScanContentRead(int fd, const char* operation, const void* data, size_t size) {
    if (!HasContentTracks() || data == nullptr || size == 0) {
        return;
    }
    const char* bytes = static_cast<const char*>(data);
    char type[16] = {};
    char layer[16] = {};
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
        const char* matchedType = MatchType(entry.kind, boundary, entry.tailLen + prefix);
        if (matchedType == nullptr) {
            matchedType = MatchType(entry.kind, bytes, size);
        }
        if (matchedType != nullptr) {
            detected = true;
            std::snprintf(type, sizeof(type), "%s", matchedType);
            std::snprintf(layer, sizeof(layer), "%s", entry.layer);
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
        ReportHook(type, layer, "Detected", path, operation);
    }
}

void FinishContentRead(int fd, const char* operation) {
    if (!HasContentTracks()) {
        return;
    }
    char type[16] = {};
    char layer[16] = {};
    char path[192] = {};
    bool passed = false;
    pthread_mutex_lock(&Lock);
    for (ContentEntry& entry : Entries) {
        if (entry.used && entry.fd == fd) {
            passed = true;
            std::snprintf(type, sizeof(type), "%s", entry.type);
            std::snprintf(layer, sizeof(layer), "%s", entry.layer);
            std::snprintf(path, sizeof(path), "%s", entry.path);
            entry.used = false;
            Active.fetch_sub(1, std::memory_order_relaxed);
            break;
        }
    }
    pthread_mutex_unlock(&Lock);
    if (passed) {
        ReportHook(type, layer, "Passed", path, operation);
    }
}
