#include "agent/hooks/SVC/SVC.h"
#include "agent/engine/common/Arch.h"
#include "rules/PathRule.h"
#include "report/Report.h"

#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <linux/elf.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <unordered_map>
#include <string>
#include <vector>

namespace {

#if defined(__aarch64__)
constexpr int SvcMmapNr = __NR_mmap;
constexpr int SvcFstatatNr = __NR_newfstatat;
#else
constexpr int SvcMmapNr = __NR_mmap2;
constexpr int SvcFstatatNr = __NR_fstatat64;
#endif
#if defined(__aarch64__)
constexpr int SvcAccessNr = __NR_faccessat;
#else
constexpr int SvcAccessNr = __NR_access;
#endif
constexpr int SvcSeccompNr = __NR_seccomp;

struct SavedFilter {
    bool captured = false;
    bool faking = false;
    bool restored = false;
    bool useSeccomp = false;
    unsigned int flags = 0;
    long originalNr = 0;
    uint16_t count = 0;
    std::vector<unsigned char> code;
    int memFd = -1;
};

std::unordered_map<pid_t, SavedFilter> Filters;

struct SupervisorState {
    int listenerFd = -1;
    int memFd = -1;
    pid_t targetPid = -1;
    pthread_t thread{};
    bool started = false;
};

SupervisorState Supervisor;

void SvcLog(const char* format, ...) {
    flockfile(stdout);
    std::fputs("[svc] ", stdout);
    va_list args;
    va_start(args, format);
    std::vfprintf(stdout, format, args);
    va_end(args);
    std::fputc('\n', stdout);
    std::fflush(stdout);
    funlockfile(stdout);
}

bool GetRegisters(pid_t tid, NativeRegs* registers) {
    return ReadNativeRegs(tid, registers);
}

bool SetRegisters(pid_t tid, const NativeRegs& registers) {
    return WriteNativeRegs(tid, registers);
}

bool ReadMemory(pid_t pid, uintptr_t address, void* buffer, size_t size) {
    iovec local{buffer, size};
    iovec remote{reinterpret_cast<void*>(address), size};
    const ssize_t count = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (count == static_cast<ssize_t>(size)) {
        return true;
    }
    auto* output = static_cast<unsigned char*>(buffer);
    for (size_t offset = 0; offset < size; offset += sizeof(long)) {
        errno = 0;
        const long word = ptrace(PTRACE_PEEKDATA, pid,
                                 reinterpret_cast<void*>(address + offset), nullptr);
        if (word == -1 && errno != 0) {
            return false;
        }
        const size_t chunk = std::min(size - offset, sizeof(long));
        std::memcpy(output + offset, &word, chunk);
    }
    return true;
}

bool WriteMemory(pid_t pid, uintptr_t address, const void* buffer, size_t size) {
    const auto* input = static_cast<const unsigned char*>(buffer);
    for (size_t offset = 0; offset < size; offset += sizeof(long)) {
        long word = 0;
        const size_t chunk = std::min(size - offset, sizeof(long));
        std::memcpy(&word, input + offset, chunk);
        if (ptrace(PTRACE_POKEDATA, pid,
                   reinterpret_cast<void*>(address + offset),
                   reinterpret_cast<void*>(word)) != 0) {
            return false;
        }
    }
    return true;
}

uintptr_t ModuleBase(pid_t pid, const char* path) {
    char mapsPath[64];
    std::snprintf(mapsPath, sizeof(mapsPath), "/proc/%d/maps", pid);
    FILE* file = std::fopen(mapsPath, "r");
    if (file == nullptr) {
        return 0;
    }
    char line[512];
    uintptr_t base = 0;
    while (std::fgets(line, sizeof(line), file) != nullptr) {
        unsigned long start = 0;
        unsigned long end = 0;
        unsigned long offset = 0;
        char perms[8] = {};
        char mapped[320] = {};
        if (std::sscanf(line, "%lx-%lx %7s %lx %*s %*s %319[^\n]",
                        &start, &end, perms, &offset, mapped) < 4) {
            continue;
        }
        char* name = mapped;
        while (*name == ' ' || *name == '\t') {
            ++name;
        }
        if (std::strcmp(name, path) == 0) {
            const uintptr_t candidate =
                    static_cast<uintptr_t>(start) - static_cast<uintptr_t>(offset);
            if (base == 0 || candidate < base) {
                base = candidate;
            }
        }
    }
    std::fclose(file);
    return base;
}

bool FindSvcGadget(pid_t pid, uintptr_t* address) {
    void* localGetuid = dlsym(RTLD_DEFAULT, "getuid");
    if (localGetuid == nullptr) {
        return false;
    }
    Dl_info info{};
    if (dladdr(localGetuid, &info) == 0 || info.dli_fname == nullptr) {
        return false;
    }
    const uintptr_t targetBase = ModuleBase(pid, info.dli_fname);
    if (targetBase == 0) {
        return false;
    }
#if defined(__aarch64__)
    uint32_t instruction = 0;
    std::memcpy(&instruction, static_cast<unsigned char*>(localGetuid) + 4,
                sizeof(instruction));
    if (instruction != 0xD4000001u) {
        return false;
    }
    const uintptr_t offset = reinterpret_cast<uintptr_t>(localGetuid) + 4 -
                             reinterpret_cast<uintptr_t>(info.dli_fbase);
    *address = targetBase + offset;
#else
    const auto* code = reinterpret_cast<const unsigned char*>(localGetuid);
    size_t offset = 0;
    bool thumb = false;
    bool found = false;
    for (size_t index = 0; index < 32; ++index) {
        uint16_t half = 0;
        std::memcpy(&half, code + index, sizeof(half));
        if (half == 0xDF00u) {
            offset = index;
            thumb = true;
            found = true;
            break;
        }
        if ((index & 3u) == 0) {
            uint32_t word = 0;
            std::memcpy(&word, code + index, sizeof(word));
            if (word == 0xEF000000u) {
                offset = index;
                found = true;
                break;
            }
        }
    }
    if (!found) {
        return false;
    }
    const uintptr_t localAddress = reinterpret_cast<uintptr_t>(localGetuid);
    *address = targetBase + localAddress - reinterpret_cast<uintptr_t>(info.dli_fbase) +
               offset + (thumb ? 1u : 0u);
#endif
    return true;
}

bool RawSyscall(pid_t pid, uintptr_t svc, long number, uintptr_t a0, uintptr_t a1,
                uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, long* result) {
    NativeRegs original{};
    if (!GetRegisters(pid, &original)) {
        return false;
    }
    NativeRegs call = original;
    SetRegArg(call, 0, a0);
    SetRegArg(call, 1, a1);
    SetRegArg(call, 2, a2);
    SetRegArg(call, 3, a3);
    SetRegArg(call, 4, a4);
    SetRegArg(call, 5, a5);
    SetRegSyscall(call, static_cast<uintptr_t>(number));
#if defined(__aarch64__)
    SetRegPc(call, svc);
#else
    const bool thumbGadget = (svc & 1u) != 0;
    SetRegPc(call, svc & ~static_cast<uintptr_t>(1));
    call.ARM_cpsr = (call.ARM_cpsr & ~PSR_T_BIT) | (thumbGadget ? PSR_T_BIT : 0);
#endif
    if (!SetRegisters(pid, call)) {
        return false;
    }
    if (ptrace(PTRACE_SINGLESTEP, pid, nullptr, nullptr) != 0) {
        SetRegisters(pid, original);
        return false;
    }
    int status = 0;
    if (waitpid(pid, &status, __WALL) != pid || !WIFSTOPPED(status)) {
        SetRegisters(pid, original);
        return false;
    }
    NativeRegs after{};
    const bool readOkay = GetRegisters(pid, &after);
    SetRegisters(pid, original);
    if (!readOkay) {
        return false;
    }
    *result = static_cast<long>(RegArg(after, 0));
    return true;
}

bool RemoteMmap(pid_t pid, uintptr_t svc, size_t size, uintptr_t* address) {
    long result = 0;
    if (!RawSyscall(pid, svc, SvcMmapNr, 0, size, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, static_cast<uintptr_t>(-1), 0, &result)) {
        return false;
    }
    if (result < 0 && result > -4096) {
        SvcLog("remote mmap failed: %ld", result);
        return false;
    }
    *address = static_cast<uintptr_t>(result);
    return true;
}

void RemoteMunmap(pid_t pid, uintptr_t svc, uintptr_t address, size_t size) {
    long result = 0;
    RawSyscall(pid, svc, __NR_munmap, address, size, 0, 0, 0, 0, &result);
}

bool InstallSavedFilter(pid_t pid, const SavedFilter& saved) {
    uintptr_t svc = 0;
    if (!FindSvcGadget(pid, &svc)) {
        SvcLog("cannot find libc syscall gadget for pid=%d", pid);
        return false;
    }
    const size_t programSize = saved.code.size();
    const size_t totalSize = programSize + sizeof(sock_fprog) + 16;
    const size_t pageSize = 4096;
    const size_t mappingSize = (totalSize + pageSize - 1) & ~(pageSize - 1);
    uintptr_t remote = 0;
    if (!RemoteMmap(pid, svc, mappingSize, &remote)) {
        return false;
    }
    sock_fprog program{};
    program.len = saved.count;
    program.filter = reinterpret_cast<sock_filter*>(remote);
    const uintptr_t programStruct = remote + ((programSize + 15) & ~static_cast<size_t>(15));
    bool okay = WriteMemory(pid, remote, saved.code.data(), programSize) &&
                WriteMemory(pid, programStruct, &program, sizeof(program));
    long result = -1;
    if (okay) {
        if (saved.useSeccomp) {
            okay = RawSyscall(pid, svc, __NR_seccomp, SECCOMP_SET_MODE_FILTER,
                              saved.flags, programStruct, 0, 0, 0, &result);
        } else {
            okay = RawSyscall(pid, svc, __NR_prctl, PR_SET_SECCOMP,
                              SECCOMP_MODE_FILTER, programStruct, 0, 0, 0, &result);
        }
    }
    RemoteMunmap(pid, svc, remote, mappingSize);
    if (!okay || result != 0) {
        SvcLog("restore original filter pid=%d failed result=%ld errno=%d",
               pid, result, errno);
        return false;
    }
    return true;
}

bool ReadTargetPath(int memFd, pid_t pid, uintptr_t address, char* path, size_t capacity) {
    int fd = memFd;
    int temporary = -1;
    if (pid != Supervisor.targetPid) {
        char memPath[64];
        std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", pid);
        temporary = open(memPath, O_RDONLY | O_CLOEXEC);
        fd = temporary;
    }
    bool okay = false;
    if (fd >= 0) {
        const ssize_t count = pread(fd, path, capacity - 1, static_cast<off_t>(address));
        if (count > 0) {
            path[count] = '\0';
            path[capacity - 1] = '\0';
            okay = true;
        }
    }
    if (!okay) {
        iovec local{path, capacity - 1};
        iovec remote{reinterpret_cast<void*>(address), capacity - 1};
        const ssize_t count = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (count > 0) {
            path[count] = '\0';
            path[capacity - 1] = '\0';
            okay = true;
        }
    }
    if (temporary >= 0) {
        close(temporary);
    }
    return okay;
}

bool WatchPath(const char* path) {
    return Classify(path) != nullptr ||
           std::strstr(path, "/proc/self/maps") != nullptr ||
           std::strstr(path, "/proc/self/status") != nullptr ||
           std::strstr(path, "/proc/self/task/") != nullptr;
}

std::string ResolveLocation(pid_t pid, uintptr_t address) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE* file = std::fopen(path, "r");
    if (file == nullptr) {
        return "unavailable";
    }
    char line[512];
    std::string result = "unavailable";
    while (std::fgets(line, sizeof(line), file) != nullptr) {
        unsigned long start = 0;
        unsigned long end = 0;
        unsigned long offset = 0;
        char mapped[320] = {};
        if (std::sscanf(line, "%lx-%lx %*s %lx %*s %*s %319s",
                        &start, &end, &offset, mapped) < 3) {
            continue;
        }
        if (address < start || address >= end) {
            continue;
        }
        const char* slash = std::strrchr(mapped, '/');
        const char* name = mapped[0] == '\0' ? "[anon]" : slash == nullptr ? mapped : slash + 1;
        const unsigned long moduleOffset =
                static_cast<unsigned long>(address - start) + offset;
        char formatted[128];
        std::snprintf(formatted, sizeof(formatted), "%s+0x%04lX", name, moduleOffset);
        result = formatted;
        break;
    }
    std::fclose(file);
    return result;
}

bool ReadTargetWord(int memFd, pid_t pid, uintptr_t address, uintptr_t* word);
bool IsTargetProcess(pid_t tid);

struct SvcStack {
    char storage[12][96] = {};
    const char* pointers[12] = {};
    size_t count = 0;
};

void AppendSvcFrame(SvcStack& stack, pid_t pid, uintptr_t address) {
    if (address == 0 || stack.count >= 12) {
        return;
    }
    std::snprintf(stack.storage[stack.count], sizeof(stack.storage[stack.count]),
                  "%s", ResolveLocation(pid, address).c_str());
    stack.pointers[stack.count] = stack.storage[stack.count];
    ++stack.count;
}

#if defined(__aarch64__)
bool ReadThreadContext(pid_t tid, uintptr_t* stackPointer, uintptr_t* programCounter) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/syscall", tid);
    FILE* file = std::fopen(path, "r");
    if (file == nullptr) {
        return false;
    }
    char line[512] = {};
    const bool read = std::fgets(line, sizeof(line), file) != nullptr;
    std::fclose(file);
    if (!read) {
        return false;
    }
    char* save = nullptr;
    char* token = strtok_r(line, " \t\r\n", &save);
    unsigned long long values[10] = {};
    int count = 0;
    while (token != nullptr && count < 10) {
        char* end = nullptr;
        const unsigned long long value = std::strtoull(token, &end, 0);
        if (end == token) {
            break;
        }
        values[count++] = value;
        token = strtok_r(nullptr, " \t\r\n", &save);
    }
    if (count < 9) {
        return false;
    }
    *stackPointer = values[7];
    *programCounter = values[8];
    return true;
}

bool ReadCodeRanges(pid_t tid, std::vector<std::pair<uintptr_t, uintptr_t>>& ranges) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/maps", tid);
    FILE* file = std::fopen(path, "r");
    if (file == nullptr) {
        return false;
    }
    char line[512];
    while (std::fgets(line, sizeof(line), file) != nullptr) {
        unsigned long start = 0;
        unsigned long end = 0;
        char permissions[8] = {};
        if (std::sscanf(line, "%lx-%lx %7s", &start, &end, permissions) != 3 ||
            permissions[2] != 'x') {
            continue;
        }
        ranges.emplace_back(static_cast<uintptr_t>(start), static_cast<uintptr_t>(end));
    }
    std::fclose(file);
    return !ranges.empty();
}

bool InCodeRange(uintptr_t address,
                 const std::vector<std::pair<uintptr_t, uintptr_t>>& ranges) {
    for (const auto& range : ranges) {
        if (address >= range.first && address < range.second) {
            return true;
        }
    }
    return false;
}
#endif

void CaptureSvcStack(pid_t tid, uintptr_t instructionPointer, SvcStack& stack) {
#if defined(__aarch64__)
    AppendSvcFrame(stack, tid, instructionPointer);
    uintptr_t stackPointer = 0;
    uintptr_t programCounter = 0;
    if (!ReadThreadContext(tid, &stackPointer, &programCounter)) {
        return;
    }
    if (programCounter != 0 && programCounter != instructionPointer) {
        AppendSvcFrame(stack, tid, programCounter);
    }
    std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
    if (!ReadCodeRanges(tid, ranges)) {
        return;
    }
    uintptr_t framePointer = 0;
    const uintptr_t limit = stackPointer + 0x800;
    for (uintptr_t candidate = stackPointer; candidate < limit; candidate += 8) {
        uintptr_t previous = 0;
        uintptr_t returnAddress = 0;
        if (!ReadTargetWord(Supervisor.memFd, tid, candidate, &previous) ||
            !ReadTargetWord(Supervisor.memFd, tid, candidate + 8, &returnAddress)) {
            break;
        }
        if (!InCodeRange(returnAddress, ranges)) {
            continue;
        }
        if (previous != 0 && (previous <= candidate || (previous & 7) != 0)) {
            continue;
        }
        framePointer = candidate;
        break;
    }
    for (int depth = 0; depth < 11 && framePointer != 0; ++depth) {
        uintptr_t previous = 0;
        uintptr_t returnAddress = 0;
        if (!ReadTargetWord(Supervisor.memFd, tid, framePointer, &previous) ||
            !ReadTargetWord(Supervisor.memFd, tid, framePointer + 8, &returnAddress) ||
            !InCodeRange(returnAddress, ranges)) {
            break;
        }
        AppendSvcFrame(stack, tid, returnAddress);
        if (previous == 0 || previous == framePointer || previous <= framePointer ||
            (previous & 7) != 0) {
            break;
        }
        framePointer = previous;
    }
#else
    AppendSvcFrame(stack, tid, instructionPointer);
#endif
}

// ================= Risk detection: SVC event reporting =================
void EmitSvcEvent(const char* type, pid_t pid, uintptr_t address, const char* path,
                  const char* operation) {
    static std::unordered_map<std::string, unsigned int> counts;
    const std::string location = ResolveLocation(pid, address);
    const std::string key = location;
    const unsigned int times = ++counts[key];
    ReportEvent reportEvent{};
    reportEvent.type = type;
    reportEvent.layer = "SVC";
    reportEvent.status = "Observed";
    reportEvent.times = times;
    reportEvent.pid = pid;
    reportEvent.tid = pid;
    reportEvent.location = location.c_str();
    reportEvent.path = path;
    reportEvent.operation = operation;
    char event[1024];
    SvcStack stack;
    CaptureSvcStack(pid, address, stack);
    reportEvent.stack = stack.pointers;
    reportEvent.stackCount = stack.count;
    FormatReportEvent(event, sizeof(event), reportEvent);
    __android_log_print(ANDROID_LOG_INFO, "RiskDetectEvent", "%s", event);
}

bool ReadTargetWord(int memFd, pid_t pid, uintptr_t address, uintptr_t* word) {
    int fd = memFd;
    int temporary = -1;
    if (pid != Supervisor.targetPid) {
        char memPath[64];
        std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", pid);
        temporary = open(memPath, O_RDONLY | O_CLOEXEC);
        fd = temporary;
    }
    bool okay = false;
    if (fd >= 0) {
        const ssize_t count = pread(fd, word, sizeof(*word), static_cast<off_t>(address));
        okay = count == static_cast<ssize_t>(sizeof(*word));
    }
    if (temporary >= 0) {
        close(temporary);
    }
    return okay;
}

bool IsSuppressedProbe(const char* type) {
    return type != nullptr &&
           (std::strcmp(type, "Root") == 0 ||
            std::strcmp(type, "Frida") == 0 ||
            std::strcmp(type, "Xposed") == 0 ||
            std::strcmp(type, "Substrate") == 0 ||
            std::strcmp(type, "MultiOpen") == 0);
}

// ================= Frida / Root / Risk detection: SVC path and command events =================
bool HandlePathSyscall(seccomp_notif& request, seccomp_notif_resp& response) {
    const unsigned int nr = request.data.nr;
    const char* operation = nullptr;
    uintptr_t pathAddress = 0;
    if (nr == SvcFstatatNr) {
        operation = "newfstatat";
        pathAddress = request.data.args[1];
    } else if (nr == __NR_faccessat) {
        operation = "faccessat";
        pathAddress = request.data.args[1];
    } else if (nr == SvcAccessNr) {
        operation = "access";
        pathAddress = request.data.args[0];
    } else if (nr == __NR_execve) {
        operation = "execve";
        pathAddress = request.data.args[0];
    } else {
        return false;
    }
    char path[512] = {};
    if (!ReadTargetPath(Supervisor.memFd, request.pid, pathAddress, path, sizeof(path))) {
        return false;
    }
    if (nr == __NR_execve) {
        char command[256] = {};
        std::snprintf(command, sizeof(command), "%s", path);
        uintptr_t argv = static_cast<uintptr_t>(request.data.args[1]);
        for (int i = 0; i < 4 && argv != 0; ++i) {
            uintptr_t argument = 0;
            if (!ReadTargetWord(Supervisor.memFd, request.pid,
                                argv + static_cast<uintptr_t>(i) * sizeof(uintptr_t),
                                &argument) || argument == 0) {
                break;
            }
            char argumentText[128] = {};
            if (!ReadTargetPath(Supervisor.memFd, request.pid, argument, argumentText,
                                sizeof(argumentText))) {
                break;
            }
            const size_t used = std::strlen(command);
            if (used + 2 >= sizeof(command)) {
                break;
            }
            std::snprintf(command + used, sizeof(command) - used, " %s", argumentText);
        }
        const char* type = ClassifyCommand(command);
        if (type != nullptr) {
            EmitSvcEvent(type, request.pid, request.data.instruction_pointer,
                         command, operation);
        }
        return false;
    }
    if (WatchPath(path)) {
        const char* type = Classify(path);
        if (type != nullptr &&
            (std::strcmp(type, "Frida") != 0 || nr == SvcAccessNr ||
             nr == __NR_faccessat)) {
            EmitSvcEvent(type, request.pid, request.data.instruction_pointer,
                         path, operation);
            if ((nr == SvcAccessNr || nr == __NR_faccessat) &&
                IsSuppressedProbe(type)) {
                response.error = -ENOENT;
                return true;
            }
        }
    }
    return false;
}

bool HandleSeccompInstall(seccomp_notif& request, seccomp_notif_resp& response) {
    if (!IsTargetProcess(request.pid) ||
        request.data.args[0] != SECCOMP_SET_MODE_FILTER) {
        return false;
    }
    EmitSvcEvent("Seccomp", request.pid, request.data.instruction_pointer,
                 "seccomp-filter", "seccomp");
    response.error = 0;
    SvcLog("seccomp install suppressed pid=%d", request.pid);
    return true;
}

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

void HandleConnect(seccomp_notif& request) {
    // Read the target sockaddr and match multi-open handshake ports.
    if (!IsTargetProcess(request.pid)) {
        return;
    }
    char addressData[128] = {};
    if (!ReadTargetPath(Supervisor.memFd, request.pid, request.data.args[1],
                        addressData, sizeof(addressData))) {
        return;
    }
    const auto* address = reinterpret_cast<const sockaddr*>(addressData);
    int port = -1;
    if (address->sa_family == AF_INET) {
        port = ntohs(reinterpret_cast<const sockaddr_in*>(address)->sin_port);
    } else if (address->sa_family == AF_INET6) {
        port = ntohs(reinterpret_cast<const sockaddr_in6*>(address)->sin6_port);
    }
    const char* type = ClassifyPort(port);
    if (type == nullptr) {
        return;
    }
    char label[32];
    std::snprintf(label, sizeof(label), "port:%d", port);
    EmitSvcEvent(type, request.pid, request.data.instruction_pointer, label, "connect");
}

void HandleDirectoryRead(seccomp_notif& request) {
    // Resolve the directory fd before the target closes or reuses it.
    if (!IsTargetProcess(request.pid)) {
        return;
    }
    char procFd[64];
    std::snprintf(procFd, sizeof(procFd), "/proc/%d/fd/%d", request.pid,
                  static_cast<int>(request.data.args[0]));
    char path[512] = {};
    const ssize_t length = readlink(procFd, path, sizeof(path) - 1);
    if (length <= 0) {
        return;
    }
    path[length] = '\0';
    if (std::strstr(path, "/data/local/tmp") == nullptr &&
        std::strstr(path, "frida") == nullptr) {
        return;
    }
    EmitSvcEvent("Frida", request.pid, request.data.instruction_pointer,
                 path, "getdents64");
}

// ================= Frida / Root detection: SVC file descriptor events =================
void HandleReadlink(seccomp_notif& request) {
    // Only inspect fd links; linker and libc discovery calls are ambient noise.
    if (!IsTargetProcess(request.pid)) {
        return;
    }
    char path[512] = {};
    if (!ReadTargetPath(Supervisor.memFd, request.pid, request.data.args[1],
                        path, sizeof(path)) ||
        std::strstr(path, "/proc/self/fd/") == nullptr) {
        return;
    }
    const std::string location = ResolveLocation(request.pid,
                                                 request.data.instruction_pointer);
    if (location.find("linker") != std::string::npos ||
        location.find("libc.so") != std::string::npos ||
        location.find("libart.so") != std::string::npos ||
        location.find("[anon]") != std::string::npos) {
        return;
    }
    const char* type = Classify(path);
    if (type != nullptr) {
        EmitSvcEvent(type, request.pid, request.data.instruction_pointer,
                     path, "readlinkat");
    }
}

// ================= Risk detection: SVC termination events =================
void EmitSvcExitEvent(const char* operation, int detail, pid_t pid, uintptr_t address) {
    static std::unordered_map<std::string, unsigned int> counts;
    const std::string location = ResolveLocation(pid, address);
    char label[32];
    std::snprintf(label, sizeof(label), "%s(%d)", operation, detail);
    const std::string key = location;
    const unsigned int times = ++counts[key];
    ReportEvent reportEvent{};
    reportEvent.type = "Exit";
    reportEvent.layer = "SVC";
    reportEvent.status = "Observed";
    reportEvent.times = times;
    reportEvent.pid = pid;
    reportEvent.tid = pid;
    reportEvent.location = location.c_str();
    reportEvent.path = label;
    reportEvent.operation = operation;
    char event[1024];
    SvcStack stack;
    CaptureSvcStack(pid, address, stack);
    reportEvent.stack = stack.pointers;
    reportEvent.stackCount = stack.count;
    FormatReportEvent(event, sizeof(event), reportEvent);
    __android_log_print(ANDROID_LOG_INFO, "RiskDetectEvent", "%s", event);
}

bool IsTargetProcess(pid_t tid) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/status", tid);
    FILE* file = std::fopen(path, "r");
    if (file == nullptr) {
        return false;
    }
    char line[256];
    int tgid = -1;
    while (std::fgets(line, sizeof(line), file) != nullptr) {
        if (std::sscanf(line, "Tgid:\t%d", &tgid) == 1) {
            break;
        }
    }
    std::fclose(file);
    return tgid == Supervisor.targetPid;
}

bool HandleTermination(seccomp_notif& request, seccomp_notif_resp& response) {
    const unsigned int nr = request.data.nr;
    if (!IsTargetProcess(request.pid)) {
        return false;
    }
    if (nr == __NR_exit) {
        return false;
    }
    if (nr == __NR_exit_group) {
        const char* operation = nr == __NR_exit ? "exit" : "exit_group";
        EmitSvcExitEvent(operation, static_cast<int>(request.data.args[0]),
                         request.pid, request.data.instruction_pointer);
        // Let the target actually die; interception is observation only.
        response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return true;
    }
    if (nr == __NR_kill || nr == __NR_tkill || nr == __NR_tgkill) {
        const int signal = static_cast<int>(nr == __NR_kill ? request.data.args[1]
                                                            : nr == __NR_tkill ? request.data.args[1]
                                                                               : request.data.args[2]);
        if (!IsFatalSignal(signal)) {
            return false;
        }
        const char* operation = nr == __NR_kill ? "kill"
                                : nr == __NR_tkill ? "tkill" : "tgkill";
        EmitSvcExitEvent(operation, signal, request.pid,
                         request.data.instruction_pointer);
        response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return true;
    }
    if (nr == __NR_rt_sigqueueinfo || nr == __NR_rt_tgsigqueueinfo) {
        const int signal = static_cast<int>(nr == __NR_rt_sigqueueinfo
                ? request.data.args[1] : request.data.args[2]);
        if (!IsFatalSignal(signal)) {
            return false;
        }
        const char* operation = nr == __NR_rt_sigqueueinfo
                ? "rt_sigqueueinfo" : "rt_tgsigqueueinfo";
        EmitSvcExitEvent(operation, signal, request.pid,
                         request.data.instruction_pointer);
        response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return true;
    }
    return false;
}

void* SupervisorMain(void*) {
    unsigned int notifications = 0;
    unsigned int watched = 0;
    while (true) {
        pollfd pollFd{Supervisor.listenerFd, POLLIN, 0};
        const int ready = poll(&pollFd, 1, 500);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (ready == 0) {
            if (kill(Supervisor.targetPid, 0) != 0 && errno == ESRCH) {
                break;
            }
            continue;
        }
        if ((pollFd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
            break;
        }
        if ((pollFd.revents & POLLIN) == 0) {
            continue;
        }

        seccomp_notif request{};
        if (ioctl(Supervisor.listenerFd, SECCOMP_IOCTL_NOTIF_RECV, &request) != 0) {
            if (errno == EINTR || errno == ENOENT) {
                continue;
            }
            break;
        }
        ++notifications;
        if (request.data.nr == __NR_openat) {
            char path[512] = {};
            const bool read = ReadTargetPath(Supervisor.memFd, request.pid,
                                             request.data.args[1], path, sizeof(path));
            if (notifications <= 8) {
                SvcLog("openat pid=%d ptr=0x%llx read=%s errno=%d path=%s",
                       request.pid,
                       static_cast<unsigned long long>(request.data.args[1]),
                       read ? "yes" : "no", errno, read ? path : "(none)");
            }
            if (read && WatchPath(path)) {
                ++watched;
                SvcLog("openat pid=%d path=%s action=CONTINUE",
                       request.pid, path);
                const char* type = Classify(path);
                if (type != nullptr) {
                    EmitSvcEvent(type, request.pid, request.data.instruction_pointer,
                                 path, "openat");
                }
            }
        }
        seccomp_notif_resp response{};
        response.id = request.id;
        if (request.data.nr != __NR_openat) {
            if (HandlePathSyscall(request, response)) {
                if (ioctl(Supervisor.listenerFd, SECCOMP_IOCTL_NOTIF_SEND, &response) != 0 &&
                    errno != ENOENT) {
                    SvcLog("NOTIF_SEND failed: %s", std::strerror(errno));
                    break;
                }
                continue;
            }
        }
        if (request.data.nr == __NR_connect) {
            HandleConnect(request);
        }
        if (request.data.nr == __NR_getdents64) {
            HandleDirectoryRead(request);
        }
        if (request.data.nr == __NR_readlinkat) {
            HandleReadlink(request);
        }
        if (request.data.nr == __NR_sigaltstack && IsTargetProcess(request.pid)) {
            EmitSvcEvent("AntiDebug", request.pid, request.data.instruction_pointer,
                         "sigaltstack", "sigaltstack");
        }
        if (request.data.nr == __NR_ptrace && IsTargetProcess(request.pid)) {
            EmitSvcEvent("AntiDebug", request.pid, request.data.instruction_pointer,
                         "ptrace", "ptrace");
        }
        if (HandleTermination(request, response) || HandleSeccompInstall(request, response)) {
            if (ioctl(Supervisor.listenerFd, SECCOMP_IOCTL_NOTIF_SEND, &response) != 0 &&
                errno != ENOENT) {
                SvcLog("NOTIF_SEND failed: %s", std::strerror(errno));
                break;
            }
            continue;
        }
        response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        if (ioctl(Supervisor.listenerFd, SECCOMP_IOCTL_NOTIF_SEND, &response) != 0 &&
            errno != ENOENT) {
            SvcLog("NOTIF_SEND failed: %s", std::strerror(errno));
            break;
        }
    }
    SvcLog("supervisor stopped notifications=%u watched=%u", notifications, watched);
    return nullptr;
}

}  // namespace

bool ReplaceSeccompInstall(pid_t tid, NativeRegs* registers) {
    SavedFilter& saved = Filters[tid];
    if (saved.captured) {
        return false;
    }
    const long number = static_cast<long>(RegSyscall(*registers));
    const uintptr_t a0 = RegArg(*registers, 0);
    const uintptr_t a1 = RegArg(*registers, 1);
    uintptr_t programPointer = 0;
    bool useSeccomp = false;
    unsigned int flags = 0;
    if (number == __NR_prctl && a0 == PR_SET_SECCOMP && a1 == SECCOMP_MODE_FILTER) {
        programPointer = RegArg(*registers, 2);
    } else if (number == __NR_seccomp && a0 == SECCOMP_SET_MODE_FILTER) {
        useSeccomp = true;
        flags = static_cast<unsigned int>(a1);
        programPointer = RegArg(*registers, 2);
    } else {
        return false;
    }

    sock_fprog program{};
    if (programPointer == 0 ||
        !ReadMemory(tid, programPointer, &program, sizeof(program)) ||
        program.len == 0 || program.len > 8192 || program.filter == nullptr) {
        SvcLog("invalid zygote filter pid=%d pointer=0x%lx", tid,
               static_cast<unsigned long>(programPointer));
        return false;
    }
    const size_t bytes = static_cast<size_t>(program.len) * sizeof(sock_filter);
    saved.code.resize(bytes);
    if (!ReadMemory(tid, reinterpret_cast<uintptr_t>(program.filter),
                    saved.code.data(), bytes)) {
        SvcLog("cannot copy zygote filter pid=%d len=%u", tid,
               static_cast<unsigned int>(program.len));
        return false;
    }
    saved.captured = true;
    saved.faking = true;
    saved.useSeccomp = useSeccomp;
    saved.flags = flags;
    saved.originalNr = number;
    saved.count = program.len;
    char memPath[64];
    std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", tid);
    saved.memFd = open(memPath, O_RDONLY | O_CLOEXEC);

    SetRegSyscall(*registers, __NR_getpid);
    if (!SetRegisters(tid, *registers)) {
        SvcLog("failed to replace seccomp install pid=%d", tid);
        return false;
    }
    SvcLog("deferred zygote filter pid=%d method=%s insns=%u",
           tid, useSeccomp ? "seccomp" : "prctl",
           static_cast<unsigned int>(program.len));
    return true;
}

bool FinishSeccompInstall(pid_t tid, NativeRegs* registers) {
    auto found = Filters.find(tid);
    if (found == Filters.end() || !found->second.faking) {
        return false;
    }
    SetRegArg(*registers, 0, 0);
    SetRegSyscall(*registers, static_cast<uintptr_t>(found->second.originalNr));
    if (!SetRegisters(tid, *registers)) {
        SvcLog("failed to fake seccomp return pid=%d", tid);
    }
    found->second.faking = false;
    return true;
}

bool EnsureNoNewPrivs(pid_t pid) {
    uintptr_t svc = 0;
    if (!FindSvcGadget(pid, &svc)) {
        SvcLog("cannot find libc syscall gadget for nnp pid=%d", pid);
        return false;
    }
    long result = -1;
    if (!RawSyscall(pid, svc, __NR_prctl, PR_SET_NO_NEW_PRIVS, 1,
                    0, 0, 0, 0, &result) || result != 0) {
        SvcLog("PR_SET_NO_NEW_PRIVS failed pid=%d result=%ld errno=%d",
               pid, result, errno);
        return false;
    }
    return true;
}

bool RestoreOriginalFilter(pid_t tid) {
    auto found = Filters.find(tid);
    if (found == Filters.end() || !found->second.captured || found->second.restored) {
        return true;
    }
    if (!EnsureNoNewPrivs(tid)) {
        SvcLog("cannot prepare non-target child for filter restore pid=%d", tid);
        return false;
    }
    if (!InstallSavedFilter(tid, found->second)) {
        return false;
    }
    found->second.restored = true;
    SvcLog("restored zygote filter pid=%d", tid);
    return true;
}

bool StartTargetMonitor(pid_t targetPid) {
    auto found = Filters.find(targetPid);
    if (found == Filters.end() || !found->second.captured || found->second.restored) {
        SvcLog("no saved zygote filter for target pid=%d", targetPid);
        return false;
    }
    SavedFilter& saved = found->second;
    uintptr_t svc = 0;
    if (!FindSvcGadget(targetPid, &svc)) {
        SvcLog("cannot find libc syscall gadget for target=%d", targetPid);
        return false;
    }
    sock_filter filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SvcSeccompNr, 0, 5),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                     offsetof(seccomp_data, instruction_pointer)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                     offsetof(seccomp_data, instruction_pointer) + 4),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SvcFstatatNr, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_faccessat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SvcAccessNr, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SvcSeccompNr, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_connect, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getdents64, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_readlinkat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sigaltstack, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit_group, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kill, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_tkill, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_tgkill, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigqueueinfo, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_tgsigqueueinfo, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    const uintptr_t gadgetPc = svc & ~static_cast<uintptr_t>(1);
    filter[3].k = static_cast<uint32_t>(gadgetPc);
    filter[5].k = static_cast<uint32_t>(static_cast<uint64_t>(gadgetPc) >> 32);
    sock_fprog program{};
    program.len = sizeof(filter) / sizeof(filter[0]);
    program.filter = filter;
    const size_t programSize = sizeof(filter);
    const size_t totalSize = programSize + sizeof(sock_fprog) + 16;
    const size_t mappingSize = (totalSize + 4095) & ~static_cast<size_t>(4095);
    uintptr_t remote = 0;
    if (!RemoteMmap(targetPid, svc, mappingSize, &remote)) {
        return false;
    }
    sock_fprog remoteProgram{};
    remoteProgram.len = program.len;
    remoteProgram.filter = reinterpret_cast<sock_filter*>(remote);
    const uintptr_t programStruct = remote + ((programSize + 15) & ~static_cast<size_t>(15));
    bool okay = WriteMemory(targetPid, remote, filter, programSize) &&
                WriteMemory(targetPid, programStruct, &remoteProgram, sizeof(remoteProgram));
    long listener = -1;
    long noNewPrivs = -1;
    if (okay) {
        okay = RawSyscall(targetPid, svc, __NR_prctl, PR_SET_NO_NEW_PRIVS, 1,
                          0, 0, 0, 0, &noNewPrivs) && noNewPrivs == 0;
    }
    if (okay) {
        okay = RawSyscall(targetPid, svc, __NR_seccomp, SECCOMP_SET_MODE_FILTER,
                          SECCOMP_FILTER_FLAG_NEW_LISTENER, programStruct,
                          0, 0, 0, &listener);
    }
    if (!okay || listener < 0) {
        SvcLog("seccomp NEW_LISTENER failed nnp=%ld result=%ld",
               noNewPrivs, listener);
        RemoteMunmap(targetPid, svc, remote, mappingSize);
        return false;
    }

    const int pidfd = static_cast<int>(syscall(__NR_pidfd_open, targetPid, 0));
    const int supervisorFd = pidfd >= 0
            ? static_cast<int>(syscall(__NR_pidfd_getfd, pidfd, static_cast<int>(listener), 0))
            : -1;
    if (pidfd >= 0) {
        close(pidfd);
    }
    RemoteMunmap(targetPid, svc, remote, mappingSize);
    if (supervisorFd < 0) {
        SvcLog("pidfd_getfd failed: %s", std::strerror(errno));
        return false;
    }
    if (saved.memFd < 0) {
        char memPath[64];
        std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", targetPid);
        saved.memFd = open(memPath, O_RDONLY | O_CLOEXEC);
    }
    if (saved.memFd < 0) {
        SvcLog("cannot open target memory: %s", std::strerror(errno));
        close(supervisorFd);
        return false;
    }
    if (!RestoreOriginalFilter(targetPid)) {
        close(supervisorFd);
        return false;
    }

    Supervisor.listenerFd = supervisorFd;
    Supervisor.memFd = saved.memFd;
    Supervisor.targetPid = targetPid;
    if (pthread_create(&Supervisor.thread, nullptr, SupervisorMain, nullptr) != 0) {
        SvcLog("cannot start supervisor thread");
        close(supervisorFd);
        return false;
    }
    Supervisor.started = true;
    // The supervisor owns its duplicate listener now. Only at this point is it
    // safe to close the listener fd that lives in the target process.
    long closeResult = -1;
    RawSyscall(targetPid, svc, __NR_close, static_cast<uintptr_t>(listener),
               0, 0, 0, 0, 0, &closeResult);
    if (closeResult != 0) {
        SvcLog("close target listener fd failed pid=%d result=%ld",
               targetPid, closeResult);
    }
    SvcLog("target monitor started pid=%d listener_fd=%d", targetPid, supervisorFd);
    return true;
}

void WaitForMonitor() {
    if (Supervisor.started) {
        pthread_join(Supervisor.thread, nullptr);
        Supervisor.started = false;
        if (Supervisor.listenerFd >= 0) {
            close(Supervisor.listenerFd);
            Supervisor.listenerFd = -1;
        }
    }
}
