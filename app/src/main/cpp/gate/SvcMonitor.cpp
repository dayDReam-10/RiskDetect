#include "SvcMonitor.h"
#include "../agent/rules/PathRule.h"
#include "../common/ReportEvent.h"

#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <linux/elf.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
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

bool GetRegisters(pid_t tid, user_pt_regs* registers) {
    iovec view{registers, sizeof(*registers)};
    return ptrace(PTRACE_GETREGSET, tid,
                  reinterpret_cast<void*>(static_cast<uintptr_t>(NT_PRSTATUS)),
                  &view) == 0 && view.iov_len == sizeof(*registers);
}

bool SetRegisters(pid_t tid, const user_pt_regs& registers) {
    iovec view{const_cast<user_pt_regs*>(&registers), sizeof(registers)};
    return ptrace(PTRACE_SETREGSET, tid,
                  reinterpret_cast<void*>(static_cast<uintptr_t>(NT_PRSTATUS)),
                  &view) == 0;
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
    uint32_t instruction = 0;
    std::memcpy(&instruction, static_cast<unsigned char*>(localGetuid) + 4,
                sizeof(instruction));
    if (instruction != 0xD4000001u) {
        return false;
    }
    const uintptr_t targetBase = ModuleBase(pid, info.dli_fname);
    if (targetBase == 0) {
        return false;
    }
    const uintptr_t offset = reinterpret_cast<uintptr_t>(localGetuid) + 4 -
                             reinterpret_cast<uintptr_t>(info.dli_fbase);
    *address = targetBase + offset;
    return true;
}

bool RawSyscall(pid_t pid, uintptr_t svc, long number, uintptr_t a0, uintptr_t a1,
                uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, long* result) {
    user_pt_regs original{};
    if (!GetRegisters(pid, &original)) {
        return false;
    }
    user_pt_regs call = original;
    call.regs[0] = a0;
    call.regs[1] = a1;
    call.regs[2] = a2;
    call.regs[3] = a3;
    call.regs[4] = a4;
    call.regs[5] = a5;
    call.regs[8] = static_cast<uint64_t>(number);
    call.pc = svc;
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
    user_pt_regs after{};
    const bool readOkay = GetRegisters(pid, &after);
    SetRegisters(pid, original);
    if (!readOkay) {
        return false;
    }
    *result = static_cast<long>(after.regs[0]);
    return true;
}

bool RemoteMmap(pid_t pid, uintptr_t svc, size_t size, uintptr_t* address) {
    long result = 0;
    if (!RawSyscall(pid, svc, __NR_mmap, 0, size, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, static_cast<uintptr_t>(-1), 0, &result)) {
        return false;
    }
    if (result < 0) {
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
                        &start, &end, &offset, mapped) < 4) {
            continue;
        }
        if (address < start || address >= end) {
            continue;
        }
        const char* slash = std::strrchr(mapped, '/');
        const char* name = slash == nullptr ? mapped : slash + 1;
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

void EmitSvcEvent(const char* type, pid_t pid, uintptr_t address, const char* path) {
    static std::unordered_map<std::string, unsigned int> counts;
    const std::string location = ResolveLocation(pid, address);
    const std::string key = std::string(type) + "|" + location + "|" + path + "|openat";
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
    reportEvent.operation = "openat";
    char event[1024];
    FormatReportEvent(event, sizeof(event), reportEvent);
    __android_log_print(ANDROID_LOG_INFO, "RiskDetectEvent", "%s", event);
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

void EmitSvcExitEvent(const char* operation, int detail, pid_t pid, uintptr_t address) {
    static std::unordered_map<std::string, unsigned int> counts;
    const std::string location = ResolveLocation(pid, address);
    char label[32];
    std::snprintf(label, sizeof(label), "%s(%d)", operation, detail);
    const std::string key = std::string("Exit|") + location + "|" + label;
    const unsigned int times = ++counts[key];
    ReportEvent reportEvent{};
    reportEvent.type = "Exit";
    reportEvent.layer = "SVC";
    reportEvent.status = "Detected";
    reportEvent.times = times;
    reportEvent.pid = pid;
    reportEvent.tid = pid;
    reportEvent.location = location.c_str();
    reportEvent.path = label;
    reportEvent.operation = operation;
    char event[1024];
    FormatReportEvent(event, sizeof(event), reportEvent);
    __android_log_print(ANDROID_LOG_INFO, "RiskDetectEvent", "%s", event);
}

bool HandleTermination(seccomp_notif& request, seccomp_notif_resp& response) {
    const unsigned int nr = request.data.nr;
    if (nr == __NR_exit || nr == __NR_exit_group) {
        const char* operation = nr == __NR_exit ? "exit" : "exit_group";
        EmitSvcExitEvent(operation, static_cast<int>(request.data.args[0]),
                         request.pid, request.data.instruction_pointer);
        response.val = 0;
        response.error = 0;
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
        response.error = -EPERM;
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
        response.error = -EPERM;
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
                    EmitSvcEvent(type, request.pid, request.data.instruction_pointer, path);
                }
            }
        }
        seccomp_notif_resp response{};
        response.id = request.id;
        if (HandleTermination(request, response)) {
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

bool ReplaceSeccompInstall(pid_t tid, user_pt_regs* registers) {
    SavedFilter& saved = Filters[tid];
    if (saved.captured) {
        return false;
    }
    const long number = static_cast<long>(registers->regs[8]);
    const uintptr_t a0 = registers->regs[0];
    const uintptr_t a1 = registers->regs[1];
    uintptr_t programPointer = 0;
    bool useSeccomp = false;
    unsigned int flags = 0;
    if (number == __NR_prctl && a0 == PR_SET_SECCOMP && a1 == SECCOMP_MODE_FILTER) {
        programPointer = registers->regs[2];
    } else if (number == __NR_seccomp && a0 == SECCOMP_SET_MODE_FILTER) {
        useSeccomp = true;
        flags = static_cast<unsigned int>(a1);
        programPointer = registers->regs[2];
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

    registers->regs[8] = __NR_getpid;
    if (!SetRegisters(tid, *registers)) {
        SvcLog("failed to replace seccomp install pid=%d", tid);
        return false;
    }
    SvcLog("deferred zygote filter pid=%d method=%s insns=%u",
           tid, useSeccomp ? "seccomp" : "prctl",
           static_cast<unsigned int>(program.len));
    return true;
}

bool FinishSeccompInstall(pid_t tid, user_pt_regs* registers) {
    auto found = Filters.find(tid);
    if (found == Filters.end() || !found->second.faking) {
        return false;
    }
    registers->regs[0] = 0;
    registers->regs[8] = static_cast<uint64_t>(found->second.originalNr);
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
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 1),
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
