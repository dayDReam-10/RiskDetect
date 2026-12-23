#include "agent/hooks/SVC/SVC.h"
#include "injector/remote_inject.h"
#include "agent/engine/common/Arch.h"

#include <asm/ptrace.h>
#include <dirent.h>
#include <elf.h>
#include <linux/elf.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace riskdetect {

enum class GateResult : int {
    TargetFound = 0,
    InvalidArgument = 2,
    ZygoteNotFound = 3,
    PtraceFailed = 4,
    WaitFailed = 5,
    Timeout = 6,
    CleanupFailed = 7,
    InjectFailed = 8,
};

const char* ToString(GateResult result);
GateResult RunGate(uid_t targetUid, const std::string& processName,
                   const std::string& libraryPath, int timeoutMs, bool useSvc);

namespace {

using Clock = std::chrono::steady_clock;

#if defined(__aarch64__)
constexpr const char* ZygoteName = "zygote64";
#else
constexpr const char* ZygoteName = "zygote";
#endif

// Per-child state for syscall tracing. A zygote child starts in ptrace-stop;
// awaitingInitialStop tells the event loop that its first stop still needs
// PTRACE_SETOPTIONS before regular PTRACE_SYSCALL tracing can begin.
struct ChildState {
    bool awaitingInitialStop = true;
    bool inSyscall = false;           // toggles between syscall-entry and exit stops
    bool uidMatched = false;          // avoids printing the uid match more than once
    bool nameMismatchLogged = false;  // avoids repeating a non-target name report
    bool selinuxDone = false;         // PR_SET_NAME exit: setcontext has completed
    long lastSyscall = -1;            // syscall number captured at the entry stop
    bool checkNameOnExit = false;     // this syscall is prctl(PR_SET_NAME)
};

// SIGALRM interrupts the blocking waitpid at the overall gate deadline.
volatile sig_atomic_t AlarmFired = 0;
Clock::time_point StartTime;

// Async-signal-safe: only sets a flag. All logging happens in normal context.
void OnAlarm(int) {
    AlarmFired = 1;
}

// Timestamped, line-buffered log. stdout is also the protocol used by a future UI
// helper to wait for the "ARMED" line before launching the selected package.
void Log(const char* format, ...) {
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            Clock::now() - StartTime).count();
    std::fprintf(stdout, "[gate +%lldms] ", static_cast<long long>(elapsed));
    va_list args;
    va_start(args, format);
    std::vfprintf(stdout, format, args);
    va_end(args);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

// Only positive decimal /proc entries are PIDs; names such as "sys" are skipped.
bool IsNumber(const char* name) {
    if (name == nullptr || *name == '\0') {
        return false;
    }
    for (const char* p = name; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return false;
        }
    }
    return true;
}

// Reads a short proc/sysfs text file. NUL padding in cmdline is harmless because
// assigning the buffer to std::string stops at the first NUL byte.
bool ReadText(const char* path, std::string* output) {
    FILE* file = std::fopen(path, "r");
    if (file == nullptr) {
        return false;
    }
    char buffer[256];
    size_t count = std::fread(buffer, 1, sizeof(buffer) - 1, file);
    std::fclose(file);
    buffer[count] = '\0';
    while (count > 0 && (buffer[count - 1] == '\n' || buffer[count - 1] == '\r')) {
        buffer[--count] = '\0';
    }
    *output = buffer;
    return true;
}

// Thread name updated by prctl(PR_SET_NAME). Before specialization it is "main";
// after the gate's target syscall it should be the target process name.
std::string ReadComm(pid_t pid) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    std::string value;
    return ReadText(path, &value) ? value : std::string();
}

// Original argv[0]. ART may rename the zygote's main thread to "main", while
// cmdline still says "zygote64", so this is the reliable way to find zygote64.
std::string ReadCmdlineName(pid_t pid) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    std::string value;
    return ReadText(path, &value) ? value : std::string();
}

// SELinux context of the process, logged as evidence of the domain transition.
std::string ReadContext(pid_t pid) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/attr/current", pid);
    std::string value;
    return ReadText(path, &value) ? value : std::string("unavailable");
}

// Reads the effective UID, seccomp mode and parent PID from /proc/<pid>/status.
// Any output pointer may be null when that field is not needed.
bool ReadStatus(pid_t pid, uid_t* uid, int* seccomp, int* ppid) {
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE* file = std::fopen(path, "r");
    if (file == nullptr) {
        return false;
    }

    bool haveUid = false;
    char line[256];
    while (std::fgets(line, sizeof(line), file) != nullptr) {
        unsigned int realUid = 0;
        unsigned int effectiveUid = 0;
        if (std::sscanf(line, "Uid:\t%u\t%u", &realUid, &effectiveUid) == 2) {
            if (uid != nullptr) {
                *uid = static_cast<uid_t>(effectiveUid);
            }
            haveUid = true;
        } else if (seccomp != nullptr && std::sscanf(line, "Seccomp:\t%d", seccomp) == 1) {
        } else if (ppid != nullptr && std::sscanf(line, "PPid:\t%d", ppid) == 1) {
        }
    }
    std::fclose(file);
    return haveUid;
}

// Mirrors Zygote's SetThreadName: names of 15+ characters containing '.' keep
// their last 15 bytes, unless the name also contains '@'. Linux comm is 15 bytes.
std::string ExpectedComm(const std::string& name) {
    const bool hasAt = name.find('@') != std::string::npos;
    const bool hasDot = name.find('.') != std::string::npos;
    if (name.size() >= 15 && !hasAt && hasDot) {
        return name.substr(name.size() - 15);
    }
    return name.substr(0, std::min<size_t>(15, name.size()));
}

// Finds the main zygote64 process. The real zygote is normally a direct child of
// init (PPid 1); prefer that candidate and fall back to the lowest matching PID.
pid_t FindZygote() {
    DIR* directory = opendir("/proc");
    if (directory == nullptr) {
        return -1;
    }
    pid_t first = -1;
    pid_t fromInit = -1;
    while (dirent* entry = readdir(directory)) {
        if (!IsNumber(entry->d_name)) {
            continue;
        }
        const pid_t pid = static_cast<pid_t>(std::strtol(entry->d_name, nullptr, 10));
        // ART renames the zygote's main thread, so comm may be "main".
        // The original argv[0] in /proc/<pid>/cmdline remains "zygote64".
        if (ReadCmdlineName(pid) != ZygoteName && ReadComm(pid) != ZygoteName) {
            continue;
        }
        if (first == -1 || pid < first) {
            first = pid;
        }
        int ppid = -1;
        ReadStatus(pid, nullptr, nullptr, &ppid);
        if (ppid == 1 && (fromInit == -1 || pid < fromInit)) {
            fromInit = pid;
        }
    }
    closedir(directory);
    return fromInit != -1 ? fromInit : first;
}

// ptrace encodes a stop event in the upper 16 bits of waitpid's status.
bool IsForkEvent(int status) {
    return WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP &&
           status >> 16 == PTRACE_EVENT_FORK;
}

// Resumes a tracee. For PTRACE_SYSCALL, signalNumber is forwarded to the tracee;
// zero simply continues after the stop that the tracer has just inspected.
long Continue(pid_t tid, int signalNumber, bool syscallStop) {
    return ptrace(syscallStop ? PTRACE_SYSCALL : PTRACE_CONT, tid, nullptr,
                  reinterpret_cast<void*>(static_cast<uintptr_t>(signalNumber)));
}

// Disarms the SIGALRM budget and clears a possibly pending timeout flag.
void CancelTimer() {
    itimerval timer{};
    setitimer(ITIMER_REAL, &timer, nullptr);
    AlarmFired = 0;
}

// The handler has no SA_RESTART flag, so waitpid returns EINTR at the deadline.
bool StartTimer(int timeoutMs) {
    struct sigaction action{};
    action.sa_handler = OnAlarm;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    if (sigaction(SIGALRM, &action, nullptr) != 0) {
        return false;
    }
    itimerval timer{};
    timer.it_value.tv_sec = timeoutMs / 1000;
    timer.it_value.tv_usec = (timeoutMs % 1000) * 1000;
    return setitimer(ITIMER_REAL, &timer, nullptr) == 0;
}

enum class StopOutcome {
    Stopped,
    Exited,
    Timeout,
    Error,
};

// Makes sure tid is stopped so it can be detached or inspected. A tid that is
// already sitting on a queued ptrace event is accepted without another interrupt.
// Used only during rollback/cleanup; normal event collection uses blocking waitpid.
StopOutcome StopTracee(pid_t tid, int* status, int timeoutMs = 300) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
    bool interrupted = false;
    while (true) {
        int currentStatus = 0;
        const pid_t result = waitpid(tid, &currentStatus, __WALL | WNOHANG);
        if (result == tid) {
            *status = currentStatus;
            if (WIFSTOPPED(currentStatus)) {
                return StopOutcome::Stopped;
            }
            if (WIFEXITED(currentStatus) || WIFSIGNALED(currentStatus)) {
                return StopOutcome::Exited;
            }
            continue;
        }
        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ECHILD) {
                return StopOutcome::Exited;
            }
            return StopOutcome::Error;
        }

        if (!interrupted) {
            if (ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr) != 0) {
                if (errno == ESRCH) {
                    return StopOutcome::Exited;
                }
                return StopOutcome::Error;
            }
            interrupted = true;
        }
        if (Clock::now() >= deadline) {
            return StopOutcome::Timeout;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
// Stops a running tracee (or consumes its queued stop) and detaches it without
// injecting any signal. clearOptions is used for zygote so TRACEFORK is removed
// before it resumes and starts forking untraced children again.
bool DetachTracee(pid_t tid, bool clearOptions) {
    int status = 0;
    const StopOutcome outcome = StopTracee(tid, &status);
    if (outcome == StopOutcome::Exited) {
        return true;
    }
    if (outcome != StopOutcome::Stopped) {
        Log("detach pid=%d failed to stop tracee: %s", tid, std::strerror(errno));
        return false;
    }
    if (clearOptions) {
        if (ptrace(PTRACE_SETOPTIONS, tid, nullptr, nullptr) != 0) {
            Log("detach pid=%d could not clear ptrace options: %s", tid, std::strerror(errno));
        }
    }
    if (ptrace(PTRACE_DETACH, tid, nullptr, nullptr) != 0) {
        if (errno == ESRCH) {
            return true;
        }
        Log("detach pid=%d failed: %s", tid, std::strerror(errno));
        return false;
    }
    return true;
}

// Releases zygote and every child except keepPid. New fork events that were
// already queued are recovered before removing TRACEFORK from zygote. Children
// still waiting on their initial fork stop are detached directly.
bool CleanupGate(pid_t zygotePid, std::unordered_map<pid_t, ChildState>* children,
                 pid_t keepPid, bool useSvc) {
    bool okay = true;
    if (zygotePid > 0) {
        int status = 0;
        const StopOutcome outcome = StopTracee(zygotePid, &status);
        if (outcome == StopOutcome::Stopped) {
            if (IsForkEvent(status)) {
                unsigned long childPid = 0;
                if (ptrace(PTRACE_GETEVENTMSG, zygotePid, nullptr, &childPid) == 0 && childPid > 0) {
                    const pid_t child = static_cast<pid_t>(childPid);
                    children->try_emplace(child);
                    Log("fork pid=%d (recovered during cleanup)", child);
                }
            }
            if (ptrace(PTRACE_SETOPTIONS, zygotePid, nullptr, nullptr) != 0) {
                Log("zygote pid=%d could not clear ptrace options: %s", zygotePid,
                    std::strerror(errno));
                okay = false;
            }
            if (ptrace(PTRACE_DETACH, zygotePid, nullptr, nullptr) != 0 && errno != ESRCH) {
                Log("zygote pid=%d detach failed: %s", zygotePid, std::strerror(errno));
                okay = false;
            } else {
                Log("zygote pid=%d detached", zygotePid);
            }
        } else if (outcome == StopOutcome::Timeout || outcome == StopOutcome::Error) {
            Log("zygote pid=%d cleanup stop failed: %s", zygotePid, std::strerror(errno));
            okay = false;
        }
    }

    for (auto& item : *children) {
        const pid_t tid = item.first;
        if (tid == keepPid) {
            continue;
        }
        if (useSvc && !item.second.selinuxDone) {
            Log("pid=%d killed: SELinux transition not complete", tid);
            kill(tid, SIGKILL);
            okay = false;
            continue;
        }
        if (!RestoreOriginalFilter(tid)) {
            Log("pid=%d failed to restore deferred seccomp filter", tid);
            kill(tid, SIGKILL);
            okay = false;
            continue;
        }
        if (item.second.awaitingInitialStop) {
            // The kernel has already placed a freshly forked child in ptrace-stop.
            int status = 0;
            const pid_t result = waitpid(tid, &status, __WALL | WNOHANG);
            if (result == tid && !WIFSTOPPED(status)) {
                continue;
            }
            if (ptrace(PTRACE_DETACH, tid, nullptr, nullptr) != 0 && errno != ESRCH) {
                if (!DetachTracee(tid, false)) {
                    okay = false;
                }
            }
        } else if (!DetachTracee(tid, false)) {
            okay = false;
        }
    }
    return okay;
}

}  // namespace

// Maps the gate's result to a stable name for logs and CLI output.
const char* ToString(GateResult result) {
    switch (result) {
        case GateResult::TargetFound:
            return "TARGET_FOUND";
        case GateResult::InvalidArgument:
            return "INVALID_ARGUMENT";
        case GateResult::ZygoteNotFound:
            return "ZYGOTE_NOT_FOUND";
        case GateResult::PtraceFailed:
            return "PTRACE_FAILED";
        case GateResult::WaitFailed:
            return "WAIT_FAILED";
        case GateResult::Timeout:
            return "TIMEOUT";
        case GateResult::CleanupFailed:
            return "CLEANUP_FAILED";
        case GateResult::InjectFailed:
            return "INJECT_FAILED";
    }
    return "UNKNOWN";
}

GateResult RunGate(uid_t targetUid, const std::string& processName,
                   const std::string& libraryPath, int timeoutMs, bool useSvc) {
    StartTime = Clock::now();
    if (processName.empty() || libraryPath.empty() || libraryPath[0] != '/' || timeoutMs <= 0) {
        return GateResult::InvalidArgument;
    }

    // The name compared after PR_SET_NAME is what Zygote will put in Linux comm.
    const std::string expectedComm = ExpectedComm(processName);
    const pid_t zygotePid = FindZygote();
    if (zygotePid <= 0) {
        Log("%s not found", ZygoteName);
        return GateResult::ZygoteNotFound;
    }
    Log("%s pid=%d", ZygoteName, zygotePid);

    // SEIZE does not stop zygote. Passing the option bitmap here arms fork-event
    // reporting on the running tracee; SETOPTIONS would require a ptrace stop.
    const unsigned long options = PTRACE_O_TRACEFORK;
    // PTRACE_SEIZE takes the initial option bitmap as its data argument.
    if (ptrace(PTRACE_SEIZE, zygotePid, nullptr,
               reinterpret_cast<void*>(static_cast<uintptr_t>(options))) != 0) {
        Log("PTRACE_SEIZE zygote failed: %s", std::strerror(errno));
        return GateResult::PtraceFailed;
    }
    if (!StartTimer(timeoutMs)) {
        Log("set timer failed: %s", std::strerror(errno));
        DetachTracee(zygotePid, true);
        return GateResult::PtraceFailed;
    }

    // This is the readiness point a caller waits for before sending its launch
    // request. At this moment a fork by zygote64 will stop for our tracer.
    Log("ARMED uid=%u process=%s expected_comm=%s timeout_ms=%d",
        static_cast<unsigned int>(targetUid), processName.c_str(), expectedComm.c_str(), timeoutMs);

    std::unordered_map<pid_t, ChildState> children;
    pid_t targetPid = -1;
    bool waitFailed = false;
    std::string targetComm;
    std::string targetContext;
    uid_t targetSeenUid = 0;
    int targetSeccomp = -1;
    // Single event loop for zygote and all auto-attached children. SIGALRM
    // interrupts waitpid at the overall deadline; it does not poll in a tight loop.
    while (targetPid == -1 && !AlarmFired) {
        int status = 0;
        const pid_t tid = waitpid(-1, &status, __WALL);
        if (tid < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ECHILD) {
                Log("waitpid: no traced children remain");
            } else {
                Log("waitpid failed: %s", std::strerror(errno));
            }
            waitFailed = true;
            break;
        }
        // zygote64 main thread: only fork events and real signal stops are expected.
        if (tid == zygotePid) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                Log("zygote64 pid=%d exited unexpectedly", zygotePid);
                waitFailed = true;
                break;
            }
            if (!WIFSTOPPED(status)) {
                continue;
            }
            if (IsForkEvent(status)) {
                unsigned long childPid = 0;
                if (ptrace(PTRACE_GETEVENTMSG, zygotePid, nullptr, &childPid) != 0) {
                    Log("PTRACE_GETEVENTMSG failed: %s", std::strerror(errno));
                    waitFailed = true;
                    break;
                }
                // Resume zygote before doing any bookkeeping for its child.
                // This keeps the system-wide pause to the minimum time possible.
                if (Continue(zygotePid, 0, false) != 0) {
                    Log("PTRACE_CONT zygote failed: %s", std::strerror(errno));
                    waitFailed = true;
                    break;
                }
                const pid_t child = static_cast<pid_t>(childPid);
                // The kernel already attached and stopped the child. The first
                // waitpid stop for this TID will finish its trace setup.
                children.try_emplace(child);
                Log("fork pid=%d", child);
            } else {
                const int signalNumber = WSTOPSIG(status);
                Continue(zygotePid, signalNumber, false);
            }
            continue;
        }
        // A child that disappears before selection is simply dropped from tracking.
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            children.erase(tid);
            continue;
        }
        if (!WIFSTOPPED(status)) {
            continue;
        }
        auto inserted = children.try_emplace(tid);
        ChildState& child = inserted.first->second;
        // A fork child's first stop is the implicit PTRACE_EVENT_STOP/SIGSTOP
        // from auto-attach, not a syscall stop. Configure it once and start tracing.
        if (child.awaitingInitialStop) {
            child.awaitingInitialStop = false;
            if (ptrace(PTRACE_SETOPTIONS, tid, nullptr,
                       reinterpret_cast<void*>(static_cast<uintptr_t>(PTRACE_O_TRACESYSGOOD))) != 0) {
                Log("pid=%d PTRACE_SETOPTIONS failed: %s", tid, std::strerror(errno));
                ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
                children.erase(tid);
                continue;
            }
            if (Continue(tid, 0, true) != 0) {
                Log("pid=%d initial PTRACE_SYSCALL failed: %s", tid, std::strerror(errno));
                ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
                children.erase(tid);
            }
            continue;
        }
        // TRACESYSGOOD marks syscall stops with bit 0x80, keeping them distinct
        // from a real SIGTRAP delivered to the tracee.
        const int signalNumber = WSTOPSIG(status);
        if (signalNumber == (SIGTRAP | 0x80)) {
            NativeRegs registers{};
            if (!ReadNativeRegs(tid, &registers)) {
                Log("pid=%d read registers failed: %s", tid, std::strerror(errno));
                ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
                children.erase(tid);
                continue;
            }
            if (!child.inSyscall) {
                // Entry stop: remember x8 (syscall number) and inspect arguments.
                child.inSyscall = true;
                if (useSvc) {
                    ReplaceSeccompInstall(tid, &registers);
                }
                child.lastSyscall = static_cast<long>(RegSyscall(registers));
                child.checkNameOnExit = child.lastSyscall == __NR_prctl &&
                                        RegArg(registers, 0) == PR_SET_NAME;
            } else {
                // Exit stop: the syscall has completed. Results are in x0, and
                // credentials/comm now describe the post-syscall state.
                child.inSyscall = false;
                bool shouldDetach = false;
                if (useSvc && FinishSeccompInstall(tid, &registers)) {
                    if (Continue(tid, 0, true) != 0) {
                        Log("pid=%d PTRACE_SYSCALL failed: %s", tid, std::strerror(errno));
                        ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
                        children.erase(tid);
                    }
                    continue;
                }
                // After a successful setresuid, the effective UID is final. Release
                // unrelated zygote children here instead of tracing them further.
                if (child.lastSyscall == __NR_setresuid && RegArg(registers, 0) == 0) {
                    uid_t currentUid = 0;
                    if (ReadStatus(tid, &currentUid, nullptr, nullptr)) {
                        if (currentUid != targetUid) {
                            if (useSvc) {
                                Log("skip pid=%d uid=%u (wait for PR_SET_NAME)",
                                    tid, static_cast<unsigned int>(currentUid));
                            } else {
                                Log("skip pid=%d uid=%u (not target)", tid,
                                    static_cast<unsigned int>(currentUid));
                                shouldDetach = true;
                            }
                        } else if (!child.uidMatched) {
                            child.uidMatched = true;
                            Log("uid-match pid=%d uid=%u comm=%s", tid,
                                static_cast<unsigned int>(currentUid), ReadComm(tid).c_str());
                        }
                    }
                }

                // In AOSP's SpecializeCommon the order is: seccomp filter, setuid,
                // SELinux setcontext, SetThreadName -> prctl(PR_SET_NAME). Therefore
                // this exit stop is after the domain change and before app code.
                if (child.checkNameOnExit && !shouldDetach) {
                    child.checkNameOnExit = false;
                    child.selinuxDone = true;
                    uid_t currentUid = 0;
                    int seccomp = -1;
                    const std::string comm = ReadComm(tid);
                    if (RegArg(registers, 0) == 0 && ReadStatus(tid, &currentUid, &seccomp, nullptr) &&
                        currentUid == targetUid && comm == expectedComm) {
                        // Keep this thread stopped and leave the loop. The caller can
                        // now hand the same tracee to InjectPaused without re-attaching.
                        targetPid = tid;
                        targetComm = comm;
                        targetSeenUid = currentUid;
                        targetSeccomp = seccomp;
                        targetContext = ReadContext(tid);
                        Log("syscall-exit nr=prctl name=%s", comm.c_str());
                        break;
                    } else if (currentUid == targetUid && comm != expectedComm &&
                               !child.nameMismatchLogged) {
                        child.nameMismatchLogged = true;
                        Log("name-mismatch pid=%d uid=%u comm=%s expected=%s", tid,
                            static_cast<unsigned int>(currentUid), comm.c_str(),
                            expectedComm.c_str());
                    }
                    if (useSvc) {
                        if (!RestoreOriginalFilter(tid)) {
                            Log("pid=%d failed to restore filter after PR_SET_NAME", tid);
                            kill(tid, SIGKILL);
                            children.erase(tid);
                            continue;
                        }
                        Log("skip pid=%d comm=%s (restored after PR_SET_NAME)",
                            tid, comm.c_str());
                        if (ptrace(PTRACE_DETACH, tid, nullptr, nullptr) != 0) {
                            Log("pid=%d detach after name failed: %s",
                                tid, std::strerror(errno));
                            kill(tid, SIGKILL);
                        }
                        children.erase(tid);
                        continue;
                    }
                }

                if (shouldDetach) {
                    if (!RestoreOriginalFilter(tid)) {
                        Log("pid=%d failed to restore deferred seccomp filter", tid);
                        kill(tid, SIGKILL);
                        children.erase(tid);
                        continue;
                    }
                    // Detaching at a syscall-exit stop resumes the child normally.
                    if (ptrace(PTRACE_DETACH, tid, nullptr, nullptr) != 0) {
                        Log("pid=%d detach failed: %s", tid, std::strerror(errno));
                    }
                    children.erase(tid);
                    continue;
                }
            }

            if (Continue(tid, 0, true) != 0) {
                Log("pid=%d PTRACE_SYSCALL failed: %s", tid, std::strerror(errno));
                ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
                children.erase(tid);
            }
        } else {
            // Deliver real signals unchanged and stay in syscall tracing mode.
            if (Continue(tid, signalNumber, true) != 0) {
                Log("pid=%d resume with signal %d failed: %s", tid, signalNumber,
                    std::strerror(errno));
                children.erase(tid);
            }
        }
    }

    CancelTimer();

    // Print the evidence before releasing the only tracee that was the target.
    if (targetPid != -1) {
        Log("TARGET pid=%d uid=%u comm=%s seccomp=%d context=%s stop=prctl_exit",
            targetPid, static_cast<unsigned int>(targetSeenUid), targetComm.c_str(),
            targetSeccomp, targetContext.c_str());
    } else if (!waitFailed) {
        Log("TIMEOUT waiting for uid=%u comm=%s", static_cast<unsigned int>(targetUid),
            expectedComm.c_str());
    }
    // Zygote and every other child must be running again before injection.
    // The target is excluded from cleanup and stays stopped for InjectPaused.
    const bool cleanupOkay = CleanupGate(zygotePid, &children, targetPid, useSvc);
    if (!cleanupOkay) {
        // Do not inject while another tracee may still be frozen. Release the
        // target too, so this failure leaves no stopped process behind.
        if (targetPid != -1) {
            if (ptrace(PTRACE_DETACH, targetPid, nullptr, nullptr) != 0) {
                Log("target pid=%d detach failed: %s", targetPid, std::strerror(errno));
            }
        }
        Log("DONE result=cleanup_failed");
        return GateResult::CleanupFailed;
    }

    if (targetPid != -1) {
        if (useSvc && !StartTargetMonitor(targetPid)) {
            Log("SVC_MONITOR_FAILED pid=%d", targetPid);
            // A USER_NOTIF filter may already be installed. Never resume the
            // target without a live listener; terminate it while still stopped.
            if (kill(targetPid, SIGKILL) != 0) {
                Log("target pid=%d kill after monitor failure failed: %s",
                    targetPid, std::strerror(errno));
            }
            Log("DONE result=svc_failed pid=%d", targetPid);
            return GateResult::PtraceFailed;
        }
        // The target is stopped at the PR_SET_NAME syscall exit and is still
        // traced by this process. InjectPaused performs remote dlopen and owns
        // the target from here: it detaches on completion, or kills the target
        // when an unrecoverable mid-call error makes the saved context unsafe.
        const InjectOutcome outcome = InjectPaused(targetPid, libraryPath, timeoutMs);
        if (!outcome.ok()) {
            Log("INJECT_FAIL code=%d name=%s stage=%s errno=%d signal=%d "
                "pc=0x%zx aborted=%s detail=%s",
                static_cast<int>(outcome.code), ToString(outcome.code),
                outcome.stage.c_str(), outcome.error_number, outcome.signal_number,
                static_cast<size_t>(outcome.fault_pc),
                outcome.target_aborted ? "yes" : "no", outcome.detail.c_str());
            Log("DONE result=inject_failed pid=%d", targetPid);
            return GateResult::InjectFailed;
        }
        Log("INJECT_OK pid=%d handle=0x%zx detail=%s",
            targetPid, static_cast<size_t>(outcome.handle), outcome.detail.c_str());
        if (useSvc) {
            Log("SVC_ACTIVE pid=%d", targetPid);
            WaitForMonitor();
            Log("SVC_DONE pid=%d", targetPid);
        }
        Log("DONE result=target_found pid=%d", targetPid);
        return GateResult::TargetFound;
    }
    if (waitFailed) {
        Log("DONE result=wait_failed");
        return GateResult::WaitFailed;
    }
    Log("DONE result=timeout");
    return GateResult::Timeout;
}

}  // namespace riskdetect


#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

// Prints the accepted forms when validation fails.
void PrintUsage() {
    std::fprintf(stderr,
                 "usage: spawn_gate <uid> <process-name> <library-path> "
                 "[--svc]\n");
}
// Strict unsigned decimal parser used for the UID.
// The whole string must be numeric and the result must fit maxValue.
bool GetNumber(const char* text, unsigned long long maxValue, unsigned long long* value) {
    if (text == nullptr || *text == '\0') {
        return false;
    }
    char* end = nullptr;
    errno = 0;
    const unsigned long long parsed = std::strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed > maxValue) {
        return false;
    }
    *value = parsed;
    return true;
}

}  // namespace

// Command-line entry point:
//   spawn_gate <uid> <process-name> <library-path> [--svc]
// It prints timing and stage lines to stdout and exits with GateResult as the code.
int main(int argc, char** argv) {
    if (argc < 4) {
        PrintUsage();
        return static_cast<int>(riskdetect::GateResult::InvalidArgument);
    }
    unsigned long long uid = 0;
    if (!GetNumber(argv[1], UINT_MAX, &uid)) {
        PrintUsage();
        return static_cast<int>(riskdetect::GateResult::InvalidArgument);
    }
    // Fixed gate budget: target fork capture plus remote dlopen.
    constexpr int timeoutMs = 8000;
    bool useSvc = false;
    for (int i = 4; i < argc; ++i) {
        if (std::strcmp(argv[i], "--svc") == 0) {
            useSvc = true;
            continue;
        }
        PrintUsage();
        return static_cast<int>(riskdetect::GateResult::InvalidArgument);
    }

    if (argv[2][0] == '\0' || argv[3][0] != '/') {
        PrintUsage();
        return static_cast<int>(riskdetect::GateResult::InvalidArgument);
    }

    // The timeout covers both waiting for the forked target and the remote dlopen.
    const riskdetect::GateResult result = riskdetect::RunGate(
            static_cast<uid_t>(uid), argv[2], argv[3], timeoutMs, useSvc);
    std::fprintf(stdout, "RESULT=%s code=%d\n", riskdetect::ToString(result),
                 static_cast<int>(result));
    std::fflush(stdout);
    return static_cast<int>(result);
}
