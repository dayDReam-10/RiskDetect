#include "remote_inject.h"

#include <asm/ptrace.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <linux/elf.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace riskdetect {
namespace {

using Clock = std::chrono::steady_clock;

constexpr size_t kMaxLibraryPath = 480;
constexpr uintptr_t kPathBelowStack = 0x800;
constexpr uintptr_t kCallStackBelowStack = 0x1000;
constexpr uint32_t kArm64Brk0 = 0xD4200000u;

struct Mapping {
    uintptr_t start = 0;
    uintptr_t end = 0;
    uintptr_t offset = 0;
    char perms[5] = {};
    std::string path;
};

enum class StopResult {
    kStopped,
    kExited,
    kTimeout,
    kError,
};

InjectOutcome MakeOutcome(InjectCode code, std::string stage, int error_number = 0,
                          std::string detail = "") {
    InjectOutcome outcome;
    outcome.code = code;
    outcome.stage = std::move(stage);
    outcome.error_number = error_number;
    outcome.detail = std::move(detail);
    return outcome;
}

std::string BaseName(const std::string& path) {
    const size_t separator = path.find_last_of('/');
    return separator == std::string::npos ? path : path.substr(separator + 1);
}

std::string TrimTrailingNewline(std::string value) {
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) {
        value.pop_back();
    }
    return value;
}

bool ReadMaps(pid_t pid, std::vector<Mapping>* maps, int* error_number) {
    char maps_path[64];
    if (pid == 0) {
        std::snprintf(maps_path, sizeof(maps_path), "/proc/self/maps");
    } else {
        std::snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
    }

    FILE* file = std::fopen(maps_path, "r");
    if (file == nullptr) {
        *error_number = errno;
        return false;
    }

    maps->clear();
    char line[8192];
    while (std::fgets(line, sizeof(line), file) != nullptr) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        unsigned long long offset = 0;
        char perms[5] = {};
        int consumed = 0;
        const int fields = std::sscanf(
                line, "%llx-%llx %4s %llx %*s %*s %n",
                &start, &end, perms, &offset, &consumed);
        if (fields < 4) {
            continue;
        }

        Mapping mapping;
        mapping.start = static_cast<uintptr_t>(start);
        mapping.end = static_cast<uintptr_t>(end);
        mapping.offset = static_cast<uintptr_t>(offset);
        std::memcpy(mapping.perms, perms, sizeof(mapping.perms));
        if (consumed > 0) {
            const char* path = line + consumed;
            while (*path == ' ' || *path == '\t') {
                ++path;
            }
            mapping.path = TrimTrailingNewline(path);
        }
        maps->push_back(std::move(mapping));
    }
    const int read_error = std::ferror(file) ? errno : 0;
    std::fclose(file);
    if (read_error != 0) {
        *error_number = read_error;
        return false;
    }
    return true;
}

bool GetModuleBase(const std::vector<Mapping>& maps, const std::string& path,
                   uintptr_t* base) {
    bool found = false;
    uintptr_t lowest = UINTPTR_MAX;
    for (const Mapping& mapping : maps) {
        if (mapping.path != path) {
            continue;
        }
        const uintptr_t candidate = mapping.start - mapping.offset;
        if (!found || candidate < lowest) {
            lowest = candidate;
            found = true;
        }
    }
    if (found) {
        *base = lowest;
    }
    return found;
}

bool FindTargetModule(const std::vector<Mapping>& target_maps,
                      const std::string& local_path, std::string* target_path,
                      uintptr_t* target_base) {
    if (GetModuleBase(target_maps, local_path, target_base)) {
        *target_path = local_path;
        return true;
    }

    // Some vendor builds expose the same module through a different apex path.
    // A basename fallback is used only when it identifies exactly one module.
    const std::string wanted = BaseName(local_path);
    std::vector<std::string> candidates;
    for (const Mapping& mapping : target_maps) {
        if (mapping.path.empty() || mapping.path[0] != '/') {
            continue;
        }
        if (BaseName(mapping.path) != wanted) {
            continue;
        }
        if (std::find(candidates.begin(), candidates.end(), mapping.path) == candidates.end()) {
            candidates.push_back(mapping.path);
        }
    }
    if (candidates.size() != 1) {
        return false;
    }

    *target_path = candidates.front();
    return GetModuleBase(target_maps, *target_path, target_base);
}

bool ResolveTargetDlopen(const std::vector<Mapping>& target_maps,
                         uintptr_t* target_dlopen, std::string* detail,
                         int* error_number) {
    dlerror();
    void* symbol = dlsym(RTLD_DEFAULT, "dlopen");
    const char* lookup_error = dlerror();
    if (symbol == nullptr || lookup_error != nullptr) {
        *error_number = ENOSYS;
        *detail = "dlsym(RTLD_DEFAULT, dlopen) failed";
        return false;
    }

    const uintptr_t local_address = reinterpret_cast<uintptr_t>(symbol);
    std::vector<Mapping> local_maps;
    if (!ReadMaps(0, &local_maps, error_number)) {
        *detail = "read injector maps";
        return false;
    }

    std::string local_path;
    for (const Mapping& mapping : local_maps) {
        if (local_address >= mapping.start && local_address < mapping.end) {
            local_path = mapping.path;
            break;
        }
    }
    if (local_path.empty() || local_path[0] != '/') {
        *error_number = ENOENT;
        *detail = "dlopen does not belong to a file-backed module";
        return false;
    }

    uintptr_t local_base = 0;
    if (!GetModuleBase(local_maps, local_path, &local_base) || local_address < local_base) {
        *error_number = ENOENT;
        *detail = "cannot compute local dlopen offset";
        return false;
    }

    std::string target_path;
    uintptr_t target_base = 0;
    if (!FindTargetModule(target_maps, local_path, &target_path, &target_base)) {
        *error_number = ENOENT;
        *detail = "target does not map " + local_path;
        return false;
    }

    const uintptr_t offset = local_address - local_base;
    *target_dlopen = target_base + offset;
    char summary[512];
    std::snprintf(summary, sizeof(summary), "%s+0x%zx (target base 0x%zx)",
                  target_path.c_str(), static_cast<size_t>(offset),
                  static_cast<size_t>(target_base));
    *detail = summary;
    return true;
}

bool ListThreads(pid_t pid, std::vector<pid_t>* tids, int* error_number) {
    char task_path[64];
    std::snprintf(task_path, sizeof(task_path), "/proc/%d/task", pid);
    DIR* directory = opendir(task_path);
    if (directory == nullptr) {
        *error_number = errno;
        return false;
    }

    tids->clear();
    while (dirent* entry = readdir(directory)) {
        char* end = nullptr;
        errno = 0;
        const long value = std::strtol(entry->d_name, &end, 10);
        if (errno == 0 && end != entry->d_name && *end == '\0' && value > 0) {
            tids->push_back(static_cast<pid_t>(value));
        }
    }
    closedir(directory);

    if (std::find(tids->begin(), tids->end(), pid) == tids->end()) {
        *error_number = ESRCH;
        return false;
    }
    tids->erase(std::remove(tids->begin(), tids->end(), pid), tids->end());
    std::sort(tids->begin(), tids->end());
    tids->insert(tids->begin(), pid);
    return true;
}

StopResult WaitForStop(pid_t tid, int timeout_ms, int* status, int* error_number) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (true) {
        int current_status = 0;
        const pid_t result = waitpid(tid, &current_status, __WALL | WNOHANG);
        if (result == tid) {
            if (WIFSTOPPED(current_status)) {
                *status = current_status;
                return StopResult::kStopped;
            }
            if (WIFEXITED(current_status) || WIFSIGNALED(current_status)) {
                *status = current_status;
                return StopResult::kExited;
            }
        } else if (result < 0 && errno != EINTR) {
            *error_number = errno;
            return StopResult::kError;
        }
        if (Clock::now() >= deadline) {
            *error_number = ETIMEDOUT;
            return StopResult::kTimeout;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

bool GetRegisters(pid_t tid, user_pt_regs* registers, int* error_number) {
    iovec view{registers, sizeof(*registers)};
    errno = 0;
    const long result = ptrace(
            PTRACE_GETREGSET, tid,
            reinterpret_cast<void*>(static_cast<uintptr_t>(NT_PRSTATUS)), &view);
    if (result != 0) {
        *error_number = errno;
        return false;
    }
    if (view.iov_len != sizeof(*registers)) {
        *error_number = EIO;
        return false;
    }
    return true;
}

bool SetRegisters(pid_t tid, const user_pt_regs& registers, int* error_number) {
    iovec view{const_cast<user_pt_regs*>(&registers), sizeof(registers)};
    errno = 0;
    const long result = ptrace(
            PTRACE_SETREGSET, tid,
            reinterpret_cast<void*>(static_cast<uintptr_t>(NT_PRSTATUS)), &view);
    if (result != 0) {
        *error_number = errno;
        return false;
    }
    return true;
}

bool PeekWord(pid_t tid, uintptr_t address, uint64_t* value, int* error_number) {
    errno = 0;
    const long result = ptrace(PTRACE_PEEKDATA, tid,
                               reinterpret_cast<void*>(address), nullptr);
    if (result == -1 && errno != 0) {
        *error_number = errno;
        return false;
    }
    *value = static_cast<uint64_t>(result);
    return true;
}

bool PokeText(pid_t tid, uintptr_t address, uint64_t value, int* error_number) {
    errno = 0;
    const long result = ptrace(
            PTRACE_POKETEXT, tid, reinterpret_cast<void*>(address),
            reinterpret_cast<void*>(static_cast<uintptr_t>(value)));
    if (result != 0) {
        *error_number = errno;
        return false;
    }
    return true;
}

bool ReadRemote(pid_t pid, uintptr_t address, void* buffer, size_t length,
                int* error_number) {
    iovec local{buffer, length};
    iovec remote{reinterpret_cast<void*>(address), length};
    const ssize_t result = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (result != static_cast<ssize_t>(length)) {
        *error_number = result < 0 ? errno : EIO;
        return false;
    }
    return true;
}

bool WriteRemote(pid_t pid, uintptr_t address, const void* buffer, size_t length,
                 int* error_number) {
    iovec local{const_cast<void*>(buffer), length};
    iovec remote{reinterpret_cast<void*>(address), length};
    const ssize_t result = process_vm_writev(pid, &local, 1, &remote, 1, 0);
    if (result != static_cast<ssize_t>(length)) {
        *error_number = result < 0 ? errno : EIO;
        return false;
    }
    return true;
}

bool IsWritableRange(const std::vector<Mapping>& maps, uintptr_t start, size_t length) {
    if (start + length < start) {
        return false;
    }
    for (const Mapping& mapping : maps) {
        if (mapping.perms[1] != 'w') {
            continue;
        }
        if (start >= mapping.start && start + length <= mapping.end) {
            return true;
        }
    }
    return false;
}

}  // namespace

// error -> str
const char* ToString(InjectCode code) {
    switch (code) {
        case InjectCode::kOk:
            return "OK";
        case InjectCode::kInvalidArgument:
            return "INVALID_ARGUMENT";
        case InjectCode::kThreadEnumerationFailed:
            return "THREAD_ENUMERATION_FAILED";
        case InjectCode::kThreadStopFailed:
            return "THREAD_STOP_FAILED";
        case InjectCode::kMapsUnavailable:
            return "MAPS_UNAVAILABLE";
        case InjectCode::kSymbolResolutionFailed:
            return "SYMBOL_RESOLUTION_FAILED";
        case InjectCode::kStackUnavailable:
            return "STACK_UNAVAILABLE";
        case InjectCode::kMemoryAccessFailed:
            return "MEMORY_ACCESS_FAILED";
        case InjectCode::kCodePatchFailed:
            return "CODE_PATCH_FAILED";
        case InjectCode::kRegisterAccessFailed:
            return "REGISTER_ACCESS_FAILED";
        case InjectCode::kResumeFailed:
            return "RESUME_FAILED";
        case InjectCode::kWaitFailed:
            return "WAIT_FAILED";
        case InjectCode::kCallTimeout:
            return "CALL_TIMEOUT";
        case InjectCode::kTargetSignal:
            return "TARGET_SIGNAL";
        case InjectCode::kCodeRestoreFailed:
            return "CODE_RESTORE_FAILED";
        case InjectCode::kDlopenFailed:
            return "DLOPEN_FAILED";
        case InjectCode::kCleanupFailed:
            return "CLEANUP_FAILED";
    }
    return "UNKNOWN";
}

InjectOutcome InjectLibrary(pid_t target_pid, const std::string& library_path,
                            int timeout_ms) {
    if (target_pid <= 0 || library_path.empty() || library_path[0] != '/' ||
        library_path.size() + 1 > kMaxLibraryPath || timeout_ms <= 0) {
        return MakeOutcome(InjectCode::kInvalidArgument, "validate_arguments", EINVAL,
                           "need pid > 0, absolute library path < 480 bytes, timeout > 0");
    }

    int error_number = 0;
    std::vector<pid_t> tids;
    if (!ListThreads(target_pid, &tids, &error_number)) {
        return MakeOutcome(InjectCode::kThreadEnumerationFailed, "enumerate_threads",
                           error_number, "cannot enumerate /proc/<pid>/task");
    }

    std::vector<pid_t> stopped;
    auto detach_stopped = [&]() {
        int first_error = 0;
        for (auto it = stopped.rbegin(); it != stopped.rend(); ++it) {
            if (ptrace(PTRACE_DETACH, *it, nullptr, nullptr) != 0 && first_error == 0) {
                first_error = errno;
            }
        }
        stopped.clear();
        return first_error;
    };
    auto bail = [&](InjectCode code, const std::string& stage, int err,
                    const std::string& detail) {
        const int detach_error = detach_stopped();
        InjectOutcome outcome = MakeOutcome(code, stage, err, detail);
        if (detach_error != 0) {
            outcome.detail += "; detach failed: " + std::string(std::strerror(detach_error));
        }
        return outcome;
    };

    for (const pid_t tid : tids) {
        // The first version targets an early-stopped process. Freezing all of its
        // threads prevents another thread from racing the linker while we call it.
        errno = 0;
        if (ptrace(PTRACE_SEIZE, tid, nullptr, nullptr) != 0) {
            error_number = errno;
            if (tid != target_pid && (error_number == ESRCH || error_number == EPERM)) {
                continue;
            }
            return bail(InjectCode::kThreadStopFailed, "seize_thread", error_number,
                        "PTRACE_SEIZE failed for tid " + std::to_string(tid));
        }

        errno = 0;
        if (ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr) != 0) {
            error_number = errno;
            if (tid != target_pid && error_number == ESRCH) {
                continue;
            }
            return bail(InjectCode::kThreadStopFailed, "interrupt_thread", error_number,
                        "PTRACE_INTERRUPT failed for tid " + std::to_string(tid));
        }

        int status = 0;
        const StopResult stop = WaitForStop(tid, timeout_ms, &status, &error_number);
        if (stop == StopResult::kStopped) {
            stopped.push_back(tid);
            continue;
        }
        if (tid != target_pid && stop == StopResult::kExited) {
            continue;
        }
        if (stop == StopResult::kTimeout) {
            return bail(InjectCode::kThreadStopFailed, "wait_thread_stop", ETIMEDOUT,
                        "target did not stop");
        }
        return bail(InjectCode::kThreadStopFailed, "wait_thread_stop", error_number,
                    "target exited or waitpid failed");
    }

    if (std::find(stopped.begin(), stopped.end(), target_pid) == stopped.end()) {
        return bail(InjectCode::kThreadStopFailed, "wait_thread_stop", ESRCH,
                    "main thread did not reach ptrace stop");
    }

    std::vector<Mapping> target_maps;
    if (!ReadMaps(target_pid, &target_maps, &error_number)) {
        return bail(InjectCode::kMapsUnavailable, "read_target_maps", error_number,
                    "cannot read target maps");
    }

    uintptr_t target_dlopen = 0;
    std::string symbol_detail;
    if (!ResolveTargetDlopen(target_maps, &target_dlopen, &symbol_detail, &error_number)) {
        return bail(InjectCode::kSymbolResolutionFailed, "resolve_dlopen", error_number,
                    symbol_detail);
    }

    user_pt_regs saved_registers{};
    if (!GetRegisters(target_pid, &saved_registers, &error_number)) {
        return bail(InjectCode::kRegisterAccessFailed, "get_registers", error_number,
                    "PTRACE_GETREGSET(NT_PRSTATUS) failed");
    }
    if ((saved_registers.pc & 3u) != 0 || saved_registers.sp == 0) {
        return bail(InjectCode::kRegisterAccessFailed, "validate_registers", EINVAL,
                    "target PC is not instruction-aligned or SP is null");
    }

    const uintptr_t saved_pc = saved_registers.pc;
    const uintptr_t saved_sp = saved_registers.sp;
    // AArch64 stacks grow down. Keep the path above call_sp so the callee's
    // frames grow into unused stack space instead of over the path buffer.
    const uintptr_t scratch =
            (saved_sp - kPathBelowStack) & ~static_cast<uintptr_t>(0xF);
    const uintptr_t call_sp =
            (saved_sp - kCallStackBelowStack) & ~static_cast<uintptr_t>(0xF);
    const size_t path_length = library_path.size() + 1;
    if (saved_sp < kCallStackBelowStack || call_sp >= scratch ||
        !IsWritableRange(target_maps, scratch, path_length) ||
        !IsWritableRange(target_maps, call_sp, 16)) {
        return bail(InjectCode::kStackUnavailable, "prepare_stack", EFAULT,
                    "writable target stack space below SP was not found");
    }

    const uintptr_t word_address = saved_pc & ~static_cast<uintptr_t>(0x7);
    const unsigned shift = static_cast<unsigned>((saved_pc & 4u) * 8u);
    uint64_t original_word = 0;
    if (!PeekWord(target_pid, word_address, &original_word, &error_number)) {
        return bail(InjectCode::kCodePatchFailed, "read_resume_instruction", error_number,
                    "PTRACE_PEEKDATA at original PC failed");
    }
    const uint64_t instruction_mask = 0xFFFFFFFFULL << shift;
    const uint64_t patched_word =
            (original_word & ~instruction_mask) |
            (static_cast<uint64_t>(kArm64Brk0) << shift);

    std::vector<uint8_t> original_stack(path_length);
    if (!ReadRemote(target_pid, scratch, original_stack.data(), path_length,
                    &error_number)) {
        return bail(InjectCode::kMemoryAccessFailed, "backup_stack", error_number,
                    "process_vm_readv failed below target SP");
    }

    bool code_patched = false;
    bool stack_written = false;
    auto restore_patch = [&]() {
        bool restored = true;
        int restore_error = 0;
        if (code_patched) {
            if (PokeText(target_pid, word_address, original_word, &restore_error)) {
                code_patched = false;
            } else {
                restored = false;
            }
        }
        if (stack_written) {
            if (WriteRemote(target_pid, scratch, original_stack.data(), path_length,
                            &restore_error)) {
                stack_written = false;
            } else {
                restored = false;
            }
        }
        return restored;
    };
    auto force_cleanup_traced = [&](std::string detail) {
        restore_patch();
        if (kill(target_pid, SIGKILL) != 0 && errno != ESRCH) {
            detail += "; kill(SIGKILL) failed: " + std::string(std::strerror(errno));
        }
        for (const pid_t tid : stopped) {
            ptrace(PTRACE_DETACH, tid, nullptr, nullptr);
        }
        stopped.clear();
        InjectOutcome outcome =
                MakeOutcome(InjectCode::kTargetSignal, "remote_dlopen", 0, std::move(detail));
        outcome.target_aborted = true;
        return outcome;
    };
    auto bail_after_rewrite = [&](InjectCode code, const std::string& stage, int err,
                                  const std::string& detail) {
        if (!restore_patch()) {
            InjectOutcome outcome =
                    force_cleanup_traced(detail + "; failed to restore original target state");
            outcome.code = code;
            outcome.stage = stage;
            outcome.error_number = err;
            return outcome;
        }
        return bail(code, stage, err, detail);
    };

    // The interrupted PC is both the original resume point and the return
    // address for dlopen. Its instruction temporarily becomes BRK #0.
    if (!PokeText(target_pid, word_address, patched_word, &error_number)) {
        return bail(InjectCode::kCodePatchFailed, "patch_resume_instruction", error_number,
                    "PTRACE_POKETEXT(original PC -> BRK #0) failed");
    }
    code_patched = true;

    stack_written = true;
    if (!WriteRemote(target_pid, scratch, library_path.c_str(), path_length,
                     &error_number)) {
        return bail_after_rewrite(InjectCode::kMemoryAccessFailed, "write_library_path",
                                  error_number,
                                  "process_vm_writev failed for target stack scratch");
    }
    user_pt_regs call_registers = saved_registers;
    call_registers.regs[0] = scratch;
    call_registers.regs[1] = RTLD_NOW;
    call_registers.regs[30] = saved_pc;
    call_registers.sp = call_sp;
    call_registers.pc = target_dlopen;
    if (!SetRegisters(target_pid, call_registers, &error_number)) {
        return bail_after_rewrite(InjectCode::kRegisterAccessFailed, "set_call_registers",
                                  error_number, "PTRACE_SETREGSET for remote dlopen failed");
    }

    auto abort_after_call = [&](std::string detail) {
        // Once the target runs inside dlopen, its saved entry context is no
        // longer enough for a reliable rollback. Terminate it rather than leave
        // a process suspended mid-call or resume it onto patched instructions.
        return force_cleanup_traced(std::move(detail));
    };

    errno = 0;
    if (ptrace(PTRACE_CONT, target_pid, nullptr, nullptr) != 0) {
        error_number = errno;
        int ignored = 0;
        SetRegisters(target_pid, saved_registers, &ignored);
        return bail_after_rewrite(InjectCode::kResumeFailed, "resume_for_dlopen",
                                  error_number, "PTRACE_CONT failed");
    }

    int status = 0;
    const StopResult call_stop = WaitForStop(target_pid, timeout_ms, &status, &error_number);
    if (call_stop == StopResult::kTimeout) {
        InjectOutcome outcome = abort_after_call("remote dlopen did not return before timeout");
        outcome.code = InjectCode::kCallTimeout;
        outcome.error_number = ETIMEDOUT;
        return outcome;
    }
    if (call_stop == StopResult::kExited) {
        code_patched = false;
        stopped.clear();
        InjectOutcome outcome = MakeOutcome(
                InjectCode::kWaitFailed, "remote_dlopen", ECHILD,
                "target exited while executing remote dlopen");
        outcome.target_aborted = true;
        return outcome;
    }
    if (call_stop == StopResult::kError) {
        InjectOutcome outcome = abort_after_call(
                "waitpid failed during remote dlopen: " +
                std::string(std::strerror(error_number)));
        outcome.code = InjectCode::kWaitFailed;
        outcome.error_number = error_number;
        return outcome;
    }

    const int stop_signal = WSTOPSIG(status);
    user_pt_regs after_registers{};
    if (!GetRegisters(target_pid, &after_registers, &error_number)) {
        InjectOutcome outcome = abort_after_call("cannot read target registers after trap");
        outcome.code = InjectCode::kRegisterAccessFailed;
        outcome.error_number = error_number;
        return outcome;
    }

    // Linux may report the BRK PC itself or the following instruction.
    const bool at_brk = stop_signal == SIGTRAP &&
                        (after_registers.pc == saved_pc ||
                         after_registers.pc == saved_pc + 4);
    if (!at_brk) {
        char detail[192];
        std::snprintf(detail, sizeof(detail),
                      "remote call stopped off marker: signal=%d pc=0x%zx lr=0x%zx",
                      stop_signal, static_cast<size_t>(after_registers.pc),
                      static_cast<size_t>(after_registers.regs[30]));
        InjectOutcome outcome = abort_after_call(detail);
        outcome.code = InjectCode::kTargetSignal;
        outcome.error_number = 0;
        outcome.signal_number = stop_signal;
        outcome.fault_pc = after_registers.pc;
        outcome.detail += "; symbol " + symbol_detail;
        return outcome;
    }

    const uintptr_t handle = after_registers.regs[0];
    int ignored = 0;
    if (!PokeText(target_pid, word_address, original_word, &ignored)) {
        InjectOutcome outcome = abort_after_call("failed to restore original instruction at resume PC");
        outcome.code = InjectCode::kCodeRestoreFailed;
        outcome.error_number = ignored;
        return outcome;
    }
    code_patched = false;
    stack_written = false;  // Below-SP scratch is dead after the original SP is restored.

    if (!SetRegisters(target_pid, saved_registers, &error_number)) {
        InjectOutcome outcome = abort_after_call("failed to restore target registers");
        outcome.code = InjectCode::kRegisterAccessFailed;
        outcome.error_number = error_number;
        return outcome;
    }

    const int detach_error = detach_stopped();
    if (detach_error != 0) {
        InjectOutcome outcome = MakeOutcome(
                InjectCode::kCleanupFailed, "detach", detach_error,
                "library call finished but one or more threads failed to detach");
        outcome.handle = handle;
        return outcome;
    }

    if (handle == 0) {
        InjectOutcome outcome = MakeOutcome(
                InjectCode::kDlopenFailed, "remote_dlopen", ENOENT,
                "dlopen returned NULL; loader rejected path, namespace, or ELF: " +
                        symbol_detail);
        return outcome;
    }

    InjectOutcome outcome = MakeOutcome(InjectCode::kOk, "remote_dlopen", 0, symbol_detail);
    outcome.handle = handle;
    return outcome;
}

}  // namespace riskdetect
