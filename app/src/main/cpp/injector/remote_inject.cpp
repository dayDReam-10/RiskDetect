#include "remote_inject.h"
#include "agent/engine/common/Arch.h"

#include <asm/ptrace.h>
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
#include <cstring>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// Arm64 injection core for a thread that the caller already owns and has stopped.
//
// The caller is SpawnGate. Once it has identified the right zygote child and
// stopped it at an early syscall boundary, InjectPaused:
//   1. Resolves dlopen from the target's maps and the matching local symbol.
//   2. Saves the thread's registers and temporarily replaces the instruction at
//      its PC with BRK #0.
//   3. Builds a dlopen(path, RTLD_NOW) call context.
//   4. Resumes, catches the BRK when dlopen returns, restores code and registers,
//      then detaches the target.
namespace riskdetect {
namespace {

using Clock = std::chrono::steady_clock;

// Path limit keeps the string inside the stack scratch area reserved below SP.
const size_t MaxLibraryPath = 480;
// Path is stored at original_sp - 0x800; the fake call SP is 0x800 bytes lower.
// AArch64 has no red zone and stacks grow down, so dlopen's frames use space below
// call_sp while the path stays safely above it.
const uintptr_t PathBelowStack = 0x800;
const uintptr_t CallStackBelowStack = 0x1000;
#if defined(__aarch64__)
const uint32_t Arm64Brk0 = 0xD4200000u;
#else
const uint32_t ArmBkpt0 = 0xE1200070u;
const uint16_t ThumbBkpt0 = 0xBE00u;
#endif

// One line of /proc/<pid>/maps.
struct Mapping {
    uintptr_t start = 0;   // first virtual address in this mapping
    uintptr_t end = 0;     // one past the last virtual address
    uintptr_t offset = 0;  // file offset mapped at start
    char perms[5] = {};    // r/w/x/p flags, for example "r-xp"
    std::string path;
};

// Result of polling waitpid for one traced thread.
enum class StopResult {
    Stopped,
    Exited,
    Timeout,
    Error,
};

// Fills an InjectOutcome with the error fields common to every failure path.
InjectOutcome MakeOutcome(InjectCode code, std::string stage, int error_number = 0,
                          std::string detail = "") {
    InjectOutcome outcome;
    outcome.code = code;
    outcome.stage = std::move(stage);
    outcome.error_number = error_number;
    outcome.detail = std::move(detail);
    return outcome;
}

// Returns the part after the last '/', or the whole string when there is no slash.
std::string BaseName(const std::string& path) {
    const size_t separator = path.find_last_of('/');
    return separator == std::string::npos ? path : path.substr(separator + 1);
}

// Removes \n \r left by fgets.
std::string DeleteNewline(std::string value) {
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) {
        value.pop_back();
    }
    return value;
}

// Reads all VMAs visible in /proc/<pid>/maps.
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
        // "%n" records how many characters were consumed, so the optional pathname
        // can be taken from the rest of the line. Device and inode are ignored.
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
            mapping.path = DeleteNewline(path);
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

// Finds the module containing dlopen inside the target. Exact paths are preferred.
bool FindModule(const std::vector<Mapping>& target_maps,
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

// Computes the runtime address of dlopen in the target.
bool GetDlopenAddr(const std::vector<Mapping>& target_maps,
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
    // Find which file-backed mapping owns the resolved dlopen address.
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
    if (!FindModule(target_maps, local_path, &target_path, &target_base)) {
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

// Polls waitpid until tid reports a ptrace stop, exits, an error, or the timeout.
// __WALL is required for threads other than the thread-group leader. WNOHANG plus a
// short sleep bounds the wait; this function does not itself resume or stop the tracee.
StopResult WaitStop(pid_t tid, int timeout_ms, int* status, int* error_number) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (true) {
        int current_status = 0;
        const pid_t result = waitpid(tid, &current_status, __WALL | WNOHANG);
        if (result == tid) {
            if (WIFSTOPPED(current_status)) {
                *status = current_status;
                return StopResult::Stopped;
            }
            if (WIFEXITED(current_status) || WIFSIGNALED(current_status)) {
                *status = current_status;
                return StopResult::Exited;
            }
        } else if (result < 0 && errno != EINTR) {
            *error_number = errno;
            return StopResult::Error;
        }
        if (Clock::now() >= deadline) {
            *error_number = ETIMEDOUT;
            return StopResult::Timeout;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

bool GetRegs(pid_t tid, NativeRegs* registers, int* error_number) {
    errno = 0;
    if (!ReadNativeRegs(tid, registers)) {
        *error_number = errno;
        return false;
    }
    return true;
}

bool SetRegs(pid_t tid, const NativeRegs& registers, int* error_number) {
    errno = 0;
    if (!WriteNativeRegs(tid, registers)) {
        *error_number = errno;
        return false;
    }
    return true;
}

// Reads eight bytes from target memory with ptrace. The address must be 8-byte aligned.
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

// Writes an aligned 8-byte word with ptrace. Used to replace and restore the 4-byte
// instruction containing saved PC, and to restore the original code word after BRK.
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

// Bulk-copies target memory into the injector with process_vm_readv.
// A short transfer is treated as failure because partial data must not be trusted.
bool ReadMem(pid_t pid, uintptr_t address, void* buffer, size_t length,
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

// Bulk-copies injector memory into the target with process_vm_writev.
bool WriteMem(pid_t pid, uintptr_t address, const void* buffer, size_t length,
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

// Checks that [start, start + length) fits inside one writable target mapping.
// The injector writes the path only after this check, so a bad SP cannot silently
// overwrite read-only memory or an unmapped guard page.
bool IsWritable(const std::vector<Mapping>& maps, uintptr_t start, size_t length) {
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

// Converts a result code to a stable diagnostic name for logs and error messages.
// Keep this switch in sync with InjectCode in remote_inject.h.
const char* ToString(InjectCode code) {
    switch (code) {
        case InjectCode::Ok:
            return "OK";
        case InjectCode::InvalidArgument:
            return "INVALID_ARGUMENT";
        case InjectCode::MapsUnavailable:
            return "MAPS_UNAVAILABLE";
        case InjectCode::SymbolResolutionFailed:
            return "SYMBOL_RESOLUTION_FAILED";
        case InjectCode::StackUnavailable:
            return "STACK_UNAVAILABLE";
        case InjectCode::MemoryAccessFailed:
            return "MEMORY_ACCESS_FAILED";
        case InjectCode::CodePatchFailed:
            return "CODE_PATCH_FAILED";
        case InjectCode::RegisterAccessFailed:
            return "REGISTER_ACCESS_FAILED";
        case InjectCode::ResumeFailed:
            return "RESUME_FAILED";
        case InjectCode::WaitFailed:
            return "WAIT_FAILED";
        case InjectCode::CallTimeout:
            return "CALL_TIMEOUT";
        case InjectCode::TargetSignal:
            return "TARGET_SIGNAL";
        case InjectCode::CodeRestoreFailed:
            return "CODE_RESTORE_FAILED";
        case InjectCode::DlopenFailed:
            return "DLOPEN_FAILED";
        case InjectCode::CleanupFailed:
            return "CLEANUP_FAILED";
    }
    return "UNKNOWN";
}

// Invokes dlopen(library_path, RTLD_NOW) from a thread that the caller has already
// stopped under its ptrace control.
//
// Success means dlopen returned a non-null handle and the constructor has finished.
// Failures before the first PTRACE_CONT restore the patched instruction/registers and
// detach (target keeps running). Failures after PTRACE_CONT terminate the target: its
// stack and registers then belong to the partially executed remote call, so resuming
// from the saved entry context would corrupt it. target_aborted records that choice.
InjectOutcome InjectPaused(pid_t target_pid, const std::string& library_path,
                           int timeout_ms) {
    // The library path is passed verbatim to the target's loader. It must be absolute
    // and fit with its trailing NUL in the scratch area.
    if (target_pid <= 0 || library_path.empty() || library_path[0] != '/' ||
        library_path.size() + 1 > MaxLibraryPath || timeout_ms <= 0) {
        return MakeOutcome(InjectCode::InvalidArgument, "validate_arguments", EINVAL,
                           "need pid > 0, absolute library path < 480 bytes, timeout > 0");
    }

    int error_number = 0;
    // The caller hands over a stopped tracee. Injection restores and detaches it.
    bool target_attached = true;
    // Detach the target once. Repeated cleanup paths become harmless no-ops.
    auto detach_target = [&]() {
        if (!target_attached) {
            return 0;
        }
        target_attached = false;
        if (ptrace(PTRACE_DETACH, target_pid, nullptr, nullptr) != 0) {
            return errno;
        }
        return 0;
    };
    // Reports an error before the target's execution context was redirected. The
    // original error stays primary; a detach failure is appended as extra context.
    auto bail = [&](InjectCode code, const std::string& stage, int err,
                    const std::string& detail) {
        const int detach_error = detach_target();
        InjectOutcome outcome = MakeOutcome(code, stage, err, detail);
        if (detach_error != 0) {
            outcome.detail += "; detach failed: " + std::string(std::strerror(detach_error));
        }
        return outcome;
    };

    // With the target thread stopped, inspect its address space and locate dlopen.
    std::vector<Mapping> target_maps;
    if (!ReadMaps(target_pid, &target_maps, &error_number)) {
        return bail(InjectCode::MapsUnavailable, "read_target_maps", error_number,
                    "cannot read target maps");
    }

    uintptr_t target_dlopen = 0;
    std::string symbol_detail;
    if (!GetDlopenAddr(target_maps, &target_dlopen, &symbol_detail, &error_number)) {
        return bail(InjectCode::SymbolResolutionFailed, "resolve_dlopen", error_number,
                    symbol_detail);
    }

    // Preserve the complete interrupted context. The remote call uses a modified copy;
    // this snapshot is what gets restored after the BRK return marker is hit.
    NativeRegs saved_registers{};
    if (!GetRegs(target_pid, &saved_registers, &error_number)) {
        return bail(InjectCode::RegisterAccessFailed, "get_registers", error_number,
                    "PTRACE_GETREGSET(NT_PRSTATUS) failed");
    }
    const uintptr_t saved_pc = RegPc(saved_registers);
    const uintptr_t saved_sp = RegSp(saved_registers);
    if ((saved_pc & 1u) != 0 || saved_sp == 0) {
        return bail(InjectCode::RegisterAccessFailed, "validate_registers", EINVAL,
                    "target PC is not instruction-aligned or SP is null");
    }

    // Build a fake call frame below the interrupted SP. Both addresses are rounded
    // down to 16 bytes for the AArch64 stack alignment rule. The path sits 0x800
    // bytes below the original SP and 0x800 bytes ABOVE the new SP. dlopen grows its
    // stack downward from call_sp, so its frames cannot overwrite the path.
    const uintptr_t scratch =
            (saved_sp - PathBelowStack) & ~static_cast<uintptr_t>(0xF);
    const uintptr_t call_sp =
            (saved_sp - CallStackBelowStack) & ~static_cast<uintptr_t>(0xF);
    const size_t path_length = library_path.size() + 1;
    // Both the path bytes and the new stack pointer must be inside target memory
    // that is actually writable. This rejects a null/corrupt SP before any write.
    if (saved_sp < CallStackBelowStack || call_sp >= scratch ||
        !IsWritable(target_maps, scratch, path_length) ||
        !IsWritable(target_maps, call_sp, 16)) {
        return bail(InjectCode::StackUnavailable, "prepare_stack", EFAULT,
                    "writable target stack space below SP was not found");
    }

    // The breakpoint replaces the instruction containing saved_pc; the word
    // handling differs between the fixed-width AArch64 and ARM/Thumb encodings.
#if defined(__aarch64__)
    const uintptr_t word_address = saved_pc & ~static_cast<uintptr_t>(0x7);
    const unsigned shift = static_cast<unsigned>((saved_pc & 4u) * 8u);
#else
    const uintptr_t word_address = saved_pc & ~static_cast<uintptr_t>(0x3);
#endif
    uint64_t original_word = 0;
    if (!PeekWord(target_pid, word_address, &original_word, &error_number)) {
        return bail(InjectCode::CodePatchFailed, "read_resume_instruction", error_number,
                    "PTRACE_PEEKDATA at original PC failed");
    }
#if defined(__aarch64__)
    const uint64_t instruction_mask = 0xFFFFFFFFULL << shift;
    const uint64_t patched_word =
            (original_word & ~instruction_mask) |
            (static_cast<uint64_t>(Arm64Brk0) << shift);
#else
    const uint32_t original32 = static_cast<uint32_t>(original_word);
    uint32_t patched32 = original32;
    const bool thumb = (saved_registers.ARM_cpsr & PSR_T_BIT) != 0;
    if (thumb) {
        const unsigned thumbShift = (saved_pc & 2u) != 0 ? 16u : 0u;
        patched32 = (original32 & ~(0xFFFFu << thumbShift)) |
                    (static_cast<uint32_t>(ThumbBkpt0) << thumbShift);
    } else {
        patched32 = ArmBkpt0;
    }
    const uint64_t patched_word = patched32;
#endif

    // Preserve any bytes in the scratch stack area that will be overwritten by the
    // path. They are restored if injection fails before the remote call is dispatched.
    std::vector<uint8_t> original_stack(path_length);
    if (!ReadMem(target_pid, scratch, original_stack.data(), path_length,
                    &error_number)) {
        return bail(InjectCode::MemoryAccessFailed, "backup_stack", error_number,
                    "process_vm_readv failed below target SP");
    }

    // Rollback bookkeeping for the two kinds of state changed in the target:
    // code_patched means the BRK word is still installed; stack_written means the
    // scratch area may contain our path and should be restored on an early failure.
    bool code_patched = false;
    bool stack_written = false;
    // Best-effort undo for failures while the target is still stopped before dispatch.
    // Restoring the code word first is essential: resuming onto an orphaned BRK would
    // deliver an unexpected SIGTRAP to a process with no tracer.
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
            if (WriteMem(target_pid, scratch, original_stack.data(), path_length,
                            &restore_error)) {
                stack_written = false;
            } else {
                restored = false;
            }
        }
        return restored;
    };
    // Last-resort cleanup after state has become unsafe to resume. Try to undo the
    // patch, kill the whole process, and detach the stopped thread so the kernel
    // does not leave it frozen if this injector process exits or crashes.
    // target_aborted tells the caller that killing the target was intentional.
    auto force_cleanup_traced = [&](std::string detail) {
        restore_patch();
        if (kill(target_pid, SIGKILL) != 0 && errno != ESRCH) {
            detail += "; kill(SIGKILL) failed: " + std::string(std::strerror(errno));
        }
        if (target_attached) {
            ptrace(PTRACE_DETACH, target_pid, nullptr, nullptr);
            target_attached = false;
        }
        InjectOutcome outcome =
                MakeOutcome(InjectCode::TargetSignal, "remote_dlopen", 0, std::move(detail));
        outcome.target_aborted = true;
        return outcome;
    };
    // Failure handling after the target was modified but before PTRACE_CONT. If the
    // original code and scratch bytes are restored cleanly, the target can be detached
    // normally. If rollback itself fails, kill it instead of resuming corrupted state.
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

    // Install the return trap. saved_pc is both the original resume point and the
    // address dlopen will return to through LR. Until restoration, that address holds
    // BRK #0, so a normal "ret" from dlopen stops the target under our ptrace control.
    if (!PokeText(target_pid, word_address, patched_word, &error_number)) {
        return bail(InjectCode::CodePatchFailed, "patch_resume_instruction", error_number,
                    "PTRACE_POKETEXT(original PC -> BRK #0) failed");
    }
    code_patched = true;

    // Mark stack_written before the copy starts: a failed call might have written
    // some bytes, and restore_patch will put the saved bytes back.
    stack_written = true;
    if (!WriteMem(target_pid, scratch, library_path.c_str(), path_length,
                     &error_number)) {
        return bail_after_rewrite(InjectCode::MemoryAccessFailed, "write_library_path",
                                  error_number,
                                  "process_vm_writev failed for target stack scratch");
    }
    // Turn the stopped thread into a caller of dlopen(path, RTLD_NOW).
    // Start from the saved snapshot so unrelated registers (including x18) survive.
    NativeRegs call_registers = saved_registers;
    SetRegArg(call_registers, 0, scratch);   // filename
    SetRegArg(call_registers, 1, RTLD_NOW);  // flags
#if defined(__aarch64__)
    SetRegLr(call_registers, saved_pc);      // return marker
#else
    const bool savedThumb = (saved_registers.ARM_cpsr & PSR_T_BIT) != 0;
    SetRegLr(call_registers, saved_pc | (savedThumb ? 1u : 0u));
#endif
    SetRegSp(call_registers, call_sp);
#if defined(__aarch64__)
    SetRegPc(call_registers, target_dlopen);
#else
    SetRegPc(call_registers, target_dlopen & ~static_cast<uintptr_t>(1));
    const bool thumbTarget = (target_dlopen & 1u) != 0;
    call_registers.ARM_cpsr =
            (call_registers.ARM_cpsr & ~PSR_T_BIT) |
            (thumbTarget ? PSR_T_BIT : 0);
#endif
    if (!SetRegs(target_pid, call_registers, &error_number)) {
        return bail_after_rewrite(InjectCode::RegisterAccessFailed, "set_call_registers",
                                  error_number, "PTRACE_SETREGSET for remote dlopen failed");
    }

    // Any failure from here until the BRK marker is validated means the target may
    // already be executing inside dlopen. The entry snapshot alone cannot reconstruct
    // arbitrary callee-modified state, so cleanup must terminate rather than resume it.
    auto abort_after_call = [&](std::string detail) {
        // Once the target runs inside dlopen, its saved entry context is no
        // longer enough for a reliable rollback. Terminate it rather than leave
        // a process suspended mid-call or resume it onto patched instructions.
        return force_cleanup_traced(std::move(detail));
    };

    // Dispatch the fake call. Until this succeeds the thread is still safely stopped,
    // so a CONT failure restores both registers and code and detaches normally.
    errno = 0;
    if (ptrace(PTRACE_CONT, target_pid, nullptr, nullptr) != 0) {
        error_number = errno;
        int ignored = 0;
        SetRegs(target_pid, saved_registers, &ignored);
        return bail_after_rewrite(InjectCode::ResumeFailed, "resume_for_dlopen",
                                  error_number, "PTRACE_CONT failed");
    }

    // Wait for the first ptrace stop after dispatch. On timeout or wait error the
    // target may be stuck inside the loader, so it is aborted by abort_after_call.
    int status = 0;
    const StopResult call_stop = WaitStop(target_pid, timeout_ms, &status, &error_number);
    if (call_stop == StopResult::Timeout) {
        NativeRegs stuck{};
        int read_error = 0;
        char detail[320];
        const bool have_regs = GetRegs(target_pid, &stuck, &read_error);
        if (have_regs) {
            std::snprintf(detail, sizeof(detail),
                          "remote dlopen did not return before timeout: "
                          "pc=0x%zx lr=0x%zx sp=0x%zx x0=0x%zx x8=0x%zx",
                          static_cast<size_t>(RegPc(stuck)), static_cast<size_t>(RegLr(stuck)),
                          static_cast<size_t>(RegSp(stuck)), static_cast<size_t>(RegArg(stuck, 0)),
                          static_cast<size_t>(RegSyscall(stuck)));
        } else {
            std::snprintf(detail, sizeof(detail),
                          "remote dlopen did not return before timeout; GetRegs failed: %s",
                          std::strerror(read_error));
        }
        InjectOutcome outcome = abort_after_call(detail);
        outcome.code = InjectCode::CallTimeout;
        outcome.error_number = ETIMEDOUT;
        if (have_regs) {
            outcome.fault_pc = RegPc(stuck);
        }
        return outcome;
    }
    if (call_stop == StopResult::Exited) {
        // The tracee died during the call, so there is no context left to restore.
        // Clear the bookkeeping so no cleanup tries to detach a thread that is gone.
        code_patched = false;
        target_attached = false;
        InjectOutcome outcome = MakeOutcome(
                InjectCode::WaitFailed, "remote_dlopen", ECHILD,
                "target exited while executing remote dlopen");
        outcome.target_aborted = true;
        return outcome;
    }
    if (call_stop == StopResult::Error) {
        InjectOutcome outcome = abort_after_call(
                "waitpid failed during remote dlopen: " +
                std::string(std::strerror(error_number)));
        outcome.code = InjectCode::WaitFailed;
        outcome.error_number = error_number;
        return outcome;
    }

    // WSTOPSIG is the signal reported for the ptrace stop that just occurred.
    // The expected result is SIGTRAP generated by BRK at saved_pc after dlopen returns.
    const int stop_signal = WSTOPSIG(status);
    // Fetch the post-call register set: x0 now holds dlopen's return value (the handle),
    // and PC tells us where the BRK was reported.
    NativeRegs after_registers{};
    if (!GetRegs(target_pid, &after_registers, &error_number)) {
        InjectOutcome outcome = abort_after_call("cannot read target registers after trap");
        outcome.code = InjectCode::RegisterAccessFailed;
        outcome.error_number = error_number;
        return outcome;
    }

    // Linux may report the BRK PC itself or the following instruction. Both values
    // are accepted, but the stop must be SIGTRAP. Any other signal, or a trap at an
    // unrelated PC, is treated as a failure in the remote call and aborts the target.
    const bool at_brk = stop_signal == SIGTRAP &&
#if defined(__aarch64__)
                        (RegPc(after_registers) == saved_pc ||
                         RegPc(after_registers) == saved_pc + 4);
#else
                        (RegPc(after_registers) == saved_pc ||
                         RegPc(after_registers) == saved_pc + 2 ||
                         RegPc(after_registers) == saved_pc + 4);
#endif
    if (!at_brk) {
        // Preserve the faulting signal and PC in the returned outcome. LR (x30) is
        // included in the text because it helps locate the crashing library.
        char detail[192];
        std::snprintf(detail, sizeof(detail),
                      "remote call stopped off marker: signal=%d pc=0x%zx lr=0x%zx",
                      stop_signal, static_cast<size_t>(RegPc(after_registers)),
                      static_cast<size_t>(RegLr(after_registers)));
        InjectOutcome outcome = abort_after_call(detail);
        outcome.code = InjectCode::TargetSignal;
        outcome.error_number = 0;
        outcome.signal_number = stop_signal;
        outcome.fault_pc = RegPc(after_registers);
        outcome.detail += "; symbol " + symbol_detail;
        return outcome;
    }

    // System V ABI: integer/pointer return values arrive in x0. dlopen returns an
    // opaque handle on success; zero means it failed before producing a library.
    const uintptr_t handle = RegArg(after_registers, 0);
    // Put the original instruction back before the target can execute at saved_pc.
    // If this write fails, never detach: kill the target via abort_after_call.
    int ignored = 0;
    if (!PokeText(target_pid, word_address, original_word, &ignored)) {
        InjectOutcome outcome = abort_after_call("failed to restore original instruction at resume PC");
        outcome.code = InjectCode::CodeRestoreFailed;
        outcome.error_number = ignored;
        return outcome;
    }
    code_patched = false;
    // The scratch area lies below the original SP, so it is dead stack again once
    // saved_registers are restored. Only code restoration has to happen before that.
    stack_written = false;

    // Restore every register, including the original PC, SP, LR, flags and x0.
    // Execution will continue from the instruction that was interrupted originally.
    if (!SetRegs(target_pid, saved_registers, &error_number)) {
        InjectOutcome outcome = abort_after_call("failed to restore target registers");
        outcome.code = InjectCode::RegisterAccessFailed;
        outcome.error_number = error_number;
        return outcome;
    }

    // Release the target thread. It resumes with its original context.
    const int detach_error = detach_target();
    if (detach_error != 0) {
        InjectOutcome outcome = MakeOutcome(
                InjectCode::CleanupFailed, "detach", detach_error,
                "library call finished but the target thread failed to detach");
        outcome.handle = handle;
        return outcome;
    }

    // A zero handle is a normal loader rejection (bad path/namespace/ELF), not a
    // target-state failure. The target was restored and detached above, so report
    // DLOPEN_FAILED while leaving it running. The constructor did not run.
    if (handle == 0) {
        InjectOutcome outcome = MakeOutcome(
                InjectCode::DlopenFailed, "remote_dlopen", ENOENT,
                "dlopen returned NULL; loader rejected path, namespace, or ELF: " +
                        symbol_detail);
        return outcome;
    }

    // Non-null handle: the loader mapped the ELF and ran its init_array, including
    // our constructor, before returning here. dlopen was called synchronously, so
    // this also means the agent initialization finished before we detached.
    InjectOutcome outcome = MakeOutcome(InjectCode::Ok, "remote_dlopen", 0, symbol_detail);
    outcome.handle = handle;
    return outcome;
}

}  // namespace riskdetect
