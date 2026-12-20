#pragma once
#include <sys/types.h>
#include <cstdint>
#include <string>

namespace riskdetect {

enum class InjectCode : int {
    Ok = 0,
    InvalidArgument = 2,
    MapsUnavailable = 5,
    SymbolResolutionFailed = 6,
    StackUnavailable = 7,
    MemoryAccessFailed = 8,
    CodePatchFailed = 9,
    RegisterAccessFailed = 10,
    ResumeFailed = 11,
    WaitFailed = 12,
    CallTimeout = 13,
    TargetSignal = 14,
    CodeRestoreFailed = 15,
    DlopenFailed = 16,
    CleanupFailed = 17,
};

struct InjectOutcome {
    InjectCode code = InjectCode::InvalidArgument;
    int error_number = 0;
    int signal_number = 0;
    uintptr_t fault_pc = 0;
    uintptr_t handle = 0;
    bool target_aborted = false;
    std::string stage;
    std::string detail;

    bool ok() const {
        return code == InjectCode::Ok;
    }
};

const char* ToString(InjectCode code);

// Runs remote dlopen on a thread that is already stopped under the caller's ptrace
// control. The caller keeps ownership until this function returns; the target is
// detached on return, or terminated if its state can no longer be restored safely.
InjectOutcome InjectPaused(pid_t target_pid, const std::string& library_path, int timeout_ms);
}  // namespace riskdetect
