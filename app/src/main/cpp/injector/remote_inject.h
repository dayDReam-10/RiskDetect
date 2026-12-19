#pragma once
#include <sys/types.h>
#include <cstdint>
#include <string>

namespace riskdetect {

enum class InjectCode : int {
    kOk = 0,
    kInvalidArgument = 2,
    kThreadEnumerationFailed = 3,
    kThreadStopFailed = 4,
    kMapsUnavailable = 5,
    kSymbolResolutionFailed = 6,
    kStackUnavailable = 7,
    kMemoryAccessFailed = 8,
    kCodePatchFailed = 9,
    kRegisterAccessFailed = 10,
    kResumeFailed = 11,
    kWaitFailed = 12,
    kCallTimeout = 13,
    kTargetSignal = 14,
    kCodeRestoreFailed = 15,
    kDlopenFailed = 16,
    kCleanupFailed = 17,
};

struct InjectOutcome {
    InjectCode code = InjectCode::kInvalidArgument;
    int error_number = 0;
    int signal_number = 0;
    uintptr_t fault_pc = 0;
    uintptr_t handle = 0;
    bool target_aborted = false;
    std::string stage;
    std::string detail;

    bool ok() const {
        return code == InjectCode::kOk;
    }
};

const char* ToString(InjectCode code);
// Attaches to all threads of target_pid, calls dlopen(library_path, RTLD_NOW)
// on the main thread, restores its original context and detaches.

InjectOutcome InjectLibrary(pid_t target_pid, const std::string& library_path, int timeout_ms);
}  // namespace riskdetect

