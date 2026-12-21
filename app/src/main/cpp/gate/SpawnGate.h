#pragma once

#include <sys/types.h>

#include <string>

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

// Arms a fork gate on zygote64 and follows its children until the target's
// process name is set. After releasing every other tracee, it hands the still
// stopped target to InjectPaused to load libraryPath, then reports the result.
GateResult RunGate(uid_t targetUid, const std::string& processName,
                   const std::string& libraryPath, int timeoutMs, bool useSvc);

}  // namespace riskdetect
