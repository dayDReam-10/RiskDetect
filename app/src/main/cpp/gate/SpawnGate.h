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
};

const char* ToString(GateResult result);

// Observe-only spawn gate. Arms PTRACE_O_TRACEFORK on zygote64, follows its
// children until the target's process name is set, prints what it observed, then
// detaches every tracee. It does not load an agent or otherwise modify the target.
GateResult ObserveSpawn(uid_t targetUid, const std::string& processName, int timeoutMs);

}  // namespace riskdetect
