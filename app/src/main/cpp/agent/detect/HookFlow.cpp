#include "HookFlow.h"
#include "ContentCheck.h"

#include "../report/Report.h"
#include "../rules/PathRule.h"

HookCall OnHookEnter(const char* path, const char* operation, HookCheck check) {
    const char* type = Classify(path);
    return {path, type, operation, check, type != nullptr && IsObservationPath(path)};
}

void OnHookLeave(const HookCall& call, long result, int error) {
    static_cast<void>(error);
    if (call.type == nullptr) {
        return;
    }
    const char* status;
    if (call.observation) {
        // The return value only proves that a probe file was opened/queried.
        // Content checks will upgrade this to Detected/Passed when read hooks
        // and their evaluators are attached.
        status = "Observed";
    } else {
        const bool exists = call.check == HookCheck::Open ? result >= 0 : result == 0;
        status = exists ? "Detected" : "Passed";
    }
    ReportHook(call.type, "Native", status, call.path, call.operation);
    if (call.observation && call.check == HookCheck::Open && result >= 0) {
        TrackContentFd(static_cast<int>(result), call.type, call.path);
    }
}
