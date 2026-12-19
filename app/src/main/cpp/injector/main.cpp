#include "remote_inject.h"
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

namespace {
// Prints the line when argument validation fails.
void PrintUsage() {
    std::fprintf(stderr,
                 "usage: injector <pid> <absolute-library-path> [--timeout-ms N]\n");
}
// Accepts only ASCII digits and a positive value up to 60000 ms.
bool GetTime(const char* text, int* value) {
    if (text == nullptr || *text == '\0') {
        return false;
    }
    char* end = nullptr;
    const long parsed = std::strtol(text, &end, 10);
    if (*text < '0' || *text > '9' || *end != '\0' || parsed <= 0 || parsed > 60000) {
        return false;
    }
    *value = (int)parsed;
    return true;
}
}  // namespace
// Command-line entry point: parses PID, path and timeout,
// then delegates the attach/inject/restore sequence to InjectLibrary.
// The return value is the InjectCode enum so callers can detect the failure class.
int main(int argc, char** argv) {
    // Positional arguments plus either no option or a single timeout option.
    if (argc != 3 && argc != 5) {
        PrintUsage();
        return int(riskdetect::InjectCode::kInvalidArgument);
    }
    // must fit the positive range of pid_t on Android.
    char* end = nullptr;
    errno = 0;
    const long pid = std::strtol(argv[1], &end, 10);
    if (errno != 0 || end == argv[1] || *end != '\0' || pid <= 0 || pid > INT32_MAX) {
        PrintUsage();
        return int(riskdetect::InjectCode::kInvalidArgument);
    }
    // Default wait is 5 s.
    int timeout_ms = 5000;
    if (argc == 5) {
        if (std::strcmp(argv[3], "--timeout-ms") != 0 ||
            !GetTime(argv[4], &timeout_ms)) {
            PrintUsage();
            return int(riskdetect::InjectCode::kInvalidArgument);
        }
    }
    // InjectLibrary blocks until success or failure. On success the agent is
    // already loaded and its constructor has returned; on failure the outcome
    // records the exact stage and whether the target had to be terminated.
    const riskdetect::InjectOutcome outcome =
            riskdetect::InjectLibrary(static_cast<pid_t>(pid), argv[2], timeout_ms);
    if (outcome.ok()) {
        std::printf("[INJECT_OK] pid=%ld handle=0x%" PRIxPTR " library=%s\n",
                    pid, outcome.handle, argv[2]);
        std::fprintf(stderr, "[injector] resolved=%s\n", outcome.detail.c_str());
        return 0;
    }
    // Keep the failure fields separate from the raw detail text:
    //   stage  - operation being attempted when it failed (for example patch_resume_instruction)
    //   errno  - system error from ptrace, the loader, or argument validation
    //   signal - stop signal seen at a failed remote call, or 0
    //   pc     - target program counter when it stopped outside the BRK marker
    //   aborted - "yes" means the target was killed because its context was inside
    //             dlopen and could not be safely restored.
    std::fprintf(stderr,
                 "[INJECT_FAIL] code=%d name=%s stage=%s errno=%d(%s) signal=%d "
                 "pc=0x%" PRIxPTR " aborted=%s detail=%s\n",
                 int(outcome.code), riskdetect::ToString(outcome.code),
                 outcome.stage.c_str(), outcome.error_number,
                 outcome.error_number == 0 ? "-" : std::strerror(outcome.error_number),
                 outcome.signal_number, outcome.fault_pc,
                 outcome.target_aborted ? "yes" : "no", outcome.detail.c_str());
    return int(outcome.code);
}
