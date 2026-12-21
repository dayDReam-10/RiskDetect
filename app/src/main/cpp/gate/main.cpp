#include "SpawnGate.h"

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
