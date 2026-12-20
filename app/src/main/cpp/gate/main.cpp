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
                 "usage: spawn_gate <uid> <process-name> [--timeout-ms N]\n");
}

// Strict unsigned decimal parser used for both the UID and the timeout option.
// The whole string must be numeric and the result must fit maxValue.
bool ParseUnsigned(const char* text, unsigned long long maxValue, unsigned long long* value) {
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

// Command-line entry point for the observe-only gate:
//   spawn_gate <uid> <process-name> [--timeout-ms N]
// It prints timing and stage lines to stdout and exits with GateResult as the code.
int main(int argc, char** argv) {
    if (argc != 3 && argc != 5) {
        PrintUsage();
        return static_cast<int>(riskdetect::GateResult::InvalidArgument);
    }

    unsigned long long uid = 0;
    if (!ParseUnsigned(argv[1], UINT_MAX, &uid)) {
        PrintUsage();
        return static_cast<int>(riskdetect::GateResult::InvalidArgument);
    }

    // Default 8 s is enough for a normal cold start and an Android root prompt.
    int timeoutMs = 8000;
    if (argc == 5) {
        if (std::strcmp(argv[3], "--timeout-ms") != 0) {
            PrintUsage();
            return static_cast<int>(riskdetect::GateResult::InvalidArgument);
        }
        unsigned long long parsedTimeout = 0;
        if (!ParseUnsigned(argv[4], 60000, &parsedTimeout) || parsedTimeout == 0) {
            PrintUsage();
            return static_cast<int>(riskdetect::GateResult::InvalidArgument);
        }
        timeoutMs = static_cast<int>(parsedTimeout);
    }

    if (argv[2][0] == '\0') {
        PrintUsage();
        return static_cast<int>(riskdetect::GateResult::InvalidArgument);
    }

    // No content to inject in this version: the gate only stops, identifies and logs.
    const riskdetect::GateResult result = riskdetect::ObserveSpawn(
            static_cast<uid_t>(uid), argv[2], timeoutMs);
    std::fprintf(stdout, "RESULT=%s code=%d\n", riskdetect::ToString(result),
                 static_cast<int>(result));
    std::fflush(stdout);
    return static_cast<int>(result);
}
