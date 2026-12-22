#include "MapsSpoof.h"

#include <android/log.h>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

constexpr const char* BaselinePath = "/data/local/tmp/riskdetect_maps.txt";

std::string& Baseline() {
    static std::string baseline;
    return baseline;
}

}  // namespace

void LoadMapsBaseline() {
    std::string& baseline = Baseline();
    baseline.clear();
    FILE* file = std::fopen(BaselinePath, "r");
    if (file == nullptr) {
        __android_log_write(ANDROID_LOG_INFO, "RiskDetectMaps", "BASELINE_MISSING");
        return;
    }
    char buffer[4096];
    size_t count;
    while ((count = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
        baseline.append(buffer, count);
    }
    std::fclose(file);
    __android_log_print(ANDROID_LOG_INFO, "RiskDetectMaps",
                        "BASELINE_%s bytes=%zu",
                        baseline.empty() ? "EMPTY" : "READY", baseline.size());
}

bool HasMapsBaseline() {
    return !Baseline().empty();
}

size_t ReadMapsBaseline(off64_t offset, void* buffer, size_t count) {
    const std::string& baseline = Baseline();
    if (buffer == nullptr || count == 0 || offset < 0 ||
        static_cast<size_t>(offset) >= baseline.size()) {
        return 0;
    }
    const size_t available = baseline.size() - static_cast<size_t>(offset);
    const size_t take = count < available ? count : available;
    std::memcpy(buffer, baseline.data() + static_cast<size_t>(offset), take);
    return take;
}
