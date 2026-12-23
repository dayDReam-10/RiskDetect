#include <android/log.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

bool InstallNativeHooks();
bool InstallJavaHooks();


namespace {

// ================= Layer configuration =================
constexpr const char* ConfigPath = "/data/local/tmp/riskdetect/layers.conf";
bool NativeEnabled = true;
bool JavaEnabled = false;

}  // namespace

void LoadLayerConfig() {
    bool native = true;
    bool java = false;
    FILE* file = std::fopen(ConfigPath, "r");
    if (file != nullptr) {
        char line[64];
        while (std::fgets(line, sizeof(line), file) != nullptr) {
            if (std::strncmp(line, "native=", 7) == 0) {
                native = std::atoi(line + 7) != 0;
            } else if (std::strncmp(line, "java=", 5) == 0) {
                java = std::atoi(line + 5) != 0;
            }
        }
        std::fclose(file);
    }
    NativeEnabled = native;
    JavaEnabled = java;
}

bool NativeLayerEnabled() {
    return NativeEnabled;
}

bool JavaLayerEnabled() {
    return JavaEnabled;
}

bool LayerEnabled(const char* layer) {
    if (layer != nullptr && std::strcmp(layer, "Java") == 0) {
        return JavaEnabled;
    }
    if (layer != nullptr && std::strcmp(layer, "Native") == 0) {
        return NativeEnabled;
    }
    return true;
}

__attribute__((constructor))
static void on_agent_loaded() {
    char message[96];
    // Include both IDs so logcat shows which target process and thread loaded us.
    std::snprintf(message, sizeof(message), "AGENT_READY pid=%d tid=%d", getpid(), gettid());
    // Observable proof of load: tag=RiskDetectAgent, message starts with AGENT_READY.
    __android_log_write(ANDROID_LOG_INFO, "RiskDetectAgent", message);

    LoadLayerConfig();
    if (NativeLayerEnabled() && !InstallNativeHooks()) {
        __android_log_write(ANDROID_LOG_ERROR, "RiskDetectAgent", "NATIVE_HOOK_INSTALL_FAILED");
    }
    if (JavaLayerEnabled() && !InstallJavaHooks()) {
        __android_log_write(ANDROID_LOG_ERROR, "RiskDetectAgent", "JAVA_HOOK_INSTALL_FAILED");
    }
}
