#include "hook/Hook.h"
#include "detect/MapsSpoof.h"

#include <android/log.h>
#include <cstdio>
#include <unistd.h>

__attribute__((constructor))
static void on_agent_loaded() {
    char message[96];
    // Include both IDs so logcat shows which target process and thread loaded us.
    std::snprintf(message, sizeof(message), "AGENT_READY pid=%d tid=%d", getpid(), gettid());
    // Observable proof of load: tag=RiskDetectAgent, message starts with AGENT_READY.
    __android_log_write(ANDROID_LOG_INFO, "RiskDetectAgent", message);

    LoadMapsBaseline();
    if (!InstallHooks(HookStage::Native)) {
        __android_log_write(ANDROID_LOG_ERROR, "RiskDetectAgent", "HOOK_INSTALL_FAILED");
    }
}
