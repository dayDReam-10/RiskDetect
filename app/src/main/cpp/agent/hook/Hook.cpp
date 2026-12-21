#include "Hook.h"

#include <android/log.h>

bool InstallNativeHooks();

namespace {

const HookItem Hooks[] = {
        {"native", HookStage::Native, InstallNativeHooks},
        // Java hooks will register their layer installer here later.
        {nullptr, HookStage::Native, nullptr},
};

}  // namespace

bool InstallHooks(HookStage stage) {
    bool allInstalled = true;
    for (const HookItem& hook : Hooks) {
        if (hook.name == nullptr) {
            break;
        }
        if (hook.stage != stage) {
            continue;
        }
        const bool installed = hook.install != nullptr && hook.install();
        __android_log_print(installed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
                            "RiskDetectHook",
                            installed ? "installed: %s" : "install failed: %s",
                            hook.name);
        allInstalled = installed && allInstalled;
    }
    return allInstalled;
}
