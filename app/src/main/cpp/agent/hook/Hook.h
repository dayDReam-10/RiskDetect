#pragma once

enum class HookStage {
    Native,
    Java,
};

struct HookItem {
    const char* name;
    HookStage stage;
    bool (*install)();
};

bool InstallHooks(HookStage stage);
