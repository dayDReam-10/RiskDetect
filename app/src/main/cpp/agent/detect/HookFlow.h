#pragma once

enum class HookCheck {
    Open,
    Exists,
};

struct HookCall {
    const char* path;
    const char* type;
    const char* operation;
    HookCheck check;
    bool observation;
};

HookCall OnHookEnter(const char* path, const char* operation, HookCheck check);
void OnHookLeave(const HookCall& call, long result, int error);
