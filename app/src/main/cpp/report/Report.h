#pragma once

#include <cstddef>

struct ReportEvent {
    const char* type;
    const char* layer;
    const char* status;
    unsigned int times;
    int pid;
    int tid;
    const char* location;
    const char* path;
    const char* operation;
    const char* const* stack;
    size_t stackCount;
};

int FormatReportEvent(char* output, size_t capacity, const ReportEvent& event);

// Records one protection-check result and prints it in the standard format.
// Caller frames inside libagent.so are skipped when selecting the location.
void ReportHook(const char* type, const char* layer, const char* status,
                const char* path, const char* operation);
