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
