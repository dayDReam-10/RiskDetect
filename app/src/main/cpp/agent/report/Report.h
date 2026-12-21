#pragma once

// Records one protection-check result and prints it in the standard format.
// Caller frames inside libagent.so are skipped when selecting the location.
void ReportHook(const char* type, const char* layer, const char* status,
                const char* path, const char* operation);
