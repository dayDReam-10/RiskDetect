#pragma once

void ReportBlockedExit(const char* operation, int detail);
bool ShouldBlockKill(int pid, int signal);
bool IsFatalSignal(int signal);
