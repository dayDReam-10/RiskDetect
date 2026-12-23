#pragma once

#include <asm/ptrace.h>
#include <sys/types.h>

#include "agent/engine/common/Arch.h"

bool ReplaceSeccompInstall(pid_t tid, NativeRegs* registers);
bool FinishSeccompInstall(pid_t tid, NativeRegs* registers);
bool RestoreOriginalFilter(pid_t tid);
bool StartTargetMonitor(pid_t targetPid);
void WaitForMonitor();
