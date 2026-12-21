#pragma once

#include <asm/ptrace.h>
#include <sys/types.h>

// Called at a child's syscall-entry stop. If the child is about to install the
// zygote seccomp filter, save that program and replace the syscall with a
// harmless one so installation can be deferred until the target is known.
bool ReplaceSeccompInstall(pid_t tid, user_pt_regs* registers);

// Called at the matching syscall-exit stop. Reports success to the child for the
// deferred seccomp installation.
bool FinishSeccompInstall(pid_t tid, user_pt_regs* registers);

// Installs the saved zygote filter on a still-stopped child exactly once.
bool RestoreOriginalFilter(pid_t tid);

// Installs the USER_NOTIF openat filter on the selected target, starts the root
// supervisor thread, and then restores the saved zygote filter.
bool StartTargetMonitor(pid_t targetPid);

// Blocks until the supervisor's listener is closed by target exit.
void WaitForMonitor();
