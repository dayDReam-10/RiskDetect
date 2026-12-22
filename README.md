# RiskDetect

RiskDetect is an on-device Android tool for looking at the checks an app runs while it starts. It does not patch the target APK. A root helper stops the selected process at the end of zygote specialization, loads a small native agent, and lets you watch what the app checks, where the check came from, and what it returned.

RiskDetect focuses on Android security research and startup protection-check analysis.

## Overview

A single startup can contain many small checks: looking for root binaries, reading `/proc/self/maps`, scanning thread status files, calling `getprop`, or trying to terminate the process when something looks wrong. RiskDetect keeps these observations on the device and groups them into a readable session report.

The report distinguishes three cases:

- `Detected`: a protected indicator was seen, or a termination action was blocked
- `Passed`: the check ran and did not find what it was looking for
- `Observed`: the call was seen, but it is not enough to decide the final result

Each entry keeps the layer, call site, path, operation, count, and stack. Reports can be exported as Markdown.

## Architecture

| Layer | Module | Responsibility | Connects to |
| --- | --- | --- | --- |
| Control | `app/src/main/java/com/example/riskdetect/` | Target picker, session control, live report view, Markdown export | `GateRunner`, `ReportEvent` |
| Gate | `gate/SpawnGate.*` | Find `zygote64`, capture children, filter by UID and process name, hold the target | `SvcMonitor`, `InjectPaused` |
| Gate | `gate/SvcMonitor.*` | Defer the zygote seccomp filter, install USER_NOTIF, own the listener, handle syscalls | `SpawnGate`, `ReportEvent` |
| Injection | `injector/RemoteInject` | Remote `dlopen` in a stopped ARM64 process and restore its execution state | `libagent.so` |
| Agent | `agent/hook` | Hook registry, Native wrappers, inline trampoline engine | `agent/rules` |
| Agent | `agent/detect` | Enter/Leave decisions, fd and content checks, termination guard, maps baseline mode | `agent/report` |
| Agent | `agent/rules` | Path to checkpoint classification | Hook and detect modules |
| Reporting | `agent/report` | Location aggregation, stack collection, readable logs | `common/ReportEvent` |
| Reporting | `common/ReportEvent` | Shared event layout and serialization for Native and SVC | App report view |

The gate manages process lifecycle. The injector loads a library into a stopped thread. Decision logic lives in the agent.

## How it works

### Spawn gate

`spawn_gate` scans `/proc/*/cmdline` and `/proc/*/comm` for `zygote64`, preferring a child of PID 1. It attaches with `PTRACE_SEIZE` and `PTRACE_O_TRACEFORK`, so forked children are automatically placed under the tracer.

The gate resumes zygote immediately after a fork event and follows the new child. Each traced child is driven with `PTRACE_SYSCALL`, which gives an entry stop and an exit stop for every system call.

Target matching uses two points from the Android specialization path:

1. After `setresuid` succeeds, read the UID from `/proc/<tid>/status`
2. After `prctl(PR_SET_NAME)` exits, read `/proc/<tid>/comm` and compare it with the expected process name using Android's 15-byte truncation rule

At the `PR_SET_NAME` exit stop, the target has its final UID, SELinux domain, and thread name, but application code has not run. The target stays stopped at this point while everything else is released.

### Remote injection

`InjectPaused` resolves `dlopen` in the target process, writes the agent path into target memory, installs a temporary remote call, and restores the original registers, stack, and code when the call returns. The target is then detached and continues startup with `libagent.so` already mapped.

The agent constructor installs Native hooks before returning to the target.

### Native hooks

The inline hook engine writes a 16-byte absolute jump at a function entry:

```asm
LDR x16, [PC, #8]
BR  x16
.quad replacement
```

The first 16 bytes of the target are copied to a trampoline. The wrapper calls the original through `OldXxx`, which points to that trampoline. The trampoline executes the displaced instructions and jumps to the rest of the target function.

Native hooks are split between two ideas:

- `agent/hook` decides how a function is replaced and how the original is called
- `agent/detect` decides what the call means

`HookFlow` handles the Enter/Leave sequence. The entry side classifies the path and keeps call context. The leave side uses the return value, `errno`, and path type to produce `Detected`, `Passed`, or `Observed`.

File APIs covered by the hook layer include `open`, `openat`, `access`, `stat`, `fstatat`, `read`, `pread64`, `close`, and `readlinkat`.

### Content checks

Content checks cover files such as `/proc/self/maps` and `/proc/self/task/<tid>/status`, where a successful open is followed by a check on the file contents.

`ContentCheck` keeps a small table of tracked descriptors. When a maps or status file is opened, the fd is registered with its path and check type. On `read` and `pread64`, the buffer is scanned for the relevant signatures. A short tail is kept so a signature split across two reads is still found. Hitting a signature reports `Detected`; finishing without a match reports `Passed`.

Descriptors are removed on `close`. Untracked descriptors pass through to the original libc function.

### SVC mode

SVC mode adds an observer at the syscall layer. The ordering is the interesting part: Android specialization installs the zygote seccomp filter before dropping privileges and before setting the process name, while the observation filter is installed after the target is known.

The gate handles that by intercepting the original seccomp installation. At syscall entry, it copies the BPF program and flags into `SavedFilter`, changes the syscall number to `getpid`, and at syscall exit restores the original number and sets `x0 = 0`. The target thinks the original filter was installed and continues its specialization.

After the target is matched, the gate runs the following sequence while the target is stopped:

```text
PR_SET_NO_NEW_PRIVS
seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, our BPF)
pidfd_open + pidfd_getfd to duplicate the listener into the gate
restore the saved zygote BPF
start the supervisor thread
close the target-side listener fd
```

The supervisor handles `openat`, `exit`/`exit_group`, and fatal-signal syscalls. `openat` is reported as `Observed` and continued. Exit syscalls are reported and completed with a synthetic success so the process stays alive. Fatal self-signals return `-EPERM`. Non-fatal signals continue normally.

### Termination guard

The Native agent also hooks libc termination paths:

```text
exit, _exit, abort, quick_exit
kill, raise, tgkill, tkill, pthread_kill, sigqueue
```

Calls that would terminate the current process are reported as `Exit` events. The wrapper returns without calling the original function, or returns `-1` with `EPERM` for signals. The goal is to keep the target alive long enough to observe the next protection check.

### Report model

Native and SVC produce `RiskDetectEvent` records with the same fields:

```text
type, layer, status, times, pid, tid, location, path, operation, stack
```

The report UI groups entries by `type + layer + status + location + path + operation`. The count comes from the event source. Process and thread IDs are metadata and do not split a group.

The app reads the session's logcat events starting from the session timestamp. Human-readable `RiskDetectReport` lines are throttled, while structured events are sent on every update so the displayed count stays current.

## Compatibility

Android 13 is the verified baseline.

| Item | Requirement / verified baseline |
| --- | --- |
| ABI | `arm64-v8a` |
| Zygote | `zygote64` |
| Root | Root with ptrace permissions through DAC, SELinux MAC, and Yama; verified with Magisk `su` |
| Android | Android 13 / API 33 verified |
| App SDK | `minSdk 33`, `targetSdk 36`, `compileSdk 36` |
| Toolchain | JDK 17, NDK `28.2.13676358`, CMake `3.22.1` |
| Kernel | ptrace, zygote, and seccomp paths verified on Linux 5.10 |
| SVC | `seccomp` USER_NOTIF, `SECCOMP_FILTER_FLAG_NEW_LISTENER`, `pidfd_open`, `pidfd_getfd` |

The gate depends on the Android ART specialization order:

```text
seccomp install -> setresuid -> setcontext -> PR_SET_NAME
```

On another Android release or vendor ROM, verify that order, the syscall numbers, the seccomp policy, and the SELinux ptrace rules. The flow applies to arm64 Android devices that satisfy these platform requirements.

## Build

Build requirements:

- JDK 17
- Android SDK / NDK matching `app/build.gradle.kts`
- CMake 3.22.1

```bash
./gradlew assembleDebug --offline --no-daemon
```

Native outputs:

- `libagent.so`: the agent injected into the target process
- `libspawn_gate.so`: the root helper, built as `spawn_gate` and packaged under a JNI library name

`useLegacyPackaging = true` makes the helper and agent extract into the native library directory, so `su` can execute the helper and the injector can pass an agent file path to `dlopen`.

## Usage

1. Install and open RiskDetect, then grant root permission
2. Select a target application
3. Select observation layers:
   - `Native`: native hooks, path checks, content checks, termination guard
   - `SVC`: seccomp USER_NOTIF syscall observation
4. Optionally enable the maps baseline switch on the Home screen
5. Press `Start Detect`
6. Open the live report, tap a row to expand its stack, and export Markdown when needed

With both Native and SVC off, `Start Detect` performs a normal launch.

ADB is optional. The installed app works on the device without a computer connected. ADB is useful for development, APK installation, logcat, or wireless debugging.

## Logs

Useful logcat tags:

```bash
adb logcat -s RiskDetectGate RiskDetectHook RiskDetectAgent RiskDetectEvent
```

| Log | Meaning |
| --- | --- |
| `TARGET pid=...` | the gate matched the target process |
| `INJECT_OK` | remote `dlopen` succeeded |
| `SVC_ACTIVE` | the seccomp supervisor is active |
| `RiskDetectHook: installed: ...` | a Native hook was installed |
| `RiskDetectMaps: BASELINE_READY` | maps baseline loaded |
| `RiskDetectEvent: ...` | structured report event |

## Repository layout

```text
app/src/main/cpp/
├── agent/
│   ├── hook/          hook registry, Native wrappers, inline trampoline
│   ├── detect/        Enter/Leave, content checks, maps baseline, termination guard
│   ├── rules/         path classification
│   └── report/        stacks, counts, readable logs
├── common/            report event layout and serialization
├── gate/              SpawnGate, SvcMonitor, command-line entry
└── injector/          remote dlopen

app/src/main/java/com/example/riskdetect/
├── MainActivity.java
├── GateRunner.java
├── ReportReader.java
├── ReportItem.java / ReportAdapter.java
└── AppEntry.java / AppListAdapter.java
```

New hooks belong in `agent/hook`, evaluation and policy in `agent/detect`, shared path rules in `agent/rules`, and report formatting in `common` and `agent/report`.

## Author

dayDReam

## License

Apache-2.0
