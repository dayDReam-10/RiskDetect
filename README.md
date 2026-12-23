# RiskDetect

## Overview

RiskDetect is an on-device Android risk-control analysis tool. It observes how an application evaluates risk during startup and runtime across environment state, device state, runtime behavior, and application logic. Observations from Native, Java, SVC, and higher-level checks are grouped into a live on-device report.

| Status | Meaning |
| --- | --- |
| `Detected` | a protected indicator was seen, or a termination action was blocked |
| `Passed` | the check completed without a match |
| `Observed` | the probe was seen, but the result is not final |

## Architecture

### Layout

```text
app/src/main/cpp/
├── agent/
│   ├── agent.cpp
│   ├── engine/
│   │   ├── common/
│   │   │   ├── Arch.h
│   │   │   └── InlineHook.h
│   │   ├── Arm32/
│   │   │   ├── ArtResolver.cpp
│   │   │   └── InlineHook.cpp
│   │   └── Arm64/
│   │       ├── ArtResolver.cpp
│   │       └── InlineHook.cpp
│   └── hooks/
│       ├── Java/
│       │   └── JavaHook.cpp
│       ├── Native/
│       │   └── NativeHook.cpp
│       └── SVC/
│           ├── SVC.h
│           ├── SvcMonitor.cpp
│           └── SvcProbe.cpp
├── gate/
│   └── SpawnGate.cpp
├── injector/
│   ├── remote_inject.cpp
│   └── remote_inject.h
├── report/
│   ├── Report.cpp
│   ├── Report.h
│   └── ReportEvent.cpp
├── rules/
│   ├── PathRule.cpp
│   └── PathRule.h
├── CMakeLists.txt
└── native-lib.cpp
```

| Layer | Module | Responsibility | Connects to |
| --- | --- | --- | --- |
| Control | `app/src/main/java/com/example/riskdetect/` | Target picker, session control, live report view, Markdown export | `GateRunner`, `ReportEvent` |
| Gate | `gate/SpawnGate.cpp` | Command-line entry, zygote fork capture, target filtering, injection handoff | `agent/hooks/SVC`, `injector` |
| SVC | `agent/hooks/SVC/SvcMonitor.cpp` | Defer the zygote seccomp filter, install USER_NOTIF, own the listener, handle syscalls | `report/Report.h` |
| Injection | `injector/remote_inject.cpp` | Remote `dlopen` in a stopped target process and restore its execution state | `libagent.so`, `agent/engine/common/Arch.h` |
| Agent | `agent/agent.cpp` | Layer configuration and hook installation entry | Native, Java hooks |
| Native | `agent/hooks/Native/NativeHook.cpp` | Native hooks, risk event handling, fd/content checks, termination guard | `agent/engine`, `rules`, `report` |
| Java | `agent/hooks/Java/JavaHook.cpp` | ART-level method observation and Java risk classification | `agent/engine`, `report` |
| Engine | `agent/engine/Arm32`, `Arm64`, `common` | ABI-specific inline hooks and ART symbol resolution | Native and Java hooks |
| Reporting | `report/Report.cpp`, `report/Report.h` | Location aggregation, stack collection, readable logs | App report view |
| Reporting | `report/ReportEvent.cpp` | Shared event layout and serialization for Native, Java, and SVC | Gate, SVC, app report view |
| Rules | `rules/PathRule.cpp`, `rules/PathRule.h` | Path, property, command, and port classification | Native hooks, SVC |

## Requirements

- Rooted Android device with `zygote64` (arm64) or `zygote` (armeabi-v7a)
- Android 13 / API 33 verified
- Root helper needs ptrace permission
- SVC observation needs seccomp USER_NOTIF support

## Usage

1. Install and open RiskDetect, then grant root permission
2. Select a target application
3. Select observation layers:
   - `Native`: native hooks, path checks, content checks, termination guard
   - `Java`: ART-level method and Java check observation
   - `SVC`: seccomp USER_NOTIF syscall observation
4. Press `Start Detect`
5. Open the live report, tap a row to expand its stack, and export Markdown when needed

With all observation layers off, `Start Detect` performs a normal launch.

ADB is optional. The installed app works on the device without a computer connected. ADB is useful for development, APK installation, logcat, or wireless debugging.

## Build

Build requirements:

- JDK 17
- Android SDK / NDK matching `app/build.gradle.kts`
- CMake 3.22.1

```bash
./gradlew assembleDebug --offline --no-daemon
```

Install the generated APK with the device's package installer, or with ADB:

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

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
| `RiskDetectEvent: ...` | structured report event |

## Contributing

Issues and pull requests are welcome.

When reporting a problem, include:

- Device model, Android version, and ROM
- Target application and selected observation layers
- Reproduction steps
- Relevant logcat lines, including the session start and the first matching event
- A report sample showing the unexpected result

Keep pull requests focused on one change. Describe the behavior before and after the change, and include the steps used to verify it. For changes to observation or reporting, include a sample event and the resulting report output.

## Author

dayDReam

## License

Apache-2.0
