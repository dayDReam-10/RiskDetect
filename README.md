# RiskDetect

RiskDetect is an on-device early-stage injection toolkit for rooted Android devices. It combines a lightweight spawn gate with a remote loader to suspend an application process before application code runs and inject a custom agent into it.

## Overview

RiskDetect separates early-stage injection into three stages: process capture, payload injection, and execution handoff.

- **Spawn gate**: observes child processes created by `zygote64` and suspends the selected target after early process initialization.
- **Injection core**: performs remote `dlopen` from the suspended context to load `libagent.so`, then restores the original execution state.
- **Execution handoff**: releases all non-target processes and resumes the target from the suspension point.

## Architecture

```text
RiskDetect App
       │  select target
       ▼
  spawn_gate
       │  fork event
       ▼
  InjectCore ──► libagent.so
       │
       ▼
  target process resumes
```

`spawn_gate`, `InjectCore`, and `libagent.so` have separate responsibilities: the gate discovers and isolates the target, the injection core loads the agent, and the agent runs inside the target process.

## How It Works

1. **Fork observation**  
   `spawn_gate` locates `zygote64` and attaches to its fork events with ptrace. New child processes are automatically placed under the tracer without interrupting unrelated applications.

2. **Target identification**  
   The gate follows early system calls made by each child. After the UID transition completes, it filters children by the target UID. After the process name is set, it verifies the main process name to exclude secondary processes that share the same UID.

3. **Early injection**  
   Once the target is confirmed, the gate releases `zygote64` and all other children while keeping only the target suspended. `InjectPaused` invokes `dlopen` in the target context, loads `libagent.so`, and restores the original registers and instruction.

4. **Resume**  
   The target is detached from ptrace and continues its startup sequence with the agent already mapped into the process.

## Modules

| Module | Path | Responsibility |
| --- | --- | --- |
| Android App | `app/src/main/java/com/example/riskdetect/` | Application list, search, and launch entry |
| Spawn Gate | `app/src/main/cpp/gate/` | Zygote observation, target selection, process lifecycle control |
| Inject Core | `app/src/main/cpp/injector/` | arm64 remote `dlopen` and context restoration |
| Agent | `app/src/main/cpp/agent/` | In-process module loaded into the target |

## License

Licensed under the [Apache License 2.0](LICENSE).
