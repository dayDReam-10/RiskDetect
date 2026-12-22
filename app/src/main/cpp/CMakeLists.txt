cmake_minimum_required(VERSION 3.22.1)
project("riskdetect" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library("native-lib" SHARED native-lib.cpp)

target_link_libraries("native-lib" PRIVATE log)

# Minimal agent payload: its constructor only writes the AGENT_READY marker.
add_library(agent SHARED agent/agent.cpp)
target_sources(agent PRIVATE
        agent/hook/Hook.cpp
        agent/detect/ContentCheck.cpp
        agent/detect/HookFlow.cpp
        agent/detect/MapsSpoof.cpp
        agent/detect/TerminationGuard.cpp
        common/ReportEvent.cpp
        agent/hook/NativeHook.cpp
        agent/hook/engine/InlineHook.cpp
        agent/report/Report.cpp
        agent/rules/PathRule.cpp)
target_link_libraries(agent PRIVATE dl log)

# Remote dlopen implementation, injectable only into a thread the caller stopped.
add_library(InjectCore STATIC injector/remote_inject.cpp)
target_compile_options(InjectCore PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(InjectCore PUBLIC dl log)

# Zygote fork gate and command-line entry point.
add_executable(spawn_gate
        gate/main.cpp
        gate/SpawnGate.cpp
        gate/SvcMonitor.cpp
        agent/rules/PathRule.cpp
        common/ReportEvent.cpp)
target_compile_options(spawn_gate PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(spawn_gate PRIVATE InjectCore log)

# Package the helper as an extracted native library so the App can execute it.
set(SpawnGateStageDir "${CMAKE_CURRENT_SOURCE_DIR}/../../../build/generated/spawnGateJniLibs/arm64-v8a")
add_custom_command(TARGET spawn_gate POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${SpawnGateStageDir}"
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:spawn_gate>" "${SpawnGateStageDir}/libspawn_gate.so"
        COMMENT "Staging spawn_gate as libspawn_gate.so")

add_executable(svc_probe gate/SvcProbe.cpp)
