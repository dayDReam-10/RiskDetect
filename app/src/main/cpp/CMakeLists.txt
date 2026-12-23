cmake_minimum_required(VERSION 3.22.1)
project("riskdetect" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library("native-lib" SHARED native-lib.cpp)

target_link_libraries("native-lib" PRIVATE log)

# Shared report protocol and path rules are linked by both agent and gate.
add_library(risk_protocol STATIC report/ReportEvent.cpp)
target_include_directories(risk_protocol PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(risk_protocol PRIVATE -Wall -Wextra -Wpedantic)

add_library(risk_rules STATIC rules/PathRule.cpp)
target_include_directories(risk_rules PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(risk_rules PRIVATE -Wall -Wextra -Wpedantic)

add_library(agent SHARED agent/agent.cpp)
target_include_directories(agent PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_sources(agent PRIVATE
        agent/hooks/Native/NativeHook.cpp
        agent/hooks/Java/JavaHook.cpp
        report/Report.cpp)
target_link_libraries(agent PRIVATE dl log risk_protocol risk_rules)

if(ANDROID_ABI STREQUAL "arm64-v8a")
    target_sources(agent PRIVATE
            agent/engine/Arm64/InlineHook.cpp
            agent/engine/Arm64/ArtResolver.cpp)
else()
    target_sources(agent PRIVATE
            agent/engine/Arm32/InlineHook.cpp
            agent/engine/Arm32/ArtResolver.cpp)
endif()

# Remote dlopen implementation, injectable only into a thread the caller stopped.
add_library(InjectCore STATIC injector/remote_inject.cpp)
target_include_directories(InjectCore PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(InjectCore PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(InjectCore PUBLIC dl log)

# Zygote fork gate and command-line entry point.
add_executable(spawn_gate
        gate/SpawnGate.cpp
        agent/hooks/SVC/SvcMonitor.cpp)
target_include_directories(spawn_gate PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(spawn_gate PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(spawn_gate PRIVATE InjectCore log risk_protocol risk_rules)

# Package the helper as an extracted native library so the App can execute it.
set(SpawnGateStageDir "${CMAKE_CURRENT_SOURCE_DIR}/../../../build/generated/spawnGateJniLibs/${ANDROID_ABI}")
add_custom_command(TARGET spawn_gate POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${SpawnGateStageDir}"
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:spawn_gate>" "${SpawnGateStageDir}/libspawn_gate.so"
        COMMENT "Staging spawn_gate as libspawn_gate.so")

if(ANDROID_ABI STREQUAL "arm64-v8a")
    add_executable(svc_probe agent/hooks/SVC/SvcProbe.cpp)
endif()
