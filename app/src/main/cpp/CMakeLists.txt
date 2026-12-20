cmake_minimum_required(VERSION 3.22.1)
project("riskdetect" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library("native-lib" SHARED native-lib.cpp)

target_link_libraries("native-lib" PRIVATE log)

# Minimal agent payload: its constructor only writes the AGENT_READY marker.
add_library(agent SHARED agent/agent.cpp)
target_link_libraries(agent PRIVATE log)

# Remote dlopen implementation, injectable only into a thread the caller stopped.
add_library(InjectCore STATIC injector/remote_inject.cpp)
target_compile_options(InjectCore PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(InjectCore PUBLIC dl log)

# Observe-only zygote fork gate and command-line entry point.
add_executable(spawn_gate
        gate/main.cpp
        gate/SpawnGate.cpp)
target_compile_options(spawn_gate PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(spawn_gate PRIVATE InjectCore)
