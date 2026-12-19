cmake_minimum_required(VERSION 3.22.1)
project("riskdetect" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library("native-lib" SHARED native-lib.cpp)

target_link_libraries("native-lib" PRIVATE log)

add_library(agent SHARED agent/agent.cpp)
target_link_libraries(agent PRIVATE log)

add_executable(injector
        injector/main.cpp
        injector/remote_inject.cpp)
target_compile_options(injector PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(injector PRIVATE dl log)

