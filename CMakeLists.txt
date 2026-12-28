cmake_minimum_required(VERSION 3.20)
project(mini_ids LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_options(-Wall -Wextra -Wpedantic)

add_executable(mini_ids
        src/main.cpp
        src/packet_ingester.cpp
        src/protocolParser.cpp
        include/protocolParser.h
        include/ahoCorasick.h
        src/ahoCorasick.cpp
        include/tracker.h
        src/tracker.cpp
        include/detector.h
        src/detector.cpp
        include/alertManager.h
        src/alertManager.cpp
)

target_include_directories(mini_ids PRIVATE include)