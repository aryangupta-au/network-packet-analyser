cmake_minimum_required(VERSION 3.16)
project(network_packet_analyser CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_library(npa_core
  src/types.cpp
  src/parser.cpp
  src/protocols.cpp
  src/flow.cpp
  src/detection.cpp
  src/report.cpp
  src/cli.cpp
)
target_include_directories(npa_core PUBLIC include)
target_compile_options(npa_core PRIVATE -Wall -Wextra -Wpedantic)

add_executable(packet-analyser src/main.cpp)
target_link_libraries(packet-analyser PRIVATE npa_core)

enable_testing()
add_executable(npa-tests tests/test_main.cpp)
target_link_libraries(npa-tests PRIVATE npa_core)
add_test(NAME npa-tests COMMAND npa-tests)
