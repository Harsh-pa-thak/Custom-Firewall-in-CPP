cmake_minimum_required(VERSION 3.20)

project(Sentinel LANGUAGES CXX)

add_executable(sentinel src/main.cpp src/ipv4.cpp)

target_compile_features(sentinel PRIVATE cxx_std_20)

include(CTest)
if(BUILD_TESTING)
    add_executable(ipv4_tests tests/ipv4_tests.cpp src/ipv4.cpp)
    target_compile_features(ipv4_tests PRIVATE cxx_std_20)
    target_include_directories(ipv4_tests PRIVATE src)
    add_test(NAME ipv4_header_start COMMAND ipv4_tests)
endif()
