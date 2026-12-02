cmake_minimum_required(VERSION 3.20)

project(Sentinel LANGUAGES CXX)

add_executable(sentinel src/main.cpp)

target_compile_features(sentinel PRIVATE cxx_std_20)