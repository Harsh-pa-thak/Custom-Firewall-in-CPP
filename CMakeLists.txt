cmake_minimum_required(VERSION 3.20)

project(Sentinel LANGUAGES CXX)

find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(PCAP QUIET IMPORTED_TARGET libpcap)
endif()

add_executable(sentinel src/main.cpp src/ipv4.cpp src/ethernet.cpp src/frame_parser.cpp src/tcp.cpp)
if(TARGET PkgConfig::PCAP)
    target_sources(sentinel PRIVATE src/pcap_reader.cpp)
    target_link_libraries(sentinel PRIVATE PkgConfig::PCAP)
    target_compile_definitions(sentinel PRIVATE SENTINEL_HAS_PCAP=1)
else()
    message(WARNING "libpcap development files not found: PCAP reader and tests are unavailable")
endif()

target_compile_features(sentinel PRIVATE cxx_std_20)

include(CTest)
if(BUILD_TESTING)
    add_executable(ipv4_tests tests/ipv4_tests.cpp src/ipv4.cpp)
    target_compile_features(ipv4_tests PRIVATE cxx_std_20)
    target_include_directories(ipv4_tests PRIVATE src)
    add_test(NAME ipv4_header_start COMMAND ipv4_tests)
    add_executable(ethernet_tests tests/ethernet_tests.cpp src/ethernet.cpp)
    target_compile_features(ethernet_tests PRIVATE cxx_std_20)
    target_include_directories(ethernet_tests PRIVATE src)
    add_test(NAME ethernet_frame COMMAND ethernet_tests)
    add_executable(frame_parser_tests tests/frame_parser_tests.cpp src/frame_parser.cpp src/ethernet.cpp src/ipv4.cpp src/tcp.cpp)
    target_compile_features(frame_parser_tests PRIVATE cxx_std_20)
    target_include_directories(frame_parser_tests PRIVATE src)
    add_test(NAME ethernet_ipv4_dispatch COMMAND frame_parser_tests)
    add_executable(tcp_tests tests/tcp_tests.cpp src/tcp.cpp)
    target_compile_features(tcp_tests PRIVATE cxx_std_20)
    target_include_directories(tcp_tests PRIVATE src)
    add_test(NAME tcp_header COMMAND tcp_tests)
    add_test(NAME offline_cli COMMAND ${CMAKE_COMMAND}
        -DSENTINEL=$<TARGET_FILE:sentinel> -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_tests.cmake)
    if(TARGET PkgConfig::PCAP)
        add_executable(pcap_reader_tests tests/pcap_reader_tests.cpp src/pcap_reader.cpp)
        target_link_libraries(pcap_reader_tests PRIVATE PkgConfig::PCAP)
        target_compile_features(pcap_reader_tests PRIVATE cxx_std_20)
        target_include_directories(pcap_reader_tests PRIVATE src)
        add_test(NAME pcap_reader COMMAND pcap_reader_tests ${CMAKE_CURRENT_BINARY_DIR}/pcap-test-fixtures)
        add_test(NAME pcap_cli COMMAND ${CMAKE_COMMAND}
            -DSENTINEL=$<TARGET_FILE:sentinel>
            -DREADER_TESTS=$<TARGET_FILE:pcap_reader_tests>
            -DFIXTURE_DIR=${CMAKE_CURRENT_BINARY_DIR}/pcap-cli-fixtures
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/pcap_cli_tests.cmake)
    endif()
endif()
