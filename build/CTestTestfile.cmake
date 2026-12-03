# CMake generated Testfile for 
# Source directory: /home/anafterburner/Code/Firewall
# Build directory: /home/anafterburner/Code/Firewall/build
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test([=[ipv4_header_start]=] "/home/anafterburner/Code/Firewall/build/ipv4_tests")
set_tests_properties([=[ipv4_header_start]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/anafterburner/Code/Firewall/CMakeLists.txt;14;add_test;/home/anafterburner/Code/Firewall/CMakeLists.txt;0;")
add_test([=[ethernet_frame]=] "/home/anafterburner/Code/Firewall/build/ethernet_tests")
set_tests_properties([=[ethernet_frame]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/anafterburner/Code/Firewall/CMakeLists.txt;18;add_test;/home/anafterburner/Code/Firewall/CMakeLists.txt;0;")
add_test([=[ethernet_ipv4_dispatch]=] "/home/anafterburner/Code/Firewall/build/frame_parser_tests")
set_tests_properties([=[ethernet_ipv4_dispatch]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/anafterburner/Code/Firewall/CMakeLists.txt;22;add_test;/home/anafterburner/Code/Firewall/CMakeLists.txt;0;")
add_test([=[offline_cli]=] "/usr/bin/cmake" "-DSENTINEL=/home/anafterburner/Code/Firewall/build/sentinel" "-P" "/home/anafterburner/Code/Firewall/tests/cli_tests.cmake")
set_tests_properties([=[offline_cli]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/anafterburner/Code/Firewall/CMakeLists.txt;23;add_test;/home/anafterburner/Code/Firewall/CMakeLists.txt;0;")
