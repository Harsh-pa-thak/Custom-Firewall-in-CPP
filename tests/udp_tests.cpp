#include "udp.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <variant>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
void expect_error(std::span<const std::uint8_t> data, sentinel::UdpError expected,
                  std::string_view message) {
    const auto result = sentinel::parse_udp_datagram(data);
    const auto* error = std::get_if<sentinel::UdpError>(&result);
    check(error && *error == expected, message);
}
} // namespace

int main() {
    // Source 50000, destination 53, UDP length 11, checksum 0x1234, 3 bytes data.
    std::array<std::uint8_t, 13> data{
        0xc3, 0x50, 0x00, 0x35, 0x00, 0x0b, 0x12, 0x34,
        0xaa, 0xbb, 0xcc, 0xee, 0xff};
    const auto valid = sentinel::parse_udp_datagram(data);
    const auto* header = std::get_if<sentinel::UdpHeader>(&valid);
    check(header && header->source_port == 50000 && header->destination_port == 53 &&
              header->length == 11 && header->checksum == 0x1234 &&
              header->payload_offset == 8 && header->payload_length == 3,
          "network-byte-order fields and UDP length exclude trailing bytes");
    for (std::size_t size = 0; size < 8; ++size) {
        expect_error(std::span{data}.first(size), sentinel::UdpError::truncated_header,
                     "fixed header truncated");
    }
    data[5] = 7;
    expect_error(data, sentinel::UdpError::invalid_length, "length below eight");
    data[4] = 1; data[5] = 0;
    expect_error(data, sentinel::UdpError::truncated_datagram, "network-order length exceeds input");
    data[4] = 0; data[5] = 11;
    expect_error(std::span{data}.first(10), sentinel::UdpError::truncated_datagram,
                 "payload one byte short");
    data[5] = 8; data[6] = data[7] = 0;
    const auto empty = sentinel::parse_udp_datagram(std::span{data}.first(8));
    const auto* empty_header = std::get_if<sentinel::UdpHeader>(&empty);
    check(empty_header && empty_header->payload_length == 0 && empty_header->checksum == 0,
          "minimum datagram and zero checksum");
    return failures == 0 ? 0 : 1;
}
