#include "tcp.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <variant>
#include <vector>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
void expect_error(std::span<const std::uint8_t> input, sentinel::TcpError expected,
                  std::string_view message) {
    const auto result = sentinel::parse_tcp_segment(input);
    const auto* error = std::get_if<sentinel::TcpError>(&result);
    check(error && *error == expected, message);
}
} // namespace

int main() {
    std::array<std::uint8_t, 27> segment{
        0xc3, 0x50, 0x01, 0xbb, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xab, 0xcd, 0xef, 0x60, 0x12, 0x10, 0x00,
        0x12, 0x34, 0x56, 0x78, 1, 1, 0, 0, 0xaa, 0xbb, 0xcc};
    const auto result = sentinel::parse_tcp_segment(segment);
    const auto* header = std::get_if<sentinel::TcpHeader>(&result);
    check(header && header->source_port == 50000 && header->destination_port == 443 &&
              header->sequence_number == 0x01234567 && header->acknowledgment_number == 0x89abcdef &&
              header->header_length == 24 && header->flags == 0x12 && header->window_size == 4096 &&
              header->checksum == 0x1234 && header->urgent_pointer == 0x5678 &&
              header->options == std::vector<std::uint8_t>{1, 1, 0, 0} &&
              header->payload_offset == 24 && header->payload_length == 3,
          "fields, SYN+ACK flags, options and payload bounds");
    for (std::size_t size = 0; size < 20; ++size) {
        expect_error(std::span{segment}.first(size), sentinel::TcpError::truncated_header,
                     "fixed header truncated");
    }
    expect_error(std::span{segment}.first(23), sentinel::TcpError::truncated_header,
                 "header options truncated");
    segment[12] = 0x40;
    expect_error(segment, sentinel::TcpError::invalid_header_length,
                 "data offset below minimum");
    segment[12] = 0x50;
    const auto minimum = sentinel::parse_tcp_segment(std::span{segment}.first(20));
    const auto* minimum_header = std::get_if<sentinel::TcpHeader>(&minimum);
    check(minimum_header && minimum_header->header_length == 20 && minimum_header->payload_length == 0,
          "minimum header without payload");
    for (const std::uint8_t flags : {0x01, 0x02, 0x04, 0x10, 0xff}) {
        segment[13] = flags;
        const auto flagged = sentinel::parse_tcp_segment(segment);
        const auto* parsed = std::get_if<sentinel::TcpHeader>(&flagged);
        check(parsed && parsed->flags == flags, "flag byte preserved");
    }
    std::array<std::uint8_t, 60> maximum{};
    maximum[12] = 0xf0;
    const auto maximum_result = sentinel::parse_tcp_segment(maximum);
    const auto* maximum_header = std::get_if<sentinel::TcpHeader>(&maximum_result);
    check(maximum_header && maximum_header->header_length == 60 && maximum_header->options.size() == 40,
          "maximum header length");
    return failures == 0 ? 0 : 1;
}
