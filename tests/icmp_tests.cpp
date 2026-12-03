#include "icmp.hpp"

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
void expect_error(std::span<const std::uint8_t> input, sentinel::IcmpError expected,
                  std::string_view message) {
    const auto result = sentinel::parse_icmp_message(input);
    const auto* error = std::get_if<sentinel::IcmpError>(&result);
    check(error && *error == expected, message);
}
} // namespace

int main() {
    std::array<std::uint8_t, 10> message{8, 0, 0x12, 0x34, 0xab, 0xcd, 0x01, 0x02, 0xee, 0xff};
    const auto request = sentinel::parse_icmp_message(message);
    const auto* header = std::get_if<sentinel::IcmpHeader>(&request);
    check(header && header->type == 8 && header->code == 0 && header->checksum == 0x1234 &&
              header->echo && header->echo->identifier == 0xabcd && header->echo->sequence == 0x0102 &&
              header->remaining_offset == 8 && header->remaining_length == 2,
          "echo request fields and bounds");
    for (std::size_t size = 0; size < 4; ++size) {
        expect_error(std::span{message}.first(size), sentinel::IcmpError::truncated_header,
                     "common header truncated");
    }
    for (std::size_t size = 4; size < 8; ++size) {
        expect_error(std::span{message}.first(size), sentinel::IcmpError::truncated_echo_header,
                     "echo header truncated");
    }
    message[0] = 0;
    const auto reply = sentinel::parse_icmp_message(std::span{message}.first(8));
    const auto* reply_header = std::get_if<sentinel::IcmpHeader>(&reply);
    check(reply_header && reply_header->echo && reply_header->remaining_length == 0,
          "minimum echo reply");
    message[0] = 3; message[1] = 1;
    const auto other = sentinel::parse_icmp_message(std::span{message}.first(4));
    const auto* other_header = std::get_if<sentinel::IcmpHeader>(&other);
    check(other_header && other_header->type == 3 && other_header->code == 1 &&
              !other_header->echo && other_header->remaining_offset == 4,
          "non-echo type and code with uninterpreted remaining data");
    return failures == 0 ? 0 : 1;
}
