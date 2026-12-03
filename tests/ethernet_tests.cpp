#include "ethernet.hpp"

#include <array>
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

void expect_error(std::span<const std::uint8_t> data, sentinel::EthernetError expected,
                  std::string_view message) {
    const auto result = sentinel::parse_ethernet_frame(data);
    const auto* error = std::get_if<sentinel::EthernetError>(&result);
    check(error && *error == expected, message);
}
} // namespace

int main() {
    std::array<std::uint8_t, 17> frame{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
        0x08, 0x00, 0x45, 0x00, 0x03};
    const auto result = sentinel::parse_ethernet_frame(frame);
    const auto* parsed = std::get_if<sentinel::EthernetFrame>(&result);
    check(parsed && parsed->destination == std::array<std::uint8_t, 6>{1, 0x23, 0x45, 0x67, 0x89, 0xab}, "destination MAC");
    check(parsed && parsed->source == std::array<std::uint8_t, 6>{0x10, 0x20, 0x30, 0x40, 0x50, 0x60}, "source MAC");
    check(parsed && parsed->ether_type == 0x0800 && parsed->payload_offset == 14 && parsed->payload_length == 3, "EtherType and payload bounds");
    for (std::size_t size = 0; size < 14; ++size) {
        expect_error(std::span{frame}.first(size), sentinel::EthernetError::truncated_header, "truncated Ethernet header");
    }
    const auto empty_payload = sentinel::parse_ethernet_frame(std::span{frame}.first(14));
    const auto* empty = std::get_if<sentinel::EthernetFrame>(&empty_payload);
    check(empty && empty->payload_length == 0, "header with empty captured payload");
    for (const auto type : {std::uint16_t{0x8100}, std::uint16_t{0x88a8}}) {
        frame[12] = static_cast<std::uint8_t>(type >> 8);
        frame[13] = static_cast<std::uint8_t>(type);
        expect_error(frame, sentinel::EthernetError::unsupported_vlan, "VLAN tag unsupported");
    }
    frame[12] = 0x05; frame[13] = 0xdc;
    expect_error(frame, sentinel::EthernetError::unsupported_length_frame, "802.3 length field");
    frame[12] = 0x05; frame[13] = 0xdd;
    expect_error(frame, sentinel::EthernetError::invalid_type_length, "reserved type/length range");
    frame[12] = 0x05; frame[13] = 0xff;
    expect_error(frame, sentinel::EthernetError::invalid_type_length, "last reserved type/length value");
    frame[12] = 0x06; frame[13] = 0x00;
    const auto minimum_type = sentinel::parse_ethernet_frame(frame);
    const auto* minimum = std::get_if<sentinel::EthernetFrame>(&minimum_type);
    check(minimum && minimum->ether_type == 1536, "first EtherType value");
    frame[12] = 0x88; frame[13] = 0xb5;
    const auto unknown = sentinel::parse_ethernet_frame(frame);
    const auto* other = std::get_if<sentinel::EthernetFrame>(&unknown);
    check(other && other->ether_type == 0x88b5, "unknown EtherType is preserved");
    return failures == 0 ? 0 : 1;
}
