#include "ipv4.hpp"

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

void expect_error(std::span<const std::uint8_t> packet,
                  sentinel::Ipv4HeaderError expected,
                  std::string_view message) {
    const auto result = sentinel::parse_ipv4_header_start(packet);
    const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&result);
    check(error && *error == expected, message);
}

void expect_header(std::span<const std::uint8_t> packet,
                   std::size_t expected_length,
                   std::string_view message) {
    const auto result = sentinel::parse_ipv4_header_start(packet);
    const auto* header = std::get_if<sentinel::Ipv4HeaderStart>(&result);
    check(header && header->version == 4 &&
              header->header_length_bytes == expected_length,
          message);
}

} // namespace

int main() {
    std::array<std::uint8_t, 20> packet{};
    packet[0] = 0x45;
    packet[3] = 20;
    expect_header(packet, 20, "minimum IPv4 header");
    for (const std::uint8_t protocol : {1, 6, 17, 255}) {
        packet[9] = protocol;
        const auto result = sentinel::parse_ipv4_header_start(packet);
        const auto* header = std::get_if<sentinel::Ipv4HeaderStart>(&result);
        check(header && header->protocol == protocol,
              "protocol field preserves its raw value");
    }
    packet[12] = 192; packet[13] = 168; packet[14] = 100; packet[15] = 10;
    packet[16] = 10; packet[17] = 2; packet[18] = 3; packet[19] = 4;
    const auto addresses = sentinel::parse_ipv4_header_start(packet);
    const auto* address_header = std::get_if<sentinel::Ipv4HeaderStart>(&addresses);
    check(address_header && address_header->source_address ==
              std::array<std::uint8_t, 4>{192, 168, 100, 10},
          "source address preserves packet byte order");
    check(address_header && address_header->destination_address ==
              std::array<std::uint8_t, 4>{10, 2, 3, 4},
          "destination address preserves packet byte order");
    packet[3] = 19;
    expect_error(packet, sentinel::Ipv4HeaderError::invalid_total_length,
                 "total length smaller than header is invalid");
    packet[3] = 20;
    packet[2] = 1;
    const auto network_order = sentinel::parse_ipv4_header_start(packet);
    const auto* parsed = std::get_if<sentinel::Ipv4HeaderStart>(&network_order);
    check(parsed && parsed->total_length_bytes == 276,
          "total length is decoded in network byte order");
    packet[2] = 0;
    expect_error({}, sentinel::Ipv4HeaderError::truncated, "empty packet");
    expect_error(std::span{packet}.first(19), sentinel::Ipv4HeaderError::truncated,
                 "header one byte short");

    packet[0] = 0x65;
    expect_error(packet, sentinel::Ipv4HeaderError::unsupported_version,
                 "unsupported version");
    packet[0] = 0x44;
    expect_error(packet, sentinel::Ipv4HeaderError::invalid_header_length,
                 "IHL below minimum");
    packet[0] = 0x46;
    expect_error(packet, sentinel::Ipv4HeaderError::truncated,
                 "options extend beyond available bytes");

    std::array<std::uint8_t, 60> maximum{};
    maximum[0] = 0x4f;
    maximum[3] = 60;
    expect_header(maximum, 60, "maximum IPv4 header");
    return failures == 0 ? 0 : 1;
}
