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

void set_checksum(std::span<std::uint8_t> packet) {
    packet[10] = packet[11] = 0;
    std::uint32_t sum = 0;
    const auto header_length = static_cast<std::size_t>(packet[0] & 0x0f) * 4;
    for (std::size_t i = 0; i < header_length; i += 2) {
        sum += (static_cast<std::uint32_t>(packet[i]) << 8) | packet[i + 1];
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const auto checksum = static_cast<std::uint16_t>(~sum);
    packet[10] = static_cast<std::uint8_t>(checksum >> 8);
    packet[11] = static_cast<std::uint8_t>(checksum);
}

void expect_packet_error(std::span<const std::uint8_t> packet,
                         sentinel::Ipv4HeaderError expected,
                         std::string_view message) {
    const auto result = sentinel::parse_ipv4_packet(packet);
    const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&result);
    check(error && *error == expected, message);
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

    std::array<std::uint8_t, 32> full{};
    full[0] = 0x46; full[1] = 0xab; full[3] = 32;
    full[4] = 0x12; full[5] = 0x34; full[6] = 0x20; full[7] = 1;
    full[8] = 64; full[9] = 17;
    full[12] = 192; full[15] = 1; full[16] = 10; full[19] = 2;
    full[20] = 1; full[21] = 0; // NOP and end-of-options padding.
    set_checksum(full);
    auto full_result = sentinel::parse_ipv4_packet(full);
    const auto* parsed_packet = std::get_if<sentinel::Ipv4Packet>(&full_result);
    check(parsed_packet && parsed_packet->dscp == 42 && parsed_packet->ecn == 3 &&
              parsed_packet->identification == 0x1234 && parsed_packet->ttl == 64 &&
              parsed_packet->more_fragments && !parsed_packet->dont_fragment &&
              parsed_packet->fragment_offset_bytes == 8 &&
              parsed_packet->options == std::vector<std::uint8_t>{1, 0, 0, 0} &&
              parsed_packet->payload_offset == 24 && parsed_packet->payload_length == 8,
          "complete IPv4 fields, options and payload bounds");
    expect_packet_error(std::span{full}.first(31), sentinel::Ipv4HeaderError::truncated,
                        "packet shorter than total length");
    auto damaged = full;
    damaged[8] ^= 1;
    expect_packet_error(damaged, sentinel::Ipv4HeaderError::invalid_checksum,
                        "bad header checksum");
    auto bad_options = full;
    bad_options[20] = 0x82; bad_options[21] = 1;
    set_checksum(bad_options);
    expect_packet_error(bad_options, sentinel::Ipv4HeaderError::invalid_options,
                        "option length below two");
    auto bad_flags = full;
    bad_flags[6] = 0x80;
    set_checksum(bad_flags);
    expect_packet_error(bad_flags, sentinel::Ipv4HeaderError::invalid_fragment_flags,
                        "reserved fragment flag");
    bad_flags = full;
    bad_flags[6] = 0x60;
    set_checksum(bad_flags);
    expect_packet_error(bad_flags, sentinel::Ipv4HeaderError::invalid_fragment_flags,
                        "DF conflicts with fragmented packet");
    auto bad_fragment_length = full;
    bad_fragment_length[3] = 31;
    set_checksum(bad_fragment_length);
    expect_packet_error(bad_fragment_length, sentinel::Ipv4HeaderError::invalid_fragment_length,
                        "non-final fragment has incomplete eight-byte block");

    auto overrun_option = full;
    overrun_option[20] = 0x82; overrun_option[21] = 5;
    set_checksum(overrun_option);
    expect_packet_error(overrun_option, sentinel::Ipv4HeaderError::invalid_options,
                        "option extends beyond header");
    auto bad_padding = full;
    bad_padding[22] = 1;
    set_checksum(bad_padding);
    expect_packet_error(bad_padding, sentinel::Ipv4HeaderError::invalid_options,
                        "nonzero padding after end-of-options");
    auto empty_payload = full;
    empty_payload[3] = 24; empty_payload[6] = 0; empty_payload[7] = 0;
    set_checksum(empty_payload);
    const auto empty_result = sentinel::parse_ipv4_packet(empty_payload);
    const auto* empty_header = std::get_if<sentinel::Ipv4Packet>(&empty_result);
    check(empty_header && empty_header->payload_length == 0,
          "zero-length payload and trailing captured bytes");
    std::array<std::uint8_t, 115> known{};
    const std::array<std::uint8_t, 20> known_header{
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
        0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7};
    for (std::size_t i = 0; i < known_header.size(); ++i) known[i] = known_header[i];
    check(std::holds_alternative<sentinel::Ipv4Packet>(sentinel::parse_ipv4_packet(known)),
          "known IPv4 header checksum");
    return failures == 0 ? 0 : 1;
}
