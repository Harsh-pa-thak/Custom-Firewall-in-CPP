#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <variant>
#include <vector>

namespace sentinel {

struct Ipv4HeaderStart {
    std::uint8_t version;
    std::size_t header_length_bytes;
    std::uint16_t total_length_bytes;
    std::array<std::uint8_t, 4> source_address{};
    std::array<std::uint8_t, 4> destination_address{};
    std::uint8_t protocol{};
};

enum class Ipv4HeaderError {
    truncated,
    unsupported_version,
    invalid_header_length,
    invalid_total_length,
    invalid_checksum,
    invalid_options,
    invalid_fragment_flags,
    invalid_fragment_length,
};

using Ipv4HeaderResult = std::variant<Ipv4HeaderStart, Ipv4HeaderError>;

Ipv4HeaderResult parse_ipv4_header_start(
    std::span<const std::uint8_t> packet
);

struct Ipv4Packet {
    Ipv4HeaderStart header;
    std::uint8_t dscp;
    std::uint8_t ecn;
    std::uint16_t identification;
    bool dont_fragment;
    bool more_fragments;
    std::uint16_t fragment_offset_bytes;
    std::uint8_t ttl;
    std::uint16_t header_checksum;
    std::vector<std::uint8_t> options;
    std::size_t payload_offset;
    std::size_t payload_length;
};

using Ipv4PacketResult = std::variant<Ipv4Packet, Ipv4HeaderError>;
Ipv4PacketResult parse_ipv4_packet(std::span<const std::uint8_t> packet);
const char* ipv4_error_message(Ipv4HeaderError error) noexcept;

} // namespace sentinel
