#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <variant>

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
};

using Ipv4HeaderResult = std::variant<Ipv4HeaderStart, Ipv4HeaderError>;

Ipv4HeaderResult parse_ipv4_header_start(
    std::span<const std::uint8_t> packet
);

} // namespace sentinel
