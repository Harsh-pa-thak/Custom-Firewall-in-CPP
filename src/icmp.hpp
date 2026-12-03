#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <variant>

namespace sentinel {

struct IcmpEcho {
    std::uint16_t identifier;
    std::uint16_t sequence;
};

struct IcmpHeader {
    std::uint8_t type;
    std::uint8_t code;
    std::uint16_t checksum;
    std::optional<IcmpEcho> echo;
    // For non-echo messages, bytes after the four-byte common header remain uninterpreted.
    std::size_t remaining_offset;
    std::size_t remaining_length;
};

enum class IcmpError {
    truncated_header,
    truncated_echo_header,
};

using IcmpResult = std::variant<IcmpHeader, IcmpError>;
IcmpResult parse_icmp_message(std::span<const std::uint8_t> message);

} // namespace sentinel
