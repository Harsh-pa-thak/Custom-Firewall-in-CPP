#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <variant>

namespace sentinel {

struct EthernetFrame {
    std::array<std::uint8_t, 6> destination;
    std::array<std::uint8_t, 6> source;
    std::uint16_t ether_type;
    std::size_t payload_offset;
    std::size_t payload_length;
};

enum class EthernetError {
    truncated_header,
    unsupported_vlan,
    unsupported_length_frame,
    invalid_type_length,
};

using EthernetResult = std::variant<EthernetFrame, EthernetError>;
EthernetResult parse_ethernet_frame(std::span<const std::uint8_t> frame);

} // namespace sentinel
