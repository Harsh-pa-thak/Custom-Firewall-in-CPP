#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <variant>

namespace sentinel {

struct UdpHeader {
    std::uint16_t source_port;
    std::uint16_t destination_port;
    std::uint16_t length;
    std::uint16_t checksum;
    std::size_t payload_offset;
    std::size_t payload_length;
};

enum class UdpError {
    truncated_header,
    invalid_length,
    truncated_datagram,
};

using UdpResult = std::variant<UdpHeader, UdpError>;
UdpResult parse_udp_datagram(std::span<const std::uint8_t> datagram);

} // namespace sentinel
