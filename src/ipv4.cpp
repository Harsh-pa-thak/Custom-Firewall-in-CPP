#include "ipv4.hpp"

namespace sentinel {

Ipv4HeaderResult parse_ipv4_header_start(std::span<const std::uint8_t> packet) {
    if (packet.empty()) {
        return Ipv4HeaderError::truncated;
    }

    const std::uint8_t first_byte = packet[0];
    const std::uint8_t version = first_byte >> 4;
    const std::uint8_t ihl = first_byte & 0x0f;

    if (version != 4) {
        return Ipv4HeaderError::unsupported_version;
    }
    if (ihl < 5) {
        return Ipv4HeaderError::invalid_header_length;
    }

    const std::size_t header_length_bytes = static_cast<std::size_t>(ihl) * 4;
    if (packet.size() < header_length_bytes) {
        return Ipv4HeaderError::truncated;
    }

    const auto total_length_bytes = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(packet[2]) << 8) | packet[3]);
    if (total_length_bytes < header_length_bytes) {
        return Ipv4HeaderError::invalid_total_length;
    }

    return Ipv4HeaderStart{
        version,
        header_length_bytes,
        total_length_bytes,
        {packet[12], packet[13], packet[14], packet[15]},
        {packet[16], packet[17], packet[18], packet[19]},
        packet[9],
    };
}

} // namespace sentinel
