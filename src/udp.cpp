#include "udp.hpp"

namespace sentinel {

UdpResult parse_udp_datagram(std::span<const std::uint8_t> datagram) {
    constexpr std::size_t header_length = 8;
    if (datagram.size() < header_length) return UdpError::truncated_header;

    const auto read_u16 = [&datagram](std::size_t offset) {
        return static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(datagram[offset]) << 8) | datagram[offset + 1]);
    };
    const std::uint16_t length = read_u16(4);
    if (length < header_length) return UdpError::invalid_length;
    if (length > datagram.size()) return UdpError::truncated_datagram;

    return UdpHeader{read_u16(0), read_u16(2), length, read_u16(6),
                     header_length, length - header_length};
}

} // namespace sentinel
