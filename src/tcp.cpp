#include "tcp.hpp"

namespace sentinel {

TcpResult parse_tcp_segment(std::span<const std::uint8_t> segment) {
    constexpr std::size_t minimum_header_length = 20;
    if (segment.size() < minimum_header_length) return TcpError::truncated_header;

    const std::size_t header_length = static_cast<std::size_t>(segment[12] >> 4) * 4;
    if (header_length < minimum_header_length) return TcpError::invalid_header_length;
    if (header_length > segment.size()) return TcpError::truncated_header;

    const auto read_u16 = [&segment](std::size_t offset) {
        return static_cast<std::uint16_t>((static_cast<std::uint16_t>(segment[offset]) << 8) |
                                          segment[offset + 1]);
    };
    const auto read_u32 = [&segment](std::size_t offset) {
        return (static_cast<std::uint32_t>(segment[offset]) << 24) |
               (static_cast<std::uint32_t>(segment[offset + 1]) << 16) |
               (static_cast<std::uint32_t>(segment[offset + 2]) << 8) |
               static_cast<std::uint32_t>(segment[offset + 3]);
    };

    return TcpHeader{
        read_u16(0), read_u16(2), read_u32(4), read_u32(8), header_length,
        segment[13], read_u16(14), read_u16(16), read_u16(18),
        std::vector<std::uint8_t>(segment.begin() + minimum_header_length,
                                  segment.begin() + header_length),
        header_length, segment.size() - header_length,
    };
}

} // namespace sentinel
