#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <variant>
#include <vector>

namespace sentinel {

struct TcpHeader {
    std::uint16_t source_port;
    std::uint16_t destination_port;
    std::uint32_t sequence_number;
    std::uint32_t acknowledgment_number;
    std::size_t header_length;
    std::uint8_t flags;
    std::uint16_t window_size;
    std::uint16_t checksum;
    std::uint16_t urgent_pointer;
    std::vector<std::uint8_t> options;
    std::size_t payload_offset;
    std::size_t payload_length;
};

enum class TcpError {
    truncated_header,
    invalid_header_length,
};

using TcpResult = std::variant<TcpHeader, TcpError>;
TcpResult parse_tcp_segment(std::span<const std::uint8_t> segment);

} // namespace sentinel
