#include "icmp.hpp"

namespace sentinel {

IcmpResult parse_icmp_message(std::span<const std::uint8_t> message) {
    constexpr std::size_t common_header_length = 4;
    constexpr std::size_t echo_header_length = 8;
    if (message.size() < common_header_length) return IcmpError::truncated_header;

    const auto read_u16 = [&message](std::size_t offset) {
        return static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(message[offset]) << 8) | message[offset + 1]);
    };
    std::optional<IcmpEcho> echo;
    std::size_t remaining_offset = common_header_length;
    if (message[0] == 0 || message[0] == 8) {
        if (message.size() < echo_header_length) return IcmpError::truncated_echo_header;
        echo = IcmpEcho{read_u16(4), read_u16(6)};
        remaining_offset = echo_header_length;
    }
    return IcmpHeader{message[0], message[1], read_u16(2), echo,
                      remaining_offset, message.size() - remaining_offset};
}

} // namespace sentinel
