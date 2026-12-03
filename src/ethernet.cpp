#include "ethernet.hpp"

namespace sentinel {

EthernetResult parse_ethernet_frame(std::span<const std::uint8_t> frame) {
    constexpr std::size_t header_length = 14;
    if (frame.size() < header_length) {
        return EthernetError::truncated_header;
    }

    const auto type = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(frame[12]) << 8) | frame[13]);
    if (type == 0x8100 || type == 0x88a8) {
        return EthernetError::unsupported_vlan;
    }
    if (type <= 1500) {
        return EthernetError::unsupported_length_frame;
    }
    if (type < 1536) {
        return EthernetError::invalid_type_length;
    }

    return EthernetFrame{
        {frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]},
        {frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]},
        type,
        header_length,
        frame.size() - header_length,
    };
}

} // namespace sentinel
