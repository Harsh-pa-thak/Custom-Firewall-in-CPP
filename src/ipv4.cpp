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

Ipv4PacketResult parse_ipv4_packet(std::span<const std::uint8_t> packet) {
    const auto header_result = parse_ipv4_header_start(packet);
    if (const auto* error = std::get_if<Ipv4HeaderError>(&header_result)) {
        return *error;
    }
    const auto& header = std::get<Ipv4HeaderStart>(header_result);
    if (packet.size() < header.total_length_bytes) {
        return Ipv4HeaderError::truncated;
    }

    const auto read_u16 = [&packet](std::size_t offset) {
        return static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(packet[offset]) << 8) | packet[offset + 1]);
    };

    std::uint32_t sum = 0;
    for (std::size_t offset = 0; offset < header.header_length_bytes; offset += 2) {
        sum += read_u16(offset);
    }
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if (sum != 0xffff) {
        return Ipv4HeaderError::invalid_checksum;
    }

    const std::uint16_t fragment = read_u16(6);
    if ((fragment & 0x8000) != 0 ||
        ((fragment & 0x4000) != 0 && (fragment & 0x3fff) != 0)) {
        return Ipv4HeaderError::invalid_fragment_flags;
    }
    const auto payload_length = header.total_length_bytes - header.header_length_bytes;
    if ((fragment & 0x2000) != 0 && (payload_length == 0 || payload_length % 8 != 0)) {
        return Ipv4HeaderError::invalid_fragment_length;
    }

    for (std::size_t offset = 20; offset < header.header_length_bytes;) {
        const auto type = packet[offset];
        if (type == 0) {
            for (++offset; offset < header.header_length_bytes; ++offset) {
                if (packet[offset] != 0) return Ipv4HeaderError::invalid_options;
            }
            break;
        }
        if (type == 1) {
            ++offset;
            continue;
        }
        if (offset + 1 >= header.header_length_bytes) return Ipv4HeaderError::invalid_options;
        const auto length = packet[offset + 1];
        if (length < 2 || length > header.header_length_bytes - offset) {
            return Ipv4HeaderError::invalid_options;
        }
        offset += length;
    }

    return Ipv4Packet{
        header,
        static_cast<std::uint8_t>(packet[1] >> 2),
        static_cast<std::uint8_t>(packet[1] & 0x03),
        read_u16(4),
        (fragment & 0x4000) != 0,
        (fragment & 0x2000) != 0,
        static_cast<std::uint16_t>((fragment & 0x1fff) * 8),
        packet[8],
        read_u16(10),
        std::vector<std::uint8_t>(packet.begin() + 20,
                                  packet.begin() + header.header_length_bytes),
        header.header_length_bytes,
        payload_length,
    };
}

const char* ipv4_error_message(Ipv4HeaderError error) noexcept {
    switch (error) {
    case Ipv4HeaderError::truncated: return "truncated IPv4 packet";
    case Ipv4HeaderError::unsupported_version: return "unsupported IP version";
    case Ipv4HeaderError::invalid_header_length: return "invalid IPv4 header length";
    case Ipv4HeaderError::invalid_total_length: return "invalid IPv4 total length";
    case Ipv4HeaderError::invalid_checksum: return "invalid IPv4 header checksum";
    case Ipv4HeaderError::invalid_options: return "invalid IPv4 options";
    case Ipv4HeaderError::invalid_fragment_flags: return "invalid IPv4 fragment flags";
    case Ipv4HeaderError::invalid_fragment_length: return "invalid IPv4 fragment length";
    }
    return "unknown IPv4 error";
}

} // namespace sentinel
