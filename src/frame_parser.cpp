#include "frame_parser.hpp"

#include <type_traits>
#include <utility>

namespace sentinel {

ParsedIpv4Result parse_ipv4_with_transport(std::span<const std::uint8_t> bytes) {
    auto ipv4_result = parse_ipv4_packet(bytes);
    if (const auto* error = std::get_if<Ipv4HeaderError>(&ipv4_result)) {
        return *error;
    }

    auto ipv4 = std::get<Ipv4Packet>(std::move(ipv4_result));
    std::optional<TcpHeader> tcp;
    std::optional<UdpHeader> udp;
    std::optional<IcmpHeader> icmp;
    if (ipv4.more_fragments || ipv4.fragment_offset_bytes != 0) {
        return ParsedIpv4Packet{std::move(ipv4), {}, {}, {}};
    }
    const auto payload = bytes.subspan(ipv4.payload_offset, ipv4.payload_length);
    if (ipv4.header.protocol == 6) {
        auto tcp_result = parse_tcp_segment(payload);
        if (const auto* error = std::get_if<TcpError>(&tcp_result)) {
            return *error;
        }
        tcp = std::get<TcpHeader>(std::move(tcp_result));
    }
    if (ipv4.header.protocol == 17) {
        auto udp_result = parse_udp_datagram(payload);
        if (const auto* error = std::get_if<UdpError>(&udp_result)) {
            return *error;
        }
        udp = std::get<UdpHeader>(udp_result);
    }
    if (ipv4.header.protocol == 1) {
        auto icmp_result = parse_icmp_message(payload);
        if (const auto* error = std::get_if<IcmpError>(&icmp_result)) {
            return *error;
        }
        icmp = std::get<IcmpHeader>(icmp_result);
    }
    return ParsedIpv4Packet{std::move(ipv4), std::move(tcp), std::move(udp), std::move(icmp)};
}

FrameParseResult parse_ethernet_ipv4(std::span<const std::uint8_t> frame) {
    const auto ethernet_result = parse_ethernet_frame(frame);
    if (const auto* error = std::get_if<EthernetError>(&ethernet_result)) {
        return *error;
    }
    const auto& ethernet = std::get<EthernetFrame>(ethernet_result);
    if (ethernet.ether_type != 0x0800) {
        return UnsupportedEtherType{ethernet.ether_type};
    }

    auto parsed = parse_ipv4_with_transport(frame.subspan(ethernet.payload_offset, ethernet.payload_length));
    return std::visit([&ethernet](auto&& value) -> FrameParseResult {
        if constexpr (std::is_same_v<std::remove_cvref_t<decltype(value)>, ParsedIpv4Packet>) {
            return EthernetIpv4Packet{std::move(value), ethernet};
        } else {
            return value;
        }
    }, std::move(parsed));
}

} // namespace sentinel
