#include "frame_parser.hpp"

#include <utility>

namespace sentinel {

FrameParseResult parse_ethernet_ipv4(std::span<const std::uint8_t> frame) {
    const auto ethernet_result = parse_ethernet_frame(frame);
    if (const auto* error = std::get_if<EthernetError>(&ethernet_result)) {
        return *error;
    }

    const auto& ethernet = std::get<EthernetFrame>(ethernet_result);
    if (ethernet.ether_type != 0x0800) {
        return UnsupportedEtherType{ethernet.ether_type};
    }

    auto ipv4_result = parse_ipv4_packet(
        frame.subspan(ethernet.payload_offset, ethernet.payload_length));
    if (const auto* error = std::get_if<Ipv4HeaderError>(&ipv4_result)) {
        return *error;
    }

    auto ipv4 = std::get<Ipv4Packet>(std::move(ipv4_result));
    std::optional<TcpHeader> tcp;
    std::optional<UdpHeader> udp;
    std::optional<IcmpHeader> icmp;
    if (ipv4.header.protocol == 6 && !ipv4.more_fragments && ipv4.fragment_offset_bytes == 0) {
        const auto ipv4_bytes = frame.subspan(ethernet.payload_offset, ethernet.payload_length);
        auto tcp_result = parse_tcp_segment(ipv4_bytes.subspan(ipv4.payload_offset, ipv4.payload_length));
        if (const auto* error = std::get_if<TcpError>(&tcp_result)) {
            return *error;
        }
        tcp = std::get<TcpHeader>(std::move(tcp_result));
    }
    if (ipv4.header.protocol == 17 && !ipv4.more_fragments && ipv4.fragment_offset_bytes == 0) {
        const auto ipv4_bytes = frame.subspan(ethernet.payload_offset, ethernet.payload_length);
        auto udp_result = parse_udp_datagram(ipv4_bytes.subspan(ipv4.payload_offset, ipv4.payload_length));
        if (const auto* error = std::get_if<UdpError>(&udp_result)) {
            return *error;
        }
        udp = std::get<UdpHeader>(udp_result);
    }
    if (ipv4.header.protocol == 1 && !ipv4.more_fragments && ipv4.fragment_offset_bytes == 0) {
        const auto ipv4_bytes = frame.subspan(ethernet.payload_offset, ethernet.payload_length);
        auto icmp_result = parse_icmp_message(ipv4_bytes.subspan(ipv4.payload_offset, ipv4.payload_length));
        if (const auto* error = std::get_if<IcmpError>(&icmp_result)) {
            return *error;
        }
        icmp = std::get<IcmpHeader>(icmp_result);
    }
    return EthernetIpv4Packet{ethernet, std::move(ipv4), std::move(tcp), std::move(udp), std::move(icmp)};
}

} // namespace sentinel
