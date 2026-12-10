#include "frame_parser.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <variant>
#include <vector>

namespace {
int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

void check_capture_prefixes(std::span<const std::uint8_t> frame,
                            std::size_t complete_length, std::string_view name) {
    for (std::size_t size = 0; size <= frame.size(); ++size) {
        // Own only the captured prefix; do not leave the full frame behind the view.
        const std::vector<std::uint8_t> captured(frame.begin(), frame.begin() + size);
        const auto result = sentinel::parse_ethernet_ipv4(captured);
        bool correct = false;
        if (size < 14) {
            const auto* error = std::get_if<sentinel::EthernetError>(&result);
            correct = error && *error == sentinel::EthernetError::truncated_header;
        } else if (size < complete_length) {
            const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&result);
            correct = error && *error == sentinel::Ipv4HeaderError::truncated;
        } else {
            correct = std::holds_alternative<sentinel::EthernetIpv4Packet>(result);
        }
        if (!correct) {
            std::cerr << "Prefix case: " << name << ", captured bytes: " << size << '\n';
        }
        check(correct, "capture prefix returns the expected error or complete packet");
    }
    
}

template<std::size_t N>
void set_ipv4_checksum(std::array<std::uint8_t, N>& frame) {
    frame[24] = frame[25] = 0;
    std::uint32_t sum = 0;
    for (std::size_t i = 14; i < 34; i += 2) {
        sum += (static_cast<std::uint32_t>(frame[i]) << 8) | frame[i + 1];
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const auto checksum = static_cast<std::uint16_t>(~sum);
    frame[24] = static_cast<std::uint8_t>(checksum >> 8);
    frame[25] = static_cast<std::uint8_t>(checksum);
}
} // namespace

int main() {
    // Ethernet + 115-byte IPv4 packet + four captured trailing bytes.
    std::array<std::uint8_t, 133> frame{};
    frame[0] = 0xaa;
    frame[6] = 0xbb;
    frame[12] = 0x08;
    frame[13] = 0x00;
    const std::array<std::uint8_t, 20> ipv4_header{
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
        0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7};
    for (std::size_t i = 0; i < ipv4_header.size(); ++i) {
        frame[14 + i] = ipv4_header[i];
    }
    frame[34] = 0xc3; frame[35] = 0x50; frame[37] = 53;
    frame[39] = 95;

    const auto valid = sentinel::parse_ethernet_ipv4(frame);
    const auto* packet = std::get_if<sentinel::EthernetIpv4Packet>(&valid);
    check(packet && packet->ethernet.destination[0] == 0xaa &&
              packet->ethernet.source[0] == 0xbb &&
              packet->ethernet.ether_type == 0x0800 &&
              packet->ipv4.header.source_address == std::array<std::uint8_t, 4>{192, 168, 0, 1} &&
              packet->ipv4.header.protocol == 17 && packet->ipv4.header.total_length_bytes == 115 &&
              packet->ipv4.payload_offset == 20 && packet->ipv4.payload_length == 95 &&
              packet->udp && packet->udp->source_port == 50000 && packet->udp->destination_port == 53,
          "Ethernet and IPv4 fields and padding bounds");
    check_capture_prefixes(frame, 14 + 115, "UDP with payload");

    auto arp = frame;
    arp[13] = 0x06;
    const auto arp_result = sentinel::parse_ethernet_ipv4(arp);
    const auto* unsupported = std::get_if<sentinel::UnsupportedEtherType>(&arp_result);
    check(unsupported && unsupported->value == 0x0806, "ARP reports unsupported EtherType");

    const auto short_frame = sentinel::parse_ethernet_ipv4(std::span{frame}.first(13));
    const auto* ethernet_error = std::get_if<sentinel::EthernetError>(&short_frame);
    check(ethernet_error && *ethernet_error == sentinel::EthernetError::truncated_header,
          "short Ethernet header preserves Ethernet error");

    const auto short_ipv4 = sentinel::parse_ethernet_ipv4(std::span{frame}.first(14 + 19));
    const auto* ipv4_error = std::get_if<sentinel::Ipv4HeaderError>(&short_ipv4);
    check(ipv4_error && *ipv4_error == sentinel::Ipv4HeaderError::truncated,
          "short IPv4 payload preserves IPv4 error");

    auto bad_checksum = frame;
    bad_checksum[14 + 8] ^= 1;
    const auto invalid = sentinel::parse_ethernet_ipv4(bad_checksum);
    const auto* checksum_error = std::get_if<sentinel::Ipv4HeaderError>(&invalid);
    check(checksum_error && *checksum_error == sentinel::Ipv4HeaderError::invalid_checksum,
          "bad IPv4 checksum preserves IPv4 error");

    auto vlan = frame;
    vlan[12] = 0x81; vlan[13] = 0x00;
    const auto tagged = sentinel::parse_ethernet_ipv4(vlan);
    const auto* vlan_error = std::get_if<sentinel::EthernetError>(&tagged);
    check(vlan_error && *vlan_error == sentinel::EthernetError::unsupported_vlan,
          "VLAN error is not interpreted as IPv4");

    // Eight bytes after the IPv4 total length represent Ethernet padding.
    std::array<std::uint8_t, 62> tcp_frame{};
    tcp_frame[12] = 0x08;
    tcp_frame[14] = 0x45; tcp_frame[17] = 40; tcp_frame[22] = 64; tcp_frame[23] = 6;
    tcp_frame[34] = 0xc3; tcp_frame[35] = 0x50; tcp_frame[36] = 0x01; tcp_frame[37] = 0xbb;
    tcp_frame[46] = 0x50; tcp_frame[47] = 0x02;
    set_ipv4_checksum(tcp_frame);
    const auto tcp_result = sentinel::parse_ethernet_ipv4(tcp_frame);
    const auto* tcp_packet = std::get_if<sentinel::EthernetIpv4Packet>(&tcp_result);
    check(tcp_packet && tcp_packet->tcp && tcp_packet->tcp->source_port == 50000 &&
              tcp_packet->tcp->destination_port == 443 && tcp_packet->tcp->flags == 2 &&
              tcp_packet->tcp->payload_length == 0,
          "TCP dispatched within IPv4 length; Ethernet padding excluded");
    check_capture_prefixes(tcp_frame, 14 + 40, "TCP");

    auto short_tcp = tcp_frame;
    short_tcp[17] = 39;
    set_ipv4_checksum(short_tcp);
    const auto short_tcp_result = sentinel::parse_ethernet_ipv4(short_tcp);
    const auto* tcp_error = std::get_if<sentinel::TcpError>(&short_tcp_result);
    check(tcp_error && *tcp_error == sentinel::TcpError::truncated_header,
          "TCP cannot consume Ethernet padding as header");

    auto first_fragment = tcp_frame;
    first_fragment[17] = 36; first_fragment[20] = 0x20; first_fragment[21] = 0;
    set_ipv4_checksum(first_fragment);
    const auto fragment_result = sentinel::parse_ethernet_ipv4(first_fragment);
    const auto* fragmented = std::get_if<sentinel::EthernetIpv4Packet>(&fragment_result);
    check(fragmented && fragmented->ipv4.more_fragments && !fragmented->tcp,
          "first IPv4 fragment skips TCP parsing");

    auto later_fragment = first_fragment;
    later_fragment[20] = 0; later_fragment[21] = 1;
    set_ipv4_checksum(later_fragment);
    const auto later_result = sentinel::parse_ethernet_ipv4(later_fragment);
    const auto* later = std::get_if<sentinel::EthernetIpv4Packet>(&later_result);
    check(later && later->ipv4.fragment_offset_bytes == 8 && !later->tcp,
          "later IPv4 fragment skips TCP parsing");

    auto udp_frame = tcp_frame;
    udp_frame[17] = 28; udp_frame[23] = 17;
    udp_frame[38] = 0; udp_frame[39] = 8;
    set_ipv4_checksum(udp_frame);
    const auto udp_result = sentinel::parse_ethernet_ipv4(udp_frame);
    const auto* udp_packet = std::get_if<sentinel::EthernetIpv4Packet>(&udp_result);
    check(udp_packet && udp_packet->udp && udp_packet->udp->source_port == 50000 &&
              udp_packet->udp->destination_port == 443 && udp_packet->udp->payload_length == 0,
          "UDP dispatched inside IPv4 length and excludes Ethernet padding");
    udp_frame[39] = 9;
    const auto udp_short_result = sentinel::parse_ethernet_ipv4(udp_frame);
    const auto* udp_error = std::get_if<sentinel::UdpError>(&udp_short_result);
    check(udp_error && *udp_error == sentinel::UdpError::truncated_datagram,
          "UDP cannot consume Ethernet padding");
    udp_frame[17] = 36; udp_frame[20] = 0x20; udp_frame[21] = 0;
    set_ipv4_checksum(udp_frame);
    const auto udp_fragment = sentinel::parse_ethernet_ipv4(udp_frame);
    const auto* udp_fragment_packet = std::get_if<sentinel::EthernetIpv4Packet>(&udp_fragment);
    check(udp_fragment_packet && udp_fragment_packet->ipv4.more_fragments && !udp_fragment_packet->udp,
          "IPv4 fragment skips UDP parsing");
    udp_frame[20] = 0; udp_frame[21] = 1;
    set_ipv4_checksum(udp_frame);
    const auto udp_later_result = sentinel::parse_ethernet_ipv4(udp_frame);
    const auto* udp_later = std::get_if<sentinel::EthernetIpv4Packet>(&udp_later_result);
    check(udp_later && udp_later->ipv4.fragment_offset_bytes == 8 && !udp_later->udp,
          "later IPv4 fragment skips UDP parsing");

    auto icmp_frame = tcp_frame;
    icmp_frame[17] = 28; icmp_frame[23] = 1;
    icmp_frame[34] = 8; icmp_frame[35] = 0; icmp_frame[36] = 0x12; icmp_frame[37] = 0x34;
    icmp_frame[38] = 0xab; icmp_frame[39] = 0xcd; icmp_frame[40] = 0; icmp_frame[41] = 7;
    set_ipv4_checksum(icmp_frame);
    const auto icmp_result = sentinel::parse_ethernet_ipv4(icmp_frame);
    const auto* icmp_packet = std::get_if<sentinel::EthernetIpv4Packet>(&icmp_result);
    check(icmp_packet && icmp_packet->icmp && icmp_packet->icmp->type == 8 &&
              icmp_packet->icmp->echo && icmp_packet->icmp->echo->identifier == 0xabcd &&
              icmp_packet->icmp->echo->sequence == 7 && icmp_packet->icmp->remaining_length == 0,
          "ICMP echo fields exclude Ethernet padding");
    check_capture_prefixes(icmp_frame, 14 + 28, "ICMP echo");
    icmp_frame[17] = 27;
    set_ipv4_checksum(icmp_frame);
    const auto icmp_short = sentinel::parse_ethernet_ipv4(icmp_frame);
    const auto* icmp_error = std::get_if<sentinel::IcmpError>(&icmp_short);
    check(icmp_error && *icmp_error == sentinel::IcmpError::truncated_echo_header,
          "ICMP cannot consume Ethernet padding");
    icmp_frame[17] = 36; icmp_frame[20] = 0x20; icmp_frame[21] = 0;
    set_ipv4_checksum(icmp_frame);
    const auto icmp_fragment = sentinel::parse_ethernet_ipv4(icmp_frame);
    const auto* icmp_fragment_packet = std::get_if<sentinel::EthernetIpv4Packet>(&icmp_fragment);
    check(icmp_fragment_packet && icmp_fragment_packet->ipv4.more_fragments && !icmp_fragment_packet->icmp,
          "IPv4 fragment skips ICMP parsing");
    icmp_frame[20] = 0; icmp_frame[21] = 1;
    set_ipv4_checksum(icmp_frame);
    const auto icmp_later_result = sentinel::parse_ethernet_ipv4(icmp_frame);
    const auto* icmp_later = std::get_if<sentinel::EthernetIpv4Packet>(&icmp_later_result);
    check(icmp_later && icmp_later->ipv4.fragment_offset_bytes == 8 && !icmp_later->icmp,
          "later IPv4 fragment skips ICMP parsing");
    return failures == 0 ? 0 : 1;
}
