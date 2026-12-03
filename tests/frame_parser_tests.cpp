#include "frame_parser.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <variant>

namespace {
int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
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

    const auto valid = sentinel::parse_ethernet_ipv4(frame);
    const auto* packet = std::get_if<sentinel::EthernetIpv4Packet>(&valid);
    check(packet && packet->ethernet.destination[0] == 0xaa &&
              packet->ethernet.source[0] == 0xbb &&
              packet->ethernet.ether_type == 0x0800 &&
              packet->ipv4.header.source_address == std::array<std::uint8_t, 4>{192, 168, 0, 1} &&
              packet->ipv4.header.protocol == 17 && packet->ipv4.header.total_length_bytes == 115 &&
              packet->ipv4.payload_offset == 20 && packet->ipv4.payload_length == 95,
          "Ethernet and IPv4 fields and padding bounds");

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
    return failures == 0 ? 0 : 1;
}
