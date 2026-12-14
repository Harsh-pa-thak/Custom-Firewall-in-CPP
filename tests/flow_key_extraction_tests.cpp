#include "flow_key.hpp"
#include "frame_parser.hpp"

#include <iostream>
#include <string_view>
#include <vector>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

void expect_error(const sentinel::ParsedIpv4Packet& packet,
                  sentinel::FlowKeyError expected, std::string_view message) {
    const auto result = sentinel::extract_flow_key(packet);
    const auto* error = std::get_if<sentinel::FlowKeyError>(&result);
    check(error && *error == expected, message);
}

// Minimal IPv4 packet with a valid IP checksum and a TCP or UDP header.
// Transport checksum validation is outside the existing parser's scope.
std::vector<std::uint8_t> wire_packet(std::uint8_t protocol) {
    std::vector<std::uint8_t> bytes(protocol == 6 ? 40 : 28, 0);
    bytes[0] = 0x45;
    bytes[3] = static_cast<std::uint8_t>(bytes.size());
    bytes[8] = 64;
    bytes[9] = protocol;
    bytes[12] = 192; bytes[13] = 168; bytes[14] = 100; bytes[15] = 10;
    bytes[16] = 192; bytes[17] = 168; bytes[18] = 100; bytes[19] = 20;
    bytes[20] = 0xc3; bytes[21] = 0x50; // 50000
    bytes[22] = 0x01; bytes[23] = 0xbb; // 443
    if (protocol == 6) {
        bytes[32] = 0x50;
        bytes[33] = 0x02; // SYN
    } else {
        bytes[25] = 8;
    }
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < 20; i += 2)
        sum += (static_cast<std::uint32_t>(bytes[i]) << 8) | bytes[i + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const auto checksum = static_cast<std::uint16_t>(~sum);
    bytes[10] = static_cast<std::uint8_t>(checksum >> 8);
    bytes[11] = static_cast<std::uint8_t>(checksum);
    return bytes;
}
} // namespace

int main() {
    using sentinel::FlowKeyError;
    for (const std::uint8_t protocol : {6, 17}) {
        auto bytes = wire_packet(protocol);
        const auto parsed = sentinel::parse_ipv4_with_transport(bytes);
        const auto* packet = std::get_if<sentinel::ParsedIpv4Packet>(&parsed);
        check(packet != nullptr, "wire fixture parses successfully");
        if (!packet) continue;
        const auto result = sentinel::extract_flow_key(*packet);
        const auto* key = std::get_if<sentinel::FlowKey>(&result);
        const sentinel::FlowKey expected{
            {192, 168, 100, 10}, {192, 168, 100, 20}, 50000, 443, protocol};
        check(key && *key == expected, "parsed TCP/UDP yields exact directional key");

        auto changed = *packet;
        if (protocol == 6) {
            changed.tcp->source_port = 0;
            changed.tcp->destination_port = 65535;
            changed.tcp->flags = 0x10; // ACK does not change identity.
        } else {
            changed.udp->source_port = 0;
            changed.udp->destination_port = 65535;
        }
        const auto boundary = sentinel::extract_flow_key(changed);
        const auto* boundary_key = std::get_if<sentinel::FlowKey>(&boundary);
        check(boundary_key && boundary_key->source_port == 0 &&
                  boundary_key->destination_port == 65535,
              "numeric port boundaries are preserved");

        changed = *packet;
        changed.tcp.reset(); changed.udp.reset();
        expect_error(changed, FlowKeyError::missing_transport_header, "missing header fails");
        changed = *packet;
        if (protocol == 6) changed.udp.emplace();
        else changed.tcp.emplace();
        expect_error(changed, FlowKeyError::inconsistent_transport_headers, "mixed headers fail");
        changed = *packet;
        changed.icmp.emplace();
        expect_error(changed, FlowKeyError::inconsistent_transport_headers, "extraneous ICMP fails");
        changed = *packet;
        changed.ipv4.more_fragments = true;
        expect_error(changed, FlowKeyError::fragmented_packet, "first fragment fails even with ports");
        changed.ipv4.more_fragments = false;
        changed.ipv4.fragment_offset_bytes = 8;
        changed.tcp.reset(); changed.udp.reset();
        expect_error(changed, FlowKeyError::fragmented_packet, "last fragment fails before missing header");

        bytes.pop_back();
        check(!std::holds_alternative<sentinel::ParsedIpv4Packet>(
                  sentinel::parse_ipv4_with_transport(bytes)),
              "truncated bytes cannot reach extraction as a parsed packet");
    }
    sentinel::ParsedIpv4Packet unsupported{};
    for (const std::uint8_t protocol : {0, 1, 255}) {
        unsupported.ipv4.header.protocol = protocol;
        expect_error(unsupported, FlowKeyError::unsupported_protocol, "non-TCP/UDP rejected");
    }
    return failures == 0 ? 0 : 1;
}
