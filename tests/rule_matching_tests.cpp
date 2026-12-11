#include "rule.hpp"
#include "frame_parser.hpp"

#include <array>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
}

int main() {
    // Complete Ethernet/IPv4/TCP SYN: 192.168.0.1:50000 -> 192.168.0.199:22.
    const std::array<std::uint8_t, 54> frame{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0xf8, 0xb7, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        0xc3, 0x50, 0x00, 0x16, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00};
    const auto parsed = sentinel::parse_ethernet_ipv4(frame);
    const auto* tcp = std::get_if<sentinel::EthernetIpv4Packet>(&parsed);
    if (!tcp || !tcp->tcp) {
        std::cerr << "FAIL: TCP fixture did not parse\n";
        return 1;
    }

    sentinel::Rule rule{};
    rule.source_address = sentinel::Ipv4Cidr{{192, 168, 0, 0}, 24};
    rule.destination_address = sentinel::Ipv4Cidr{{192, 168, 0, 199}, 32};
    rule.protocol = 6;
    rule.destination_port = 22;
    check(sentinel::matches_rule(rule, *tcp), "parsed TCP/22 matches drop rule");
    rule.action = sentinel::RuleAction::allow;
    check(sentinel::matches_rule(rule, *tcp), "action does not affect matching");

    auto packet = *tcp;
    packet.ipv4.header.source_address = {192, 168, 1, 1};
    check(!sentinel::matches_rule(rule, packet), "source subnet mismatch");
    packet = *tcp;
    packet.ipv4.header.destination_address = {192, 168, 0, 198};
    check(!sentinel::matches_rule(rule, packet), "destination mismatch");
    packet = *tcp;
    packet.tcp->destination_port = 80;
    check(!sentinel::matches_rule(rule, packet), "destination port mismatch");
    rule.source_port = 50001;
    check(!sentinel::matches_rule(rule, *tcp), "source port mismatch");
    rule.source_port = 50000;
    check(sentinel::matches_rule(rule, *tcp), "both ports match");
    rule.source_port.reset();

    // Synthetic parsed metadata isolates matching from parsing tests.
    auto udp = *tcp;
    udp.ipv4.header.protocol = 17;
    udp.tcp.reset();
    udp.udp = sentinel::UdpHeader{};
    udp.udp->source_port = 50000;
    udp.udp->destination_port = 22;
    check(!sentinel::matches_rule(rule, udp), "UDP/22 does not match TCP/22");
    rule.protocol = 17;
    check(sentinel::matches_rule(rule, udp) && !sentinel::matches_rule(rule, *tcp),
          "UDP-specific rule distinguishes TCP");
    rule.protocol.reset();
    check(sentinel::matches_rule(rule, udp) && sentinel::matches_rule(rule, *tcp),
          "omitted protocol permits either supported transport on matching port");

    for (const std::uint8_t protocol : {1, 99}) {
        packet = *tcp;
        packet.ipv4.header.protocol = protocol;
        packet.tcp.reset();
        check(!sentinel::matches_rule(rule, packet), "non-TCP/UDP cannot satisfy ports");
        auto protocol_only = rule;
        protocol_only.destination_port.reset();
        protocol_only.protocol = protocol;
        check(sentinel::matches_rule(protocol_only, packet),
              "numeric protocol-only rule matches without transport headers");
        protocol_only.destination_port = 22;
        bool rejected = false;
        try { (void)sentinel::matches_rule(protocol_only, packet); }
        catch (const std::invalid_argument&) { rejected = true; }
        check(rejected, "explicit non-TCP/UDP plus destination port is invalid");
        protocol_only.destination_port.reset();
        protocol_only.source_port = 0;
        rejected = false;
        try { sentinel::validate_rule(protocol_only); }
        catch (const std::invalid_argument&) { rejected = true; }
        check(rejected, "explicit source port zero also requires TCP/UDP");
    }

    packet = *tcp;
    packet.tcp.reset();
    check(!sentinel::matches_rule(rule, packet), "missing TCP header cannot satisfy port");
    packet = udp;
    packet.udp.reset();
    check(!sentinel::matches_rule(rule, packet), "missing UDP header cannot satisfy port");
    for (bool first : {true, false}) {
        packet = *tcp;
        packet.ipv4.more_fragments = first;
        packet.ipv4.fragment_offset_bytes = first ? 0 : 8;
        check(!sentinel::matches_rule(rule, packet),
              "first and later fragments cannot satisfy ports even with stale TCP metadata");
        check(sentinel::matches_rule(sentinel::Rule{}, packet),
              "no port conditions permits address/protocol-only fragment matching");
    }
    for (const std::uint16_t port : {0, 65535}) {
        packet = *tcp;
        packet.tcp->source_port = port;
        packet.tcp->destination_port = port;
        rule.source_port = port;
        rule.destination_port = port;
        check(sentinel::matches_rule(rule, packet), "boundary port values match exactly");
        packet.tcp.reset();
        check(!sentinel::matches_rule(rule, packet), "absent port is not numeric zero");
    }
    rule.source_port.reset();
    rule.destination_port.reset();
    check(sentinel::matches_rule(rule, *tcp) && sentinel::matches_rule(rule, udp),
          "omitted protocol and ports leave only address conditions");
    return failures == 0 ? 0 : 1;
}
