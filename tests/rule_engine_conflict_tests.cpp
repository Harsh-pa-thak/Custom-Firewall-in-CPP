#include "rule.hpp"
#include "frame_parser.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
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

template <typename Function>
bool throws_invalid_argument(Function&& function) {
    try {
        function();
    } catch (const std::invalid_argument&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

sentinel::ParsedIpv4Packet tcp_packet() {
    sentinel::ParsedIpv4Packet packet{};
    packet.ipv4.header.source_address = {192, 168, 0, 1};
    packet.ipv4.header.destination_address = {192, 168, 0, 199};
    packet.ipv4.header.protocol = 6;
    packet.tcp = sentinel::TcpHeader{};
    packet.tcp->source_port = 50000;
    packet.tcp->destination_port = 22;
    return packet;
}

sentinel::ParsedIpv4Packet udp_packet() {
    sentinel::ParsedIpv4Packet packet{};
    packet.ipv4.header.source_address = {10, 0, 0, 5};
    packet.ipv4.header.destination_address = {10, 0, 0, 9};
    packet.ipv4.header.protocol = 17;
    packet.udp = sentinel::UdpHeader{};
    packet.udp->source_port = 53;
    packet.udp->destination_port = 5353;
    return packet;
}

sentinel::ParsedIpv4Packet icmp_packet() {
    sentinel::ParsedIpv4Packet packet{};
    packet.ipv4.header.source_address = {192, 168, 100, 10};
    packet.ipv4.header.destination_address = {192, 168, 100, 20};
    packet.ipv4.header.protocol = 1;
    return packet;
}

bool packet_ports_usable(const sentinel::ParsedIpv4Packet& packet) {
    if (packet.ipv4.more_fragments || packet.ipv4.fragment_offset_bytes != 0) {
        return false;
    }
    if (packet.ipv4.header.protocol == 6) return packet.tcp.has_value();
    if (packet.ipv4.header.protocol == 17) return packet.udp.has_value();
    return false;
}

struct AddressOption {
    const char* name;
    std::optional<sentinel::Ipv4Cidr> value;
    bool matches;
};

struct ProtocolOption {
    const char* name;
    std::optional<std::uint8_t> value;
    bool matches;
};

struct PortOption {
    const char* name;
    std::optional<std::uint16_t> value;
    bool matches;
};

std::string context_for(
    std::string_view label,
    const AddressOption& source,
    const AddressOption& destination,
    const ProtocolOption& protocol,
    const PortOption& source_port,
    const PortOption& destination_port,
    sentinel::RuleAction action) {

    std::string context(label);
    context += " src=";
    context += source.name;
    context += " dst=";
    context += destination.name;
    context += " proto=";
    context += protocol.name;
    context += " sport=";
    context += source_port.name;
    context += " dport=";
    context += destination_port.name;
    context += " action=";
    context += action == sentinel::RuleAction::allow ? "allow" : "drop";
    return context;
}

void check_match_matrix(
    std::string_view label,
    const sentinel::ParsedIpv4Packet& packet,
    std::span<const AddressOption> sources,
    std::span<const AddressOption> destinations,
    std::span<const ProtocolOption> protocols,
    std::span<const PortOption> source_ports,
    std::span<const PortOption> destination_ports) {

    for (const auto& source : sources) {
        for (const auto& destination : destinations) {
            for (const auto& protocol : protocols) {
                for (const auto& source_port : source_ports) {
                    for (const auto& destination_port : destination_ports) {
                        for (const auto action : {sentinel::RuleAction::allow,
                                                  sentinel::RuleAction::drop}) {
                            sentinel::Rule rule{};
                            rule.source_address = source.value;
                            rule.destination_address = destination.value;
                            rule.protocol = protocol.value;
                            rule.source_port = source_port.value;
                            rule.destination_port = destination_port.value;
                            rule.action = action;

                            const auto context = context_for(
                                label, source, destination, protocol,
                                source_port, destination_port, action);
                            const bool has_ports =
                                rule.source_port.has_value() ||
                                rule.destination_port.has_value();
                            const bool invalid =
                                has_ports && rule.protocol &&
                                *rule.protocol != 6 && *rule.protocol != 17;

                            if (invalid) {
                                check(throws_invalid_argument(
                                          [&] { sentinel::validate_rule(rule); }),
                                      context + " invalid rule validation");
                                check(throws_invalid_argument(
                                          [&] { (void)sentinel::matches_rule(rule, packet); }),
                                      context + " invalid rule matching");
                                check(throws_invalid_argument([&] {
                                          const std::array<sentinel::Rule, 1> list{rule};
                                          (void)sentinel::evaluate_rules(list, packet);
                                      }),
                                      context + " invalid rule evaluation");
                                check(throws_invalid_argument([&] {
                                          const std::array<sentinel::Rule, 1> list{rule};
                                          (void)sentinel::evaluate_policy(list, packet);
                                      }),
                                      context + " invalid rule policy");
                                continue;
                            }

                            check(!throws_invalid_argument(
                                      [&] { sentinel::validate_rule(rule); }),
                                  context + " valid rule accepted");

                            bool expected = source.matches &&
                                            destination.matches &&
                                            protocol.matches;
                            if (has_ports) {
                                expected = expected &&
                                           packet_ports_usable(packet) &&
                                           source_port.matches &&
                                           destination_port.matches;
                            }

                            check(sentinel::matches_rule(rule, packet) == expected,
                                  context + " matches_rule decision");

                            const std::array<sentinel::Rule, 1> list{rule};
                            const auto result = sentinel::evaluate_rules(list, packet);
                            if (expected) {
                                check(result && result->action == action &&
                                          result->rule_index == 0,
                                      context + " single-rule evaluation");
                            } else {
                                check(!result, context + " single-rule no match");
                            }

                            for (const auto default_action :
                                 {sentinel::RuleAction::allow,
                                  sentinel::RuleAction::drop}) {
                                const auto decision = sentinel::evaluate_policy(
                                    list, packet, default_action);
                                if (expected) {
                                    check(decision.action == action &&
                                              decision.matched_rule_index == 0,
                                          context + " policy matched rule");
                                } else {
                                    check(decision.action == default_action &&
                                              !decision.matched_rule_index.has_value(),
                                          context + " policy default fallback");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

} // namespace

int main() {
    const auto tcp = tcp_packet();
    const auto udp = udp_packet();
    const auto icmp = icmp_packet();

    const std::array<AddressOption, 8> tcp_sources{{
        {"absent", std::nullopt, true},
        {"exact", std::optional<sentinel::Ipv4Cidr>{
                      sentinel::Ipv4Cidr{{192, 168, 0, 1}, 32}}, true},
        {"host-normalized-/24", std::optional<sentinel::Ipv4Cidr>{
                                    sentinel::Ipv4Cidr{{192, 168, 0, 1}, 24}}, true},
        {"network-/24", std::optional<sentinel::Ipv4Cidr>{
                            sentinel::Ipv4Cidr{{192, 168, 0, 0}, 24}}, true},
        {"all-/0", std::optional<sentinel::Ipv4Cidr>{
                       sentinel::Ipv4Cidr{{203, 0, 113, 7}, 0}}, true},
        {"neighbor", std::optional<sentinel::Ipv4Cidr>{
                         sentinel::Ipv4Cidr{{192, 168, 0, 2}, 32}}, false},
        {"other-/24", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{192, 168, 1, 0}, 24}}, false},
        {"upper-/25", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{192, 168, 0, 128}, 25}}, false},
    }};
    const std::array<AddressOption, 8> tcp_destinations{{
        {"absent", std::nullopt, true},
        {"exact", std::optional<sentinel::Ipv4Cidr>{
                      sentinel::Ipv4Cidr{{192, 168, 0, 199}, 32}}, true},
        {"host-normalized-/24", std::optional<sentinel::Ipv4Cidr>{
                                    sentinel::Ipv4Cidr{{192, 168, 0, 199}, 24}}, true},
        {"lower-/25", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{192, 168, 0, 0}, 25}}, false},
        {"upper-/25", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{192, 168, 0, 128}, 25}}, true},
        {"neighbor", std::optional<sentinel::Ipv4Cidr>{
                         sentinel::Ipv4Cidr{{192, 168, 0, 198}, 32}}, false},
        {"other-/24", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{192, 168, 1, 0}, 24}}, false},
        {"all-/0", std::optional<sentinel::Ipv4Cidr>{
                       sentinel::Ipv4Cidr{{0, 0, 0, 0}, 0}}, true},
    }};
    const std::array<ProtocolOption, 5> tcp_protocols{{
        {"absent", std::nullopt, true},
        {"tcp", std::uint8_t{6}, true},
        {"udp", std::uint8_t{17}, false},
        {"icmp", std::uint8_t{1}, false},
        {"reserved", std::uint8_t{255}, false},
    }};
    const std::array<PortOption, 5> tcp_source_ports{{
        {"absent", std::nullopt, true},
        {"zero", std::uint16_t{0}, false},
        {"exact", std::uint16_t{50000}, true},
        {"neighbor", std::uint16_t{50001}, false},
        {"maximum", std::uint16_t{65535}, false},
    }};
    const std::array<PortOption, 5> tcp_destination_ports{{
        {"absent", std::nullopt, true},
        {"zero", std::uint16_t{0}, false},
        {"exact", std::uint16_t{22}, true},
        {"http", std::uint16_t{80}, false},
        {"maximum", std::uint16_t{65535}, false},
    }};

    check_match_matrix("TCP", tcp, tcp_sources, tcp_destinations, tcp_protocols,
                       tcp_source_ports, tcp_destination_ports);

    auto first_fragment = tcp;
    first_fragment.ipv4.more_fragments = true;
    check_match_matrix("TCP-first-fragment", first_fragment, tcp_sources,
                       tcp_destinations, tcp_protocols, tcp_source_ports,
                       tcp_destination_ports);

    auto later_fragment = tcp;
    later_fragment.ipv4.fragment_offset_bytes = 8;
    check_match_matrix("TCP-later-fragment", later_fragment, tcp_sources,
                       tcp_destinations, tcp_protocols, tcp_source_ports,
                       tcp_destination_ports);

    auto missing_tcp = tcp;
    missing_tcp.tcp.reset();
    check_match_matrix("TCP-missing-header", missing_tcp, tcp_sources,
                       tcp_destinations, tcp_protocols, tcp_source_ports,
                       tcp_destination_ports);

    auto missing_tcp_with_stale_udp = missing_tcp;
    missing_tcp_with_stale_udp.udp = sentinel::UdpHeader{};
    missing_tcp_with_stale_udp.udp->source_port = 50000;
    missing_tcp_with_stale_udp.udp->destination_port = 22;
    check_match_matrix("TCP-missing-header-stale-UDP", missing_tcp_with_stale_udp,
                       tcp_sources, tcp_destinations, tcp_protocols,
                       tcp_source_ports, tcp_destination_ports);

    const std::array<AddressOption, 7> udp_sources{{
        {"absent", std::nullopt, true},
        {"exact", std::optional<sentinel::Ipv4Cidr>{
                      sentinel::Ipv4Cidr{{10, 0, 0, 5}, 32}}, true},
        {"host-normalized-/24", std::optional<sentinel::Ipv4Cidr>{
                                    sentinel::Ipv4Cidr{{10, 0, 0, 5}, 24}}, true},
        {"all-/0", std::optional<sentinel::Ipv4Cidr>{
                       sentinel::Ipv4Cidr{{255, 255, 255, 255}, 0}}, true},
        {"neighbor", std::optional<sentinel::Ipv4Cidr>{
                         sentinel::Ipv4Cidr{{10, 0, 0, 6}, 32}}, false},
        {"other-/24", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{10, 0, 1, 0}, 24}}, false},
        {"lower-/32", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{10, 0, 0, 4}, 32}}, false},
    }};
    const std::array<AddressOption, 7> udp_destinations{{
        {"absent", std::nullopt, true},
        {"exact", std::optional<sentinel::Ipv4Cidr>{
                      sentinel::Ipv4Cidr{{10, 0, 0, 9}, 32}}, true},
        {"host-normalized-/24", std::optional<sentinel::Ipv4Cidr>{
                                    sentinel::Ipv4Cidr{{10, 0, 0, 9}, 24}}, true},
        {"aligned-/30", std::optional<sentinel::Ipv4Cidr>{
                            sentinel::Ipv4Cidr{{10, 0, 0, 9}, 30}}, true},
        {"other-/30", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{10, 0, 0, 4}, 30}}, false},
        {"neighbor", std::optional<sentinel::Ipv4Cidr>{
                         sentinel::Ipv4Cidr{{10, 0, 0, 8}, 32}}, false},
        {"all-/0", std::optional<sentinel::Ipv4Cidr>{
                       sentinel::Ipv4Cidr{{1, 2, 3, 4}, 0}}, true},
    }};
    const std::array<ProtocolOption, 5> udp_protocols{{
        {"absent", std::nullopt, true},
        {"udp", std::uint8_t{17}, true},
        {"tcp", std::uint8_t{6}, false},
        {"icmp", std::uint8_t{1}, false},
        {"reserved", std::uint8_t{255}, false},
    }};
    const std::array<PortOption, 5> udp_source_ports{{
        {"absent", std::nullopt, true},
        {"zero", std::uint16_t{0}, false},
        {"exact", std::uint16_t{53}, true},
        {"neighbor", std::uint16_t{54}, false},
        {"maximum", std::uint16_t{65535}, false},
    }};
    const std::array<PortOption, 5> udp_destination_ports{{
        {"absent", std::nullopt, true},
        {"zero", std::uint16_t{0}, false},
        {"exact", std::uint16_t{5353}, true},
        {"http", std::uint16_t{53}, false},
        {"maximum", std::uint16_t{65535}, false},
    }};

    check_match_matrix("UDP", udp, udp_sources, udp_destinations, udp_protocols,
                       udp_source_ports, udp_destination_ports);

    auto missing_udp_with_stale_tcp = udp;
    missing_udp_with_stale_tcp.udp.reset();
    missing_udp_with_stale_tcp.tcp = sentinel::TcpHeader{};
    missing_udp_with_stale_tcp.tcp->source_port = 53;
    missing_udp_with_stale_tcp.tcp->destination_port = 5353;
    check_match_matrix("UDP-missing-header-stale-TCP", missing_udp_with_stale_tcp,
                       udp_sources, udp_destinations, udp_protocols,
                       udp_source_ports, udp_destination_ports);

    auto mixed_transport = tcp;
    mixed_transport.udp = sentinel::UdpHeader{};
    mixed_transport.udp->source_port = 50000;
    mixed_transport.udp->destination_port = 22;
    check_match_matrix("TCP-with-stale-UDP", mixed_transport, tcp_sources,
                       tcp_destinations, tcp_protocols, tcp_source_ports,
                       tcp_destination_ports);

    const std::array<AddressOption, 6> icmp_sources{{
        {"absent", std::nullopt, true},
        {"exact", std::optional<sentinel::Ipv4Cidr>{
                      sentinel::Ipv4Cidr{{192, 168, 100, 10}, 32}}, true},
        {"host-normalized-/24", std::optional<sentinel::Ipv4Cidr>{
                                    sentinel::Ipv4Cidr{{192, 168, 100, 10}, 24}}, true},
        {"neighbor", std::optional<sentinel::Ipv4Cidr>{
                         sentinel::Ipv4Cidr{{192, 168, 100, 11}, 32}}, false},
        {"other-/24", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{192, 168, 101, 0}, 24}}, false},
        {"all-/0", std::optional<sentinel::Ipv4Cidr>{
                       sentinel::Ipv4Cidr{{0, 0, 0, 0}, 0}}, true},
    }};
    const std::array<AddressOption, 6> icmp_destinations{{
        {"absent", std::nullopt, true},
        {"exact", std::optional<sentinel::Ipv4Cidr>{
                      sentinel::Ipv4Cidr{{192, 168, 100, 20}, 32}}, true},
        {"host-normalized-/24", std::optional<sentinel::Ipv4Cidr>{
                                    sentinel::Ipv4Cidr{{192, 168, 100, 20}, 24}}, true},
        {"neighbor", std::optional<sentinel::Ipv4Cidr>{
                         sentinel::Ipv4Cidr{{192, 168, 100, 21}, 32}}, false},
        {"other-/24", std::optional<sentinel::Ipv4Cidr>{
                          sentinel::Ipv4Cidr{{192, 168, 101, 0}, 24}}, false},
        {"all-/0", std::optional<sentinel::Ipv4Cidr>{
                       sentinel::Ipv4Cidr{{255, 255, 255, 255}, 0}}, true},
    }};
    const std::array<ProtocolOption, 5> icmp_protocols{{
        {"absent", std::nullopt, true},
        {"icmp", std::uint8_t{1}, true},
        {"tcp", std::uint8_t{6}, false},
        {"udp", std::uint8_t{17}, false},
        {"reserved", std::uint8_t{255}, false},
    }};
    const std::array<PortOption, 3> icmp_source_ports{{
        {"absent", std::nullopt, true},
        {"zero", std::uint16_t{0}, false},
        {"maximum", std::uint16_t{65535}, false},
    }};
    const std::array<PortOption, 3> icmp_destination_ports{{
        {"absent", std::nullopt, true},
        {"zero", std::uint16_t{0}, false},
        {"http", std::uint16_t{80}, false},
    }};

    check_match_matrix("ICMP", icmp, icmp_sources, icmp_destinations, icmp_protocols,
                       icmp_source_ports, icmp_destination_ports);

    for (std::uint32_t protocol = 0; protocol <= 255; ++protocol) {
        auto packet = tcp;
        packet.ipv4.header.protocol = static_cast<std::uint8_t>(protocol);
        packet.tcp.reset();
        packet.udp.reset();

        sentinel::Rule unconstrained{};
        check(sentinel::matches_rule(unconstrained, packet),
              "unconstrained rule matches every IPv4 protocol");

        sentinel::Rule exact{};
        exact.protocol = static_cast<std::uint8_t>(protocol);
        check(sentinel::matches_rule(exact, packet),
              "exact protocol rule matches its numeric protocol");

        sentinel::Rule other{};
        other.protocol = static_cast<std::uint8_t>((protocol + 1) & 0xffu);
        check(!sentinel::matches_rule(other, packet),
              "different numeric protocol does not match");

        sentinel::Rule port_rule{};
        port_rule.protocol = static_cast<std::uint8_t>(protocol);
        port_rule.destination_port = 0;
        const bool ports_permitted = protocol == 6 || protocol == 17;
        check(throws_invalid_argument([&] { sentinel::validate_rule(port_rule); }) ==
                  !ports_permitted,
              "ports require TCP, UDP or an unspecified protocol");
        if (ports_permitted) {
            check(!sentinel::matches_rule(port_rule, packet),
                  "protocol header without transport cannot satisfy ports");
        }

        sentinel::Rule unspecified_protocol_ports{};
        unspecified_protocol_ports.destination_port = 0;
        check(!sentinel::matches_rule(unspecified_protocol_ports, packet),
              "port-only rule cannot match a packet without a transport header");
    }

    sentinel::Rule matching_allow{};
    matching_allow.source_address = sentinel::Ipv4Cidr{{192, 168, 0, 0}, 24};
    matching_allow.protocol = 6;
    matching_allow.destination_port = 22;
    matching_allow.action = sentinel::RuleAction::allow;

    sentinel::Rule matching_drop = matching_allow;
    matching_drop.source_address = sentinel::Ipv4Cidr{{192, 168, 0, 1}, 32};
    matching_drop.action = sentinel::RuleAction::drop;

    auto nonmatching_allow = matching_allow;
    nonmatching_allow.destination_port = 80;

    auto nonmatching_drop = nonmatching_allow;
    nonmatching_drop.action = sentinel::RuleAction::drop;

    const std::array<sentinel::Rule, 4> alphabet{
        matching_allow, matching_drop, nonmatching_allow, nonmatching_drop};
    const std::array<bool, 4> alphabet_matches{true, true, false, false};
    for (std::size_t choice = 0; choice < alphabet.size(); ++choice) {
        check(sentinel::matches_rule(alphabet[choice], tcp) == alphabet_matches[choice],
              "conflict alphabet rule has its expected match status");
    }

    for (std::size_t length = 0; length <= 5; ++length) {
        std::size_t sequence_count = 1;
        for (std::size_t i = 0; i < length; ++i) sequence_count *= alphabet.size();
        for (std::size_t code = 0; code < sequence_count; ++code) {
            std::vector<sentinel::Rule> rules;
            std::vector<unsigned char> matches;
            rules.reserve(length);
            matches.reserve(length);
            std::size_t value = code;
            for (std::size_t position = 0; position < length; ++position) {
                const auto choice = value % alphabet.size();
                value /= alphabet.size();
                rules.push_back(alphabet[choice]);
                matches.push_back(alphabet_matches[choice] ? 1u : 0u);
            }

            bool have_drop = false;
            bool have_allow = false;
            std::size_t drop_index = 0;
            std::size_t allow_index = 0;
            for (std::size_t i = 0; i < length; ++i) {
                if (!matches[i]) continue;
                if (rules[i].action == sentinel::RuleAction::drop && !have_drop) {
                    have_drop = true;
                    drop_index = i;
                }
                if (rules[i].action == sentinel::RuleAction::allow && !have_allow) {
                    have_allow = true;
                    allow_index = i;
                }
            }
            std::optional<sentinel::RuleMatch> expected;
            if (have_drop) {
                expected = sentinel::RuleMatch{sentinel::RuleAction::drop, drop_index};
            } else if (have_allow) {
                expected = sentinel::RuleMatch{sentinel::RuleAction::allow, allow_index};
            }

            const auto context = "sequence length=" + std::to_string(length) +
                                 " code=" + std::to_string(code);
            const auto result =
                sentinel::evaluate_rules(std::span<const sentinel::Rule>(rules), tcp);
            const bool same =
                result.has_value() == expected.has_value() &&
                (!result ||
                 (result->action == expected->action &&
                  result->rule_index == expected->rule_index));
            check(same, context + " evaluation verdict and earliest index");

            for (const auto default_action :
                 {sentinel::RuleAction::allow, sentinel::RuleAction::drop}) {
                const auto decision = sentinel::evaluate_policy(
                    std::span<const sentinel::Rule>(rules), tcp, default_action);
                if (expected) {
                    check(decision.action == expected->action &&
                              decision.matched_rule_index == expected->rule_index,
                          context + " policy preserves matched rule");
                } else {
                    check(decision.action == default_action &&
                              !decision.matched_rule_index.has_value(),
                          context + " policy uses default on no match");
                }
            }
        }
    }

    const std::array<sentinel::Rule, 5> five_matching{{
        matching_allow,
        matching_drop,
        [] {
            sentinel::Rule rule{};
            rule.protocol = 6;
            rule.source_port = 50000;
            rule.destination_port = 22;
            rule.action = sentinel::RuleAction::allow;
            return rule;
        }(),
        [] {
            sentinel::Rule rule{};
            rule.destination_address = sentinel::Ipv4Cidr{{192, 168, 0, 199}, 32};
            rule.action = sentinel::RuleAction::drop;
            return rule;
        }(),
        [] {
            sentinel::Rule rule{};
            rule.source_address = sentinel::Ipv4Cidr{{192, 168, 0, 1}, 32};
            rule.destination_address = sentinel::Ipv4Cidr{{192, 168, 0, 0}, 24};
            rule.protocol = 6;
            rule.action = sentinel::RuleAction::allow;
            return rule;
        }(),
    }};
    for (const auto& rule : five_matching) {
        check(sentinel::matches_rule(rule, tcp),
              "permutation fixture rule matches the packet");
    }

    std::array<std::size_t, 5> order{0, 1, 2, 3, 4};
    do {
        for (unsigned mask = 0; mask < (1u << 5); ++mask) {
            std::array<sentinel::Rule, 5> rules{};
            for (std::size_t position = 0; position < rules.size(); ++position) {
                rules[position] = five_matching[order[position]];
                rules[position].action = ((mask >> position) & 1u) != 0
                                             ? sentinel::RuleAction::drop
                                             : sentinel::RuleAction::allow;
            }
            std::size_t drop_position = rules.size();
            for (std::size_t position = 0; position < rules.size(); ++position) {
                if (rules[position].action == sentinel::RuleAction::drop) {
                    drop_position = position;
                    break;
                }
            }
            const auto result = sentinel::evaluate_rules(rules, tcp);
            const auto context = "permutation mask=" + std::to_string(mask) +
                                 " first=" + std::to_string(order[0]) +
                                 " second=" + std::to_string(order[1]) +
                                 " third=" + std::to_string(order[2]) +
                                 " fourth=" + std::to_string(order[3]) +
                                 " fifth=" + std::to_string(order[4]);
            if (drop_position < rules.size()) {
                check(result &&
                          result->action == sentinel::RuleAction::drop &&
                          result->rule_index == drop_position,
                      context + " drops at earliest matching DROP");
            } else {
                check(result &&
                          result->action == sentinel::RuleAction::allow &&
                          result->rule_index == 0,
                      context + " allows at earliest rule");
            }
        }
    } while (std::next_permutation(order.begin(), order.end()));

    const sentinel::Ipv4Address target{192, 168, 100, 10};
    auto prefix_packet = tcp;
    prefix_packet.ipv4.header.source_address = target;
    for (int first_prefix = 0; first_prefix <= 32; ++first_prefix) {
        sentinel::Rule first_rule{};
        first_rule.source_address =
            sentinel::Ipv4Cidr{target, first_prefix};
        first_rule.protocol = 6;
        first_rule.destination_port = 22;
        for (int second_prefix = 0; second_prefix <= 32; ++second_prefix) {
            sentinel::Rule second_rule{};
            second_rule.source_address =
                sentinel::Ipv4Cidr{target, second_prefix};
            second_rule.protocol = 6;
            second_rule.destination_port = 22;
            check(sentinel::matches_rule(first_rule, prefix_packet) &&
                      sentinel::matches_rule(second_rule, prefix_packet),
                  "every prefix of the packet address matches the packet");
            for (const auto first_action :
                 {sentinel::RuleAction::allow, sentinel::RuleAction::drop}) {
                first_rule.action = first_action;
                for (const auto second_action :
                     {sentinel::RuleAction::allow, sentinel::RuleAction::drop}) {
                    second_rule.action = second_action;
                    for (bool first_first : {true, false}) {
                        const std::array<sentinel::Rule, 2> rules{
                            first_first ? first_rule : second_rule,
                            first_first ? second_rule : first_rule};
                        const bool first_is_drop =
                            rules[0].action == sentinel::RuleAction::drop;
                        const bool second_is_drop =
                            rules[1].action == sentinel::RuleAction::drop;
                        const auto expected_action =
                            first_is_drop || second_is_drop
                                ? sentinel::RuleAction::drop
                                : sentinel::RuleAction::allow;
                        const std::size_t expected_index =
                            first_is_drop ? 0 : (second_is_drop ? 1 : 0);
                        const auto result = sentinel::evaluate_rules(rules, prefix_packet);
                        check(result && result->action == expected_action &&
                                  result->rule_index == expected_index,
                              "prefix conflict matrix denies with earliest DROP");
                    }
                }
            }
        }
    }

    for (int prefix = 0; prefix <= 32; ++prefix) {
        sentinel::Rule broad_nonmatch{};
        broad_nonmatch.source_address =
            sentinel::Ipv4Cidr{{63, 247, 155, 245}, prefix};
        broad_nonmatch.protocol = 6;
        broad_nonmatch.destination_port = 22;
        broad_nonmatch.action = sentinel::RuleAction::drop;
        const bool contains = sentinel::matches_rule(broad_nonmatch, prefix_packet);
        check(contains == (prefix == 0),
              "complement subnet matches only at prefix zero");
        auto prefix_allow = matching_allow;
        prefix_allow.source_address = sentinel::Ipv4Cidr{target, 32};
        const std::array<sentinel::Rule, 2> rules{
            prefix_allow, broad_nonmatch};
        const auto result = sentinel::evaluate_rules(rules, prefix_packet);
        if (prefix == 0) {
            check(result && result->action == sentinel::RuleAction::drop &&
                      result->rule_index == 1,
                  "matching broad DROP overrides later ALLOW");
        } else {
            check(result && result->action == sentinel::RuleAction::allow &&
                      result->rule_index == 0,
                  "nonmatching broad DROP cannot override ALLOW");
        }
    }

    sentinel::Rule invalid_protocol_rule{};
    invalid_protocol_rule.protocol = 1;
    invalid_protocol_rule.destination_port = 22;
    const std::array<sentinel::Rule, 4> invalid_variants{{
        invalid_protocol_rule,
        [] {
            sentinel::Rule rule{};
            rule.protocol = 0;
            rule.source_port = 0;
            return rule;
        }(),
        [] {
            sentinel::Rule rule{};
            rule.protocol = 58;
            rule.source_port = 65535;
            rule.destination_port = 65535;
            return rule;
        }(),
        [] {
            sentinel::Rule rule{};
            rule.protocol = 255;
            rule.destination_port = 0;
            return rule;
        }(),
    }};
    for (const auto& invalid : invalid_variants) {
        check(throws_invalid_argument([&] { sentinel::validate_rule(invalid); }),
              "invalid protocol/port pair fails validation");
        check(throws_invalid_argument(
                  [&] { (void)sentinel::matches_rule(invalid, tcp); }),
              "invalid rule fails direct matching");
        check(throws_invalid_argument([&] {
                  const std::array<sentinel::Rule, 1> list{invalid};
                  (void)sentinel::evaluate_rules(list, tcp);
              }),
              "invalid single rule fails evaluation");
        for (const auto default_action :
             {sentinel::RuleAction::allow, sentinel::RuleAction::drop}) {
            check(throws_invalid_argument([&] {
                      const std::array<sentinel::Rule, 1> list{invalid};
                      (void)sentinel::evaluate_policy(list, tcp, default_action);
                  }),
                  "invalid single rule fails policy evaluation");
        }
    }

    for (std::size_t position = 0; position <= 5; ++position) {
        for (const bool matching_base : {true, false}) {
            std::vector<sentinel::Rule> rules(
                5, matching_base ? matching_allow : nonmatching_allow);
            rules.insert(rules.begin() + static_cast<std::ptrdiff_t>(position),
                         invalid_protocol_rule);
            check(throws_invalid_argument([&] {
                      (void)sentinel::evaluate_rules(rules, tcp);
                  }),
                  "invalid rule fails at every list position before verdict");
            for (const auto default_action :
                 {sentinel::RuleAction::allow, sentinel::RuleAction::drop}) {
                check(throws_invalid_argument([&] {
                          (void)sentinel::evaluate_policy(rules, tcp, default_action);
                      }),
                      "invalid rule fails policy at every list position");
            }
        }
    }

    for (const auto valid_protocol :
         {std::optional<std::uint8_t>{}, std::optional<std::uint8_t>{6},
          std::optional<std::uint8_t>{17}}) {
        sentinel::Rule valid{};
        valid.protocol = valid_protocol;
        valid.source_port = 0;
        valid.destination_port = 65535;
        check(!throws_invalid_argument([&] { sentinel::validate_rule(valid); }),
              "TCP, UDP or unspecified protocol may carry both ports");
    }

    const std::array<sentinel::Rule, 1> single_matching{matching_allow};
    check(sentinel::evaluate_rules(std::span<const sentinel::Rule>{}, tcp) ==
              std::nullopt,
          "empty rule list has no match");
    check(!sentinel::evaluate_policy(std::span<const sentinel::Rule>{}, tcp,
                                     sentinel::RuleAction::allow)
               .matched_rule_index.has_value(),
          "empty policy uses configured default without provenance");

    std::vector<sentinel::Rule> large(4096, nonmatching_allow);
    check(!sentinel::evaluate_rules(large, tcp).has_value(),
          "large all-nonmatching list returns no match");

    large[0] = matching_allow;
    auto large_result = sentinel::evaluate_rules(large, tcp);
    check(large_result && large_result->action == sentinel::RuleAction::allow &&
              large_result->rule_index == 0,
          "large list reports early allow");

    large[0] = matching_drop;
    large_result = sentinel::evaluate_rules(large, tcp);
    check(large_result && large_result->action == sentinel::RuleAction::drop &&
              large_result->rule_index == 0,
          "large list reports early drop");

    large.assign(4096, matching_allow);
    large[4095] = matching_drop;
    large_result = sentinel::evaluate_rules(large, tcp);
    check(large_result && large_result->action == sentinel::RuleAction::drop &&
              large_result->rule_index == 4095,
          "large matching-allow list finds final DROP");

    large.assign(4096, matching_allow);
    large_result = sentinel::evaluate_rules(large, tcp);
    check(large_result && large_result->action == sentinel::RuleAction::allow &&
              large_result->rule_index == 0,
          "large all-allowing list reports first ALLOW");

    large.assign(4096, matching_allow);
    large[2047] = matching_drop;
    large[4095] = matching_drop;
    large_result = sentinel::evaluate_rules(large, tcp);
    check(large_result && large_result->action == sentinel::RuleAction::drop &&
              large_result->rule_index == 2047,
          "large list reports earliest of multiple DROPs");

    large.assign(4095, nonmatching_allow);
    large.push_back(matching_allow);
    large_result = sentinel::evaluate_rules(large, tcp);
    check(large_result && large_result->action == sentinel::RuleAction::allow &&
              large_result->rule_index == 4095,
          "large list finds final ALLOW after nonmatches");

    const auto first_repeat = sentinel::evaluate_rules(single_matching, tcp);
    const auto second_repeat = sentinel::evaluate_rules(single_matching, tcp);
    check(first_repeat && second_repeat &&
              first_repeat->rule_index == 0 &&
              first_repeat->action == sentinel::RuleAction::allow &&
              second_repeat->action == first_repeat->action &&
              second_repeat->rule_index == first_repeat->rule_index,
          "repeated evaluation of a single rule is deterministic");

    return failures == 0 ? 0 : 1;
}
