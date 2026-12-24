#include "rule.hpp"
#include "frame_parser.hpp"

#include <array>
#include <algorithm>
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
    const auto raw_bytes = std::span{frame}.subspan(14);
    const auto raw_result = sentinel::parse_ipv4_with_transport(raw_bytes);
    const auto* raw = std::get_if<sentinel::ParsedIpv4Packet>(&raw_result);
    if (!raw) {
        std::cerr << "FAIL: raw IPv4 TCP fixture did not parse\n";
        return 1;
    }
    auto allow_rule = rule;
    allow_rule.action = sentinel::RuleAction::allow;
    const std::array conflict_rules{allow_rule, rule, rule};
    const auto raw_decision = sentinel::evaluate_policy(conflict_rules, *raw);
    const auto frame_decision = sentinel::evaluate_policy(conflict_rules, *tcp);
    check(raw_decision.action == sentinel::RuleAction::drop &&
          raw_decision.matched_rule_index == 1 &&
          raw_decision.action == frame_decision.action &&
          raw_decision.matched_rule_index == frame_decision.matched_rule_index,
          "raw IPv4 and Ethernet produce the same earliest deny-overrides decision");
    const auto truncated = sentinel::parse_ipv4_with_transport(raw_bytes.first(raw_bytes.size() - 1));
    const auto* error = std::get_if<sentinel::Ipv4HeaderError>(&truncated);
    check(error && *error == sentinel::Ipv4HeaderError::truncated,
          "raw path rejects truncated packets before rule evaluation");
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

    sentinel::Rule broad_allow{};
    broad_allow.source_address = sentinel::Ipv4Cidr{{192, 168, 0, 0}, 24};
    broad_allow.protocol = 6;
    broad_allow.destination_port = 22;
    broad_allow.action = sentinel::RuleAction::allow;
    auto specific_drop = broad_allow;
    specific_drop.source_address = sentinel::Ipv4Cidr{{192, 168, 0, 1}, 32};
    specific_drop.action = sentinel::RuleAction::drop;

    const std::array drop_first{specific_drop, broad_allow};
    const auto dropped = sentinel::evaluate_rules(drop_first, *tcp);
    check(dropped && dropped->action == sentinel::RuleAction::drop && dropped->rule_index == 0,
          "matching drop wins over later allow");

    const std::array allow_first{broad_allow, specific_drop};
    const auto denied_after_allow = sentinel::evaluate_rules(allow_first, *tcp);
    check(denied_after_allow && denied_after_allow->action == sentinel::RuleAction::drop &&
              denied_after_allow->rule_index == 1,
          "later matching DROP overrides earlier ALLOW and supplies its own index");

    auto broad_drop = broad_allow;
    broad_drop.action = sentinel::RuleAction::drop;
    auto specific_allow = specific_drop;
    specific_allow.action = sentinel::RuleAction::allow;
    for (const auto& rules : {std::array{specific_allow, broad_drop},
                              std::array{broad_drop, specific_allow}}) {
        const auto result = sentinel::evaluate_rules(rules, *tcp);
        check(result && result->action == sentinel::RuleAction::drop,
              "specific ALLOW cannot override a matching broad DROP in either order");
    }

    const std::array overlapping{broad_allow, specific_drop, broad_allow};
    std::array<std::size_t, 3> order{0, 1, 2};
    do {
        const std::array rules{overlapping[order[0]], overlapping[order[1]], overlapping[order[2]]};
        const auto result = sentinel::evaluate_rules(rules, *tcp);
        const auto drop_position = static_cast<std::size_t>(
            std::find(order.begin(), order.end(), 1) - order.begin());
        check(result && result->action == sentinel::RuleAction::drop &&
                  result->rule_index == drop_position,
              "all permutations deny and identify the matching DROP");
    } while (std::next_permutation(order.begin(), order.end()));

    const std::array duplicate_drops{broad_allow, specific_drop, broad_drop};
    const auto first_drop = sentinel::evaluate_rules(duplicate_drops, *tcp);
    check(first_drop && first_drop->action == sentinel::RuleAction::drop && first_drop->rule_index == 1,
          "multiple matching DROP rules report the earliest matching DROP");

    packet = *tcp;
    packet.ipv4.header.source_address = {192, 168, 0, 10};
    const auto second = sentinel::evaluate_rules(drop_first, packet);
    check(second && second->action == sentinel::RuleAction::allow && second->rule_index == 1,
          "skip nonmatching rule and report second rule's original position");
    const auto allow_without_conflict = sentinel::evaluate_rules(allow_first, packet);
    check(allow_without_conflict && allow_without_conflict->action == sentinel::RuleAction::allow &&
              allow_without_conflict->rule_index == 0,
          "nonmatching later DROP does not override a matching ALLOW");
    packet.tcp->destination_port = 80;
    check(!sentinel::evaluate_rules(drop_first, packet), "no matching rule returns no result");
    check(!sentinel::evaluate_rules(std::span<const sentinel::Rule>{}, *tcp),
          "empty list returns no result, not implicit allow or drop");

    const std::array duplicates{broad_allow, broad_allow};
    const auto duplicate_match = sentinel::evaluate_rules(duplicates, *tcp);
    check(duplicate_match && duplicate_match->rule_index == 0 &&
              duplicate_match->action == sentinel::RuleAction::allow,
          "identical matching rules select the earliest index");

    auto invalid_rule = broad_allow;
    invalid_rule.protocol = 1; // ICMP cannot have a destination port condition.
    const std::array invalid_after_match{broad_allow, invalid_rule};
    bool invalid_list_rejected = false;
    try { (void)sentinel::evaluate_rules(invalid_after_match, *tcp); }
    catch (const std::invalid_argument&) { invalid_list_rejected = true; }
    check(invalid_list_rejected, "earlier allow cannot hide a later invalid rule");
    const std::array invalid_before_match{invalid_rule, broad_allow};
    invalid_list_rejected = false;
    try { (void)sentinel::evaluate_rules(invalid_before_match, *tcp); }
    catch (const std::invalid_argument&) { invalid_list_rejected = true; }
    check(invalid_list_rejected, "invalid rule before a match is rejected");
    const std::array invalid_after_drop{specific_drop, invalid_rule};
    invalid_list_rejected = false;
    try { (void)sentinel::evaluate_rules(invalid_after_drop, *tcp); }
    catch (const std::invalid_argument&) { invalid_list_rejected = true; }
    check(invalid_list_rejected, "matching DROP cannot hide an invalid configuration");

    const auto again = sentinel::evaluate_rules(drop_first, *tcp);
    check(again && dropped && again->action == dropped->action &&
              again->rule_index == dropped->rule_index,
          "repeated evaluation of unchanged inputs is deterministic");

    const auto initial_policy = sentinel::evaluate_policy({}, *tcp);
    check(initial_policy.action == sentinel::RuleAction::drop &&
              !initial_policy.matched_rule_index.has_value(),
          "omitted default is DROP with default-policy provenance");

    auto unmatched_packet = *tcp;
    unmatched_packet.tcp->destination_port = 80;
    auto second_rule_packet = *tcp;
    second_rule_packet.ipv4.header.source_address = {192, 168, 0, 10};
    for (const auto default_action : {sentinel::RuleAction::drop, sentinel::RuleAction::allow}) {
        const auto empty_policy = sentinel::evaluate_policy({}, *tcp, default_action);
        check(empty_policy.action == default_action && !empty_policy.matched_rule_index,
              "empty list uses the configured default");
        const auto no_match = sentinel::evaluate_policy(drop_first, unmatched_packet, default_action);
        check(no_match.action == default_action && !no_match.matched_rule_index,
              "nonempty list without a match uses the configured default");
        const auto matched_drop = sentinel::evaluate_policy(drop_first, *tcp, default_action);
        check(matched_drop.action == sentinel::RuleAction::drop &&
                  matched_drop.matched_rule_index == 0,
              "matching DROP overrides either default and preserves index zero");
        const auto matched_allow = sentinel::evaluate_policy(duplicates, *tcp, default_action);
        check(matched_allow.action == sentinel::RuleAction::allow &&
                  matched_allow.matched_rule_index == 0,
              "matching ALLOW without a matching DROP overrides either default");
        const auto conflict = sentinel::evaluate_policy(allow_first, *tcp, default_action);
        check(conflict.action == sentinel::RuleAction::drop && conflict.matched_rule_index == 1,
              "matching DROP beats ALLOW under either default policy");
        const auto later_match = sentinel::evaluate_policy(drop_first, second_rule_packet, default_action);
        check(later_match.action == sentinel::RuleAction::allow &&
                  later_match.matched_rule_index == 1,
              "policy decision preserves the original index after skipping a nonmatch");

        bool invalid_policy_rejected = false;
        try { (void)sentinel::evaluate_policy(invalid_after_match, *tcp, default_action); }
        catch (const std::invalid_argument&) { invalid_policy_rejected = true; }
        check(invalid_policy_rejected, "invalid configuration cannot be hidden by a match or default");
        invalid_policy_rejected = false;
        try { (void)sentinel::evaluate_policy(invalid_before_match, unmatched_packet, default_action); }
        catch (const std::invalid_argument&) { invalid_policy_rejected = true; }
        check(invalid_policy_rejected, "invalid configuration is not a no-match fallback");
    }
    return failures == 0 ? 0 : 1;
}
