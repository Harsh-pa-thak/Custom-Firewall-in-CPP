#include "stateful_firewall.hpp"
#include "traffic_statistics.hpp"

#include <array>
#include <iostream>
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

using namespace sentinel;

ParsedIpv4Packet tcp(bool reverse, std::uint8_t flags, std::uint32_t seq,
                     std::uint32_t ack = 0, std::size_t bytes = 0) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = reverse ? Ipv4Address{10, 0, 0, 2} : Ipv4Address{10, 0, 0, 1};
    packet.ipv4.header.destination_address = reverse ? Ipv4Address{10, 0, 0, 1} : Ipv4Address{10, 0, 0, 2};
    packet.ipv4.header.protocol = 6;
    packet.tcp.emplace();
    packet.tcp->source_port = reverse ? 443 : 50000;
    packet.tcp->destination_port = reverse ? 50000 : 443;
    packet.tcp->flags = flags;
    packet.tcp->sequence_number = seq;
    packet.tcp->acknowledgment_number = ack;
    packet.tcp->payload_length = bytes;
    return packet;
}

ParsedIpv4Packet udp(bool reverse = false) {
    auto packet = tcp(reverse, 0, 0);
    packet.udp.emplace();
    packet.udp->source_port = packet.tcp->source_port;
    packet.udp->destination_port = packet.tcp->destination_port;
    packet.tcp.reset();
    packet.ipv4.header.protocol = 17;
    return packet;
}

std::vector<Rule> outbound() {
    Rule allow;
    allow.source_address.emplace(Ipv4Address{10, 0, 0, 1});
    allow.action = RuleAction::allow;
    return {allow};
}

bool same_snapshot(const TrafficStatisticsSnapshot& left, const TrafficStatisticsSnapshot& right) {
    return left.packets == right.packets && left.allowed == right.allowed &&
           left.dropped == right.dropped && left.new_flows == right.new_flows &&
           left.reasons == right.reasons;
}

void direct_statistics() {
    TrafficStatistics statistics;
    const auto& initial = statistics.snapshot();
    check(initial.packets == 0 && initial.allowed == 0 && initial.dropped == 0 &&
              initial.new_flows == 0,
          "new statistics start at zero");
    for (const auto count : initial.reasons) check(count == 0, "new reason counters start at zero");

    std::array<bool, state_reason_count> seen{};
    for (std::size_t index = 0; index < state_reason_count; ++index) {
        const auto reason = static_cast<StateReason>(index);
        const auto mapped = state_reason_index(reason);
        check(mapped == index && mapped < seen.size() && !seen[mapped],
              "every reason maps to one unique bounded index");
        if (mapped < seen.size()) seen[mapped] = true;
    }
    check(state_reason_index(static_cast<StateReason>(state_reason_count)) == state_reason_count,
          "unknown reason gets a sentinel index");

    StateDecision decision{RuleAction::allow, StateReason::rule_allow, {}, {}, {}, {}, true};
    statistics.record(decision);
    decision = {RuleAction::drop, StateReason::rule_drop, {}, {}, {}, {}, false};
    statistics.record(decision);
    decision = {RuleAction::allow, StateReason::tracked_flow, {}, {}, {}, {}, false};
    statistics.record(decision);
    decision = {RuleAction::drop, StateReason::malformed_packet, {}, {}, {}, {}, false};
    statistics.record(decision);

    const auto& snapshot = statistics.snapshot();
    check(snapshot.packets == 4 && snapshot.allowed == 2 && snapshot.dropped == 2 &&
              snapshot.new_flows == 1,
          "direct records update packet, verdict, and new-flow totals");
    check(snapshot.reasons[state_reason_index(StateReason::rule_allow)] == 1 &&
              snapshot.reasons[state_reason_index(StateReason::rule_drop)] == 1 &&
              snapshot.reasons[state_reason_index(StateReason::tracked_flow)] == 1 &&
              snapshot.reasons[state_reason_index(StateReason::malformed_packet)] == 1,
          "direct records update reason buckets");
    for (const auto reason : {StateReason::default_allow, StateReason::default_drop,
                              StateReason::invalid_tcp, StateReason::fragmented,
                              StateReason::table_full, StateReason::clock_regression,
                              StateReason::ambiguous_endpoints, StateReason::resource_failure,
                              StateReason::temporary_block})
        check(snapshot.reasons[state_reason_index(reason)] == 0,
              "unrecorded reason counters stay zero");

    const std::string expected =
        "packets=4 allowed=2 dropped=2 new-flows=1 entries=7\n"
        "rule_allow=1\n"
        "rule_drop=1\n"
        "default_allow=0\n"
        "default_drop=0\n"
        "tracked_flow=1\n"
        "invalid_tcp=0\n"
        "fragmented=0\n"
        "malformed_packet=1\n"
        "table_full=0\n"
        "clock_regression=0\n"
        "ambiguous_endpoints=0\n"
        "resource_failure=0\n"
        "temporary_block=0";
    const auto formatted = format_traffic_statistics(snapshot, 7, 4096);
    check(formatted == expected, "statistics format is deterministic and lists every reason");
    const auto header_end = expected.find('\n');
    check(format_traffic_statistics(snapshot, 7, static_cast<std::size_t>(header_end)) ==
              expected.substr(0, header_end),
          "exact header bound keeps only the header");
    const auto clipped =
        format_traffic_statistics(snapshot, 7, expected.size() - 1);
    check(clipped.size() <= expected.size() - 1 && clipped != expected &&
              clipped.find("\n... truncated") != std::string::npos,
          "over-limit statistics stay bounded and signal truncation");
    const auto prefix = format_traffic_statistics(snapshot, 7, 10);
    check(prefix == "packets=4 " && prefix.size() == 10,
          "tiny limit bounds raw prefix output");
    check(format_traffic_statistics(snapshot, 7, 0).empty(),
          "zero limit returns no statistics text");
}

void engine_statistics() {
    StatefulFirewall engine(outbound());
    auto expect = [&](const StateDecision& decision, RuleAction action, StateReason reason,
                      bool new_flow, std::string_view label) {
        check(decision.action == action && decision.reason == reason &&
                  decision.new_flow == new_flow,
              label);
    };
    expect(engine.evaluate(tcp(false, 2, 100), 0), RuleAction::allow,
           StateReason::rule_allow, true, "new TCP flow counted");
    expect(engine.evaluate(tcp(true, 0x12, 900, 101), 1), RuleAction::allow,
           StateReason::tracked_flow, false, "reverse SYN/ACK counted");
    expect(engine.evaluate(tcp(false, 0x10, 101, 901), 2), RuleAction::allow,
           StateReason::rule_allow, false, "final handshake ACK counted");
    expect(engine.evaluate(tcp(false, 0x18, 101, 901, 5), 3), RuleAction::allow,
           StateReason::rule_allow, false, "TCP data counted");
    expect(engine.evaluate(tcp(false, 0x18, 108, 901, 2), 4), RuleAction::drop,
           StateReason::invalid_tcp, false, "invalid TCP data counted as drop");
    expect(engine.evaluate(udp(), 5), RuleAction::allow,
           StateReason::rule_allow, true, "new UDP flow counted");
    expect(engine.evaluate(udp(true), 6), RuleAction::allow,
           StateReason::tracked_flow, false, "reverse UDP flow counted");
    auto foreign = udp();
    foreign.ipv4.header.source_address = Ipv4Address{10, 0, 0, 3};
    expect(engine.evaluate(foreign, 7), RuleAction::drop,
           StateReason::default_drop, false, "unmatched flow counted as default drop");
    expect(engine.evaluate_ipv4({}, 8), RuleAction::drop,
           StateReason::malformed_packet, false, "malformed raw packet counted once");

    const auto& totals = engine.traffic_statistics();
    check(totals.packets == 9 && totals.allowed == 6 && totals.dropped == 3 &&
              totals.new_flows == 2,
          "engine totals match known traffic");
    check(totals.reasons[state_reason_index(StateReason::rule_allow)] == 4 &&
              totals.reasons[state_reason_index(StateReason::tracked_flow)] == 2 &&
              totals.reasons[state_reason_index(StateReason::invalid_tcp)] == 1 &&
              totals.reasons[state_reason_index(StateReason::default_drop)] == 1 &&
              totals.reasons[state_reason_index(StateReason::malformed_packet)] == 1,
          "engine reason counts match known decisions");
    check(engine.size() == 2, "statistics do not change tracked entry count");

    const auto before_replace = totals;
    engine.replace_rules({}, RuleAction::drop);
    check(same_snapshot(engine.traffic_statistics(), before_replace),
          "rule replacement preserves collected statistics");
    auto fresh = udp();
    fresh.udp->source_port = 50001;
    expect(engine.evaluate(fresh, 9), RuleAction::drop,
           StateReason::default_drop, false, "post-replace drop is counted");
    const auto& after_replace = engine.traffic_statistics();
    check(after_replace.packets == 10 && after_replace.allowed == 6 &&
              after_replace.dropped == 4 &&
              after_replace.reasons[state_reason_index(StateReason::default_drop)] == 2,
          "collected statistics continue after rule replacement");
}

} // namespace

int main() {
    direct_statistics();
    engine_statistics();
    if (failures != 0) {
        std::cerr << failures << " traffic statistics checks failed\n";
        return 1;
    }
    std::cout << "Traffic statistics tests passed\n";
    return 0;
}
