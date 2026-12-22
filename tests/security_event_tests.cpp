#include "security_event.hpp"
#include "stateful_firewall.hpp"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <variant>
#include <vector>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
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
ParsedIpv4Packet icmp() {
    auto packet = udp();
    packet.udp.reset();
    packet.ipv4.header.protocol = 1;
    packet.icmp.emplace();
    packet.icmp->type = 8;
    packet.icmp->code = 0;
    return packet;
}
std::vector<Rule> outbound_rules() {
    Rule allow;
    allow.source_address.emplace(Ipv4Address{10, 0, 0, 1});
    allow.action = RuleAction::allow;
    return {allow};
}
std::vector<std::uint8_t> wire_udp() {
    std::vector<std::uint8_t> bytes(28, 0);
    bytes[0] = 0x45;
    bytes[3] = 28;
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12] = 192; bytes[13] = 168; bytes[14] = 100; bytes[15] = 10;
    bytes[16] = 192; bytes[17] = 168; bytes[18] = 100; bytes[19] = 20;
    bytes[20] = 0xc3; bytes[21] = 0x50;
    bytes[22] = 0x01; bytes[23] = 0xbb;
    bytes[25] = 8;
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < 20; i += 2)
        sum += (static_cast<std::uint32_t>(bytes[i]) << 8) | bytes[i + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const auto checksum = static_cast<std::uint16_t>(~sum);
    bytes[10] = static_cast<std::uint8_t>(checksum >> 8);
    bytes[11] = static_cast<std::uint8_t>(checksum);
    return bytes;
}
bool same_decision(const StateDecision& left, const StateDecision& right) {
    return left.action == right.action && left.reason == right.reason &&
           left.rule_index == right.rule_index && left.direction == right.direction &&
           left.tcp_phase == right.tcp_phase && left.tcp_error == right.tcp_error;
}

class ThrowingListener final : public SecurityEventListener {
public:
    void on_security_event(const SecurityEvent&) override {
        throw std::runtime_error("listener failure");
    }
};

void event_fields() {
    SecurityEventLog log(16);
    StatefulFirewall engine(outbound_rules());
    engine.set_security_listener(&log);
    const auto syn = engine.evaluate(tcp(false, 2, 100), 10);
    check(syn.action == RuleAction::allow && syn.reason == StateReason::rule_allow,
          "SYN decision unchanged with listener");
    check(log.size() == 1, "one event published per decision");
    const FlowKey expected{{10, 0, 0, 1}, {10, 0, 0, 2}, 50000, 443, 6};
    if (log.size() == 1) {
        const auto& event = log.events()[0];
        check(event.timestamp_ms == 10 && event.action == RuleAction::allow &&
              event.reason == StateReason::rule_allow && event.rule_index == 0 &&
              event.new_flow && event.tcp_flags == 0x02,
              "ALLOW event preserves timestamp, action, reason, rule index, new-flow flag and TCP flags");
        check(event.flow == expected && event.direction == FlowDirection::original &&
              event.tcp_phase == TcpPhase::syn_sent && !event.tcp_error,
              "ALLOW event carries flow, direction and TCP phase");
    }
    const auto reply = engine.evaluate(tcp(true, 0x12, 900, 101), 11);
    check(reply.action == RuleAction::allow && reply.reason == StateReason::tracked_flow,
          "tracked reply decision unchanged");
    check(log.size() == 2, "tracked reply publishes one event");
    if (log.size() == 2) {
        const auto& event = log.events()[1];
        const FlowKey reverse{{10, 0, 0, 2}, {10, 0, 0, 1}, 443, 50000, 6};
        check(event.timestamp_ms == 11 && event.reason == StateReason::tracked_flow &&
              !event.rule_index && !event.new_flow && event.tcp_flags == 0x12,
              "tracked event has no rule index, is not a new flow and preserves reply flags");
        check(event.flow == reverse && event.direction == FlowDirection::reverse &&
              event.tcp_phase == TcpPhase::syn_received,
              "tracked event preserves directional flow and reverse lookup direction");
    }
    const auto final_ack = engine.evaluate(tcp(false, 0x10, 101, 901), 12);
    check(final_ack.tcp_phase == TcpPhase::established, "handshake completes with listener attached");
    check(log.size() == 3 && log.dropped() == 0, "three decisions publish three events");
    if (log.size() == 3)
        check(log.events()[2].tcp_phase == TcpPhase::established && log.events()[2].flow == expected &&
              !log.events()[2].new_flow && log.events()[2].tcp_flags == 0x10,
              "final ACK event reports established phase and original flags without new-flow flag");
}

void drop_and_error_events() {
    auto rules = outbound_rules();
    Rule drop_reply;
    drop_reply.source_address.emplace(Ipv4Address{10, 0, 0, 2});
    drop_reply.action = RuleAction::drop;
    rules.push_back(drop_reply);
    SecurityEventLog log(16);
    StatefulFirewall explicit_drop(rules);
    explicit_drop.set_security_listener(&log);
    auto result = explicit_drop.evaluate(udp(true), 20);
    check(result.action == RuleAction::drop && result.reason == StateReason::rule_drop &&
          result.rule_index == 1, "explicit DROP verdict preserved");
    if (log.size() == 1) {
        const auto& event = log.events()[0];
        const FlowKey reverse{{10, 0, 0, 2}, {10, 0, 0, 1}, 443, 50000, 17};
        check(event.action == RuleAction::drop && event.reason == StateReason::rule_drop &&
              event.rule_index == 1 && event.flow == reverse && !event.direction,
              "DROP event preserves rule provenance and learned flow");
    } else check(false, "explicit DROP publishes one event");

    SecurityEventLog default_log(16);
    StatefulFirewall default_drop(outbound_rules());
    default_drop.set_security_listener(&default_log);
    default_drop.evaluate(udp(true), 21);
    check(default_log.size() == 1 && default_log.events()[0].reason == StateReason::default_drop &&
          !default_log.events()[0].rule_index && default_log.events()[0].flow.has_value(),
          "default DROP event has flow but no rule index");

    SecurityEventLog invalid_log(16);
    StatefulFirewall invalid(outbound_rules());
    invalid.set_security_listener(&invalid_log);
    invalid.evaluate(tcp(false, 2, 100), 0);
    const auto rejected = invalid.evaluate(tcp(false, 2, 101), 1);
    check(rejected.reason == StateReason::invalid_tcp, "invalid TCP sequence rejected");
    if (invalid_log.size() == 2) {
        const auto& event = invalid_log.events()[1];
        check(event.action == RuleAction::drop && event.reason == StateReason::invalid_tcp &&
              event.tcp_error.has_value() && event.flow.has_value(),
              "invalid TCP event carries error detail and flow");
    } else check(false, "invalid TCP publishes one event");

    SecurityEventLog fragment_log(16);
    StatefulFirewall fragments(outbound_rules());
    fragments.set_security_listener(&fragment_log);
    auto fragment = udp();
    fragment.ipv4.more_fragments = true;
    fragments.evaluate(fragment, 2);
    check(fragment_log.size() == 1 && fragment_log.events()[0].reason == StateReason::fragmented &&
          !fragment_log.events()[0].flow, "fragment event has no flow key");

    SecurityEventLog icmp_log(16);
    StatefulFirewall icmp_engine({}, RuleAction::allow);
    icmp_engine.set_security_listener(&icmp_log);
    icmp_engine.evaluate(icmp(), 3);
    check(icmp_log.size() == 1 && icmp_log.events()[0].reason == StateReason::default_allow &&
          !icmp_log.events()[0].flow && !icmp_log.events()[0].direction,
          "stateless ICMP event has no transport flow or direction");

    TrackerConfig config;
    config.max_entries = 1;
    SecurityEventLog full_log(16);
    StatefulFirewall full(outbound_rules(), RuleAction::drop, config);
    full.set_security_listener(&full_log);
    full.evaluate(udp(), 4);
    auto other = udp();
    other.udp->source_port = 50001;
    const auto refused = full.evaluate(other, 5);
    check(refused.reason == StateReason::table_full && full_log.size() == 2 &&
          full_log.events()[1].reason == StateReason::table_full &&
          full_log.events()[1].flow.has_value(),
          "table-full event reports explicit refusal with flow");

    SecurityEventLog clock_log(16);
    StatefulFirewall clock(outbound_rules());
    clock.set_security_listener(&clock_log);
    clock.evaluate(udp(), 100);
    const auto backwards = clock.evaluate(udp(), 50);
    check(backwards.reason == StateReason::clock_regression && clock_log.size() == 2 &&
          clock_log.events()[1].reason == StateReason::clock_regression &&
          clock_log.events()[1].timestamp_ms == 50,
          "clock regression event preserves rejected timestamp");

    SecurityEventLog ambiguous_log(16);
    StatefulFirewall ambiguous(outbound_rules());
    ambiguous.set_security_listener(&ambiguous_log);
    auto self = udp();
    self.ipv4.header.destination_address = self.ipv4.header.source_address;
    self.udp->destination_port = self.udp->source_port;
    const auto same = ambiguous.evaluate(self, 6);
    check(same.reason == StateReason::ambiguous_endpoints && ambiguous_log.size() == 1 &&
          ambiguous_log.events()[0].reason == StateReason::ambiguous_endpoints &&
          ambiguous_log.events()[0].flow.has_value(),
          "ambiguous endpoint event preserves flow");
}

void verdict_invariance_and_failures() {
    SecurityEventLog log(16);
    StatefulFirewall observed(outbound_rules());
    StatefulFirewall baseline(outbound_rules());
    observed.set_security_listener(&log);
    const std::vector<ParsedIpv4Packet> sequence{
        tcp(false, 2, 100), tcp(true, 0x12, 900, 101), tcp(false, 0x10, 101, 901),
        tcp(false, 0x18, 101, 901, 5), tcp(false, 0x18, 110, 901, 5),
        tcp(false, 0x11, 106, 901)};
    bool equal = true;
    for (std::size_t i = 0; i < sequence.size(); ++i)
        equal &= same_decision(observed.evaluate(sequence[i], i), baseline.evaluate(sequence[i], i));
    check(equal, "listener attachment never changes decisions");
    check(observed.size() == baseline.size() && log.size() == sequence.size(),
          "observed engine has identical state and one event per decision");

    ThrowingListener throwing;
    StatefulFirewall isolated(outbound_rules());
    isolated.set_security_listener(&throwing);
    const auto syn = isolated.evaluate(tcp(false, 2, 100), 0);
    check(syn.action == RuleAction::allow && syn.reason == StateReason::rule_allow &&
          isolated.security_listener_failures() == 1,
          "throwing listener is counted without changing ALLOW verdict");
    const auto reply = isolated.evaluate(tcp(true, 0x12, 900, 101), 1);
    check(reply.action == RuleAction::allow && reply.reason == StateReason::tracked_flow &&
          isolated.size() == 1 && isolated.security_listener_failures() == 2,
          "throwing listener does not corrupt tracked state");
    isolated.set_security_listener(nullptr);
    const auto final_ack = isolated.evaluate(tcp(false, 0x10, 101, 901), 2);
    check(final_ack.action == RuleAction::allow && isolated.size() == 1 &&
          isolated.security_listener_failures() == 2,
          "detaching listener stops event delivery");
}

void bounded_logs_and_alerts() {
    SecurityEventLog zero(0);
    SecurityEvent sample{};
    sample.timestamp_ms = 1;
    zero.on_security_event(sample);
    check(zero.size() == 0 && zero.dropped() == 1 && zero.events().empty(),
          "zero-capacity event log drops every event");

    SecurityEventLog bounded(2);
    SecurityEvent second{}, third{};
    second.timestamp_ms = 2;
    third.timestamp_ms = 3;
    bounded.on_security_event(sample);
    bounded.on_security_event(second);
    bounded.on_security_event(third);
    check(bounded.size() == 2 && bounded.dropped() == 1 &&
          bounded.events()[0].timestamp_ms == 1 && bounded.events()[1].timestamp_ms == 2,
          "full event log keeps earliest records and counts rejection");

    SecurityEventLog tiny(2);
    StatefulFirewall engine(outbound_rules());
    engine.set_security_listener(&tiny);
    engine.evaluate(tcp(false, 2, 100), 10);
    engine.evaluate(tcp(false, 2, 100), 11);
    const auto reply = engine.evaluate(tcp(true, 0x12, 900, 101), 12);
    check(reply.action == RuleAction::allow && tiny.size() == 2 && tiny.dropped() == 1 &&
          tiny.events()[0].timestamp_ms == 10 && tiny.events()[1].timestamp_ms == 11,
          "overflowing listener keeps first events without altering verdicts");

    bool rejected = false;
    try { SecurityEventLog too_big(max_security_log_entries + 1); }
    catch (const std::invalid_argument&) { rejected = true; }
    check(rejected, "event log rejects capacity above the hard limit");
    SecurityEventLog maximum(max_security_log_entries);
    check(maximum.capacity() == max_security_log_entries && maximum.size() == 0,
          "event log accepts the maximum capacity");

    Alert a1{}, a2{}, a3{};
    a1.timestamp_ms = 100; a1.kind = AlertKind::port_scan;
    a1.source_address = Ipv4Address{10, 0, 0, 1}; a1.observed = 20; a1.threshold = 15; a1.window_ms = 5000;
    a2.timestamp_ms = 101; a2.kind = AlertKind::suspicious_syn; a2.source_address = Ipv4Address{10, 0, 0, 2};
    a3.timestamp_ms = 102; a3.kind = AlertKind::connection_rate;
    check(std::string_view(alert_kind_name(a1.kind)) == "port_scan" &&
          std::string_view(alert_kind_name(a2.kind)) == "suspicious_syn" &&
          std::string_view(alert_kind_name(a3.kind)) == "connection_rate",
          "alert kinds have distinct explanatory names");

    AlertLog empty(0);
    check(!empty.record(a1) && empty.size() == 0 && empty.dropped() == 1 && empty.alerts().empty(),
          "zero-capacity alert log rejects all alerts");
    AlertLog alerts(2);
    check(alerts.record(a1) && alerts.record(a2) && !alerts.record(a3),
          "alert log accepts until capacity and rejects overflow");
    check(alerts.size() == 2 && alerts.dropped() == 1 && alerts.alerts()[0] == a1 &&
          alerts.alerts()[1] == a2, "alert log preserves earliest alerts");
    check(!alerts.record(a3) && alerts.dropped() == 2 && alerts.size() == 2,
          "continued overflow increments the drop count");

    rejected = false;
    try { AlertLog too_big(max_security_log_entries + 1); }
    catch (const std::invalid_argument&) { rejected = true; }
    check(rejected, "alert log rejects capacity above the hard limit");
    AlertLog maximum_alerts(max_security_log_entries);
    check(maximum_alerts.capacity() == max_security_log_entries && maximum_alerts.size() == 0,
          "alert log accepts the maximum capacity");
}

void raw_evaluation_events() {
    SecurityEventLog log(8);
    StatefulFirewall engine({}, RuleAction::allow);
    engine.set_security_listener(&log);
    auto bytes = wire_udp();
    const auto allowed = engine.evaluate_ipv4(bytes, 50);
    check(allowed.action == RuleAction::allow && allowed.reason == StateReason::default_allow,
          "raw IPv4 evaluation unchanged with listener");
    check(log.size() == 1, "valid raw packet publishes exactly one event");
    if (log.size() == 1) {
        const auto& event = log.events()[0];
        const FlowKey expected{{192, 168, 100, 10}, {192, 168, 100, 20}, 50000, 443, 17};
        check(event.timestamp_ms == 50 && event.flow == expected &&
              event.direction == FlowDirection::original && !event.tcp_phase &&
              event.action == RuleAction::allow && event.reason == StateReason::default_allow &&
              event.new_flow && !event.tcp_flags,
              "raw UDP event carries flow, new-flow flag, no TCP phase and no TCP flags");
    }
    engine.evaluate_ipv4({}, 51);
    auto truncated = bytes;
    truncated.resize(10);
    engine.evaluate_ipv4(truncated, 52);
    check(log.size() == 3 && log.dropped() == 0, "malformed raw packets each publish one event");
    if (log.size() == 3) {
        check(log.events()[1].reason == StateReason::malformed_packet &&
              !log.events()[1].flow && log.events()[1].timestamp_ms == 51,
              "empty raw input event reports malformed packet without flow");
        check(log.events()[2].reason == StateReason::malformed_packet &&
              !log.events()[2].flow && log.events()[2].timestamp_ms == 52,
              "truncated raw input event reports malformed packet without flow");
    }
}
} // namespace

int main() {
    event_fields();
    drop_and_error_events();
    verdict_invariance_and_failures();
    bounded_logs_and_alerts();
    raw_evaluation_events();
    return failures == 0 ? 0 : 1;
}
