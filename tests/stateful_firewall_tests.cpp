#include "stateful_firewall.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>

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
std::vector<Rule> outbound() {
    Rule allow;
    allow.source_address.emplace(Ipv4Address{10, 0, 0, 1});
    allow.action = RuleAction::allow;
    return {allow};
}
FlowKey key(const ParsedIpv4Packet& packet) { return std::get<FlowKey>(extract_flow_key(packet)); }
void allowed(StatefulFirewall& engine, const ParsedIpv4Packet& packet, std::uint64_t now,
             std::string_view message) {
    check(engine.evaluate(packet, now).action == RuleAction::allow, message);
}
void rejected(StatefulFirewall& engine, const ParsedIpv4Packet& packet, std::uint64_t now,
              StateReason reason, std::string_view message) {
    const auto result = engine.evaluate(packet, now);
    check(result.action == RuleAction::drop && result.reason == reason, message);
}
void establish(StatefulFirewall& engine, std::uint64_t now = 0,
               std::uint32_t client = 100, std::uint32_t server = 900) {
    allowed(engine, tcp(false, 2, client), now, "SYN allowed");
    const auto reply = engine.evaluate(tcp(true, 0x12, server, client + 1), now);
    check(reply.action == RuleAction::allow && reply.reason == StateReason::tracked_flow,
          "tracked SYN/ACK passes default DROP");
    const auto final = engine.evaluate(tcp(false, 0x10, client + 1, server + 1), now);
    check(final.tcp_phase == TcpPhase::established, "handshake is stored as established");
}

void lifecycle() {
    StatefulFirewall engine(outbound());
    allowed(engine, tcp(false, 2, 100), 0, "opening SYN");
    allowed(engine, tcp(false, 2, 100), 1, "same SYN retransmission");
    rejected(engine, tcp(false, 2, 101), 2, StateReason::invalid_tcp, "changed SYN sequence rejected");
    rejected(engine, tcp(true, 0x12, 900, 999), 3, StateReason::invalid_tcp, "bad SYN/ACK ack rejected");
    rejected(engine, tcp(false, 0x10, 101, 901), 4, StateReason::invalid_tcp, "cannot skip SYN/ACK");
    allowed(engine, tcp(true, 0x12, 900, 101), 5, "SYN/ACK");
    allowed(engine, tcp(true, 0x12, 900, 101), 6, "SYN/ACK retransmission");
    rejected(engine, tcp(true, 0x10, 901, 101), 7, StateReason::invalid_tcp, "wrong direction final ACK");
    allowed(engine, tcp(false, 0x10, 101, 901), 8, "final ACK");
    allowed(engine, tcp(true, 0x12, 900, 101), 9, "SYN/ACK after lost final ACK");
    allowed(engine, tcp(false, 0x10, 101, 901), 10, "duplicate final ACK");
    allowed(engine, tcp(false, 0x18, 101, 901, 5), 11, "client data");
    allowed(engine, tcp(false, 0x18, 101, 901, 5), 12, "complete data retransmission");
    rejected(engine, tcp(false, 0x18, 108, 901, 2), 13, StateReason::invalid_tcp, "future sequence gap");
    rejected(engine, tcp(true, 0x10, 901, 107), 14, StateReason::invalid_tcp, "ack beyond observed data");
    rejected(engine, tcp(false, 0x10, 106, 900), 15, StateReason::invalid_tcp, "ack before observed peer sequence");
    allowed(engine, tcp(true, 0x18, 901, 106, 3), 16, "server data");
    allowed(engine, tcp(false, 0x11, 106, 904), 17, "client FIN");
    allowed(engine, tcp(false, 0x11, 106, 904), 18, "FIN retransmission");
    rejected(engine, tcp(false, 0x18, 107, 904, 1), 19, StateReason::invalid_tcp, "new data after own FIN");
    allowed(engine, tcp(true, 0x10, 904, 107), 20, "ACK of client FIN");
    allowed(engine, tcp(true, 0x18, 904, 107, 2), 21, "peer may send while half closed");
    allowed(engine, tcp(true, 0x11, 906, 107), 22, "server FIN");
    auto final = engine.evaluate(tcp(false, 0x10, 107, 907), 23);
    check(final.action == RuleAction::allow && final.tcp_phase == TcpPhase::time_wait,
          "both FINs acknowledged enter time-wait");
    allowed(engine, tcp(true, 0x11, 906, 107), 24, "last FIN may be retransmitted");
    rejected(engine, tcp(false, 2, 500), 25, StateReason::invalid_tcp, "tuple cannot reopen during time-wait");
    check(engine.expire(30022) == 0 && engine.expire(30023) == 1, "time-wait expires at exact boundary without refresh");
    allowed(engine, tcp(false, 2, 500), 30023, "tuple reusable after time-wait");
}

void resets_and_wrap() {
    StatefulFirewall engine(outbound());
    establish(engine);
    rejected(engine, tcp(true, 0x14, 999, 101), 1, StateReason::invalid_tcp, "off-sequence RST rejected");
    rejected(engine, tcp(true, 0x14, 901, 999), 2, StateReason::invalid_tcp, "RST with invalid ACK rejected");
    const auto reset = engine.evaluate(tcp(true, 0x14, 901, 101), 3);
    check(reset.action == RuleAction::allow && reset.tcp_phase == TcpPhase::closed, "valid reset closes state");
    rejected(engine, tcp(false, 0x10, 101, 901), 4, StateReason::invalid_tcp, "closed state blocks stale traffic");
    check(engine.expire(5003) == 1, "reset tombstone expires");
    allowed(engine, tcp(false, 2, 100), 5004, "new SYN after reset expiry");
    allowed(engine, tcp(true, 0x14, 0, 101), 5005, "refused connection RST/ACK");

    StatefulFirewall wrap(outbound());
    establish(wrap, 0, 0xffffffffu, 0xffffffffu);
    allowed(wrap, tcp(false, 0x18, 0, 0, 4), 1, "data after SYN sequence wrap");
    allowed(wrap, tcp(true, 0x10, 0, 4), 2, "ACK after sequence wrap");
    StatefulFirewall data_wrap(outbound());
    establish(data_wrap, 0, 0xfffffffcu, 900);
    allowed(data_wrap, tcp(false, 0x18, 0xfffffffdu, 901, 5), 1, "data wraps sequence space");
    allowed(data_wrap, tcp(true, 0x10, 901, 2), 2, "wrapped data ACK");
    allowed(data_wrap, tcp(false, 0x18, 0xfffffffdu, 901, 5), 3, "wrapped data retransmission");
}

void udp_and_limits() {
    TrackerConfig config;
    config.max_entries = 1;
    config.udp_ms = 10;
    config.udp_replied_ms = 20;
    StatefulFirewall engine(outbound(), RuleAction::drop, config);
    allowed(engine, udp(), 0, "new outbound UDP");
    const auto reply = engine.evaluate(udp(true), 9);
    check(reply.action == RuleAction::allow && reply.reason == StateReason::tracked_flow, "UDP reply uses state");
    check(engine.size() == 1 && engine.state(key(udp()))->udp_reply_seen, "both UDP directions share replied state");
    auto other = udp(); ++other.udp->source_port;
    rejected(engine, other, 10, StateReason::table_full, "full table rejects new flow");
    allowed(engine, udp(), 11, "existing flow works when full");
    check(engine.expire(30) == 0 && engine.expire(31) == 1, "UDP refreshed timeout exact boundary");
    rejected(engine, udp(true), 31, StateReason::default_drop, "expired reply cannot recreate permission");
    allowed(engine, other, 31, "expired slot reusable");
    rejected(engine, other, 30, StateReason::clock_regression, "backwards time refused");
    check(engine.state(key(other))->last_seen_ms == 31, "backwards clock did not mutate state");
    bool backwards = false;
    try { engine.expire(29); } catch (const std::invalid_argument&) { backwards = true; }
    check(backwards, "explicit expiry rejects backwards clock");

    config.max_entries = 0;
    StatefulFirewall disabled(outbound(), RuleAction::drop, config);
    rejected(disabled, udp(), 0, StateReason::table_full, "zero capacity fails closed");
    config.max_entries = 1;
    config.handshake_ms = 10;
    StatefulFirewall interrupted(outbound(), RuleAction::drop, config);
    allowed(interrupted, tcp(false, 2, 100), 0, "interrupted handshake starts");
    rejected(interrupted, tcp(false, 0x10, 101, 901), 9, StateReason::invalid_tcp, "invalid packet does not refresh timeout");
    check(interrupted.expire(10) == 1, "half-open handshake expires");

    StatefulFirewall near_max(outbound());
    allowed(near_max, udp(), std::numeric_limits<std::uint64_t>::max() - 5, "time near max does not overflow");
    check(near_max.expire(std::numeric_limits<std::uint64_t>::max()) == 0, "elapsed arithmetic avoids deadline overflow");
    config.max_entries = 65537;
    bool invalid = false;
    try { StatefulFirewall bad({}, RuleAction::drop, config); }
    catch (const std::invalid_argument&) { invalid = true; }
    check(invalid, "hard connection cap validated");
    config.max_entries = 1; config.udp_ms = 0;
    invalid = false;
    try { StatefulFirewall bad({}, RuleAction::drop, config); }
    catch (const std::invalid_argument&) { invalid = true; }
    check(invalid, "zero timeout rejected");
}

void policy_and_failures() {
    auto rules = outbound();
    Rule deny_reply;
    deny_reply.source_address.emplace(Ipv4Address{10, 0, 0, 2});
    deny_reply.action = RuleAction::drop;
    rules.push_back(deny_reply); rules.push_back(deny_reply);
    StatefulFirewall engine(rules);
    allowed(engine, udp(), 0, "outbound allow creates UDP state");
    auto result = engine.evaluate(udp(true), 1);
    check(result.action == RuleAction::drop && result.rule_index == 1 && engine.size() == 0,
          "earliest explicit DROP wins over state and revokes flow");
    Rule deny_all;
    rules.push_back(deny_all);
    StatefulFirewall conflict(rules);
    result = conflict.evaluate(udp(), 0);
    check(result.action == RuleAction::drop && result.rule_index == 3, "DROP wins even after earlier matching ALLOW");
    auto first_allow = outbound(); first_allow.push_back(first_allow[0]);
    StatefulFirewall provenance(first_allow);
    check(provenance.evaluate(udp(), 0).rule_index == 0, "earliest winning ALLOW reported");
    StatefulFirewall defaults({}, RuleAction::allow);
    check(defaults.evaluate(udp(), 0).reason == StateReason::default_allow, "default allow can create state");
    rejected(defaults, tcp(false, 0x10, 101, 901), 1, StateReason::invalid_tcp, "default allow cannot bypass TCP validation");
    auto fragment = udp(); fragment.ipv4.more_fragments = true;
    rejected(defaults, fragment, 2, StateReason::fragmented, "first fragment refused under allow");
    fragment.ipv4.more_fragments = false; fragment.ipv4.fragment_offset_bytes = 8;
    rejected(defaults, fragment, 3, StateReason::fragmented, "later fragment refused");
    auto missing = tcp(false, 2, 100); missing.tcp.reset();
    rejected(defaults, missing, 4, StateReason::malformed_packet, "missing transport header refused");
    check(defaults.evaluate_ipv4({}, 5).reason == StateReason::malformed_packet, "empty raw packet fails closed");
    auto self = udp(); self.ipv4.header.destination_address = self.ipv4.header.source_address;
    self.udp->destination_port = self.udp->source_port;
    rejected(defaults, self, 6, StateReason::ambiguous_endpoints, "indistinguishable endpoints refused for tracking");
    auto icmp = udp(); icmp.udp.reset(); icmp.ipv4.header.protocol = 1; icmp.icmp.emplace();
    check(defaults.evaluate(icmp, 7).reason == StateReason::default_allow, "non-TCP/UDP remains stateless");
    Rule invalid; invalid.protocol = 1; invalid.source_port = 22;
    bool failed = false;
    try { StatefulFirewall bad({deny_all, invalid}); }
    catch (const std::invalid_argument&) { failed = true; }
    check(failed, "invalid later rule rejected before tracking starts");
}

void additional_lifecycles() {
    TrackerConfig config;
    config.established_ms = 10;
    config.closing_ms = 5;
    StatefulFirewall engine(outbound(), RuleAction::drop, config);
    establish(engine);
    allowed(engine, tcp(false, 0x10, 101, 901), 9, "valid ACK refreshes established idle timeout");
    check(engine.expire(18) == 0 && engine.expire(19) == 1, "established expiry is exact");
    rejected(engine, tcp(false, 0x10, 101, 901), 19, StateReason::invalid_tcp, "expired TCP cannot resume midstream");
    establish(engine, 20);
    allowed(engine, tcp(true, 0x11, 901, 101), 21, "server can initiate FIN");
    check(engine.expire(25) == 0 && engine.expire(26) == 1, "interrupted close expires");

    StatefulFirewall simultaneous(outbound());
    establish(simultaneous);
    allowed(simultaneous, tcp(false, 0x11, 101, 901), 1, "first simultaneous FIN");
    allowed(simultaneous, tcp(true, 0x11, 901, 101), 2, "second FIN before acknowledging peer FIN");
    allowed(simultaneous, tcp(false, 0x10, 102, 902), 3, "first FIN acknowledgment");
    const auto last = simultaneous.evaluate(tcp(true, 0x10, 902, 102), 4);
    check(last.tcp_phase == TcpPhase::time_wait, "simultaneous close reaches time-wait");
    rejected(simultaneous, tcp(true, 0x14, 902, 102), 5, StateReason::invalid_tcp,
             "RST cannot shorten time-wait");

    StatefulFirewall early(outbound());
    allowed(early, tcp(false, 0xc2, 100), 0, "ECN SYN control bits tolerated");
    allowed(early, tcp(true, 0x52, 900, 101), 1, "ECN SYN/ACK control bits tolerated");
    allowed(early, tcp(false, 0x18, 101, 901, 5), 2, "final handshake ACK can carry data");
    allowed(early, tcp(true, 0x10, 901, 106), 3, "peer acknowledges final ACK data");
    rejected(early, tcp(false, 0x18, 104, 901, 5), 4, StateReason::invalid_tcp,
             "partly new overlapping segment unsupported");
    rejected(early, tcp(false, 0x30, 106, 901), 5, StateReason::invalid_tcp, "urgent data unsupported");
    StatefulFirewall aborted(outbound());
    allowed(aborted, tcp(false, 2, 100), 0, "cancelled SYN begins");
    const auto cancel = aborted.evaluate(tcp(false, 4, 101), 1);
    check(cancel.tcp_phase == TcpPhase::closed, "initiator can reset an unanswered SYN");

    StatefulFirewall invalid(outbound());
    for (const auto flags : {0, 1, 3, 0x10, 0x12, 0xff})
        rejected(invalid, tcp(false, static_cast<std::uint8_t>(flags), 100), 0,
                 StateReason::invalid_tcp, "only a SYN can create TCP state");
    rejected(invalid, tcp(false, 2, 100, 0, 1), 0, StateReason::invalid_tcp, "TCP Fast Open payload unsupported");
    check(invalid.size() == 0, "invalid openers allocate no entries");
}

void capacity_stress() {
    TrackerConfig config;
    config.max_entries = 32;
    config.udp_ms = 10;
    StatefulFirewall engine(outbound(), RuleAction::drop, config);
    for (unsigned i = 0; i < 2000; ++i) {
        auto packet = udp(); packet.udp->source_port = static_cast<std::uint16_t>(10000 + i);
        const auto decision = engine.evaluate(packet, 0);
        check(decision.action == (i < 32 ? RuleAction::allow : RuleAction::drop),
              "capacity stress allows only the configured entry count");
        if (i >= 32) check(decision.reason == StateReason::table_full, "exhaustion has an explicit reason");
        check(engine.size() <= 32, "entry bound holds throughout stress");
    }
    auto original = udp(); original.udp->source_port = 10000;
    check(engine.state(key(original)).has_value(), "exhaustion never evicts an earlier flow");
    auto next = udp(); next.udp->source_port = 13000;
    allowed(engine, next, 10, "packet processing automatically expires old entries before insertion");
    check(engine.size() == 1 && !engine.state(key(original)), "expired entries release storage");
    check(engine.expire(20) == 1 && engine.size() == 0, "all reused storage can expire again");

    config.max_entries = 65536;
    StatefulFirewall maximum({}, RuleAction::drop, config);
    check(maximum.size() == 0, "maximum configured capacity constructs an empty bounded table");
}

void rule_replacement() {
    StatefulFirewall engine(outbound());
    allowed(engine, udp(), 0, "initial snapshot allows UDP flow");
    check(engine.size() == 1, "initial allowed flow is tracked");

    Rule deny_all;
    engine.replace_rules({deny_all}, RuleAction::allow);
    rejected(engine, udp(), 1, StateReason::rule_drop,
             "new matching DROP overrides existing tracked flow");
    check(engine.size() == 0, "new DROP revokes tracked flow state");

    engine.replace_rules({}, RuleAction::allow);
    const auto default_decision = engine.evaluate(udp(), 2);
    check(default_decision.action == RuleAction::allow &&
              default_decision.reason == StateReason::default_allow,
          "replacement default allows new flow");
    const auto tracked_decision = engine.evaluate(udp(), 3);
    check(tracked_decision.action == RuleAction::allow &&
              tracked_decision.reason == StateReason::tracked_flow,
          "replacement default tracks created flow");

    StatefulFirewall removing(outbound());
    allowed(removing, udp(), 0, "flow established under ALLOW snapshot");
    removing.replace_rules({}, RuleAction::drop);
    const auto existing = removing.evaluate(udp(), 1);
    check(existing.action == RuleAction::allow &&
              existing.reason == StateReason::tracked_flow,
          "removing ALLOW preserves existing tracked flow");
    auto fresh = udp();
    fresh.udp->source_port += 1;
    rejected(removing, fresh, 2, StateReason::default_drop,
             "removed ALLOW does not permit a new flow");

    Rule invalid;
    invalid.protocol = 1;
    invalid.source_port = 22;
    bool threw = false;
    try {
        removing.replace_rules({deny_all, invalid}, RuleAction::allow);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "invalid replacement candidate is rejected");
    auto after_failure = udp();
    after_failure.udp->source_port += 2;
    rejected(removing, after_failure, 3, StateReason::default_drop,
             "failed replacement leaves previous snapshot and default active");

    std::vector<Rule> too_many(4097);
    threw = false;
    try {
        removing.replace_rules(std::move(too_many), RuleAction::allow);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "replacement above rule limit is rejected");
    auto after_limit = udp();
    after_limit.udp->source_port += 3;
    rejected(removing, after_limit, 4, StateReason::default_drop,
             "over-limit replacement leaves previous snapshot active");
}
} // namespace

int main() {
    lifecycle(); resets_and_wrap(); udp_and_limits(); policy_and_failures();
    additional_lifecycles(); capacity_stress(); rule_replacement();
    return failures == 0 ? 0 : 1;
}
