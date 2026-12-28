#include "connection_table.hpp"
#include "stateful_firewall.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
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

void check_value(bool condition, std::string_view message, std::uint64_t value) {
    if (!condition) {
        std::cerr << "FAIL: " << message << " [value=" << value << "]\n";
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

using namespace sentinel;

const Ipv4Address client_address{10, 0, 0, 1};
const Ipv4Address server_address{10, 0, 0, 2};

bool same_tcp_state(const TcpState& left, const TcpState& right) {
    return left.phase == right.phase && left.initial == right.initial &&
        left.next == right.next && left.history == right.history &&
        left.fin_end == right.fin_end && left.fin_acked == right.fin_acked;
}

bool same_connection_state(const std::optional<ConnectionState>& left,
                           const std::optional<ConnectionState>& right) {
    if (left.has_value() != right.has_value()) return false;
    if (!left) return true;
    if (left->tcp.has_value() != right->tcp.has_value()) return false;
    if (left->tcp && !same_tcp_state(*left->tcp, *right->tcp)) return false;
    return left->udp_reply_seen == right->udp_reply_seen &&
        left->last_seen_ms == right->last_seen_ms &&
        left->timeout_ms == right->timeout_ms;
}

bool same_tcp_result(const TcpStateResult& left, const TcpStateResult& right) {
    const auto* left_error = std::get_if<TcpStateError>(&left);
    const auto* right_error = std::get_if<TcpStateError>(&right);
    if (left_error || right_error)
        return left_error && right_error && *left_error == *right_error;
    return same_tcp_state(std::get<TcpState>(left), std::get<TcpState>(right));
}

TcpHeader tcp_header(std::uint8_t flags, std::uint32_t sequence,
                     std::uint32_t acknowledgment = 0, std::size_t payload_length = 0) {
    TcpHeader header{};
    header.flags = flags;
    header.sequence_number = sequence;
    header.acknowledgment_number = acknowledgment;
    header.payload_length = payload_length;
    return header;
}

TcpState established_state(std::uint32_t client_sequence = 1000,
                           std::uint32_t server_sequence = 2000) {
    const auto started = start_tcp(tcp_header(0x02, client_sequence));
    if (const auto* state = std::get_if<TcpState>(&started)) {
        const auto syn_ack = advance_tcp(*state, FlowDirection::reverse,
            tcp_header(0x12, server_sequence, client_sequence + 1));
        if (const auto* syn_ack_state = std::get_if<TcpState>(&syn_ack)) {
            const auto final_ack = advance_tcp(*syn_ack_state, FlowDirection::original,
                tcp_header(0x10, client_sequence + 1, server_sequence + 1));
            if (const auto* established = std::get_if<TcpState>(&final_ack))
                return *established;
        }
    }
    check(false, "test fixture failed to establish TCP state");
    return {};
}

TcpState phase_state(TcpPhase phase) {
    TcpState state = established_state();
    if (phase == TcpPhase::syn_sent) {
        const auto result = start_tcp(tcp_header(0x02, 1000));
        return std::get<TcpState>(result);
    }
    if (phase == TcpPhase::syn_received) {
        const auto opened = std::get<TcpState>(start_tcp(tcp_header(0x02, 1000)));
        const auto result = advance_tcp(opened, FlowDirection::reverse,
            tcp_header(0x12, 2000, 1001));
        return std::get<TcpState>(result);
    }
    if (phase == TcpPhase::established) return state;
    if (phase == TcpPhase::closing) {
        const auto result = advance_tcp(state, FlowDirection::original, tcp_header(0x11, 1001, 2001));
        return std::get<TcpState>(result);
    }
    if (phase == TcpPhase::time_wait) {
        auto result = std::get<TcpState>(
            advance_tcp(state, FlowDirection::original, tcp_header(0x11, 1001, 2001)));
        result = std::get<TcpState>(
            advance_tcp(result, FlowDirection::reverse, tcp_header(0x10, 2001, 1002)));
        result = std::get<TcpState>(
            advance_tcp(result, FlowDirection::reverse, tcp_header(0x11, 2001, 1002)));
        result = std::get<TcpState>(
            advance_tcp(result, FlowDirection::original, tcp_header(0x10, 1002, 2002)));
        if (result.phase != TcpPhase::time_wait) check(false, "fixture did not reach time-wait");
        return result;
    }
    const auto closed = advance_tcp(state, FlowDirection::reverse, tcp_header(0x14, 2001, 1001));
    return std::get<TcpState>(closed);
}

ParsedIpv4Packet tcp_packet(bool reverse, std::uint8_t flags, std::uint32_t sequence,
                            std::uint32_t acknowledgment = 0, std::size_t payload_length = 0) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = reverse ? server_address : client_address;
    packet.ipv4.header.destination_address = reverse ? client_address : server_address;
    packet.ipv4.header.protocol = 6;
    packet.tcp.emplace(tcp_header(flags, sequence, acknowledgment, payload_length));
    packet.tcp->source_port = reverse ? 443 : 50000;
    packet.tcp->destination_port = reverse ? 50000 : 443;
    return packet;
}

ParsedIpv4Packet udp_packet(bool reverse, std::uint16_t original_source_port = 40000,
                            std::uint16_t original_destination_port = 53) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = reverse ? server_address : client_address;
    packet.ipv4.header.destination_address = reverse ? client_address : server_address;
    packet.ipv4.header.protocol = 17;
    packet.udp.emplace();
    packet.udp->source_port = reverse ? original_destination_port : original_source_port;
    packet.udp->destination_port = reverse ? original_source_port : original_destination_port;
    return packet;
}

FlowKey packet_key(const ParsedIpv4Packet& packet) {
    const auto result = extract_flow_key(packet);
    if (const auto* key = std::get_if<FlowKey>(&result)) return *key;
    check(false, "fixture packet did not produce a flow key");
    return {};
}

std::vector<Rule> outbound_rules() {
    Rule allow;
    allow.source_address.emplace(client_address);
    allow.action = RuleAction::allow;
    return {allow};
}

std::vector<Rule> outbound_with_reply_drop() {
    auto rules = outbound_rules();
    Rule drop;
    drop.source_address.emplace(server_address);
    drop.action = RuleAction::drop;
    rules.push_back(drop);
    return rules;
}

StateDecision allow_packet(StatefulFirewall& engine, const ParsedIpv4Packet& packet,
                           std::uint64_t now_ms, std::string_view message) {
    const auto decision = engine.evaluate(packet, now_ms);
    check(decision.action == RuleAction::allow, message);
    return decision;
}

void drop_packet(StatefulFirewall& engine, const ParsedIpv4Packet& packet,
                 std::uint64_t now_ms, StateReason reason, std::string_view message) {
    const auto decision = engine.evaluate(packet, now_ms);
    check(decision.action == RuleAction::drop && decision.reason == reason, message);
}

void establish(StatefulFirewall& engine, std::uint64_t now_ms,
               std::uint32_t client_sequence = 100, std::uint32_t server_sequence = 900) {
    allow_packet(engine, tcp_packet(false, 0x02, client_sequence), now_ms, "SYN allowed");
    allow_packet(engine, tcp_packet(true, 0x12, server_sequence, client_sequence + 1), now_ms,
                 "SYN/ACK allowed");
    const auto final_ack = engine.evaluate(
        tcp_packet(false, 0x10, client_sequence + 1, server_sequence + 1), now_ms);
    check(final_ack.action == RuleAction::allow && final_ack.tcp_phase == TcpPhase::established,
          "final ACK reaches established");
}

void connection_table_state_and_expiry() {
    ConnectionTable table{3};
    const FlowKey first{{192, 168, 1, 10}, {192, 168, 1, 20}, 50000, 443, 6};
    auto second = first;
    ++second.source_port;
    const FlowKey third{{192, 168, 1, 11}, {192, 168, 1, 21}, 50001, 53, 17};
    const FlowKey fourth{{192, 168, 1, 12}, {192, 168, 1, 22}, 50002, 53, 17};

    ConnectionState initial;
    initial.last_seen_ms = 100;
    initial.timeout_ms = 10;
    check(table.insert(first, initial) == FlowInsertResult::inserted, "stateful insert succeeds");
    const auto stored = table.state(first);
    check(stored.has_value() && stored->last_seen_ms == 100 && stored->timeout_ms == 10 &&
              !stored->tcp && !stored->udp_reply_seen,
          "state lookup returns stored metadata");

    ConnectionState replacement;
    replacement.udp_reply_seen = true;
    replacement.last_seen_ms = 105;
    replacement.timeout_ms = 7;
    check(table.update(reverse_flow_key(first), replacement), "reverse update locates shared entry");
    check(same_connection_state(table.state(first), std::optional{replacement}) &&
              same_connection_state(table.state(reverse_flow_key(first)),
                                    std::optional{replacement}),
          "update is visible from both directions");
    check(!table.update(fourth, replacement), "update misses absent flow without allocation");
    check(table.insert(first, replacement) == FlowInsertResult::already_present,
          "duplicate state insert reports existing entry");
    check(same_connection_state(table.state(first), std::optional{replacement}),
          "duplicate insert does not overwrite existing state");

    check(table.insert(second) == FlowInsertResult::inserted, "insert without state succeeds");
    check(table.contains(second) && !table.state(second), "state-less membership is distinguishable");
    ConnectionState second_state;
    second_state.udp_reply_seen = false;
    second_state.last_seen_ms = 105;
    second_state.timeout_ms = 15;
    check(table.update(second, second_state), "state can be attached later");
    check(table.insert(third) == FlowInsertResult::inserted, "state-less entry fits remaining slot");
    check(table.size() == 3, "table reaches configured capacity");
    check(table.insert(fourth, replacement) == FlowInsertResult::full,
          "capacity refuses state insert");
    check(!table.contains(fourth) && !table.state(third),
          "full rejection preserves existing membership and absent state");

    check(table.expire(104) == 0, "future last-seen timestamp is not underflowed");
    check(table.expire(111) == 0, "entries before exact timeout remain");
    check(table.expire(112) == 1 && !table.contains(first) && table.contains(second),
          "first entry expires at exact timeout while second remains");
    check(table.expire(119) == 0 && table.expire(120) == 1 &&
              !table.contains(second) && table.contains(third),
          "second entry expires at its own exact timeout, state-less entry remains");
    check(table.expire(std::numeric_limits<std::uint64_t>::max()) == 0 && table.contains(third),
          "state-less entry never expires");
    check(table.insert(fourth, replacement) == FlowInsertResult::inserted,
          "expiry releases capacity");

    ConnectionTable zero_timeout{1};
    ConnectionState immediate;
    immediate.last_seen_ms = 0;
    immediate.timeout_ms = 1;
    check(zero_timeout.insert(first, immediate) == FlowInsertResult::inserted,
          "timestamp-zero entry inserts");
    check(zero_timeout.expire(0) == 0 && zero_timeout.expire(1) == 1,
          "timestamp-zero expiry boundary is exact");

    ConnectionTable large{2};
    ConnectionState near_max;
    near_max.last_seen_ms = std::numeric_limits<std::uint64_t>::max() - 5;
    near_max.timeout_ms = 10;
    check(large.insert(first, near_max) == FlowInsertResult::inserted,
          "near-maximum timestamp inserts");
    check(large.expire(std::numeric_limits<std::uint64_t>::max() - 5) == 0 &&
              large.expire(std::numeric_limits<std::uint64_t>::max()) == 0 &&
              large.contains(first),
          "elapsed arithmetic avoids deadline overflow near maximum time");
    ConnectionState maximum_timeout;
    maximum_timeout.last_seen_ms = 0;
    maximum_timeout.timeout_ms = std::numeric_limits<std::uint64_t>::max();
    check(large.insert(second, maximum_timeout) == FlowInsertResult::inserted,
          "maximum timeout inserts");
    check(large.expire(std::numeric_limits<std::uint64_t>::max() - 1) == 0 &&
              large.expire(std::numeric_limits<std::uint64_t>::max()) == 1 &&
              large.contains(first) && !large.contains(second),
          "maximum timeout expires exactly at the representable boundary");

    ConnectionTable future{1};
    ConnectionState ahead;
    ahead.last_seen_ms = 100;
    ahead.timeout_ms = 1;
    check(future.insert(first, ahead) == FlowInsertResult::inserted, "future timestamp inserts");
    check(future.expire(0) == 0 && future.expire(99) == 0 && future.expire(100) == 0 &&
              future.expire(101) == 1,
          "backward expiry input neither underflows nor expires early");
}

void tcp_opening_flag_matrix() {
    std::uint8_t accepted_flags = 0;
    for (unsigned raw_flags = 0; raw_flags < 256; ++raw_flags) {
        const auto flags = static_cast<std::uint8_t>(raw_flags);
        for (const std::size_t payload : {std::size_t{0}, std::size_t{1}, std::size_t{65535},
                 std::size_t{65536}, std::numeric_limits<std::size_t>::max()}) {
            const auto result = start_tcp(tcp_header(flags, 1000, 0, payload));
            const bool urgent = (raw_flags & 0x20u) != 0;
            const bool syn_only = (raw_flags & 0x3fu) == 0x02u;
            const bool expected_accept = !urgent && syn_only && payload == 0;
            if (const auto* state = std::get_if<TcpState>(&result)) {
                check(expected_accept, "only payload-free SYN forms may create TCP state");
                check(state->phase == TcpPhase::syn_sent && state->initial[0] == 1000 &&
                          state->next[0] == 1001 && state->initial[1] == 0 &&
                          state->next[1] == 0 && state->history[0] == 0 &&
                          state->history[1] == 0 && !state->fin_end[0] && !state->fin_end[1] &&
                          !state->fin_acked[0] && !state->fin_acked[1],
                      "new TCP state has deterministic sequence metadata");
                if (payload == 0) ++accepted_flags;
            } else {
                check(!expected_accept, "valid SYN opener must be accepted");
                check(std::get<TcpStateError>(result) == TcpStateError::invalid_flags,
                      "rejected opener reports invalid flags");
            }
        }
    }
    check(accepted_flags == 4, "exactly the four ECN variants of bare SYN are accepted");
}

void tcp_established_flag_matrix() {
    const TcpState base = established_state();
    check(base.phase == TcpPhase::established, "established fixture is valid");
    for (unsigned raw_flags = 0; raw_flags < 256; ++raw_flags) {
        const auto flags = static_cast<std::uint8_t>(raw_flags);
        const auto control = static_cast<unsigned>(flags) & 0x3fu;
        for (const auto direction : {FlowDirection::original, FlowDirection::reverse}) {
            const unsigned side = direction == FlowDirection::original ? 0u : 1u;
            const auto sequence = base.next[side];
            const auto acknowledgment = base.next[1u - side];
            const auto result = advance_tcp(base, direction,
                tcp_header(flags, sequence, acknowledgment));
            if ((raw_flags & 0x20u) != 0) {
                check(std::holds_alternative<TcpStateError>(result) &&
                          std::get<TcpStateError>(result) == TcpStateError::invalid_flags,
                      "URG flag is always rejected in established state");
                continue;
            }
            if ((control & 0x04u) != 0) {
                if (control == 0x04u || control == 0x14u) {
                    const auto* state = std::get_if<TcpState>(&result);
                    auto expected = base;
                    expected.phase = TcpPhase::closed;
                    check(state && same_tcp_state(*state, expected),
                          "valid RST or RST/ACK closes established state without sequence edits");
                } else {
                    check(std::holds_alternative<TcpStateError>(result) &&
                              std::get<TcpStateError>(result) == TcpStateError::invalid_flags,
                          "RST combined with other controls is rejected");
                }
                continue;
            }
            if (control == 0x10u || control == 0x18u) {
                const auto* state = std::get_if<TcpState>(&result);
                check(state && same_tcp_state(*state, base),
                      "established ACK/PSH without bytes leaves state unchanged");
            } else if (control == 0x11u || control == 0x19u) {
                const auto* state = std::get_if<TcpState>(&result);
                auto expected = base;
                expected.phase = TcpPhase::closing;
                expected.next[side] = base.next[side] + 1;
                expected.history[side] = 1;
                expected.fin_end[side] = base.next[side] + 1;
                check(state && same_tcp_state(*state, expected),
                      "FIN advances sequence and enters closing");
            } else {
                check(std::holds_alternative<TcpStateError>(result) &&
                          std::get<TcpStateError>(result) == TcpStateError::invalid_flags,
                      "all other flag combinations are rejected in established state");
            }
        }
    }

    const auto repeated = advance_tcp(base, FlowDirection::reverse,
        tcp_header(0x12, base.initial[1], base.initial[0] + 1));
    check(std::holds_alternative<TcpState>(repeated) &&
              same_tcp_state(std::get<TcpState>(repeated), base),
          "repeated SYN/ACK after established is accepted without edits");
    const auto wrong_side = advance_tcp(base, FlowDirection::original,
        tcp_header(0x12, base.initial[0], base.initial[1] + 1));
    check(std::holds_alternative<TcpStateError>(wrong_side) &&
              std::get<TcpStateError>(wrong_side) == TcpStateError::invalid_flags,
          "SYN/ACK retransmission from original side is rejected");
    const auto stale = advance_tcp(base, FlowDirection::reverse,
        tcp_header(0x12, base.initial[1] + 1, base.initial[0] + 1));
    check(std::holds_alternative<TcpStateError>(stale) &&
              std::get<TcpStateError>(stale) == TcpStateError::invalid_flags,
          "SYN/ACK with non-initial sequence is rejected");
}

void tcp_flag_invariants_all_phases() {
    const std::array<TcpState, 6> states{
        phase_state(TcpPhase::syn_sent), phase_state(TcpPhase::syn_received),
        phase_state(TcpPhase::established), phase_state(TcpPhase::closing),
        phase_state(TcpPhase::time_wait), phase_state(TcpPhase::closed)};
    const std::array<TcpPhase, 6> phases{TcpPhase::syn_sent, TcpPhase::syn_received,
        TcpPhase::established, TcpPhase::closing, TcpPhase::time_wait, TcpPhase::closed};
    for (std::size_t phase_index = 0; phase_index < states.size(); ++phase_index) {
        const auto& state = states[phase_index];
        check(state.phase == phases[phase_index], "phase fixture matches requested phase");
        for (const auto direction : {FlowDirection::original, FlowDirection::reverse}) {
            const unsigned side = direction == FlowDirection::original ? 0u : 1u;
            const auto sequence = state.next[side] == 0 ? state.initial[side] : state.next[side];
            const auto acknowledgment = state.next[1u - side];
            for (unsigned control = 0; control < 64; ++control) {
                const auto base_flags = static_cast<std::uint8_t>(control);
                const auto plain = advance_tcp(state, direction,
                    tcp_header(base_flags, sequence, acknowledgment));
                for (const unsigned ecn : {0x40u, 0x80u, 0xc0u}) {
                    const auto variant = advance_tcp(state, direction,
                        tcp_header(static_cast<std::uint8_t>(control | ecn), sequence,
                                   acknowledgment));
                    check(same_tcp_result(plain, variant),
                          "ECN bits do not change transition results in any phase");
                }
                if ((control & 0x20u) == 0) {
                    const auto urgent = advance_tcp(state, direction,
                        tcp_header(static_cast<std::uint8_t>(control | 0x20u), sequence,
                                   acknowledgment));
                    check(std::holds_alternative<TcpStateError>(urgent) &&
                              std::get<TcpStateError>(urgent) == TcpStateError::invalid_flags,
                          "URG bit is rejected in every phase and direction");
                } else {
                    check(std::holds_alternative<TcpStateError>(plain) &&
                              std::get<TcpStateError>(plain) == TcpStateError::invalid_flags,
                          "URG control combination is rejected");
                }
            }
        }
    }

    const TcpState syn_sent = phase_state(TcpPhase::syn_sent);
    for (const unsigned ecn : {0x00u, 0x40u, 0x80u, 0xc0u}) {
        const auto retransmission = advance_tcp(syn_sent, FlowDirection::original,
            tcp_header(static_cast<std::uint8_t>(0x02u | ecn), 1000));
        check(std::holds_alternative<TcpState>(retransmission) &&
                  same_tcp_state(std::get<TcpState>(retransmission), syn_sent),
              "SYN retransmission with ECN bits leaves syn-sent unchanged");
    }
    const TcpState syn_received = phase_state(TcpPhase::syn_received);
    const auto syn_again = advance_tcp(syn_received, FlowDirection::original,
        tcp_header(0x02, 1000));
    check(std::holds_alternative<TcpState>(syn_again) &&
              same_tcp_state(std::get<TcpState>(syn_again), syn_received),
          "SYN retransmission leaves syn-received unchanged");
    const auto syn_ack_again = advance_tcp(syn_received, FlowDirection::reverse,
        tcp_header(0x12, 2000, 1001));
    check(std::holds_alternative<TcpState>(syn_ack_again) &&
              same_tcp_state(std::get<TcpState>(syn_ack_again), syn_received),
          "SYN/ACK retransmission leaves syn-received unchanged");
}

void tcp_payload_sequence_and_window_boundaries() {
    const TcpState base = established_state();
    for (const std::size_t payload : {std::size_t{0}, std::size_t{1}, std::size_t{65535}}) {
        const auto result = advance_tcp(base, FlowDirection::original,
            tcp_header(0x18, base.next[0], base.next[1], payload));
        const auto* state = std::get_if<TcpState>(&result);
        const auto expected_history = static_cast<std::uint32_t>(
            std::min<std::size_t>(payload, std::size_t{65535}));
        check(state && state->phase == TcpPhase::established &&
                  state->next[0] == base.next[0] + static_cast<std::uint32_t>(payload) &&
                  state->history[0] == expected_history && state->next[1] == base.next[1],
              "supported payload lengths advance only sender sequence and history");
    }
    for (const std::size_t payload : {std::size_t{65536},
             std::numeric_limits<std::size_t>::max()}) {
        const auto result = advance_tcp(base, FlowDirection::original,
            tcp_header(0x18, base.next[0], base.next[1], payload));
        check(std::holds_alternative<TcpStateError>(result) &&
                  std::get<TcpStateError>(result) == TcpStateError::invalid_flags,
              "oversized payload is rejected as unsupported flags/length");
    }

    auto state = std::get<TcpState>(advance_tcp(base, FlowDirection::original,
        tcp_header(0x18, base.next[0], base.next[1], 65535)));
    const auto retransmitted = advance_tcp(state, FlowDirection::original,
        tcp_header(0x18, base.next[0], base.next[1], 65535));
    check(std::holds_alternative<TcpState>(retransmitted) &&
              same_tcp_state(std::get<TcpState>(retransmitted), state),
          "full retransmission across saturated history window is accepted");
    const auto too_old = advance_tcp(state, FlowDirection::original,
        tcp_header(0x18, base.next[0] - 1, base.next[1], 65535));
    check(std::holds_alternative<TcpStateError>(too_old) &&
              std::get<TcpStateError>(too_old) == TcpStateError::invalid_sequence,
          "retransmission beyond 65535-byte trailing history is rejected");
    const auto extended = advance_tcp(state, FlowDirection::original,
        tcp_header(0x18, base.next[0] + 1, base.next[1], 65535));
    check(std::holds_alternative<TcpStateError>(extended) &&
              std::get<TcpStateError>(extended) == TcpStateError::invalid_sequence,
          "retransmission extending past observed frontier is rejected");

    auto short_state = std::get<TcpState>(advance_tcp(base, FlowDirection::original,
        tcp_header(0x18, base.next[0], base.next[1], 100)));
    const auto partial_observed = advance_tcp(short_state, FlowDirection::original,
        tcp_header(0x18, base.next[0] + 1, base.next[1], 99));
    check(std::holds_alternative<TcpState>(partial_observed) &&
              same_tcp_state(std::get<TcpState>(partial_observed), short_state),
          "fully observed partial retransmission is accepted without advancing");
    const auto partial_extending = advance_tcp(short_state, FlowDirection::original,
        tcp_header(0x18, base.next[0] + 50, base.next[1], 51));
    check(std::holds_alternative<TcpStateError>(partial_extending) &&
              std::get<TcpStateError>(partial_extending) == TcpStateError::invalid_sequence,
          "partial overlap extending into new bytes is rejected");
    const auto old_start = advance_tcp(short_state, FlowDirection::original,
        tcp_header(0x18, base.next[0] - 1, base.next[1], 100));
    check(std::holds_alternative<TcpStateError>(old_start) &&
              std::get<TcpStateError>(old_start) == TcpStateError::invalid_sequence,
          "start before trailing history is rejected");
    const auto future_gap = advance_tcp(short_state, FlowDirection::original,
        tcp_header(0x18, base.next[0] + 101, base.next[1], 1));
    check(std::holds_alternative<TcpStateError>(future_gap) &&
              std::get<TcpStateError>(future_gap) == TcpStateError::invalid_sequence,
          "sequence gap is rejected");

    auto acknowledged = std::get<TcpState>(advance_tcp(short_state, FlowDirection::reverse,
        tcp_header(0x18, base.next[1], base.next[0] + 100, 100)));
    const std::array acknowledgment_cases{
        std::pair<std::uint32_t, bool>{base.next[1] + 100, true},
        std::pair<std::uint32_t, bool>{base.next[1], true},
        std::pair<std::uint32_t, bool>{base.next[1] - 1, false},
        std::pair<std::uint32_t, bool>{base.next[1] + 101, false}};
    for (const auto& [ack, accepted] : acknowledgment_cases) {
        const auto result = advance_tcp(acknowledged, FlowDirection::original,
            tcp_header(0x10, base.next[0] + 100, ack));
        if (accepted) {
            check(std::holds_alternative<TcpState>(result),
                  "ACK at observed trailing boundary is accepted");
        } else {
            check(std::holds_alternative<TcpStateError>(result) &&
                      std::get<TcpStateError>(result) == TcpStateError::invalid_ack,
                  "ACK outside observed range is rejected");
        }
    }

    const TcpState wrap_base = established_state(0xfffffffeu, 0xfffffffeu);
    const auto wrapped = advance_tcp(wrap_base, FlowDirection::original,
        tcp_header(0x18, 0xffffffffu, wrap_base.next[1], 5));
    const auto* wrapped_state = std::get_if<TcpState>(&wrapped);
    check(wrapped_state && wrapped_state->next[0] == 4 && wrapped_state->history[0] == 5,
          "sequence arithmetic wraps without overflow");
    if (wrapped_state) {
        const auto wrapped_retry = advance_tcp(*wrapped_state, FlowDirection::original,
            tcp_header(0x18, 0xffffffffu, wrapped_state->next[1], 5));
        check(std::holds_alternative<TcpState>(wrapped_retry) &&
                  same_tcp_state(std::get<TcpState>(wrapped_retry), *wrapped_state),
              "retransmission crossing sequence wrap is accepted");
        const auto wrapped_next = advance_tcp(*wrapped_state, FlowDirection::original,
            tcp_header(0x18, 4, wrapped_state->next[1], 1));
        const auto* next_state = std::get_if<TcpState>(&wrapped_next);
        check(next_state && next_state->next[0] == 5 && next_state->history[0] == 6,
              "new contiguous bytes continue after wrapped frontier");
    }
}

void tcp_phase_timeouts() {
    TrackerConfig config;
    config.max_entries = 8;
    config.handshake_ms = 10;
    config.established_ms = 20;
    config.closing_ms = 30;
    config.time_wait_ms = 40;
    config.reset_ms = 50;
    config.udp_ms = 60;
    config.udp_replied_ms = 70;
    StatefulFirewall engine(outbound_rules(), RuleAction::drop, config);

    const ParsedIpv4Packet syn = tcp_packet(false, 0x02, 100);
    const auto opened = allow_packet(engine, syn, 0, "handshake SYN allowed");
    check(opened.reason == StateReason::rule_allow && opened.rule_index == 0 &&
              opened.direction == FlowDirection::original && opened.new_flow &&
              opened.tcp_phase == TcpPhase::syn_sent,
          "opening SYN reports rule provenance, direction, phase and new flow");
    auto state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 0 && state->timeout_ms == 10 && state->tcp &&
              state->tcp->phase == TcpPhase::syn_sent,
          "syn-sent entry records handshake timeout");
    allow_packet(engine, syn, 5, "SYN retransmission refreshes handshake");
    state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 5 && state->timeout_ms == 10,
          "retransmission refreshes last-seen without changing phase");
    const auto before_invalid = state;
    drop_packet(engine, tcp_packet(false, 0x02, 101), 6, StateReason::invalid_tcp,
                "changed SYN sequence is rejected");
    check(same_connection_state(engine.state(packet_key(syn)), before_invalid),
          "invalid handshake packet does not mutate or refresh state");
    drop_packet(engine, tcp_packet(true, 0x12, 900, 999), 6, StateReason::invalid_tcp,
                "bad SYN/ACK acknowledgment is rejected");
    check(same_connection_state(engine.state(packet_key(syn)), before_invalid),
          "invalid SYN/ACK leaves handshake state unchanged");
    const auto syn_ack = allow_packet(engine, tcp_packet(true, 0x12, 900, 101), 7,
                                      "valid SYN/ACK allowed");
    check(syn_ack.reason == StateReason::tracked_flow && syn_ack.tcp_phase == TcpPhase::syn_received &&
              !syn_ack.new_flow,
          "SYN/ACK is state-allowed with syn-received phase");
    state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 7 && state->timeout_ms == 10,
          "syn-received still uses handshake timeout");
    check(engine.expire(16) == 0 && engine.expire(17) == 1 && engine.size() == 0,
          "unfinished handshake expires at exact handshake boundary");

    establish(engine, 20);
    state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 20 && state->timeout_ms == 20 && state->tcp &&
              state->tcp->phase == TcpPhase::established,
          "established entry records established timeout");
    drop_packet(engine, tcp_packet(false, 0x18, 104, 901, 1), 21, StateReason::invalid_tcp,
                "sequence gap in established is rejected");
    check(engine.state(packet_key(syn))->last_seen_ms == 20,
          "invalid established packet does not refresh timeout");
    allow_packet(engine, tcp_packet(false, 0x10, 101, 901), 35,
                 "valid ACK refreshes established idle timeout");
    check(engine.expire(54) == 0 && engine.expire(55) == 1 && engine.size() == 0,
          "established state expires at exact refreshed boundary");

    establish(engine, 100);
    allow_packet(engine, tcp_packet(false, 0x11, 101, 901), 103, "client FIN starts closing");
    state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 103 && state->timeout_ms == 30 && state->tcp &&
              state->tcp->phase == TcpPhase::closing,
          "closing entry records closing timeout");
    allow_packet(engine, tcp_packet(false, 0x11, 101, 901), 113,
                 "FIN retransmission accepted during closing");
    state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 113 && state->timeout_ms == 30 &&
              state->tcp && state->tcp->phase == TcpPhase::closing,
          "closing retransmission refreshes last-seen and keeps closing timeout");
    check(engine.expire(142) == 0 && engine.expire(143) == 1 && engine.size() == 0,
          "closing state expires at exact closing boundary");

    establish(engine, 200);
    allow_packet(engine, tcp_packet(false, 0x11, 101, 901), 203, "client FIN");
    allow_packet(engine, tcp_packet(true, 0x10, 901, 102), 204, "server acknowledges FIN");
    allow_packet(engine, tcp_packet(true, 0x11, 901, 102), 205, "server FIN");
    const auto time_wait = allow_packet(engine, tcp_packet(false, 0x10, 102, 902), 206,
                                        "final ACK enters time-wait");
    check(time_wait.tcp_phase == TcpPhase::time_wait, "decision reports time-wait phase");
    state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 206 && state->timeout_ms == 40 && state->tcp &&
              state->tcp->phase == TcpPhase::time_wait,
          "time-wait entry records fixed timeout");
    allow_packet(engine, tcp_packet(true, 0x11, 901, 102), 230,
                 "last FIN retransmission accepted in time-wait");
    const auto after_retry = engine.state(packet_key(syn));
    check(after_retry && after_retry->last_seen_ms == 206 && after_retry->timeout_ms == 40,
          "time-wait tombstone is never refreshed by retransmission");
    drop_packet(engine, tcp_packet(false, 0x02, 500), 231, StateReason::invalid_tcp,
                "SYN cannot reopen time-wait tuple");
    check(engine.expire(245) == 0 && engine.expire(246) == 1 && engine.size() == 0,
          "time-wait tombstone expires at exact fixed boundary");

    establish(engine, 300);
    const auto reset = allow_packet(engine, tcp_packet(true, 0x14, 901, 101), 303,
                                    "valid RST/ACK closes flow");
    check(reset.tcp_phase == TcpPhase::closed, "reset decision reports closed phase");
    state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 303 && state->timeout_ms == 50 && state->tcp &&
              state->tcp->phase == TcpPhase::closed,
          "reset tombstone records reset timeout");
    const auto closed_decision = engine.evaluate(tcp_packet(false, 0x10, 101, 901), 310);
    check(closed_decision.action == RuleAction::drop &&
              closed_decision.reason == StateReason::invalid_tcp &&
              closed_decision.tcp_error == TcpStateError::invalid_transition,
          "closed tombstone rejects traffic with invalid-transition error");
    state = engine.state(packet_key(syn));
    check(state && state->last_seen_ms == 303 && state->timeout_ms == 50 &&
              state->tcp && state->tcp->phase == TcpPhase::closed,
          "rejected closed-state traffic does not refresh tombstone");
    check(engine.expire(352) == 0 && engine.expire(353) == 1 && engine.size() == 0,
          "reset tombstone expires at exact fixed boundary");

    StatefulFirewall udp_engine(outbound_rules(), RuleAction::drop, config);
    allow_packet(udp_engine, udp_packet(false, 40000), 400, "new UDP flow allowed");
    state = udp_engine.state(packet_key(udp_packet(false, 40000)));
    check(state && state->last_seen_ms == 400 && state->timeout_ms == 60 &&
              !state->udp_reply_seen && !state->tcp,
          "unreplied UDP records udp timeout");
    const auto reply = allow_packet(udp_engine, udp_packet(true, 40000), 410, "UDP reply allowed");
    check(reply.reason == StateReason::tracked_flow && reply.direction == FlowDirection::reverse &&
              !reply.new_flow,
          "UDP reply is tracked-flow allowed in reverse direction");
    state = udp_engine.state(packet_key(udp_packet(false, 40000)));
    check(state && state->last_seen_ms == 410 && state->timeout_ms == 70 &&
              state->udp_reply_seen,
          "UDP reply marks shared state and selects replied timeout");
    const auto original_again = allow_packet(udp_engine, udp_packet(false, 40000), 420,
                                             "original UDP datagram allowed after reply");
    check(original_again.new_flow == false, "repeated UDP datagram is not a new flow");
    state = udp_engine.state(packet_key(udp_packet(false, 40000)));
    check(state && state->last_seen_ms == 420 && state->timeout_ms == 70 &&
              state->udp_reply_seen,
          "original-direction UDP refreshes replied timeout without clearing reply flag");
    check(udp_engine.expire(489) == 0 && udp_engine.expire(490) == 1 &&
              udp_engine.size() == 0,
          "replied UDP expires at exact replied boundary");

    StatefulFirewall unreplied(outbound_rules(), RuleAction::drop, config);
    allow_packet(unreplied, udp_packet(false, 40001), 500, "unreplied UDP starts");
    allow_packet(unreplied, udp_packet(false, 40001), 510, "same-direction UDP refreshes");
    check(unreplied.expire(569) == 0 && unreplied.expire(570) == 1 && unreplied.size() == 0,
          "unreplied UDP expires at exact unreplied boundary");
}

void udp_policy_and_rejections() {
    StatefulFirewall engine(outbound_with_reply_drop());
    const ParsedIpv4Packet outbound = udp_packet(false, 40000);
    const ParsedIpv4Packet inbound = udp_packet(true, 40000);
    const auto first = allow_packet(engine, outbound, 0, "outbound UDP allowed by rule");
    check(first.reason == StateReason::rule_allow && first.rule_index == 0 &&
              first.direction == FlowDirection::original && first.new_flow &&
              !first.tcp_phase,
          "new UDP flow reports allow provenance and original direction");
    const auto second = allow_packet(engine, outbound, 1, "existing UDP flow allowed");
    check(second.reason == StateReason::rule_allow && !second.new_flow && engine.size() == 1,
          "rule-matched repeated UDP keeps rule provenance and consumes no slot");
    const auto denied_reply = engine.evaluate(inbound, 2);
    check(denied_reply.action == RuleAction::drop && denied_reply.reason == StateReason::rule_drop &&
              denied_reply.rule_index == 1 && engine.size() == 0,
          "explicit DROP overrides tracked reply and removes flow");
    drop_packet(engine, inbound, 3, StateReason::rule_drop,
                "explicit DROP keeps denying after state removal");
    const auto recreated = allow_packet(engine, outbound, 4, "outbound flow recreated");
    check(recreated.new_flow && engine.size() == 1,
          "outbound ALLOW recreates state after explicit DROP revoked it");
    drop_packet(engine, inbound, 5, StateReason::rule_drop,
                "new state is again revoked by matching DROP");

    StatefulFirewall defaults({}, RuleAction::allow);
    const auto default_new = allow_packet(defaults, udp_packet(false, 40002), 0,
                                          "default allow admits new flow");
    check(default_new.reason == StateReason::default_allow && default_new.new_flow &&
              default_new.direction == FlowDirection::original,
          "default ALLOW reports default provenance for new flow");
    const auto default_existing = allow_packet(defaults, udp_packet(false, 40002), 1,
                                               "default allow admits tracked flow");
    check(default_existing.reason == StateReason::tracked_flow && !default_existing.new_flow,
          "tracked flow uses tracked provenance when no rule matches");
    const auto default_reverse = allow_packet(defaults, udp_packet(true, 40002), 2,
                                              "default allow admits tracked reverse");
    check(default_reverse.reason == StateReason::tracked_flow &&
              default_reverse.direction == FlowDirection::reverse,
          "reverse tracked flow reports reverse direction");

    StatefulFirewall drops({}, RuleAction::drop);
    const auto denied_new = drops.evaluate(udp_packet(false, 40003), 0);
    check(denied_new.action == RuleAction::drop &&
              denied_new.reason == StateReason::default_drop && drops.size() == 0 &&
              !denied_new.new_flow,
          "default DROP rejects new flow without allocating state");

    Rule allow_all;
    allow_all.action = RuleAction::allow;
    StatefulFirewall matching({allow_all}, RuleAction::drop);
    check(allow_packet(matching, udp_packet(false, 40004), 0, "all-match rule allows new flow")
              .new_flow,
          "all-match rule reports new flow");
    const auto all_match_tracked = allow_packet(matching, udp_packet(true, 40004), 1,
                                                "all-match rule allows reverse");
    check(all_match_tracked.reason == StateReason::rule_allow && !all_match_tracked.new_flow,
          "matching rule provenance takes precedence over tracked-flow reason");

    TrackerConfig config;
    config.max_entries = 1;
    for (unsigned raw_flags = 0; raw_flags < 256; ++raw_flags) {
        StatefulFirewall fresh(outbound_rules(), RuleAction::drop, config);
        const auto flags = static_cast<std::uint8_t>(raw_flags);
        const auto decision = fresh.evaluate(tcp_packet(false, flags, 100), 0);
        const bool expected_accept =
            (raw_flags & 0x20u) == 0 && (raw_flags & 0x3fu) == 0x02u;
        if (expected_accept) {
            check(decision.action == RuleAction::allow &&
                      decision.reason == StateReason::rule_allow && decision.new_flow &&
                      decision.tcp_phase == TcpPhase::syn_sent && fresh.size() == 1,
                  "only valid ECN-compatible SYN opens tracked state");
            const auto with_payload = fresh.evaluate(tcp_packet(false, flags, 200, 0, 1), 1);
            check(with_payload.action == RuleAction::drop &&
                      with_payload.reason == StateReason::invalid_tcp &&
                      fresh.size() == 1,
                  "SYN payload is refused without adding or replacing state");
        } else {
            check(decision.action == RuleAction::drop &&
                      decision.reason == StateReason::invalid_tcp && fresh.size() == 0 &&
                      decision.tcp_error.has_value(),
                  "every non-SYN opener fails closed without state");
        }
    }

    for (unsigned protocol = 0; protocol < 256; ++protocol) {
        if (protocol == 6 || protocol == 17) continue;
        StatefulFirewall fresh({}, RuleAction::allow, config);
        ParsedIpv4Packet packet{};
        packet.ipv4.header.version = 4;
        packet.ipv4.header.source_address = client_address;
        packet.ipv4.header.destination_address = server_address;
        packet.ipv4.header.protocol = static_cast<std::uint8_t>(protocol);
        if (protocol == 1) packet.icmp.emplace();
        const auto decision = fresh.evaluate(packet, 0);
        check(decision.action == RuleAction::allow &&
                  decision.reason == StateReason::default_allow &&
                  !decision.new_flow && !decision.direction && !decision.tcp_phase &&
                  fresh.size() == 0,
              "non-TCP/UDP protocol uses stateless policy and allocates no flow");
    }

    StatefulFirewall rejections(outbound_with_reply_drop(), RuleAction::drop, config);
    auto fragment = udp_packet(false, 40005);
    fragment.ipv4.more_fragments = true;
    drop_packet(rejections, fragment, 0, StateReason::fragmented, "first fragment refused");
    fragment.ipv4.more_fragments = false;
    fragment.ipv4.fragment_offset_bytes = 8;
    drop_packet(rejections, fragment, 0, StateReason::fragmented, "later fragment refused");
    auto missing = tcp_packet(false, 0x02, 100);
    missing.tcp.reset();
    drop_packet(rejections, missing, 0, StateReason::malformed_packet,
                "missing TCP transport header refused");
    auto conflicting = tcp_packet(false, 0x02, 100);
    conflicting.udp.emplace();
    drop_packet(rejections, conflicting, 0, StateReason::malformed_packet,
                "conflicting TCP and UDP metadata refused");
    auto wrong_transport = tcp_packet(false, 0x02, 100);
    wrong_transport.ipv4.header.protocol = 17;
    wrong_transport.tcp.reset();
    drop_packet(rejections, wrong_transport, 0, StateReason::malformed_packet,
                "UDP header missing under UDP protocol refused");
    auto wrong_version = udp_packet(false, 40006);
    wrong_version.ipv4.header.version = 3;
    drop_packet(rejections, wrong_version, 0, StateReason::malformed_packet,
                "non-IPv4 version refused");
    auto missing_icmp = udp_packet(false, 40007);
    missing_icmp.udp.reset();
    missing_icmp.ipv4.header.protocol = 1;
    drop_packet(rejections, missing_icmp, 0, StateReason::malformed_packet,
                "ICMP protocol without ICMP metadata refused");
    auto ambiguous = udp_packet(false, 40008);
    ambiguous.ipv4.header.destination_address = ambiguous.ipv4.header.source_address;
    ambiguous.udp->destination_port = ambiguous.udp->source_port;
    drop_packet(rejections, ambiguous, 0, StateReason::ambiguous_endpoints,
                "indistinguishable endpoints refused");
    check(rejections.size() == 0, "all rejected packets leave tracking empty");

    const std::array<std::uint8_t, 20> zero_header{};
    const std::array<std::uint8_t, 1> short_packet{0x45};
    const std::array<std::uint8_t, 20> bad_version = [] {
        std::array<std::uint8_t, 20> bytes{};
        bytes[0] = 0x60;
        return bytes;
    }();
    for (const auto bytes : {std::span<const std::uint8_t>{},
             std::span<const std::uint8_t>{short_packet},
             std::span<const std::uint8_t>{zero_header},
             std::span<const std::uint8_t>{bad_version}}) {
        const auto decision = rejections.evaluate_ipv4(bytes, 0);
        check(decision.action == RuleAction::drop &&
                  decision.reason == StateReason::malformed_packet && rejections.size() == 0,
              "raw malformed packet fails closed without state");
    }

    StatefulFirewall invalid_tcp(outbound_rules());
    establish(invalid_tcp, 0);
    const ParsedIpv4Packet probe = tcp_packet(false, 0x18, 105, 901, 1);
    const auto before = invalid_tcp.state(packet_key(probe));
    const auto gap = invalid_tcp.evaluate(probe, 1);
    check(gap.action == RuleAction::drop && gap.reason == StateReason::invalid_tcp &&
              gap.tcp_error == TcpStateError::invalid_sequence,
          "invalid sequence reports invalid_tcp with sequence error");
    check(same_connection_state(invalid_tcp.state(packet_key(probe)), before),
          "invalid TCP packet does not mutate tracked state");
    const auto bad_ack = invalid_tcp.evaluate(tcp_packet(true, 0x10, 901, 999), 2);
    check(bad_ack.action == RuleAction::drop && bad_ack.reason == StateReason::invalid_tcp &&
              bad_ack.tcp_error == TcpStateError::invalid_ack,
          "out-of-window ACK reports invalid ack error");
    const auto urgent = invalid_tcp.evaluate(tcp_packet(false, 0x30, 101, 901), 3);
    check(urgent.action == RuleAction::drop && urgent.reason == StateReason::invalid_tcp &&
              urgent.tcp_error == TcpStateError::invalid_flags,
          "URG control bit reports invalid flags");
    check(invalid_tcp.size() == 1, "rejected packets never remove a tracked flow");
}

void capacity_and_config_limits() {
    for (const auto member : {&TrackerConfig::handshake_ms, &TrackerConfig::established_ms,
             &TrackerConfig::closing_ms, &TrackerConfig::time_wait_ms, &TrackerConfig::reset_ms,
             &TrackerConfig::udp_ms, &TrackerConfig::udp_replied_ms}) {
        TrackerConfig config;
        config.*member = 0;
        check(throws_invalid_argument([&] { StatefulFirewall bad({}, RuleAction::drop, config); }),
              "zero timeout is rejected at construction");
        config.*member = 1;
        bool constructed = false;
        try {
            StatefulFirewall valid({}, RuleAction::drop, config);
            constructed = true;
        } catch (...) {
        }
        check(constructed, "positive boundary timeout constructs");
    }
    TrackerConfig config;
    config.max_entries = 65537;
    check(throws_invalid_argument([&] { StatefulFirewall bad({}, RuleAction::drop, config); }),
          "connection cap above hard maximum is rejected");
    config.max_entries = std::numeric_limits<std::size_t>::max();
    check(throws_invalid_argument([&] { StatefulFirewall bad({}, RuleAction::drop, config); }),
          "unrepresentable connection cap is rejected");
    config.max_entries = 65536;
    StatefulFirewall maximum({}, RuleAction::drop, config);
    check(maximum.size() == 0, "hard maximum configured table starts empty");

    TrackerConfig disabled_config;
    disabled_config.max_entries = 0;
    StatefulFirewall disabled(outbound_rules(), RuleAction::allow, disabled_config);
    const auto disabled_udp = disabled.evaluate(udp_packet(false, 40000), 0);
    check(disabled_udp.action == RuleAction::drop &&
              disabled_udp.reason == StateReason::table_full && disabled.size() == 0 &&
              !disabled_udp.new_flow,
          "zero-capacity engine refuses new UDP with explicit table-full reason");
    const auto disabled_tcp = disabled.evaluate(tcp_packet(false, 0x02, 100), 0);
    check(disabled_tcp.action == RuleAction::drop &&
              disabled_tcp.reason == StateReason::table_full && disabled.size() == 0,
          "zero-capacity engine refuses new TCP with explicit table-full reason");

    TrackerConfig one_config;
    one_config.max_entries = 1;
    one_config.udp_ms = 10;
    one_config.udp_replied_ms = 10;
    StatefulFirewall one(outbound_rules(), RuleAction::drop, one_config);
    const ParsedIpv4Packet first_udp = udp_packet(false, 40000);
    check(allow_packet(one, first_udp, 0, "first flow fits one-entry table").new_flow &&
              one.size() == 1,
          "one-entry table admits first flow");
    const auto full_udp = one.evaluate(udp_packet(false, 40001), 0);
    check(full_udp.action == RuleAction::drop && full_udp.reason == StateReason::table_full &&
              one.size() == 1 && one.state(packet_key(first_udp)).has_value(),
          "full one-entry table refuses new UDP without eviction");
    drop_packet(one, tcp_packet(false, 0x02, 100), 0, StateReason::table_full,
                "full table refuses new TCP flow");
    const auto reverse = allow_packet(one, udp_packet(true, 40000), 1,
                                      "existing flow reply works while table is full");
    check(reverse.reason == StateReason::tracked_flow && one.size() == 1,
          "existing flow is allowed while table is full");
    check(one.expire(11) == 1 && one.size() == 0, "expiry frees only entry at exact boundary");
    check(allow_packet(one, udp_packet(false, 40001), 11, "freed slot accepts new flow").new_flow &&
              one.size() == 1,
          "expired slot is reusable");

    TrackerConfig shared_config;
    shared_config.max_entries = 2;
    StatefulFirewall shared(outbound_rules(), RuleAction::drop, shared_config);
    allow_packet(shared, tcp_packet(false, 0x02, 100), 0, "TCP flow uses first slot");
    allow_packet(shared, udp_packet(false, 40002), 0, "UDP flow uses second slot");
    drop_packet(shared, udp_packet(false, 40003), 0, StateReason::table_full,
                "TCP and UDP share the same entry cap");
    allow_packet(shared, tcp_packet(true, 0x12, 900, 101), 1,
                 "tracked TCP remains usable at shared capacity");
    check(shared.size() == 2, "shared capacity never exceeds configured cap");

    TrackerConfig default_config;
    default_config.max_entries = 4096;
    default_config.udp_ms = 10;
    StatefulFirewall boundary(outbound_rules(), RuleAction::drop, default_config);
    for (std::size_t index = 0; index < 4096; ++index) {
        const auto source_port = static_cast<std::uint16_t>(1024 + index);
        const auto decision = boundary.evaluate(udp_packet(false, source_port), 0);
        if (decision.action != RuleAction::allow || decision.reason != StateReason::rule_allow ||
            !decision.new_flow || boundary.size() != index + 1) {
            check_value(false, "filling default table admits each unique flow", index);
            break;
        }
    }
    check(boundary.size() == 4096, "default configured table reaches exactly 4096 entries");
    const auto overflow = boundary.evaluate(udp_packet(false, 5120), 0);
    check(overflow.action == RuleAction::drop && overflow.reason == StateReason::table_full &&
              boundary.size() == 4096,
          "4097th flow is refused at default entry limit");
    check(boundary.state(packet_key(udp_packet(false, 1024))).has_value() &&
              boundary.state(packet_key(udp_packet(false, 1024 + 4095))).has_value(),
          "capacity exhaustion preserves first and last entries");
    allow_packet(boundary, udp_packet(false, 1024), 5,
                 "existing flow refresh succeeds while default table is full");
    check(boundary.expire(10) == 4095 && boundary.size() == 1 &&
              boundary.state(packet_key(udp_packet(false, 1024))).has_value(),
          "exact timeout expires all unrenewed entries while refreshed entry remains");
    check(allow_packet(boundary, udp_packet(false, 5120), 10,
                       "expired capacity admits previously refused flow").new_flow &&
              boundary.size() == 2,
          "new flow admitted after expiration");
    check(boundary.expire(14) == 0 && boundary.expire(15) == 1 && boundary.size() == 1 &&
              boundary.state(packet_key(udp_packet(false, 5120))).has_value(),
          "refreshed entry expires at its own boundary");
    check(boundary.expire(20) == 1 && boundary.size() == 0,
          "remaining flow expires at exact boundary");
}

void clock_and_snapshot_failures() {
    TrackerConfig config;
    config.max_entries = 4;
    config.udp_ms = 10;
    config.udp_replied_ms = 20;
    StatefulFirewall engine(outbound_rules(), RuleAction::drop, config);
    const ParsedIpv4Packet outbound = udp_packet(false, 40010);
    allow_packet(engine, outbound, 100, "UDP flow starts at timestamp 100");
    const auto before = engine.state(packet_key(outbound));
    check(before && before->last_seen_ms == 100 && before->timeout_ms == 10,
          "initial snapshot has expected timing fields");
    const auto regression = engine.evaluate(udp_packet(false, 40011), 99);
    check(regression.action == RuleAction::drop &&
              regression.reason == StateReason::clock_regression && engine.size() == 1 &&
              same_connection_state(engine.state(packet_key(outbound)), before),
          "backward clock denies without mutation or insertion");
    check(throws_invalid_argument([&] { engine.expire(99); }),
          "explicit backward expiry throws invalid_argument");
    check(same_connection_state(engine.state(packet_key(outbound)), before),
          "rejected expiry leaves state unchanged");
    const auto same_time = engine.evaluate(outbound, 100);
    check(same_time.action == RuleAction::allow && same_time.reason == StateReason::rule_allow &&
              engine.size() == 1,
          "equal monotonic time remains valid");
    check(engine.expire(109) == 0 && engine.expire(110) == 1 && engine.size() == 0,
          "expiry uses exact original last-seen boundary");

    TrackerConfig near_max_config;
    near_max_config.max_entries = 1;
    near_max_config.udp_ms = 5;
    StatefulFirewall near_max(outbound_rules(), RuleAction::drop, near_max_config);
    const auto start = std::numeric_limits<std::uint64_t>::max() - 5;
    allow_packet(near_max, udp_packet(false, 40012), start,
                 "flow starts near maximum timestamp");
    const auto near_max_before = near_max.state(packet_key(udp_packet(false, 40012)));
    check(near_max.expire(std::numeric_limits<std::uint64_t>::max() - 1) == 0 &&
              near_max.expire(std::numeric_limits<std::uint64_t>::max()) == 1 &&
              near_max.size() == 0,
          "timeout boundary at maximum timestamp expires without overflow");
    check(near_max_before && near_max_before->last_seen_ms == start &&
              near_max_before->timeout_ms == 5,
          "near-maximum snapshot recorded exact timing");

    StatefulFirewall fixed(outbound_rules(), RuleAction::drop, TrackerConfig{});
    const auto integer_max = std::numeric_limits<std::uint64_t>::max();
    allow_packet(fixed, udp_packet(false, 40013), integer_max - 1, "flow starts at max-1");
    check(fixed.expire(integer_max) == 0 && fixed.size() == 1,
          "elapsed one millisecond before timeout does not expire at max timestamp");
    allow_packet(fixed, udp_packet(true, 40013), integer_max, "reply at max timestamp is tracked");
    const auto reply_state = fixed.state(packet_key(udp_packet(false, 40013)));
    check(reply_state && reply_state->udp_reply_seen && reply_state->last_seen_ms == integer_max &&
              reply_state->timeout_ms == 120000,
          "reply updates shared snapshot at maximum timestamp");
}

} // namespace

int main() {
    connection_table_state_and_expiry();
    tcp_opening_flag_matrix();
    tcp_established_flag_matrix();
    tcp_flag_invariants_all_phases();
    tcp_payload_sequence_and_window_boundaries();
    tcp_phase_timeouts();
    udp_policy_and_rejections();
    capacity_and_config_limits();
    clock_and_snapshot_failures();
    return failures == 0 ? 0 : 1;
}
