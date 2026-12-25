#include "stateful_firewall.hpp"
#include "security_event.hpp"
#include "temporary_block_table.hpp"

#include <new>
#include <stdexcept>
#include <utility>

namespace sentinel {
namespace {
TrackerConfig validate_config(TrackerConfig config) {
    if (config.max_entries > 65536) throw std::invalid_argument("connection limit exceeds 65536");
    for (const auto value : {config.handshake_ms, config.established_ms, config.closing_ms,
             config.time_wait_ms, config.reset_ms, config.udp_ms, config.udp_replied_ms})
        if (value == 0) throw std::invalid_argument("connection timeouts must be positive");
    return config;
}
StateDecision deny(StateReason reason) { return {RuleAction::drop, reason, {}, {}, {}}; }
} // namespace

StatefulFirewall::StatefulFirewall(std::vector<Rule> rules, RuleAction default_action,
                                   TrackerConfig config)
    : config_(validate_config(config)), rules_(std::move(rules)), default_action_(default_action),
      table_(config_.max_entries) {
    if (rules_.size() > 4096) throw std::invalid_argument("rule limit exceeds 4096");
    for (const auto& rule : rules_) validate_rule(rule);
}

std::uint64_t StatefulFirewall::timeout(const ConnectionState& state) const {
    if (!state.tcp) return state.udp_reply_seen ? config_.udp_replied_ms : config_.udp_ms;
    switch (state.tcp->phase) {
    case TcpPhase::syn_sent:
    case TcpPhase::syn_received: return config_.handshake_ms;
    case TcpPhase::established: return config_.established_ms;
    case TcpPhase::closing: return config_.closing_ms;
    case TcpPhase::time_wait: return config_.time_wait_ms;
    case TcpPhase::closed: return config_.reset_ms;
    }
    return config_.handshake_ms;
}

std::size_t StatefulFirewall::expire(std::uint64_t now_ms) {
    if (last_time_ && now_ms < *last_time_) throw std::invalid_argument("monotonic clock moved backwards");
    last_time_ = now_ms;
    return table_.expire(now_ms);
}

void StatefulFirewall::replace_rules(std::vector<Rule> rules, RuleAction default_action) {
    if (rules.size() > 4096) throw std::invalid_argument("rule limit exceeds 4096");
    for (const auto& rule : rules) validate_rule(rule);
    rules_ = std::move(rules);
    default_action_ = default_action;
}

StateDecision StatefulFirewall::evaluate_ipv4(std::span<const std::uint8_t> bytes, std::uint64_t now_ms) {
    StateDecision decision = deny(StateReason::malformed_packet);
    try {
        const auto parsed = parse_ipv4_with_transport(bytes);
        if (const auto* packet = std::get_if<ParsedIpv4Packet>(&parsed))
            return evaluate(*packet, now_ms);
    } catch (const std::bad_alloc&) {
        decision = deny(StateReason::resource_failure);
    }
    publish_security_event(nullptr, decision, now_ms);
    statistics_.record(decision);
    return decision;
}

StateDecision StatefulFirewall::evaluate(const ParsedIpv4Packet& packet, std::uint64_t now_ms) {
    const auto decision = evaluate_parsed(packet, now_ms);
    publish_security_event(&packet, decision, now_ms);
    statistics_.record(decision);
    return decision;
}

void StatefulFirewall::publish_security_event(const ParsedIpv4Packet* packet,
                                              const StateDecision& decision,
                                              std::uint64_t now_ms) noexcept {
    if (!listener_) return;
    try {
        const auto event = packet ? make_security_event(*packet, decision, now_ms)
                                  : make_security_event(decision, now_ms);
        listener_->on_security_event(event);
    } catch (...) {
        ++listener_failures_;
    }
}

StateDecision StatefulFirewall::evaluate_parsed(const ParsedIpv4Packet& packet, std::uint64_t now_ms) {
    if (last_time_ && now_ms < *last_time_) return deny(StateReason::clock_regression);
    expire(now_ms);
    if (packet.ipv4.header.version != 4) return deny(StateReason::malformed_packet);
    const auto match = evaluate_rules(rules_, packet);
    const auto extracted = extract_flow_key(packet);
    const auto* key = std::get_if<FlowKey>(&extracted);
    if (match && match->action == RuleAction::drop) {
        if (key) table_.erase(*key);
        return {RuleAction::drop, StateReason::rule_drop, match->rule_index, {}, {}};
    }
    if (blocks_ && blocks_->is_blocked(packet.ipv4.header.source_address, now_ms)) {
        if (key) table_.erase(*key);
        return {RuleAction::drop, StateReason::temporary_block, {}, {}, {}};
    }
    if (packet.ipv4.more_fragments || packet.ipv4.fragment_offset_bytes)
        return deny(StateReason::fragmented);
    const bool transport = packet.ipv4.header.protocol == 6 || packet.ipv4.header.protocol == 17;
    if (transport && !key) return deny(StateReason::malformed_packet);
    const auto policy_action = match ? match->action : default_action_;
    const auto policy_reason = match ? StateReason::rule_allow :
        (policy_action == RuleAction::allow ? StateReason::default_allow : StateReason::default_drop);
    const auto policy_index = match ? std::optional{match->rule_index} : std::nullopt;
    if (!transport) {
        if (packet.tcp || packet.udp || (packet.ipv4.header.protocol == 1 && !packet.icmp))
            return deny(StateReason::malformed_packet);
        return {policy_action, policy_reason, policy_index, {}, {}};
    }
    if (*key == reverse_flow_key(*key)) return deny(StateReason::ambiguous_endpoints);

    const auto direction = table_.lookup(*key);
    auto current = table_.state(*key);
    if (!current && policy_action == RuleAction::drop)
        return {policy_action, policy_reason, policy_index, {}, {}};
    ConnectionState next = current.value_or(ConnectionState{});
    if (packet.tcp) {
        const auto result = current ? advance_tcp(*current->tcp, *direction, *packet.tcp)
                                    : start_tcp(*packet.tcp);
        const auto* tcp = std::get_if<TcpState>(&result);
        if (!tcp) {
            auto result_error = deny(StateReason::invalid_tcp);
            result_error.tcp_error = std::get<TcpStateError>(result);
            return result_error;
        }
        next.tcp = *tcp;
    } else if (direction == FlowDirection::reverse) {
        next.udp_reply_seen = true;
    }
    // Closed/time-wait tombstones have fixed lifetimes despite repeated packets.
    const bool fixed = current && current->tcp &&
        (current->tcp->phase == TcpPhase::time_wait || current->tcp->phase == TcpPhase::closed);
    if (!fixed) next.last_seen_ms = now_ms;
    next.timeout_ms = timeout(next);
    if (current) {
        table_.update(*key, next);
    } else if (table_.insert(*key, next) == FlowInsertResult::full) {
        return deny(StateReason::table_full);
    }
    const bool new_flow = !current;
    return {RuleAction::allow, match ? StateReason::rule_allow :
                (current ? StateReason::tracked_flow : policy_reason), policy_index,
            direction.value_or(FlowDirection::original),
            next.tcp ? std::optional{next.tcp->phase} : std::nullopt, std::nullopt, new_flow};
}

const char* state_reason_message(StateReason reason) noexcept {
    switch (reason) {
    case StateReason::rule_allow: return "matching ALLOW";
    case StateReason::rule_drop: return "matching DROP overrides ALLOW and state";
    case StateReason::default_allow: return "default ALLOW";
    case StateReason::default_drop: return "default DROP; no permitted flow";
    case StateReason::tracked_flow: return "valid tracked flow";
    case StateReason::invalid_tcp: return "invalid or unsupported TCP transition/sequence";
    case StateReason::fragmented: return "IPv4 fragments unsupported in stateful mode";
    case StateReason::malformed_packet: return "malformed or incomplete packet";
    case StateReason::table_full: return "connection table full; new flow refused";
    case StateReason::clock_regression: return "monotonic clock moved backwards";
    case StateReason::ambiguous_endpoints: return "identical endpoints cannot identify direction";
    case StateReason::resource_failure: return "packet processing allocation failure";
    case StateReason::temporary_block: return "source temporarily blocked";
    }
    return "unknown state decision";
}
} // namespace sentinel
