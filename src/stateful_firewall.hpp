#pragma once

#include "connection_table.hpp"
#include "frame_parser.hpp"
#include "rule.hpp"

#include <span>
#include <vector>

namespace sentinel {

struct TrackerConfig {
    std::size_t max_entries{4096};
    std::uint64_t handshake_ms{30000};
    std::uint64_t established_ms{300000};
    std::uint64_t closing_ms{30000};
    std::uint64_t time_wait_ms{30000};
    std::uint64_t reset_ms{5000};
    std::uint64_t udp_ms{30000};
    std::uint64_t udp_replied_ms{120000};
};

enum class StateReason {
    rule_allow, rule_drop, default_allow, default_drop, tracked_flow,
    invalid_tcp, fragmented, malformed_packet, table_full, clock_regression,
    ambiguous_endpoints, resource_failure
};

struct StateDecision {
    RuleAction action{RuleAction::drop};
    StateReason reason{StateReason::malformed_packet};
    std::optional<std::size_t> rule_index;
    std::optional<FlowDirection> direction;
    std::optional<TcpPhase> tcp_phase;
    std::optional<TcpStateError> tcp_error{};
};

class StatefulFirewall {
public:
    explicit StatefulFirewall(std::vector<Rule> rules, RuleAction default_action = RuleAction::drop,
                              TrackerConfig config = {});
    // now_ms must come from a monotonic clock; tests may inject deterministic time.
    StateDecision evaluate(const ParsedIpv4Packet& packet, std::uint64_t now_ms);
    StateDecision evaluate_ipv4(std::span<const std::uint8_t> bytes, std::uint64_t now_ms);
    std::size_t expire(std::uint64_t now_ms);
    std::size_t size() const noexcept { return table_.size(); }
    std::optional<ConnectionState> state(const FlowKey& key) const { return table_.state(key); }

private:
    TrackerConfig config_;
    std::vector<Rule> rules_;
    RuleAction default_action_;
    ConnectionTable table_;
    std::optional<std::uint64_t> last_time_;
    std::uint64_t timeout(const ConnectionState& state) const;
};

const char* state_reason_message(StateReason reason) noexcept;

} // namespace sentinel
