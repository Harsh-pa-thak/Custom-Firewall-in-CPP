#pragma once

#include "flow_key.hpp"
#include "rule.hpp"
#include "tcp_state.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>

namespace sentinel {

enum class StateReason {
    rule_allow, rule_drop, default_allow, default_drop, tracked_flow,
    invalid_tcp, fragmented, malformed_packet, table_full, clock_regression,
    ambiguous_endpoints, resource_failure, temporary_block
};

struct StateDecision {
    RuleAction action{RuleAction::drop};
    StateReason reason{StateReason::malformed_packet};
    std::optional<std::size_t> rule_index;
    std::optional<FlowDirection> direction;
    std::optional<TcpPhase> tcp_phase;
    std::optional<TcpStateError> tcp_error{};
    bool new_flow{};
};

} // namespace sentinel
