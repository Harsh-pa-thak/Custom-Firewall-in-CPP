#include "traffic_statistics.hpp"

#include <limits>
#include <string_view>
#include <utility>
#include <vector>

namespace sentinel {
namespace {
constexpr std::array<StateReason, state_reason_count> reasons{
    StateReason::rule_allow, StateReason::rule_drop, StateReason::default_allow,
    StateReason::default_drop, StateReason::tracked_flow, StateReason::invalid_tcp,
    StateReason::fragmented, StateReason::malformed_packet, StateReason::table_full,
    StateReason::clock_regression, StateReason::ambiguous_endpoints,
    StateReason::resource_failure, StateReason::temporary_block,
};

const char* state_reason_name(StateReason reason) noexcept {
    switch (reason) {
    case StateReason::rule_allow: return "rule_allow";
    case StateReason::rule_drop: return "rule_drop";
    case StateReason::default_allow: return "default_allow";
    case StateReason::default_drop: return "default_drop";
    case StateReason::tracked_flow: return "tracked_flow";
    case StateReason::invalid_tcp: return "invalid_tcp";
    case StateReason::fragmented: return "fragmented";
    case StateReason::malformed_packet: return "malformed_packet";
    case StateReason::table_full: return "table_full";
    case StateReason::clock_regression: return "clock_regression";
    case StateReason::ambiguous_endpoints: return "ambiguous_endpoints";
    case StateReason::resource_failure: return "resource_failure";
    case StateReason::temporary_block: return "temporary_block";
    }
    return "unknown";
}

void increment(std::uint64_t& value) noexcept {
    if (value != std::numeric_limits<std::uint64_t>::max()) ++value;
}
} // namespace

std::size_t state_reason_index(StateReason reason) noexcept {
    for (std::size_t index = 0; index < reasons.size(); ++index) {
        if (reasons[index] == reason) return index;
    }
    return reasons.size();
}

void TrafficStatistics::record(const StateDecision& decision) noexcept {
    increment(snapshot_.packets);
    increment(decision.action == RuleAction::allow ? snapshot_.allowed : snapshot_.dropped);
    if (decision.new_flow) increment(snapshot_.new_flows);
    const auto index = state_reason_index(decision.reason);
    if (index < snapshot_.reasons.size()) increment(snapshot_.reasons[index]);
}

std::string format_traffic_statistics(const TrafficStatisticsSnapshot& snapshot,
                                      std::size_t active_entries, std::size_t max_bytes) {
    std::vector<std::string> lines;
    lines.reserve(state_reason_count + 1);
    lines.push_back("packets=" + std::to_string(snapshot.packets) +
                    " allowed=" + std::to_string(snapshot.allowed) +
                    " dropped=" + std::to_string(snapshot.dropped) +
                    " new-flows=" + std::to_string(snapshot.new_flows) +
                    " entries=" + std::to_string(active_entries));
    for (std::size_t index = 0; index < state_reason_count; ++index) {
        lines.push_back(std::string{state_reason_name(reasons[index])} + '=' +
                        std::to_string(snapshot.reasons[index]));
    }

    std::string full;
    for (std::size_t index = 0; index < lines.size(); ++index) {
        if (index != 0) full.push_back('\n');
        full += lines[index];
    }
    if (full.size() <= max_bytes) return full;
    if (max_bytes == 0) return {};

    constexpr std::string_view marker = "\n... truncated";
    std::string listing;
    for (std::size_t index = 0; index < lines.size(); ++index) {
        const bool last = index + 1 == lines.size();
        std::string chunk;
        if (!listing.empty()) chunk.push_back('\n');
        chunk += lines[index];
        const std::size_t reserve = last ? 0 : marker.size();
        if (chunk.size() > max_bytes - listing.size() ||
            reserve > max_bytes - listing.size() - chunk.size()) {
            break;
        }
        listing += chunk;
    }
    if (listing.empty()) return full.substr(0, max_bytes);
    if (listing.size() + marker.size() <= max_bytes) listing += marker;
    return listing;
}

} // namespace sentinel
