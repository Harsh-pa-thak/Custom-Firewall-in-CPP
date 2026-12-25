#pragma once

#include "state_decision.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace sentinel {

inline constexpr std::size_t state_reason_count = 13;

struct TrafficStatisticsSnapshot {
    std::uint64_t packets{};
    std::uint64_t allowed{};
    std::uint64_t dropped{};
    std::uint64_t new_flows{};
    std::array<std::uint64_t, state_reason_count> reasons{};
};

class TrafficStatistics {
public:
    void record(const StateDecision& decision) noexcept;
    const TrafficStatisticsSnapshot& snapshot() const noexcept { return snapshot_; }

private:
    TrafficStatisticsSnapshot snapshot_;
};

std::size_t state_reason_index(StateReason reason) noexcept;
std::string format_traffic_statistics(const TrafficStatisticsSnapshot& snapshot,
                                      std::size_t active_entries, std::size_t max_bytes);

} // namespace sentinel
