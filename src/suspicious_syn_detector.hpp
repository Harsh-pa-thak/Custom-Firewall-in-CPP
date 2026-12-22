#pragma once

#include "security_event.hpp"
#include "traffic_counter.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace sentinel {

struct SuspiciousSynConfig {
    std::size_t max_sources{4096};
    std::uint32_t window_ms{10000};
    std::uint32_t buckets{10};
    std::uint32_t syn_threshold{100};
};

SuspiciousSynConfig validate_suspicious_syn_config(SuspiciousSynConfig config);

// Flags a source sending syn_threshold TCP SYNs without ACK within window_ms.
// Counts dropped and admitted attempts; bounded by max_sources. The latest event
// timestamp is a shared monotonic clock; expire() reclaims idle sources.
class SuspiciousSynDetector final : public SecurityEventListener {
public:
    static constexpr std::size_t max_sources_limit = 65536;
    static constexpr std::uint32_t max_syn_threshold = 65536;

    SuspiciousSynDetector(SuspiciousSynConfig config, AlertLog& alerts);
    SuspiciousSynDetector(const SuspiciousSynDetector&) = delete;
    SuspiciousSynDetector& operator=(const SuspiciousSynDetector&) = delete;

    void on_security_event(const SecurityEvent& event) override;
    // Throws std::invalid_argument if now_ms precedes an observed timestamp.
    std::size_t expire(std::uint64_t now_ms);

    std::size_t size() const noexcept { return counter_.size(); }
    std::size_t max_sources() const noexcept { return max_sources_; }
    std::uint32_t window_ms() const noexcept { return window_ms_; }
    std::uint32_t buckets() const noexcept { return buckets_; }
    std::uint32_t syn_threshold() const noexcept { return syn_threshold_; }
    std::size_t alerted_sources() const noexcept { return alerted_sources_.size(); }
    std::size_t capacity_refusals() const noexcept { return capacity_refusals_; }
    std::size_t clock_regressions() const noexcept { return clock_regressions_; }
    std::size_t alert_log_failures() const noexcept { return alert_log_failures_; }

private:
    std::size_t max_sources_;
    std::uint32_t window_ms_;
    std::uint32_t buckets_;
    std::uint32_t syn_threshold_;
    AlertLog& alerts_;
    TrafficCounterTable counter_;
    std::optional<std::uint64_t> last_time_;
    std::vector<Ipv4Address> alerted_sources_;
    std::size_t capacity_refusals_{};
    std::size_t clock_regressions_{};
    std::size_t alert_log_failures_{};
};

} // namespace sentinel
