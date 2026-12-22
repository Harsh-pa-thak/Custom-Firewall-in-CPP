#pragma once

#include "security_event.hpp"
#include "traffic_counter.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace sentinel {

struct ConnectionRateConfig {
    std::size_t max_sources{4096};
    std::uint32_t window_ms{10000};
    std::uint32_t buckets{10};
    std::uint32_t connection_threshold{100};
};

ConnectionRateConfig validate_connection_rate_config(ConnectionRateConfig config);

// Flags a source creating connection_threshold new tracked flows within
// window_ms. Counts admitted new flows once each; bounded by max_sources.
class ConnectionRateDetector final : public SecurityEventListener {
public:
    static constexpr std::size_t max_sources_limit = 65536;
    static constexpr std::uint32_t max_connection_threshold = 65536;

    ConnectionRateDetector(ConnectionRateConfig config, AlertLog& alerts);
    ConnectionRateDetector(const ConnectionRateDetector&) = delete;
    ConnectionRateDetector& operator=(const ConnectionRateDetector&) = delete;

    void on_security_event(const SecurityEvent& event) override;
    // Throws std::invalid_argument if now_ms precedes an observed timestamp.
    std::size_t expire(std::uint64_t now_ms);

    std::size_t size() const noexcept { return counter_.size(); }
    std::size_t max_sources() const noexcept { return max_sources_; }
    std::uint32_t window_ms() const noexcept { return window_ms_; }
    std::uint32_t buckets() const noexcept { return buckets_; }
    std::uint32_t connection_threshold() const noexcept { return connection_threshold_; }
    std::size_t alerted_sources() const noexcept { return alerted_sources_.size(); }
    std::size_t capacity_refusals() const noexcept { return capacity_refusals_; }
    std::size_t clock_regressions() const noexcept { return clock_regressions_; }
    std::size_t alert_log_failures() const noexcept { return alert_log_failures_; }

private:
    std::size_t max_sources_;
    std::uint32_t window_ms_;
    std::uint32_t buckets_;
    std::uint32_t connection_threshold_;
    AlertLog& alerts_;
    TrafficCounterTable counter_;
    std::optional<std::uint64_t> last_time_;
    std::vector<Ipv4Address> alerted_sources_;
    std::size_t capacity_refusals_{};
    std::size_t clock_regressions_{};
    std::size_t alert_log_failures_{};
};

} // namespace sentinel
