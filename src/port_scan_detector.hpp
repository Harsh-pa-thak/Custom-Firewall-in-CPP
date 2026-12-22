#pragma once

#include "security_event.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace sentinel {

struct PortScanConfig {
    std::size_t max_sources{4096};
    std::uint32_t window_ms{10000};
    std::uint32_t port_threshold{15};
};

PortScanConfig validate_port_scan_config(PortScanConfig config);

// Flags a source contacting port_threshold distinct destination ports within
// window_ms. Observes events only; bounded by max_sources * port_threshold.
// The latest event timestamp is a shared monotonic clock; call expire() to
// reclaim sources whose ports have all expired.
class PortScanDetector final : public SecurityEventListener {
public:
    static constexpr std::size_t max_sources_limit = 65536;
    static constexpr std::uint32_t max_port_threshold = 65536;

    PortScanDetector(PortScanConfig config, AlertLog& alerts);
    PortScanDetector(const PortScanDetector&) = delete;
    PortScanDetector& operator=(const PortScanDetector&) = delete;

    void on_security_event(const SecurityEvent& event) override;
    // Throws std::invalid_argument if now_ms precedes an observed timestamp.
    std::size_t expire(std::uint64_t now_ms);

    std::size_t size() const noexcept { return entries_.size(); }
    std::size_t max_sources() const noexcept { return max_sources_; }
    std::uint32_t window_ms() const noexcept { return window_ms_; }
    std::uint32_t port_threshold() const noexcept { return port_threshold_; }
    std::size_t capacity_refusals() const noexcept { return capacity_refusals_; }
    std::size_t clock_regressions() const noexcept { return clock_regressions_; }
    std::size_t alert_log_failures() const noexcept { return alert_log_failures_; }

private:
    struct PortObservation {
        std::uint16_t port{};
        std::uint64_t last_seen_ms{};
    };

    struct SourceEntry {
        Ipv4Address source{};
        std::vector<PortObservation> ports;
        bool alerted{};
    };

    SourceEntry* find(const Ipv4Address& source) noexcept;
    void prune(SourceEntry& entry, std::uint64_t now_ms);
    std::optional<Alert> inspect(const SecurityEvent& event);

    std::size_t max_sources_;
    std::uint32_t window_ms_;
    std::uint32_t port_threshold_;
    AlertLog& alerts_;
    std::optional<std::uint64_t> last_time_;
    std::vector<SourceEntry> entries_;
    std::size_t capacity_refusals_{};
    std::size_t clock_regressions_{};
    std::size_t alert_log_failures_{};
};

} // namespace sentinel
