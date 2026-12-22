#pragma once

#include "connection_rate_detector.hpp"
#include "port_scan_detector.hpp"
#include "suspicious_syn_detector.hpp"

#include <cstddef>
#include <cstdint>

namespace sentinel {

struct DetectionConfig {
    PortScanConfig port_scan{};
    SuspiciousSynConfig suspicious_syn{};
    ConnectionRateConfig connection_rate{};
};

DetectionConfig validate_detection_config(DetectionConfig config);

// Fan-out listener that evaluates all IDS detectors with validated thresholds
// into one bounded AlertLog. Detectors remain advisory and state-independent.
class DetectionPipeline final : public SecurityEventListener {
public:
    DetectionPipeline(DetectionConfig config, AlertLog& alerts);
    DetectionPipeline(const DetectionPipeline&) = delete;
    DetectionPipeline& operator=(const DetectionPipeline&) = delete;

    void on_security_event(const SecurityEvent& event) override;
    // Throws std::invalid_argument if now_ms precedes an observed timestamp.
    std::size_t expire(std::uint64_t now_ms);

    const PortScanDetector& port_scan() const noexcept { return port_scan_; }
    const SuspiciousSynDetector& suspicious_syn() const noexcept { return suspicious_syn_; }
    const ConnectionRateDetector& connection_rate() const noexcept { return connection_rate_; }

private:
    PortScanDetector port_scan_;
    SuspiciousSynDetector suspicious_syn_;
    ConnectionRateDetector connection_rate_;
};

} // namespace sentinel
