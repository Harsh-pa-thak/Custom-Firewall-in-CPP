#include "detection_pipeline.hpp"

namespace sentinel {

DetectionConfig validate_detection_config(DetectionConfig config) {
    config.port_scan = validate_port_scan_config(config.port_scan);
    config.suspicious_syn = validate_suspicious_syn_config(config.suspicious_syn);
    config.connection_rate = validate_connection_rate_config(config.connection_rate);
    return config;
}

DetectionPipeline::DetectionPipeline(DetectionConfig config, AlertLog& alerts)
    : port_scan_(validate_detection_config(config).port_scan, alerts),
      suspicious_syn_(config.suspicious_syn, alerts),
      connection_rate_(config.connection_rate, alerts) {}

void DetectionPipeline::on_security_event(const SecurityEvent& event) {
    port_scan_.on_security_event(event);
    suspicious_syn_.on_security_event(event);
    connection_rate_.on_security_event(event);
}

std::size_t DetectionPipeline::expire(std::uint64_t now_ms) {
    const auto port_scan_removed = port_scan_.expire(now_ms);
    const auto syn_removed = suspicious_syn_.expire(now_ms);
    const auto rate_removed = connection_rate_.expire(now_ms);
    return port_scan_removed + syn_removed + rate_removed;
}

} // namespace sentinel
