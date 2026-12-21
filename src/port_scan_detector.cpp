#include "port_scan_detector.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace sentinel {
namespace {
PortScanConfig validate_config(PortScanConfig config) {
    if (config.max_sources > PortScanDetector::max_sources_limit)
        throw std::invalid_argument("port scan source limit exceeds 65536");
    if (config.window_ms == 0)
        throw std::invalid_argument("port scan window must be positive");
    if (config.port_threshold < 2 ||
        config.port_threshold > PortScanDetector::max_port_threshold)
        throw std::invalid_argument("port scan threshold must be 2..65536");
    return config;
}
} // namespace

PortScanDetector::PortScanDetector(PortScanConfig config, AlertLog& alerts)
    : max_sources_(validate_config(config).max_sources),
      window_ms_(config.window_ms),
      port_threshold_(config.port_threshold),
      alerts_(alerts) {
    entries_.reserve(max_sources_);
}

PortScanDetector::SourceEntry* PortScanDetector::find(const Ipv4Address& source) noexcept {
    const auto entry = std::find_if(entries_.begin(), entries_.end(),
        [&](const SourceEntry& stored) { return stored.source == source; });
    return entry == entries_.end() ? nullptr : &*entry;
}

void PortScanDetector::prune(SourceEntry& entry, std::uint64_t now_ms) {
    auto& ports = entry.ports;
    ports.erase(std::remove_if(ports.begin(), ports.end(), [&](const PortObservation& observation) {
        return now_ms - observation.last_seen_ms >= window_ms_;
    }), ports.end());
    if (ports.empty()) entry.alerted = false;
}

std::optional<Alert> PortScanDetector::inspect(const SecurityEvent& event) {
    if (last_time_ && event.timestamp_ms < *last_time_) {
        ++clock_regressions_;
        return std::nullopt;
    }
    last_time_ = event.timestamp_ms;
    if (!event.flow || (event.flow->protocol != 6 && event.flow->protocol != 17) ||
        event.direction == FlowDirection::reverse)
        return std::nullopt;

    const auto& flow = *event.flow;
    auto* entry = find(flow.source_address);
    if (!entry) {
        if (entries_.size() >= max_sources_) {
            ++capacity_refusals_;
            return std::nullopt;
        }
        entries_.push_back(SourceEntry{flow.source_address, {}, false});
        entry = &entries_.back();
    }
    const auto now_ms = event.timestamp_ms;
    prune(*entry, now_ms);
    for (auto& observation : entry->ports) {
        if (observation.port == flow.destination_port) {
            observation.last_seen_ms = now_ms;
            return std::nullopt;
        }
    }
    if (entry->ports.size() >= port_threshold_)
        return std::nullopt;
    entry->ports.push_back(PortObservation{flow.destination_port, now_ms});
    if (entry->ports.size() != port_threshold_ || entry->alerted)
        return std::nullopt;
    entry->alerted = true;
    return Alert{now_ms, AlertKind::port_scan, flow.source_address,
                 static_cast<std::uint32_t>(entry->ports.size()), port_threshold_, window_ms_};
}

void PortScanDetector::on_security_event(const SecurityEvent& event) {
    const auto alert = inspect(event);
    if (!alert) return;
    if (!alerts_.record(*alert)) ++alert_log_failures_;
}

std::size_t PortScanDetector::expire(std::uint64_t now_ms) {
    if (last_time_ && now_ms < *last_time_)
        throw std::invalid_argument("port scan clock moved backwards");
    last_time_ = now_ms;
    std::size_t removed = 0;
    for (auto entry = entries_.begin(); entry != entries_.end();) {
        prune(*entry, now_ms);
        if (entry->ports.empty()) {
            entry = entries_.erase(entry);
            ++removed;
        } else {
            ++entry;
        }
    }
    return removed;
}

} // namespace sentinel
