#include "suspicious_syn_detector.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace sentinel {
namespace {
bool is_syn_without_ack(const SecurityEvent& event) {
    return event.flow && event.flow->protocol == 6 && event.tcp_flags &&
           (*event.tcp_flags & 0x02) != 0 && (*event.tcp_flags & 0x10) == 0;
}
std::uint32_t bounded_observed(std::uint64_t value) noexcept {
    const auto maximum = std::numeric_limits<std::uint32_t>::max();
    return value > maximum ? maximum : static_cast<std::uint32_t>(value);
}
} // namespace

SuspiciousSynConfig validate_suspicious_syn_config(SuspiciousSynConfig config) {
    if (config.max_sources > SuspiciousSynDetector::max_sources_limit)
        throw std::invalid_argument("suspicious SYN source limit exceeds 65536");
    if (config.window_ms == 0)
        throw std::invalid_argument("suspicious SYN window must be positive");
    if (config.buckets == 0 || config.buckets > TrafficCounterTable::max_buckets)
        throw std::invalid_argument("suspicious SYN buckets must be 1..64");
    if (config.window_ms % config.buckets != 0)
        throw std::invalid_argument("suspicious SYN window must be divisible by buckets");
    if (config.syn_threshold < 2 ||
        config.syn_threshold > SuspiciousSynDetector::max_syn_threshold)
        throw std::invalid_argument("suspicious SYN threshold must be 2..65536");
    return config;
}

SuspiciousSynDetector::SuspiciousSynDetector(SuspiciousSynConfig config, AlertLog& alerts)
    : max_sources_(validate_suspicious_syn_config(config).max_sources),
      window_ms_(config.window_ms),
      buckets_(config.buckets),
      syn_threshold_(config.syn_threshold),
      alerts_(alerts),
      counter_(CounterConfig{max_sources_, window_ms_, buckets_}) {
    alerted_sources_.reserve(max_sources_);
}

void SuspiciousSynDetector::on_security_event(const SecurityEvent& event) {
    if (last_time_ && event.timestamp_ms < *last_time_) {
        ++clock_regressions_;
        return;
    }
    last_time_ = event.timestamp_ms;
    if (!is_syn_without_ack(event)) return;

    const auto& source = event.flow->source_address;
    const auto recorded = counter_.record(source, event.timestamp_ms);
    if (recorded == CounterResult::clock_regression) {
        ++clock_regressions_;
        return;
    }
    if (recorded == CounterResult::full) {
        ++capacity_refusals_;
        return;
    }
    const auto count = counter_.count(source, event.timestamp_ms);
    const auto alerted = std::find(alerted_sources_.begin(), alerted_sources_.end(), source);
    if (alerted != alerted_sources_.end() && count < syn_threshold_) {
        alerted_sources_.erase(alerted);
    } else if (alerted == alerted_sources_.end() && count >= syn_threshold_) {
        alerted_sources_.push_back(source);
        const Alert alert{event.timestamp_ms, AlertKind::suspicious_syn, source,
                          bounded_observed(count), syn_threshold_, window_ms_};
        if (!alerts_.record(alert)) ++alert_log_failures_;
    }
}

std::size_t SuspiciousSynDetector::expire(std::uint64_t now_ms) {
    if (last_time_ && now_ms < *last_time_)
        throw std::invalid_argument("suspicious SYN clock moved backwards");
    last_time_ = now_ms;
    const auto removed = counter_.expire(now_ms);
    alerted_sources_.erase(std::remove_if(alerted_sources_.begin(), alerted_sources_.end(),
        [&](const Ipv4Address& source) {
            return counter_.count(source, now_ms) < syn_threshold_;
        }), alerted_sources_.end());
    return removed;
}

} // namespace sentinel
