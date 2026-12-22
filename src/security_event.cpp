#include "security_event.hpp"
#include "frame_parser.hpp"

#include <stdexcept>
#include <variant>

namespace sentinel {
namespace {
void validate_log_capacity(std::size_t capacity) {
    if (capacity > max_security_log_entries)
        throw std::invalid_argument("security log capacity exceeds 65536");
}
} // namespace

SecurityEvent make_security_event(const StateDecision& decision, std::uint64_t timestamp_ms) {
    SecurityEvent event{};
    event.timestamp_ms = timestamp_ms;
    event.action = decision.action;
    event.reason = decision.reason;
    event.rule_index = decision.rule_index;
    event.new_flow = decision.new_flow;
    event.direction = decision.direction;
    event.tcp_phase = decision.tcp_phase;
    event.tcp_error = decision.tcp_error;
    return event;
}

SecurityEvent make_security_event(const ParsedIpv4Packet& packet,
                                  const StateDecision& decision, std::uint64_t timestamp_ms) {
    auto event = make_security_event(decision, timestamp_ms);
    const auto extracted = extract_flow_key(packet);
    if (const auto* key = std::get_if<FlowKey>(&extracted)) event.flow = *key;
    if (packet.tcp) event.tcp_flags = packet.tcp->flags;
    return event;
}

const char* alert_kind_name(AlertKind kind) noexcept {
    switch (kind) {
    case AlertKind::port_scan: return "port_scan";
    case AlertKind::suspicious_syn: return "suspicious_syn";
    case AlertKind::connection_rate: return "connection_rate";
    }
    return "unknown alert";
}

SecurityEventLog::SecurityEventLog(std::size_t capacity) : capacity_(capacity) {
    validate_log_capacity(capacity);
    events_.reserve(capacity);
}

void SecurityEventLog::on_security_event(const SecurityEvent& event) {
    if (events_.size() < capacity_) events_.push_back(event);
    else ++dropped_;
}

AlertLog::AlertLog(std::size_t capacity) : capacity_(capacity) {
    validate_log_capacity(capacity);
    alerts_.reserve(capacity);
}

bool AlertLog::record(const Alert& alert) {
    if (alerts_.size() < capacity_) {
        alerts_.push_back(alert);
        return true;
    }
    ++dropped_;
    return false;
}

} // namespace sentinel
