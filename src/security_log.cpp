#include "security_log.hpp"

#include <stdexcept>
#include <utility>

namespace sentinel {
namespace {

const char* action_name(RuleAction action) noexcept {
    switch (action) {
    case RuleAction::allow: return "allow";
    case RuleAction::drop: return "drop";
    }
    return "unknown";
}

const char* event_name(SecurityLogEvent event) noexcept {
    switch (event) {
    case SecurityLogEvent::daemon_started: return "daemon_started";
    case SecurityLogEvent::rule_added: return "rule_added";
    case SecurityLogEvent::rule_removed: return "rule_removed";
    case SecurityLogEvent::rules_reloaded: return "rules_reloaded";
    case SecurityLogEvent::rule_change_failed: return "rule_change_failed";
    case SecurityLogEvent::alert: return "alert";
    }
    return "unknown";
}

const char* operation_name(SecurityLogOperation operation) noexcept {
    switch (operation) {
    case SecurityLogOperation::add: return "add";
    case SecurityLogOperation::remove: return "remove";
    case SecurityLogOperation::reload: return "reload";
    }
    return "unknown";
}

const char* failure_name(SecurityLogFailure failure) noexcept {
    switch (failure) {
    case SecurityLogFailure::invalid_rule: return "invalid_rule";
    case SecurityLogFailure::rule_limit: return "rule_limit";
    case SecurityLogFailure::invalid_id: return "invalid_id";
    case SecurityLogFailure::id_out_of_range: return "id_out_of_range";
    case SecurityLogFailure::not_found: return "not_found";
    case SecurityLogFailure::id_exhausted: return "id_exhausted";
    case SecurityLogFailure::engine_update_failed: return "engine_update_failed";
    case SecurityLogFailure::persistence_failed: return "persistence_failed";
    case SecurityLogFailure::invalid_rule_file: return "invalid_rule_file";
    }
    return "unknown";
}

std::string source_address_text(const Ipv4Address& address) {
    return std::to_string(address[0]) + "." + std::to_string(address[1]) + "." +
           std::to_string(address[2]) + "." + std::to_string(address[3]);
}

} // namespace

SecurityLogFailure security_log_failure(RuleStoreErrorCode code) noexcept {
    switch (code) {
    case RuleStoreErrorCode::invalid_rule: return SecurityLogFailure::invalid_rule;
    case RuleStoreErrorCode::rule_limit: return SecurityLogFailure::rule_limit;
    case RuleStoreErrorCode::invalid_id: return SecurityLogFailure::invalid_id;
    case RuleStoreErrorCode::id_out_of_range: return SecurityLogFailure::id_out_of_range;
    case RuleStoreErrorCode::not_found: return SecurityLogFailure::not_found;
    case RuleStoreErrorCode::id_exhausted: return SecurityLogFailure::id_exhausted;
    case RuleStoreErrorCode::engine_update_failed:
        return SecurityLogFailure::engine_update_failed;
    case RuleStoreErrorCode::persistence_failed:
        return SecurityLogFailure::persistence_failed;
    }
    return SecurityLogFailure::invalid_rule;
}

SecurityLog::SecurityLog(std::size_t capacity) : capacity_(capacity) {
    if (capacity == 0 || capacity > max_security_log_records)
        throw std::invalid_argument("security log capacity must be 1-4096");
    records_.reserve(capacity);
}

void SecurityLog::append(SecurityLogRecord record) {
    if (records_.size() < capacity_) {
        records_.push_back(std::move(record));
        ++size_;
        return;
    }
    records_[next_] = std::move(record);
    next_ = (next_ + 1) % capacity_;
    ++dropped_;
}

void SecurityLog::record_started(std::uint64_t timestamp_ms, std::size_t rule_count,
                                 RuleAction default_action, bool persistence_enabled) {
    SecurityLogRecord record;
    record.timestamp_ms = timestamp_ms;
    record.event = SecurityLogEvent::daemon_started;
    record.rule_count = rule_count;
    record.default_action = default_action;
    record.persistence_enabled = persistence_enabled;
    append(std::move(record));
}

void SecurityLog::record_rule_added(std::uint64_t timestamp_ms, std::uint64_t rule_id) {
    SecurityLogRecord record;
    record.timestamp_ms = timestamp_ms;
    record.event = SecurityLogEvent::rule_added;
    record.rule_id = rule_id;
    append(std::move(record));
}

void SecurityLog::record_rule_removed(std::uint64_t timestamp_ms, std::uint64_t rule_id) {
    SecurityLogRecord record;
    record.timestamp_ms = timestamp_ms;
    record.event = SecurityLogEvent::rule_removed;
    record.rule_id = rule_id;
    append(std::move(record));
}

void SecurityLog::record_rules_reloaded(std::uint64_t timestamp_ms, std::size_t rule_count,
                                        RuleAction default_action) {
    SecurityLogRecord record;
    record.timestamp_ms = timestamp_ms;
    record.event = SecurityLogEvent::rules_reloaded;
    record.rule_count = rule_count;
    record.default_action = default_action;
    append(std::move(record));
}

void SecurityLog::record_rule_change_failed(std::uint64_t timestamp_ms,
                                            SecurityLogOperation operation,
                                            SecurityLogFailure failure) {
    SecurityLogRecord record;
    record.timestamp_ms = timestamp_ms;
    record.event = SecurityLogEvent::rule_change_failed;
    record.operation = operation;
    record.failure = failure;
    append(std::move(record));
}

void SecurityLog::record_alert(const Alert& alert) {
    SecurityLogRecord record;
    record.timestamp_ms = alert.timestamp_ms;
    record.event = SecurityLogEvent::alert;
    record.alert = alert;
    append(std::move(record));
}

const SecurityLogRecord& SecurityLog::at(std::size_t index) const {
    if (index >= size_) throw std::out_of_range("security log index out of range");
    return records_[(next_ + index) % capacity_];
}

std::string serialize_security_log_record(const SecurityLogRecord& record) {
    std::string line;
    line.reserve(160);
    line += "{\"timestamp_ms\":";
    line += std::to_string(record.timestamp_ms);
    line += ",\"event\":\"";
    line += event_name(record.event);
    line += '"';

    switch (record.event) {
    case SecurityLogEvent::daemon_started:
        line += ",\"rules\":";
        line += std::to_string(record.rule_count.value_or(0));
        line += ",\"default\":\"";
        line += action_name(record.default_action.value_or(RuleAction::drop));
        line += "\",\"persistence\":";
        line += record.persistence_enabled.value_or(false) ? "true" : "false";
        break;
    case SecurityLogEvent::rule_added:
    case SecurityLogEvent::rule_removed:
        line += ",\"rule_id\":";
        line += std::to_string(record.rule_id.value_or(0));
        break;
    case SecurityLogEvent::rules_reloaded:
        line += ",\"rules\":";
        line += std::to_string(record.rule_count.value_or(0));
        line += ",\"default\":\"";
        line += action_name(record.default_action.value_or(RuleAction::drop));
        line += '"';
        break;
    case SecurityLogEvent::rule_change_failed:
        line += ",\"operation\":\"";
        line += operation_name(record.operation.value_or(SecurityLogOperation::add));
        line += "\",\"reason\":\"";
        line += failure_name(record.failure.value_or(SecurityLogFailure::invalid_rule));
        line += '"';
        break;
    case SecurityLogEvent::alert: {
        const Alert alert = record.alert.value_or(Alert{});
        line += ",\"kind\":\"";
        line += alert_kind_name(alert.kind);
        line += "\",\"source\":\"";
        line += source_address_text(alert.source_address);
        line += "\",\"observed\":";
        line += std::to_string(alert.observed);
        line += ",\"threshold\":";
        line += std::to_string(alert.threshold);
        line += ",\"window_ms\":";
        line += std::to_string(alert.window_ms);
        break;
    }
    }
    line += '}';
    return line;
}

std::string format_security_log_listing(const SecurityLog& log, std::size_t max_bytes) {
    std::string listing = "records=" + std::to_string(log.size()) +
                          " dropped=" + std::to_string(log.dropped());
    if (listing.size() > max_bytes) {
        listing.resize(max_bytes);
        return listing;
    }

    constexpr std::size_t truncation_marker_reserve = 48;
    std::size_t shown = 0;
    for (; shown < log.size(); ++shown) {
        std::string line = "\n" + serialize_security_log_record(log.at(shown));
        const bool is_last = shown + 1 == log.size();
        const std::size_t reserve = is_last ? 0 : truncation_marker_reserve;
        if (line.size() + reserve > max_bytes - listing.size()) break;
        listing += line;
    }
    if (shown < log.size()) {
        const std::string marker = "\n... truncated: " +
                                   std::to_string(log.size() - shown) + " more records";
        if (marker.size() <= max_bytes - listing.size()) listing += marker;
    }
    return listing;
}

} // namespace sentinel
