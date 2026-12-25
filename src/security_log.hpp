#pragma once

#include "rule.hpp"
#include "rule_store.hpp"
#include "security_event.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sentinel {

inline constexpr std::size_t max_security_log_records = 4096;
inline constexpr std::size_t default_security_log_records = 256;
inline constexpr std::size_t max_security_log_record_bytes = 512;

enum class SecurityLogEvent {
    daemon_started,
    rule_added,
    rule_removed,
    rules_reloaded,
    rule_change_failed,
    alert,
};

enum class SecurityLogOperation {
    add,
    remove,
    reload,
};

enum class SecurityLogFailure {
    invalid_rule,
    rule_limit,
    invalid_id,
    id_out_of_range,
    not_found,
    id_exhausted,
    engine_update_failed,
    persistence_failed,
    invalid_rule_file,
};

SecurityLogFailure security_log_failure(RuleStoreErrorCode code) noexcept;

struct SecurityLogRecord {
    std::uint64_t timestamp_ms{};
    SecurityLogEvent event{SecurityLogEvent::daemon_started};
    std::optional<std::size_t> rule_count;
    std::optional<RuleAction> default_action;
    std::optional<bool> persistence_enabled;
    std::optional<std::uint64_t> rule_id;
    std::optional<SecurityLogOperation> operation;
    std::optional<SecurityLogFailure> failure;
    std::optional<Alert> alert;
};

// Bounded in-memory ring: newest records survive and overwritten records count
// as dropped. Not thread-safe; callers serialize access.
class SecurityLog {
public:
    explicit SecurityLog(std::size_t capacity = default_security_log_records);

    void record_started(std::uint64_t timestamp_ms, std::size_t rule_count,
                        RuleAction default_action, bool persistence_enabled);
    void record_rule_added(std::uint64_t timestamp_ms, std::uint64_t rule_id);
    void record_rule_removed(std::uint64_t timestamp_ms, std::uint64_t rule_id);
    void record_rules_reloaded(std::uint64_t timestamp_ms, std::size_t rule_count,
                               RuleAction default_action);
    void record_rule_change_failed(std::uint64_t timestamp_ms,
                                   SecurityLogOperation operation,
                                   SecurityLogFailure failure);
    void record_alert(const Alert& alert);

    std::size_t size() const noexcept { return size_; }
    std::size_t capacity() const noexcept { return capacity_; }
    std::uint64_t dropped() const noexcept { return dropped_; }
    // Zero is the oldest retained record.
    const SecurityLogRecord& at(std::size_t index) const;

private:
    void append(SecurityLogRecord record);

    std::size_t capacity_;
    std::size_t size_{};
    std::size_t next_{};
    std::uint64_t dropped_{};
    std::vector<SecurityLogRecord> records_;
};

std::string serialize_security_log_record(const SecurityLogRecord& record);
std::string format_security_log_listing(const SecurityLog& log, std::size_t max_bytes);

} // namespace sentinel
