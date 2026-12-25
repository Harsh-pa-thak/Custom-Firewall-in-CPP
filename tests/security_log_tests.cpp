#include "control_protocol.hpp"
#include "security_log.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

using namespace sentinel;

void record_format_tests() {
    SecurityLog log(16);
    log.record_started(0, 2, RuleAction::allow, true);
    log.record_rule_added(1, 42);
    log.record_rule_removed(2, 7);
    log.record_rules_reloaded(3, 4, RuleAction::drop);
    log.record_rule_change_failed(4, SecurityLogOperation::reload,
                                  SecurityLogFailure::invalid_rule_file);
    Alert alert{};
    alert.timestamp_ms = 100;
    alert.kind = AlertKind::suspicious_syn;
    alert.source_address = {192, 168, 1, 9};
    alert.observed = 5;
    alert.threshold = 3;
    alert.window_ms = 2000;
    log.record_alert(alert);

    check(log.size() == 6 && log.dropped() == 0,
          "six structured records retained");
    check(serialize_security_log_record(log.at(0)) ==
              "{\"timestamp_ms\":0,\"event\":\"daemon_started\",\"rules\":2,"
              "\"default\":\"allow\",\"persistence\":true}",
          "daemon_started serializes deterministic JSON");
    check(serialize_security_log_record(log.at(1)) ==
              "{\"timestamp_ms\":1,\"event\":\"rule_added\",\"rule_id\":42}",
          "rule_added serializes deterministic JSON");
    check(serialize_security_log_record(log.at(2)) ==
              "{\"timestamp_ms\":2,\"event\":\"rule_removed\",\"rule_id\":7}",
          "rule_removed serializes deterministic JSON");
    check(serialize_security_log_record(log.at(3)) ==
              "{\"timestamp_ms\":3,\"event\":\"rules_reloaded\",\"rules\":4,"
              "\"default\":\"drop\"}",
          "rules_reloaded serializes deterministic JSON");
    check(serialize_security_log_record(log.at(4)) ==
              "{\"timestamp_ms\":4,\"event\":\"rule_change_failed\","
              "\"operation\":\"reload\",\"reason\":\"invalid_rule_file\"}",
          "rule_change_failed serializes deterministic JSON");
    check(serialize_security_log_record(log.at(5)) ==
              "{\"timestamp_ms\":100,\"event\":\"alert\",\"kind\":\"suspicious_syn\","
              "\"source\":\"192.168.1.9\",\"observed\":5,\"threshold\":3,"
              "\"window_ms\":2000}",
          "alert serializes deterministic JSON");
    check(log.at(5).timestamp_ms == alert.timestamp_ms &&
              log.at(5).alert == alert,
          "alert record retains timestamp and full alert fields");

    Alert maximum{};
    maximum.timestamp_ms = std::numeric_limits<std::uint64_t>::max();
    maximum.kind = AlertKind::connection_rate;
    maximum.source_address = {255, 255, 255, 255};
    maximum.observed = std::numeric_limits<std::uint32_t>::max();
    maximum.threshold = std::numeric_limits<std::uint32_t>::max();
    maximum.window_ms = std::numeric_limits<std::uint32_t>::max();
    const auto serialized = serialize_security_log_record(
        SecurityLogRecord{maximum.timestamp_ms, SecurityLogEvent::alert,
                          std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                          std::nullopt, std::nullopt, maximum});
    check(serialized.size() <= max_security_log_record_bytes,
          "maximum-field alert record stays within record byte limit");
}

void failure_mapping_tests() {
    check(security_log_failure(RuleStoreErrorCode::invalid_rule) ==
              SecurityLogFailure::invalid_rule,
          "invalid_rule failure maps");
    check(security_log_failure(RuleStoreErrorCode::rule_limit) ==
              SecurityLogFailure::rule_limit,
          "rule_limit failure maps");
    check(security_log_failure(RuleStoreErrorCode::invalid_id) ==
              SecurityLogFailure::invalid_id,
          "invalid_id failure maps");
    check(security_log_failure(RuleStoreErrorCode::id_out_of_range) ==
              SecurityLogFailure::id_out_of_range,
          "id_out_of_range failure maps");
    check(security_log_failure(RuleStoreErrorCode::not_found) ==
              SecurityLogFailure::not_found,
          "not_found failure maps");
    check(security_log_failure(RuleStoreErrorCode::id_exhausted) ==
              SecurityLogFailure::id_exhausted,
          "id_exhausted failure maps");
    check(security_log_failure(RuleStoreErrorCode::engine_update_failed) ==
              SecurityLogFailure::engine_update_failed,
          "engine_update_failed failure maps");
    check(security_log_failure(RuleStoreErrorCode::persistence_failed) ==
              SecurityLogFailure::persistence_failed,
          "persistence_failed failure maps");

    SecurityLog log(4);
    log.record_rule_change_failed(10, SecurityLogOperation::add,
                                  SecurityLogFailure::persistence_failed);
    const auto text = serialize_security_log_record(log.at(0));
    check(text.find("\"operation\":\"add\"") != std::string::npos &&
              text.find("\"reason\":\"persistence_failed\"") != std::string::npos,
          "failure operation and mapped reason are serialized");
}

void ring_tests() {
    const auto expect_invalid = [](std::size_t capacity, std::string_view label) {
        try {
            SecurityLog rejected(capacity);
            check(false, label);
        } catch (const std::invalid_argument&) {
        }
    };
    expect_invalid(0, "zero security log capacity rejected");
    expect_invalid(max_security_log_records + 1,
                   "security log capacity above 4096 rejected");

    SecurityLog log(3);
    for (std::uint64_t id = 1; id <= 5; ++id)
        log.record_rule_added(id * 10, id);
    check(log.size() == 3 && log.capacity() == 3 && log.dropped() == 2,
          "ring overwrites oldest and counts dropped records");
    check(log.at(0).rule_id == 3 && log.at(0).timestamp_ms == 30 &&
              log.at(1).rule_id == 4 && log.at(2).rule_id == 5,
          "ring exposes retained records in chronological order");
    try {
        static_cast<void>(log.at(3));
        check(false, "out-of-range record access rejected");
    } catch (const std::out_of_range&) {
    }

    const auto listing = format_security_log_listing(log, 4096);
    const std::string expected =
        "records=3 dropped=2\n"
        "{\"timestamp_ms\":30,\"event\":\"rule_added\",\"rule_id\":3}\n"
        "{\"timestamp_ms\":40,\"event\":\"rule_added\",\"rule_id\":4}\n"
        "{\"timestamp_ms\":50,\"event\":\"rule_added\",\"rule_id\":5}";
    check(listing == expected,
          "listing reports counts and retained JSON lines oldest first");

    SecurityLog maximum(max_security_log_records);
    maximum.record_rule_added(1, 1);
    check(maximum.capacity() == max_security_log_records && maximum.size() == 1,
          "maximum security log capacity accepted");
}

void listing_bounds_tests() {
    SecurityLog log(4);
    log.record_rule_added(10, 1);
    log.record_rule_removed(20, 2);
    log.record_rules_reloaded(30, 4, RuleAction::allow);

    const auto complete = format_security_log_listing(log, 4096);
    check(complete.starts_with("records=3 dropped=0\n") &&
              complete.find("rule_added") != std::string::npos &&
              complete.find("rule_removed") != std::string::npos &&
              complete.find("rules_reloaded") != std::string::npos,
          "full listing includes header and all records");

    const auto clipped = format_security_log_listing(log, complete.size() - 1);
    check(clipped.size() <= complete.size() - 1 &&
              clipped.find("... truncated:") != std::string::npos &&
              clipped.ends_with("more records"),
          "listing omits whole records and marks truncation");

    check(format_security_log_listing(log, 0).empty(),
          "zero-byte listing bound returns empty");
    const auto prefix = format_security_log_listing(log, 5);
    check(prefix == "recor", "tiny listing bound truncates header only");

    SecurityLog large(max_security_log_records);
    for (std::uint64_t id = 1; id <= max_security_log_records; ++id)
        large.record_rule_added(id, id);
    const auto bounded =
        format_security_log_listing(large, max_control_response_message_bytes);
    check(bounded.size() <= max_control_response_message_bytes &&
              bounded.starts_with("records=4096 dropped=0\n") &&
              bounded.find("... truncated:") != std::string::npos,
          "maximum log listing obeys protocol response bound with marker");
}

} // namespace

int main() {
    record_format_tests();
    failure_mapping_tests();
    ring_tests();
    listing_bounds_tests();
    if (failures != 0) {
        std::cerr << failures << " security log checks failed\n";
        return 1;
    }
    std::cout << "Security log tests passed\n";
    return 0;
}
