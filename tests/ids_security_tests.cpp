#include "connection_rate_detector.hpp"
#include "detection_pipeline.hpp"
#include "port_scan_detector.hpp"
#include "security_log.hpp"
#include "stateful_firewall.hpp"
#include "suspicious_syn_detector.hpp"
#include "temporary_block_table.hpp"
#include "traffic_counter.hpp"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

void check_value(bool condition, std::string_view message, std::uint64_t value) {
    if (!condition) {
        std::cerr << "FAIL: " << message << " [value=" << value << "]\n";
        ++failures;
    }
}

template <typename Function>
bool throws_invalid_argument(Function&& function) {
    try {
        function();
    } catch (const std::invalid_argument&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

using namespace sentinel;

constexpr std::uint8_t syn_flags = 0x02;
constexpr std::uint8_t ack_flags = 0x10;
const std::uint64_t max_time = std::numeric_limits<std::uint64_t>::max();

SecurityEvent make_event(std::uint8_t source_last, std::uint16_t destination_port,
                         std::uint64_t timestamp, std::uint8_t protocol = 6,
                         std::optional<std::uint8_t> flags = syn_flags,
                         bool new_flow = true, bool with_flow = true,
                         std::optional<FlowDirection> direction = FlowDirection::original,
                         std::uint16_t source_port = 50000) {
    SecurityEvent event{};
    event.timestamp_ms = timestamp;
    event.action = RuleAction::allow;
    event.reason = StateReason::rule_allow;
    event.new_flow = new_flow;
    if (with_flow) {
        event.flow = FlowKey{{10, 0, 0, source_last}, {10, 0, 1, 1}, source_port,
                             destination_port, protocol};
        event.direction = direction;
    }
    event.tcp_flags = flags;
    return event;
}

ParsedIpv4Packet tcp_packet(std::uint8_t source_last, std::uint16_t source_port,
                            std::uint16_t destination_port, std::uint8_t flags,
                            std::uint32_t sequence) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = Ipv4Address{10, 0, 0, source_last};
    packet.ipv4.header.destination_address = Ipv4Address{10, 0, 0, 20};
    packet.ipv4.header.protocol = 6;
    packet.tcp.emplace();
    packet.tcp->source_port = source_port;
    packet.tcp->destination_port = destination_port;
    packet.tcp->flags = flags;
    packet.tcp->sequence_number = sequence;
    return packet;
}

ParsedIpv4Packet udp_packet(std::uint8_t source_last, std::uint16_t source_port,
                            std::uint16_t destination_port) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = Ipv4Address{10, 0, 0, source_last};
    packet.ipv4.header.destination_address = Ipv4Address{10, 0, 0, 20};
    packet.ipv4.header.protocol = 17;
    packet.udp.emplace();
    packet.udp->source_port = source_port;
    packet.udp->destination_port = destination_port;
    return packet;
}

DetectionConfig quick_config(std::uint32_t threshold, std::size_t sources,
                             std::uint32_t window_ms) {
    DetectionConfig config;
    config.port_scan.max_sources = sources;
    config.port_scan.window_ms = window_ms;
    config.port_scan.port_threshold = threshold;
    config.suspicious_syn.max_sources = sources;
    config.suspicious_syn.window_ms = window_ms;
    config.suspicious_syn.buckets = 10;
    config.suspicious_syn.syn_threshold = threshold;
    config.connection_rate.max_sources = sources;
    config.connection_rate.window_ms = window_ms;
    config.connection_rate.buckets = 10;
    config.connection_rate.connection_threshold = threshold;
    return config;
}

void configuration_validation_and_names() {
    const auto port_defaults = validate_port_scan_config(PortScanConfig{});
    check(port_defaults.max_sources == 4096 && port_defaults.window_ms == 10000 &&
              port_defaults.port_threshold == 15,
          "port-scan defaults remain validated 4096 sources, 10 s and 15 ports");
    PortScanConfig port;
    port.max_sources = 0;
    port.window_ms = 1;
    port.port_threshold = 2;
    const auto port_min = validate_port_scan_config(port);
    check(port_min.max_sources == 0 && port_min.window_ms == 1 &&
              port_min.port_threshold == 2,
          "port-scan lower boundaries are accepted unchanged");
    port.max_sources = PortScanDetector::max_sources_limit;
    port.window_ms = std::numeric_limits<std::uint32_t>::max();
    port.port_threshold = PortScanDetector::max_port_threshold;
    const auto port_max = validate_port_scan_config(port);
    check(port_max.max_sources == PortScanDetector::max_sources_limit &&
              port_max.window_ms == std::numeric_limits<std::uint32_t>::max() &&
              port_max.port_threshold == PortScanDetector::max_port_threshold,
          "port-scan upper boundaries are accepted unchanged");
    check(throws_invalid_argument([] {
              PortScanConfig candidate;
              candidate.max_sources = PortScanDetector::max_sources_limit + 1;
              (void)validate_port_scan_config(candidate);
          }),
          "port-scan source limit above hard cap is rejected");
    for (const auto threshold : {std::uint32_t{0}, std::uint32_t{1},
                                 PortScanDetector::max_port_threshold + 1}) {
        check(throws_invalid_argument([threshold] {
                  PortScanConfig candidate;
                  candidate.port_threshold = threshold;
                  (void)validate_port_scan_config(candidate);
              }),
              "invalid port-scan threshold is rejected");
    }
    check(throws_invalid_argument([] {
              PortScanConfig candidate;
              candidate.window_ms = 0;
              (void)validate_port_scan_config(candidate);
          }),
          "zero port-scan window is rejected");

    SuspiciousSynConfig syn;
    syn.max_sources = SuspiciousSynDetector::max_sources_limit;
    syn.window_ms = 6400;
    syn.buckets = TrafficCounterTable::max_buckets;
    syn.syn_threshold = 2;
    const auto syn_high = validate_suspicious_syn_config(syn);
    check(syn_high.max_sources == SuspiciousSynDetector::max_sources_limit &&
              syn_high.window_ms == 6400 && syn_high.buckets == 64 &&
              syn_high.syn_threshold == 2,
          "suspicious-SYN maximum capacities and minimum threshold are accepted");
    syn.max_sources = 0;
    syn.window_ms = 1;
    syn.buckets = 1;
    syn.syn_threshold = SuspiciousSynDetector::max_syn_threshold;
    const auto syn_low = validate_suspicious_syn_config(syn);
    check(syn_low.max_sources == 0 && syn_low.window_ms == 1 && syn_low.buckets == 1 &&
              syn_low.syn_threshold == SuspiciousSynDetector::max_syn_threshold,
          "suspicious-SYN zero capacity and maximum threshold are accepted");
    auto invalid_syn = [](SuspiciousSynConfig candidate) {
        return throws_invalid_argument([candidate] {
            (void)validate_suspicious_syn_config(candidate);
        });
    };
    auto syn_config = [] { return SuspiciousSynConfig{}; };
    syn = syn_config();
    syn.max_sources = SuspiciousSynDetector::max_sources_limit + 1;
    check(invalid_syn(syn), "suspicious-SYN source limit above hard cap is rejected");
    syn = syn_config();
    syn.window_ms = 0;
    check(invalid_syn(syn), "zero suspicious-SYN window is rejected");
    syn = syn_config();
    syn.buckets = 0;
    check(invalid_syn(syn), "zero suspicious-SYN buckets are rejected");
    syn = syn_config();
    syn.buckets = TrafficCounterTable::max_buckets + 1;
    check(invalid_syn(syn), "suspicious-SYN buckets above hard cap are rejected");
    syn = syn_config();
    syn.window_ms = 10001;
    syn.buckets = 10;
    check(invalid_syn(syn), "non-divisible suspicious-SYN window is rejected");
    for (const auto threshold : {std::uint32_t{0}, std::uint32_t{1},
                                 SuspiciousSynDetector::max_syn_threshold + 1}) {
        syn = syn_config();
        syn.syn_threshold = threshold;
        check(invalid_syn(syn), "invalid suspicious-SYN threshold is rejected");
    }

    ConnectionRateConfig rate;
    rate.max_sources = ConnectionRateDetector::max_sources_limit;
    rate.window_ms = 6400;
    rate.buckets = TrafficCounterTable::max_buckets;
    rate.connection_threshold = 2;
    const auto rate_high = validate_connection_rate_config(rate);
    check(rate_high.max_sources == ConnectionRateDetector::max_sources_limit &&
              rate_high.window_ms == 6400 && rate_high.buckets == 64 &&
              rate_high.connection_threshold == 2,
          "connection-rate maximum capacities and minimum threshold are accepted");
    rate.max_sources = 0;
    rate.window_ms = 1;
    rate.buckets = 1;
    rate.connection_threshold = ConnectionRateDetector::max_connection_threshold;
    const auto rate_low = validate_connection_rate_config(rate);
    check(rate_low.max_sources == 0 && rate_low.window_ms == 1 && rate_low.buckets == 1 &&
              rate_low.connection_threshold ==
                  ConnectionRateDetector::max_connection_threshold,
          "connection-rate zero capacity and maximum threshold are accepted");
    auto invalid_rate = [](ConnectionRateConfig candidate) {
        return throws_invalid_argument([candidate] {
            (void)validate_connection_rate_config(candidate);
        });
    };
    auto rate_config = [] { return ConnectionRateConfig{}; };
    rate = rate_config();
    rate.max_sources = ConnectionRateDetector::max_sources_limit + 1;
    check(invalid_rate(rate), "connection-rate source limit above hard cap is rejected");
    rate = rate_config();
    rate.window_ms = 0;
    check(invalid_rate(rate), "zero connection-rate window is rejected");
    rate = rate_config();
    rate.buckets = 0;
    check(invalid_rate(rate), "zero connection-rate buckets are rejected");
    rate = rate_config();
    rate.buckets = TrafficCounterTable::max_buckets + 1;
    check(invalid_rate(rate), "connection-rate buckets above hard cap are rejected");
    rate = rate_config();
    rate.window_ms = 10001;
    rate.buckets = 10;
    check(invalid_rate(rate), "non-divisible connection-rate window is rejected");
    for (const auto threshold : {std::uint32_t{0}, std::uint32_t{1},
                                 ConnectionRateDetector::max_connection_threshold + 1}) {
        rate = rate_config();
        rate.connection_threshold = threshold;
        check(invalid_rate(rate), "invalid connection-rate threshold is rejected");
    }

    DetectionConfig combined;
    combined.port_scan.port_threshold = 20;
    combined.suspicious_syn.syn_threshold = 50;
    combined.connection_rate.connection_threshold = 70;
    const auto validated = validate_detection_config(combined);
    check(validated.port_scan.port_threshold == 20 &&
              validated.suspicious_syn.syn_threshold == 50 &&
              validated.connection_rate.connection_threshold == 70,
          "aggregate validation preserves valid component configurations");
    auto validation_message = [](DetectionConfig candidate) {
        try {
            (void)validate_detection_config(candidate);
        } catch (const std::invalid_argument& error) {
            return std::string(error.what());
        }
        return std::string{};
    };
    DetectionConfig invalid_all;
    invalid_all.port_scan.port_threshold = 1;
    invalid_all.suspicious_syn.syn_threshold = 1;
    invalid_all.connection_rate.connection_threshold = 1;
    check(validation_message(invalid_all).find("port scan") != std::string::npos,
          "aggregate validation reports the first invalid component (port scan)");
    invalid_all.port_scan.port_threshold = 15;
    check(validation_message(invalid_all).find("suspicious SYN") != std::string::npos,
          "aggregate validation reports suspicious SYN second");
    invalid_all.suspicious_syn.syn_threshold = 100;
    check(validation_message(invalid_all).find("connection rate") != std::string::npos,
          "aggregate validation reports connection rate last");

    check(std::string_view(alert_kind_name(AlertKind::port_scan)) == "port_scan" &&
              std::string_view(alert_kind_name(AlertKind::suspicious_syn)) ==
                  "suspicious_syn" &&
              std::string_view(alert_kind_name(AlertKind::connection_rate)) ==
                  "connection_rate",
          "alert kinds have stable names");
    check(std::string_view(block_result_name(BlockResult::blocked)) == "blocked" &&
              std::string_view(block_result_name(BlockResult::disabled)) == "disabled" &&
              std::string_view(block_result_name(BlockResult::allowlisted)) == "allowlisted" &&
              std::string_view(block_result_name(BlockResult::full)) == "full" &&
              std::string_view(block_result_name(BlockResult::clock_regression)) ==
                  "clock_regression",
          "block results have stable names");
}

void counter_boundaries_and_error_order() {
    CounterConfig config;
    config.max_entries = 1;
    config.window_ms = 1000;
    config.buckets = 10;
    TrafficCounterTable table(config);
    const Ipv4Address source{10, 0, 0, 1};
    const auto start = max_time - 5000;
    check(table.record(source, start) == CounterResult::counted,
          "counter records a timestamp near maximum");
    check(table.count(source, start) == 1 &&
              table.count(source, max_time) == 0 &&
              table.count(source, start) == 1,
          "future count lookup returns zero without mutating the recorded bucket");
    check(table.expire(max_time) == 1 && table.size() == 0,
          "near-maximum expiry reclaims an aged entry without overflow");
    check(table.record(source, max_time) == CounterResult::counted &&
              table.record(source, max_time) == CounterResult::counted &&
              table.count(source, max_time) == 2,
          "records at uint64 maximum accumulate without overflow");
    check(throws_invalid_argument([&] {
              (void)table.expire(max_time - 1);
          }) &&
              table.count(source, max_time) == 2,
          "backward expiry near maximum throws and preserves counts");
    check(table.record(source, max_time - 1) == CounterResult::clock_regression &&
              table.count(source, max_time) == 2,
          "backward record near maximum is rejected without changing counts");

    CounterConfig wide;
    wide.max_entries = 1;
    wide.window_ms = max_time;
    wide.buckets = 1;
    TrafficCounterTable huge(wide);
    check(huge.bucket_ms() == max_time, "maximum window is accepted as one bucket");
    check(huge.record(source, 0) == CounterResult::counted &&
              huge.count(source, max_time - 1) == 1 &&
              huge.count(source, max_time) == 0,
          "single maximum-width bucket rotates only at maximum time");
    check(huge.expire(max_time) == 1 && huge.size() == 0,
          "maximum-width bucket expires at maximum timestamp");

    CounterConfig zero;
    zero.max_entries = 0;
    TrafficCounterTable none(zero);
    check(none.expire(50) == 0 && none.size() == 0,
          "zero-capacity expiry succeeds without entries");
    check(none.record(source, 49) == CounterResult::clock_regression,
          "zero-capacity table checks clock regression before capacity");
    check(none.record(source, 50) == CounterResult::full &&
              none.size() == 0 && none.count(source, 50) == 0,
          "zero-capacity table refuses records at the current clock");
}

void port_scan_protocol_direction_matrix() {
    auto observe = [](std::uint8_t protocol, std::optional<FlowDirection> direction,
                      bool with_flow) {
        AlertLog log(2);
        PortScanConfig config;
        config.max_sources = 1;
        config.window_ms = 1000;
        config.port_threshold = 2;
        PortScanDetector detector(config, log);
        detector.on_security_event(
            make_event(1, 80, 0, protocol, syn_flags, true, with_flow, direction));
        detector.on_security_event(
            make_event(1, 443, 1, protocol, syn_flags, true, with_flow, direction));
        return std::pair{log.size(), detector.size()};
    };
    for (std::uint32_t value = 0; value < 256; ++value) {
        const auto protocol = static_cast<std::uint8_t>(value);
        const std::size_t expected = (protocol == 6 || protocol == 17) ? 1 : 0;
        const auto original = observe(protocol, FlowDirection::original, true);
        const auto no_direction = observe(protocol, std::nullopt, true);
        const auto reverse = observe(protocol, FlowDirection::reverse, true);
        const auto flowless = observe(protocol, std::nullopt, false);
        check_value(original.first == expected && original.second == expected,
                    "port scan counts original-direction TCP/UDP protocol events", value);
        check_value(no_direction.first == expected && no_direction.second == expected,
                    "port scan counts events without direction metadata", value);
        check_value(reverse.first == 0 && reverse.second == 0,
                    "port scan ignores reverse-direction events", value);
        check_value(flowless.first == 0 && flowless.second == 0,
                    "port scan ignores flowless events", value);
    }
}

void port_scan_boundaries_and_errors() {
    AlertLog boundary_log(4);
    PortScanConfig boundary_config;
    boundary_config.max_sources = 2;
    boundary_config.window_ms = 1000;
    boundary_config.port_threshold = 3;
    PortScanDetector boundary(boundary_config, boundary_log);
    boundary.on_security_event(make_event(1, 80, 0));
    boundary.on_security_event(make_event(1, 443, 999));
    check(boundary_log.size() == 0 && boundary.size() == 1,
          "port scan tracks sub-threshold distinct ports");
    boundary.on_security_event(make_event(1, 80, 1000));
    check(boundary_log.size() == 0 && boundary.size() == 1,
          "expired port re-observed at exact boundary becomes a fresh distinct port");
    boundary.on_security_event(make_event(1, 22, 1000));
    check(boundary_log.size() == 1 && boundary_log.alerts()[0].source_address ==
              Ipv4Address{10, 0, 0, 1} &&
              boundary_log.alerts()[0].timestamp_ms == 1000 &&
              boundary_log.alerts()[0].observed == 3 &&
              boundary_log.alerts()[0].threshold == 3 &&
              boundary_log.alerts()[0].window_ms == 1000,
          "boundary re-observation completes port-scan fan-out with exact fields");

    AlertLog episode_log(4);
    PortScanDetector episode(boundary_config, episode_log);
    episode.on_security_event(make_event(1, 80, 0));
    episode.on_security_event(make_event(1, 443, 0));
    episode.on_security_event(make_event(1, 22, 0));
    check(episode_log.size() == 1, "initial port-scan episode alerts once");
    episode.on_security_event(make_event(1, 80, 900));
    episode.on_security_event(make_event(1, 81, 1000));
    episode.on_security_event(make_event(1, 82, 1000));
    check(episode_log.size() == 1 && episode.size() == 1,
          "partial port expiry does not reset an active alerted episode");
    check(episode.expire(1900) == 0 && episode.size() == 1,
          "entry survives while refreshed replacement port remains active");
    check(episode.expire(2000) == 1 && episode.size() == 0,
          "entry and episode end only when all tracked ports expire");
    episode.on_security_event(make_event(1, 83, 2001));
    episode.on_security_event(make_event(1, 84, 2002));
    episode.on_security_event(make_event(1, 85, 2003));
    check(episode_log.size() == 2 && episode_log.alerts()[1].timestamp_ms == 2003 &&
              episode_log.alerts()[1].observed == 3,
          "fresh port-scan episode alerts after entry reclamation");

    AlertLog tiny_log(1);
    PortScanConfig tiny_config;
    tiny_config.max_sources = 2;
    tiny_config.window_ms = 1000;
    tiny_config.port_threshold = 2;
    PortScanDetector tiny(tiny_config, tiny_log);
    tiny.on_security_event(make_event(1, 80, 0));
    tiny.on_security_event(make_event(1, 443, 1));
    check(tiny_log.size() == 1 && tiny_log.dropped() == 0,
          "first port-scan alert fits bounded log");
    tiny.on_security_event(make_event(2, 80, 2));
    tiny.on_security_event(make_event(2, 443, 3));
    tiny.on_security_event(make_event(2, 22, 4));
    check(tiny_log.size() == 1 && tiny_log.dropped() == 1 &&
              tiny.alert_log_failures() == 1 && tiny.size() == 2,
          "rejected port-scan alert is counted once without resetting episode");
    check(tiny.expire(1004) == 2 && tiny.size() == 0,
          "explicit expiry reclaims both full-table port-scan entries");
    tiny.on_security_event(make_event(3, 80, 1005));
    tiny.on_security_event(make_event(3, 443, 1006));
    check(tiny_log.size() == 1 && tiny_log.dropped() == 2 &&
              tiny.alert_log_failures() == 2,
          "full alert log keeps earliest alert and counts later episode rejection");

    AlertLog zero_log(2);
    PortScanConfig zero_config;
    zero_config.max_sources = 0;
    zero_config.window_ms = 1000;
    zero_config.port_threshold = 2;
    PortScanDetector zero(zero_config, zero_log);
    zero.on_security_event(make_event(1, 80, 0));
    zero.on_security_event(make_event(1, 443, 1));
    zero.on_security_event(make_event(1, 22, 2));
    check(zero.size() == 0 && zero.capacity_refusals() == 3 && zero_log.size() == 0,
          "zero port-scan capacity refuses every event and source");

    AlertLog stale_log(2);
    PortScanConfig stale_config;
    stale_config.max_sources = 1;
    stale_config.window_ms = 1000;
    stale_config.port_threshold = 2;
    PortScanDetector stale(stale_config, stale_log);
    stale.on_security_event(make_event(1, 80, 0));
    stale.on_security_event(make_event(2, 80, 2000));
    check(stale.size() == 1 && stale.capacity_refusals() == 1 && stale_log.size() == 0,
          "full port-scan table refuses new source before explicit expiry");
    check(stale.expire(2000) == 1 && stale.size() == 0,
          "expired stale source frees the port-scan slot");
    stale.on_security_event(make_event(2, 80, 2001));
    stale.on_security_event(make_event(2, 443, 2002));
    check(stale_log.size() == 1 && stale.capacity_refusals() == 1 &&
              stale_log.alerts()[0].timestamp_ms == 2002 &&
              stale_log.alerts()[0].source_address == Ipv4Address{10, 0, 0, 2},
          "reclaimed port-scan slot admits and alerts for new source");

    AlertLog near_log(2);
    PortScanDetector near(stale_config, near_log);
    near.on_security_event(make_event(1, 80, max_time - 2000));
    near.on_security_event(make_event(1, 443, max_time - 1999));
    check(near_log.size() == 1 && near_log.alerts()[0].timestamp_ms == max_time - 1999,
          "port-scan fan-out works near uint64 maximum timestamp");
    check(near.expire(max_time) == 1 && near.size() == 0,
          "port-scan expiry near uint64 maximum reclaims entries");
    near.on_security_event(make_event(1, 81, max_time));
    check(near.size() == 1 && near_log.size() == 1,
          "port-scan accepts event at maximum timestamp after expiry");
}

void suspicious_syn_flag_and_protocol_matrix() {
    auto observe = [](std::uint8_t protocol, std::optional<std::uint8_t> flags,
                      std::optional<FlowDirection> direction, bool with_flow) {
        AlertLog log(2);
        SuspiciousSynConfig config;
        config.max_sources = 1;
        config.window_ms = 1000;
        config.buckets = 10;
        config.syn_threshold = 2;
        SuspiciousSynDetector detector(config, log);
        detector.on_security_event(
            make_event(1, 80, 0, protocol, flags, true, with_flow, direction));
        detector.on_security_event(
            make_event(1, 80, 1, protocol, flags, true, with_flow, direction));
        return std::pair{log.size(), detector.size()};
    };
    for (std::uint32_t value = 0; value < 256; ++value) {
        const auto flags = static_cast<std::uint8_t>(value);
        const bool expected = (value & 0x02u) != 0 && (value & 0x10u) == 0;
        const auto outcome = observe(6, flags, FlowDirection::original, true);
        check_value(outcome.first == (expected ? 1 : 0) &&
                        outcome.second == (expected ? 1 : 0),
                    "suspicious SYN counts exactly SYN-without-ACK flag values", value);
    }
    for (std::uint32_t value = 0; value < 256; ++value) {
        const auto protocol = static_cast<std::uint8_t>(value);
        const std::size_t expected = protocol == 6 ? 1 : 0;
        const auto outcome = observe(protocol, syn_flags, FlowDirection::original, true);
        check_value(outcome.first == expected && outcome.second == expected,
                    "suspicious SYN counts only TCP protocol 6 events", value);
    }
    check(observe(6, std::nullopt, FlowDirection::original, true) ==
                  std::pair<std::size_t, std::size_t>{0, 0},
          "suspicious SYN ignores event without TCP flags");
    check(observe(6, syn_flags, FlowDirection::original, false) ==
                  std::pair<std::size_t, std::size_t>{0, 0},
          "suspicious SYN ignores flowless SYN event");
    const std::optional<FlowDirection> directions[] = {
        FlowDirection::original, FlowDirection::reverse, std::nullopt};
    for (const auto direction : directions) {
        const auto outcome = observe(6, syn_flags, direction, true);
        check(outcome.first == 1 && outcome.second == 1,
              "suspicious SYN counts SYN-without-ACK regardless of direction metadata");
    }
}

void suspicious_syn_boundaries_and_errors() {
    AlertLog quantized_log(4);
    SuspiciousSynConfig quantized_config;
    quantized_config.max_sources = 2;
    quantized_config.window_ms = 4000;
    quantized_config.buckets = 4;
    quantized_config.syn_threshold = 2;
    SuspiciousSynDetector quantized(quantized_config, quantized_log);
    quantized.on_security_event(make_event(1, 80, 3998));
    quantized.on_security_event(make_event(1, 80, 3999));
    check(quantized_log.size() == 1 && quantized_log.alerts()[0].timestamp_ms == 3999 &&
              quantized_log.alerts()[0].observed == 2,
          "suspicious SYN alerts at threshold within first bucket episode");
    check(quantized.expire(6999) == 0 && quantized.size() == 1 &&
              quantized.alerted_sources() == 1,
          "suspicious SYN retains entry through final live bucket");
    check(quantized.expire(7000) == 1 && quantized.size() == 0 &&
              quantized.alerted_sources() == 0,
          "bucket quantization expires suspicious SYN 3001 ms after first event");
    quantized.on_security_event(make_event(1, 80, 7000));
    quantized.on_security_event(make_event(1, 80, 7000));
    check(quantized_log.size() == 2 && quantized_log.alerts()[1].timestamp_ms == 7000 &&
              quantized_log.alerts()[1].observed == 2,
          "new suspicious SYN episode alerts after quantized expiry");

    AlertLog tiny_log(1);
    SuspiciousSynConfig tiny_config;
    tiny_config.max_sources = 2;
    tiny_config.window_ms = 1000;
    tiny_config.buckets = 10;
    tiny_config.syn_threshold = 2;
    SuspiciousSynDetector tiny(tiny_config, tiny_log);
    tiny.on_security_event(make_event(1, 80, 0));
    tiny.on_security_event(make_event(1, 80, 1));
    tiny.on_security_event(make_event(2, 80, 2));
    tiny.on_security_event(make_event(2, 80, 3));
    tiny.on_security_event(make_event(2, 80, 4));
    check(tiny_log.size() == 1 && tiny_log.dropped() == 1 &&
              tiny.alert_log_failures() == 1 && tiny.alerted_sources() == 2 &&
              tiny.size() == 2,
          "full alert log rejection does not duplicate suspicious SYN failure or reset episodes");

    AlertLog zero_log(2);
    SuspiciousSynConfig zero_config;
    zero_config.max_sources = 0;
    zero_config.window_ms = 1000;
    zero_config.buckets = 10;
    zero_config.syn_threshold = 2;
    SuspiciousSynDetector zero(zero_config, zero_log);
    zero.on_security_event(make_event(1, 80, 0));
    zero.on_security_event(make_event(1, 80, 1));
    zero.on_security_event(make_event(1, 80, 2));
    check(zero.size() == 0 && zero.alerted_sources() == 0 &&
              zero.capacity_refusals() == 3 && zero_log.size() == 0,
          "zero suspicious SYN capacity refuses every SYN");

    AlertLog near_log(2);
    SuspiciousSynDetector near(tiny_config, near_log);
    near.on_security_event(make_event(1, 80, max_time - 2000));
    near.on_security_event(make_event(1, 80, max_time - 1999));
    check(near_log.size() == 1 && near_log.alerts()[0].timestamp_ms == max_time - 1999,
          "suspicious SYN detects near uint64 maximum timestamp");
    check(near.expire(max_time) == 1 && near.size() == 0 &&
              near.alerted_sources() == 0,
          "suspicious SYN expiry near maximum clears entry and episode marker");
    near.on_security_event(make_event(1, 80, max_time));
    check(near.size() == 1 && near_log.size() == 1,
          "suspicious SYN accepts event at maximum timestamp after expiry");
}

void connection_rate_protocol_flow_matrix() {
    auto observe = [](std::uint8_t protocol, bool new_flow, bool with_flow,
                      std::optional<FlowDirection> direction) {
        AlertLog log(2);
        ConnectionRateConfig config;
        config.max_sources = 1;
        config.window_ms = 1000;
        config.buckets = 10;
        config.connection_threshold = 2;
        ConnectionRateDetector detector(config, log);
        detector.on_security_event(
            make_event(1, 80, 0, protocol, syn_flags, new_flow, with_flow, direction));
        detector.on_security_event(
            make_event(1, 443, 1, protocol, syn_flags, new_flow, with_flow, direction));
        return std::pair{log.size(), detector.size()};
    };
    for (std::uint32_t value = 0; value < 256; ++value) {
        const auto protocol = static_cast<std::uint8_t>(value);
        const std::size_t expected = (protocol == 6 || protocol == 17) ? 1 : 0;
        const auto counted = observe(protocol, true, true, FlowDirection::original);
        const auto established = observe(protocol, false, true, FlowDirection::original);
        const auto flowless = observe(protocol, true, false, FlowDirection::original);
        check_value(counted.first == expected && counted.second == expected,
                    "connection rate counts new-flow TCP/UDP events", value);
        check_value(established.first == 0 && established.second == 0,
                    "connection rate ignores non-new-flow events", value);
        check_value(flowless.first == 0 && flowless.second == 0,
                    "connection rate ignores flowless events", value);
    }
    const std::optional<FlowDirection> directions[] = {
        FlowDirection::original, FlowDirection::reverse, std::nullopt};
    for (const auto direction : directions) {
        const auto tcp_outcome = observe(6, true, true, direction);
        const auto udp_outcome = observe(17, true, true, direction);
        const auto other_outcome = observe(1, true, true, direction);
        check(tcp_outcome.first == 1 && tcp_outcome.second == 1 &&
                  udp_outcome.first == 1 && udp_outcome.second == 1,
              "connection rate ignores direction metadata for new TCP/UDP flows");
        check(other_outcome.first == 0 && other_outcome.second == 0,
              "connection rate ignores new flows with other protocols");
    }
    AlertLog no_flags_log(2);
    ConnectionRateConfig config;
    config.max_sources = 1;
    config.window_ms = 1000;
    config.buckets = 10;
    config.connection_threshold = 2;
    ConnectionRateDetector detector(config, no_flags_log);
    detector.on_security_event(make_event(1, 80, 0, 17, std::nullopt));
    detector.on_security_event(make_event(1, 443, 1, 17, std::nullopt));
    check(no_flags_log.size() == 1,
          "connection rate counts new UDP flows without TCP flags");
}

void connection_rate_boundaries_and_errors() {
    AlertLog quantized_log(4);
    ConnectionRateConfig quantized_config;
    quantized_config.max_sources = 2;
    quantized_config.window_ms = 4000;
    quantized_config.buckets = 4;
    quantized_config.connection_threshold = 2;
    ConnectionRateDetector quantized(quantized_config, quantized_log);
    quantized.on_security_event(make_event(1, 80, 3998));
    quantized.on_security_event(make_event(1, 443, 3999));
    check(quantized_log.size() == 1 && quantized_log.alerts()[0].timestamp_ms == 3999 &&
              quantized_log.alerts()[0].observed == 2,
          "connection rate alerts at threshold within first bucket episode");
    check(quantized.expire(6999) == 0 && quantized.size() == 1 &&
              quantized.alerted_sources() == 1,
          "connection rate retains entry through final live bucket");
    check(quantized.expire(7000) == 1 && quantized.size() == 0 &&
              quantized.alerted_sources() == 0,
          "bucket quantization expires connection rate 3001 ms after first flow");
    quantized.on_security_event(make_event(1, 80, 7000));
    quantized.on_security_event(make_event(1, 443, 7000));
    check(quantized_log.size() == 2 && quantized_log.alerts()[1].timestamp_ms == 7000 &&
              quantized_log.alerts()[1].observed == 2,
          "new connection-rate episode alerts after quantized expiry");

    AlertLog tiny_log(1);
    ConnectionRateConfig tiny_config;
    tiny_config.max_sources = 2;
    tiny_config.window_ms = 1000;
    tiny_config.buckets = 10;
    tiny_config.connection_threshold = 2;
    ConnectionRateDetector tiny(tiny_config, tiny_log);
    tiny.on_security_event(make_event(1, 80, 0));
    tiny.on_security_event(make_event(1, 443, 1));
    tiny.on_security_event(make_event(2, 80, 2));
    tiny.on_security_event(make_event(2, 443, 3));
    tiny.on_security_event(make_event(2, 53, 4));
    check(tiny_log.size() == 1 && tiny_log.dropped() == 1 &&
              tiny.alert_log_failures() == 1 && tiny.alerted_sources() == 2 &&
              tiny.size() == 2,
          "full alert log rejection does not duplicate connection-rate failure or reset episodes");

    AlertLog zero_log(2);
    ConnectionRateConfig zero_config;
    zero_config.max_sources = 0;
    zero_config.window_ms = 1000;
    zero_config.buckets = 10;
    zero_config.connection_threshold = 2;
    ConnectionRateDetector zero(zero_config, zero_log);
    zero.on_security_event(make_event(1, 80, 0));
    zero.on_security_event(make_event(1, 443, 1));
    zero.on_security_event(make_event(1, 53, 2));
    check(zero.size() == 0 && zero.alerted_sources() == 0 &&
              zero.capacity_refusals() == 3 && zero_log.size() == 0,
          "zero connection-rate capacity refuses every new flow");

    AlertLog near_log(2);
    ConnectionRateDetector near(tiny_config, near_log);
    near.on_security_event(make_event(1, 80, max_time - 2000));
    near.on_security_event(make_event(1, 443, max_time - 1999));
    check(near_log.size() == 1 && near_log.alerts()[0].timestamp_ms == max_time - 1999,
          "connection rate detects near uint64 maximum timestamp");
    check(near.expire(max_time) == 1 && near.size() == 0 &&
              near.alerted_sources() == 0,
          "connection-rate expiry near maximum clears entry and episode marker");
    near.on_security_event(make_event(1, 80, max_time));
    check(near.size() == 1 && near_log.size() == 1,
          "connection rate accepts event at maximum timestamp after expiry");
}

void pipeline_fanout_capacity_and_expiry() {
    AlertLog partial_log(2);
    DetectionPipeline partial(quick_config(2, 4, 1000), partial_log);
    partial.on_security_event(make_event(1, 80, 0));
    partial.on_security_event(make_event(1, 443, 1));
    check(partial_log.size() == 2 && partial_log.dropped() == 1,
          "pipeline alert fan-out keeps first two alerts and counts third rejection");
    check(partial_log.alerts()[0].kind == AlertKind::port_scan &&
              partial_log.alerts()[1].kind == AlertKind::suspicious_syn &&
              partial_log.alerts()[0].observed == 2 &&
              partial_log.alerts()[1].observed == 2 &&
              partial_log.alerts()[0].timestamp_ms == 1 &&
              partial_log.alerts()[1].timestamp_ms == 1,
          "pipeline fans out same-event alerts in fixed port-scan/SYN/rate order");
    check(partial.port_scan().alert_log_failures() == 0 &&
              partial.suspicious_syn().alert_log_failures() == 0 &&
              partial.connection_rate().alert_log_failures() == 1 &&
              partial.connection_rate().alerted_sources() == 1 &&
              partial.connection_rate().size() == 1,
          "rejected third pipeline alert is isolated to connection-rate detector");

    AlertLog empty_log(0);
    DetectionPipeline rejected(quick_config(2, 4, 1000), empty_log);
    rejected.on_security_event(make_event(1, 80, 0));
    rejected.on_security_event(make_event(1, 443, 1));
    check(empty_log.size() == 0 && empty_log.dropped() == 3,
          "zero-capacity pipeline alert log rejects all three fan-out alerts");
    check(rejected.port_scan().alert_log_failures() == 1 &&
              rejected.suspicious_syn().alert_log_failures() == 1 &&
              rejected.connection_rate().alert_log_failures() == 1 &&
              rejected.port_scan().size() == 1 &&
              rejected.suspicious_syn().alerted_sources() == 1 &&
              rejected.connection_rate().alerted_sources() == 1,
          "zero-capacity alert rejection is counted independently per detector");

    AlertLog zero_source_log(2);
    DetectionPipeline zero_sources(quick_config(2, 0, 1000), zero_source_log);
    zero_sources.on_security_event(make_event(1, 80, 0));
    zero_sources.on_security_event(make_event(1, 443, 1));
    check(zero_source_log.size() == 0 && zero_sources.port_scan().size() == 0 &&
              zero_sources.suspicious_syn().size() == 0 &&
              zero_sources.connection_rate().size() == 0,
          "zero source capacity disables all pipeline detectors");
    check(zero_sources.port_scan().capacity_refusals() == 2 &&
              zero_sources.suspicious_syn().capacity_refusals() == 2 &&
              zero_sources.connection_rate().capacity_refusals() == 2,
          "zero-capacity pipeline counts every refused event per detector");

    AlertLog sum_log(4);
    DetectionPipeline sum(quick_config(3, 4, 1000), sum_log);
    sum.on_security_event(
        make_event(1, 80, 0, 6, syn_flags, true, true, FlowDirection::original));
    sum.on_security_event(
        make_event(2, 80, 1, 6, ack_flags, true, true, FlowDirection::original));
    sum.on_security_event(
        make_event(3, 80, 2, 6, syn_flags, false, true, FlowDirection::reverse));
    check(sum_log.size() == 0 && sum.port_scan().size() == 2 &&
              sum.suspicious_syn().size() == 2 && sum.connection_rate().size() == 2,
          "pipeline detectors maintain independent source entries");
    check(sum.expire(2000) == 6 && sum.port_scan().size() == 0 &&
              sum.suspicious_syn().size() == 0 && sum.connection_rate().size() == 0 &&
              sum.suspicious_syn().alerted_sources() == 0 &&
              sum.connection_rate().alerted_sources() == 0,
          "pipeline expiry sums reclaimed entries from all three detectors");
}

void pipeline_firewall_detection_and_errors() {
    AlertLog dropped_log(4);
    DetectionPipeline dropped_pipeline(quick_config(2, 4, 1000), dropped_log);
    StatefulFirewall default_drop({});
    default_drop.set_security_listener(&dropped_pipeline);
    const auto first =
        default_drop.evaluate(tcp_packet(4, 50000, 80, syn_flags, 100), 0);
    const auto second =
        default_drop.evaluate(tcp_packet(4, 50001, 443, syn_flags, 200), 1);
    check(first.action == RuleAction::drop && first.reason == StateReason::default_drop &&
              second.action == RuleAction::drop &&
              second.reason == StateReason::default_drop &&
              default_drop.size() == 0 && default_drop.security_listener_failures() == 0,
          "default-DROP SYN fan-out remains dropped without tracked state");
    check(dropped_log.size() == 2 &&
              dropped_log.alerts()[0].kind == AlertKind::port_scan &&
              dropped_log.alerts()[1].kind == AlertKind::suspicious_syn &&
              dropped_log.alerts()[0].source_address == Ipv4Address{10, 0, 0, 4} &&
              dropped_log.alerts()[1].source_address == Ipv4Address{10, 0, 0, 4} &&
              dropped_log.alerts()[0].timestamp_ms == 1 &&
              dropped_log.alerts()[1].timestamp_ms == 1 &&
              dropped_pipeline.connection_rate().size() == 0,
          "dropped SYN fan-out produces advisory port-scan and suspicious-SYN alerts only");

    AlertLog invalid_log(4);
    DetectionPipeline invalid_pipeline(quick_config(2, 4, 1000), invalid_log);
    Rule allow_tcp;
    allow_tcp.protocol = 6;
    allow_tcp.action = RuleAction::allow;
    StatefulFirewall tracked({allow_tcp});
    tracked.set_security_listener(&invalid_pipeline);
    const auto opening = tracked.evaluate(tcp_packet(5, 50000, 80, syn_flags, 100), 10);
    const auto invalid = tracked.evaluate(tcp_packet(5, 50000, 80, syn_flags, 101), 11);
    check(opening.action == RuleAction::allow && opening.reason == StateReason::rule_allow &&
              opening.new_flow && invalid.action == RuleAction::drop &&
              invalid.reason == StateReason::invalid_tcp && tracked.size() == 1 &&
              tracked.security_listener_failures() == 0,
          "invalid TCP SYN drop preserves tracked state and listener isolation");
    check(invalid_log.size() == 1 &&
              invalid_log.alerts()[0].kind == AlertKind::suspicious_syn &&
              invalid_log.alerts()[0].timestamp_ms == 11 &&
              invalid_log.alerts()[0].observed == 2 &&
              invalid_pipeline.port_scan().size() == 1 &&
              invalid_pipeline.connection_rate().size() == 1 &&
              invalid_pipeline.suspicious_syn().alerted_sources() == 1,
          "invalid TCP SYN error event contributes to advisory SYN threshold only");
}

void temporary_blocking_errors_and_ids_integration() {
    TemporaryBlockConfig error_config;
    error_config.enabled = true;
    error_config.max_entries = 1;
    error_config.block_duration_ms = 100;
    error_config.allowlist.emplace_back(Ipv4Address{10, 0, 0, 9});
    TemporaryBlockTable error_table(error_config);
    const Ipv4Address blocked_source{10, 0, 0, 1};
    const Ipv4Address other_source{10, 0, 0, 2};
    const Ipv4Address allowlisted_source{10, 0, 0, 9};
    check(error_table.expire(100) == 0 && error_table.size() == 0,
          "empty enabled block table expiry succeeds");
    check(error_table.block(blocked_source, 99) == BlockResult::clock_regression,
          "block expiry advances the shared table clock");
    check(error_table.block(allowlisted_source, 100) == BlockResult::allowlisted &&
              error_table.block(blocked_source, 99) == BlockResult::clock_regression,
          "allowlisted block refusal advances clock and earlier timestamps regress");
    check(error_table.block(blocked_source, 100) == BlockResult::blocked &&
              error_table.block(other_source, 101) == BlockResult::full &&
              error_table.block(blocked_source, 100) == BlockResult::clock_regression,
          "full block refusal advances clock ahead of existing-entry refresh");
    check(error_table.block(blocked_source, 101) == BlockResult::blocked &&
              error_table.size() == 1 && error_table.is_blocked(blocked_source, 200) &&
              !error_table.is_blocked(blocked_source, 201),
          "existing entry refreshes at equal time while full and expires exactly");
    check(error_table.expire(200) == 0 && error_table.expire(201) == 1 &&
              error_table.size() == 0,
          "refreshed block is reclaimed at its updated expiry boundary");

    TemporaryBlockConfig all_config;
    all_config.enabled = true;
    all_config.allowlist.emplace_back(Ipv4Address{0, 0, 0, 0}, 0);
    TemporaryBlockTable all_allowed(all_config);
    check(all_allowed.is_allowlisted(Ipv4Address{255, 255, 255, 255}) &&
              all_allowed.block(Ipv4Address{192, 0, 2, 1}, 0) ==
                  BlockResult::allowlisted &&
              all_allowed.size() == 0,
          "zero-prefix allowlist matches every source without storing block state");

    DetectionConfig config;
    config.port_scan.max_sources = 2;
    config.port_scan.window_ms = 1000;
    config.port_scan.port_threshold = 2;
    config.suspicious_syn.max_sources = 2;
    config.suspicious_syn.window_ms = 1000;
    config.suspicious_syn.buckets = 10;
    config.suspicious_syn.syn_threshold = 10;
    config.connection_rate.max_sources = 2;
    config.connection_rate.window_ms = 1000;
    config.connection_rate.buckets = 10;
    config.connection_rate.connection_threshold = 10;
    AlertLog alerts(4);
    DetectionPipeline pipeline(config, alerts);
    TemporaryBlockConfig block_config;
    block_config.enabled = true;
    block_config.max_entries = 2;
    block_config.block_duration_ms = 100;
    block_config.allowlist.emplace_back(Ipv4Address{10, 0, 0, 3});
    TemporaryBlockTable blocks(block_config);
    Rule allow_udp;
    allow_udp.protocol = 17;
    allow_udp.action = RuleAction::allow;
    StatefulFirewall firewall({allow_udp});
    firewall.set_security_listener(&pipeline);
    firewall.set_temporary_block_table(&blocks);
    const auto first = firewall.evaluate(udp_packet(2, 50000, 80), 10);
    const auto second = firewall.evaluate(udp_packet(2, 50000, 443), 11);
    check(first.action == RuleAction::allow && second.action == RuleAction::allow &&
              firewall.size() == 2 && alerts.size() == 1 &&
              alerts.alerts()[0].kind == AlertKind::port_scan &&
              alerts.alerts()[0].source_address == Ipv4Address{10, 0, 0, 2} &&
              alerts.alerts()[0].timestamp_ms == 11 &&
              alerts.alerts()[0].observed == 2,
          "alert-only detection leaves allowed flows and emits port-scan alert");
    check(blocks.block(alerts.alerts()[0].source_address,
                       alerts.alerts()[0].timestamp_ms) == BlockResult::blocked,
          "alert source can be explicitly blocked with alert timestamp");
    const auto denied = firewall.evaluate(udp_packet(2, 50000, 53), 12);
    check(denied.action == RuleAction::drop &&
              denied.reason == StateReason::temporary_block && firewall.size() == 2 &&
              alerts.size() == 1 && pipeline.port_scan().size() == 1,
          "temporary block drops new flow from alerted source without duplicate alert");
    auto fragment = udp_packet(2, 50000, 80);
    fragment.ipv4.more_fragments = true;
    const auto fragmented = firewall.evaluate(fragment, 13);
    check(fragmented.action == RuleAction::drop &&
              fragmented.reason == StateReason::temporary_block && firewall.size() == 2 &&
              alerts.size() == 1,
          "temporary block applies before fragment validation");
    const auto erased = firewall.evaluate(udp_packet(2, 50000, 80), 14);
    check(erased.action == RuleAction::drop &&
              erased.reason == StateReason::temporary_block && firewall.size() == 1 &&
              alerts.size() == 1,
          "temporary block erases matching tracked flow while blocking source");
    const auto allowlisted = firewall.evaluate(udp_packet(3, 50000, 80), 14);
    check(blocks.block(Ipv4Address{10, 0, 0, 3}, 14) == BlockResult::allowlisted &&
              allowlisted.action == RuleAction::allow &&
              allowlisted.reason == StateReason::rule_allow && firewall.size() == 2,
          "allowlisted source is not blocked and follows normal ALLOW policy");
    const auto before_expiry = firewall.evaluate(udp_packet(2, 50000, 80), 110);
    check(before_expiry.action == RuleAction::drop &&
              before_expiry.reason == StateReason::temporary_block,
          "temporary block stays active strictly before expiry");
    const auto at_expiry = firewall.evaluate(udp_packet(2, 50000, 80), 111);
    check(at_expiry.action == RuleAction::allow &&
              at_expiry.reason == StateReason::rule_allow &&
              !blocks.is_blocked(Ipv4Address{10, 0, 0, 2}, 111) &&
              blocks.expire(111) == 1 && blocks.size() == 0,
          "temporary block stops applying at exact expiry before reclamation");
}

void security_log_alert_records() {
    Alert port_alert{};
    port_alert.timestamp_ms = 100;
    port_alert.kind = AlertKind::port_scan;
    port_alert.source_address = Ipv4Address{10, 0, 0, 7};
    port_alert.observed = 15;
    port_alert.threshold = 15;
    port_alert.window_ms = 10000;
    SecurityLog single(4);
    single.record_alert(port_alert);
    check(single.size() == 1 && single.dropped() == 0 &&
              single.at(0).event == SecurityLogEvent::alert &&
              single.at(0).timestamp_ms == 100 && single.at(0).alert &&
              *single.at(0).alert == port_alert,
          "security log records full alert copy and timestamp");
    check(serialize_security_log_record(single.at(0)) ==
              "{\"timestamp_ms\":100,\"event\":\"alert\",\"kind\":\"port_scan\","
              "\"source\":\"10.0.0.7\",\"observed\":15,\"threshold\":15,"
              "\"window_ms\":10000}",
          "port-scan alert serializes deterministic JSON");

    Alert syn_alert{};
    syn_alert.timestamp_ms = 101;
    syn_alert.kind = AlertKind::suspicious_syn;
    syn_alert.source_address = Ipv4Address{10, 0, 0, 8};
    syn_alert.observed = 100;
    syn_alert.threshold = 100;
    syn_alert.window_ms = 5000;
    Alert rate_alert{};
    rate_alert.timestamp_ms = 102;
    rate_alert.kind = AlertKind::connection_rate;
    rate_alert.source_address = Ipv4Address{192, 168, 1, 200};
    rate_alert.observed = 7;
    rate_alert.threshold = 5;
    rate_alert.window_ms = 2000;
    SecurityLog ring(2);
    ring.record_alert(port_alert);
    ring.record_alert(syn_alert);
    ring.record_alert(rate_alert);
    check(ring.size() == 2 && ring.dropped() == 1 && ring.at(0).alert &&
              ring.at(1).alert && *ring.at(0).alert == syn_alert &&
              *ring.at(1).alert == rate_alert && ring.at(1).timestamp_ms == 102,
          "alert ring keeps newest records and copies values");
    check(serialize_security_log_record(ring.at(0)) ==
              "{\"timestamp_ms\":101,\"event\":\"alert\",\"kind\":\"suspicious_syn\","
              "\"source\":\"10.0.0.8\",\"observed\":100,\"threshold\":100,"
              "\"window_ms\":5000}",
          "suspicious-SYN alert serializes deterministic JSON");
    check(serialize_security_log_record(ring.at(1)) ==
              "{\"timestamp_ms\":102,\"event\":\"alert\",\"kind\":\"connection_rate\","
              "\"source\":\"192.168.1.200\",\"observed\":7,\"threshold\":5,"
              "\"window_ms\":2000}",
          "connection-rate alert serializes deterministic JSON");

    Alert copy = rate_alert;
    SecurityLog mutable_log(2);
    mutable_log.record_alert(copy);
    copy.observed = 999;
    check(mutable_log.at(0).alert && mutable_log.at(0).alert->observed == 7 &&
              copy.observed == 999,
          "recorded alert is an independent copy");

    Alert maximum{};
    maximum.timestamp_ms = max_time;
    maximum.kind = AlertKind::connection_rate;
    maximum.source_address = Ipv4Address{255, 255, 255, 255};
    maximum.observed = std::numeric_limits<std::uint32_t>::max();
    maximum.threshold = std::numeric_limits<std::uint32_t>::max();
    maximum.window_ms = std::numeric_limits<std::uint32_t>::max();
    SecurityLog bounded(1);
    bounded.record_alert(maximum);
    const auto serialized = serialize_security_log_record(bounded.at(0));
    check(serialized.size() <= max_security_log_record_bytes &&
              serialized.find("\"source\":\"255.255.255.255\"") != std::string::npos &&
              serialized.find("\"observed\":4294967295") != std::string::npos &&
              serialized.find("\"threshold\":4294967295") != std::string::npos &&
              serialized.find("\"window_ms\":4294967295") != std::string::npos &&
              serialized.starts_with(
                  "{\"timestamp_ms\":18446744073709551615,\"event\":\"alert\""),
          "maximum alert fields serialize within the bounded record format");
}

void detector_clock_errors_and_malformed_events() {
    {
        AlertLog log(2);
        PortScanConfig config;
        config.max_sources = 1;
        config.window_ms = 1000;
        config.port_threshold = 2;
        PortScanDetector detector(config, log);
        check(detector.expire(100) == 0 && detector.size() == 0,
              "empty port-scan expiry succeeds");
        detector.on_security_event(make_event(1, 80, 99));
        check(detector.clock_regressions() == 1 && detector.size() == 0 &&
                  log.size() == 0,
              "empty port-scan expiry advances clock and rejects earlier event");
        detector.on_security_event(make_event(1, 80, 100));
        detector.on_security_event(make_event(1, 443, 100));
        check(log.size() == 1, "port scan accepts events equal to expiry timestamp");
    }
    {
        AlertLog log(2);
        SuspiciousSynConfig config;
        config.max_sources = 1;
        config.window_ms = 1000;
        config.buckets = 10;
        config.syn_threshold = 2;
        SuspiciousSynDetector detector(config, log);
        check(detector.expire(100) == 0 && detector.size() == 0,
              "empty suspicious-SYN expiry succeeds");
        detector.on_security_event(make_event(1, 80, 99));
        check(detector.clock_regressions() == 1 && detector.size() == 0 &&
                  log.size() == 0,
              "empty suspicious-SYN expiry advances clock and rejects earlier event");
        detector.on_security_event(make_event(1, 80, 100));
        detector.on_security_event(make_event(1, 80, 100));
        check(log.size() == 1, "suspicious SYN accepts events equal to expiry timestamp");
    }
    {
        AlertLog log(2);
        ConnectionRateConfig config;
        config.max_sources = 1;
        config.window_ms = 1000;
        config.buckets = 10;
        config.connection_threshold = 2;
        ConnectionRateDetector detector(config, log);
        check(detector.expire(100) == 0 && detector.size() == 0,
              "empty connection-rate expiry succeeds");
        detector.on_security_event(make_event(1, 80, 99));
        check(detector.clock_regressions() == 1 && detector.size() == 0 &&
                  log.size() == 0,
              "empty connection-rate expiry advances clock and rejects earlier event");
        detector.on_security_event(make_event(1, 80, 100));
        detector.on_security_event(make_event(1, 443, 100));
        check(log.size() == 1,
              "connection rate accepts events equal to expiry timestamp");
    }

    AlertLog alerts(4);
    DetectionPipeline pipeline(quick_config(2, 4, 1000), alerts);
    StatefulFirewall firewall({}, RuleAction::allow);
    firewall.set_security_listener(&pipeline);
    const auto allowed = firewall.evaluate(udp_packet(1, 50000, 80), 100);
    check(allowed.action == RuleAction::allow &&
              allowed.reason == StateReason::default_allow && allowed.new_flow &&
              firewall.size() == 1 && alerts.size() == 0,
          "valid raw flow evaluates normally before malformed events");
    const auto malformed = firewall.evaluate_ipv4({}, 50);
    check(malformed.action == RuleAction::drop &&
              malformed.reason == StateReason::malformed_packet && firewall.size() == 1 &&
              firewall.security_listener_failures() == 0,
          "malformed raw input fails closed without changing tracked state");
    check(pipeline.port_scan().clock_regressions() == 1 &&
              pipeline.suspicious_syn().clock_regressions() == 1 &&
              pipeline.connection_rate().clock_regressions() == 1 &&
              alerts.size() == 0,
          "malformed flowless event with earlier timestamp is rejected by every detector clock");
    const auto regressed = firewall.evaluate(udp_packet(1, 50001, 443), 99);
    check(regressed.action == RuleAction::drop &&
              regressed.reason == StateReason::clock_regression && firewall.size() == 1,
          "stateful firewall rejects parsed event with earlier clock");
    check(pipeline.port_scan().clock_regressions() == 2 &&
              pipeline.suspicious_syn().clock_regressions() == 2 &&
              pipeline.connection_rate().clock_regressions() == 2 &&
              alerts.size() == 0,
          "firewall clock-regression event is also ignored by detector clocks");
    const auto resumed = firewall.evaluate(udp_packet(1, 50001, 443), 101);
    check(resumed.action == RuleAction::allow && resumed.new_flow &&
              firewall.size() == 2 && alerts.size() == 2 &&
              alerts.alerts()[0].kind == AlertKind::port_scan &&
              alerts.alerts()[1].kind == AlertKind::connection_rate,
          "detectors resume normally after rejected clock regression events");
}

} // namespace

int main() {
    configuration_validation_and_names();
    counter_boundaries_and_error_order();
    port_scan_protocol_direction_matrix();
    port_scan_boundaries_and_errors();
    suspicious_syn_flag_and_protocol_matrix();
    suspicious_syn_boundaries_and_errors();
    connection_rate_protocol_flow_matrix();
    connection_rate_boundaries_and_errors();
    pipeline_fanout_capacity_and_expiry();
    pipeline_firewall_detection_and_errors();
    temporary_blocking_errors_and_ids_integration();
    security_log_alert_records();
    detector_clock_errors_and_malformed_events();
    return failures == 0 ? 0 : 1;
}
