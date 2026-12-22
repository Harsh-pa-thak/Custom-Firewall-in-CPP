#include "stateful_firewall.hpp"
#include "suspicious_syn_detector.hpp"

#include <cstdint>
#include <iostream>
#include <optional>
#include <string_view>
#include <vector>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}
using namespace sentinel;

SecurityEvent make_event(std::uint8_t source_last, std::uint64_t timestamp,
                         std::optional<std::uint8_t> flags = 0x02,
                         std::uint8_t protocol = 6, bool with_flow = true,
                         std::optional<FlowDirection> direction = std::nullopt) {
    SecurityEvent event{};
    event.timestamp_ms = timestamp;
    event.action = RuleAction::drop;
    event.reason = StateReason::default_drop;
    if (with_flow) {
        event.flow = FlowKey{{10, 0, 0, source_last}, {10, 0, 1, 1}, 50000, 80, protocol};
        event.direction = direction;
    }
    event.tcp_flags = flags;
    return event;
}

void config_validation() {
    AlertLog alerts(4);
    SuspiciousSynDetector defaults(SuspiciousSynConfig{}, alerts);
    check(defaults.max_sources() == 4096 && defaults.window_ms() == 10000 &&
          defaults.buckets() == 10 && defaults.syn_threshold() == 100 &&
          defaults.size() == 0 && defaults.alerted_sources() == 0 &&
          defaults.capacity_refusals() == 0 && defaults.clock_regressions() == 0 &&
          defaults.alert_log_failures() == 0,
          "default SYN configuration has 4096 sources, 10 s window, 10 buckets and threshold 100");
    SuspiciousSynConfig config;
    config.max_sources = SuspiciousSynDetector::max_sources_limit;
    config.window_ms = 6400;
    config.buckets = TrafficCounterTable::max_buckets;
    config.syn_threshold = 2;
    SuspiciousSynDetector minimum(config, alerts);
    check(minimum.max_sources() == 65536 && minimum.buckets() == 64 &&
          minimum.syn_threshold() == 2, "minimum SYN threshold and maximum capacities accepted");
    config.max_sources = 0;
    config.window_ms = 1;
    config.buckets = 1;
    config.syn_threshold = SuspiciousSynDetector::max_syn_threshold;
    SuspiciousSynDetector maximum(config, alerts);
    check(maximum.max_sources() == 0 && maximum.window_ms() == 1 &&
          maximum.buckets() == 1 && maximum.syn_threshold() == 65536,
          "zero source capacity and maximum SYN threshold accepted");
    auto invalid = [&](SuspiciousSynConfig candidate, std::string_view message) {
        bool threw = false;
        try { SuspiciousSynDetector detector(candidate, alerts); }
        catch (const std::invalid_argument&) { threw = true; }
        check(threw, message);
    };
    config = {}; config.max_sources = SuspiciousSynDetector::max_sources_limit + 1;
    invalid(config, "SYN source limit above 65536 rejected");
    config = {}; config.window_ms = 0;
    invalid(config, "zero SYN window rejected");
    config = {}; config.buckets = 0;
    invalid(config, "zero SYN buckets rejected");
    config = {}; config.buckets = TrafficCounterTable::max_buckets + 1;
    invalid(config, "SYN bucket count above 64 rejected");
    config = {}; config.window_ms = 10001; config.buckets = 10;
    invalid(config, "SYN window not divisible by buckets rejected");
    config = {}; config.syn_threshold = 0;
    invalid(config, "zero SYN threshold rejected");
    config = {}; config.syn_threshold = 1;
    invalid(config, "single-SYN threshold rejected");
    config = {}; config.syn_threshold = SuspiciousSynDetector::max_syn_threshold + 1;
    invalid(config, "SYN threshold above 65536 rejected");
}

void syn_filtering_and_threshold() {
    AlertLog log(8);
    SuspiciousSynConfig config;
    config.max_sources = 4;
    config.window_ms = 1000;
    config.buckets = 10;
    config.syn_threshold = 3;
    SuspiciousSynDetector detector(config, log);
    detector.on_security_event(make_event(1, 0));
    detector.on_security_event(make_event(1, 50));
    check(log.size() == 0 && detector.size() == 1 && detector.alerted_sources() == 0,
          "SYNs below threshold are tracked without alerting");
    detector.on_security_event(make_event(1, 99));
    check(log.size() == 1 && detector.alerted_sources() == 1,
          "threshold crossing produces one suspicious-SYN alert");
    if (log.size() == 1) {
        const auto& alert = log.alerts()[0];
        check(alert.timestamp_ms == 99 && alert.kind == AlertKind::suspicious_syn &&
              alert.source_address == Ipv4Address{10, 0, 0, 1} && alert.observed == 3 &&
              alert.threshold == 3 && alert.window_ms == 1000,
              "suspicious-SYN alert reports timestamp, source, counts and window");
    } else check(false, "missing suspicious-SYN alert");
    detector.on_security_event(make_event(1, 100));
    check(log.size() == 1, "additional SYNs do not duplicate an active episode alert");

    detector.on_security_event(make_event(1, 100, 0x12));
    detector.on_security_event(make_event(1, 100, 0x10));
    detector.on_security_event(make_event(1, 100, 0x01));
    detector.on_security_event(make_event(1, 100, std::nullopt));
    detector.on_security_event(make_event(1, 100, 0x02, 17));
    detector.on_security_event(make_event(1, 100, 0x02, 1));
    detector.on_security_event(make_event(1, 100, 0x02, 6, false));
    detector.on_security_event(make_event(2, 101, 0x02, 6, true, FlowDirection::reverse));
    detector.on_security_event(make_event(2, 102, 0x02, 6, true, FlowDirection::reverse));
    check(log.size() == 1 && detector.size() == 2,
          "non-SYN, flowless and non-TCP events do not add SYN counts");

    AlertLog reverse_log(4);
    SuspiciousSynConfig reverse_config;
    reverse_config.max_sources = 2;
    reverse_config.window_ms = 1000;
    reverse_config.buckets = 10;
    reverse_config.syn_threshold = 2;
    SuspiciousSynDetector reverse(reverse_config, reverse_log);
    reverse.on_security_event(make_event(3, 0, 0x02, 6, true, FlowDirection::reverse));
    reverse.on_security_event(make_event(3, 1, 0x02, 6, true, FlowDirection::reverse));
    check(reverse_log.size() == 1 && reverse_log.alerts()[0].source_address == Ipv4Address{10, 0, 0, 3},
          "reverse-direction SYN-without-ACK events count for their source");
}

void window_episode_and_expiry() {
    AlertLog log(8);
    SuspiciousSynConfig config;
    config.max_sources = 4;
    config.window_ms = 1000;
    config.buckets = 10;
    config.syn_threshold = 3;
    SuspiciousSynDetector detector(config, log);
    detector.on_security_event(make_event(1, 0));
    detector.on_security_event(make_event(1, 1));
    detector.on_security_event(make_event(1, 2));
    check(log.size() == 1, "initial SYN episode alerts at threshold");
    check(detector.expire(999) == 0 && detector.size() == 1 && detector.alerted_sources() == 1,
          "expiry keeps a source while its windowed SYN count remains");
    check(detector.expire(1000) == 1 && detector.size() == 0 && detector.alerted_sources() == 0,
          "expiry reclaims an idle source and resets its episode");
    detector.on_security_event(make_event(1, 1000));
    detector.on_security_event(make_event(1, 1001));
    detector.on_security_event(make_event(1, 1002));
    check(log.size() == 2 && log.alerts()[1].timestamp_ms == 1002 &&
          log.alerts()[1].observed == 3,
          "a new episode alerts again after expiry");
    bool threw = false;
    try { detector.expire(1001); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw && log.size() == 2 && detector.size() == 1 && detector.alerted_sources() == 1,
          "backward expire throws and preserves SYN state");

    AlertLog quiet_log(4);
    SuspiciousSynConfig quiet_config;
    quiet_config.max_sources = 2;
    quiet_config.window_ms = 1000;
    quiet_config.buckets = 10;
    quiet_config.syn_threshold = 2;
    SuspiciousSynDetector quiet(quiet_config, quiet_log);
    quiet.on_security_event(make_event(1, 0));
    quiet.on_security_event(make_event(1, 10));
    check(quiet_log.size() == 1, "quiet episode alert emitted");
    quiet.on_security_event(make_event(1, 1000));
    quiet.on_security_event(make_event(1, 1010));
    check(quiet_log.size() == 2 && quiet_log.alerts()[1].timestamp_ms == 1010,
          "crossing threshold after the old bucket ages out starts a new episode");
}

void capacity_and_clock() {
    AlertLog log(2);
    SuspiciousSynConfig config;
    config.max_sources = 1;
    config.window_ms = 1000;
    config.buckets = 10;
    config.syn_threshold = 2;
    SuspiciousSynDetector detector(config, log);
    detector.on_security_event(make_event(1, 0));
    detector.on_security_event(make_event(2, 1));
    check(detector.capacity_refusals() == 1 && detector.size() == 1 && log.size() == 0,
          "new source refused when SYN capacity is full");
    detector.on_security_event(make_event(1, 2));
    check(log.size() == 1 && log.alerts()[0].source_address == Ipv4Address{10, 0, 0, 1},
          "existing source still alerts while SYN table is full");
    detector.on_security_event(make_event(2, 3));
    check(detector.capacity_refusals() == 2 && detector.size() == 1,
          "refused source remains refused without eviction");
    check(detector.expire(1000) == 1 && detector.size() == 0 && detector.alerted_sources() == 0,
          "expiry frees SYN source capacity and clears its alert marker");
    detector.on_security_event(make_event(2, 1000));
    detector.on_security_event(make_event(2, 1001));
    check(log.size() == 2 && log.alerts()[1].source_address == Ipv4Address{10, 0, 0, 2},
          "reclaimed slot admits and alerts for a new source");

    AlertLog zero_log(2);
    config.max_sources = 0;
    SuspiciousSynDetector zero(config, zero_log);
    zero.on_security_event(make_event(1, 0));
    check(zero.size() == 0 && zero.capacity_refusals() == 1 && zero_log.size() == 0,
          "zero SYN source capacity refuses every source");

    AlertLog clock_log(4);
    config.max_sources = 2;
    SuspiciousSynDetector clock(config, clock_log);
    clock.on_security_event(make_event(1, 100));
    clock.on_security_event(make_event(1, 99));
    check(clock.clock_regressions() == 1 && clock_log.size() == 0,
          "earlier SYN timestamp is rejected");
    clock.on_security_event(make_event(1, 100));
    check(clock_log.size() == 1 && clock_log.alerts()[0].timestamp_ms == 100,
          "equal timestamp is accepted and completes threshold");
    clock.on_security_event(make_event(2, 200, std::nullopt));
    clock.on_security_event(make_event(2, 199));
    check(clock.clock_regressions() == 2 && clock.size() == 1 && clock_log.size() == 1,
          "non-SYN event advances shared clock and rejects earlier SYN");
    clock.on_security_event(make_event(2, 200));
    clock.on_security_event(make_event(2, 201));
    check(clock_log.size() == 2 && clock_log.alerts()[1].source_address == Ipv4Address{10, 0, 0, 2},
          "subsequent source tracks independently after clock rejection");
    bool threw = false;
    try { clock.expire(199); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw && clock.size() == 2 && clock_log.size() == 2,
          "backward expire throws and leaves SYN entries intact");

    AlertLog tiny(1);
    SuspiciousSynConfig tiny_config;
    tiny_config.max_sources = 2;
    tiny_config.window_ms = 1000;
    tiny_config.buckets = 10;
    tiny_config.syn_threshold = 2;
    SuspiciousSynDetector full_log(tiny_config, tiny);
    full_log.on_security_event(make_event(1, 0));
    full_log.on_security_event(make_event(1, 1));
    full_log.on_security_event(make_event(2, 2));
    full_log.on_security_event(make_event(2, 3));
    check(tiny.size() == 1 && tiny.dropped() == 1 && full_log.alert_log_failures() == 1 &&
          full_log.alerted_sources() == 2,
          "full alert log rejection is counted without resetting SYN episodes");
}

ParsedIpv4Packet tcp_syn(std::uint8_t source_last, std::uint16_t source_port,
                         std::uint16_t destination_port, std::uint32_t seq) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = Ipv4Address{10, 0, 0, source_last};
    packet.ipv4.header.destination_address = Ipv4Address{10, 0, 0, 20};
    packet.ipv4.header.protocol = 6;
    packet.tcp.emplace();
    packet.tcp->source_port = source_port;
    packet.tcp->destination_port = destination_port;
    packet.tcp->flags = 0x02;
    packet.tcp->sequence_number = seq;
    return packet;
}

void firewall_integration() {
    AlertLog alerts(8);
    SuspiciousSynConfig config;
    config.max_sources = 4;
    config.window_ms = 10000;
    config.buckets = 10;
    config.syn_threshold = 3;
    SuspiciousSynDetector detector(config, alerts);
    Rule allow;
    allow.source_address.emplace(Ipv4Address{10, 0, 0, 1});
    allow.protocol = 6;
    allow.action = RuleAction::allow;
    StatefulFirewall firewall({allow});
    firewall.set_security_listener(&detector);
    bool allowed = true;
    for (std::uint32_t i = 0; i < 3; ++i) {
        const auto decision = firewall.evaluate(tcp_syn(1, static_cast<std::uint16_t>(50000 + i), 80, 100 + i), i);
        allowed &= decision.action == RuleAction::allow && decision.reason == StateReason::rule_allow;
    }
    check(allowed && firewall.size() == 3 && alerts.size() == 1,
          "admitted SYN handshakes are counted and do not alter firewall verdicts");
    bool dropped = true;
    for (std::uint32_t i = 0; i < 3; ++i) {
        const auto decision = firewall.evaluate(tcp_syn(2, static_cast<std::uint16_t>(50000 + i), 80, 200 + i), 10 + i);
        dropped &= decision.action == RuleAction::drop && decision.reason == StateReason::default_drop;
    }
    check(dropped && firewall.size() == 3 && alerts.size() == 2,
          "dropped SYN flood still produces an advisory alert");
    if (alerts.size() == 2) {
        const auto& alert = alerts.alerts()[1];
        check(alert.kind == AlertKind::suspicious_syn &&
              alert.source_address == Ipv4Address{10, 0, 0, 2} && alert.observed == 3 &&
              alert.threshold == 3 && alert.window_ms == 10000 && alert.timestamp_ms == 12,
              "firewall-sourced SYN alert reports expected fields for dropped packets");
    } else check(false, "missing dropped-SYN alert");
}
} // namespace

int main() {
    config_validation();
    syn_filtering_and_threshold();
    window_episode_and_expiry();
    capacity_and_clock();
    firewall_integration();
    return failures == 0 ? 0 : 1;
}
