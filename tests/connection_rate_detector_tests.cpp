#include "connection_rate_detector.hpp"
#include "stateful_firewall.hpp"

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

SecurityEvent make_event(std::uint8_t source_last, std::uint64_t timestamp, bool new_flow = true,
                         std::uint8_t protocol = 6, bool with_flow = true) {
    SecurityEvent event{};
    event.timestamp_ms = timestamp;
    event.action = RuleAction::allow;
    event.reason = StateReason::rule_allow;
    event.new_flow = new_flow;
    if (with_flow) {
        event.flow = FlowKey{{10, 0, 0, source_last}, {10, 0, 1, 1}, 50000,
                             static_cast<std::uint16_t>(80 + (timestamp % 50)), protocol};
        event.direction = FlowDirection::original;
    }
    return event;
}

void config_validation() {
    AlertLog alerts(4);
    ConnectionRateDetector defaults(ConnectionRateConfig{}, alerts);
    check(defaults.max_sources() == 4096 && defaults.window_ms() == 10000 &&
          defaults.buckets() == 10 && defaults.connection_threshold() == 100 &&
          defaults.size() == 0 && defaults.alerted_sources() == 0 &&
          defaults.capacity_refusals() == 0 && defaults.clock_regressions() == 0 &&
          defaults.alert_log_failures() == 0,
          "default connection-rate configuration has 4096 sources, 10 s window and threshold 100");
    ConnectionRateConfig config;
    config.max_sources = ConnectionRateDetector::max_sources_limit;
    config.window_ms = 6400;
    config.buckets = TrafficCounterTable::max_buckets;
    config.connection_threshold = 2;
    ConnectionRateDetector minimum(config, alerts);
    check(minimum.max_sources() == 65536 && minimum.buckets() == 64 &&
          minimum.connection_threshold() == 2,
          "minimum connection-rate threshold and maximum capacities accepted");
    config.max_sources = 0;
    config.window_ms = 1;
    config.buckets = 1;
    config.connection_threshold = ConnectionRateDetector::max_connection_threshold;
    ConnectionRateDetector maximum(config, alerts);
    check(maximum.max_sources() == 0 && maximum.window_ms() == 1 &&
          maximum.buckets() == 1 && maximum.connection_threshold() == 65536,
          "zero source capacity and maximum connection-rate threshold accepted");
    auto invalid = [&](ConnectionRateConfig candidate, std::string_view message) {
        bool threw = false;
        try { ConnectionRateDetector detector(candidate, alerts); }
        catch (const std::invalid_argument&) { threw = true; }
        check(threw, message);
    };
    config = {}; config.max_sources = ConnectionRateDetector::max_sources_limit + 1;
    invalid(config, "connection-rate source limit above 65536 rejected");
    config = {}; config.window_ms = 0;
    invalid(config, "zero connection-rate window rejected");
    config = {}; config.buckets = 0;
    invalid(config, "zero connection-rate buckets rejected");
    config = {}; config.buckets = TrafficCounterTable::max_buckets + 1;
    invalid(config, "connection-rate bucket count above 64 rejected");
    config = {}; config.window_ms = 10001; config.buckets = 10;
    invalid(config, "connection-rate window not divisible by buckets rejected");
    config = {}; config.connection_threshold = 0;
    invalid(config, "zero connection-rate threshold rejected");
    config = {}; config.connection_threshold = 1;
    invalid(config, "single-flow connection-rate threshold rejected");
    config = {}; config.connection_threshold = ConnectionRateDetector::max_connection_threshold + 1;
    invalid(config, "connection-rate threshold above 65536 rejected");
}

void flow_filtering_and_threshold() {
    AlertLog log(8);
    ConnectionRateConfig config;
    config.max_sources = 4;
    config.window_ms = 1000;
    config.buckets = 10;
    config.connection_threshold = 3;
    ConnectionRateDetector detector(config, log);
    detector.on_security_event(make_event(1, 0));
    detector.on_security_event(make_event(1, 50));
    check(log.size() == 0 && detector.size() == 1 && detector.alerted_sources() == 0,
          "new flows below threshold are tracked without alerting");
    detector.on_security_event(make_event(1, 99));
    check(log.size() == 1 && detector.alerted_sources() == 1,
          "connection-rate threshold crossing produces one alert");
    if (log.size() == 1) {
        const auto& alert = log.alerts()[0];
        check(alert.timestamp_ms == 99 && alert.kind == AlertKind::connection_rate &&
              alert.source_address == Ipv4Address{10, 0, 0, 1} && alert.observed == 3 &&
              alert.threshold == 3 && alert.window_ms == 1000,
              "connection-rate alert reports timestamp, source, counts and window");
    } else check(false, "missing connection-rate alert");
    detector.on_security_event(make_event(1, 100));
    check(log.size() == 1, "additional new flows do not duplicate an active episode alert");

    detector.on_security_event(make_event(1, 100, false));
    detector.on_security_event(make_event(1, 101, false, 17));
    detector.on_security_event(make_event(1, 102, true, 17));
    detector.on_security_event(make_event(1, 103, true, 1));
    detector.on_security_event(make_event(1, 104, true, 6, false));
    check(log.size() == 1 && detector.size() == 1,
          "established traffic, non-transport and flowless events do not count as new flows");
    detector.on_security_event(make_event(2, 105));
    detector.on_security_event(make_event(2, 106));
    check(log.size() == 1 && detector.size() == 2,
          "UDP new flow does not alert before threshold");
    detector.on_security_event(make_event(2, 107, true, 17));
    check(log.size() == 2 && log.alerts()[1].source_address == Ipv4Address{10, 0, 0, 2} &&
          log.alerts()[1].observed == 3 && log.alerts()[1].timestamp_ms == 107,
          "UDP new flows count and alert independently per source");
}

void window_episode_and_expiry() {
    AlertLog log(8);
    ConnectionRateConfig config;
    config.max_sources = 4;
    config.window_ms = 1000;
    config.buckets = 10;
    config.connection_threshold = 3;
    ConnectionRateDetector detector(config, log);
    detector.on_security_event(make_event(1, 0));
    detector.on_security_event(make_event(1, 1));
    detector.on_security_event(make_event(1, 2));
    check(log.size() == 1, "initial connection-rate episode alerts at threshold");
    check(detector.expire(999) == 0 && detector.size() == 1 && detector.alerted_sources() == 1,
          "expiry keeps a source while its windowed new-flow count remains");
    check(detector.expire(1000) == 1 && detector.size() == 0 && detector.alerted_sources() == 0,
          "expiry reclaims an idle source and resets its episode");
    detector.on_security_event(make_event(1, 1000));
    detector.on_security_event(make_event(1, 1001));
    detector.on_security_event(make_event(1, 1002));
    check(log.size() == 2 && log.alerts()[1].timestamp_ms == 1002 &&
          log.alerts()[1].observed == 3,
          "a new connection-rate episode alerts again after expiry");
    bool threw = false;
    try { detector.expire(1001); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw && log.size() == 2 && detector.size() == 1 && detector.alerted_sources() == 1,
          "backward expire throws and preserves connection-rate state");
}

void capacity_and_clock() {
    AlertLog log(2);
    ConnectionRateConfig config;
    config.max_sources = 1;
    config.window_ms = 1000;
    config.buckets = 10;
    config.connection_threshold = 2;
    ConnectionRateDetector detector(config, log);
    detector.on_security_event(make_event(1, 0));
    detector.on_security_event(make_event(2, 1));
    check(detector.capacity_refusals() == 1 && detector.size() == 1 && log.size() == 0,
          "new source refused when connection-rate capacity is full");
    detector.on_security_event(make_event(1, 2));
    check(log.size() == 1 && log.alerts()[0].source_address == Ipv4Address{10, 0, 0, 1},
          "existing source still alerts while connection-rate table is full");
    detector.on_security_event(make_event(2, 3));
    check(detector.capacity_refusals() == 2 && detector.size() == 1,
          "refused source remains refused without eviction");
    check(detector.expire(1000) == 1 && detector.size() == 0 && detector.alerted_sources() == 0,
          "expiry frees connection-rate capacity and clears alert marker");
    detector.on_security_event(make_event(2, 1000));
    detector.on_security_event(make_event(2, 1001));
    check(log.size() == 2 && log.alerts()[1].source_address == Ipv4Address{10, 0, 0, 2},
          "reclaimed connection-rate slot admits and alerts for a new source");

    AlertLog zero_log(2);
    config.max_sources = 0;
    ConnectionRateDetector zero(config, zero_log);
    zero.on_security_event(make_event(1, 0));
    check(zero.size() == 0 && zero.capacity_refusals() == 1 && zero_log.size() == 0,
          "zero connection-rate source capacity refuses every new flow");

    AlertLog clock_log(4);
    config.max_sources = 2;
    ConnectionRateDetector clock(config, clock_log);
    clock.on_security_event(make_event(1, 100));
    clock.on_security_event(make_event(1, 99));
    check(clock.clock_regressions() == 1 && clock_log.size() == 0,
          "earlier flow timestamp is rejected");
    clock.on_security_event(make_event(1, 100));
    check(clock_log.size() == 1 && clock_log.alerts()[0].timestamp_ms == 100,
          "equal timestamp is accepted and completes threshold");
    clock.on_security_event(make_event(2, 200, false));
    clock.on_security_event(make_event(2, 199));
    check(clock.clock_regressions() == 2 && clock.size() == 1 && clock_log.size() == 1,
          "non-new-flow event advances shared clock and rejects earlier flow");
    clock.on_security_event(make_event(2, 200));
    clock.on_security_event(make_event(2, 201));
    check(clock_log.size() == 2 && clock_log.alerts()[1].source_address == Ipv4Address{10, 0, 0, 2},
          "subsequent source tracks independently after clock rejection");
    bool threw = false;
    try { clock.expire(199); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw && clock.size() == 2 && clock_log.size() == 2,
          "backward expire throws and leaves connection-rate entries intact");

    AlertLog tiny(1);
    ConnectionRateConfig tiny_config;
    tiny_config.max_sources = 2;
    tiny_config.window_ms = 1000;
    tiny_config.buckets = 10;
    tiny_config.connection_threshold = 2;
    ConnectionRateDetector full_log(tiny_config, tiny);
    full_log.on_security_event(make_event(1, 0));
    full_log.on_security_event(make_event(1, 1));
    full_log.on_security_event(make_event(2, 2));
    full_log.on_security_event(make_event(2, 3));
    check(tiny.size() == 1 && tiny.dropped() == 1 && full_log.alert_log_failures() == 1 &&
          full_log.alerted_sources() == 2,
          "full alert log rejection is counted without resetting connection episodes");
}

ParsedIpv4Packet tcp_syn(std::uint8_t source_last, std::uint16_t source_port,
                         std::uint32_t seq) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = Ipv4Address{10, 0, 0, source_last};
    packet.ipv4.header.destination_address = Ipv4Address{10, 0, 0, 20};
    packet.ipv4.header.protocol = 6;
    packet.tcp.emplace();
    packet.tcp->source_port = source_port;
    packet.tcp->destination_port = 80;
    packet.tcp->flags = 0x02;
    packet.tcp->sequence_number = seq;
    return packet;
}

ParsedIpv4Packet tcp_reply(std::uint16_t source_port, std::uint32_t seq, std::uint32_t ack) {
    auto packet = tcp_syn(20, source_port, seq);
    packet.ipv4.header.source_address = Ipv4Address{10, 0, 0, 20};
    packet.ipv4.header.destination_address = Ipv4Address{10, 0, 0, 1};
    packet.tcp->destination_port = 50000;
    packet.tcp->flags = 0x12;
    packet.tcp->acknowledgment_number = ack;
    return packet;
}

void firewall_integration() {
    AlertLog alerts(8);
    ConnectionRateConfig config;
    config.max_sources = 4;
    config.window_ms = 10000;
    config.buckets = 10;
    config.connection_threshold = 3;
    ConnectionRateDetector detector(config, alerts);
    Rule allow;
    allow.protocol = 6;
    allow.action = RuleAction::allow;
    StatefulFirewall firewall({allow});
    firewall.set_security_listener(&detector);
    bool allowed = true;
    for (std::uint32_t i = 0; i < 3; ++i) {
        const auto decision = firewall.evaluate(tcp_syn(1, static_cast<std::uint16_t>(50000 + i), 100 + i), i);
        allowed &= decision.action == RuleAction::allow;
    }
    check(allowed && firewall.size() == 3 && alerts.size() == 1 &&
          alerts.alerts()[0].kind == AlertKind::connection_rate &&
          alerts.alerts()[0].observed == 3 && alerts.alerts()[0].timestamp_ms == 2,
          "distinct admitted flows produce one connection-rate alert");
    const auto reply = firewall.evaluate(tcp_reply(80, 900, 101), 3);
    check(reply.action == RuleAction::allow && alerts.size() == 1,
          "tracked reverse reply is not counted as a new connection");
    const auto retransmitted = firewall.evaluate(tcp_syn(1, 50000, 100), 4);
    check(retransmitted.action == RuleAction::allow && alerts.size() == 1,
          "retransmitted SYN on an existing flow is not counted as a new connection");

    AlertLog dropped_alerts(8);
    ConnectionRateDetector dropped_detector(config, dropped_alerts);
    StatefulFirewall default_drop({});
    default_drop.set_security_listener(&dropped_detector);
    bool dropped = true;
    for (std::uint32_t i = 0; i < 4; ++i) {
        const auto decision = default_drop.evaluate(tcp_syn(2, static_cast<std::uint16_t>(50000 + i), 200 + i), 10 + i);
        dropped &= decision.action == RuleAction::drop && decision.reason == StateReason::default_drop;
    }
    check(dropped && default_drop.size() == 0 && dropped_alerts.size() == 0,
          "dropped attempts that never create tracked flows do not trigger connection-rate alerts");
}
} // namespace

int main() {
    config_validation();
    flow_filtering_and_threshold();
    window_episode_and_expiry();
    capacity_and_clock();
    firewall_integration();
    return failures == 0 ? 0 : 1;
}
