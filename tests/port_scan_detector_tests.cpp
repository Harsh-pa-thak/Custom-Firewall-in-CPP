#include "port_scan_detector.hpp"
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

SecurityEvent make_event(std::uint8_t source_last, std::uint16_t port, std::uint64_t timestamp,
                         std::optional<FlowDirection> direction =
                             FlowDirection::original,
                         std::uint8_t protocol = 6, bool with_flow = true) {
    SecurityEvent event{};
    event.timestamp_ms = timestamp;
    event.action = RuleAction::drop;
    event.reason = StateReason::rule_drop;
    if (with_flow) {
        event.flow = FlowKey{{10, 0, 0, source_last}, {10, 0, 1, 1}, 50000, port, protocol};
        event.direction = direction;
    }
    return event;
}

void config_validation() {
    AlertLog alerts(4);
    PortScanDetector defaults(PortScanConfig{}, alerts);
    check(defaults.max_sources() == 4096 && defaults.window_ms() == 10000 &&
          defaults.port_threshold() == 15 && defaults.size() == 0 &&
          defaults.capacity_refusals() == 0 && defaults.clock_regressions() == 0 &&
          defaults.alert_log_failures() == 0,
          "default port-scan configuration has 4096 sources, 10 s window and threshold 15");
    PortScanConfig config;
    config.max_sources = PortScanDetector::max_sources_limit;
    config.port_threshold = 2;
    PortScanDetector minimum_threshold(config, alerts);
    check(minimum_threshold.max_sources() == 65536 && minimum_threshold.port_threshold() == 2,
          "maximum source capacity and minimum threshold accepted");
    config.max_sources = 0;
    config.port_threshold = PortScanDetector::max_port_threshold;
    PortScanDetector maximum_threshold(config, alerts);
    check(maximum_threshold.max_sources() == 0 && maximum_threshold.port_threshold() == 65536,
          "zero source capacity and maximum threshold accepted");
    auto invalid = [&](PortScanConfig candidate, std::string_view message) {
        bool threw = false;
        try { PortScanDetector detector(candidate, alerts); }
        catch (const std::invalid_argument&) { threw = true; }
        check(threw, message);
    };
    config = {}; config.max_sources = PortScanDetector::max_sources_limit + 1;
    invalid(config, "source limit above 65536 rejected");
    config = {}; config.window_ms = 0;
    invalid(config, "zero scan window rejected");
    config = {}; config.port_threshold = 0;
    invalid(config, "zero threshold rejected");
    config = {}; config.port_threshold = 1;
    invalid(config, "single-port threshold rejected");
    config = {}; config.port_threshold = PortScanDetector::max_port_threshold + 1;
    invalid(config, "threshold above 65536 rejected");
}

void fan_out_and_distinctness() {
    AlertLog log(8);
    PortScanConfig config;
    config.max_sources = 4;
    config.window_ms = 10000;
    config.port_threshold = 3;
    PortScanDetector detector(config, log);
    detector.on_security_event(make_event(1, 80, 0));
    detector.on_security_event(make_event(1, 80, 1));
    detector.on_security_event(make_event(1, 443, 2));
    check(log.size() == 0 && detector.size() == 1,
          "repeated packets to one port do not increase distinct ports");
    detector.on_security_event(make_event(1, 22, 3));
    check(log.size() == 1 && detector.size() == 1, "third distinct port produces one alert");
    if (log.size() == 1) {
        const auto& alert = log.alerts()[0];
        check(alert.timestamp_ms == 3 && alert.kind == AlertKind::port_scan &&
              alert.source_address == Ipv4Address{10, 0, 0, 1} && alert.observed == 3 &&
              alert.threshold == 3 && alert.window_ms == 10000,
              "port-scan alert carries timestamp, source, observed, threshold and window");
    } else check(false, "missing first port-scan alert");
    detector.on_security_event(make_event(1, 8080, 4));
    detector.on_security_event(make_event(1, 53, 5));
    check(log.size() == 1, "additional ports do not duplicate an active episode alert");

    detector.on_security_event(make_event(2, 80, 6));
    detector.on_security_event(make_event(2, 443, 7));
    check(log.size() == 1, "second source below threshold does not alert");
    detector.on_security_event(make_event(2, 53, 8));
    check(log.size() == 2 && log.alerts()[1].source_address == Ipv4Address{10, 0, 0, 2} &&
          log.alerts()[1].observed == 3 && log.alerts()[1].timestamp_ms == 8,
          "second source tracks and alerts independently");

    detector.on_security_event(make_event(3, 80, 9, FlowDirection::reverse));
    detector.on_security_event(make_event(3, 443, 10, FlowDirection::reverse));
    detector.on_security_event(make_event(3, 22, 11, FlowDirection::reverse));
    check(log.size() == 2 && detector.size() == 2,
          "reverse-direction reply events do not count as scan fan-out");

    detector.on_security_event(make_event(4, 80, 12, std::nullopt, 6, false));
    detector.on_security_event(make_event(4, 80, 13, std::nullopt, 1));
    detector.on_security_event(make_event(4, 443, 14, std::nullopt, 1));
    detector.on_security_event(make_event(4, 22, 15, std::nullopt, 1));
    check(log.size() == 2 && detector.size() == 2,
          "flowless and non-TCP/UDP events are ignored");

    detector.on_security_event(make_event(5, 0, 16, std::nullopt, 17));
    detector.on_security_event(make_event(5, 65535, 17, std::nullopt, 17));
    detector.on_security_event(make_event(5, 0, 18, std::nullopt, 17));
    check(log.size() == 2 && detector.size() == 3,
          "dropped events and edge destination ports count once per distinct port");
    detector.on_security_event(make_event(5, 1, 19, std::nullopt, 17));
    check(log.size() == 3 && log.alerts()[2].source_address == Ipv4Address{10, 0, 0, 5} &&
          log.alerts()[2].observed == 3 && log.alerts()[2].timestamp_ms == 19,
          "UDP port zero and edge ports complete a fan-out alert");
}

void window_boundary_and_expiry() {
    AlertLog log(8);
    PortScanConfig config;
    config.max_sources = 4;
    config.window_ms = 1000;
    config.port_threshold = 3;
    PortScanDetector detector(config, log);
    detector.on_security_event(make_event(1, 80, 0));
    detector.on_security_event(make_event(1, 443, 500));
    detector.on_security_event(make_event(1, 80, 1000));
    check(log.size() == 0,
          "port at exact window boundary expires before the next event is counted");
    detector.on_security_event(make_event(1, 22, 1000));
    check(log.size() == 1 && log.alerts()[0].timestamp_ms == 1000 &&
          log.alerts()[0].observed == 3,
          "event at boundary completes a fresh distinct-port fan-out");
    check(detector.expire(1499) == 0 && detector.size() == 1,
          "expire preserves entries while tracked ports remain in the window");
    check(detector.expire(2000) == 1 && detector.size() == 0,
          "expire removes an entry when all tracked ports reach the window boundary");
    detector.on_security_event(make_event(1, 81, 2001));
    detector.on_security_event(make_event(1, 82, 2002));
    detector.on_security_event(make_event(1, 83, 2003));
    check(log.size() == 2 && log.alerts()[1].timestamp_ms == 2003,
          "fresh episode alerts again after an entry expires");
    bool threw = false;
    try { detector.expire(2002); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw && log.size() == 2 && detector.size() == 1,
          "backward expire throws and preserves detector state");

    AlertLog episode_log(8);
    PortScanDetector episode(config, episode_log);
    episode.on_security_event(make_event(1, 80, 0));
    episode.on_security_event(make_event(1, 81, 1));
    episode.on_security_event(make_event(1, 82, 2));
    check(episode_log.size() == 1, "episode alert emitted");
    episode.on_security_event(make_event(1, 82, 900));
    episode.on_security_event(make_event(1, 83, 1000));
    check(episode_log.size() == 1,
          "refreshed and replacement ports suppress duplicate alert in the same episode");
    check(episode.expire(1900) == 0 && episode.size() == 1,
          "entry stays while replacement port remains live");
    check(episode.expire(2000) == 1 && episode.size() == 0,
          "alerted episode ends only when all tracked ports expire");
    episode.on_security_event(make_event(1, 84, 2001));
    episode.on_security_event(make_event(1, 85, 2002));
    episode.on_security_event(make_event(1, 86, 2003));
    check(episode_log.size() == 2, "new episode after expiry alerts again");
}

void capacity_and_failures() {
    AlertLog log(1);
    PortScanConfig config;
    config.max_sources = 1;
    config.window_ms = 1000;
    config.port_threshold = 2;
    PortScanDetector detector(config, log);
    detector.on_security_event(make_event(1, 80, 0));
    detector.on_security_event(make_event(2, 80, 1));
    check(detector.capacity_refusals() == 1 && detector.size() == 1 && log.size() == 0,
          "new source refused when source capacity is full");
    detector.on_security_event(make_event(1, 443, 2));
    check(log.size() == 1 && detector.size() == 1,
          "existing source still alerts while source table is full");
    detector.on_security_event(make_event(2, 443, 3));
    detector.on_security_event(make_event(2, 22, 4));
    check(detector.capacity_refusals() == 3 && log.size() == 1,
          "refused source events remain refused and counted");

    AlertLog tiny(1);
    config.max_sources = 2;
    PortScanDetector full_log_detector(config, tiny);
    full_log_detector.on_security_event(make_event(1, 80, 0));
    full_log_detector.on_security_event(make_event(1, 443, 1));
    check(tiny.size() == 1 && full_log_detector.alert_log_failures() == 0,
          "first alert stored in bounded alert log");
    full_log_detector.on_security_event(make_event(2, 80, 2));
    full_log_detector.on_security_event(make_event(2, 443, 3));
    check(tiny.size() == 1 && tiny.dropped() == 1 &&
          full_log_detector.alert_log_failures() == 1,
          "full alert log rejection is counted without dropping detector state");

    AlertLog zero_alerts(2);
    config.max_sources = 0;
    PortScanDetector disabled(config, zero_alerts);
    disabled.on_security_event(make_event(1, 80, 0));
    check(disabled.size() == 0 && disabled.capacity_refusals() == 1 &&
          zero_alerts.size() == 0, "zero source capacity refuses every source");

    AlertLog reusable_alerts(4);
    config.max_sources = 1;
    PortScanDetector reusable(config, reusable_alerts);
    reusable.on_security_event(make_event(1, 80, 0));
    reusable.on_security_event(make_event(1, 443, 1));
    reusable.on_security_event(make_event(2, 80, 2));
    check(reusable.capacity_refusals() == 1, "capacity refusal recorded before expiry");
    check(reusable.expire(1001) == 1 && reusable.size() == 0,
          "expire frees the source slot");
    reusable.on_security_event(make_event(2, 80, 1002));
    reusable.on_security_event(make_event(2, 443, 1003));
    check(reusable_alerts.size() == 2 && reusable.capacity_refusals() == 1,
          "reclaimed slot admits and alerts for a new source");
}

void clock_semantics() {
    AlertLog log(8);
    PortScanConfig config;
    config.max_sources = 4;
    config.window_ms = 1000;
    config.port_threshold = 2;
    PortScanDetector detector(config, log);
    detector.on_security_event(make_event(1, 80, 100));
    detector.on_security_event(make_event(1, 443, 99));
    check(detector.clock_regressions() == 1 && log.size() == 0,
          "earlier event timestamp is rejected");
    detector.on_security_event(make_event(1, 443, 100));
    check(log.size() == 1 && log.alerts()[0].timestamp_ms == 100,
          "equal timestamp is accepted and completes fan-out");
    detector.on_security_event(make_event(1, 22, 200, std::nullopt, 6, false));
    detector.on_security_event(make_event(2, 80, 199));
    check(detector.clock_regressions() == 2 && detector.size() == 1 && log.size() == 1,
          "flowless event advances the shared clock and rejects earlier source events");
    bool threw = false;
    try { detector.expire(199); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw && detector.size() == 1 && log.size() == 1,
          "backward expire throws and leaves entries intact");
    check(detector.expire(1200) == 1 && detector.size() == 0,
          "expire removes source after its ports cross the window boundary");
}

ParsedIpv4Packet tcp_syn(std::uint16_t port, std::uint32_t seq, std::uint8_t source_last) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = Ipv4Address{10, 0, 0, source_last};
    packet.ipv4.header.destination_address = Ipv4Address{10, 0, 0, 20};
    packet.ipv4.header.protocol = 6;
    packet.tcp.emplace();
    packet.tcp->source_port = 50000;
    packet.tcp->destination_port = port;
    packet.tcp->flags = 0x02;
    packet.tcp->sequence_number = seq;
    return packet;
}

std::vector<Rule> allow_tcp() {
    Rule rule;
    rule.protocol = 6;
    rule.action = RuleAction::allow;
    return {rule};
}

bool same_decision(const StateDecision& left, const StateDecision& right) {
    return left.action == right.action && left.reason == right.reason &&
           left.rule_index == right.rule_index && left.direction == right.direction &&
           left.tcp_phase == right.tcp_phase && left.tcp_error == right.tcp_error;
}

void firewall_integration() {
    AlertLog alerts(8);
    PortScanConfig config;
    config.max_sources = 4;
    config.window_ms = 10000;
    config.port_threshold = 3;
    PortScanDetector detector(config, alerts);
    StatefulFirewall observed(allow_tcp());
    StatefulFirewall baseline(allow_tcp());
    observed.set_security_listener(&detector);
    const std::vector<std::uint16_t> ports{22, 80, 443};
    bool equal = true;
    for (std::size_t i = 0; i < ports.size(); ++i) {
        const auto with_listener = observed.evaluate(tcp_syn(ports[i], 100, 1), i);
        const auto without_listener = baseline.evaluate(tcp_syn(ports[i], 100, 1), i);
        equal &= same_decision(with_listener, without_listener);
    }
    check(equal && observed.size() == baseline.size() && observed.size() == 3,
          "detector listener does not change stateful verdicts or tracked flows");
    check(alerts.size() == 1, "stateful firewall events produce one port-scan alert");
    if (alerts.size() == 1) {
        const auto& alert = alerts.alerts()[0];
        check(alert.kind == AlertKind::port_scan &&
              alert.source_address == Ipv4Address{10, 0, 0, 1} && alert.observed == 3 &&
              alert.threshold == 3 && alert.window_ms == 10000 && alert.timestamp_ms == 2,
              "firewall-sourced alert reports expected fields");
    } else check(false, "missing firewall-sourced alert");

    AlertLog dropped_alerts(8);
    PortScanDetector dropped_detector(config, dropped_alerts);
    StatefulFirewall default_drop({});
    default_drop.set_security_listener(&dropped_detector);
    for (std::size_t i = 0; i < ports.size(); ++i) {
        const auto decision = default_drop.evaluate(tcp_syn(ports[i], 100, 2), 10 + i);
        check(decision.action == RuleAction::drop && decision.reason == StateReason::default_drop,
              "default DROP remains unchanged for scan packets");
    }
    check(default_drop.size() == 0 && dropped_alerts.size() == 1 &&
          dropped_alerts.alerts()[0].source_address == Ipv4Address{10, 0, 0, 2} &&
          dropped_alerts.alerts()[0].timestamp_ms == 12 && dropped_alerts.alerts()[0].observed == 3,
          "dropped SYN fan-out still produces an advisory alert");
}
} // namespace

int main() {
    config_validation();
    fan_out_and_distinctness();
    window_boundary_and_expiry();
    capacity_and_failures();
    clock_semantics();
    firewall_integration();
    return failures == 0 ? 0 : 1;
}
