#include "detection_pipeline.hpp"
#include "stateful_firewall.hpp"

#include <cstdint>
#include <iostream>
#include <optional>
#include <string_view>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}
using namespace sentinel;

SecurityEvent make_event(std::uint8_t source_last, std::uint16_t source_port,
                         std::uint16_t destination_port, std::uint64_t timestamp,
                         std::uint8_t flags = 0x02, bool new_flow = true,
                         FlowDirection direction = FlowDirection::original) {
    SecurityEvent event{};
    event.timestamp_ms = timestamp;
    event.action = RuleAction::allow;
    event.reason = StateReason::rule_allow;
    event.new_flow = new_flow;
    event.flow = FlowKey{{10, 0, 0, source_last}, {10, 0, 1, 1}, source_port,
                         destination_port, 6};
    event.direction = direction;
    event.tcp_flags = flags;
    event.tcp_phase = new_flow ? TcpPhase::syn_sent : TcpPhase::established;
    return event;
}

DetectionConfig one_second_config() {
    DetectionConfig config;
    config.port_scan.window_ms = 1000;
    config.port_scan.port_threshold = 3;
    config.suspicious_syn.window_ms = 1000;
    config.suspicious_syn.buckets = 10;
    config.suspicious_syn.syn_threshold = 100;
    config.connection_rate.window_ms = 1000;
    config.connection_rate.buckets = 10;
    config.connection_rate.connection_threshold = 100;
    return config;
}

void false_positive_examples() {
    AlertLog busy_alerts(8);
    DetectionPipeline busy({}, busy_alerts);
    for (std::uint64_t i = 0; i < 99; ++i)
        busy.on_security_event(make_event(1, static_cast<std::uint16_t>(40000 + i), 443, i));
    check(busy_alerts.size() == 0,
          "99 fast connections to one service stay below default SYN and connection-rate thresholds");
    busy.on_security_event(make_event(1, 40099, 443, 99));
    check(busy_alerts.size() == 2 && busy_alerts.alerts()[0].kind == AlertKind::suspicious_syn &&
          busy_alerts.alerts()[1].kind == AlertKind::connection_rate &&
          busy_alerts.alerts()[0].observed == 100 && busy_alerts.alerts()[1].observed == 100 &&
          busy_alerts.alerts()[1].timestamp_ms == 99,
          "100 fast connections to one service trip SYN and rate thresholds but not port-scan threshold");
    check(busy.port_scan().size() == 1,
          "single-destination traffic remains one tracked port while rate alerts fire");

    AlertLog admin_alerts(8);
    DetectionPipeline admin({}, admin_alerts);
    for (std::uint64_t i = 0; i < 15; ++i)
        admin.on_security_event(make_event(2, static_cast<std::uint16_t>(50000 + i),
                                           static_cast<std::uint16_t>(8000 + i), 1000 + i));
    check(admin_alerts.size() == 1 && admin_alerts.alerts()[0].kind == AlertKind::port_scan &&
          admin_alerts.alerts()[0].observed == 15 && admin_alerts.alerts()[0].threshold == 15,
          "a 15-port client trips the default port-scan threshold even when other rates are low");

    AlertLog tuned_alerts(8);
    DetectionConfig tuned;
    tuned.port_scan.port_threshold = 16;
    DetectionPipeline tuned_pipeline(tuned, tuned_alerts);
    for (std::uint64_t i = 0; i < 15; ++i)
        tuned_pipeline.on_security_event(make_event(2, static_cast<std::uint16_t>(50000 + i),
            static_cast<std::uint16_t>(8000 + i), 1000 + i));
    check(tuned_alerts.size() == 0,
          "raising the configured port threshold avoids the 15-port false positive");

    AlertLog reply_alerts(8);
    DetectionPipeline replies({}, reply_alerts);
    for (std::uint64_t i = 0; i < 30; ++i)
        replies.on_security_event(make_event(3, 443, static_cast<std::uint16_t>(40000 + i), i,
                                             0x12, false, FlowDirection::reverse));
    check(reply_alerts.size() == 0,
          "reverse SYN/ACK replies count as neither port scans, suspicious SYNs nor new flows");
}

void false_negative_examples() {
    AlertLog slow_alerts(8);
    DetectionPipeline slow(one_second_config(), slow_alerts);
    constexpr std::uint16_t ports[] = {80, 443, 22, 8080};
    constexpr std::uint64_t times[] = {0, 500, 1000, 1500};
    for (std::size_t i = 0; i < 4; ++i)
        slow.on_security_event(make_event(1, static_cast<std::uint16_t>(50000 + i), ports[i], times[i]));
    check(slow_alerts.size() == 0 && slow.port_scan().size() == 1,
          "paced port scan below one-second thresholds evades all three detectors");

    AlertLog distributed_alerts(8);
    DetectionPipeline distributed({}, distributed_alerts);
    for (std::uint8_t source = 1; source <= 12; ++source) {
        distributed.on_security_event(make_event(source, 50000, 80, source));
        distributed.on_security_event(make_event(source, 50001, 443, source));
    }
    check(distributed_alerts.size() == 0 && distributed.port_scan().size() == 12,
          "distributed low-rate sources each below threshold evade per-source fan-out detection");

    AlertLog drop_alerts(8);
    DetectionPipeline dropped_pipeline({}, drop_alerts);
    StatefulFirewall default_drop({});
    default_drop.set_security_listener(&dropped_pipeline);
    ParsedIpv4Packet syn{};
    syn.ipv4.header.version = 4;
    syn.ipv4.header.source_address = Ipv4Address{10, 0, 0, 4};
    syn.ipv4.header.destination_address = Ipv4Address{10, 0, 0, 20};
    syn.ipv4.header.protocol = 6;
    syn.tcp.emplace();
    syn.tcp->source_port = 50000;
    syn.tcp->destination_port = 80;
    syn.tcp->flags = 0x02;
    syn.tcp->sequence_number = 100;
    for (std::uint64_t i = 0; i < 99; ++i) {
        syn.tcp->sequence_number = static_cast<std::uint32_t>(100 + i);
        const auto decision = default_drop.evaluate(syn, i);
        check(decision.action == RuleAction::drop && decision.reason == StateReason::default_drop,
              "default DROP preserves dropped SYN verdicts during rate evaluation");
    }
    check(drop_alerts.size() == 0 && default_drop.size() == 0,
          "99 dropped SYNs evade default suspicious-SYN and connection-rate thresholds");
    syn.tcp->sequence_number = 199;
    default_drop.evaluate(syn, 99);
    check(drop_alerts.size() == 1 && drop_alerts.alerts()[0].kind == AlertKind::suspicious_syn &&
          drop_alerts.alerts()[0].observed == 100 && drop_alerts.alerts()[0].threshold == 100 &&
          default_drop.size() == 0,
          "the 100th dropped SYN triggers only suspicious-SYN, not connection-rate, detection");
}
} // namespace

int main() {
    false_positive_examples();
    false_negative_examples();
    return failures == 0 ? 0 : 1;
}
