#include "detection_pipeline.hpp"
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

DetectionConfig test_config() {
    DetectionConfig config;
    config.port_scan.max_sources = 4;
    config.port_scan.window_ms = 1000;
    config.port_scan.port_threshold = 2;
    config.suspicious_syn.max_sources = 4;
    config.suspicious_syn.window_ms = 1000;
    config.suspicious_syn.buckets = 10;
    config.suspicious_syn.syn_threshold = 3;
    config.connection_rate.max_sources = 4;
    config.connection_rate.window_ms = 1000;
    config.connection_rate.buckets = 10;
    config.connection_rate.connection_threshold = 4;
    return config;
}

SecurityEvent make_event(std::uint8_t source_last, std::uint16_t destination_port,
                         std::uint64_t timestamp, std::uint8_t flags = 0x02,
                         bool new_flow = true) {
    SecurityEvent event{};
    event.timestamp_ms = timestamp;
    event.action = RuleAction::allow;
    event.reason = StateReason::rule_allow;
    event.new_flow = new_flow;
    event.flow = FlowKey{{10, 0, 0, source_last}, {10, 0, 1, 1}, 50000, destination_port, 6};
    event.direction = FlowDirection::original;
    event.tcp_flags = flags;
    event.tcp_phase = TcpPhase::syn_sent;
    return event;
}

void config_validation_and_thresholds() {
    AlertLog defaults_log(4);
    DetectionPipeline defaults(validate_detection_config({}), defaults_log);
    check(defaults.port_scan().max_sources() == 4096 &&
          defaults.port_scan().window_ms() == 10000 &&
          defaults.port_scan().port_threshold() == 15 &&
          defaults.suspicious_syn().max_sources() == 4096 &&
          defaults.suspicious_syn().window_ms() == 10000 &&
          defaults.suspicious_syn().buckets() == 10 &&
          defaults.suspicious_syn().syn_threshold() == 100 &&
          defaults.connection_rate().max_sources() == 4096 &&
          defaults.connection_rate().window_ms() == 10000 &&
          defaults.connection_rate().buckets() == 10 &&
          defaults.connection_rate().connection_threshold() == 100,
          "validated defaults configure all three detectors with documented limits");
    auto invalid = [&](DetectionConfig candidate, std::string_view message) {
        bool validate_threw = false;
        try { (void)validate_detection_config(candidate); }
        catch (const std::invalid_argument&) { validate_threw = true; }
        bool construct_threw = false;
        try { DetectionPipeline pipeline(candidate, defaults_log); }
        catch (const std::invalid_argument&) { construct_threw = true; }
        check(validate_threw && construct_threw, message);
    };
    auto config = test_config();
    config.port_scan.port_threshold = 1;
    invalid(config, "pipeline rejects invalid port-scan threshold");
    config = test_config();
    config.suspicious_syn.syn_threshold = 1;
    invalid(config, "pipeline rejects invalid suspicious-SYN threshold");
    config = test_config();
    config.connection_rate.connection_threshold = 1;
    invalid(config, "pipeline rejects invalid connection-rate threshold");
    config = test_config();
    config.port_scan.window_ms = 0;
    invalid(config, "pipeline rejects zero port-scan window");

    AlertLog high_log(4);
    DetectionConfig high;
    high.port_scan.port_threshold = 5;
    high.suspicious_syn.syn_threshold = 5;
    high.connection_rate.connection_threshold = 5;
    DetectionPipeline pipeline(high, high_log);
    for (std::uint64_t i = 0; i < 4; ++i)
        pipeline.on_security_event(make_event(1, static_cast<std::uint16_t>(80 + i), i));
    check(high_log.size() == 0 && pipeline.port_scan().size() == 1 &&
          pipeline.suspicious_syn().size() == 1 && pipeline.connection_rate().size() == 1,
          "higher configured thresholds suppress alerts below their limits");
}

void fan_out_ordering_and_expiry() {
    AlertLog alerts(8);
    auto config = test_config();
    DetectionPipeline pipeline(config, alerts);
    pipeline.on_security_event(make_event(1, 80, 0));
    pipeline.on_security_event(make_event(1, 443, 1));
    check(alerts.size() == 1 && alerts.alerts()[0].kind == AlertKind::port_scan &&
          alerts.alerts()[0].timestamp_ms == 1 && alerts.alerts()[0].observed == 2,
          "fan-out at port threshold emits port-scan alert first");
    pipeline.on_security_event(make_event(1, 22, 2));
    check(alerts.size() == 2 && alerts.alerts()[1].kind == AlertKind::suspicious_syn &&
          alerts.alerts()[1].observed == 3 && alerts.alerts()[1].timestamp_ms == 2,
          "same events drive suspicious-SYN threshold independently");
    pipeline.on_security_event(make_event(1, 22, 3, 0x10, false));
    pipeline.on_security_event(make_event(1, 8080, 4));
    check(alerts.size() == 3 && alerts.alerts()[2].kind == AlertKind::connection_rate &&
          alerts.alerts()[2].observed == 4 && alerts.alerts()[2].timestamp_ms == 4,
          "admitted new flows trigger connection-rate threshold without duplicate alerts");
    check(pipeline.port_scan().port_threshold() == 2 &&
          pipeline.suspicious_syn().syn_threshold() == 3 &&
          pipeline.suspicious_syn().alerted_sources() == 1 &&
          pipeline.connection_rate().connection_threshold() == 4 &&
          pipeline.connection_rate().alerted_sources() == 1,
          "pipeline accessors expose configured thresholds and detector state");

    bool threw = false;
    try { pipeline.expire(3); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw && alerts.size() == 3 && pipeline.port_scan().size() == 1 &&
          pipeline.suspicious_syn().size() == 1 && pipeline.connection_rate().size() == 1,
          "backward expiry throws before mutating any detector");
    check(pipeline.expire(1004) == 3 && pipeline.port_scan().size() == 0 &&
          pipeline.suspicious_syn().size() == 0 && pipeline.connection_rate().size() == 0 &&
          pipeline.suspicious_syn().alerted_sources() == 0 &&
          pipeline.connection_rate().alerted_sources() == 0,
          "pipeline expiry reclaims entries from all three detectors");
}

ParsedIpv4Packet tcp_syn(std::uint16_t source_port, std::uint16_t destination_port,
                         std::uint32_t seq) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = Ipv4Address{10, 0, 0, 1};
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
    DetectionConfig config;
    config.port_scan.max_sources = 4;
    config.port_scan.window_ms = 10000;
    config.port_scan.port_threshold = 2;
    config.suspicious_syn.max_sources = 4;
    config.suspicious_syn.window_ms = 10000;
    config.suspicious_syn.buckets = 10;
    config.suspicious_syn.syn_threshold = 2;
    config.connection_rate.max_sources = 4;
    config.connection_rate.window_ms = 10000;
    config.connection_rate.buckets = 10;
    config.connection_rate.connection_threshold = 2;
    DetectionPipeline pipeline(config, alerts);
    Rule allow;
    allow.protocol = 6;
    allow.action = RuleAction::allow;
    StatefulFirewall observed({allow});
    StatefulFirewall baseline({allow});
    observed.set_security_listener(&pipeline);
    const auto decision1 = observed.evaluate(tcp_syn(50000, 80, 100), 0);
    const auto decision2 = observed.evaluate(tcp_syn(50001, 443, 200), 1);
    baseline.evaluate(tcp_syn(50000, 80, 100), 0);
    baseline.evaluate(tcp_syn(50001, 443, 200), 1);
    check(decision1.action == RuleAction::allow && decision2.action == RuleAction::allow &&
          observed.size() == baseline.size() && observed.size() == 2,
          "pipeline listener leaves firewall verdicts and tracked flows unchanged");
    check(alerts.size() == 3 && alerts.alerts()[0].kind == AlertKind::port_scan &&
          alerts.alerts()[1].kind == AlertKind::suspicious_syn &&
          alerts.alerts()[2].kind == AlertKind::connection_rate &&
          alerts.alerts()[0].observed == 2 && alerts.alerts()[1].observed == 2 &&
          alerts.alerts()[2].observed == 2 && alerts.alerts()[2].timestamp_ms == 1,
          "single firewall listener fans out to all three detectors");

    auto reply = tcp_syn(80, 50000, 900);
    reply.ipv4.header.source_address = Ipv4Address{10, 0, 0, 20};
    reply.ipv4.header.destination_address = Ipv4Address{10, 0, 0, 1};
    reply.tcp->flags = 0x12;
    reply.tcp->acknowledgment_number = 101;
    const auto reply_decision = observed.evaluate(reply, 2);
    check(reply_decision.action == RuleAction::allow && alerts.size() == 3,
          "tracked reply through pipeline produces no duplicate alert");
}
} // namespace

int main() {
    config_validation_and_thresholds();
    fan_out_ordering_and_expiry();
    firewall_integration();
    return failures == 0 ? 0 : 1;
}
