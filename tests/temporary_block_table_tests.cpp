#include "port_scan_detector.hpp"
#include "stateful_firewall.hpp"
#include "temporary_block_table.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <string_view>
#include <vector>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}
using namespace sentinel;

std::vector<Ipv4Cidr> allowlist_with(std::size_t count) {
    std::vector<Ipv4Cidr> allowlist;
    allowlist.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
        allowlist.emplace_back(Ipv4Address{10, 1, static_cast<std::uint8_t>(i / 256),
                                           static_cast<std::uint8_t>(i % 256)});
    return allowlist;
}

void config_validation_and_defaults() {
    TemporaryBlockTable disabled;
    check(!disabled.enabled() && disabled.max_entries() == 1024 &&
          disabled.block_duration_ms() == 60000 && disabled.allowlist_size() == 0 &&
          disabled.size() == 0,
          "temporary block defaults to disabled with bounded defaults");
    check(disabled.block(Ipv4Address{10, 0, 0, 1}, 10) == BlockResult::disabled &&
          !disabled.is_blocked(Ipv4Address{10, 0, 0, 1}, 10) && disabled.size() == 0,
          "disabled table refuses blocks and never blocks traffic");
    check(std::string_view(block_result_name(BlockResult::blocked)) == "blocked" &&
          std::string_view(block_result_name(BlockResult::disabled)) == "disabled" &&
          std::string_view(block_result_name(BlockResult::allowlisted)) == "allowlisted" &&
          std::string_view(block_result_name(BlockResult::full)) == "full" &&
          std::string_view(block_result_name(BlockResult::clock_regression)) == "clock_regression",
          "block results have explicit names");

    TemporaryBlockConfig config;
    config.enabled = true;
    config.max_entries = TemporaryBlockTable::max_entries_limit;
    config.block_duration_ms = 1;
    config.allowlist = allowlist_with(TemporaryBlockTable::max_allowlist_entries);
    TemporaryBlockTable maximum(config);
    check(maximum.enabled() && maximum.max_entries() == 65536 &&
          maximum.block_duration_ms() == 1 &&
          maximum.allowlist_size() == TemporaryBlockTable::max_allowlist_entries,
          "maximum block capacity, minimum duration and maximum allowlist accepted");
    auto invalid = [&](TemporaryBlockConfig candidate, std::string_view message) {
        bool threw = false;
        try { TemporaryBlockTable table(candidate); }
        catch (const std::invalid_argument&) { threw = true; }
        check(threw, message);
    };
    config = {}; config.max_entries = TemporaryBlockTable::max_entries_limit + 1;
    invalid(config, "block capacity above 65536 rejected");
    config = {}; config.block_duration_ms = 0;
    invalid(config, "zero block duration rejected");
    config = {}; config.allowlist = allowlist_with(TemporaryBlockTable::max_allowlist_entries + 1);
    invalid(config, "allowlist above 4096 entries rejected");
}

void blocking_allowlist_and_refresh() {
    TemporaryBlockConfig config;
    config.enabled = true;
    config.max_entries = 2;
    config.block_duration_ms = 100;
    config.allowlist.emplace_back(Ipv4Address{10, 0, 0, 3});
    config.allowlist.emplace_back(Ipv4Address{10, 0, 0, 128}, 25);
    TemporaryBlockTable table(config);
    check(table.is_allowlisted(Ipv4Address{10, 0, 0, 3}) &&
          table.is_allowlisted(Ipv4Address{10, 0, 0, 200}) &&
          !table.is_allowlisted(Ipv4Address{10, 0, 0, 127}),
          "exact and CIDR allowlist entries match sources");
    check(table.block(Ipv4Address{10, 0, 0, 3}, 10) == BlockResult::allowlisted &&
          table.block(Ipv4Address{10, 0, 0, 200}, 10) == BlockResult::allowlisted &&
          !table.is_blocked(Ipv4Address{10, 0, 0, 3}, 10) && table.size() == 0,
          "allowlisted sources are never blocked or stored");

    const Ipv4Address source{10, 0, 0, 1};
    const Ipv4Address other{10, 0, 0, 2};
    check(table.block(source, 10) == BlockResult::blocked && table.is_blocked(source, 10) &&
          table.is_blocked(source, 109) && !table.is_blocked(source, 110),
          "blocked source is active strictly before expiry");
    check(table.block(source, 50) == BlockResult::blocked && table.size() == 1 &&
          table.is_blocked(source, 149) && !table.is_blocked(source, 150),
          "reblocking refreshes expiry without duplicating an entry");
    check(table.block(other, 60) == BlockResult::blocked && table.size() == 2 &&
          table.is_blocked(other, 159) && !table.is_blocked(other, 160),
          "independent sources receive independent expiries");
    check(table.block(Ipv4Address{10, 0, 0, 4}, 60) == BlockResult::full &&
          table.size() == 2 && !table.is_blocked(Ipv4Address{10, 0, 0, 4}, 60),
          "full block table refuses new sources without eviction");
    check(table.block(source, 70) == BlockResult::blocked && table.size() == 2,
          "existing blocked source can still refresh while table is full");
    check(table.expire(149) == 0 && table.size() == 2,
          "expiry keeps unexpired block entries");
    check(table.expire(160) == 1 && table.size() == 1 && !table.is_blocked(other, 160) &&
          table.is_blocked(source, 160),
          "expiry removes source at its latest expiry boundary");
    check(table.expire(169) == 0 && table.size() == 1,
          "refreshed source remains until its refreshed expiry");
    check(table.expire(170) == 1 && table.size() == 0,
          "expiry removes source at refreshed boundary");
    check(table.block(other, 200) == BlockResult::blocked && table.size() == 1 &&
          table.unblock(other) && table.size() == 0 && !table.is_blocked(other, 200) &&
          !table.unblock(other),
          "unblock removes an entry once and reports missing entries");

    TemporaryBlockConfig zero_config;
    zero_config.enabled = true;
    zero_config.max_entries = 0;
    zero_config.block_duration_ms = 100;
    TemporaryBlockTable zero(zero_config);
    check(zero.block(source, 0) == BlockResult::full && zero.size() == 0,
          "zero block capacity refuses every block");

    TemporaryBlockConfig saturated_config;
    saturated_config.enabled = true;
    saturated_config.max_entries = 1;
    saturated_config.block_duration_ms = std::numeric_limits<std::uint64_t>::max();
    TemporaryBlockTable saturated(saturated_config);
    const auto near_max = std::numeric_limits<std::uint64_t>::max() - 10;
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    check(saturated.block(source, near_max) == BlockResult::blocked &&
          saturated.is_blocked(source, maximum - 1) &&
          saturated.expire(maximum) == 1 && saturated.size() == 0,
          "expiry addition saturates instead of overflowing");
}

void clock_semantics() {
    TemporaryBlockConfig config;
    config.enabled = true;
    config.max_entries = 2;
    config.block_duration_ms = 100;
    TemporaryBlockTable table(config);
    const Ipv4Address source{10, 0, 0, 1};
    const Ipv4Address other{10, 0, 0, 2};
    check(table.block(source, 100) == BlockResult::blocked, "initial block records clock");
    check(table.block(other, 99) == BlockResult::clock_regression && table.size() == 1 &&
          !table.is_blocked(other, 99),
          "backward block timestamp is rejected without adding state");
    check(table.block(other, 100) == BlockResult::blocked && table.size() == 2,
          "equal timestamp is accepted");
    bool threw = false;
    try { table.expire(99); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw && table.size() == 2 && table.is_blocked(source, 150),
          "backward expire throws and preserves block state");
    check(table.expire(200) == 2 && table.size() == 0,
          "forward expire reclaims both expired entries");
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

std::vector<Rule> allow_udp_drop_source2() {
    Rule allow;
    allow.protocol = 17;
    allow.action = RuleAction::allow;
    Rule drop;
    drop.source_address.emplace(Ipv4Address{10, 0, 0, 2});
    drop.protocol = 17;
    drop.action = RuleAction::drop;
    return {allow, drop};
}

void firewall_policy_integration() {
    TemporaryBlockTable none;
    StatefulFirewall plain(allow_udp_drop_source2());
    plain.set_temporary_block_table(&none);
    const auto plain_decision = plain.evaluate(udp_packet(1, 50000, 80), 10);
    check(plain_decision.action == RuleAction::allow && plain_decision.reason == StateReason::rule_allow &&
          plain.size() == 1 && none.block(Ipv4Address{10, 0, 0, 1}, 10) == BlockResult::disabled,
          "attaching a disabled table leaves verdicts unchanged");

    TemporaryBlockConfig config;
    config.enabled = true;
    config.max_entries = 4;
    config.block_duration_ms = 100;
    config.allowlist.emplace_back(Ipv4Address{10, 0, 0, 3});
    TemporaryBlockTable blocks(config);
    StatefulFirewall firewall(allow_udp_drop_source2());
    firewall.set_temporary_block_table(&blocks);
    const auto existing = firewall.evaluate(udp_packet(1, 50000, 80), 10);
    check(existing.action == RuleAction::allow && firewall.size() == 1,
          "allowed source establishes a flow before temporary blocking");
    check(blocks.block(Ipv4Address{10, 0, 0, 1}, 10) == BlockResult::blocked,
          "explicitly enabled table blocks an alerted source");
    const auto blocked = firewall.evaluate(udp_packet(1, 50000, 80), 11);
    check(blocked.action == RuleAction::drop && blocked.reason == StateReason::temporary_block &&
          !blocked.rule_index && firewall.size() == 0,
          "temporary block overrides ALLOW and erases the matching tracked flow");
    const auto blocked_new = firewall.evaluate(udp_packet(1, 50001, 443), 12);
    check(blocked_new.action == RuleAction::drop && blocked_new.reason == StateReason::temporary_block &&
          firewall.size() == 0,
          "new flows from blocked source are dropped before tracking");
    check(blocks.block(Ipv4Address{10, 0, 0, 2}, 12) == BlockResult::blocked,
          "source with explicit drop rule can be added to block table");
    const auto explicit_drop = firewall.evaluate(udp_packet(2, 50000, 80), 13);
    check(explicit_drop.action == RuleAction::drop && explicit_drop.reason == StateReason::rule_drop &&
          explicit_drop.rule_index == 1,
          "explicit DROP provenance takes precedence over temporary block");
    check(blocks.block(Ipv4Address{10, 0, 0, 3}, 13) == BlockResult::allowlisted,
          "allowlisted source cannot be temporarily blocked");
    const auto allowlisted = firewall.evaluate(udp_packet(3, 50000, 80), 14);
    check(allowlisted.action == RuleAction::allow && allowlisted.reason == StateReason::rule_allow &&
          firewall.size() == 1,
          "allowlisted source still follows normal ALLOW policy");
    const auto expired = firewall.evaluate(udp_packet(1, 50002, 443), 110);
    check(expired.action == RuleAction::allow && blocks.is_blocked(Ipv4Address{10, 0, 0, 1}, 110) == false &&
          blocks.is_blocked(Ipv4Address{10, 0, 0, 2}, 110) && blocks.size() == 2,
          "temporary block stops applying at exact expiry before table reclamation");
    check(blocks.expire(110) == 1 && blocks.size() == 1 &&
          blocks.expire(112) == 1 && blocks.size() == 0,
          "expired temporary blocks are reclaimed individually by explicit expiry");
}

void detector_alert_to_block_scenario() {
    AlertLog alerts(4);
    PortScanConfig scan_config;
    scan_config.max_sources = 4;
    scan_config.window_ms = 10000;
    scan_config.port_threshold = 2;
    PortScanDetector detector(scan_config, alerts);
    Rule allow;
    allow.protocol = 17;
    allow.action = RuleAction::allow;
    StatefulFirewall firewall({allow});
    firewall.set_security_listener(&detector);
    const auto first = firewall.evaluate(udp_packet(2, 50000, 80), 0);
    const auto second = firewall.evaluate(udp_packet(2, 50000, 443), 1);
    check(first.action == RuleAction::allow && second.action == RuleAction::allow &&
          alerts.size() == 1 && alerts.alerts()[0].kind == AlertKind::port_scan,
          "alert-only detection produces advisory alert without changing verdicts");
    TemporaryBlockConfig config;
    config.enabled = true;
    config.block_duration_ms = 1000;
    TemporaryBlockTable blocks(config);
    const auto& alert = alerts.alerts()[0];
    check(blocks.block(alert.source_address, alert.timestamp_ms) == BlockResult::blocked,
          "alert source can be explicitly blocked using alert timestamp");
    firewall.set_temporary_block_table(&blocks);
    const auto dropped = firewall.evaluate(udp_packet(2, 50000, 80), 2);
    check(dropped.action == RuleAction::drop && dropped.reason == StateReason::temporary_block &&
          firewall.size() == 1,
          "temporary block applies after alert and erases matching active flow");
    const auto still_blocked = firewall.evaluate(udp_packet(2, 50001, 22), 1001 - 1);
    check(still_blocked.action == RuleAction::drop && still_blocked.reason == StateReason::temporary_block,
          "block remains active immediately before expiry");
    const auto allowed_again = firewall.evaluate(udp_packet(2, 50001, 22), 1001);
    check(allowed_again.action == RuleAction::allow && blocks.expire(1001) == 1 &&
          blocks.size() == 0,
          "traffic is allowed again and block state reclaimed at expiry");
}
} // namespace

int main() {
    config_validation_and_defaults();
    blocking_allowlist_and_refresh();
    clock_semantics();
    firewall_policy_integration();
    detector_alert_to_block_scenario();
    return failures == 0 ? 0 : 1;
}
