#include "policy_manager.hpp"
#include "frame_parser.hpp"
#include "rule_parser.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

int failures = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

using namespace sentinel;

Rule parse_rule_line(std::string_view line) {
    auto parsed = parse_rule_configuration("default block\n" + std::string(line));
    const auto* configuration = std::get_if<RuleConfiguration>(&parsed);
    if (!configuration || configuration->rules.size() != 1)
        throw std::runtime_error("invalid rule fixture");
    return configuration->rules.front();
}

const ManagedRule* rule_of(const RuleMutationResult& result) {
    return std::get_if<ManagedRule>(&result);
}

const RuleStoreError* error_of(const RuleMutationResult& result) {
    return std::get_if<RuleStoreError>(&result);
}

const RuleReloadSummary* summary_of(const RuleReloadResult& result) {
    return std::get_if<RuleReloadSummary>(&result);
}

const RuleStoreError* reload_error_of(const RuleReloadResult& result) {
    return std::get_if<RuleStoreError>(&result);
}

ParsedIpv4Packet udp_packet(std::uint8_t source_octet, std::uint16_t destination_port) {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = {10, 0, 0, source_octet};
    packet.ipv4.header.destination_address = {10, 0, 0, 2};
    packet.ipv4.header.protocol = 17;
    packet.udp.emplace();
    packet.udp->source_port = 50000;
    packet.udp->destination_port = destination_port;
    return packet;
}

ParsedIpv4Packet tcp_packet() {
    ParsedIpv4Packet packet{};
    packet.ipv4.header.version = 4;
    packet.ipv4.header.source_address = {10, 0, 0, 9};
    packet.ipv4.header.destination_address = {10, 0, 0, 2};
    packet.ipv4.header.protocol = 6;
    packet.tcp.emplace();
    packet.tcp->source_port = 50001;
    packet.tcp->destination_port = 22;
    packet.tcp->flags = 0x02;
    packet.tcp->sequence_number = 100;
    return packet;
}

void store_ids_and_snapshots() {
    const auto first = parse_rule_line(
        "allow tcp from 10.0.0.1 to any destination-port 22");
    const auto second = parse_rule_line(
        "block udp from any to any destination-port 53");
    RuleStore store({first, second}, RuleAction::allow);
    check(store.default_action() == RuleAction::allow && store.size() == 2,
          "store starts with initial rules and default action");
    check(store.entries()[0].id == 1 && store.entries()[1].id == 2,
          "initial rules receive stable sequential ids");

    const auto snapshot = store.rules_snapshot();
    check(snapshot.size() == 2 && snapshot[0].protocol == 6 &&
              snapshot[1].action == RuleAction::drop,
          "snapshot retains rule order and fields");

    auto added_result = store.prepare_add(
        "allow udp from 192.168.1.42/24 to any source-port 0 destination-port 123");
    const auto* added = rule_of(added_result);
    check(added && added->id == 3 && added->rule.protocol == 17 &&
              added->rule.source_port == 0 && added->rule.destination_port == 123 &&
              added->rule.source_address->network_address() ==
                  Ipv4Address{192, 168, 1, 0} &&
              added->rule.source_address->prefix_length() == 24,
          "prepared rule receives next id and preserves normalized fields");
    if (added) {
        const auto prepared = *added;
        check(store.size() == 2, "preparing an add does not mutate the store");
        const auto with = store.rules_snapshot_with(prepared.rule);
        check(with.size() == 3 && with.back().protocol == 17,
              "candidate snapshot appends the prepared rule");
        const auto without = store.rules_snapshot_without(1);
        check(without.size() == 1 && without[0].action == RuleAction::drop,
              "candidate snapshot removes the requested id without mutating");
        store.commit_add(prepared);
    }
    check(store.size() == 3 && store.entries()[2].id == 3,
          "committing add updates entries and id sequence");

    auto removed_result = store.prepare_remove("002");
    const auto* removed = rule_of(removed_result);
    check(removed && removed->id == 2 && removed->rule.action == RuleAction::drop,
          "prepared removal accepts leading zeros and returns matching rule");
    if (removed) {
        check(store.size() == 3, "preparing a removal does not mutate the store");
        const auto without = store.rules_snapshot_without(2);
        check(without.size() == 2 && without[0].protocol == 6 &&
                  without[1].protocol == 17 && without[1].action == RuleAction::allow,
              "snapshot without removed id preserves surviving rules");
        check(store.commit_remove(2), "committing removal succeeds");
    }
    check(store.size() == 2 && store.entries()[0].id == 1 &&
              store.entries()[1].id == 3 && !store.commit_remove(2),
          "removal preserves surviving ids and reports missing id");

    auto leading_zeros = store.prepare_remove("003");
    const auto* leading = rule_of(leading_zeros);
    check(leading && leading->id == 3, "leading-zero decimal id resolves to rule");

    auto next_result = store.prepare_add("block tcp from any to any source-port 65535");
    const auto* next = rule_of(next_result);
    check(next && next->id == 4, "next id is never reused after removal");
    if (next) store.commit_add(*next);
    check(store.size() == 3 && store.entries()[0].id == 1 &&
              store.entries()[1].id == 3 && store.entries()[2].id == 4,
          "entries remain ordered after add and remove");

    const auto expect_id_error = [&](std::string_view id, RuleStoreErrorCode code,
                                     std::string_view label) {
        auto result = store.prepare_remove(id);
        const auto* error = error_of(result);
        check(error && error->code == code && !error->message.empty(), label);
    };
    expect_id_error("", RuleStoreErrorCode::invalid_id, "empty id rejected");
    expect_id_error("abc", RuleStoreErrorCode::invalid_id, "non-decimal id rejected");
    expect_id_error("-1", RuleStoreErrorCode::invalid_id, "negative id rejected");
    expect_id_error("+1", RuleStoreErrorCode::invalid_id, "signed id rejected");
    expect_id_error("1 ", RuleStoreErrorCode::invalid_id, "id with whitespace rejected");
    expect_id_error("1.0", RuleStoreErrorCode::invalid_id, "non-integer id rejected");
    expect_id_error("18446744073709551616", RuleStoreErrorCode::id_out_of_range,
                    "overflowing id rejected");
    auto not_found = store.prepare_remove("18446744073709551615");
    const auto* not_found_error = error_of(not_found);
    check(not_found_error && not_found_error->code == RuleStoreErrorCode::not_found &&
              not_found_error->message == "rule not found: 18446744073709551615",
          "maximum uint64 id reports not found");
    expect_id_error("0", RuleStoreErrorCode::not_found, "zero id reports not found");
}

void validation_and_limits() {
    RuleStore empty({}, RuleAction::drop);
    check(empty.size() == 0 && empty.default_action() == RuleAction::drop,
          "empty store accepts no rules");

    const auto expect_invalid = [&](std::string_view text, std::string_view part,
                                    std::string_view label) {
        auto result = empty.prepare_add(text);
        const auto* error = error_of(result);
        check(error && error->code == RuleStoreErrorCode::invalid_rule &&
                  error->message.find(part) != std::string::npos,
              label);
    };
    expect_invalid("", "empty", "empty rule text rejected");
    expect_invalid("   ", "exactly one", "blank rule text rejected");
    expect_invalid("# comment", "exactly one", "comment-only rule text rejected");
    expect_invalid("default allow", "duplicate default", "default line cannot be added as rule");
    expect_invalid("allow tcp from 10.0.0.1 to any destination-port 70000",
                   "destination-port", "invalid port rejected");
    expect_invalid("allow icmp from any to any destination-port 22",
                   "ICMP", "ICMP port condition rejected");
    expect_invalid("allow sctp from any to any", "protocol", "unsupported protocol rejected");
    expect_invalid("allow tcp from 1.2.3.4/33 to any", "prefix", "invalid prefix rejected");
    expect_invalid("allow tcp from any to any\nblock udp from any to any",
                   "one line", "multiline rule rejected");
    expect_invalid("allow tcp from any to any destination-port 22\r",
                   "one line", "carriage return in rule rejected");
    std::string embedded_nul = "allow tcp from any to any destination-port 22";
    embedded_nul.push_back('\0');
    embedded_nul += "x";
    expect_invalid(embedded_nul, "NUL", "NUL in rule rejected");
    expect_invalid(std::string(max_rule_line_bytes + 1, '#'), "4096",
                   "over-limit rule text rejected");
    check(empty.size() == 0, "invalid rule preparation never mutates store");

    std::string exact = "allow tcp from any to any destination-port 22";
    exact.append(max_rule_line_bytes - exact.size(), ' ');
    check(exact.size() == max_rule_line_bytes, "fixture reaches exact line limit");
    auto exact_result = empty.prepare_add(exact);
    const auto* exact_rule = rule_of(exact_result);
    check(exact_rule && exact_rule->id == 1 && exact_rule->rule.destination_port == 22,
          "exact maximum rule text is accepted");
    auto comment_result =
        empty.prepare_add("allow tcp from any to any destination-port 22 # comment");
    check(rule_of(comment_result) != nullptr, "trailing comment is accepted");
    if (exact_rule) empty.commit_add(*exact_rule);

    RuleStore full(std::vector<Rule>(max_rule_count), RuleAction::drop);
    check(full.size() == max_rule_count && full.entries().back().id == max_rule_count,
          "store accepts exact maximum rule count");
    auto rejected = full.prepare_add("allow tcp from any to any");
    const auto* limit_error = error_of(rejected);
    check(limit_error && limit_error->code == RuleStoreErrorCode::rule_limit &&
              limit_error->message.find("4096") != std::string::npos,
          "add beyond rule limit reports explicit limit error");
    check(full.size() == max_rule_count, "rejected over-limit add does not mutate store");

    bool threw = false;
    try {
        RuleStore too_many{std::vector<Rule>(max_rule_count + 1)};
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "store constructor rejects rule count above limit");
    Rule invalid;
    invalid.protocol = 1;
    invalid.source_port = 22;
    threw = false;
    try {
        RuleStore bad({invalid});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "store constructor validates every rule");
    Rule unsupported;
    unsupported.protocol = 99;
    threw = false;
    try {
        RuleStore bad({unsupported});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "store constructor rejects unsupported protocol");
}

void formatting_and_listing() {
    check(format_rule(Rule{}) == "block any from any to any",
          "default rule formats canonically");
    const auto rich = parse_rule_line(
        "allow tcp from 192.168.100.42/24 to 192.168.100.20 "
        "source-port 0 destination-port 65535");
    check(format_rule(rich) ==
              "allow tcp from 192.168.100.0/24 to 192.168.100.20/32 "
              "source-port 0 destination-port 65535",
          "rule formatting normalizes CIDR and makes exact prefix explicit");
    const auto unspecified = parse_rule_line("allow any from any to any source-port 22");
    check(format_rule(unspecified) == "allow any from any to any source-port 22",
          "unspecified protocol with port formats as any");
    const auto icmp = parse_rule_line("allow icmp from any to any");
    check(format_rule(icmp) == "allow icmp from any to any",
          "ICMP rule formats without ports");

    bool threw = false;
    auto invalid_port = icmp;
    invalid_port.destination_port = 22;
    threw = false;
    try {
        static_cast<void>(format_rule(invalid_port));
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "formatting rejects invalid protocol/port combination");
    for (const std::uint8_t protocol : {std::uint8_t{0}, std::uint8_t{99}}) {
        Rule unsupported;
        unsupported.protocol = protocol;
        threw = false;
        try {
            static_cast<void>(format_rule(unsupported));
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        check(threw, "formatting rejects unsupported protocol number");
    }

    const std::vector<ManagedRule> entries{{1, rich}, {2, icmp}};
    const auto listing = format_rule_listing(entries, RuleAction::allow, 65532);
    const std::string expected = "rules=2 default=allow\n1: " + format_rule(rich) +
                                 "\n2: " + format_rule(icmp);
    check(listing == expected, "rule listing contains summary, ids and canonical rules");
    check(format_rule_listing({}, RuleAction::drop, 65532) == "rules=0 default=drop",
          "empty rule listing contains only summary");

    std::vector<ManagedRule> many;
    for (std::uint64_t id = 1; id <= 20; ++id) many.push_back({id, rich});
    const auto truncated = format_rule_listing(many, RuleAction::drop, 200);
    check(truncated.size() <= 200, "rule listing respects byte limit");
    check(truncated.starts_with("rules=20 default=drop\n"),
          "truncated listing begins with summary and first rule");
    const auto marker_position = truncated.find("\n... truncated: ");
    check(marker_position != std::string::npos,
          "truncated listing includes explicit truncation marker");
    if (marker_position != std::string::npos) {
        const auto shown_text = truncated.substr(0, marker_position);
        const auto shown = static_cast<std::size_t>(
            std::count(shown_text.begin(), shown_text.end(), '\n'));
        check(truncated.substr(marker_position) ==
                  "\n... truncated: " + std::to_string(20 - shown) + " more rules",
              "truncation marker reports omitted rule count");
    }
    check(format_rule_listing(many, RuleAction::drop, 8) == "rules=20",
          "tiny listing cap bounds summary output");
    check(format_rule_listing(many, RuleAction::drop, 0).empty(),
          "zero listing cap returns empty text");
}

void policy_synchronization() {
    const auto allow_udp = parse_rule_line(
        "allow udp from 10.0.0.1 to any destination-port 53");
    PolicyManager policy({allow_udp}, RuleAction::drop);
    check(policy.rule_count() == 1 && policy.default_action() == RuleAction::drop,
          "policy manager starts with configured snapshot");

    const auto udp = udp_packet(1, 53);
    auto decision = policy.engine().evaluate(udp, 0);
    check(decision.action == RuleAction::allow &&
              decision.reason == StateReason::rule_allow && decision.rule_index == 0,
          "initial policy snapshot permits matching UDP flow");

    auto added_block = policy.add_rule(
        "block udp from 10.0.0.1 to any destination-port 53");
    const auto* block = rule_of(added_block);
    check(block && block->id == 2 && block->rule.action == RuleAction::drop &&
              policy.rule_count() == 2,
          "adding DROP rule commits id and updates count");
    decision = policy.engine().evaluate(udp, 1);
    check(decision.action == RuleAction::drop &&
              decision.reason == StateReason::rule_drop && decision.rule_index == 1,
          "engine replaces snapshot and new DROP overrides existing flow");

    auto added_tcp = policy.add_rule("allow tcp from any to any destination-port 22");
    const auto* tcp_rule = rule_of(added_tcp);
    check(tcp_rule && tcp_rule->id == 3, "second add receives next monotonic id");
    decision = policy.engine().evaluate(tcp_packet(), 2);
    check(decision.action == RuleAction::allow && decision.rule_index == 2,
          "engine evaluates appended ALLOW rule");

    auto missing = policy.remove_rule("999");
    const auto* missing_error = error_of(missing);
    check(missing_error && missing_error->code == RuleStoreErrorCode::not_found &&
              policy.rule_count() == 3,
          "missing removal reports not found without mutation");
    auto invalid_add = policy.add_rule("allow icmp from any to any destination-port 1");
    const auto* invalid_error = error_of(invalid_add);
    check(invalid_error && invalid_error->code == RuleStoreErrorCode::invalid_rule &&
              policy.rule_count() == 3,
          "invalid add reports validation error without mutation");

    auto removed_block = policy.remove_rule("002");
    const auto* removed = rule_of(removed_block);
    check(removed && removed->id == 2 && policy.rule_count() == 2,
          "remove accepts leading zeros and updates active count");
    decision = policy.engine().evaluate(udp, 3);
    check(decision.action == RuleAction::allow && decision.rule_index == 0,
          "removed DROP no longer overrides ALLOW in engine snapshot");

    auto removed_allow = policy.remove_rule("1");
    check(rule_of(removed_allow) && policy.rule_count() == 1,
          "remove first rule updates active count");
    auto fresh_udp = udp_packet(9, 53);
    decision = policy.engine().evaluate(fresh_udp, 4);
    check(decision.action == RuleAction::drop &&
              decision.reason == StateReason::default_drop && !decision.rule_index,
          "removed ALLOW no longer permits new flow");
    auto remove_again = policy.remove_rule("1");
    check(error_of(remove_again) && policy.rule_count() == 1,
          "repeated removal reports not found and is non-mutating");

    auto add_after_removals = policy.add_rule(
        "block tcp from any to any destination-port 23");
    const auto* final_added = rule_of(add_after_removals);
    check(final_added && final_added->id == 4,
          "ids remain monotonic across removals");
    const std::string expected =
        "rules=2 default=drop\n"
        "3: allow tcp from any to any destination-port 22\n"
        "4: block tcp from any to any destination-port 23";
    check(policy.format_rules(65532) == expected,
          "formatted policy reflects active ids and canonical rules");
}

void reload_and_atomicity() {
    const auto allow_udp = parse_rule_line(
        "allow udp from 10.0.0.1 to any destination-port 53");
    const auto block_tcp = parse_rule_line(
        "block tcp from any to any destination-port 23");
    const auto allow_icmp = parse_rule_line("allow icmp from any to any");

    RuleStore store({allow_udp}, RuleAction::drop);
    auto prepared_result = store.prepare_reload({block_tcp, allow_icmp}, RuleAction::allow);
    const auto* prepared = std::get_if<PreparedRuleReload>(&prepared_result);
    check(prepared && prepared->entries.size() == 2 &&
              prepared->entries[0].id == 2 && prepared->entries[1].id == 3 &&
              prepared->entries[0].rule.action == RuleAction::drop &&
              prepared->entries[1].rule.action == RuleAction::allow &&
              prepared->default_action == RuleAction::allow && prepared->next_id == 4,
          "reload preparation assigns fresh ids and complete replacement");
    check(store.size() == 1 && store.entries()[0].id == 1 &&
              store.default_action() == RuleAction::drop,
          "reload preparation does not mutate active store");
    if (prepared)
        store.commit_reload(std::get<PreparedRuleReload>(std::move(prepared_result)));
    check(store.size() == 2 && store.entries()[0].id == 2 &&
              store.entries()[1].id == 3 &&
              store.default_action() == RuleAction::allow &&
              store.rules_snapshot()[0].action == RuleAction::drop &&
              store.rules_snapshot()[1].protocol == 1,
          "committing reload replaces rules, default and id sequence");
    auto stale_id = store.prepare_remove("1");
    check(error_of(stale_id) && error_of(stale_id)->code == RuleStoreErrorCode::not_found,
          "pre-reload ids are not reused or found");
    check(format_rule_listing(store.entries(), store.default_action(), 65532)
                  .starts_with("rules=2 default=allow\n2: block tcp"),
          "reload updates canonical listing");
    auto added_after_reload = store.prepare_add("allow tcp from any to any");
    const auto* added = rule_of(added_after_reload);
    check(added && added->id == 4, "add after reload continues monotonic ids");
    if (added) store.commit_add(*added);
    check(store.size() == 3, "add after reload commits without losing capacity");

    Rule unsupported;
    unsupported.protocol = 99;
    auto bad_rule = store.prepare_reload({unsupported}, RuleAction::drop);
    const auto* bad_error = std::get_if<RuleStoreError>(&bad_rule);
    check(bad_error && bad_error->code == RuleStoreErrorCode::invalid_rule,
          "reload preparation rejects unsupported protocol");
    Rule invalid;
    invalid.protocol = 1;
    invalid.source_port = 22;
    auto invalid_rule = store.prepare_reload({invalid}, RuleAction::drop);
    const auto* invalid_error = std::get_if<RuleStoreError>(&invalid_rule);
    check(invalid_error && invalid_error->code == RuleStoreErrorCode::invalid_rule,
          "reload preparation rejects invalid rule fields");
    auto too_many = store.prepare_reload(
        std::vector<Rule>(max_rule_count + 1), RuleAction::drop);
    const auto* limit_error = std::get_if<RuleStoreError>(&too_many);
    check(limit_error && limit_error->code == RuleStoreErrorCode::rule_limit,
          "reload preparation rejects count above 4096");
    check(store.size() == 3 && store.default_action() == RuleAction::allow,
          "rejected reload preparation leaves store unchanged");

    PolicyManager policy({allow_udp}, RuleAction::drop);
    const auto udp = udp_packet(1, 53);
    auto decision = policy.engine().evaluate(udp, 0);
    check(decision.action == RuleAction::allow && decision.new_flow,
          "initial managed policy establishes tracked UDP flow");
    auto first_reload = policy.reload_rules({allow_icmp}, RuleAction::drop);
    const auto* first_summary = summary_of(first_reload);
    check(first_summary && first_summary->rule_count == 1 &&
              first_summary->default_action == RuleAction::drop,
          "managed reload reports new snapshot summary");
    check(policy.rule_count() == 1 && policy.default_action() == RuleAction::drop,
          "managed reload installs count and default atomically");
    decision = policy.engine().evaluate(udp, 1);
    check(decision.action == RuleAction::allow &&
              decision.reason == StateReason::tracked_flow,
          "reload preserves already tracked flow when ALLOW is removed");
    decision = policy.engine().evaluate(udp_packet(2, 53), 2);
    check(decision.action == RuleAction::drop &&
              decision.reason == StateReason::default_drop,
          "new flow uses the reloaded snapshot and default");

    const auto block_udp = parse_rule_line(
        "block udp from 10.0.0.1 to any destination-port 53");
    auto second_reload = policy.reload_rules({allow_icmp, block_udp}, RuleAction::allow);
    const auto* second_summary = summary_of(second_reload);
    check(second_summary && second_summary->rule_count == 2 &&
              policy.default_action() == RuleAction::allow,
          "second reload updates rules and default");
    decision = policy.engine().evaluate(udp, 3);
    check(decision.action == RuleAction::drop &&
              decision.reason == StateReason::rule_drop && decision.rule_index == 1,
          "reloaded matching DROP overrides tracked flow");
    const auto permitted = udp_packet(3, 53);
    decision = policy.engine().evaluate(permitted, 4);
    check(decision.action == RuleAction::allow &&
              decision.reason == StateReason::default_allow && decision.new_flow,
          "new flow uses reloaded default ALLOW");
    const std::string expected =
        "rules=2 default=allow\n"
        "3: allow icmp from any to any\n"
        "4: block udp from 10.0.0.1/32 to any destination-port 53";
    check(policy.format_rules(65532) == expected,
          "managed listing reflects fresh ids from reload");
    auto stale_remove = policy.remove_rule("2");
    check(error_of(stale_remove) &&
              error_of(stale_remove)->code == RuleStoreErrorCode::not_found &&
              policy.rule_count() == 2,
          "removal cannot target a pre-reload id");

    auto rejected_reload = policy.reload_rules({unsupported}, RuleAction::drop);
    check(reload_error_of(rejected_reload) &&
              reload_error_of(rejected_reload)->code == RuleStoreErrorCode::invalid_rule &&
              policy.rule_count() == 2 &&
              policy.default_action() == RuleAction::allow &&
              policy.format_rules(65532) == expected,
          "invalid managed reload leaves policy and engine unchanged");
    auto empty_reload = policy.reload_rules({}, RuleAction::drop);
    const auto* empty_summary = summary_of(empty_reload);
    check(empty_summary && empty_summary->rule_count == 0 &&
              policy.rule_count() == 0 && policy.default_action() == RuleAction::drop &&
              policy.format_rules(65532) == "rules=0 default=drop",
          "empty reload clears rules and changes default");
    decision = policy.engine().evaluate(permitted, 5);
    check(decision.action == RuleAction::allow &&
              decision.reason == StateReason::tracked_flow,
          "empty reload still preserves existing tracked flows");
    decision = policy.engine().evaluate(udp_packet(4, 53), 6);
    check(decision.action == RuleAction::drop &&
              decision.reason == StateReason::default_drop,
          "new flow follows reloaded empty policy default");
}

} // namespace

int main() {
    store_ids_and_snapshots();
    validation_and_limits();
    formatting_and_listing();
    policy_synchronization();
    reload_and_atomicity();
    if (failures != 0) {
        std::cerr << failures << " policy manager checks failed\n";
        return 1;
    }
    std::cout << "Policy manager tests passed\n";
    return 0;
}
