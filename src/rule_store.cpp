#include "rule_store.hpp"
#include "rule_parser.hpp"

#include <algorithm>
#include <cassert>
#include <charconv>
#include <limits>
#include <stdexcept>
#include <utility>

namespace sentinel {
namespace {

RuleStoreError store_error(RuleStoreErrorCode code, std::string message) {
    return {code, std::move(message)};
}

bool is_decimal_id(std::string_view text) {
    if (text.empty()) return false;
    return std::all_of(text.begin(), text.end(),
                       [](char character) { return character >= '0' && character <= '9'; });
}

std::string_view default_action_name(RuleAction action) noexcept {
    return action == RuleAction::allow ? "allow" : "drop";
}

bool validate_store_rule(const Rule& rule, std::string& problem) {
    try {
        validate_rule(rule);
    } catch (const std::invalid_argument& error) {
        problem = error.what();
        return false;
    }
    if (rule.protocol && *rule.protocol != 1 && *rule.protocol != 6 &&
        *rule.protocol != 17) {
        problem = "rule protocol is unsupported";
        return false;
    }
    return true;
}

} // namespace

RuleStore::RuleStore(std::vector<Rule> rules, RuleAction default_action)
    : default_action_(default_action) {
    if (rules.size() > max_rule_count)
        throw std::invalid_argument("rule limit exceeds 4096");
    entries_.reserve(max_rule_count);
    for (auto& rule : rules) {
        std::string problem;
        if (!validate_store_rule(rule, problem)) throw std::invalid_argument(problem);
        entries_.push_back(ManagedRule{next_id_, std::move(rule)});
        ++next_id_;
    }
}

RuleStore::RuleStore(RuleStoreSnapshot snapshot)
    : default_action_(snapshot.default_action) {
    if (snapshot.entries.size() > max_rule_count)
        throw std::invalid_argument("rule limit exceeds 4096");
    entries_.reserve(max_rule_count);
    for (auto& entry : snapshot.entries) {
        if (entry.id == 0)
            throw std::invalid_argument("rule id must be positive");
        if (!entries_.empty() && entry.id <= entries_.back().id)
            throw std::invalid_argument("rule ids must be strictly increasing");
        std::string problem;
        if (!validate_store_rule(entry.rule, problem)) throw std::invalid_argument(problem);
        entries_.push_back(std::move(entry));
    }
    if (snapshot.next_id != 0 && !entries_.empty() &&
        entries_.back().id >= snapshot.next_id) {
        throw std::invalid_argument("next rule id must exceed all active rule ids");
    }
    next_id_ = snapshot.next_id;
}

RuleMutationResult RuleStore::prepare_add(std::string_view rule_text) const {
    if (rule_text.empty())
        return store_error(RuleStoreErrorCode::invalid_rule, "invalid rule: rule text is empty");
    if (rule_text.size() > max_rule_line_bytes)
        return store_error(RuleStoreErrorCode::invalid_rule,
                           "invalid rule: text exceeds 4096 bytes");
    if (rule_text.find_first_of(std::string_view{"\0\r\n", 3}) != std::string_view::npos)
        return store_error(RuleStoreErrorCode::invalid_rule,
                           "invalid rule: text must be one line without NUL");

    std::string configuration;
    configuration.reserve(16 + rule_text.size());
    configuration += "default block\n";
    configuration += rule_text;
    auto parsed = parse_rule_configuration(configuration);
    if (const auto* error = std::get_if<RuleConfigurationError>(&parsed))
        return store_error(RuleStoreErrorCode::invalid_rule,
                           "invalid rule: " + error->message);
    auto& configuration_value = std::get<RuleConfiguration>(parsed);
    if (configuration_value.rules.size() != 1)
        return store_error(RuleStoreErrorCode::invalid_rule,
                           "invalid rule: text must contain exactly one rule");
    Rule rule = std::move(configuration_value.rules.front());
    validate_rule(rule);

    if (entries_.size() >= max_rule_count)
        return store_error(RuleStoreErrorCode::rule_limit, "rule limit reached: 4096 rules");
    if (next_id_ == 0)
        return store_error(RuleStoreErrorCode::id_exhausted, "rule id space exhausted");
    return ManagedRule{next_id_, std::move(rule)};
}

RuleMutationResult RuleStore::prepare_remove(std::string_view rule_id) const {
    if (!is_decimal_id(rule_id))
        return store_error(RuleStoreErrorCode::invalid_id,
                           "rule id must be a decimal number");
    std::uint64_t id = 0;
    const auto conversion =
        std::from_chars(rule_id.data(), rule_id.data() + rule_id.size(), id);
    if (conversion.ec == std::errc::result_out_of_range)
        return store_error(RuleStoreErrorCode::id_out_of_range, "rule id is out of range");
    if (conversion.ec != std::errc{} || conversion.ptr != rule_id.data() + rule_id.size())
        return store_error(RuleStoreErrorCode::invalid_id,
                           "rule id must be a decimal number");

    const auto found = std::find_if(entries_.begin(), entries_.end(),
                                    [id](const ManagedRule& entry) { return entry.id == id; });
    if (found == entries_.end())
        return store_error(RuleStoreErrorCode::not_found,
                           "rule not found: " + std::to_string(id));
    return ManagedRule{id, found->rule};
}

RuleReloadPreparationResult RuleStore::prepare_reload(std::vector<Rule> rules,
                                                      RuleAction default_action) const {
    if (rules.size() > max_rule_count)
        return store_error(RuleStoreErrorCode::rule_limit, "rule limit reached: 4096 rules");
    for (const auto& rule : rules) {
        std::string problem;
        if (!validate_store_rule(rule, problem))
            return store_error(RuleStoreErrorCode::invalid_rule,
                               "invalid rule: " + problem);
    }
    const auto remaining = next_id_ == 0
        ? std::uint64_t{0}
        : std::numeric_limits<std::uint64_t>::max() - next_id_ + 1;
    if (static_cast<std::uint64_t>(rules.size()) > remaining)
        return store_error(RuleStoreErrorCode::id_exhausted, "rule id space exhausted");

    std::vector<ManagedRule> replacement;
    replacement.reserve(max_rule_count);
    auto next_id = next_id_;
    for (auto& rule : rules) {
        replacement.push_back(ManagedRule{next_id, std::move(rule)});
        if (next_id == std::numeric_limits<std::uint64_t>::max()) next_id = 0;
        else ++next_id;
    }
    return PreparedRuleReload{std::move(replacement), default_action, next_id};
}

void RuleStore::commit_add(ManagedRule prepared) noexcept {
    assert(prepared.id == next_id_);
    assert(entries_.size() < max_rule_count);
    entries_.push_back(std::move(prepared));
    if (next_id_ == std::numeric_limits<std::uint64_t>::max()) next_id_ = 0;
    else ++next_id_;
}

bool RuleStore::commit_remove(std::uint64_t id) noexcept {
    const auto found = std::find_if(entries_.begin(), entries_.end(),
                                    [id](const ManagedRule& entry) { return entry.id == id; });
    if (found == entries_.end()) return false;
    entries_.erase(found);
    return true;
}

void RuleStore::commit_reload(PreparedRuleReload prepared) noexcept {
    assert(prepared.entries.size() <= max_rule_count);
    assert(prepared.entries.capacity() >= max_rule_count);
    entries_ = std::move(prepared.entries);
    default_action_ = prepared.default_action;
    next_id_ = prepared.next_id;
}

std::vector<Rule> RuleStore::rules_snapshot() const {
    std::vector<Rule> snapshot;
    snapshot.reserve(entries_.size());
    for (const auto& entry : entries_) snapshot.push_back(entry.rule);
    return snapshot;
}

RuleStoreSnapshot RuleStore::snapshot() const {
    return RuleStoreSnapshot{entries_, default_action_, next_id_};
}

RuleStoreSnapshot RuleStore::snapshot_after_add(const ManagedRule& prepared) const {
    assert(prepared.id == next_id_);
    assert(next_id_ != 0 && entries_.size() < max_rule_count);
    RuleStoreSnapshot snapshot{entries_, default_action_, next_id_};
    snapshot.entries.push_back(prepared);
    snapshot.next_id =
        next_id_ == std::numeric_limits<std::uint64_t>::max() ? 0 : next_id_ + 1;
    return snapshot;
}

RuleStoreSnapshot RuleStore::snapshot_after_remove(std::uint64_t id) const {
    RuleStoreSnapshot snapshot;
    snapshot.default_action = default_action_;
    snapshot.next_id = next_id_;
    snapshot.entries.reserve(entries_.size());
    for (const auto& entry : entries_) {
        if (entry.id != id) snapshot.entries.push_back(entry);
    }
    assert(snapshot.entries.size() < entries_.size());
    return snapshot;
}

std::vector<Rule> RuleStore::rules_snapshot_with(const Rule& extra) const {
    std::vector<Rule> snapshot;
    snapshot.reserve(entries_.size() + 1);
    for (const auto& entry : entries_) snapshot.push_back(entry.rule);
    snapshot.push_back(extra);
    return snapshot;
}

std::vector<Rule> RuleStore::rules_snapshot_without(std::uint64_t id) const {
    std::vector<Rule> snapshot;
    snapshot.reserve(entries_.size());
    for (const auto& entry : entries_) {
        if (entry.id != id) snapshot.push_back(entry.rule);
    }
    return snapshot;
}

std::string format_rule_listing(const std::vector<ManagedRule>& entries,
                                RuleAction default_action, std::size_t max_bytes) {
    std::string listing = "rules=" + std::to_string(entries.size()) +
                          " default=" + std::string(default_action_name(default_action));
    if (listing.size() > max_bytes) {
        listing.resize(max_bytes);
        return listing;
    }

    constexpr std::size_t truncation_marker_reserve = 48;
    std::size_t shown = 0;
    for (const auto& entry : entries) {
        std::string line = "\n" + std::to_string(entry.id) + ": " + format_rule(entry.rule);
        const bool is_last = shown + 1 == entries.size();
        const std::size_t reserve = is_last ? 0 : truncation_marker_reserve;
        if (line.size() + reserve > max_bytes - listing.size()) break;
        listing += line;
        ++shown;
    }
    if (shown < entries.size()) {
        const std::string marker = "\n... truncated: " +
                                   std::to_string(entries.size() - shown) + " more rules";
        if (marker.size() <= max_bytes - listing.size()) listing += marker;
    }
    return listing;
}

} // namespace sentinel
