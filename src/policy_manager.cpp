#include "policy_manager.hpp"

#include <cassert>
#include <exception>
#include <utility>

namespace sentinel {
namespace {

RuleStoreError engine_failure(const std::exception& error) {
    return {RuleStoreErrorCode::engine_update_failed,
            std::string("engine update failed: ") + error.what()};
}

} // namespace

PolicyManager::PolicyManager(std::vector<Rule> rules, RuleAction default_action)
    : rules_(std::move(rules), default_action),
      engine_(rules_.rules_snapshot(), default_action) {}

RuleMutationResult PolicyManager::add_rule(std::string_view rule_text) {
    auto prepared_result = rules_.prepare_add(rule_text);
    if (const auto* error = std::get_if<RuleStoreError>(&prepared_result)) return *error;
    auto prepared = std::get<ManagedRule>(std::move(prepared_result));

    auto candidate = rules_.rules_snapshot_with(prepared.rule);
    try {
        engine_.replace_rules(std::move(candidate), rules_.default_action());
    } catch (const std::exception& error) {
        return engine_failure(error);
    }
    const ManagedRule added{prepared.id, prepared.rule};
    rules_.commit_add(std::move(prepared));
    return added;
}

RuleMutationResult PolicyManager::remove_rule(std::string_view rule_id) {
    auto prepared_result = rules_.prepare_remove(rule_id);
    if (const auto* error = std::get_if<RuleStoreError>(&prepared_result)) return *error;
    auto removed = std::get<ManagedRule>(prepared_result);

    auto candidate = rules_.rules_snapshot_without(removed.id);
    try {
        engine_.replace_rules(std::move(candidate), rules_.default_action());
    } catch (const std::exception& error) {
        return engine_failure(error);
    }
    const bool committed = rules_.commit_remove(removed.id);
    assert(committed);
    static_cast<void>(committed);
    return removed;
}

RuleReloadResult PolicyManager::reload_rules(std::vector<Rule> rules, RuleAction default_action) {
    auto prepared_result = rules_.prepare_reload(std::move(rules), default_action);
    if (const auto* error = std::get_if<RuleStoreError>(&prepared_result)) return *error;
    auto prepared = std::get<PreparedRuleReload>(std::move(prepared_result));

    std::vector<Rule> candidate;
    candidate.reserve(prepared.entries.size());
    for (const auto& entry : prepared.entries) candidate.push_back(entry.rule);
    try {
        engine_.replace_rules(std::move(candidate), prepared.default_action);
    } catch (const std::exception& error) {
        return engine_failure(error);
    }
    const RuleReloadSummary summary{prepared.entries.size(), prepared.default_action};
    rules_.commit_reload(std::move(prepared));
    return summary;
}

std::string PolicyManager::format_rules(std::size_t max_bytes) const {
    return format_rule_listing(rules_.entries(), rules_.default_action(), max_bytes);
}

} // namespace sentinel
