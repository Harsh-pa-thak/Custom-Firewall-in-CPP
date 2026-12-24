#pragma once

#include "rule.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace sentinel {

struct ManagedRule {
    std::uint64_t id{};
    Rule rule;
};

struct RuleStoreSnapshot {
    std::vector<ManagedRule> entries;
    RuleAction default_action{RuleAction::drop};
    std::uint64_t next_id{1};
};

enum class RuleStoreErrorCode {
    invalid_rule,
    rule_limit,
    invalid_id,
    id_out_of_range,
    not_found,
    id_exhausted,
    engine_update_failed,
    persistence_failed,
};

struct RuleStoreError {
    RuleStoreErrorCode code;
    std::string message;
};

using RuleMutationResult = std::variant<ManagedRule, RuleStoreError>;

struct PreparedRuleReload {
    std::vector<ManagedRule> entries;
    RuleAction default_action{RuleAction::drop};
    std::uint64_t next_id{1};
};

using RuleReloadPreparationResult = std::variant<PreparedRuleReload, RuleStoreError>;

class RuleStore {
public:
    explicit RuleStore(std::vector<Rule> rules,
                       RuleAction default_action = RuleAction::drop);
    explicit RuleStore(RuleStoreSnapshot snapshot);

    RuleAction default_action() const noexcept { return default_action_; }
    std::size_t size() const noexcept { return entries_.size(); }
    const std::vector<ManagedRule>& entries() const noexcept { return entries_; }

    RuleStoreSnapshot snapshot() const;
    RuleStoreSnapshot snapshot_after_add(const ManagedRule& prepared) const;
    RuleStoreSnapshot snapshot_after_remove(std::uint64_t id) const;

    // Non-mutating preparation; commit_* may only follow their matching preparation.
    RuleMutationResult prepare_add(std::string_view rule_text) const;
    RuleMutationResult prepare_remove(std::string_view rule_id) const;
    RuleReloadPreparationResult prepare_reload(std::vector<Rule> rules,
                                               RuleAction default_action) const;

    void commit_add(ManagedRule prepared) noexcept;
    bool commit_remove(std::uint64_t id) noexcept;
    void commit_reload(PreparedRuleReload prepared) noexcept;

    std::vector<Rule> rules_snapshot() const;
    std::vector<Rule> rules_snapshot_with(const Rule& extra) const;
    std::vector<Rule> rules_snapshot_without(std::uint64_t id) const;

private:
    RuleAction default_action_;
    std::vector<ManagedRule> entries_;
    std::uint64_t next_id_{1};
};

// Bounded line-oriented rendering: summary line, canonical rules, and an
// explicit marker if entries do not fit within max_bytes.
std::string format_rule_listing(const std::vector<ManagedRule>& entries,
                                RuleAction default_action, std::size_t max_bytes);

} // namespace sentinel
