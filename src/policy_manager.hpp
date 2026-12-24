#pragma once

#include "rule_store.hpp"
#include "stateful_firewall.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sentinel {

struct RuleReloadSummary {
    std::size_t rule_count{};
    RuleAction default_action{};
};

using RuleReloadResult = std::variant<RuleReloadSummary, RuleStoreError>;

class PolicyPersistence {
public:
    virtual ~PolicyPersistence() = default;
    virtual std::optional<RuleStoreError> save(const RuleStoreSnapshot& snapshot) = 0;
};

class PolicyManager {
public:
    explicit PolicyManager(std::vector<Rule> rules,
                           RuleAction default_action = RuleAction::drop,
                           PolicyPersistence* persistence = nullptr);
    explicit PolicyManager(RuleStoreSnapshot snapshot, PolicyPersistence* persistence);

    RuleMutationResult add_rule(std::string_view rule_text);
    RuleMutationResult remove_rule(std::string_view rule_id);
    RuleReloadResult reload_rules(std::vector<Rule> rules, RuleAction default_action);

    std::string format_rules(std::size_t max_bytes) const;
    RuleStoreSnapshot snapshot() const;
    std::size_t rule_count() const noexcept { return rules_.size(); }
    RuleAction default_action() const noexcept { return rules_.default_action(); }
    StatefulFirewall& engine() noexcept { return engine_; }
    const StatefulFirewall& engine() const noexcept { return engine_; }

private:
    RuleStore rules_;
    StatefulFirewall engine_;
    PolicyPersistence* persistence_{};
};

} // namespace sentinel
