#pragma once

#include "policy_manager.hpp"
#include "rule_store.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

namespace sentinel {

inline constexpr std::size_t max_policy_state_bytes = 1024 * 1024;

struct PolicyStateError {
    std::size_t line{}; // One-based, or zero for a file-level error.
    std::string message;
    bool not_found{false};
};

using PolicyStateResult = std::variant<RuleStoreSnapshot, PolicyStateError>;

PolicyStateResult parse_policy_state(std::string_view text);
PolicyStateResult load_policy_state(const std::string& path);
std::string format_policy_state(const RuleStoreSnapshot& snapshot);
std::optional<PolicyStateError> save_policy_state(const std::string& path,
                                                 const RuleStoreSnapshot& snapshot);

class FilePolicyPersistence final : public PolicyPersistence {
public:
    explicit FilePolicyPersistence(std::string path);

    std::optional<RuleStoreError> save(const RuleStoreSnapshot& snapshot) override;

private:
    std::string path_;
};

} // namespace sentinel
