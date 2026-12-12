#pragma once

#include "rule.hpp"

#include <cstdint>
#include <string_view>
#include <variant>
#include <string>
#include <vector>

namespace sentinel {

enum class RulePortError {
    invalid_port,
};

using RulePortResult = std::variant<std::uint16_t, RulePortError>;

// Parses one token containing a decimal port in 0..65535.
// No signs, whitespace or leading zeros (except "0").
// Invalid input returns an error without throwing or allocating memory.
RulePortResult parse_rule_port(std::string_view text) noexcept;

enum class RuleAddressError {
    invalid_address,
    invalid_prefix,
};

using RuleAddressResult = std::variant<Ipv4Cidr, RuleAddressError>;

// Parses dotted decimal IPv4 with an optional /0..32 prefix (default /32).
// Host bits are normalized by Ipv4Cidr. Invalid text returns an error.
// The rule-level keyword "any" is handled by the future rule parser.
RuleAddressResult parse_rule_address(std::string_view text);

inline constexpr std::size_t max_rule_file_bytes = 1024 * 1024;
inline constexpr std::size_t max_rule_line_bytes = 4096;
inline constexpr std::size_t max_rule_count = 4096;

struct RuleConfiguration {
    RuleAction default_action{RuleAction::drop};
    std::size_t default_line{};
    std::vector<Rule> rules;
    std::vector<std::size_t> rule_lines;
};

struct RuleConfigurationError {
    std::size_t line; // One-based, or zero for a file-level error.
    std::string message;
};

using RuleConfigurationResult = std::variant<RuleConfiguration, RuleConfigurationError>;

// Builds a complete configuration locally. An error never returns partial rules.
RuleConfigurationResult parse_rule_configuration(std::string_view text);
RuleConfigurationResult load_rule_configuration(const std::string& path);

} // namespace sentinel
