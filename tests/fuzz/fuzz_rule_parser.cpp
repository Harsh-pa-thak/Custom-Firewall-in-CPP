#include "rule_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>
#include <variant>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto text = std::string_view(reinterpret_cast<const char*>(data), size);
    (void)sentinel::parse_rule_address(text);
    const auto result = sentinel::parse_rule_configuration(text);
    if (const auto* config = std::get_if<sentinel::RuleConfiguration>(&result)) {
        if (config->default_line == 0 || config->rules.size() != config->rule_lines.size() ||
            config->rules.size() > sentinel::max_rule_count) {
            std::abort();
        }
    }
    return 0;
}
