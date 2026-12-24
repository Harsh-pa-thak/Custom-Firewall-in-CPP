#include "rule_parser.hpp"

#include <array>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace sentinel {

RulePortResult parse_rule_port(std::string_view text) noexcept {
    if (text.empty() || text.size() > 5) {
        return RulePortError::invalid_port;
    }
    if (text.size() > 1 && text.front() == '0') {
        return RulePortError::invalid_port;
    }

    // At most five digits can produce 99999, which fits in this wider type.
    std::uint32_t value = 0;
    for (const char character : text) {
        if (character < '0' || character > '9') {
            return RulePortError::invalid_port;
        }
        value = value * 10 + static_cast<std::uint32_t>(character - '0');
    }
    if (value > 65535) {
        return RulePortError::invalid_port;
    }

    // Narrow only after verifying that the value fits in a port.
    return static_cast<std::uint16_t>(value);
}

RuleAddressResult parse_rule_address(std::string_view text) {
    // Longest valid token is "255.255.255.255/32" (18 characters).
    if (text.empty() || text.size() > 18) {
        return RuleAddressError::invalid_address;
    }

    const auto slash = text.find('/');
    const auto address_text = text.substr(0, slash);
    Ipv4Address address{};
    std::size_t start = 0;
    for (std::size_t index = 0; index < address.size(); ++index) {
        const auto dot = address_text.find('.', start);
        const bool last_octet = index == address.size() - 1;
        if ((!last_octet && dot == std::string_view::npos) ||
            (last_octet && dot != std::string_view::npos)) {
            return RuleAddressError::invalid_address;
        }
        const auto end = last_octet ? address_text.size() : dot;
        // Reuse the strict decimal-token checks, then enforce the octet limit.
        const auto result = parse_rule_port(address_text.substr(start, end - start));
        const auto* value = std::get_if<std::uint16_t>(&result);
        if (!value || *value > 255) {
            return RuleAddressError::invalid_address;
        }
        address[index] = static_cast<std::uint8_t>(*value);
        if (!last_octet) {
            start = dot + 1;
        }
    }

    int prefix = 32;
    if (slash != std::string_view::npos) {
        const auto result = parse_rule_port(text.substr(slash + 1));
        const auto* value = std::get_if<std::uint16_t>(&result);
        if (!value || *value > 32) {
            return RuleAddressError::invalid_prefix;
        }
        prefix = static_cast<int>(*value);
    }
    return Ipv4Cidr{address, prefix};
}

} // namespace sentinel

namespace sentinel {
namespace {
std::vector<std::string_view> tokens_for_line(std::string_view line) {
    line = line.substr(0, line.find('#'));
    std::vector<std::string_view> tokens;
    while (true) {
        const auto start = line.find_first_not_of(" \t");
        if (start == std::string_view::npos) break;
        line.remove_prefix(start);
        const auto end = line.find_first_of(" \t");
        tokens.push_back(line.substr(0, end));
        if (end == std::string_view::npos) break;
        line.remove_prefix(end);
    }
    return tokens;
}

std::optional<RuleAction> parse_action(std::string_view token) {
    if (token == "allow") return RuleAction::allow;
    if (token == "block") return RuleAction::drop;
    return std::nullopt;
}

class ScopedDescriptor {
public:
    explicit ScopedDescriptor(int descriptor) noexcept : descriptor_(descriptor) {}
    ~ScopedDescriptor() {
        if (descriptor_ >= 0) ::close(descriptor_);
    }
    ScopedDescriptor(const ScopedDescriptor&) = delete;
    ScopedDescriptor& operator=(const ScopedDescriptor&) = delete;
    int get() const noexcept { return descriptor_; }

private:
    int descriptor_;
};
} // namespace

RuleConfigurationResult parse_rule_configuration(std::string_view text) {
    if (text.size() > max_rule_file_bytes) {
        return RuleConfigurationError{0, "configuration exceeds 1 MiB"};
    }
    RuleConfiguration config;
    std::size_t line_number = 0;
    while (!text.empty()) {
        ++line_number;
        const auto newline = text.find('\n');
        auto line = text.substr(0, newline);
        text = newline == std::string_view::npos ? std::string_view{} : text.substr(newline + 1);
        if (line.size() > max_rule_line_bytes) {
            return RuleConfigurationError{line_number, "line exceeds 4096 bytes"};
        }
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        const auto tokens = tokens_for_line(line);
        if (tokens.empty()) continue;
        const auto error = [line_number](std::string message) -> RuleConfigurationResult {
            return RuleConfigurationError{line_number, std::move(message)};
        };
        if (tokens[0] == "default") {
            if (config.default_line != 0) return error("duplicate default policy");
            if (tokens.size() != 2) return error("expected default allow or default block");
            const auto action = parse_action(tokens[1]);
            if (!action) return error("expected default allow or default block");
            config.default_action = *action;
            config.default_line = line_number;
            continue;
        }
        if (config.default_line == 0) return error("default policy must appear before rules");
        if (config.rules.size() >= max_rule_count) return error("configuration exceeds 4096 rules");
        if (tokens.size() < 6 || tokens[2] != "from" || tokens[4] != "to") {
            return error("expected ACTION PROTOCOL from SOURCE to DESTINATION");
        }
        Rule rule;
        const auto action = parse_action(tokens[0]);
        if (!action) return error("action must be allow or block");
        rule.action = *action;
        if (tokens[1] == "tcp") rule.protocol = 6;
        else if (tokens[1] == "udp") rule.protocol = 17;
        else if (tokens[1] == "icmp") rule.protocol = 1;
        else if (tokens[1] != "any") return error("protocol must be tcp, udp, icmp or any");
        for (const auto index : {3u, 5u}) {
            if (tokens[index] == "any") continue;
            const auto address = parse_rule_address(tokens[index]);
            if (const auto* invalid = std::get_if<RuleAddressError>(&address)) {
                return error(std::string(index == 3 ? "source " : "destination ") +
                             (*invalid == RuleAddressError::invalid_prefix ?
                              "prefix must be a decimal number in 0..32" :
                              "must be an IPv4 address, CIDR or any"));
            }
            (index == 3 ? rule.source_address : rule.destination_address) = std::get<Ipv4Cidr>(address);
        }
        std::size_t position = 6;
        for (const auto keyword : {"source-port", "destination-port"}) {
            if (position == tokens.size() || tokens[position] != keyword) continue;
            if (++position == tokens.size()) return error(std::string(keyword) + " needs a port number");
            const auto result = parse_rule_port(tokens[position++]);
            const auto* port = std::get_if<std::uint16_t>(&result);
            if (!port) return error(std::string(keyword) + " must be decimal 0..65535 without leading zeros");
            (std::string_view(keyword) == "source-port" ? rule.source_port : rule.destination_port) = *port;
        }
        if (position != tokens.size()) return error("unexpected or duplicate clause (source-port must precede destination-port)");
        if (rule.protocol == 1 && (rule.source_port || rule.destination_port)) {
            return error("ICMP rules cannot specify ports");
        }
        config.rules.push_back(rule);
        config.rule_lines.push_back(line_number);
    }
    if (config.default_line == 0) return RuleConfigurationError{1, "missing default allow or default block"};
    return config;
}

RuleConfigurationResult load_rule_configuration(const std::string& path) {
    const int descriptor =
        ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (descriptor < 0) return RuleConfigurationError{0, "cannot open rule file"};
    const ScopedDescriptor input(descriptor);
    struct stat metadata {};
    if (::fstat(input.get(), &metadata) != 0)
        return RuleConfigurationError{0, "cannot read rule file"};
    if (!S_ISREG(metadata.st_mode))
        return RuleConfigurationError{0, "rule file must be a regular file"};

    std::string text;
    std::array<char, 4096> buffer{};
    while (true) {
        const ssize_t count = ::read(input.get(), buffer.data(), buffer.size());
        if (count < 0) {
            if (errno == EINTR) continue;
            return RuleConfigurationError{0, "cannot read rule file"};
        }
        if (count == 0) break;
        const auto chunk = static_cast<std::size_t>(count);
        if (text.size() + chunk > max_rule_file_bytes)
            return RuleConfigurationError{0, "configuration exceeds 1 MiB"};
        text.append(buffer.data(), chunk);
    }
    return parse_rule_configuration(text);
}
} // namespace sentinel
