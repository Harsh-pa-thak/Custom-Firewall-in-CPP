#include "rule.hpp"
#include "frame_parser.hpp"

#include <stdexcept>
#include <string>

namespace sentinel {
namespace {

std::uint32_t address_value(const Ipv4Address& address) {
    return (static_cast<std::uint32_t>(address[0]) << 24) |
           (static_cast<std::uint32_t>(address[1]) << 16) |
           (static_cast<std::uint32_t>(address[2]) << 8) |
           static_cast<std::uint32_t>(address[3]);
}

void append_address(std::string& output, const std::optional<Ipv4Cidr>& cidr) {
    if (!cidr) {
        output += "any";
        return;
    }
    const auto address = cidr->network_address();
    for (std::size_t index = 0; index < address.size(); ++index) {
        if (index != 0) output += '.';
        output += std::to_string(address[index]);
    }
    output += '/';
    output += std::to_string(cidr->prefix_length());
}

} // namespace

Ipv4Cidr::Ipv4Cidr(Ipv4Address address, int prefix_length)
    : network_{0}, mask_{0}, prefix_length_{prefix_length} {
    if (prefix_length < 0 || prefix_length > 32) {
        throw std::invalid_argument(
            "IPv4 prefix length must be between 0 and 32");
    }

    // Handle /0 separately to avoid shifting a 32-bit value by 32.
    mask_ = prefix_length == 0
        ? 0
        : (std::uint32_t{0xffffffff} << (32 - prefix_length));

    network_ = address_value(address) & mask_;
}

bool Ipv4Cidr::contains(const Ipv4Address& address) const {
    return (address_value(address) & mask_) == network_;
}

Ipv4Address Ipv4Cidr::network_address() const {
    return {
        static_cast<std::uint8_t>(network_ >> 24),
        static_cast<std::uint8_t>(network_ >> 16),
        static_cast<std::uint8_t>(network_ >> 8),
        static_cast<std::uint8_t>(network_)
    };
}

bool matches_addresses(
    const Rule& rule,
    const Ipv4Address& source,
    const Ipv4Address& destination) {

    if (rule.source_address &&
        !rule.source_address->contains(source)) {
        return false;
    }

    if (rule.destination_address &&
        !rule.destination_address->contains(destination)) {
        return false;
    }

    return true;
}

void validate_rule(const Rule& rule) {
    if ((rule.source_port || rule.destination_port) &&
        rule.protocol &&
        *rule.protocol != 6 &&
        *rule.protocol != 17) {

        throw std::invalid_argument(
            "Port conditions require TCP, UDP, or an unspecified protocol");
    }
}

std::string format_rule(const Rule& rule) {
    validate_rule(rule);

    std::string output;
    output.reserve(96);
    output += rule.action == RuleAction::allow ? "allow " : "block ";
    if (!rule.protocol) {
        output += "any";
    } else {
        switch (*rule.protocol) {
        case 1: output += "icmp"; break;
        case 6: output += "tcp"; break;
        case 17: output += "udp"; break;
        default: throw std::invalid_argument("rule protocol is unsupported");
        }
    }
    output += " from ";
    append_address(output, rule.source_address);
    output += " to ";
    append_address(output, rule.destination_address);
    if (rule.source_port) {
        output += " source-port ";
        output += std::to_string(*rule.source_port);
    }
    if (rule.destination_port) {
        output += " destination-port ";
        output += std::to_string(*rule.destination_port);
    }
    return output;
}

bool matches_rule(
    const Rule& rule,
    const ParsedIpv4Packet& packet) {

    validate_rule(rule);

    const auto& ip = packet.ipv4;

    if (!matches_addresses(
            rule,
            ip.header.source_address,
            ip.header.destination_address)) {
        return false;
    }

    if (rule.protocol && *rule.protocol != ip.header.protocol) {
        return false;
    }

    // All requested conditions have matched if no ports are specified.
    if (!rule.source_port && !rule.destination_port) {
        return true;
    }

    // Without reassembly, fragments cannot satisfy port conditions.
    if (ip.more_fragments || ip.fragment_offset_bytes != 0) {
        return false;
    }

    std::uint16_t source_port;
    std::uint16_t destination_port;

    if (ip.header.protocol == 6 && packet.tcp) {
        source_port = packet.tcp->source_port;
        destination_port = packet.tcp->destination_port;
    } else if (ip.header.protocol == 17 && packet.udp) {
        source_port = packet.udp->source_port;
        destination_port = packet.udp->destination_port;
    } else {
        return false;
    }

    return (!rule.source_port ||
            *rule.source_port == source_port) &&
           (!rule.destination_port ||
            *rule.destination_port == destination_port);
}

std::optional<RuleMatch> evaluate_rules(
    std::span<const Rule> rules,
    const ParsedIpv4Packet& packet) {

    // Validate every rule before returning any decision.
    for (const auto& rule : rules) {
        validate_rule(rule);
    }

    std::optional<RuleMatch> first_allow;

    for (std::size_t index = 0; index < rules.size(); ++index) {
        if (!matches_rule(rules[index], packet)) {
            continue;
        }

        // Any matching DROP overrides all matching ALLOW rules.
        if (rules[index].action == RuleAction::drop) {
            return RuleMatch{RuleAction::drop, index};
        }

        // Remember the first ALLOW, but keep checking for a DROP.
        if (!first_allow) {
            first_allow = RuleMatch{RuleAction::allow, index};
        }
    }

    // Empty when no rule matched.
    return first_allow;
}

PolicyDecision evaluate_policy(
    std::span<const Rule> rules,
    const ParsedIpv4Packet& packet,
    RuleAction default_action) {

    const auto match = evaluate_rules(rules, packet);

    if (match) {
        return PolicyDecision{match->action, match->rule_index};
    }

    // The default applies only when no rule matched.
    return PolicyDecision{default_action, std::nullopt};
}

} // namespace sentinel