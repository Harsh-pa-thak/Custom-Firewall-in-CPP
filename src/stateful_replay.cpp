#include "stateful_replay.hpp"
#include "stateful_firewall.hpp"
#include "rule_parser.hpp"

#include <charconv>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace sentinel {
namespace {
int nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}
} // namespace

int replay_state(const char* rules_path, const char* trace_path, std::size_t max_entries) {
    auto loaded = load_rule_configuration(rules_path);
    if (const auto* error = std::get_if<RuleConfigurationError>(&loaded)) {
        std::cerr << rules_path << ':' << error->line << ": " << error->message << '\n';
        return 1;
    }
    auto config = std::get<RuleConfiguration>(std::move(loaded));
    TrackerConfig limits;
    limits.max_entries = max_entries;
    StatefulFirewall engine(config.rules, config.default_action, limits);
    std::ifstream input(trace_path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot open state replay trace");
    std::string line;
    std::size_t total = 0, number = 0;
    bool errors = false;
    auto process = [&] {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line.front() == '#') return;
        if (++number > 100000) throw std::runtime_error("trace exceeds 100000 packets");
        const auto separator = line.find(' ');
        if (separator == std::string::npos) throw std::runtime_error("trace requires: milliseconds IPv4-hex");
        std::uint64_t now{};
        const auto parsed = std::from_chars(line.data(), line.data() + separator, now);
        if (parsed.ec != std::errc{} || parsed.ptr != line.data() + separator)
            throw std::runtime_error("invalid trace timestamp");
        const std::string_view hex{line.data() + separator + 1, line.size() - separator - 1};
        if (hex.empty() || hex.size() % 2) throw std::runtime_error("invalid trace hex length");
        std::vector<std::uint8_t> bytes;
        bytes.reserve(hex.size() / 2);
        for (std::size_t i = 0; i < hex.size(); i += 2) {
            const int high = nibble(hex[i]), low = nibble(hex[i + 1]);
            if (high < 0 || low < 0) throw std::runtime_error("invalid trace hex digit");
            bytes.push_back(static_cast<std::uint8_t>(high * 16 + low));
        }
        const auto result = engine.evaluate_ipv4(bytes, now);
        std::cout << "Packet " << number << ": "
                  << (result.action == RuleAction::allow ? "ALLOW" : "DROP")
                  << " (" << state_reason_message(result.reason) << ')';
        if (result.rule_index) std::cout << " rule-line=" << config.rule_lines.at(*result.rule_index);
        if (result.direction) std::cout << " direction=" <<
            (*result.direction == FlowDirection::original ? "original" : "reverse");
        if (result.tcp_phase) std::cout << " tcp=" << tcp_phase_name(*result.tcp_phase);
        if (result.tcp_error) std::cout << " detail=" << tcp_state_error_message(*result.tcp_error);
        std::cout << " entries=" << engine.size() << '\n';
        errors |= result.reason == StateReason::malformed_packet ||
                  result.reason == StateReason::clock_regression ||
                  result.reason == StateReason::resource_failure;
    };
    char ch;
    while (input.get(ch)) {
        if (++total > 16 * 1024 * 1024) throw std::runtime_error("trace exceeds 16 MiB");
        if (ch == '\n') { process(); line.clear(); }
        else {
            if (line.size() >= 131092) throw std::runtime_error("trace line exceeds limit");
            line.push_back(ch);
        }
    }
    if (input.bad()) throw std::runtime_error("trace read failed");
    if (!line.empty()) process();
    const auto& statistics = engine.traffic_statistics();
    std::cout << "Packets replayed: " << number << "; active entries: " << engine.size() << '\n'
              << "Traffic statistics: packets=" << statistics.packets
              << " allowed=" << statistics.allowed << " dropped=" << statistics.dropped
              << " new-flows=" << statistics.new_flows << '\n';
    return errors ? 1 : 0;
}
} // namespace sentinel
