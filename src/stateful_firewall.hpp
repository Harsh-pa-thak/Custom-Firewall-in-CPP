#pragma once

#include "connection_table.hpp"
#include "frame_parser.hpp"
#include "rule.hpp"
#include "state_decision.hpp"
#include "traffic_statistics.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace sentinel {

class SecurityEventListener;
class TemporaryBlockTable;

struct TrackerConfig {
    std::size_t max_entries{4096};
    std::uint64_t handshake_ms{30000};
    std::uint64_t established_ms{300000};
    std::uint64_t closing_ms{30000};
    std::uint64_t time_wait_ms{30000};
    std::uint64_t reset_ms{5000};
    std::uint64_t udp_ms{30000};
    std::uint64_t udp_replied_ms{120000};
};

class StatefulFirewall {
public:
    explicit StatefulFirewall(std::vector<Rule> rules, RuleAction default_action = RuleAction::drop,
                              TrackerConfig config = {});
    // now_ms must come from a monotonic clock; tests may inject deterministic time.
    StateDecision evaluate(const ParsedIpv4Packet& packet, std::uint64_t now_ms);
    StateDecision evaluate_ipv4(std::span<const std::uint8_t> bytes, std::uint64_t now_ms);
    std::size_t expire(std::uint64_t now_ms);

    // Validates the complete candidate before replacing rules; tracked flows remain.
    void replace_rules(std::vector<Rule> rules, RuleAction default_action);
    std::size_t size() const noexcept { return table_.size(); }
    std::optional<ConnectionState> state(const FlowKey& key) const { return table_.state(key); }
    const TrafficStatisticsSnapshot& traffic_statistics() const noexcept {
        return statistics_.snapshot();
    }

    // Listener failures are counted and never alter verdicts; re-entrant evaluation is unsupported.
    void set_security_listener(SecurityEventListener* listener) noexcept { listener_ = listener; }
    std::size_t security_listener_failures() const noexcept { return listener_failures_; }

    // Optional explicit opt-in source blocking; nullptr restores policy-only verdicts.
    void set_temporary_block_table(TemporaryBlockTable* blocks) noexcept { blocks_ = blocks; }

private:
    StateDecision evaluate_parsed(const ParsedIpv4Packet& packet, std::uint64_t now_ms);
    void publish_security_event(const ParsedIpv4Packet* packet, const StateDecision& decision,
                                std::uint64_t now_ms) noexcept;

    TrackerConfig config_;
    std::vector<Rule> rules_;
    RuleAction default_action_;
    ConnectionTable table_;
    std::optional<std::uint64_t> last_time_;
    SecurityEventListener* listener_{};
    TemporaryBlockTable* blocks_{};
    std::size_t listener_failures_{};
    TrafficStatistics statistics_;
    std::uint64_t timeout(const ConnectionState& state) const;
};

const char* state_reason_message(StateReason reason) noexcept;

} // namespace sentinel
