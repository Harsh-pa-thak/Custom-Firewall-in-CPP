#pragma once

#include "flow_key.hpp"
#include "rule.hpp"
#include "state_decision.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace sentinel {

inline constexpr std::size_t max_security_log_entries = 65536;

struct ParsedIpv4Packet;

// Fixed-size decision snapshot without payload bytes.
struct SecurityEvent {
    std::uint64_t timestamp_ms{};
    RuleAction action{RuleAction::drop};
    StateReason reason{StateReason::malformed_packet};
    std::optional<std::size_t> rule_index;
    bool new_flow{};
    std::optional<FlowKey> flow;
    std::optional<FlowDirection> direction;
    std::optional<TcpPhase> tcp_phase;
    std::optional<std::uint8_t> tcp_flags;
    std::optional<TcpStateError> tcp_error;

    bool operator==(const SecurityEvent&) const = default;
};

SecurityEvent make_security_event(const StateDecision& decision, std::uint64_t timestamp_ms);
SecurityEvent make_security_event(const ParsedIpv4Packet& packet, const StateDecision& decision,
                                  std::uint64_t timestamp_ms);

enum class AlertKind {
    port_scan,
    suspicious_syn,
    connection_rate,
};

const char* alert_kind_name(AlertKind kind) noexcept;

// Advisory detection record; it carries no firewall verdict.
struct Alert {
    std::uint64_t timestamp_ms{};
    AlertKind kind{AlertKind::port_scan};
    Ipv4Address source_address{};
    std::uint32_t observed{};
    std::uint32_t threshold{};
    std::uint32_t window_ms{};

    bool operator==(const Alert&) const = default;
};

class SecurityEventListener {
public:
    virtual ~SecurityEventListener() = default;
    virtual void on_security_event(const SecurityEvent& event) = 0;
};

// Fixed-capacity logs keep the earliest records and count later rejections.
class SecurityEventLog final : public SecurityEventListener {
public:
    explicit SecurityEventLog(std::size_t capacity);

    void on_security_event(const SecurityEvent& event) override;
    std::size_t size() const noexcept { return events_.size(); }
    std::size_t capacity() const noexcept { return capacity_; }
    std::size_t dropped() const noexcept { return dropped_; }
    std::span<const SecurityEvent> events() const noexcept { return events_; }

private:
    std::size_t capacity_;
    std::size_t dropped_{};
    std::vector<SecurityEvent> events_;
};

class AlertLog {
public:
    explicit AlertLog(std::size_t capacity);

    bool record(const Alert& alert);
    std::size_t size() const noexcept { return alerts_.size(); }
    std::size_t capacity() const noexcept { return capacity_; }
    std::size_t dropped() const noexcept { return dropped_; }
    std::span<const Alert> alerts() const noexcept { return alerts_; }

private:
    std::size_t capacity_;
    std::size_t dropped_{};
    std::vector<Alert> alerts_;
};

} // namespace sentinel
