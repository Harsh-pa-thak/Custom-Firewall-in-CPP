#pragma once

#include "flow_key.hpp"
#include "tcp.hpp"

#include <array>
#include <optional>
#include <variant>

namespace sentinel {

enum class TcpPhase { syn_sent, syn_received, established, closing, time_wait, closed };
enum class TcpStateError { invalid_flags, invalid_sequence, invalid_ack, invalid_transition };

struct TcpState {
    TcpPhase phase{TcpPhase::syn_sent};
    std::array<std::uint32_t, 2> initial{};
    std::array<std::uint32_t, 2> next{};
    std::array<std::uint32_t, 2> history{};
    std::array<std::optional<std::uint32_t>, 2> fin_end{};
    std::array<bool, 2> fin_acked{};
};

using TcpStateResult = std::variant<TcpState, TcpStateError>;
TcpStateResult start_tcp(const TcpHeader& packet);
TcpStateResult advance_tcp(TcpState state, FlowDirection direction, const TcpHeader& packet);
const char* tcp_phase_name(TcpPhase phase) noexcept;
const char* tcp_state_error_message(TcpStateError error) noexcept;

} // namespace sentinel
