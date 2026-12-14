#pragma once

#include "connection_table.hpp"

#include <cstdint>
#include <variant>

namespace sentinel {

enum class TcpHandshakeState { initial, syn_seen, syn_ack_seen, complete };
enum class TcpHandshakeError { unexpected_packet, already_complete };

using TcpHandshakeResult = std::variant<TcpHandshakeState, TcpHandshakeError>;

// Tracks flags and direction only; does not validate sequence numbers or authorize traffic.
TcpHandshakeResult next_tcp_handshake_state(
    TcpHandshakeState state, FlowDirection direction, std::uint8_t flags);

} // namespace sentinel
