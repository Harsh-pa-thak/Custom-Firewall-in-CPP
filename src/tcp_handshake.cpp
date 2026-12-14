#include "tcp_handshake.hpp"

namespace sentinel {

TcpHandshakeResult next_tcp_handshake_state(
    TcpHandshakeState state, FlowDirection direction, std::uint8_t flags) {
    constexpr std::uint8_t syn = 0x02;
    constexpr std::uint8_t ack = 0x10;

    switch (state) {
    case TcpHandshakeState::initial:
        if (direction == FlowDirection::original && flags == syn)
            return TcpHandshakeState::syn_seen;
        break;
    case TcpHandshakeState::syn_seen:
        if (direction == FlowDirection::reverse && flags == (syn | ack))
            return TcpHandshakeState::syn_ack_seen;
        break;
    case TcpHandshakeState::syn_ack_seen:
        if (direction == FlowDirection::original && flags == ack)
            return TcpHandshakeState::complete;
        break;
    case TcpHandshakeState::complete:
        return TcpHandshakeError::already_complete;
    }
    return TcpHandshakeError::unexpected_packet;
}

} // namespace sentinel
