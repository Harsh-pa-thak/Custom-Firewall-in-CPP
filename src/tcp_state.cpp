#include "tcp_state.hpp"

#include <algorithm>

namespace sentinel {
namespace {
constexpr std::uint8_t fin = 0x01, syn = 0x02, rst = 0x04, psh = 0x08, ack = 0x10;
constexpr std::uint32_t replay_limit = 65535;

std::uint8_t control(const TcpHeader& packet) { return packet.flags & 0x3f; }
bool recent(std::uint32_t value, std::uint32_t frontier, std::uint32_t history) {
    return static_cast<std::uint32_t>(frontier - value) <= history;
}
bool supported(const TcpHeader& packet) {
    return !(packet.flags & 0x20) && packet.payload_length <= 65535;
}
} // namespace

TcpStateResult start_tcp(const TcpHeader& packet) {
    if (!supported(packet) || control(packet) != syn || packet.payload_length != 0)
        return TcpStateError::invalid_flags;
    TcpState state;
    state.initial[0] = packet.sequence_number;
    state.next[0] = packet.sequence_number + 1;
    return state;
}

TcpStateResult advance_tcp(TcpState state, FlowDirection direction, const TcpHeader& packet) {
    if (!supported(packet)) return TcpStateError::invalid_flags;
    const auto flags = control(packet);
    const unsigned side = direction == FlowDirection::original ? 0 : 1;
    const unsigned peer = 1 - side;
    const auto seq = packet.sequence_number;
    const auto acknowledgment = packet.acknowledgment_number;
    if (state.phase == TcpPhase::closed) return TcpStateError::invalid_transition;

    if (flags & rst) {
        if (state.phase == TcpPhase::time_wait) return TcpStateError::invalid_transition;
        if ((flags != rst && flags != (rst | ack)) || packet.payload_length != 0)
            return TcpStateError::invalid_flags;
        if (state.phase == TcpPhase::syn_sent) {
            if (side == 0 && (flags != rst || seq != state.next[0]))
                return TcpStateError::invalid_sequence;
            if (side == 1 && (flags != (rst | ack) || acknowledgment != state.next[0]))
                return TcpStateError::invalid_ack;
        } else {
            if (seq != state.next[side]) return TcpStateError::invalid_sequence;
            if ((flags & ack) && acknowledgment != state.next[peer]) return TcpStateError::invalid_ack;
        }
        state.phase = TcpPhase::closed;
        return state;
    }

    if (state.phase == TcpPhase::syn_sent || state.phase == TcpPhase::syn_received) {
        if (side == 0 && flags == syn && packet.payload_length == 0) {
            if (seq != state.initial[0]) return TcpStateError::invalid_sequence;
            return state;
        }
        if (side == 1 && flags == (syn | ack) && packet.payload_length == 0) {
            if (acknowledgment != state.next[0]) return TcpStateError::invalid_ack;
            if (state.phase == TcpPhase::syn_received && seq != state.initial[1])
                return TcpStateError::invalid_sequence;
            state.initial[1] = seq;
            state.next[1] = seq + 1;
            state.phase = TcpPhase::syn_received;
            return state;
        }
        if (state.phase != TcpPhase::syn_received || side != 0 ||
            (flags != ack && flags != (ack | psh))) return TcpStateError::invalid_transition;
        if (seq != state.next[0]) return TcpStateError::invalid_sequence;
        if (acknowledgment != state.next[1]) return TcpStateError::invalid_ack;
        state.phase = TcpPhase::established;
    }

    // Permit a repeated SYN/ACK after a lost final ACK, without reopening state.
    if (state.phase == TcpPhase::established && side == 1 && flags == (syn | ack) &&
        packet.payload_length == 0 && seq == state.initial[1] &&
        acknowledgment == state.initial[0] + 1) return state;

    if (!(flags & ack) || (flags & ~(ack | psh | fin))) return TcpStateError::invalid_flags;
    if (!recent(acknowledgment, state.next[peer], state.history[peer])) return TcpStateError::invalid_ack;
    const auto length = static_cast<std::uint32_t>(packet.payload_length) + ((flags & fin) ? 1u : 0u);
    const auto end = seq + length;
    if (seq == state.next[side]) {
        if (length && (state.fin_end[side] || state.phase == TcpPhase::time_wait))
            return TcpStateError::invalid_transition;
        state.next[side] = end;
        state.history[side] = std::min(replay_limit, state.history[side] + length);
    } else {
        const auto distance = static_cast<std::uint32_t>(state.next[side] - seq);
        if (!recent(seq, state.next[side], state.history[side]) || length > distance)
            return TcpStateError::invalid_sequence;
        if ((flags & fin) && (!state.fin_end[side] || end != *state.fin_end[side]))
            return TcpStateError::invalid_sequence;
        if (!(flags & fin) && length && state.fin_end[side] && end == *state.fin_end[side])
            return TcpStateError::invalid_sequence;
    }
    if (flags & fin) {
        state.fin_end[side] = end;
        if (state.phase != TcpPhase::time_wait) state.phase = TcpPhase::closing;
    }
    if (state.fin_end[peer] && acknowledgment == *state.fin_end[peer])
        state.fin_acked[peer] = true;
    if (state.fin_end[0] && state.fin_end[1] && state.fin_acked[0] && state.fin_acked[1])
        state.phase = TcpPhase::time_wait;
    return state;
}

const char* tcp_phase_name(TcpPhase phase) noexcept {
    switch (phase) {
    case TcpPhase::syn_sent: return "syn-sent";
    case TcpPhase::syn_received: return "syn-received";
    case TcpPhase::established: return "established";
    case TcpPhase::closing: return "closing";
    case TcpPhase::time_wait: return "time-wait";
    case TcpPhase::closed: return "closed";
    }
    return "unknown";
}

const char* tcp_state_error_message(TcpStateError error) noexcept {
    switch (error) {
    case TcpStateError::invalid_flags: return "unsupported TCP flags or SYN payload";
    case TcpStateError::invalid_sequence: return "unexpected TCP sequence or unsupported partial retransmission";
    case TcpStateError::invalid_ack: return "ACK outside observed sequence range";
    case TcpStateError::invalid_transition: return "packet inconsistent with TCP phase or direction";
    }
    return "unknown TCP state error";
}
} // namespace sentinel
