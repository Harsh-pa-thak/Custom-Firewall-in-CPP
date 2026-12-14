#include "tcp_handshake.hpp"

#include <array>
#include <iostream>
#include <string_view>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

using State = sentinel::TcpHandshakeState;
using Direction = sentinel::FlowDirection;
using Error = sentinel::TcpHandshakeError;

void expect_error(State state, Direction direction, std::uint8_t flags,
                  Error expected, std::string_view message) {
    const auto result = sentinel::next_tcp_handshake_state(state, direction, flags);
    const auto* error = std::get_if<Error>(&result);
    check(error && *error == expected, message);
}
} // namespace

int main() {
    struct Step {
        Direction direction;
        std::uint8_t flags;
        State expected;
    };
    const std::array steps{
        Step{Direction::original, 0x02, State::syn_seen},
        Step{Direction::reverse, 0x12, State::syn_ack_seen},
        Step{Direction::original, 0x10, State::complete},
    };
    State state = State::initial;
    for (const auto& step : steps) {
        const auto result = sentinel::next_tcp_handshake_state(state, step.direction, step.flags);
        const auto* next = std::get_if<State>(&result);
        check(next && *next == step.expected, "normal handshake advances through expected states");
        if (next) state = *next;
    }
    check(state == State::complete, "three-way sequence reaches complete");

    expect_error(State::initial, Direction::reverse, 0x02, Error::unexpected_packet,
                 "opening SYN must define the original direction");
    expect_error(State::initial, Direction::reverse, 0x12, Error::unexpected_packet,
                 "unsolicited SYN/ACK cannot start tracking");
    expect_error(State::initial, Direction::original, 0x10, Error::unexpected_packet,
                 "ACK alone cannot establish a connection");
    expect_error(State::syn_seen, Direction::original, 0x12, Error::unexpected_packet,
                 "SYN/ACK must come from the reverse endpoint");
    expect_error(State::syn_seen, Direction::original, 0x10, Error::unexpected_packet,
                 "final ACK cannot skip SYN/ACK");
    expect_error(State::syn_ack_seen, Direction::reverse, 0x10, Error::unexpected_packet,
                 "final ACK must come from the original endpoint");
    expect_error(State::syn_seen, Direction::original, 0x02, Error::unexpected_packet,
                 "SYN retransmission handling is deferred");
    expect_error(State::syn_ack_seen, Direction::reverse, 0x12, Error::unexpected_packet,
                 "SYN/ACK retransmission handling is deferred");
    expect_error(State::syn_seen, Direction::reverse, 0x02, Error::unexpected_packet,
                 "simultaneous open is unsupported");

    for (unsigned flags = 0; flags <= 255; ++flags) {
        const auto value = static_cast<std::uint8_t>(flags);
        for (const auto direction : {Direction::original, Direction::reverse}) {
            expect_error(State::complete, direction, value, Error::already_complete,
                         "completed handshake is handed off to later handling");
            if (flags == 0x02 || flags == 0x12 || flags == 0x10) continue;
            for (const auto pending : {State::initial, State::syn_seen, State::syn_ack_seen})
                expect_error(pending, direction, value, Error::unexpected_packet,
                             "other flags, including FIN/RST and ECN combinations, are unsupported");
        }
    }

    State unchanged = State::syn_seen;
    const auto rejected = sentinel::next_tcp_handshake_state(unchanged, Direction::original, 0x10);
    if (const auto* next = std::get_if<State>(&rejected)) unchanged = *next;
    check(unchanged == State::syn_seen, "error does not advance caller state");
    const auto recovered = sentinel::next_tcp_handshake_state(unchanged, Direction::reverse, 0x12);
    check(std::get_if<State>(&recovered) && std::get<State>(recovered) == State::syn_ack_seen,
          "expected packet can still advance after a rejected packet");
    return failures == 0 ? 0 : 1;
}
