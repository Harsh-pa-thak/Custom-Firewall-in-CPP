#include "live_capture.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <variant>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; ++failures; }
}

class FakeSource : public sentinel::LivePacketSource {
public:
    enum class Mode { packet, idle, error } mode = Mode::packet;
    std::array<std::uint8_t, 3> data{1, 2, 3};
    std::size_t reads = 0;
    sentinel::LiveReadResult next() override {
        ++reads;
        if (mode == Mode::idle) return {sentinel::LiveReadStatus::idle, {}, {}};
        if (mode == Mode::error) return {sentinel::LiveReadStatus::error, {}, "simulated failure"};
        return {sentinel::LiveReadStatus::packet, {data, 60}, {}};
    }
};
} // namespace

int main() {
    FakeSource source;
    std::size_t received = 0;
    const auto on_packet = [&](const sentinel::CapturedPacket& packet) {
        check(packet.bytes.size() == 3 && packet.bytes[2] == 3 && packet.original_length == 60,
              "captured and original lengths");
        ++received;
    };
    const auto never_stop = [] { return false; };
    const auto no_wait = [] {};
    const auto limited = sentinel::run_live_capture_loop(source, on_packet, 2, never_stop, no_wait);
    const auto* summary = std::get_if<sentinel::LiveCaptureSummary>(&limited);
    check(summary && summary->packet_count == 2 && summary->reason == sentinel::LiveStopReason::packet_limit &&
              received == 2 && source.reads == 2, "packet limit");

    source.mode = FakeSource::Mode::idle;
    std::size_t waits = 0;
    const auto idle = sentinel::run_live_capture_loop(source, on_packet, 5,
        [&] { return waits == 3; }, [&] { ++waits; });
    const auto* idle_summary = std::get_if<sentinel::LiveCaptureSummary>(&idle);
    check(idle_summary && idle_summary->packet_count == 0 && idle_summary->reason == sentinel::LiveStopReason::stopped &&
              waits == 3, "idle wait and requested stop");

    source.mode = FakeSource::Mode::error;
    const auto failed = sentinel::run_live_capture_loop(source, on_packet, 1, never_stop, no_wait);
    const auto* error = std::get_if<sentinel::LiveCaptureError>(&failed);
    check(error && error->code == sentinel::LiveCaptureErrorCode::read_failed &&
              error->message == "simulated failure", "capture read error");

    const auto invalid = sentinel::run_live_capture_loop(source, on_packet, 0, never_stop, no_wait);
    const auto* invalid_error = std::get_if<sentinel::LiveCaptureError>(&invalid);
    check(invalid_error && invalid_error->code == sentinel::LiveCaptureErrorCode::invalid_config,
          "zero packet limit rejected");

    source.mode = FakeSource::Mode::packet;
    source.reads = 0;
    const auto stopped = sentinel::run_live_capture_loop(source, on_packet, 2, [] { return true; }, no_wait);
    const auto* stopped_summary = std::get_if<sentinel::LiveCaptureSummary>(&stopped);
    check(stopped_summary && stopped_summary->packet_count == 0 && source.reads == 0,
          "stop before first packet");
    return failures == 0 ? 0 : 1;
}
