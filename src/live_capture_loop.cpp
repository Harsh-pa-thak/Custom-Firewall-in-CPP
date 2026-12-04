#include "live_capture.hpp"

namespace sentinel {

LiveCaptureResult run_live_capture_loop(LivePacketSource& source,
                                        const PacketCallback& on_packet,
                                        std::size_t max_packets,
                                        const std::function<bool()>& stop_requested,
                                        const std::function<void()>& wait_when_idle) {
    if (max_packets == 0 || !on_packet || !stop_requested || !wait_when_idle) {
        return LiveCaptureError{LiveCaptureErrorCode::invalid_config,
                                "Packet limit and callbacks must be valid"};
    }

    std::size_t packet_count = 0;
    while (packet_count < max_packets) {
        if (stop_requested()) return LiveCaptureSummary{packet_count, LiveStopReason::stopped};
        const auto result = source.next();
        switch (result.status) {
        case LiveReadStatus::packet:
            on_packet(result.packet);
            ++packet_count;
            break;
        case LiveReadStatus::idle:
            wait_when_idle();
            break;
        case LiveReadStatus::error:
            return LiveCaptureError{LiveCaptureErrorCode::read_failed, result.message};
        }
    }
    return LiveCaptureSummary{packet_count, LiveStopReason::packet_limit};
}

} // namespace sentinel
