#pragma once

#include "pcap_reader.hpp"

#include <cstddef>
#include <functional>
#include <string>
#include <variant>

namespace sentinel {

enum class LiveReadStatus { packet, idle, error };

struct LiveReadResult {
    LiveReadStatus status;
    CapturedPacket packet{};
    std::string message;
};

class LivePacketSource {
public:
    virtual ~LivePacketSource() = default;
    // A packet's bytes remain valid only until the next call to next().
    virtual LiveReadResult next() = 0;
};

enum class LiveStopReason { packet_limit, stopped };

struct LiveCaptureSummary {
    std::size_t packet_count;
    LiveStopReason reason;
};

enum class LiveCaptureErrorCode { invalid_config, open_failed, unsupported_link_type, read_failed };

struct LiveCaptureError {
    LiveCaptureErrorCode code;
    std::string message;
};

using LiveCaptureResult = std::variant<LiveCaptureSummary, LiveCaptureError>;

// stop_requested and wait_when_idle allow the loop to stop promptly without busy polling.
LiveCaptureResult run_live_capture_loop(LivePacketSource& source,
                                        const PacketCallback& on_packet,
                                        std::size_t max_packets,
                                        const std::function<bool()>& stop_requested,
                                        const std::function<void()>& wait_when_idle);

struct LiveCaptureConfig {
    std::string interface_name;
    unsigned duration_seconds;
    std::size_t max_packets;
};

// The interface must belong to an authorized isolated lab VM.
LiveCaptureResult capture_live(const LiveCaptureConfig& config,
                               const PacketCallback& on_packet,
                               const std::function<bool()>& stop_requested);

} // namespace sentinel
