#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <variant>

namespace sentinel {

struct CapturedPacket {
    // The byte view is valid only during the callback.
    std::span<const std::uint8_t> bytes;
    std::uint32_t original_length;
};

struct PcapReadSummary {
    std::size_t packet_count;
};

enum class PcapReadErrorCode {
    open_failed,
    unsupported_link_type,
    read_failed,
};

struct PcapReadError {
    PcapReadErrorCode code;
    std::string message;
};

using PcapReadResult = std::variant<PcapReadSummary, PcapReadError>;
using PacketCallback = std::function<void(const CapturedPacket&)>;

PcapReadResult read_pcap_file(const std::string& path, const PacketCallback& on_packet);

} // namespace sentinel
