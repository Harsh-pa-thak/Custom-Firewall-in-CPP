#include "live_capture.hpp"

#include <chrono>
#include <memory>
#include <pcap/pcap.h>
#include <string>
#include <thread>

namespace sentinel {
namespace {

class PcapLiveSource final : public LivePacketSource {
public:
    explicit PcapLiveSource(pcap_t* capture) : capture_(capture) {}

    LiveReadResult next() override {
        pcap_pkthdr* header = nullptr;
        const u_char* data = nullptr;
        const int status = pcap_next_ex(capture_, &header, &data);
        if (status == 0) return {LiveReadStatus::idle, {}, {}};
        if (status == 1) {
            return {LiveReadStatus::packet,
                    {std::span<const std::uint8_t>{data, header->caplen}, header->len}, {}};
        }
        return {LiveReadStatus::error, {}, pcap_geterr(capture_)};
    }

private:
    pcap_t* capture_;
};

} // namespace

LiveCaptureResult capture_live(const LiveCaptureConfig& config,
                               const PacketCallback& on_packet,
                               const std::function<bool()>& stop_requested) {
    constexpr unsigned max_duration_seconds = 60;
    constexpr std::size_t max_packet_limit = 1000;
    if (config.interface_name.empty() || config.interface_name == "any" ||
        config.duration_seconds == 0 || config.duration_seconds > max_duration_seconds ||
        config.max_packets == 0 || config.max_packets > max_packet_limit || !on_packet || !stop_requested) {
        return LiveCaptureError{LiveCaptureErrorCode::invalid_config,
                                "Specify one interface, 1-60 seconds, and 1-1000 packets"};
    }

    char error_buffer[PCAP_ERRBUF_SIZE]{};
    std::unique_ptr<pcap_t, decltype(&pcap_close)> capture(
        pcap_create(config.interface_name.c_str(), error_buffer), &pcap_close);
    if (!capture) return LiveCaptureError{LiveCaptureErrorCode::open_failed, error_buffer};

    const auto configure = [&](int status) -> bool { return status == 0; };
    if (!configure(pcap_set_snaplen(capture.get(), 262144)) ||
        !configure(pcap_set_promisc(capture.get(), 0)) ||
        !configure(pcap_set_timeout(capture.get(), 100)) ||
        !configure(pcap_set_immediate_mode(capture.get(), 1))) {
        return LiveCaptureError{LiveCaptureErrorCode::open_failed,
                                std::string("Could not configure capture: ") + pcap_geterr(capture.get())};
    }
    const int activate_status = pcap_activate(capture.get());
    if (activate_status != 0) {
        return LiveCaptureError{LiveCaptureErrorCode::open_failed,
                                std::string("Could not activate capture: ") +
                                    pcap_statustostr(activate_status) + " " + pcap_geterr(capture.get())};
    }
    const int link_type = pcap_datalink(capture.get());
    if (link_type != DLT_EN10MB) {
        return LiveCaptureError{LiveCaptureErrorCode::unsupported_link_type,
                                "Unsupported capture link type: " + std::to_string(link_type)};
    }
    if (pcap_setnonblock(capture.get(), 1, error_buffer) != 0) {
        return LiveCaptureError{LiveCaptureErrorCode::open_failed,
                                std::string("Could not enable nonblocking capture: ") + error_buffer};
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(config.duration_seconds);
    PcapLiveSource source{capture.get()};
    return run_live_capture_loop(source, on_packet, config.max_packets,
        [&] { return stop_requested() || std::chrono::steady_clock::now() >= deadline; },
        [] { std::this_thread::sleep_for(std::chrono::milliseconds(20)); });
}

} // namespace sentinel
