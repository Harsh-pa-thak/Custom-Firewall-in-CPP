#include "pcap_reader.hpp"

#include <memory>
#include <pcap/pcap.h>
#include <string>

namespace sentinel {

PcapReadResult read_pcap_file(const std::string& path, const PacketCallback& on_packet) {
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    std::unique_ptr<pcap_t, decltype(&pcap_close)> capture(
        pcap_open_offline(path.c_str(), error_buffer), &pcap_close);
    if (!capture) {
        return PcapReadError{PcapReadErrorCode::open_failed, error_buffer};
    }

    const int link_type = pcap_datalink(capture.get());
    if (link_type != DLT_EN10MB) {
        return PcapReadError{PcapReadErrorCode::unsupported_link_type,
                             "Unsupported capture link type: " + std::to_string(link_type)};
    }

    std::size_t packet_count = 0;
    for (;;) {
        pcap_pkthdr* header = nullptr;
        const u_char* data = nullptr;
        const int status = pcap_next_ex(capture.get(), &header, &data);
        if (status == PCAP_ERROR_BREAK) {
            return PcapReadSummary{packet_count};
        }
        if (status == PCAP_ERROR) {
            return PcapReadError{PcapReadErrorCode::read_failed, pcap_geterr(capture.get())};
        }
        if (status == 0) {
            continue;
        }
        if (header->caplen > header->len) {
            return PcapReadError{PcapReadErrorCode::read_failed,
                                 "Invalid packet record: captured length exceeds original length"};
        }
        on_packet(CapturedPacket{std::span<const std::uint8_t>{data, header->caplen}, header->len});
        ++packet_count;
    }
}

} // namespace sentinel
