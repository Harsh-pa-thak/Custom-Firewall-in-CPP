#include "pcap_reader.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <variant>
#include <vector>

namespace {
int failures = 0;
void check(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

void write_capture(const std::filesystem::path& path, std::uint8_t link_type,
                   bool add_packet, bool truncate_record = false,
                   std::uint8_t original_length = 60) {
    // Little-endian classic PCAP global header: version 2.4, snaplen 65535.
    const std::array<std::uint8_t, 24> header{
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xff, 0xff, 0, 0, link_type, 0, 0, 0};
    const std::array<std::uint8_t, 16> record{
        0, 0, 0, 0, 0, 0, 0, 0, 14, 0, 0, 0, original_length, 0, 0, 0};
    const std::array<std::uint8_t, 14> frame{
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x00};
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(header.data()), header.size());
    if (add_packet) {
        out.write(reinterpret_cast<const char*>(record.data()), record.size());
        out.write(reinterpret_cast<const char*>(frame.data()), truncate_record ? 3 : frame.size());
    }
    if (!out) throw std::runtime_error("could not create test capture");
}
} // namespace

int main(int argc, char* argv[]) {
    if (argc != 2) return 2;
    const std::filesystem::path dir = argv[1];
    std::filesystem::create_directories(dir);
    const auto packet_path = dir / "packet.pcap";
    const auto empty_path = dir / "empty.pcap";
    const auto unsupported_path = dir / "unsupported.pcap";
    const auto damaged_path = dir / "damaged.pcap";
    const auto corrupt_path = dir / "corrupt.pcap";
    write_capture(packet_path, 1, true);
    write_capture(empty_path, 1, false);
    write_capture(unsupported_path, 101, false);
    write_capture(damaged_path, 1, true, true);
    {
        std::ofstream corrupt(corrupt_path, std::ios::binary | std::ios::trunc);
        corrupt << "not a pcap";
        if (!corrupt) throw std::runtime_error("could not create corrupt test capture");
    }

    // A 42-byte Ethernet + IPv4 + empty UDP packet with a valid IPv4 checksum.
    const std::array<std::uint8_t, 24> pcap_header{
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xff, 0xff, 0, 0, 1, 0, 0, 0};
    const std::array<std::uint8_t, 16> packet_header{
        0, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 42, 0, 0, 0};
    const std::array<std::uint8_t, 42> frame{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
        0xb8, 0xb8, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        0xc3, 0x50, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00};
    std::ofstream ipv4_capture(dir / "ipv4.pcap", std::ios::binary | std::ios::trunc);
    ipv4_capture.write(reinterpret_cast<const char*>(pcap_header.data()), pcap_header.size());
    ipv4_capture.write(reinterpret_cast<const char*>(packet_header.data()), packet_header.size());
    ipv4_capture.write(reinterpret_cast<const char*>(frame.data()), frame.size());
    if (!ipv4_capture) throw std::runtime_error("could not create IPv4 capture");
    ipv4_capture.close();

    const std::array<std::uint8_t, 16> tcp_record{
        0, 0, 0, 0, 0, 0, 0, 0, 54, 0, 0, 0, 54, 0, 0, 0};
    const std::array<std::uint8_t, 54> tcp_frame{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
        0xf8, 0xb7, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        0xc3, 0x50, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00};
    std::ofstream tcp_capture(dir / "tcp.pcap", std::ios::binary | std::ios::trunc);
    tcp_capture.write(reinterpret_cast<const char*>(pcap_header.data()), pcap_header.size());
    tcp_capture.write(reinterpret_cast<const char*>(tcp_record.data()), tcp_record.size());
    tcp_capture.write(reinterpret_cast<const char*>(tcp_frame.data()), tcp_frame.size());
    if (!tcp_capture) throw std::runtime_error("could not create TCP capture");
    tcp_capture.close();
    
    auto short_record = packet_header;
    short_record[8] = 34;

    std::ofstream mixed(
        dir / "mixed.pcap",
        std::ios::binary | std::ios::trunc);

    
    mixed.write(reinterpret_cast<const char*>(pcap_header.data()),
                pcap_header.size());

    
    mixed.write(reinterpret_cast<const char*>(packet_header.data()),
                packet_header.size());
    mixed.write(reinterpret_cast<const char*>(frame.data()),
                frame.size());

    
    mixed.write(reinterpret_cast<const char*>(short_record.data()),
                short_record.size());
    mixed.write(reinterpret_cast<const char*>(frame.data()), 34);

    mixed.write(reinterpret_cast<const char*>(tcp_record.data()),
                tcp_record.size());
    mixed.write(reinterpret_cast<const char*>(tcp_frame.data()),
                tcp_frame.size());

    mixed.close();
    if (!mixed) {
        throw std::runtime_error("could not create mixed capture");
    }

    auto icmp_frame = frame;
    icmp_frame[20] = 0; icmp_frame[23] = 1;
    icmp_frame[24] = 0xf8; icmp_frame[25] = 0xc8;
    icmp_frame[34] = 8; icmp_frame[35] = 0; icmp_frame[36] = 0x12; icmp_frame[37] = 0x34;
    icmp_frame[38] = 0xab; icmp_frame[39] = 0xcd; icmp_frame[40] = 0; icmp_frame[41] = 7;
    std::ofstream icmp_capture(dir / "icmp.pcap", std::ios::binary | std::ios::trunc);
    icmp_capture.write(reinterpret_cast<const char*>(pcap_header.data()), pcap_header.size());
    icmp_capture.write(reinterpret_cast<const char*>(packet_header.data()), packet_header.size());
    icmp_capture.write(reinterpret_cast<const char*>(icmp_frame.data()), icmp_frame.size());
    if (!icmp_capture) throw std::runtime_error("could not create ICMP capture");
    icmp_capture.close();

    std::size_t callbacks = 0;
    std::vector<std::uint8_t> captured;
    std::uint32_t wire_length = 0;
    const auto capture = [&](const sentinel::CapturedPacket& packet) {
        ++callbacks;
        captured.assign(packet.bytes.begin(), packet.bytes.end());
        wire_length = packet.original_length;
    };
    const auto packet_result = sentinel::read_pcap_file(packet_path.string(), capture);
    const auto* summary = std::get_if<sentinel::PcapReadSummary>(&packet_result);
    check(summary && summary->packet_count == 1 && callbacks == 1 && captured.size() == 14 &&
              captured[0] == 1 && captured[13] == 0 && wire_length == 60,
          "one packet uses captured length and preserves original wire length");

    callbacks = 0;
    const auto inconsistent_path = dir / "inconsistent.pcap";
    for (const std::uint8_t original_length : {0, 13}) {
        write_capture(inconsistent_path, 1, true, false, original_length);
        const auto inconsistent = sentinel::read_pcap_file(inconsistent_path.string(), capture);
        const auto* error = std::get_if<sentinel::PcapReadError>(&inconsistent);
        check(error && error->code == sentinel::PcapReadErrorCode::read_failed &&
                  error->message.find("captured length exceeds original length") != std::string::npos,
              "inconsistent capture lengths report a useful read error");
        check(callbacks == 0, "inconsistent record never reaches the packet callback");
        callbacks = 0;
    }

    const auto exact_path = dir / "exact.pcap";
    write_capture(exact_path, 1, true, false, 14);
    const auto exact = sentinel::read_pcap_file(exact_path.string(), capture);
    const auto* exact_summary = std::get_if<sentinel::PcapReadSummary>(&exact);
    check(exact_summary && exact_summary->packet_count == 1 && callbacks == 1 &&
              captured.size() == 14 && wire_length == 14,
          "equal captured and original lengths are valid");

    callbacks = 0;
    const auto empty = sentinel::read_pcap_file(empty_path.string(), capture);
    const auto* empty_summary = std::get_if<sentinel::PcapReadSummary>(&empty);
    check(empty_summary && empty_summary->packet_count == 0 && callbacks == 0, "empty capture");

    const auto unsupported = sentinel::read_pcap_file(unsupported_path.string(), capture);
    const auto* unsupported_error = std::get_if<sentinel::PcapReadError>(&unsupported);
    check(unsupported_error && unsupported_error->code == sentinel::PcapReadErrorCode::unsupported_link_type,
          "unsupported link type");

    const auto damaged = sentinel::read_pcap_file(damaged_path.string(), capture);
    const auto* damaged_error = std::get_if<sentinel::PcapReadError>(&damaged);
    check(damaged_error && damaged_error->code == sentinel::PcapReadErrorCode::read_failed,
          "truncated record reports read error");

    const auto missing = sentinel::read_pcap_file((dir / "missing.pcap").string(), capture);
    const auto* missing_error = std::get_if<sentinel::PcapReadError>(&missing);
    check(missing_error && missing_error->code == sentinel::PcapReadErrorCode::open_failed,
          "missing file reports open error");
    const auto corrupt = sentinel::read_pcap_file(corrupt_path.string(), capture);
    const auto* corrupt_error = std::get_if<sentinel::PcapReadError>(&corrupt);
    check(corrupt_error && corrupt_error->code == sentinel::PcapReadErrorCode::open_failed,
          "corrupt capture header reports open error");
    return failures == 0 ? 0 : 1;
}
