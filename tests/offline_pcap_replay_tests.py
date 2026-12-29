import ipaddress
from pathlib import Path
import re
import struct
import subprocess
import sys


DEFAULT_POLICY = """# M8.6 offline PCAP replay
default block
allow udp from 192.168.10.0/24 to 192.168.20.5 destination-port 53
allow tcp from 192.168.10.0/24 to 192.168.20.5 destination-port 443
block tcp from 192.168.10.50 to any destination-port 443
allow icmp from any to 192.168.20.5
"""
SOURCE = "192.168.10.20"
CONFLICT_SOURCE = "192.168.10.50"
DESTINATION = "192.168.20.5"


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def ethernet_frame(payload, ethertype=0x0800):
    return bytes.fromhex("020000000002020000000001") + struct.pack("!H", ethertype) + payload


def ipv4_packet(source, destination, protocol, payload, fragment=0):
    source_bytes = ipaddress.IPv4Address(source).packed
    destination_bytes = ipaddress.IPv4Address(destination).packed
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0,
                         fragment, 64, protocol, 0, source_bytes, destination_bytes)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def udp_segment(source, destination, source_port, destination_port, payload=b""):
    segment = struct.pack("!HHHH", source_port, destination_port,
                          8 + len(payload), 0) + payload
    pseudo = (ipaddress.IPv4Address(source).packed +
              ipaddress.IPv4Address(destination).packed +
              struct.pack("!BBH", 0, 17, len(segment)))
    segment = segment[:6] + struct.pack("!H", checksum(pseudo + segment)) + segment[8:]
    return segment


def tcp_segment(source, destination, source_port, destination_port,
                flags=0x02, sequence=100, acknowledgment=0, payload=b""):
    segment = struct.pack("!HHIIBBHHH", source_port, destination_port,
                          sequence, acknowledgment, 0x50, flags, 65535, 0, 0) + payload
    pseudo = (ipaddress.IPv4Address(source).packed +
              ipaddress.IPv4Address(destination).packed +
              struct.pack("!BBH", 0, 6, len(segment)))
    segment = segment[:16] + struct.pack("!H", checksum(pseudo + segment)) + segment[18:]
    return segment


def icmp_echo(identifier, sequence, payload=b""):
    message = struct.pack("!BBHHH", 8, 0, 0, identifier, sequence) + payload
    return message[:2] + struct.pack("!H", checksum(message)) + message[4:]


def udp_frame(source, source_port, destination_port):
    return ethernet_frame(ipv4_packet(
        source, DESTINATION, 17,
        udp_segment(source, DESTINATION, source_port, destination_port)))


def tcp_frame(source, source_port=40000):
    return ethernet_frame(ipv4_packet(
        source, DESTINATION, 6,
        tcp_segment(source, DESTINATION, source_port, 443)))


def icmp_frame(source):
    return ethernet_frame(ipv4_packet(
        source, DESTINATION, 1, icmp_echo(0x1234, 7, b"sentinel")))


def tcp_fragment_frame(source):
    return ethernet_frame(ipv4_packet(source, DESTINATION, 6, b"\0" * 8, fragment=0x2000))


def write_pcap(path, records, link_type=1):
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type))
        for index, record in enumerate(records):
            frame, original_length = record if isinstance(record, tuple) else (record, len(record))
            output.write(struct.pack("<IIII", 1700000000 + index, index * 1000,
                                     len(frame), original_length))
            output.write(frame)


def write_truncated_tail(path, first_frame):
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        output.write(struct.pack("<IIII", 1700000000, 0, len(first_frame), len(first_frame)))
        output.write(first_frame)
        output.write(struct.pack("<IIII", 1700000001, 1000, 14, 14))
        output.write(b"\x01\x02\x03")


def run_sentinel(executable, *arguments, expected=0):
    command = [str(executable), *(str(argument) for argument in arguments)]
    result = subprocess.run(command, text=True, capture_output=True, timeout=10)
    if result.returncode != expected:
        raise AssertionError(
            f"{command}: expected status {expected}, got {result.returncode}; "
            f"stdout={result.stdout!r}; stderr={result.stderr!r}")
    return result


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def require_text(text, expected, context):
    require(expected in text, f"{context}: missing {expected!r} in {text!r}")


def packet_blocks(stdout):
    starts = [match.start() for match in re.finditer(r"^Packet \d+:", stdout, re.MULTILINE)]
    blocks = []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else stdout.find("\nPackets read:", start)
        if end == -1:
            end = len(stdout)
        blocks.append(stdout[start:end])
    return blocks


def policy_replay(executable, fixtures):
    capture = fixtures / "policy-replay.pcap"
    policy = fixtures / "policy.sentinel"
    policy.write_text(DEFAULT_POLICY)
    write_pcap(capture, [
        udp_frame(SOURCE, 53000, 53),
        tcp_frame(SOURCE),
        tcp_frame(CONFLICT_SOURCE),
        icmp_frame(SOURCE),
        udp_frame(SOURCE, 53000, 9999),
        tcp_fragment_frame(SOURCE),
    ])
    result = run_sentinel(executable, "inspect-pcap", capture, "--rules", policy)
    repeat = run_sentinel(executable, "inspect-pcap", capture, "--rules", policy)
    require(result.stdout == repeat.stdout and result.stderr == repeat.stderr,
            "identical replay inputs must produce byte-identical output")
    require(result.stderr == "", f"policy replay emitted stderr: {result.stderr!r}")
    blocks = packet_blocks(result.stdout)
    require(len(blocks) == 6, f"expected six packet blocks, got {len(blocks)}: {result.stdout!r}")
    expected_verdicts = [
        "Offline verdict: ALLOW (rule line 3, matching allow and no matching block)",
        "Offline verdict: ALLOW (rule line 4, matching allow and no matching block)",
        "Offline verdict: DROP (rule line 5, matching block overrides allows)",
        "Offline verdict: ALLOW (rule line 6, matching allow and no matching block)",
        "Offline verdict: DROP (default at line 2, no rule matched)",
        "Offline verdict: DROP (default at line 2, no rule matched)",
    ]
    for index, expected in enumerate(expected_verdicts, start=1):
        require_text(blocks[index - 1], expected, f"policy replay packet {index}")
    require_text(blocks[5], "IPv4 fragment: reassembly is not supported", "fragment replay")
    require("TCP source port:" not in blocks[5], "fragment replay must not decode TCP fields")
    require_text(result.stdout, "Packets read: 6; packets not analyzed: 0", "policy summary")
    require_text(result.stdout, "Policy totals: ALLOW 3; DROP 3; NOT EVALUATED 0", "policy totals")

    bare = run_sentinel(executable, "inspect-pcap", capture)
    require("Offline verdict:" not in bare.stdout and "Offline policy:" not in bare.stdout,
            "capture without --rules must not evaluate a policy")
    require_text(bare.stdout, "Packets read: 6; packets not analyzed: 0", "bare replay")


def partial_and_empty_replay(executable, fixtures, policy):
    frame = udp_frame(SOURCE, 53000, 53)
    partial = fixtures / "partial.pcap"
    write_pcap(partial, [(frame, len(frame) + 4)])
    result = run_sentinel(executable, "inspect-pcap", partial, "--rules", policy)
    require_text(result.stdout, f"captured {len(frame)} bytes, original {len(frame) + 4} bytes",
                 "partial capture lengths")
    require_text(result.stdout, "Offline verdict: ALLOW (rule line 3, matching allow and no matching block)",
                 "partial capture verdict")
    require_text(result.stdout, "Policy totals: ALLOW 1; DROP 0; NOT EVALUATED 0", "partial totals")

    empty = fixtures / "empty.pcap"
    write_pcap(empty, [])
    result = run_sentinel(executable, "inspect-pcap", empty, "--rules", policy)
    require("Packet " not in result.stdout, "empty capture must not print packet blocks")
    require_text(result.stdout, "Packets read: 0; packets not analyzed: 0", "empty summary")
    require_text(result.stdout, "Policy totals: ALLOW 0; DROP 0; NOT EVALUATED 0", "empty totals")


def malformed_continuation(executable, fixtures, policy):
    bad_checksum = bytearray(udp_frame(SOURCE, 53000, 53))
    bad_checksum[24] ^= 0xff
    capture = fixtures / "malformed-continuation.pcap"
    write_pcap(capture, [
        udp_frame(SOURCE, 53000, 53),
        ethernet_frame(b"\0" * 28, 0x0806),
        ethernet_frame(bytes.fromhex("4500001c000000004006")),
        ethernet_frame(b"\x00\x01\x00\x01", 0x8100),
        bytes(bad_checksum),
        tcp_frame(SOURCE),
    ])
    result = run_sentinel(executable, "inspect-pcap", capture, "--rules", policy, expected=1)
    errors = [line for line in result.stderr.splitlines() if line]
    require(errors == [
        "Error: unsupported EtherType: 0x0806",
        "Error: truncated IPv4 packet",
        "Error: VLAN-tagged frames are unsupported",
        "Error: invalid IPv4 header checksum",
    ], f"unexpected malformed packet errors: {errors!r}")
    blocks = packet_blocks(result.stdout)
    require(len(blocks) == 6, f"expected six packet blocks, got {len(blocks)}: {result.stdout!r}")
    require_text(blocks[0], "Offline verdict: ALLOW (rule line 3", "first valid packet")
    for index in range(1, 5):
        require_text(blocks[index], "Offline verdict: NOT EVALUATED (packet parsing failed or unsupported)",
                     f"malformed packet {index + 1}")
    require_text(blocks[5], "Offline verdict: ALLOW (rule line 4", "valid packet after malformed records")
    require_text(result.stdout, "Packets read: 6; packets not analyzed: 4", "malformed summary")
    require_text(result.stdout, "Policy totals: ALLOW 2; DROP 0; NOT EVALUATED 4", "malformed totals")


def failure_cases(executable, fixtures, policy):
    replay = fixtures / "policy-replay.pcap"
    invalid_policy = fixtures / "invalid.sentinel"
    invalid_policy.write_text(
        "default block\nallow tcp from any to any destination-port 99999\n")
    result = run_sentinel(executable, "inspect-pcap", replay, "--rules", invalid_policy, expected=1)
    require(result.stdout == "", "invalid policy must not process packets")
    require_text(result.stderr, "invalid.sentinel:2:", "invalid policy line")

    missing = run_sentinel(executable, "inspect-pcap", fixtures / "missing.pcap",
                           "--rules", policy, expected=1)
    require("Packet " not in missing.stdout, "missing capture must not process packets")
    require_text(missing.stderr, "Error opening capture:", "missing capture error")

    corrupt = fixtures / "corrupt.pcap"
    corrupt.write_bytes(b"not a pcap")
    result = run_sentinel(executable, "inspect-pcap", corrupt, "--rules", policy, expected=1)
    require("Packet " not in result.stdout, "corrupt capture must not process packets")
    require_text(result.stderr, "Error opening capture:", "corrupt capture error")

    unsupported = fixtures / "unsupported-link.pcap"
    write_pcap(unsupported, [], link_type=101)
    result = run_sentinel(executable, "inspect-pcap", unsupported, "--rules", policy, expected=1)
    require("Packet " not in result.stdout, "unsupported link type must not process packets")
    require_text(result.stderr, "Error: Unsupported capture link type:", "unsupported link error")

    inconsistent = fixtures / "inconsistent.pcap"
    frame = udp_frame(SOURCE, 53000, 53)
    write_pcap(inconsistent, [(frame, len(frame) - 1)])
    result = run_sentinel(executable, "inspect-pcap", inconsistent, "--rules", policy, expected=1)
    require("Packet " not in result.stdout, "inconsistent record must not reach packet processing")
    require_text(result.stderr, "captured length exceeds original length", "inconsistent record error")

    truncated = fixtures / "truncated-tail.pcap"
    write_truncated_tail(truncated, frame)
    result = run_sentinel(executable, "inspect-pcap", truncated, "--rules", policy, expected=1)
    require_text(result.stdout, "Offline verdict: ALLOW (rule line 3", "packet before truncated tail")
    require_text(result.stderr, "Error reading capture:", "truncated tail read error")
    require("Packets read:" not in result.stdout, "record read failure must not print final summary")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: offline_pcap_replay_tests.py SENTINEL FIXTURE_DIR")
    executable = Path(sys.argv[1])
    fixtures = Path(sys.argv[2])
    fixtures.mkdir(parents=True, exist_ok=True)

    policy_replay(executable, fixtures)
    policy = fixtures / "policy.sentinel"
    partial_and_empty_replay(executable, fixtures, policy)
    malformed_continuation(executable, fixtures, policy)
    failure_cases(executable, fixtures, policy)
    print("Offline PCAP replay CLI cases passed")


if __name__ == "__main__":
    main()
