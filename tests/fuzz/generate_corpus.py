#!/usr/bin/env python3
"""Writes deterministic seed corpora for the Sentinel libFuzzer targets."""

import pathlib
import struct
import sys


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(protocol: int, payload: bytes, *, flags_offset: int = 0, ihl: int = 5,
         total_length: int | None = None, version: int = 4) -> bytes:
    if total_length is None:
        total_length = ihl * 4 + len(payload)
    header = bytearray(struct.pack(
        "!BBHHHBBH4s4s",
        (version << 4) | ihl, 0, total_length, 0x1234, flags_offset, 64, protocol, 0,
        bytes([192, 168, 100, 10]), bytes([192, 168, 100, 20]),
    ))
    header[10:12] = struct.pack("!H", checksum(bytes(header)))
    options = b"\x01" * ((ihl - 5) * 4)
    return bytes(header) + options + payload


def ethernet(payload: bytes, ether_type: int = 0x0800) -> bytes:
    return bytes.fromhex("00112233445566778899aabb") + struct.pack("!H", ether_type) + payload


def tcp(flags: int = 0x02, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", 12345, 443, 1000, 0, 5 << 4, flags, 8192, 0, 0) + payload


def udp(payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", 53000, 53, 8 + len(payload), 0) + payload


def icmp_echo() -> bytes:
    header = struct.pack("!BBHHH", 8, 0, 0, 0x2222, 1) + b"sentinel"
    return header[:2] + struct.pack("!H", checksum(header)) + header[4:]


def control_frame(payload: bytes) -> bytes:
    return b"SNT1" + struct.pack("!I", len(payload)) + payload


def seeds() -> dict[str, dict[str, bytes]]:
    return {
        "frame_parser": {
            "icmp": ethernet(ipv4(1, icmp_echo())),
            "udp": ethernet(ipv4(17, udp(b"query"))),
            "tcp_syn": ethernet(ipv4(6, tcp(0x02), flags_offset=0x4000)),
            "tcp_options": ethernet(ipv4(6, struct.pack("!HHIIBBHHH", 1, 2, 3, 4, 6 << 4, 0x18, 5, 0, 0) + b"\x01\x01\x01\x01" + b"data")),
            "fragment": ethernet(ipv4(6, b"\x00" * 8, flags_offset=0x2000)),
            "arp": ethernet(b"\x00" * 28, 0x0806),
            "vlan": ethernet(b"\x00" * 20, 0x8100),
            "truncated": ethernet(ipv4(6, tcp())[:14]),
            "bad_checksum": ethernet(bytes([0x45, 0, 0, 20]) + b"\x00" * 16),
            "empty": b"",
        },
        "rule_parser": {
            "example": b"default block\nallow tcp from any to any destination-port 22\nallow udp from 192.168.100.0/24 to any destination-port 53\nblock icmp from any to any\n",
            "default_allow": b"default allow\n",
            "comments": b"# comment\ndefault block\nallow any from any to 10.0.0.0/8\n",
            "ports": b"default block\nallow tcp from 1.2.3.4 to 5.6.7.8 source-port 1024 destination-port 65535\n",
            "invalid": b"allow tcp from any to any destination-port 70000\n",
            "empty": b"",
            "crlf": b"default block\r\nallow tcp from any to any\r\n",
        },
        "control_protocol": {
            "status_frame": control_frame(b"STATUS"),
            "stats_raw": b"STATS",
            "rules_add": b"RULES ADD allow tcp from any to any destination-port 22",
            "rules_remove": b"RULES REMOVE 42",
            "rules_reload": b"RULES RELOAD /etc/sentinel/rules.sentinel",
            "alerts": b"ALERTS",
            "ok_response": b"OK",
            "list_response": b"OK 1 allow tcp from any to any",
            "err_response": b"ERR invalid arguments",
            "bad_magic": b"SNT0\x00\x00\x00\x06STATUS",
            "truncated": b"SNT1\x00\x00\x00\x06STAT",
            "empty": b"",
        },
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} OUTPUT_DIR", file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[1])
    for target, entries in seeds().items():
        directory = root / target
        directory.mkdir(parents=True, exist_ok=True)
        for name, data in entries.items():
            (directory / name).write_bytes(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
