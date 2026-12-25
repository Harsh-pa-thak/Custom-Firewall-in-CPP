import ipaddress
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet(reverse=False, protocol=6, flags=2, seq=100, ack=0, payload=b"", port=50000):
    src = ipaddress.IPv4Address("10.0.0.2" if reverse else "10.0.0.1").packed
    dst = ipaddress.IPv4Address("10.0.0.1" if reverse else "10.0.0.2").packed
    sport, dport = (443, port) if reverse else (port, 443)
    if protocol == 6:
        transport = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
        offset = 16
    else:
        transport = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
        offset = 6
    pseudo = src + dst + struct.pack("!BBH", 0, protocol, len(transport))
    value = checksum(pseudo + transport) or 65535
    transport = transport[:offset] + struct.pack("!H", value) + transport[offset + 2:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 0, 0x4000, 64, protocol, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return (ip + transport).hex()


def main():
    executable = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="sentinel-state-replay-") as directory:
        root = Path(directory)
        rules, trace = root / "rules.sentinel", root / "packets.trace"
        rules.write_text("default block\nallow tcp from 10.0.0.1 to any\nallow udp from 10.0.0.1 to any\n")

        def run(lines, expected=0, limit=None):
            trace.write_text("\n".join(lines))
            command = [executable, "replay-state", str(rules), str(trace)]
            if limit is not None:
                command.append(str(limit))
            result = subprocess.run(command, text=True, capture_output=True, timeout=10)
            assert result.returncode == expected, (command, result.stdout, result.stderr)
            return result.stdout

        frames = [packet(), packet(True, flags=0x12, seq=900, ack=101),
                  packet(flags=0x10, seq=101, ack=901),
                  packet(flags=0x18, seq=101, ack=901, payload=b"hello"),
                  packet(True, flags=0x10, seq=901, ack=106),
                  packet(flags=0x11, seq=106, ack=901),
                  packet(True, flags=0x11, seq=901, ack=107),
                  packet(flags=0x10, seq=107, ack=902)]
        output = run([f"{i} {frame}" for i, frame in enumerate(frames)])
        assert output.count(": ALLOW") == 8 and "tcp=time-wait" in output, output
        assert "direction=reverse" in output and "rule-line=2" in output, output
        assert "Traffic statistics: packets=8 allowed=8 dropped=0 new-flows=1" in output, output
        output = run([f"0 {packet(protocol=17)}", f"1 {packet(True, protocol=17)}",
                      f"120001 {packet(True, protocol=17)}"])
        assert output.count(": ALLOW") == 2 and "default DROP" in output, output
        assert "Traffic statistics: packets=3 allowed=2 dropped=1 new-flows=1" in output, output
        output = run([f"0 {packet(protocol=17)}", f"1 {packet(protocol=17, port=50001)}"], limit=1)
        assert "connection table full" in output and "active entries: 1" in output, output
        assert "Traffic statistics: packets=2 allowed=1 dropped=1 new-flows=1" in output, output
        output = run([f"0 {packet()}", f"1 {packet(flags=0x10, seq=101, ack=901)}"])
        assert "invalid or unsupported TCP" in output, output
        assert "Traffic statistics: packets=2 allowed=1 dropped=1 new-flows=1" in output, output
        output = run([f"5 {packet(protocol=17)}", f"4 {packet(protocol=17)}"], expected=1)
        assert "clock moved backwards" in output, output
        assert "Traffic statistics: packets=2 allowed=1 dropped=1 new-flows=1" in output, output
        output = run(["0 4500"], expected=1)
        assert "malformed" in output, output
        assert "Traffic statistics: packets=1 allowed=0 dropped=1 new-flows=0" in output, output
        run(["bad " + packet()], expected=1)
        run(["0 xyz"], expected=1)
        run(["0 " + "00" * 65550], expected=1)
        run([], limit=65537, expected=2)
        output = run([f"0 {packet()}"], limit=0)
        assert "connection table full" in output, output
        rules.write_text("default block\nallow tcp from 10.0.0.1 to any\nblock tcp from 10.0.0.2 to any\n")
        output = run([f"0 {frames[0]}", f"1 {frames[1]}"])
        assert "matching DROP overrides ALLOW and state" in output and "rule-line=3" in output, output
        assert "Traffic statistics: packets=2 allowed=1 dropped=1 new-flows=1" in output, output
        rules.write_text("default block\nallow icmp from any to any destination-port 22\n")
        run([f"0 {frames[0]}"], expected=1)
        missing = subprocess.run([executable, "replay-state", str(root / "missing"), str(trace)],
                                 capture_output=True, timeout=10)
        assert missing.returncode == 1
    print("State replay CLI cases passed")


if __name__ == "__main__":
    main()
