"""End-to-end rule management checks using real sentineld and sentinel processes."""

from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


def wait_for_ready(process, timeout=5.0):
    output = ""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output += process.stdout.read() or ""
            break
        ready, _, _ = select.select([process.stdout], [], [], 0.05)
        if ready:
            line = process.stdout.readline()
            if not line:
                break
            output += line
            if "Ready" in output:
                return output
    raise AssertionError(f"daemon did not become ready: {output!r}")


def frame(payload):
    data = payload.encode()
    return b"SNT1" + struct.pack("!I", len(data)) + data


def read_frame(stream):
    header = b""
    while len(header) < 8:
        chunk = stream.recv(8 - len(header))
        if not chunk:
            raise AssertionError("connection closed before frame header")
        header += chunk
    assert header[:4] == b"SNT1", header
    length = struct.unpack("!I", header[4:])[0]
    payload = b""
    while len(payload) < length:
        chunk = stream.recv(length - len(payload))
        if not chunk:
            raise AssertionError("connection closed before frame payload")
        payload += chunk
    return payload.decode()


def raw_exchange(socket_path, data):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(str(socket_path))
        client.sendall(data)
        return read_frame(client)


def run_cli(sentinel, socket_path, *arguments):
    return subprocess.run(
        [str(sentinel), "--socket", str(socket_path), *arguments],
        text=True,
        capture_output=True,
        timeout=5,
    )


def expect_success(result, expected_stdout, label):
    assert result.returncode == 0, (label, result.stdout, result.stderr)
    assert result.stderr == "", (label, result.stderr)
    assert result.stdout == expected_stdout, (label, result.stdout)


def expect_failure(result, expected_stderr, expected_returncode, label):
    assert result.returncode == expected_returncode, (
        label,
        result.returncode,
        result.stdout,
        result.stderr,
    )
    assert result.stdout == "", (label, result.stdout)
    assert expected_stderr in result.stderr, (label, result.stderr)


def main():
    daemon = Path(sys.argv[1])
    sentinel = Path(sys.argv[2])
    with tempfile.TemporaryDirectory(prefix="sentinel-rules-") as directory:
        root = Path(directory)
        rules = root / "rules.sentinel"
        rules.write_text(
            "default block\n"
            "allow tcp from 10.0.0.1 to any destination-port 22\n"
            "block udp from any to any destination-port 53\n"
        )
        socket_path = root / "control.sock"

        process = subprocess.Popen(
            [str(daemon), "--socket", str(socket_path), str(rules)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ready = wait_for_ready(process)
            assert f"rules=2 default=drop control-socket={socket_path}" in ready, ready
            assert "(no packet queue attached)" in ready, ready

            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(
                listing,
                "rules=2 default=drop\n"
                "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
                "2: block udp from any to any destination-port 53\n",
                "initial rules list",
            )

            added = run_cli(
                sentinel,
                socket_path,
                "rules",
                "add",
                "allow udp from 192.168.0.42/24 to any source-port 0 destination-port 123",
            )
            expect_success(added, "added rule id=3\n", "add valid rule")
            status = run_cli(sentinel, socket_path, "status")
            expect_success(status, "state=running rules=3 default=drop\n", "status after add")
            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(
                listing,
                "rules=3 default=drop\n"
                "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
                "2: block udp from any to any destination-port 53\n"
                "3: allow udp from 192.168.0.0/24 to any source-port 0 destination-port 123\n",
                "rules list after add",
            )

            for invalid_rule, message in (
                (
                    "allow tcp from 10.0.0.1 to any destination-port 70000",
                    "destination-port must be decimal 0..65535",
                ),
                ("allow sctp from any to any", "protocol must be tcp, udp, icmp or any"),
                ("default allow", "duplicate default policy"),
                ("   ", "exactly one rule"),
            ):
                rejected = run_cli(sentinel, socket_path, "rules", "add", invalid_rule)
                expect_failure(rejected, message, 1, f"reject rule {invalid_rule!r}")
            unparsed = run_cli(sentinel, socket_path, "rules", "add", "")
            expect_failure(unparsed, "Usage:", 2, "empty CLI rule rejected before daemon")
            multiline = run_cli(
                sentinel,
                socket_path,
                "rules",
                "add",
                "allow tcp from any to any\nblock any from any to any",
            )
            expect_failure(multiline, "rule must be a single line", 2, "CLI multiline rule")
            status = run_cli(sentinel, socket_path, "status")
            expect_success(status, "state=running rules=3 default=drop\n", "status unchanged")

            removed = run_cli(sentinel, socket_path, "rules", "remove", "2")
            expect_success(removed, "removed rule id=2\n", "remove existing rule")
            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(
                listing,
                "rules=2 default=drop\n"
                "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
                "3: allow udp from 192.168.0.0/24 to any source-port 0 destination-port 123\n",
                "rules list after removal",
            )

            again = run_cli(sentinel, socket_path, "rules", "remove", "2")
            expect_failure(again, "Error: rule not found: 2", 1, "remove missing id")
            nonnumeric = run_cli(sentinel, socket_path, "rules", "remove", "abc")
            expect_failure(
                nonnumeric,
                "Error: invalid request: rules remove requires one decimal rule id",
                1,
                "remove nonnumeric id",
            )
            overflow = run_cli(
                sentinel, socket_path, "rules", "remove", "18446744073709551616"
            )
            expect_failure(overflow, "Error: rule id is out of range", 1, "remove overflow id")
            zero = run_cli(sentinel, socket_path, "rules", "remove", "0")
            expect_failure(zero, "Error: rule not found: 0", 1, "remove zero id")

            leading_zeros = run_cli(sentinel, socket_path, "rules", "remove", "0001")
            expect_success(leading_zeros, "removed rule id=1\n", "remove leading-zero id")
            added_after = run_cli(
                sentinel,
                socket_path,
                "rules",
                "add",
                "block tcp from any to any destination-port 23",
            )
            expect_success(added_after, "added rule id=4\n", "add after removals")
            final_listing = (
                "rules=2 default=drop\n"
                "3: allow udp from 192.168.0.0/24 to any source-port 0 destination-port 123\n"
                "4: block tcp from any to any destination-port 23\n"
            )
            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(listing, final_listing, "final rules list")

            for malformed, expected in (
                (frame("RULES ADD"), "ERR invalid request: rules add requires a rule"),
                (
                    frame("RULES REMOVE abc"),
                    "ERR invalid request: rules remove requires one decimal rule id",
                ),
                (
                    frame("RULES LIST extra"),
                    "ERR invalid request: rules list does not accept arguments",
                ),
                (
                    frame("RULES ADD allow tcp from any to any\nblock any from any to any"),
                    "ERR invalid request: control request must be one line without NUL",
                ),
                (frame("RULES ADD bogus"), "ERR invalid rule: "),
            ):
                reply = raw_exchange(socket_path, malformed)
                assert reply.startswith(expected), (reply, expected)

            status = run_cli(sentinel, socket_path, "status")
            expect_success(status, "state=running rules=2 default=drop\n", "status after raw requests")
            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(listing, final_listing, "listing unchanged by rejected raw requests")

            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 0, (process.returncode, stdout, stderr)
            assert "Stopped: SIGTERM" in stdout, stdout
            assert stderr == "", stderr
            assert not socket_path.exists(), "daemon left its control socket behind"
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    print("Rule management CLI cases passed")


if __name__ == "__main__":
    main()
