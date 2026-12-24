"""End-to-end control socket checks using real sentineld and sentinel processes."""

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


def run_status(sentinel, socket_path):
    return subprocess.run(
        [str(sentinel), "--socket", str(socket_path), "status"],
        text=True,
        capture_output=True,
        timeout=5,
    )


def main():
    daemon = Path(sys.argv[1])
    sentinel = Path(sys.argv[2])
    with tempfile.TemporaryDirectory(prefix="sentinel-ctl-") as directory:
        root = Path(directory)
        rules = root / "rules.sentinel"
        rules.write_text("default block\nallow tcp from 10.0.0.1 to any destination-port 22\n")
        socket_path = root / "control.sock"

        absent = run_status(sentinel, root / "absent.sock")
        assert absent.returncode == 1, absent
        assert "cannot connect to control socket" in absent.stderr, absent

        validation = subprocess.run(
            [str(sentinel), "status", "extra"],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert validation.returncode == 2 and "Usage:" in validation.stderr, validation

        process = subprocess.Popen(
            [str(daemon), "--socket", str(socket_path), str(rules)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ready = wait_for_ready(process)
            assert f"control-socket={socket_path}" in ready, ready
            assert "(no packet queue attached)" in ready, ready
            assert socket_path.exists(), "daemon did not create control socket"
            assert process.poll() is None

            status = run_status(sentinel, socket_path)
            assert status.returncode == 0, (status.stdout, status.stderr)
            assert status.stdout.strip() == "state=running rules=1 default=drop", status
            assert status.stderr == "", status

            for malformed in (
                b"NOPE" + struct.pack("!I", 6),
                b"SNT1" + struct.pack("!I", 100000),
                b"SNT1" + struct.pack("!I", 0),
                frame("STATUS now"),
                frame("BOGUS"),
            ):
                reply = raw_exchange(socket_path, malformed)
                assert reply.startswith("ERR invalid request: "), reply

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as abandoned:
                abandoned.connect(str(socket_path))
                abandoned.close()
            time.sleep(0.05)

            status = run_status(sentinel, socket_path)
            assert status.returncode == 0, (status.stdout, status.stderr)
            assert status.stdout.strip() == "state=running rules=1 default=drop", status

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

        blocked_path = root / "blocked.sock"
        blocked_path.write_text("keep")
        blocked = subprocess.run(
            [str(daemon), "--socket", str(blocked_path), str(rules)],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert blocked.returncode == 1 and "Ready" not in blocked.stdout, blocked
        assert "bind control socket" in blocked.stderr, blocked
        assert blocked_path.read_text() == "keep", "daemon modified preexisting path"

    print("Control socket CLI cases passed")


if __name__ == "__main__":
    main()
