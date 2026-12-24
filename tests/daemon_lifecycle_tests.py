"""Process-level lifecycle checks for sentineld; run on the normal host."""

from pathlib import Path
import select
import signal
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


def expect_signal_shutdown(executable, rule_file, signum, socket_path):
    process = subprocess.Popen(
        [str(executable), "--socket", str(socket_path), str(rule_file)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        output = wait_for_ready(process)
        assert process.poll() is None, (process.returncode, output)
        assert f"control-socket={socket_path}" in output, output
        assert "(no packet queue attached)" in output, output
        assert socket_path.exists(), "daemon did not create control socket"
        time.sleep(0.05)
        assert process.poll() is None, "daemon exited before a stop signal"
        process.send_signal(signum)
        stdout, stderr = process.communicate(timeout=5)
        assert process.returncode == 0, (process.returncode, stdout, stderr)
        assert stderr == "", stderr
        assert "Stopped: " in stdout, stdout
        assert not socket_path.exists(), "daemon did not remove control socket"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def main():
    executable = Path(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="sentinel-daemon-") as directory:
        root = Path(directory)
        valid = root / "valid.sentinel"
        valid.write_text(
            "default block\nallow tcp from 10.0.0.1 to any destination-port 22\n"
        )
        invalid = root / "invalid.sentinel"
        invalid.write_text(
            "default allow\nblock tcp from 10.0.0.1 to any destination-port 70000\n"
        )
        missing = root / "missing.sentinel"

        result = subprocess.run(
            [str(executable), "--help"], text=True, capture_output=True, timeout=5
        )
        assert result.returncode == 0 and "Usage: sentineld" in result.stdout, result

        result = subprocess.run(
            [str(executable)], text=True, capture_output=True, timeout=5
        )
        assert result.returncode == 2 and "Usage: sentineld" in result.stderr, result

        result = subprocess.run(
            [str(executable), str(valid), "extra"],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert result.returncode == 2 and "Usage: sentineld" in result.stderr, result

        result = subprocess.run(
            [str(executable), str(missing)],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert result.returncode == 1 and "Ready" not in result.stdout, result
        assert str(missing) in result.stderr, result

        result = subprocess.run(
            [str(executable), str(invalid)],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert result.returncode == 1 and "Ready" not in result.stdout, result
        assert f"{invalid}:2:" in result.stderr, result

        expect_signal_shutdown(executable, valid, signal.SIGTERM, root / "term.sock")
        expect_signal_shutdown(executable, valid, signal.SIGINT, root / "int.sock")

    print("Daemon lifecycle CLI cases passed")


if __name__ == "__main__":
    main()
