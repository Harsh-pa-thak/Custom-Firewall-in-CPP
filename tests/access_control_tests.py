"""Process-level authorized and denied control socket access checks."""

from pathlib import Path
import os
import signal
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

from rule_management_tests import (
    expect_failure,
    expect_success,
    run_cli,
    wait_for_ready,
)


def expect_usage_failure(daemon, arguments, label):
    result = subprocess.run(
        [str(daemon), *arguments],
        text=True,
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 2, (label, result.returncode, result.stdout, result.stderr)
    assert "Usage: sentineld" in result.stderr, (label, result.stderr)
    assert "Ready" not in result.stdout, (label, result.stdout)


def main():
    daemon = Path(sys.argv[1])
    sentinel = Path(sys.argv[2])
    with tempfile.TemporaryDirectory(prefix="sentinel-access-") as directory:
        root = Path(directory)
        rules = root / "rules.sentinel"
        rules.write_text(
            "default block\n"
            "allow icmp from any to any\n"
        )

        for arguments, label in (
            (["--read-group", "not-a-gid", str(rules)], "non-numeric read group"),
            (["--read-group", "-1", str(rules)], "negative read group"),
            (["--read-group", "4294967295", str(rules)], "reserved read group"),
            (["--read-group", "4294967296", str(rules)], "read group overflow"),
            (
                ["--read-group", str(os.getegid()), "--read-group", str(os.getegid()), str(rules)],
                "duplicate read group",
            ),
            (["--read-group"], "missing read group value"),
        ):
            expect_usage_failure(daemon, arguments, label)

        socket_path = root / "owner.sock"
        process = subprocess.Popen(
            [str(daemon), "--socket", str(socket_path), str(rules)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ready = wait_for_ready(process)
            assert f"control-socket={socket_path}" in ready, ready
            assert "read-group=" not in ready, ready
            info = socket_path.stat()
            assert stat.S_ISSOCK(info.st_mode), info
            assert stat.S_IMODE(info.st_mode) == 0o600, oct(info.st_mode)
            assert info.st_uid == os.geteuid(), (info.st_uid, os.geteuid())
            assert process.poll() is None

            status = run_cli(sentinel, socket_path, "status")
            expect_success(
                status,
                "state=running rules=1 default=drop\n",
                "authorized owner status",
            )
            added = run_cli(
                sentinel,
                socket_path,
                "rules",
                "add",
                "allow tcp from any to any destination-port 22",
            )
            expect_success(added, "added rule id=2\n", "authorized owner mutation")

            os.chmod(socket_path, 0)
            try:
                denied = run_cli(sentinel, socket_path, "status")
            finally:
                os.chmod(socket_path, 0o600)
            if os.geteuid() != 0:
                expect_failure(
                    denied,
                    "cannot connect to control socket",
                    1,
                    "socket mode 000 denies owner access",
                )

            status = run_cli(sentinel, socket_path, "status")
            expect_success(
                status,
                "state=running rules=2 default=drop\n",
                "owner access recovers after restoring mode 0600",
            )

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

        grouped_socket = root / "grouped.sock"
        grouped = subprocess.Popen(
            [
                str(daemon),
                "--socket",
                str(grouped_socket),
                "--read-group",
                str(os.getegid()),
                str(rules),
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ready = wait_for_ready(grouped)
            assert f"read-group={os.getegid()}" in ready, ready
            info = grouped_socket.stat()
            assert stat.S_ISSOCK(info.st_mode), info
            assert stat.S_IMODE(info.st_mode) == 0o660, oct(info.st_mode)
            assert info.st_gid == os.getegid(), (info.st_gid, os.getegid())

            status = run_cli(sentinel, grouped_socket, "status")
            expect_success(
                status,
                "state=running rules=1 default=drop\n",
                "owner remains administrator with read-only group configured",
            )

            grouped.send_signal(signal.SIGTERM)
            stdout, stderr = grouped.communicate(timeout=5)
            assert grouped.returncode == 0, (grouped.returncode, stdout, stderr)
            assert "Stopped: SIGTERM" in stdout, stdout
            assert stderr == "", stderr
            assert not grouped_socket.exists(), "daemon left grouped socket behind"
        finally:
            if grouped.poll() is None:
                grouped.kill()
                grouped.wait(timeout=5)

    print("Access control CLI cases passed")


if __name__ == "__main__":
    main()
