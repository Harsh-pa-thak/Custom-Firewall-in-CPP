"""Process-level crash recovery checks for sentineld."""

import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

from rule_management_tests import expect_success, run_cli, wait_for_ready


def start_daemon(daemon, rule_file, socket_path, state_file):
    process = subprocess.Popen(
        [str(daemon), "--state", str(state_file), "--socket", str(socket_path), str(rule_file)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        ready = wait_for_ready(process)
    except BaseException:
        if process.poll() is None:
            process.kill()
        stdout, stderr = process.communicate(timeout=5)
        raise AssertionError(f"daemon startup failed: {stdout!r} {stderr!r}")
    return process, ready


def main():
    daemon = Path(sys.argv[1])
    sentinel = Path(sys.argv[2])

    with tempfile.TemporaryDirectory(prefix="sentinel-crash-") as directory:
        root = Path(directory)
        rules = root / "rules.sentinel"
        rules.write_text(
            "default block\n"
            "allow tcp from 10.0.0.1 to any destination-port 22\n"
            "block udp from any to any destination-port 53\n"
        )
        state = root / "policy.state"
        socket_path = root / "control.sock"

        process, ready = start_daemon(daemon, rules, socket_path, state)
        try:
            assert f"rules=2 default=drop control-socket={socket_path}" in ready, ready
            added = run_cli(sentinel, socket_path, "rules", "add", "allow icmp from any to any")
            expect_success(added, "added rule id=3\n", "add before crash")
            expected_state = (
                "sentinel-policy 1\n"
                "next-id 4\n"
                "default drop\n"
                "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
                "2: block udp from any to any destination-port 53\n"
                "3: allow icmp from any to any\n"
            )
            assert state.read_text() == expected_state, state.read_text()

            process.kill()
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == -signal.SIGKILL, (process.returncode, stdout, stderr)
            assert socket_path.exists() and stat.S_ISSOCK(socket_path.stat().st_mode), \
                "SIGKILL should leave the control socket path behind"

            # A leftover interrupted-save temporary file must not block recovery.
            leftover = root / "policy.state.tmp.CRASHED"
            leftover.write_text("interrupted save\n")
            # The state file is authoritative over a broken startup rule file.
            rules.write_text("default block\nthis is not a rule\n")

            restarted, ready = start_daemon(daemon, rules, socket_path, state)
            try:
                assert ready == (
                    f"Ready: rules=3 default=drop control-socket={socket_path} "
                    f"(no packet queue attached) persistence={state}\n"
                ), ready
                assert state.read_text() == expected_state, state.read_text()

                listing = run_cli(sentinel, socket_path, "rules", "list")
                expect_success(
                    listing,
                    "rules=3 default=drop\n"
                    "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
                    "2: block udp from any to any destination-port 53\n"
                    "3: allow icmp from any to any\n",
                    "persisted policy restored after crash",
                )
                added = run_cli(
                    sentinel, socket_path, "rules", "add",
                    "block tcp from any to any destination-port 23",
                )
                expect_success(added, "added rule id=4\n", "next id continues after crash")
                assert state.read_text() == expected_state.replace(
                    "next-id 4\n", "next-id 5\n"
                ) + "4: block tcp from any to any destination-port 23\n"

                other_rules = root / "other.sentinel"
                other_rules.write_text("default block\n")
                second = subprocess.run(
                    [str(daemon), "--socket", str(socket_path), str(other_rules)],
                    text=True, capture_output=True, timeout=5,
                )
                assert second.returncode == 1, second
                assert second.stdout == "", second.stdout
                assert "bind control socket" in second.stderr, second.stderr
                status = run_cli(sentinel, socket_path, "status")
                expect_success(
                    status, "state=running rules=4 default=drop\n",
                    "live daemon remains reachable after duplicate bind failure",
                )
            finally:
                restarted.send_signal(signal.SIGTERM)
                stdout, stderr = restarted.communicate(timeout=5)
                assert restarted.returncode == 0, (restarted.returncode, stdout, stderr)
                assert stderr == "", stderr
                assert "Stopped: SIGTERM" in stdout, stdout
                assert not socket_path.exists(), "clean stop removes control socket"
            leftover.unlink()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    print("Crash recovery CLI cases passed")


if __name__ == "__main__":
    main()
