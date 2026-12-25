"""Process-level traffic statistics checks using sentineld and sentinel."""

from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

from rule_management_tests import (
    expect_failure,
    expect_success,
    frame,
    raw_exchange,
    run_cli,
    wait_for_ready,
)

REASONS = (
    "rule_allow",
    "rule_drop",
    "default_allow",
    "default_drop",
    "tracked_flow",
    "invalid_tcp",
    "fragmented",
    "malformed_packet",
    "table_full",
    "clock_regression",
    "ambiguous_endpoints",
    "resource_failure",
    "temporary_block",
)


def stats_text(packets=0, allowed=0, dropped=0, new_flows=0, entries=0):
    lines = [
        f"packets={packets} allowed={allowed} dropped={dropped} "
        f"new-flows={new_flows} entries={entries}"
    ]
    lines.extend(f"{reason}=0" for reason in REASONS)
    return "\n".join(lines)


def main():
    daemon = Path(sys.argv[1])
    sentinel = Path(sys.argv[2])
    with tempfile.TemporaryDirectory(prefix="sentinel-stats-") as directory:
        root = Path(directory)
        rules = root / "rules.sentinel"
        rules.write_text(
            "default block\n"
            "allow tcp from 10.0.0.1 to any destination-port 22\n"
            "block udp from any to any destination-port 53\n"
        )
        reload_rules = root / "reload.sentinel"
        reload_rules.write_text("default allow\nallow icmp from any to any\n")
        socket_path = root / "control.sock"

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

            zero = stats_text()
            stats = run_cli(sentinel, socket_path, "stats")
            expect_success(stats, zero + "\n", "initial zero statistics")

            reply = raw_exchange(socket_path, frame("STATS"))
            assert reply == "OK " + zero, reply

            invalid = raw_exchange(socket_path, frame("STATS extra"))
            assert invalid.startswith("ERR invalid request: "), invalid
            assert "stats does not accept arguments" in invalid, invalid

            trailing = raw_exchange(socket_path, frame("STATS "))
            assert trailing.startswith("ERR invalid request: "), trailing
            assert "stats does not accept arguments" in trailing, trailing

            added = run_cli(
                sentinel,
                socket_path,
                "rules",
                "add",
                "allow tcp from 10.0.0.1 to any destination-port 80",
            )
            expect_success(added, "added rule id=3\n", "add rule before stats")
            reloaded = run_cli(
                sentinel, socket_path, "rules", "reload", str(reload_rules)
            )
            expect_success(
                reloaded, "reloaded rules=1 default=allow\n", "reload rules before stats"
            )
            stats = run_cli(sentinel, socket_path, "stats")
            expect_success(stats, zero + "\n", "management mutations leave stats unchanged")

            extra = run_cli(sentinel, socket_path, "stats", "extra")
            expect_failure(extra, "Usage:", 2, "stats CLI rejects extra arguments")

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

        absent = run_cli(sentinel, root / "absent.sock", "stats")
        expect_failure(absent, "cannot connect to control socket", 1, "stats without daemon")

    print("Statistics CLI cases passed")


if __name__ == "__main__":
    main()
