"""Process-level structured security logging checks for sentineld."""

import json
from pathlib import Path
import signal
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


def parse_records(result, expected_count, expected_dropped, label):
    assert result.returncode == 0, (label, result.returncode, result.stdout, result.stderr)
    assert result.stderr == "", (label, result.stderr)
    lines = result.stdout.splitlines()
    assert lines, (label, result.stdout)
    assert lines[0] == f"records={expected_count} dropped={expected_dropped}", (
        label,
        lines[0],
    )
    records = [json.loads(line) for line in lines[1:]]
    assert len(records) == expected_count, (label, records)
    for record in records:
        assert isinstance(record.get("timestamp_ms"), int), (label, record)
        assert record["timestamp_ms"] > 0, (label, record)
    return records


def without_timestamp(record):
    return {key: value for key, value in record.items() if key != "timestamp_ms"}


def main():
    daemon = Path(sys.argv[1])
    sentinel = Path(sys.argv[2])

    with tempfile.TemporaryDirectory(prefix="sentinel-security-log-") as directory:
        root = Path(directory)
        rules = root / "rules.sentinel"
        rules.write_text(
            "default block\n"
            "allow tcp from 10.0.0.1 to any destination-port 22\n"
            "block udp from any to any destination-port 53\n"
        )
        reload_rules = root / "reload.sentinel"
        reload_rules.write_text(
            "default allow\n"
            "block tcp from 10.9.0.1 to any destination-port 443\n"
            "allow icmp from any to any\n"
        )
        invalid_rules = root / "invalid.sentinel"
        invalid_rules.write_text(
            "default block\n"
            "allow tcp from any to any destination-port 70000\n"
        )
        state_dir = root / "state"
        state_dir.mkdir()
        state_file = state_dir / "policy.state"
        socket_path = root / "control.sock"

        process = subprocess.Popen(
            [
                str(daemon),
                "--state",
                str(state_file),
                "--socket",
                str(socket_path),
                str(rules),
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ready = wait_for_ready(process)
            assert f"persistence={state_file}" in ready, ready

            initial = run_cli(sentinel, socket_path, "alerts")
            records = parse_records(initial, 1, 0, "initial startup record")
            assert without_timestamp(records[0]) == {
                "event": "daemon_started",
                "rules": 2,
                "default": "drop",
                "persistence": True,
            }, records[0]

            added = run_cli(
                sentinel,
                socket_path,
                "rules",
                "add",
                "allow tcp from 10.0.0.1 to any destination-port 80",
            )
            expect_success(added, "added rule id=3\n", "add audited rule")

            invalid_add = run_cli(
                sentinel, socket_path, "rules", "add", "allow sctp from any to any"
            )
            expect_failure(invalid_add, "protocol must be", 1, "invalid add logged")

            blocked_state_dir = root / "blocked-state"
            state_dir.rename(blocked_state_dir)
            state_dir.write_text("blocks temporary state file creation\n")
            failed_persistence = run_cli(
                sentinel,
                socket_path,
                "rules",
                "add",
                "allow tcp from any to any destination-port 8080",
            )
            expect_failure(
                failed_persistence,
                "cannot persist policy state",
                1,
                "persistence failure logged",
            )
            state_dir.unlink()
            blocked_state_dir.rename(state_dir)

            removed = run_cli(sentinel, socket_path, "rules", "remove", "2")
            expect_success(removed, "removed rule id=2\n", "remove audited rule")

            missing = run_cli(sentinel, socket_path, "rules", "remove", "999")
            expect_failure(missing, "Error: rule not found: 999", 1, "missing remove logged")

            reloaded = run_cli(
                sentinel, socket_path, "rules", "reload", str(reload_rules)
            )
            expect_success(
                reloaded, "reloaded rules=2 default=allow\n", "reload audited"
            )

            invalid_reload = run_cli(
                sentinel, socket_path, "rules", "reload", str(invalid_rules)
            )
            expect_failure(
                invalid_reload, "destination-port must be", 1, "invalid reload logged"
            )

            result = run_cli(sentinel, socket_path, "alerts")
            records = parse_records(result, 8, 0, "complete security log")
            expected = [
                {
                    "event": "daemon_started",
                    "rules": 2,
                    "default": "drop",
                    "persistence": True,
                },
                {"event": "rule_added", "rule_id": 3},
                {
                    "event": "rule_change_failed",
                    "operation": "add",
                    "reason": "invalid_rule",
                },
                {
                    "event": "rule_change_failed",
                    "operation": "add",
                    "reason": "persistence_failed",
                },
                {"event": "rule_removed", "rule_id": 2},
                {
                    "event": "rule_change_failed",
                    "operation": "remove",
                    "reason": "not_found",
                },
                {"event": "rules_reloaded", "rules": 2, "default": "allow"},
                {
                    "event": "rule_change_failed",
                    "operation": "reload",
                    "reason": "invalid_rule_file",
                },
            ]
            assert [without_timestamp(record) for record in records] == expected, (
                records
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

    print("Structured security logging CLI cases passed")


if __name__ == "__main__":
    main()
