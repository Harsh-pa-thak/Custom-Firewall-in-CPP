"""Process-level persistence and restart checks for sentineld."""

from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

from rule_management_tests import expect_failure, expect_success, run_cli, wait_for_ready


def start_daemon(daemon, rule_file, socket_path, state_file=None, state_first=False):
    state_arguments = ["--state", str(state_file)] if state_file is not None else []
    socket_arguments = ["--socket", str(socket_path)]
    arguments = state_arguments + socket_arguments if state_first else socket_arguments + state_arguments
    process = subprocess.Popen(
        [str(daemon), *arguments, str(rule_file)],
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


def stop_daemon(process, socket_path):
    try:
        assert process.poll() is None, "daemon exited before SIGTERM"
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=5)
        assert process.returncode == 0, (process.returncode, stdout, stderr)
        assert stderr == "", stderr
        assert "Stopped: SIGTERM" in stdout, stdout
        assert not socket_path.exists(), "daemon did not remove control socket"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def assert_state(path, expected):
    actual = path.read_text()
    assert actual == expected, (path, actual, expected)


def main():
    daemon = Path(sys.argv[1])
    sentinel = Path(sys.argv[2])

    with tempfile.TemporaryDirectory(prefix="sentinel-persistence-") as directory:
        root = Path(directory)

        help_result = subprocess.run(
            [str(daemon), "--help"], text=True, capture_output=True, timeout=5
        )
        assert help_result.returncode == 0, help_result
        assert "--state <path>" in help_result.stdout, help_result.stdout

        startup = root / "startup.sentinel"
        startup.write_text(
            "default block\n"
            "allow tcp from 10.0.0.1 to any destination-port 22\n"
            "block udp from any to any destination-port 53\n"
        )
        startup_reload = root / "reload.sentinel"
        startup_reload.write_text(
            "default allow\n"
            "block tcp from 10.9.0.1 to any destination-port 443\n"
            "allow icmp from any to any\n"
        )
        invalid_startup = root / "invalid-startup.sentinel"
        invalid_startup.write_text(
            "default allow\nblock tcp from 10.0.0.1 to any destination-port 70000\n"
        )
        ignored_startup = root / "ignored-startup.sentinel"
        ignored_startup.write_text("default drop\nthis is not a rule\n")

        for arguments in (
            [str(daemon), "--state"],
            [str(daemon), "--socket", str(root / "missing-state.sock"), "--state"],
            [str(daemon), "--state", "", str(startup)],
            [str(daemon), "--state", "a" * 4097, str(startup)],
            [
                str(daemon),
                "--state",
                str(root / "first.state"),
                "--state",
                str(root / "second.state"),
                str(startup),
            ],
        ):
            rejected = subprocess.run(arguments, text=True, capture_output=True, timeout=5)
            assert rejected.returncode == 2, (arguments, rejected)
            assert rejected.stdout == "", (arguments, rejected.stdout)
            assert "Usage: sentineld" in rejected.stderr, (arguments, rejected.stderr)

        state_dir = root / "state"
        state_dir.mkdir()
        state_file = state_dir / "policy.state"
        socket_path = root / "seed.sock"

        process, ready = start_daemon(daemon, startup, socket_path, state_file)
        try:
            assert ready == (
                f"Ready: rules=2 default=drop control-socket={socket_path} "
                f"(no packet queue attached) persistence={state_file}\n"
            ), ready
            assert state_file.exists(), "first run did not create state file"
            assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
            assert_state(
                state_file,
                "sentinel-policy 1\n"
                "next-id 3\n"
                "default drop\n"
                "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
                "2: block udp from any to any destination-port 53\n",
            )

            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(
                listing,
                "rules=2 default=drop\n"
                "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
                "2: block udp from any to any destination-port 53\n",
                "initial persisted rules list",
            )

            removed = run_cli(sentinel, socket_path, "rules", "remove", "1")
            expect_success(removed, "removed rule id=1\n", "remove persisted rule")
            assert_state(
                state_file,
                "sentinel-policy 1\n"
                "next-id 3\n"
                "default drop\n"
                "2: block udp from any to any destination-port 53\n",
            )

            added = run_cli(sentinel, socket_path, "rules", "add", "allow icmp from any to any")
            expect_success(added, "added rule id=3\n", "add persisted rule")
            assert_state(
                state_file,
                "sentinel-policy 1\n"
                "next-id 4\n"
                "default drop\n"
                "2: block udp from any to any destination-port 53\n"
                "3: allow icmp from any to any\n",
            )

            reloaded = run_cli(sentinel, socket_path, "rules", "reload", str(startup_reload))
            expect_success(reloaded, "reloaded rules=2 default=allow\n", "reload persisted rules")
            assert_state(
                state_file,
                "sentinel-policy 1\n"
                "next-id 6\n"
                "default allow\n"
                "4: block tcp from 10.9.0.1/32 to any destination-port 443\n"
                "5: allow icmp from any to any\n",
            )

            removed = run_cli(sentinel, socket_path, "rules", "remove", "4")
            expect_success(removed, "removed rule id=4\n", "remove reloaded rule")
            assert_state(
                state_file,
                "sentinel-policy 1\n"
                "next-id 6\n"
                "default allow\n"
                "5: allow icmp from any to any\n",
            )
        finally:
            stop_daemon(process, socket_path)

        socket_path = root / "restart.sock"
        process, ready = start_daemon(
            daemon, ignored_startup, socket_path, state_file, state_first=True
        )
        try:
            assert ready == (
                f"Ready: rules=1 default=allow control-socket={socket_path} "
                f"(no packet queue attached) persistence={state_file}\n"
            ), ready
            status = run_cli(sentinel, socket_path, "status")
            expect_success(status, "state=running rules=1 default=allow\n", "restored status")
            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(
                listing,
                "rules=1 default=allow\n5: allow icmp from any to any\n",
                "restored rules use existing state instead of startup file",
            )

            added = run_cli(sentinel, socket_path, "rules", "add", "block icmp from any to any")
            expect_success(added, "added rule id=6\n", "next id continues after restart")
            assert_state(
                state_file,
                "sentinel-policy 1\n"
                "next-id 7\n"
                "default allow\n"
                "5: allow icmp from any to any\n"
                "6: block icmp from any to any\n",
            )

            removed = run_cli(sentinel, socket_path, "rules", "remove", "5")
            expect_success(removed, "removed rule id=5\n", "remove after restart")
            assert_state(
                state_file,
                "sentinel-policy 1\n"
                "next-id 7\n"
                "default allow\n"
                "6: block icmp from any to any\n",
            )
        finally:
            stop_daemon(process, socket_path)

        socket_path = root / "persist-failure.sock"
        process, ready = start_daemon(daemon, ignored_startup, socket_path, state_file)
        try:
            assert f"rules=1 default=allow control-socket={socket_path}" in ready, ready
            assert f"persistence={state_file}" in ready, ready
            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(
                listing,
                "rules=1 default=allow\n6: block icmp from any to any\n",
                "removal survives second restart",
            )

            blocked_state_dir = root / "blocked-state"
            state_dir.rename(blocked_state_dir)
            state_dir.write_text("blocks creation of temporary policy state files\n")
            before_failure = "sentinel-policy 1\nnext-id 7\ndefault allow\n6: block icmp from any to any\n"
            assert_state(blocked_state_dir / "policy.state", before_failure)

            failed_add = run_cli(
                sentinel, socket_path, "rules", "add", "allow tcp from any to any destination-port 80"
            )
            expect_failure(
                failed_add,
                f"cannot persist policy state {state_file}",
                1,
                "persistence failure rejects mutation",
            )
            listing = run_cli(sentinel, socket_path, "rules", "list")
            expect_success(
                listing,
                "rules=1 default=allow\n6: block icmp from any to any\n",
                "failed persistence leaves active policy unchanged",
            )
            status = run_cli(sentinel, socket_path, "status")
            expect_success(status, "state=running rules=1 default=allow\n", "status after failure")
            assert_state(blocked_state_dir / "policy.state", before_failure)

            state_dir.unlink()
            blocked_state_dir.rename(state_dir)
            added = run_cli(
                sentinel, socket_path, "rules", "add", "allow tcp from any to any destination-port 80"
            )
            expect_success(added, "added rule id=7\n", "persistence recovers after path restored")
            assert_state(
                state_file,
                "sentinel-policy 1\n"
                "next-id 8\n"
                "default allow\n"
                "6: block icmp from any to any\n"
                "7: allow tcp from any to any destination-port 80\n",
            )
            assert [entry.name for entry in state_dir.iterdir()] == ["policy.state"]
        finally:
            stop_daemon(process, socket_path)

        state_after_stop = (
            "sentinel-policy 1\n"
            "next-id 8\n"
            "default allow\n"
            "6: block icmp from any to any\n"
            "7: allow tcp from any to any destination-port 80\n"
        )
        assert_state(state_file, state_after_stop)

        invalid_state = root / "invalid.state"
        invalid_state.write_text(
            "sentinel-policy 1\n"
            "next-id 7\n"
            "default allow\n"
            "7: allow tcp from any to any\n"
        )
        invalid_socket = root / "invalid.sock"
        rejected = subprocess.run(
            [str(daemon), "--socket", str(invalid_socket), "--state", str(invalid_state), str(startup)],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert rejected.returncode == 1, rejected
        assert rejected.stdout == "", rejected.stdout
        assert f"{invalid_state}:2: next-id must be 0 or exceed all active rule ids" in rejected.stderr, rejected.stderr
        assert not invalid_socket.exists()
        assert_state(
            invalid_state,
            "sentinel-policy 1\n"
            "next-id 7\n"
            "default allow\n"
            "7: allow tcp from any to any\n",
        )

        directory_socket = root / "directory-state.sock"
        rejected = subprocess.run(
            [str(daemon), "--socket", str(directory_socket), "--state", str(state_dir), str(startup)],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert rejected.returncode == 1 and rejected.stdout == "", rejected
        assert f"{state_dir}: policy state file must be a regular file" in rejected.stderr, rejected.stderr
        assert not directory_socket.exists()

        fresh_dir = root / "fresh"
        fresh_dir.mkdir()
        fresh_state = fresh_dir / "policy.state"
        fresh_socket = root / "fresh.sock"
        rejected = subprocess.run(
            [str(daemon), "--socket", str(fresh_socket), "--state", str(fresh_state), str(invalid_startup)],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert rejected.returncode == 1 and rejected.stdout == "", rejected
        assert f"{invalid_startup}:2:" in rejected.stderr, rejected.stderr
        assert not fresh_state.exists(), "invalid startup config must not create state"
        assert not fresh_socket.exists()

        missing_state = root / "missing-parent" / "policy.state"
        missing_socket = root / "missing.sock"
        rejected = subprocess.run(
            [str(daemon), "--socket", str(missing_socket), "--state", str(missing_state), str(startup)],
            text=True,
            capture_output=True,
            timeout=5,
        )
        assert rejected.returncode == 1 and rejected.stdout == "", rejected
        assert f"{missing_state}: cannot create temporary policy state file" in rejected.stderr, rejected.stderr
        assert not missing_socket.exists()

        no_state_socket = root / "no-state.sock"
        process, ready = start_daemon(daemon, startup, no_state_socket)
        try:
            assert f"control-socket={no_state_socket}" in ready, ready
            assert "persistence=" not in ready, ready
        finally:
            stop_daemon(process, no_state_socket)

    print("Persistence CLI cases passed")


if __name__ == "__main__":
    main()
