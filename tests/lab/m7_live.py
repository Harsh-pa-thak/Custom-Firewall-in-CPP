"""Bounded M7 management-plane checks; run with sudo on the isolated firewall VM."""

import argparse
import json
import os
from pathlib import Path
import pwd
import select
import shutil
import signal
import stat
import subprocess
import sys
import time

EVIDENCE = Path("/tmp/sentinel-m7-evidence")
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


def command(*args):
    return subprocess.run(
        args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=True, timeout=4,
    ).stdout


def require_lab():
    if os.geteuid() != 0:
        raise RuntimeError("run with sudo on the isolated firewall VM")
    if command("systemd-detect-virt", "--vm").strip() != "oracle":
        raise RuntimeError("expected the authorized VirtualBox VM")
    addresses = json.loads(command("ip", "-j", "address", "show", "dev", "enp0s3"))
    if not any(
        address.get("local") == "192.168.100.20" and address.get("prefixlen") == 24
        for link in addresses for address in link.get("addr_info", [])
    ):
        raise RuntimeError("expected the firewall lab address on enp0s3")
    for family in ("-4", "-6"):
        if command("ip", family, "route", "show", "default").strip():
            raise RuntimeError("expected no default route in the firewall lab")
    if command("nft", "list", "ruleset").strip():
        raise RuntimeError("expected an empty nftables ruleset")
    queue_listing = Path("/proc/net/netfilter/nfnetlink_queue")
    if queue_listing.exists() and queue_listing.read_text().strip():
        raise RuntimeError("expected no existing NFQUEUE registrations")


def demote(uid, gid, groups):
    def apply():
        os.setgroups(list(groups))
        os.setgid(gid)
        os.setuid(uid)
    return apply


def environment():
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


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


class Daemon:
    def __init__(self, daemon, arguments, socket_path, uid=0, gid=0, groups=()):
        self.arguments = [str(daemon), *map(str, arguments)]
        self.socket_path = Path(socket_path)
        self.uid = uid
        self.gid = gid
        self.groups = groups
        self.process = None
        self.ready = ""

    def __enter__(self):
        options = {}
        if self.uid != 0 or self.gid != 0 or self.groups:
            options["preexec_fn"] = demote(self.uid, self.gid, self.groups)
        self.process = subprocess.Popen(
            self.arguments, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd="/", env=environment(), **options,
        )
        try:
            self.ready = wait_for_ready(self.process)
        except BaseException:
            self.process.kill()
            self.process.communicate(timeout=5)
            raise
        return self

    def stop(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
        stdout, stderr = self.process.communicate(timeout=5)
        assert self.process.returncode == 0, (self.process.returncode, stdout, stderr)
        assert "Stopped: SIGTERM" in stdout, stdout
        assert stderr == "", stderr
        assert not self.socket_path.exists(), "daemon left its control socket behind"

    def __exit__(self, kind, value, traceback):
        if kind is None:
            self.stop()
            return False
        if self.process.poll() is None:
            self.process.kill()
        self.process.communicate(timeout=5)
        return False


def run_cli(cli, socket_path, *arguments, uid=0, gid=0, groups=()):
    options = {}
    if uid != 0 or gid != 0 or groups:
        options["preexec_fn"] = demote(uid, gid, groups)
    return subprocess.run(
        [str(cli), "--socket", str(socket_path), *arguments],
        text=True, capture_output=True, timeout=5, cwd="/",
        env=environment(), **options,
    )


def expect_success(result, expected_stdout, label):
    assert result.returncode == 0, (label, result.stdout, result.stderr)
    assert result.stderr == "", (label, result.stderr)
    assert result.stdout == expected_stdout, (label, result.stdout)


def expect_failure(result, expected_stderr, expected_returncode, label):
    assert result.returncode == expected_returncode, (
        label, result.returncode, result.stdout, result.stderr,
    )
    assert result.stdout == "", (label, result.stdout)
    assert expected_stderr in result.stderr, (label, result.stderr)


def stats_text(packets=0, allowed=0, dropped=0, new_flows=0, entries=0):
    lines = [
        f"packets={packets} allowed={allowed} dropped={dropped} "
        f"new-flows={new_flows} entries={entries}"
    ]
    lines.extend(f"{reason}=0" for reason in REASONS)
    return "\n".join(lines)


def parse_alerts(result, expected_count, label):
    assert result.returncode == 0, (label, result.returncode, result.stdout, result.stderr)
    assert result.stderr == "", (label, result.stderr)
    lines = result.stdout.splitlines()
    assert lines and lines[0] == f"records={expected_count} dropped=0", (label, lines[:1])
    records = [json.loads(line) for line in lines[1:]]
    assert len(records) == expected_count, (label, records)
    for record in records:
        assert isinstance(record.get("timestamp_ms"), int) and record["timestamp_ms"] > 0
    return records


def without_timestamp(record):
    return {key: value for key, value in record.items() if key != "timestamp_ms"}


def socket_identity(path, mode, uid, gid):
    info = Path(path).stat()
    assert stat.S_ISSOCK(info.st_mode), info
    assert stat.S_IMODE(info.st_mode) == mode, oct(info.st_mode)
    assert info.st_uid == uid, (info.st_uid, uid)
    assert info.st_gid == gid, (info.st_gid, gid)


def write_rule(path, text):
    path.write_text(text)
    path.chmod(0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path("/home/hp/m7-build"))
    args = parser.parse_args()
    require_lab()

    hp = pwd.getpwnam("hp")
    nobody = pwd.getpwnam("nobody")
    assert hp.pw_uid != 0 and hp.pw_gid != 0
    assert nobody.pw_uid != hp.pw_uid and nobody.pw_gid != hp.pw_gid

    if EVIDENCE.exists():
        shutil.rmtree(EVIDENCE)
    EVIDENCE.mkdir(mode=0o755)
    work = EVIDENCE / "work"
    work.mkdir(mode=0o755)
    bin_dir = EVIDENCE / "bin"
    bin_dir.mkdir(mode=0o755)
    cli = bin_dir / "sentinel"
    daemon = bin_dir / "sentineld"
    for source, target in ((args.build / "sentinel", cli),
                           (args.build / "sentineld", daemon)):
        shutil.copy2(source, target)
        target.chmod(0o755)

    log_lines = []

    def record(name, detail):
        line = f"PASS {name}: {detail}"
        print(line, flush=True)
        log_lines.append(line)

    print(
        f"Environment: oracle VM, lab firewall 192.168.100.20/24, "
        f"hp={hp.pw_uid}:{hp.pw_gid}, nobody={nobody.pw_uid}:{nobody.pw_gid}",
        flush=True,
    )

    admin = work / "admin"
    admin.mkdir(mode=0o700)
    state_dir = admin / "state"
    state_dir.mkdir(mode=0o700)
    state_file = state_dir / "policy.state"
    admin_socket = admin / "control.sock"
    startup = admin / "startup.sentinel"
    write_rule(startup, (
        "default block\n"
        "allow tcp from 10.0.0.1 to any destination-port 22\n"
        "block udp from any to any destination-port 53\n"
    ))
    reload_file = admin / "reload.sentinel"
    write_rule(reload_file, (
        "default allow\n"
        "block tcp from 10.9.0.1 to any destination-port 443\n"
        "allow icmp from any to any\n"
    ))
    invalid_reload = admin / "invalid-reload.sentinel"
    write_rule(invalid_reload, (
        "default block\n"
        "allow tcp from any to any destination-port 70000\n"
    ))

    with Daemon(
        daemon,
        ["--state", state_file, "--socket", admin_socket, startup],
        admin_socket,
    ) as running:
        assert running.ready == (
            f"Ready: rules=2 default=drop control-socket={admin_socket} "
            f"(no packet queue attached) persistence={state_file}\n"
        ), running.ready
        socket_identity(admin_socket, 0o600, 0, 0)
        state_info = state_file.stat()
        assert stat.S_IMODE(state_info.st_mode) == 0o600, oct(state_info.st_mode)
        assert state_file.read_text() == (
            "sentinel-policy 1\n"
            "next-id 3\n"
            "default drop\n"
            "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
            "2: block udp from any to any destination-port 53\n"
        )

        status = run_cli(cli, admin_socket, "status")
        expect_success(status, "state=running rules=2 default=drop\n", "initial status")
        listing = run_cli(cli, admin_socket, "rules", "list")
        expect_success(
            listing,
            "rules=2 default=drop\n"
            "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
            "2: block udp from any to any destination-port 53\n",
            "initial listing",
        )
        expect_success(run_cli(cli, admin_socket, "stats"), stats_text() + "\n", "zero stats")
        records = parse_alerts(run_cli(cli, admin_socket, "alerts"), 1, "startup alert")
        assert without_timestamp(records[0]) == {
            "event": "daemon_started", "rules": 2,
            "default": "drop", "persistence": True,
        }, records[0]

        added = run_cli(
            cli, admin_socket, "rules", "add",
            "allow tcp from any to any destination-port 80",
        )
        expect_success(added, "added rule id=3\n", "admin add")
        invalid_add = run_cli(
            cli, admin_socket, "rules", "add", "allow sctp from any to any"
        )
        expect_failure(invalid_add, "protocol must be tcp, udp, icmp or any", 1, "invalid add")
        removed = run_cli(cli, admin_socket, "rules", "remove", "2")
        expect_success(removed, "removed rule id=2\n", "admin remove")
        missing = run_cli(cli, admin_socket, "rules", "remove", "999")
        expect_failure(missing, "Error: rule not found: 999", 1, "missing remove")
        reloaded = run_cli(cli, admin_socket, "rules", "reload", reload_file)
        expect_success(reloaded, "reloaded rules=2 default=allow\n", "admin reload")
        failed_reload = run_cli(cli, admin_socket, "rules", "reload", invalid_reload)
        expect_failure(
            failed_reload,
            "invalid-reload.sentinel:2: destination-port must be decimal 0..65535",
            1, "invalid reload",
        )
        expect_success(
            run_cli(cli, admin_socket, "status"),
            "state=running rules=2 default=allow\n",
            "status after failed reload",
        )
        expect_success(
            run_cli(cli, admin_socket, "rules", "list"),
            "rules=2 default=allow\n"
            "4: block tcp from 10.9.0.1/32 to any destination-port 443\n"
            "5: allow icmp from any to any\n",
            "listing after failed reload",
        )
        expect_success(run_cli(cli, admin_socket, "stats"), stats_text() + "\n", "stats unchanged")
        assert state_file.read_text() == (
            "sentinel-policy 1\n"
            "next-id 6\n"
            "default allow\n"
            "4: block tcp from 10.9.0.1/32 to any destination-port 443\n"
            "5: allow icmp from any to any\n"
        )
        records = parse_alerts(run_cli(cli, admin_socket, "alerts"), 7, "admin log")
        assert [without_timestamp(record) for record in records] == [
            {"event": "daemon_started", "rules": 2, "default": "drop", "persistence": True},
            {"event": "rule_added", "rule_id": 3},
            {"event": "rule_change_failed", "operation": "add", "reason": "invalid_rule"},
            {"event": "rule_removed", "rule_id": 2},
            {"event": "rule_change_failed", "operation": "remove", "reason": "not_found"},
            {"event": "rules_reloaded", "rules": 2, "default": "allow"},
            {"event": "rule_change_failed", "operation": "reload", "reason": "invalid_rule_file"},
        ], records
    record(
        "admin lifecycle",
        "socket 0600 root:root, state 0600, stats zero, 7 JSON log records, failures rollback",
    )

    write_rule(startup, "default drop\nthis is not a rule\n")
    restart_socket = admin / "restart.sock"
    with Daemon(
        daemon,
        ["--state", state_file, "--socket", restart_socket, startup],
        restart_socket,
    ) as running:
        assert running.ready == (
            f"Ready: rules=2 default=allow control-socket={restart_socket} "
            f"(no packet queue attached) persistence={state_file}\n"
        ), running.ready
        expect_success(
            run_cli(cli, restart_socket, "rules", "list"),
            "rules=2 default=allow\n"
            "4: block tcp from 10.9.0.1/32 to any destination-port 443\n"
            "5: allow icmp from any to any\n",
            "restored listing",
        )
        expect_success(
            run_cli(cli, restart_socket, "rules", "add", "block icmp from any to any"),
            "added rule id=6\n",
            "next id after restart",
        )
        assert state_file.read_text() == (
            "sentinel-policy 1\n"
            "next-id 7\n"
            "default allow\n"
            "4: block tcp from 10.9.0.1/32 to any destination-port 443\n"
            "5: allow icmp from any to any\n"
            "6: block icmp from any to any\n"
        )
        records = parse_alerts(run_cli(cli, restart_socket, "alerts"), 2, "restart log")
        assert without_timestamp(records[0]) == {
            "event": "daemon_started", "rules": 2,
            "default": "allow", "persistence": True,
        }, records[0]
        assert without_timestamp(records[1]) == {"event": "rule_added", "rule_id": 6}
    record("authoritative restart", "restored state, ignored startup, next id 6, log reset")

    owner = work / "owner"
    owner.mkdir(mode=0o700)
    os.chown(owner, hp.pw_uid, hp.pw_gid)
    owner_state_dir = owner / "state"
    owner_state_dir.mkdir(mode=0o700)
    os.chown(owner_state_dir, hp.pw_uid, hp.pw_gid)
    owner_state = owner_state_dir / "policy.state"
    owner_socket = owner / "control.sock"
    owner_rules = owner / "rules.sentinel"
    write_rule(owner_rules, "default block\nallow tcp from any to any destination-port 22\n")
    os.chown(owner_rules, hp.pw_uid, hp.pw_gid)

    with Daemon(
        daemon,
        ["--state", owner_state, "--socket", owner_socket, owner_rules],
        owner_socket, hp.pw_uid, hp.pw_gid, (),
    ) as running:
        assert running.ready == (
            f"Ready: rules=1 default=drop control-socket={owner_socket} "
            f"(no packet queue attached) persistence={owner_state}\n"
        ), running.ready
        socket_identity(owner_socket, 0o600, hp.pw_uid, hp.pw_gid)
        assert stat.S_IMODE(owner_state.stat().st_mode) == 0o600
        expect_success(
            run_cli(cli, owner_socket, "status", uid=hp.pw_uid, gid=hp.pw_gid),
            "state=running rules=1 default=drop\n",
            "hp owner status",
        )
        expect_success(
            run_cli(
                cli, owner_socket, "rules", "add",
                "allow udp from any to any destination-port 53",
                uid=hp.pw_uid, gid=hp.pw_gid,
            ),
            "added rule id=2\n",
            "hp owner add",
        )
        expect_failure(
            run_cli(cli, owner_socket, "status"),
            "Error: unauthorized", 1, "root denied on hp-owned socket",
        )
        expect_failure(
            run_cli(
                cli, owner_socket, "status",
                uid=nobody.pw_uid, gid=nobody.pw_gid,
            ),
            "cannot connect to control socket", 1, "nobody blocked by mode 0600",
        )
        records = parse_alerts(
            run_cli(
                cli, owner_socket, "alerts", uid=hp.pw_uid, gid=hp.pw_gid
            ),
            2, "owner log before persistence failure",
        )
        assert [without_timestamp(record) for record in records] == [
            {"event": "daemon_started", "rules": 1, "default": "drop", "persistence": True},
            {"event": "rule_added", "rule_id": 2},
        ], records
    record(
        "non-root owner",
        "hp owns 0600 socket, hp admin, root denied without audit record, nobody blocked",
    )

    with Daemon(
        daemon,
        ["--state", owner_state, "--socket", owner_socket, owner_rules],
        owner_socket, hp.pw_uid, hp.pw_gid, (),
    ) as running:
        before = owner_state.read_text()
        owner_state_dir.chmod(0o500)
        try:
            failed = run_cli(
                cli, owner_socket, "rules", "add",
                "allow tcp from any to any destination-port 80",
                uid=hp.pw_uid, gid=hp.pw_gid,
            )
            expect_failure(
                failed, "Error: cannot persist policy state", 1, "persistence failure add"
            )
            expect_success(
                run_cli(
                    cli, owner_socket, "status", uid=hp.pw_uid, gid=hp.pw_gid
                ),
                "state=running rules=2 default=drop\n",
                "status after persistence failure",
            )
            assert owner_state.read_text() == before
            records = parse_alerts(
                run_cli(
                    cli, owner_socket, "alerts", uid=hp.pw_uid, gid=hp.pw_gid
                ),
                2, "persistence failure log",
            )
            assert without_timestamp(records[0]) == {
                "event": "daemon_started",
                "rules": 2,
                "default": "drop",
                "persistence": True,
            }, records[0]
            assert without_timestamp(records[1]) == {
                "event": "rule_change_failed",
                "operation": "add",
                "reason": "persistence_failed",
            }, records[1]
        finally:
            owner_state_dir.chmod(0o700)
        expect_success(
            run_cli(
                cli, owner_socket, "rules", "add",
                "allow tcp from any to any destination-port 80",
                uid=hp.pw_uid, gid=hp.pw_gid,
            ),
            "added rule id=3\n",
            "add after persistence recovers",
        )
        assert [entry.name for entry in owner_state_dir.iterdir()] == ["policy.state"]
        assert owner_state.read_text() == (
            "sentinel-policy 1\n"
            "next-id 4\n"
            "default drop\n"
            "1: allow tcp from any to any destination-port 22\n"
            "2: allow udp from any to any destination-port 53\n"
            "3: allow tcp from any to any destination-port 80\n"
        )
    record(
        "persistence rollback",
        "read-only state dir rejected add without mutation, recovered with atomic state only",
    )

    group = work / "group"
    group.mkdir(mode=0o755)
    group_socket = group / "control.sock"
    group_rules = group / "rules.sentinel"
    write_rule(group_rules, "default block\nallow icmp from any to any\n")
    group_reload = group / "reload.sentinel"
    write_rule(group_reload, "default allow\nallow tcp from any to any destination-port 22\n")

    with Daemon(
        daemon,
        ["--socket", group_socket, "--read-group", hp.pw_gid, group_rules],
        group_socket,
    ) as running:
        assert running.ready == (
            f"Ready: rules=1 default=drop control-socket={group_socket} "
            f"(no packet queue attached) read-group={hp.pw_gid}\n"
        ), running.ready
        socket_identity(group_socket, 0o660, 0, hp.pw_gid)
        expect_success(
            run_cli(cli, group_socket, "rules", "add",
                    "allow tcp from any to any destination-port 22"),
            "added rule id=2\n", "root admin add with read group",
        )
        expect_success(
            run_cli(
                cli, group_socket, "status", uid=hp.pw_uid, gid=hp.pw_gid
            ),
            "state=running rules=2 default=drop\n",
            "hp read-only status",
        )
        expect_success(
            run_cli(
                cli, group_socket, "rules", "list", uid=hp.pw_uid, gid=hp.pw_gid
            ),
            "rules=2 default=drop\n"
            "1: allow icmp from any to any\n"
            "2: allow tcp from any to any destination-port 22\n",
            "hp read-only list",
        )
        expect_success(
            run_cli(
                cli, group_socket, "stats", uid=hp.pw_uid, gid=hp.pw_gid
            ),
            stats_text() + "\n", "hp read-only stats",
        )
        records = parse_alerts(
            run_cli(
                cli, group_socket, "alerts", uid=hp.pw_uid, gid=hp.pw_gid
            ),
            2, "hp read-only alerts",
        )
        for arguments in (
            ("rules", "add", "allow udp from any to any destination-port 53"),
            ("rules", "remove", "1"),
            ("rules", "reload", str(group_reload)),
        ):
            denied = run_cli(
                cli, group_socket, *arguments, uid=hp.pw_uid, gid=hp.pw_gid
            )
            expect_failure(
                denied, "Error: unauthorized: administrator access required", 1,
                f"read-only denied {arguments[0]} {arguments[1]}",
            )
        expect_success(
            run_cli(cli, group_socket, "status"),
            "state=running rules=2 default=drop\n", "policy unchanged after read-only denies",
        )
    record(
        "read-group access",
        "socket 0660 root:1000, hp read-only status/list/stats/alerts, management denied",
    )

    with Daemon(
        daemon,
        ["--socket", group_socket, "--read-group", hp.pw_gid, group_rules],
        group_socket,
    ) as running:
        before = run_cli(cli, group_socket, "alerts")
        assert before.returncode == 0
        expect_failure(
            run_cli(
                cli, group_socket, "status",
                uid=nobody.pw_uid, gid=nobody.pw_gid, groups=(hp.pw_gid,),
            ),
            "Error: unauthorized", 1, "supplementary-only peer denied",
        )
        expect_failure(
            run_cli(
                cli, group_socket, "rules", "add", "allow icmp from any to any",
                uid=nobody.pw_uid, gid=nobody.pw_gid, groups=(hp.pw_gid,),
            ),
            "Error: unauthorized", 1, "supplementary-only management denied",
        )
        after = run_cli(cli, group_socket, "alerts")
        assert after.returncode == 0 and after.stdout == before.stdout
        expect_failure(
            run_cli(
                cli, group_socket, "status",
                uid=nobody.pw_uid, gid=nobody.pw_gid,
            ),
            "cannot connect to control socket", 1, "unprivileged nobody blocked",
        )
    record(
        "denied peer",
        "supplementary-only group member connected but got unauthorized, no log record; "
        "other nobody blocked",
    )

    usage_socket = work / "usage.sock"
    rejected = subprocess.run(
        [str(daemon), "--socket", str(usage_socket), "--read-group", "4294967295",
         str(group_rules)],
        text=True, capture_output=True, timeout=5, cwd="/", env=environment(),
    )
    expect_failure(rejected, "Usage: sentineld", 2, "reserved read group")
    assert not usage_socket.exists()
    record("read-group validation", "reserved gid 4294967295 rejected with usage exit 2")

    leftovers = [path for path in (
        admin_socket, restart_socket, owner_socket, group_socket, usage_socket
    ) if path.exists()]
    assert not leftovers, leftovers
    record("cleanup", "all sockets removed on shutdown, no test daemon left")

    summary = f"M7 live management checks: 8/8 passed"
    print(summary, flush=True)
    log_lines.append(summary)
    (EVIDENCE / "m7_live.log").write_text("\n".join(log_lines) + "\n")
    print(f"Evidence: {EVIDENCE / 'm7_live.log'}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", flush=True)
        raise SystemExit(1)
