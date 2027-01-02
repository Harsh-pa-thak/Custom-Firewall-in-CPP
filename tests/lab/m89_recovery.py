"""Bounded M8.9 crash-recovery checks in the isolated VM pair.

Run the firewall role (sudo) and client role on both guests with the same
future Unix start timestamp. The firewall role first checks sentineld SIGKILL
recovery (stale socket + persisted policy), then kills a live NFQUEUE receiver
while a temporary table remains installed and later removes that table. The
client role confirms the fail-closed ping window and post-recovery ping.
"""

import argparse
import json
import os
from pathlib import Path
import select
import shutil
import signal
import stat
import subprocess
import time


EVIDENCE = Path("/tmp/sentinel-m89-evidence")


def command(*args, stdin=None, timeout=4):
    return subprocess.run(
        args, input=stdin, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=True, timeout=timeout,
    ).stdout


def require_lab():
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


def require_client_lab():
    addresses = json.loads(command("ip", "-j", "address", "show", "dev", "enp0s3"))
    if not any(
        address.get("local") == "192.168.100.10" and address.get("prefixlen") == 24
        for link in addresses for address in link.get("addr_info", [])
    ):
        raise RuntimeError("expected the client lab address on enp0s3")
    for family in ("-4", "-6"):
        if command("ip", family, "route", "show", "default").strip():
            raise RuntimeError("expected no default route in the client lab")


def wait_until(target, label):
    remaining = target - time.time()
    if remaining < -1:
        raise RuntimeError(f"missed scheduled {label}; refusing misleading evidence")
    if remaining > 0:
        time.sleep(remaining)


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


def run_cli(cli, socket_path, *arguments):
    return subprocess.run(
        [str(cli), "--socket", str(socket_path), *arguments],
        text=True, capture_output=True, timeout=5, cwd="/",
    )


def expect_success(result, expected_stdout, label):
    assert result.returncode == 0, (label, result.stdout, result.stderr)
    assert result.stderr == "", (label, result.stderr)
    assert result.stdout == expected_stdout, (label, result.stdout)


def write_rules(path, text):
    path.write_text(text)
    path.chmod(0o644)


def daemon_crash_recovery(cli, daemon, work):
    rules = work / "rules.sentinel"
    state = work / "policy.state"
    socket_path = work / "control.sock"
    write_rules(rules, (
        "default block\n"
        "allow tcp from 10.0.0.1 to any destination-port 22\n"
        "block udp from any to any destination-port 53\n"
    ))
    process = subprocess.Popen(
        [str(daemon), "--state", str(state), "--socket", str(socket_path), str(rules)],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/",
    )
    try:
        ready = wait_for_ready(process)
        assert ready == (
            f"Ready: rules=2 default=drop control-socket={socket_path} "
            f"(no packet queue attached) persistence={state}\n"
        ), ready
        expect_success(
            run_cli(cli, socket_path, "rules", "add", "allow icmp from any to any"),
            "added rule id=3\n", "add before crash",
        )
        expected = (
            "sentinel-policy 1\n"
            "next-id 4\n"
            "default drop\n"
            "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
            "2: block udp from any to any destination-port 53\n"
            "3: allow icmp from any to any\n"
        )
        assert state.read_text() == expected, state.read_text()

        process.kill()
        stdout, stderr = process.communicate(timeout=5)
        assert process.returncode == -signal.SIGKILL, (process.returncode, stdout, stderr)
        assert socket_path.exists() and stat.S_ISSOCK(socket_path.stat().st_mode)

        leftover = work / "policy.state.tmp.CRASHED"
        leftover.write_text("interrupted save\n")
        write_rules(rules, "default block\nthis is not a rule\n")

        restarted = subprocess.Popen(
            [str(daemon), "--state", str(state), "--socket", str(socket_path), str(rules)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/",
        )
        try:
            ready = wait_for_ready(restarted)
            assert ready == (
                f"Ready: rules=3 default=drop control-socket={socket_path} "
                f"(no packet queue attached) persistence={state}\n"
            ), ready
            assert state.read_text() == expected, state.read_text()
            expect_success(
                run_cli(cli, socket_path, "rules", "list"),
                "rules=3 default=drop\n"
                "1: allow tcp from 10.0.0.1/32 to any destination-port 22\n"
                "2: block udp from any to any destination-port 53\n"
                "3: allow icmp from any to any\n",
                "restored policy",
            )
            expect_success(
                run_cli(cli, socket_path, "rules", "add",
                        "block tcp from any to any destination-port 23"),
                "added rule id=4\n", "next id after crash",
            )
            assert state.read_text() == expected.replace(
                "next-id 4\n", "next-id 5\n"
            ) + "4: block tcp from any to any destination-port 23\n"

            other = work / "other.sentinel"
            write_rules(other, "default block\n")
            duplicate = subprocess.run(
                [str(daemon), "--socket", str(socket_path), str(other)],
                text=True, capture_output=True, timeout=5, cwd="/",
            )
            assert duplicate.returncode == 1, duplicate
            assert duplicate.stdout == "", duplicate.stdout
            assert "bind control socket" in duplicate.stderr, duplicate.stderr
            expect_success(
                run_cli(cli, socket_path, "status"),
                "state=running rules=4 default=drop\n",
                "live daemon remains reachable",
            )
        finally:
            restarted.send_signal(signal.SIGTERM)
            stdout, stderr = restarted.communicate(timeout=5)
            assert restarted.returncode == 0, (restarted.returncode, stdout, stderr)
            assert "Stopped: SIGTERM" in stdout, stdout
            assert not socket_path.exists(), "clean stop removes socket"
        leftover.unlink()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def non_socket_preservation(daemon, work):
    path = work / "not-a-socket"
    path.write_text("keep")
    rules = work / "valid.sentinel"
    write_rules(rules, "default block\n")
    result = subprocess.run(
        [str(daemon), "--socket", str(path), str(rules)],
        text=True, capture_output=True, timeout=5, cwd="/",
    )
    assert result.returncode == 1 and result.stdout == "", result
    assert "bind control socket" in result.stderr, result.stderr
    assert path.read_text() == "keep", path.read_text()


def nfqueue_crash_recovery(build, start, work):
    rules = work / "nfqueue.sentinel"
    write_rules(rules, "default block\nallow icmp from any to any\n")
    table = "sentinel_m89_" + os.urandom(6).hex()
    log = work / "receiver.log"
    cleanup_required = False
    receiver = None
    try:
        wait_until(start - 3, "receiver startup")
        with log.open("wb") as output:
            receiver = subprocess.Popen(
                [str(build / "sentinel-stateful"), str(rules), "42046", "30", "10000"],
                stdout=output, stderr=subprocess.STDOUT, cwd="/",
            )
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if receiver.poll() is not None:
                raise RuntimeError(f"receiver exited early: {log.read_text()!r}")
            if "Ready on queue 42046" in log.read_text().splitlines():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("receiver did not become ready")

        print(f"Console recovery: sudo nft delete table ip {table}", flush=True)
        cleanup_required = True
        command("nft", "-f", "-", stdin=f"""
create table ip {table}
add chain ip {table} input {{ type filter hook input priority 0; policy accept; }}
add rule ip {table} input iifname "enp0s3" ip saddr 192.168.100.10 ip daddr 192.168.100.20 icmp type echo-request counter queue num 42046
""")
        assert f"table ip {table}" in command("nft", "list", "tables").splitlines()

        wait_until(start + 1, "receiver crash")
        receiver.kill()
        receiver.wait(timeout=5)
        assert receiver.returncode == -signal.SIGKILL, receiver.returncode
        assert f"table ip {table}" in command("nft", "list", "tables").splitlines(), \
            "crash should leave the temporary table installed"
        queue_listing = Path("/proc/net/netfilter/nfnetlink_queue")
        assert not queue_listing.exists() or not queue_listing.read_text().strip(), \
            "killed receiver should release its NFQUEUE registration"

        wait_until(start + 5, "console recovery deletion")
        command("nft", "delete", "table", "ip", table)
        cleanup_required = False
        assert f"table ip {table}" not in command("nft", "list", "tables").splitlines()
        wait_until(start + 8, "cleanup confirmation")
    finally:
        if cleanup_required and f"table ip {table}" in command("nft", "list", "tables").splitlines():
            command("nft", "delete", "table", "ip", table)
        if receiver is not None and receiver.poll() is None:
            receiver.kill()
            receiver.wait(timeout=5)
    assert not command("nft", "list", "tables").strip()
    queue_listing = Path("/proc/net/netfilter/nfnetlink_queue")
    assert not queue_listing.exists() or not queue_listing.read_text().strip()


def ping_command(count):
    return subprocess.run(
        ["ping", "-c", str(count), "-W", "1", "192.168.100.20"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=6,
    )


def firewall(start, build):
    if os.geteuid() != 0:
        raise RuntimeError("run the firewall role with sudo")
    require_lab()
    if EVIDENCE.exists():
        shutil.rmtree(EVIDENCE)
    EVIDENCE.mkdir(mode=0o755)
    work = EVIDENCE / "work"
    work.mkdir(mode=0o700)
    bin_dir = EVIDENCE / "bin"
    bin_dir.mkdir(mode=0o755)
    cli = bin_dir / "sentinel"
    daemon = bin_dir / "sentineld"
    for source, target in ((build / "sentinel", cli), (build / "sentineld", daemon)):
        shutil.copy2(source, target)
        target.chmod(0o755)

    daemon_crash_recovery(cli, daemon, work)
    print("PASS daemon crash recovery: stale socket removed, persisted rules restored, next id continues", flush=True)
    non_socket_preservation(daemon, work)
    print("PASS non-socket preservation: daemon refused to unlink an ordinary file", flush=True)
    nfqueue_crash_recovery(build, start, work)
    print("PASS nfqueue crash cleanup: killed receiver released queue, temporary table removed", flush=True)
    return 0


def client(start):
    require_client_lab()
    wait_until(start + 2, "fail-closed ping")
    blocked = ping_command(2)
    assert blocked.returncode != 0, blocked.stdout
    wait_until(start + 7, "recovery ping")
    recovered = ping_command(1)
    assert recovered.returncode == 0, recovered.stdout
    print("PASS fail-closed window: ping without a live receiver received no reply", flush=True)
    print("PASS recovery ping: echo reply returned after table cleanup", flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("firewall", "client"))
    parser.add_argument("start", type=float)
    parser.add_argument("--build", type=Path, default=Path("/home/hp/m89-build"))
    args = parser.parse_args()
    if args.start < time.time() + 1:
        parser.error("start must be in the future")
    if args.role == "firewall":
        return firewall(args.start, args.build.resolve())
    return client(args.start)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, AssertionError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", flush=True)
        raise SystemExit(1)
