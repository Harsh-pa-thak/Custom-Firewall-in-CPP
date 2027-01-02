"""Bounded M8.10 queue overflow and failure-policy checks in the isolated VM pair.

Run the firewall role (sudo) first; it starts an echo fixture and waits for the
client role. The client role checks baseline echo, announces readiness, waits
for the receiver to be paused, bursts 400 datagrams, then waits for replies.
The firewall resumes the 256-slot receiver only after the burst is queued and
verifies the processed/dropped split.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import threading
import time


EVIDENCE = Path("/tmp/sentinel-m810-evidence")
PORT = 45000
CONTROL_PORT = 45001
BURST = 400
CAPACITY = 256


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


def wait_for_ready(process, log, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"receiver exited during startup: {log.read_text()!r}")
        if "Ready on queue 42046" in log.read_text().splitlines():
            return
        time.sleep(0.05)
    raise AssertionError(f"receiver did not become ready: {log.read_text()!r}")


def queue_is_empty():
    listing = Path("/proc/net/netfilter/nfnetlink_queue")
    return not listing.exists() or not listing.read_text().strip()


def write_rules(path, text):
    path.write_text(text)
    path.chmod(0o644)


class EchoServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.stopping = threading.Event()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(("192.168.100.20", PORT))
        self.socket.settimeout(0.2)

    def run(self):
        while not self.stopping.is_set():
            try:
                data, peer = self.socket.recvfrom(2048)
                self.socket.sendto(data, peer)
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self):
        self.stopping.set()
        try:
            self.socket.close()
        finally:
            self.join(timeout=2)


def startup_failure_check(receiver, work):
    bad = work / "bad.sentinel"
    write_rules(bad, "default allow\nthis is not a rule\n")
    result = subprocess.run(
        [str(receiver), str(bad), "42046", "5", "10"],
        text=True, capture_output=True, timeout=5, cwd="/",
    )
    assert result.returncode == 1, result
    assert result.stdout == "", result.stdout
    assert ":2:" in result.stderr, result.stderr
    assert queue_is_empty(), "failed startup must leave no queue registration"
    assert not command("nft", "list", "ruleset").strip()


def overflow_check(receiver, work):
    rules = work / "overflow.sentinel"
    write_rules(rules, f"default allow\nallow udp from any to any destination-port {PORT}\n")
    log = work / "receiver.log"
    table = "sentinel_m810_" + os.urandom(6).hex()
    cleanup_required = False
    process = None
    paused = False
    control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    control.bind(("192.168.100.20", CONTROL_PORT))
    control.settimeout(120)
    try:
        print("Waiting for client ready trigger", flush=True)
        while True:
            message, peer = control.recvfrom(64)
            if message == b"ready":
                break

        with log.open("wb") as output:
            process = subprocess.Popen(
                [str(receiver), str(rules), "42046", "40", str(BURST)],
                stdout=output, stderr=subprocess.STDOUT, cwd="/",
            )
        wait_for_ready(process, log)
        print(f"Console recovery: sudo nft delete table ip {table}", flush=True)
        cleanup_required = True
        command("nft", "-f", "-", stdin=f"""
create table ip {table}
add chain ip {table} input {{ type filter hook input priority 0; policy accept; }}
add rule ip {table} input iifname "enp0s3" ip saddr 192.168.100.10 ip daddr 192.168.100.20 udp dport {PORT} counter queue num 42046
""")
        os.kill(process.pid, signal.SIGSTOP)
        paused = True
        control.sendto(b"paused", peer)
        print("Receiver paused with 256-slot queue; waiting for client sent trigger", flush=True)
        while True:
            message, _ = control.recvfrom(64)
            if message == b"sent":
                break

        os.kill(process.pid, signal.SIGCONT)
        paused = False
        report, _ = control.recvfrom(64)
        reported = int(report.split()[1])
        if process.poll() is not None:
            raise AssertionError(f"receiver exited unexpectedly: {process.returncode}, {log.read_text()!r}")
        process.send_signal(signal.SIGTERM)
        process.wait(timeout=5)
        assert process.returncode == 128 + signal.SIGTERM, (process.returncode, log.read_text())
        output = log.read_text()
        processed_match = re.search(r"Processed (\d+) packets; entries=1", output)
        assert processed_match, output
        processed = int(processed_match.group(1))
        assert 0 < processed <= CAPACITY, (processed, output)
        assert processed < BURST, (processed, output)
        assert process.returncode == 143 and processed == reported, (processed, reported)
        assert output.count("Packet ") == processed, output
        assert ": DROP" not in output, output

        listing = command("nft", "list", "table", "ip", table)
        match = re.search(r"counter packets (\d+) bytes (\d+)", listing)
        assert match, listing
        packets, byte_count = int(match.group(1)), int(match.group(2))
        assert packets == BURST, (packets, listing)
        assert byte_count > 0, (byte_count, listing)
        assert queue_is_empty(), "receiver exit must release its queue"
        print(
            f"PASS queue overflow fail-closed: nft-counter={packets} processed={processed} "
            f"excess-dropped={packets - processed}",
            flush=True,
        )
    finally:
        control.close()
        if paused and process is not None and process.poll() is None:
            os.kill(process.pid, signal.SIGCONT)
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        if cleanup_required and f"table ip {table}" in command("nft", "list", "tables").splitlines():
            command("nft", "delete", "table", "ip", table)
            print("Lab table removed", flush=True)
    assert not command("nft", "list", "tables").strip()
    assert queue_is_empty()


def firewall(build):
    if os.geteuid() != 0:
        raise RuntimeError("run the firewall role with sudo")
    require_lab()
    if EVIDENCE.exists():
        shutil.rmtree(EVIDENCE)
    EVIDENCE.mkdir(mode=0o755)
    work = EVIDENCE / "work"
    work.mkdir(mode=0o700)
    receiver = build / "sentinel-stateful"
    echo = EchoServer()
    echo.start()
    try:
        time.sleep(0.2)
        startup_failure_check(receiver, work)
        print("PASS startup failure policy: invalid rules exit 1 before queue readiness", flush=True)
        overflow_check(receiver, work)
    finally:
        echo.close()
    return 0


def client():
    require_client_lab()
    payload = b"sentinel-m810"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as data:
        data.bind(("192.168.100.10", 0))
        data.settimeout(0.2)
        baseline_deadline = time.monotonic() + 10
        while True:
            data.sendto(b"baseline", ("192.168.100.20", PORT))
            try:
                if data.recvfrom(2048)[0] == b"baseline":
                    break
            except socket.timeout:
                if time.monotonic() >= baseline_deadline:
                    raise AssertionError("baseline UDP echo failed")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
            control.bind(("192.168.100.10", 0))
            control.settimeout(60)
            control.sendto(b"ready", ("192.168.100.20", CONTROL_PORT))
            while True:
                message, _ = control.recvfrom(64)
                if message == b"paused":
                    break
            for _ in range(BURST):
                data.sendto(payload, ("192.168.100.20", PORT))
            control.sendto(b"sent", ("192.168.100.20", CONTROL_PORT))

            received = 0
            last = None
            deadline = time.monotonic() + 10
            data.settimeout(0.2)
            while time.monotonic() < deadline:
                try:
                    message, _ = data.recvfrom(2048)
                    if message == payload:
                        received += 1
                        last = time.monotonic()
                except socket.timeout:
                    pass
                if received:
                    quiet = 0.5 if received >= CAPACITY else 2.0
                    if time.monotonic() > last + quiet:
                        break
            assert 0 < received <= CAPACITY, received
            assert received < BURST, received
            control.sendto(f"result {received}".encode(), ("192.168.100.20", CONTROL_PORT))
    print(
        f"PASS overflow burst: transmitted={BURST} received={received} "
        "excess-dropped-excluded",
        flush=True,
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("firewall", "client"))
    parser.add_argument("--build", type=Path, default=Path("/home/hp/m810-build"))
    args = parser.parse_args()
    if args.role == "firewall":
        return firewall(args.build.resolve())
    return client()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, AssertionError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", flush=True)
        raise SystemExit(1)
