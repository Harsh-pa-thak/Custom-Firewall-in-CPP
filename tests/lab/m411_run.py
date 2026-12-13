"""Supervise one Sentinel ICMP verdict in the isolated firewall VM."""

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


stop_signal = 0


def request_stop(signum, _frame):
    global stop_signal
    if not stop_signal:
        stop_signal = signum


def run_command(*args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True, timeout=4).stdout


def require_lab():
    addresses = json.loads(run_command("ip", "-j", "address", "show", "dev", "enp0s3"))
    if not any(address.get("local") == "192.168.100.20" and address.get("prefixlen") == 24
               for link in addresses for address in link.get("addr_info", [])):
        raise RuntimeError("expected the firewall lab address on enp0s3")
    for family in ("-4", "-6"):
        if run_command("ip", family, "route", "show", "default").strip():
            raise RuntimeError("expected no default route in the firewall lab")
    if run_command("nft", "list", "ruleset").strip():
        raise RuntimeError("expected an empty nftables ruleset")


def wait_for_receiver(probe, log):
    deadline = time.monotonic() + 4
    while not stop_signal and time.monotonic() < deadline:
        if probe.poll() is not None:
            raise RuntimeError(f"receiver exited during startup (status {probe.returncode})")
        if "Ready on queue 42046" in log.read_text().splitlines():
            return
        time.sleep(0.05)
    if not stop_signal:
        raise RuntimeError("receiver did not become ready")


def stop_receiver(probe):
    if probe.poll() is not None:
        return
    probe.terminate()
    try:
        probe.wait(timeout=1)
    except subprocess.TimeoutExpired:
        probe.kill()
        probe.wait(timeout=1)


def supervise(probe_path, rules_path, table, log):
    cleanup_required = False
    status = 1
    with log.open("wb") as output:
        probe = subprocess.Popen(
            [str(probe_path), "--rules", str(rules_path)], stdout=output,
            stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            wait_for_receiver(probe, log)
            if not stop_signal:
                print(f"Console recovery: sudo nft delete table ip {table}", flush=True)
                # A timed-out nft invocation may have committed its transaction.
                # Check for our unique table during cleanup even if setup raises.
                cleanup_required = True
                run_command("nft", "-f", "-", stdin=f'''
create table ip {table}
add chain ip {table} input {{ type filter hook input priority 0; policy accept; }}
add rule ip {table} input iifname "enp0s3" ip saddr 192.168.100.10 ip daddr 192.168.100.20 icmp type echo-request counter queue num 42046
''')
                print(f"Lab rule active, receiver PID {probe.pid}", flush=True)
                deadline = time.monotonic() + 20
                while not stop_signal and probe.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                if not stop_signal and probe.returncode is None:
                    raise RuntimeError("receiver exceeded its runtime limit")
                if not stop_signal:
                    status = probe.returncode
                    if status < 0:
                        print(f"Receiver terminated by signal {-status}", flush=True)
                        status = 128 - status
        finally:
            try:
                if cleanup_required and f"table ip {table}" in run_command("nft", "list", "tables").splitlines():
                    run_command("nft", "delete", "table", "ip", table)
                    print("Lab table removed", flush=True)
            finally:
                stop_receiver(probe)
                print(log.read_text(), end="", flush=True)
    return 128 + stop_signal if stop_signal else status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("--probe", type=Path, default=Path("build/nfqueue_receive_probe"))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run with sudo in the isolated firewall VM")
    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    try:
        require_lab()
        # Use a private, unique suffix so rollback only targets this run.
        with tempfile.TemporaryDirectory(prefix="sentinel-m411-") as temporary:
            log = Path(temporary) / "receiver.log"
            table = "sentinel_m411_" + os.urandom(6).hex()
            print(f"Supervisor PID {os.getpid()}", flush=True)
            return supervise(args.probe.resolve(), args.rules.resolve(), table, log)
    except subprocess.CalledProcessError as error:
        print(f"{error.cmd[0]} failed: {error.stderr.strip()}", flush=True)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(error, flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
