"""Bounded stateful TCP/UDP experiment; run only in the isolated firewall VM."""

import argparse
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

import m411_run as lab


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("--receiver", type=Path, default=Path("build/sentinel-stateful"))
    parser.add_argument("--seconds", type=int, default=30, choices=range(1, 61), metavar="1-60")
    parser.add_argument("--ids-lab", choices=("observe", "tuned", "block", "allowlist"))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run with sudo inside the isolated firewall VM")
    signal.signal(signal.SIGINT, lab.request_stop)
    signal.signal(signal.SIGTERM, lab.request_stop)
    try:
        lab.require_lab()
        if lab.run_command("systemd-detect-virt", "--vm").strip() != "oracle":
            raise RuntimeError("expected the authorized VirtualBox VM")
        queue_listing = Path("/proc/net/netfilter/nfnetlink_queue")
        if queue_listing.exists() and queue_listing.read_text().strip():
            raise RuntimeError("expected no existing NFQUEUE registrations")
        with tempfile.TemporaryDirectory(prefix="sentinel-m5-") as directory:
            log = Path(directory) / "receiver.log"
            table = "sentinel_m5_" + os.urandom(6).hex()
            cleanup_required = False
            with log.open("wb") as output:
                command = [str(args.receiver.resolve()), str(args.rules.resolve()),
                           "42046", str(args.seconds), "10000"]
                if args.ids_lab:
                    command.extend(["--ids-lab", args.ids_lab])
                receiver = subprocess.Popen(command,
                                            stdout=output, stderr=subprocess.STDOUT)
                try:
                    lab.wait_for_receiver(receiver, log)
                    if not lab.stop_signal:
                        print(f"Console recovery: sudo nft delete table ip {table}", flush=True)
                        cleanup_required = True
                        lab.run_command("nft", "-f", "-", stdin=f"""
create table ip {table}
add chain ip {table} input {{ type filter hook input priority 0; policy accept; }}
add chain ip {table} output {{ type filter hook output priority 0; policy accept; }}
add rule ip {table} input iifname "enp0s3" ip saddr 192.168.100.10 ip daddr 192.168.100.20 ip protocol {{ tcp, udp }} counter queue num 42046
add rule ip {table} output oifname "enp0s3" ip saddr 192.168.100.20 ip daddr 192.168.100.10 ip protocol {{ tcp, udp }} counter queue num 42046
""")
                        print("Stateful lab active for both directions; run the client echo tests now", flush=True)
                        deadline = time.monotonic() + args.seconds + 3
                        while not lab.stop_signal and receiver.poll() is None and time.monotonic() < deadline:
                            time.sleep(0.05)
                        if not lab.stop_signal and receiver.poll() is None:
                            raise RuntimeError("receiver exceeded runtime bound")
                finally:
                    try:
                        if cleanup_required and f"table ip {table}" in lab.run_command("nft", "list", "tables").splitlines():
                            lab.run_command("nft", "delete", "table", "ip", table)
                            print("Lab table removed", flush=True)
                    finally:
                        lab.stop_receiver(receiver)
                        print(log.read_text(), end="", flush=True)
                return 128 + lab.stop_signal if lab.stop_signal else (receiver.returncode or 0)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(error, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
