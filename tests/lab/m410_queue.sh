#!/usr/bin/env bash
# Run from a copied source tree inside the firewall VM with an empty ruleset.
set -euo pipefail
protocol=${1:?Specify tcp or udp}
action=${2:?Specify allow or block}
case "$action" in allow|block) ;; *) exit 2 ;; esac
case "$protocol" in
    tcp) port=54001; selector="tcp dport $port tcp flags & (syn | ack) == syn" ;;
    udp) port=54002; selector="udp dport $port" ;;
    *) exit 2 ;;
esac
ruleset=$(sudo -n nft list ruleset)
queues=$(sudo -n cat /proc/net/netfilter/nfnetlink_queue)
if [[ -n "$ruleset" || -n "$queues" ]]; then
    echo "Expected an empty lab ruleset and queue list" >&2
    exit 1
fi
work=$(mktemp -d)
server_pid=
probe_pid=
owns_table=0
cleanup() {
    local status=$?
    if (( owns_table )) && ! sudo -n nft delete table ip sentinel_m410; then
        status=1
    fi
    for pid in "$server_pid" "$probe_pid"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -r -- "$work"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf 'default block\n%s %s from 192.168.100.10 to 192.168.100.20 destination-port %s\n' \
    "$action" "$protocol" "$port" > "$work/rules.sentinel"
python3 tests/lab/m410_transport.py serve "$protocol" > "$work/server.log" 2>&1 &
server_pid=$!
sudo -n timeout 20s ./build/nfqueue_receive_probe --rules "$work/rules.sentinel" > "$work/probe.log" 2>&1 &
probe_pid=$!
for attempt in {1..40}; do
    if grep -qx "$protocol ready" "$work/server.log" &&
        grep -qx 'Ready on queue 42046' "$work/probe.log"; then
        break
    fi
    sleep 0.1
done
if ! grep -qx "$protocol ready" "$work/server.log" ||
   ! grep -qx 'Ready on queue 42046' "$work/probe.log"; then
    cat "$work/server.log" "$work/probe.log" >&2
    exit 1
fi

sudo -n nft "create table ip sentinel_m410;
    add chain ip sentinel_m410 input { type filter hook input priority 0; policy accept; };
    add rule ip sentinel_m410 input iifname \"enp0s3\" ip saddr 192.168.100.10 ip daddr 192.168.100.20 $selector counter queue num 42046"
owns_table=1
echo "Rule active for $protocol $action"
status=0
wait "$probe_pid" || status=$?
probe_pid=
cat "$work/probe.log"
if [[ "$action" == block ]]; then
    # Keep the rule active until the bounded client attempt has timed out.
    sleep 1
else
    wait "$server_pid" || status=$?
    server_pid=
fi
sudo -n nft list table ip sentinel_m410
exit "$status"
