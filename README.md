# Custom-Firewall-in-CPP

## Sentinel

Sentinel is an educational C++20 Linux firewall and intrusion detection project. Its CLI can inspect offline Ethernet II/IPv4 frames, read saved Ethernet captures, and perform bounded live capture. The separate NFQUEUE lab probe can enforce a verdict for one queued IPv4 packet.

The rule evaluator uses **deny-overrides**: any matching DROP wins over matching ALLOW rules, regardless of order or specificity. If no DROP matches, a matching ALLOW wins. If nothing matches, the configured default applies. Offline verdicts identify the winning rule's file line or the default.

M4's bounded isolated-VM lab deliverable is complete. M5 implements bounded
bidirectional TCP/UDP tracking, supported TCP handshake/sequence/FIN/RST handling,
retransmissions, deterministic expiry and explainable stateful verdicts.
Explicit DROP rules still override tracked flows. Fragments, unsupported TCP
transitions and new flows at capacity are refused. This educational tracker does
not implement full TCP window/option/checksum validation or out-of-order buffering.
Bounded M5 live verification passed in the isolated two-VM lab. M5 was closed on
2026-12-21 with the deferred theory review waived at the student's request. M6
starts with alert-only IDS detection: the event layer snapshots finalized
decisions for an optional listener and stores bounded in-memory alerts. M6.4
adds a bounded, bucket-quantized sliding-window traffic counter table
(`traffic_counter.hpp`). M6.5 adds an advisory `PortScanDetector`
(`port_scan_detector.hpp`); M6.6–M6.8 add `SuspiciousSynDetector`,
`ConnectionRateDetector` and the validating `DetectionPipeline` that fans
events into all three detectors with one borrowed `AlertLog`. M6.9 adds an
explicitly opt-in, disabled-by-default `TemporaryBlockTable` with allowlist,
bounded entries, monotonic expiry and optional `StatefulFirewall` attachment;
alerts never block automatically and explicit DROP precedence is preserved.
M6.10 documents reproducible false-positive/false-negative examples in
`tests/detection_evaluation_tests.cpp` and `docs/ids.md`. The NFQUEUE receiver now offers an explicit `--ids-lab` profile for
bounded live verification; persistent IDS configuration remains future work.
M6 implementation and bounded live testing passed on 2026-12-22: host CTest
29/29, firewall VM CTest 32/32, and ten paired live scenarios passed on both
guests, including temporary-block expiry, allowlists and threshold calibration.
See [the live procedure](docs/m6-live.md). M6 was closed on 2026-12-22 at
the student's request after partial MCQ review; remaining learning verification
was waived, with corrections and revisit topics recorded in LEARNING_LOG.md.

M7 management is implemented through M7.10 and closed on 2026-12-26 after
isolated-VM live verification. `sentinel` is the unprivileged one-shot CLI:
offline commands stay local, while management commands use a Unix domain
socket to talk to `sentineld`. The M7.2 parser (`src/cli_command.hpp/.cpp`) is
now wired into the M7.4 dispatcher in `src/main.cpp`: syntax and range errors
exit 2, runtime/transport errors exit 1, and existing offline output is
preserved. M7.3/M7.4 add `sentineld [--socket <path>] <rule-file>`: it validates
rules, binds a bounded control socket, prints readiness including the socket
path and `(no packet queue attached)`, serves `sentinel --socket <path> status`
(`state=running rules=N default=drop|allow`), rejects malformed/oversized
requests without exiting, cleans up its socket, and shuts down cleanly on
SIGINT/SIGTERM (exit 0). M7.5 adds validated daemon-owned rule management:
`sentinel [--socket <path>] rules list`, `rules add <rule>` and
`rules remove <id>`. Rules receive stable monotonic IDs, listings are canonical
and bounded/truncated, and failed mutations leave the active policy unchanged.
M7.6 adds `rules reload <file>`: the CLI resolves the path to an absolute
value, the daemon validates the complete regular file atomically, and
successful reloads allocate fresh IDs while keeping the old policy active on
failure. M7.7 adds optional `sentineld [--socket <path>] [--state <path>]
<rule-file>` persistence: a missing state file is seeded and atomically written
from `<rule-file>`; an existing state file is authoritative, and invalid state
fails startup without fallback. Successful rule mutations persist the complete
rule/default/next-ID snapshot before committing; write failures leave the
active policy unchanged. Without `--state`, rule changes remain in-memory and
reset on restart. Dynamic connection state is not persisted. M7.8 adds a
bounded in-memory structured security log: `sentineld` records startup and
rule-management successes/failures (and advisory alerts when a packet path is
attached), and `sentinel [--socket <path>] alerts` returns `records=N
dropped=M` with bounded JSON lines. The log is single-threaded, non-persistent
and has no file sink. M7.9 adds saturating, fixed-size traffic statistics
(packet/allowed/dropped/new-flow totals, active entries and per-reason
counters) inside `StatefulFirewall`; `sentinel [--socket <path>] stats`
queries the daemon over the `STATS` control request, and `replay-state` prints
a summary for known traces. Statistics reset on restart and are not persisted;
because `sentineld` still has no NFQUEUE packet path attached, daemon counters
remain zero until that integration, and changes do not filter live traffic.
M7.10 hardens the control boundary: sockets are created mode `0600` by
default, and optional `sentineld --read-group <gid>` changes them to group
`<gid>` with mode `0660`. The daemon authorizes `SO_PEERCRED` peers: the
effective-UID owner is administrator (read and rule management), the optional
read group is limited to `status`, `stats`, `alerts` and `rules list`, and all
other peers receive `ERR unauthorized`. `--read-group` accepts decimal GIDs
`0`–`4294967294`, matches only the peer's effective GID, and requires a
trusted parent directory for the socket; denied attempts are not logged.
`sentinel-stateful` remains the isolated-VM NFQUEUE
runner. Live verification on 2026-12-26 passed firewall VM CTest 48/48,
`tests/lab/m7_live.py` 8/8 management checks, and one accepted ICMP echo
request through the existing NFQUEUE probe; it also fixed dangling test
parse-result pointers, stale FIFO reuse, and a denied-peer reset that could
discard `ERR unauthorized`. Host normal, strict and UBSan CTest passed 45/45
after the fixes. M7 closed at the student's request; no M7.10+ learning
questions were answered and remaining learning review is waived rather than
recorded as demonstrated mastery. M8 has started: M8.1 added
`tests/parser_adversarial_tests.cpp` (`parser_adversarial`, labels
`parser;security`) with exhaustive valid/adversarial field and bounded
mutation checks; host normal, strict warnings and UBSan trap CTest passed 46/46
on 2026-12-27, with no production parser change. M8.1 closed on 2026-12-27
after the student requested model answers to its two review questions. M8.2
added `tests/rule_engine_conflict_tests.cpp` (`rule_engine_conflict`, labels
`rules;security`) with condition-combination matrices, exhaustive conflict
sequences and permutations, prefix-ladder conflicts, invalid-rule propagation
and 4,096-rule list boundaries; host normal, strict warnings and UBSan trap
CTest each passed 47/47 on 2026-12-27 with no production change. M8.2 closed
on 2026-12-28 when the student directed proceeding without answering its review
questions. M8.3 added `tests/connection_tracking_tests.cpp`
(`connection_tracking`, labels `state;security`) with exhaustive TCP flag and
ECN/URG matrices, sequence/window and wrap boundaries, six-phase timeout and
fixed-tombstone checks, UDP behavior, invalid-input non-mutation, all 256
protocol dispatch paths, config/capacity limits and monotonic-clock edge
cases; host normal, strict warnings and UBSan trap CTest each passed 48/48 on
2026-12-28 with no production change. M8.3 closed on 2026-12-28 after student
review, with the Q3 memory-safety/performance qualification recorded. M8.4
added `tests/ids_security_tests.cpp` (`ids_security`, labels `ids;security`)
covering detector configuration validation, exhaustive protocol/direction and
TCP-flag matrices, sliding-window and capacity/expiry boundaries, pipeline and
firewall integration, temporary-blocking errors, and deterministic alert
serialization; host normal, strict warnings and UBSan trap CTest each passed
49/49 on 2026-12-28 with no production change. M8.4 closed on 2026-12-29 after
the student reported the review answers completed and directed proceeding to
M8.5; the answers were not provided in session, so closure is recorded as
student approval without quoting or scoring them. M8.5 live integration
verification on 2026-12-29 passed host CTest 49/49, firewall VM CTest 52/52,
`tests/lab/m7_live.py` 8/8, the paired M6 schedule 10/10 on both guests after
removing a nonessential per-SYN sleep in `tests/lab/m6_client.py` that stretched
the burst to ~9.5 s under VM timer granularity, and the single-packet NFQUEUE
probe (`ALLOW` rule line 13, client ping 1/1). Final ruleset/queue lists were
empty, no test processes or mounts remained, and optical attachments were
restored; no production code or host firewall changed. M8.5 closed on
2026-12-29 after student approval. M8.6 added
`tests/offline_pcap_replay_tests.py` (`offline_pcap_replay`, labels
`pcap;cli;security`), generating deterministic classic PCAP fixtures and
replaying the real `inspect-pcap` CLI across policy conflicts, fragments,
partial/empty captures, malformed-record continuation, deterministic repeat
output and read/policy failures; host normal, strict warnings, UBSan trap and
pkg-config-disabled CTest passed 50/50, 50/50, 50/50 and 46/46 respectively on
2026-12-29 with no production change. M8.6 closed on 2026-12-29 after student
review/approval following correction of the deny-overrides explanation. M8.7
sanitizer testing ran on 2026-12-31: host Clang AddressSanitizer/UBSan/LSan
passed 50/50 and firewall-VM GCC ASan/UBSan passed 53/53 including the three
NFQUEUE entries, with no findings and no production change. M8.7 closed on
2026-12-31 after student review (Q1-Q2 accepted; Q3 corrected to optional
`libnetfilter_queue` CMake detection). M8.8 adds optional Clang/libFuzzer
targets (`SENTINEL_BUILD_FUZZERS=ON`) for the frame parser, rule parser and
control protocol with a reproducible seed generator; a bounded 60-second
campaign per target ran 17.86M, 1.29M and 5.82M executions on 2027-01-01 with
no crash or sanitizer finding and no production change. M8.8 closed on
2027-01-01 after review corrections and student direction to continue to M8.9.
M8.9 adds guarded stale control-socket recovery: on startup `UnixSocketListener`
unlinks a socket only after a nonblocking `connect` probe fails with
`ECONNREFUSED` and a second `lstat` confirms the same device/inode, preserving
active sockets and non-socket paths. Real-process `crash_recovery_cli` tests
SIGKILL recovery with authoritative persisted state, continued rule IDs,
duplicate-bind rejection and SIGTERM cleanup. Host normal, strict warnings and
UBSan trap CTest each passed 51/51 on 2027-01-01; the firewall VM passed 54/54
CTest and paired `tests/lab/m89_recovery.py` passed on both isolated VMs on
2027-01-02. See [the fuzzing report](docs/fuzzing.md), [docs/m8-live.md](docs/m8-live.md),
[docs/m89-live.md](docs/m89-live.md) and [docs/testing.md](docs/testing.md).
M8.9 closed on 2027-01-02 after student review. M8.10 adds NFQUEUE
failure-policy coverage: queue setup explicitly clears fail-open with
`nfq_set_queue_flags(queue, NFQA_CFG_F_FAIL_OPEN, 0)` and sets a 256-slot
queue; the receiver now distinguishes socket receive errors, retrying
`EINTR`/`EAGAIN`, draining remaining verdicts on netlink `ENOBUFS` overruns
(packets whose notifications were dropped already fail closed), and stopping
with a typed error otherwise. `stateful_queue_tests` wraps the configuration
calls and payload failure cases; paired `tests/lab/m810_failure.py` verified
invalid startup rules exit 1 before readiness and a paused 256-slot receiver
under a 400-datagram burst (400 matched, 221 processed and received, 179 excess
dropped). Host normal CTest 51/51 and firewall-VM CTest 54/54 passed on
2027-01-02. See [docs/m810-failure.md](docs/m810-failure.md). M8.10 closed on
2027-01-02 after student review.
See
[docs/cli.md](docs/cli.md), [the architecture](docs/architecture.md#m7-cli-architecture-m71-design--2026-12-23)
and [the M7 live procedure](docs/m7-live.md) for the command reference, exit
codes, component boundaries and evidence.

`sentinel replay-state RULES TRACE [MAX-ENTRIES]` evaluates timestamped raw-IPv4
hex lines without privileges. Each trace line is `milliseconds IPv4-hex`.
With NFQUEUE development files, CMake also builds
`sentinel-stateful RULES QUEUE SECONDS MAX-PACKETS`. Use it only in the isolated
lab; `tests/lab/m5_run.py` supervises temporary queueing of both directions and
prints its recovery command. The receiver itself does not install firewall rules.
The optional `sentinel_nfqueue` C++ library owns a connection
and can bind and release a numbered queue. In the isolated VM, the receive
probe evaluates one queued packet with `--rules FILE`, sends the resulting
kernel verdict, and reports the rule or default that produced it.
CMake builds the library when `pkg-config` finds
`libnetfilter_queue`. The `nfqueue` CTest group uses simulated library calls.
The connection, binding and receive probes are intended for explicit use in the isolated VM lab.

M3 is implemented and tested. Rules can be loaded from a plain `.sentinel` file.
Use one statement per line, with exactly one default before the rules.

```text
default block
allow tcp from 192.168.100.0/24 to 192.168.100.20 destination-port 22
block tcp from 192.168.100.50 to any destination-port 22
allow icmp from 192.168.100.10 to 192.168.100.20
allow icmp from 192.168.100.20 to 192.168.100.10
```

After building, inspect a capture with `./build/sentinel inspect-pcap traffic.pcap --rules config.sentinel`.
Paths may be relative or absolute. `#` begins a comment. Supported protocols are
`tcp`, `udp`, `icmp`, and `any`. Addresses accept IPv4, CIDR, or `any`.
Optional `source-port` and `destination-port` clauses use decimal 0–65535.
When both are supplied, source-port comes first. Keywords are lowercase and
numeric fields reject leading zeros. ICMP rules cannot contain ports.

Invalid files fail before any packet is processed and report the file and line.
Limits are 1 MiB per file, 4096 bytes per line (excluding LF, including CR), and
4096 rules. Offline output distinguishes ALLOW, DROP and NOT EVALUATED, and prints
totals. A policy DROP is a successful evaluation. Exit status 1 indicates invalid
arguments/configuration, capture errors or packets that could not be analyzed.
Rules are stateless and directional, so replies need matching rules too.

Build and test with CMake:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Inspect a synthetic Ethernet frame supplied as continuous hexadecimal bytes:

```sh
./build/sentinel inspect-hex 0123456789ab10203040506008004500001c000000004011f8b8c0a80001c0a800c7c350003500080000
```

This example has a UDP header with an empty payload; Sentinel reports its ports and length but does not validate the UDP checksum. Input must be Ethernet II with an IPv4 packet and valid IPv4 header checksum. VLAN parsing and fragment reassembly are not supported.

Unfragmented IPv4 packets carrying TCP also show TCP ports and flags. TCP checksum and option validation are not implemented; fragmented IPv4 packets are reported without TCP parsing.

Unfragmented UDP packets show ports and lengths. ICMP messages show type and code; echo requests and replies also show identifier and sequence. ICMP checksum and non-echo type-specific validation are not implemented. Fragmented packets are reported without transport or ICMP parsing.

To inspect a saved Ethernet PCAP, first install libpcap development files and pkg-config, then reconfigure and rebuild. For example, after running CTest, the generated synthetic fixture can be read without root privileges:

```sh
./build/sentinel inspect-pcap build/pcap-test-fixtures/ipv4.pcap
```

The reader requires an Ethernet link type, reports captured and original packet lengths, and exits nonzero if the file fails or any packet cannot be analyzed. Unsupported types such as ARP are reported rather than parsed. If libpcap is unavailable at configure time, the command reports that PCAP support is unavailable.

The `offline_pcap_replay` test generates deterministic capture and policy fixtures under `build/offline-pcap-replay-fixtures/` and checks reproducible verdicts and failure boundaries. Replay the primary policy scenario directly:

```sh
./build/sentinel inspect-pcap build/offline-pcap-replay-fixtures/policy-replay.pcap --rules build/offline-pcap-replay-fixtures/policy.sentinel
```
