# Custom-Firewall-in-CPP

## Sentinel

Sentinel is an educational C++20 Linux firewall and intrusion detection project. Its CLI can inspect an offline Ethernet II frame containing IPv4; it does not yet capture or filter traffic and is not production-grade security software. See [PROGRESS.md](PROGRESS.md), [ROADMAP.md](ROADMAP.md), and [docs/security.md](docs/security.md) for status and limitations.

Build and test with CMake:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Inspect a synthetic Ethernet frame supplied as continuous hexadecimal bytes:

```sh
./build/sentinel inspect-hex 0123456789ab102030405060080045000014000040004011b8c0c0a80001c0a800c7
```

This example identifies IP protocol 17 but has no UDP payload; Sentinel does not yet parse or validate UDP. Input must be Ethernet II with an IPv4 packet and valid IPv4 header checksum. VLAN parsing, packet capture and fragment reassembly are not supported.
