# Custom-Firewall-in-CPP

## Sentinel

Sentinel is an educational C++20 Linux firewall and intrusion detection project. Its CLI can inspect an offline Ethernet II frame containing IPv4 or read Ethernet packets from a saved capture; it does not yet capture live traffic or filter packets and is not production-grade security software. See [PROGRESS.md](PROGRESS.md), [ROADMAP.md](ROADMAP.md), and [docs/security.md](docs/security.md) for status and limitations.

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

This example has a UDP header with an empty payload; Sentinel reports its ports and length but does not validate the UDP checksum. Input must be Ethernet II with an IPv4 packet and valid IPv4 header checksum. VLAN parsing, live packet capture and fragment reassembly are not supported.

Unfragmented IPv4 packets carrying TCP also show TCP ports and flags. TCP checksum and option validation are not implemented; fragmented IPv4 packets are reported without TCP parsing.

Unfragmented UDP packets show ports and lengths. ICMP messages show type and code; echo requests and replies also show identifier and sequence. ICMP checksum and non-echo type-specific validation are not implemented. Fragmented packets are reported without transport or ICMP parsing.

To inspect a saved Ethernet PCAP, first install libpcap development files and pkg-config, then reconfigure and rebuild. For example, after running CTest, the generated synthetic fixture can be read without root privileges:

```sh
./build/sentinel inspect-pcap build/pcap-test-fixtures/ipv4.pcap
```

The reader requires an Ethernet link type, reports captured and original packet lengths, and exits nonzero if the file fails or any packet cannot be analyzed. Unsupported types such as ARP are reported rather than parsed. If libpcap is unavailable at configure time, the command reports that PCAP support is unavailable.
