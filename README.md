# Custom-Firewall-in-CPP

## Sentinel

Sentinel is an educational C++20 Linux firewall and intrusion detection project. Its current code includes a minimal CLI and an offline IPv4 packet parser; it does not yet capture or filter traffic and is not production-grade security software. See [PROGRESS.md](PROGRESS.md), [ROADMAP.md](ROADMAP.md), and [docs/security.md](docs/security.md) for status and limitations.

Build and test with CMake:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```
