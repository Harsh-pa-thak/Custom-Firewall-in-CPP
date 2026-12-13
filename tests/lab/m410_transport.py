"""Bounded TCP and UDP echo traffic for the isolated Sentinel lab."""

import argparse
import socket


HOST = "192.168.100.20"
PORTS = {"tcp": 54001, "udp": 54002}
PAYLOAD = b"sentinel-m410"


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise ConnectionError("peer closed before sending the complete echo")
        result.extend(part)
    return bytes(result)


def serve(protocol):
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as listener:
        if protocol == "tcp":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, PORTS[protocol]))
        listener.settimeout(20)
        if protocol == "tcp":
            listener.listen(1)
        print(f"{protocol} ready", flush=True)
        if protocol == "tcp":
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(2)
                peer.sendall(read_exact(peer, len(PAYLOAD)))
        else:
            data, peer = listener.recvfrom(1024)
            listener.sendto(data, peer)


def client(protocol):
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(0.6)
        sock.connect((HOST, PORTS[protocol]))
        if protocol == "tcp":
            sock.sendall(PAYLOAD)
            response = read_exact(sock, len(PAYLOAD))
        else:
            sock.send(PAYLOAD)
            response = sock.recv(1024)
        if response != PAYLOAD:
            raise ValueError(f"unexpected echo: {response!r}")
        print(f"{protocol} echo matched {len(PAYLOAD)} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["serve", "client"])
    parser.add_argument("protocol", choices=PORTS)
    args = parser.parse_args()
    try:
        (serve if args.role == "serve" else client)(args.protocol)
    except TimeoutError:
        print(f"{args.protocol} {args.role} timed out")
        raise SystemExit(1)
