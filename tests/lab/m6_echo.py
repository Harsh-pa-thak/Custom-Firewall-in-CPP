"""Bounded UDP echo fixture for M6; isolated firewall VM only."""
import socket
import time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(('192.168.100.20', 45000))
    s.settimeout(0.2)
    deadline = time.monotonic() + 60
    print('Echo ready', flush=True)
    while time.monotonic() < deadline:
        try:
            data, peer = s.recvfrom(1000)
            s.sendto(data, peer)
        except socket.timeout:
            pass
