"""Bounded M6 traffic; run only on the isolated client VM."""
import argparse
import json
import socket
import subprocess
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('scenario', choices=('ports', 'paced', 'rate', 'syn', 'expiry'))
a = p.parse_args()
for family in ('-4', '-6'):
    if subprocess.check_output(['ip', family, 'route', 'show', 'default']).strip():
        raise SystemExit('default route present; refusing lab traffic')
addresses = json.loads(subprocess.check_output(['ip', '-j', 'address', 'show', 'dev', 'enp0s3']))
if not any(x.get('local') == '192.168.100.10' for link in addresses for x in link['addr_info']):
    raise SystemExit('expected isolated client address')
start = time.monotonic()
received = []
count = {'ports': 15, 'paced': 15, 'rate': 100, 'syn': 100, 'expiry': 8}[a.scenario]
for i in range(count):
    if a.scenario == 'expiry':
        time.sleep(max(0, start + i - time.monotonic()))
    if a.scenario == 'paced':
        time.sleep(max(0, start + i * 0.8 - time.monotonic()))
    kind = socket.SOCK_STREAM if a.scenario == 'syn' else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(('192.168.100.10', 46000 + i))
        s.settimeout(0.4)
        port = 45000 + i if a.scenario in ('ports', 'paced') else 45000
        if a.scenario == 'syn':
            s.setblocking(False)
            s.connect_ex(('192.168.100.20', port))
            time.sleep(0.002)
        else:
            payload = f'm6-{i}'.encode()
            s.sendto(payload, ('192.168.100.20', port))
            if a.scenario == 'expiry':
                try:
                    ok = s.recv(100) == payload
                except socket.timeout:
                    ok = False
                received.append(ok)
                print(f'second={i} echo={ok}', flush=True)
print(f'scenario={a.scenario} sent={count} elapsed={time.monotonic()-start:.3f}s echoes={received}', flush=True)
if a.scenario == 'expiry' and not (received[0] and received[-1]):
    raise SystemExit('baseline or recovery echo failed')
