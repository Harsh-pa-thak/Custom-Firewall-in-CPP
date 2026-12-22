"""Run paired bounded M6 cases on the two isolated VM consoles.

Use the same future Unix start timestamp on both guests. Firewall requires
sudo; client does not. Each firewall case uses m5_run's isolation and recovery
checks. Evidence remains in /tmp/sentinel-m6-evidence on each guest.
"""
import argparse
from pathlib import Path
import subprocess
import sys
import time

CASES = [
    ('fanout', 'ports', 'observe', 'allow', ['port_scan']),
    ('tuned', 'ports', 'tuned', 'allow', []),
    ('rate', 'rate', 'observe', 'allow', ['connection_rate']),
    ('syn', 'syn', 'observe', 'allow', ['suspicious_syn', 'connection_rate']),
    ('expiry', 'expiry', 'block', 'allow', []),
    ('allowlist', 'expiry', 'allowlist', 'allow', []),
    ('disabled', 'expiry', 'observe', 'allow', []),
    ('dropped_syn', 'syn', 'observe', 'block', ['suspicious_syn']),
    ('precedence', 'rate', 'block', 'explicit', []),
    ('paced', 'paced', 'observe', 'allow', []),
]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('role', choices=('firewall', 'client'))
    p.add_argument('start', type=float)
    p.add_argument('--build', default='/home/hp/m6-final-build')
    args = p.parse_args()
    if args.start < time.time() + 1:
        p.error('start must be in the future')
    root = Path(__file__).resolve().parents[2]
    evidence = Path('/tmp/sentinel-m6-evidence')
    evidence.mkdir(exist_ok=True)
    failed = []
    for index, (name, scenario, profile, policy, expected) in enumerate(CASES):
        target = args.start + index * 20 + (3 if args.role == 'client' else 0)
        time.sleep(max(0, target - time.time()))
        if time.time() > target + 1:
            raise RuntimeError('missed scheduled case; refusing misleading evidence')
        echo = None
        if args.role == 'firewall':
            rules = evidence / (name + '.sentinel')
            rules.write_text('default block\nblock any from any to any\n' if policy == 'explicit'
                             else 'default ' + policy + '\n')
            if scenario == 'expiry':
                echo = subprocess.Popen([sys.executable, str(root/'tests/lab/m6_echo.py')],
                                        stdout=subprocess.DEVNULL)
            command = [sys.executable, str(root/'tests/lab/m5_run.py'), str(rules),
                       '--receiver', str(Path(args.build)/'sentinel-stateful'),
                       '--seconds', '16', '--ids-lab', profile]
        else:
            command = [sys.executable, str(root/'tests/lab/m6_client.py'), scenario]
        try:
            with subprocess.Popen(command, text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT) as process:
                try:
                    output, _ = process.communicate(timeout=18)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    output, _ = process.communicate(timeout=5)
                    raise RuntimeError('case exceeded deadline; supervisor terminated for cleanup')
                result = subprocess.CompletedProcess(command, process.returncode, output)
        finally:
            if echo is not None:
                echo.terminate()
                echo.wait(timeout=2)
        (evidence/(name+'.log')).write_text(result.stdout)
        ok = result.returncode == 0
        if args.role == 'firewall':
            actual = [line.split()[1] for line in result.stdout.splitlines() if line.startswith('Alert ')]
            ok = ok and sorted(actual) == sorted(expected) and 'lost=0 listener-failures=0' in result.stdout
            if name == 'expiry':
                ok = ok and 'result=blocked' in result.stdout and 'Expired blocks=1' in result.stdout and 'temporarily blocked' in result.stdout
            if name == 'allowlist':
                ok = ok and 'result=allowlisted' in result.stdout and ': DROP' not in result.stdout
            if name == 'disabled':
                ok = ok and ': DROP' not in result.stdout
            if name == 'precedence':
                ok = ok and 'rule-line=2' in result.stdout and 'temporarily blocked' not in result.stdout
        elif scenario == 'expiry':
            echoes = [line.endswith('echo=True') for line in result.stdout.splitlines() if line.startswith('second=')]
            ok = ok and len(echoes) == 8 and echoes[0] and echoes[-1]
            ok = ok and (not all(echoes[1:5]) if name == 'expiry' else all(echoes))
        print(f'{name}: {"PASS" if ok else "FAIL"}', flush=True)
        if not ok:
            failed.append(name)
            print(result.stdout, flush=True)
    print(f'{args.role}: {len(CASES)-len(failed)}/{len(CASES)} passed; failed={failed}', flush=True)
    return bool(failed)

if __name__ == '__main__':
    raise SystemExit(main())
