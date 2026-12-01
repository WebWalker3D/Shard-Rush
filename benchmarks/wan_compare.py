#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Real-network comparison: Shard Rush (SRP/1, SRP/2) against scp and rsync.

The local machine is one endpoint and an SSH-reachable Linux host is the other.
Every tool moves the same fixture over the same network path. Timing covers the
client process from start to successful exit, including SSH or TLS handshakes,
and is followed by an untimed SHA-256 check of the destination.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import shlex
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
MIB = 1 << 20
SEGMENT = 64 << 10


# ---------------------------------------------------------------- fixtures

def random_bytes(rng: random.Random, size: int) -> bytes:
    return rng.randbytes(size)


def write_random(path: Path, size: int, seed: int) -> None:
    rng = random.Random(seed)
    with path.open('wb') as out:
        left = size
        while left:
            block = min(left, 8 * MIB)
            out.write(random_bytes(rng, block))
            left -= block


def write_edit(base: Path, path: Path, seed: int) -> int:
    """Replace sixteen scattered 64 KiB segments (1 MiB total)."""
    data = bytearray(base.read_bytes())
    rng = random.Random(seed)
    segments = len(data) // SEGMENT
    stride = segments // 16
    for index in range(16):
        offset = (index * stride + stride // 2) * SEGMENT
        data[offset:offset + SEGMENT] = random_bytes(rng, SEGMENT)
    path.write_bytes(data)
    return 16 * SEGMENT


def write_shift(base: Path, path: Path, seed: int) -> None:
    data = base.read_bytes()
    insert = random.Random(seed).randbytes(137)
    path.write_bytes(data[:MIB] + insert + data[MIB:])


def write_sparse(path: Path, size: int, seed: int) -> None:
    rng = random.Random(seed)
    with path.open('wb') as out:
        out.truncate(size)
        for fraction in (0.1, 0.5, 0.9):
            out.seek(int(size * fraction) // (4 * MIB) * (4 * MIB))
            out.write(random_bytes(rng, 4 * MIB))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as source:
        while chunk := source.read(8 * MIB):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------- remote control

class Remote:
    def __init__(self, target: str, directory: str, control: Path, extra: list[str]):
        self.target = target
        self.directory = directory
        self.host = target.split('@')[-1]
        self.extra = [arg for opt in extra for arg in ('-o', opt)]
        self.control = ['-o', 'ControlMaster=auto', '-o', f'ControlPath={control}',
                        '-o', 'ControlPersist=900', '-o', 'BatchMode=yes', *self.extra]

    def run(self, command: str, check: bool = True, timeout: float = 600) -> str:
        result = subprocess.run(['ssh', *self.control, self.target,
                                 f'cd {shlex.quote(self.directory)} && {command}'],
                                capture_output=True, text=True, timeout=timeout)
        if check and result.returncode:
            raise RuntimeError(f'remote failed ({result.returncode}): {command}\n{result.stderr}')
        return result.stdout

    def popen(self, command: str) -> subprocess.Popen:
        return subprocess.Popen(['ssh', *self.control, self.target,
                                 f'cd {shlex.quote(self.directory)} && {command}'],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def sha256(self, path: str) -> str:
        return self.run(f'sha256sum {shlex.quote(path)}').split()[0]


class Bench:
    def __init__(self, args):
        self.args = args
        self.work = Path(args.work).resolve()
        self.work.mkdir(parents=True, exist_ok=True)
        self.remote = Remote(args.remote, args.remote_dir, self.work / 'ssh-control', args.ssh_option)
        if args.reuse_ssh:
            # Timed scp/rsync ride the already-authenticated master connection (no handshake).
            self.ssh_timed = ['-o', 'ControlMaster=no', '-o', f'ControlPath={self.work / "ssh-control"}',
                              '-o', 'BatchMode=yes', *self.remote.extra]
        else:
            self.ssh_timed = ['-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'BatchMode=yes',
                              *self.remote.extra]
        self.binaries = {'srp1': Path(args.v1).resolve(), 'srp2': Path(args.v2).resolve()}
        if args.v3:
            # srp3 runs 0.3.0 over TCP; srp3q runs the same binary over QUIC.
            self.binaries['srp3'] = Path(args.v3).resolve()
        self.trial_number = 0
        self.records = []

    # ------------------------------------------------------------ setup
    def prepare(self):
        args = self.args
        fx = self.work / 'fixtures'
        fx.mkdir(exist_ok=True)
        size = args.size_mib * MIB
        plan = {
            'fresh.bin': lambda p: write_random(p, size, 101),
            'base.bin': lambda p: write_random(p, size, 202),
        }
        for name, make in plan.items():
            if not (fx / name).exists():
                make(fx / name)
        if not (fx / 'edit.bin').exists():
            write_edit(fx / 'base.bin', fx / 'edit.bin', 303)
        if not (fx / 'shift.bin').exists():
            write_shift(fx / 'base.bin', fx / 'shift.bin', 404)
        if args.sparse_mib and not (fx / 'sparse.img').exists():
            write_sparse(fx / 'sparse.img', args.sparse_mib * MIB, 505)
        self.fixtures = {p.name: {'path': p, 'size': p.stat().st_size, 'sha256': sha256(p)}
                         for p in sorted(fx.iterdir())}

        r = self.remote
        r.run('mkdir -p bin src runs creds')
        for key, binary in self.binaries.items():
            subprocess.run(['scp', '-q', *r.control, str(binary), f'{r.target}:{r.directory}/bin/{key}'],
                           check=True)
        subprocess.run(['rsync', '-aS', '-e', 'ssh ' + ' '.join(r.control),
                        *[str(v['path']) for v in self.fixtures.values()],
                        f'{r.target}:{r.directory}/src/'], check=True)
        for name, meta in self.fixtures.items():
            if r.sha256(f'src/{name}') != meta['sha256']:
                raise RuntimeError(f'remote fixture mismatch: {name}')
        r.run('sync')
        out = r.run('rm -f creds/*; bin/srp2 keygen --cert creds/cert.pem --key creds/key.pem '
                    '--token-file creds/token 2>&1')
        self.pin = re.search(r'Certificate SHA256: ([0-9a-f]{64})', out).group(1)
        token = self.work / 'token'
        token.write_text(r.run('cat creds/token'))
        token.chmod(0o600)
        self.token = token
        self.remote_info = r.run('uname -r; nproc; findmnt -no FSTYPE --target .; '
                                 'sysctl -n net.ipv4.tcp_congestion_control').split('\n')

    # ------------------------------------------------------------ one trial
    def trial(self, scenario: str, direction: str, tool: str, rep: int):
        self.trial_number += 1
        tid = f'{self.trial_number:03d}-{scenario}-{direction}-{tool}'
        a, r = self.args, self.remote
        source_name = {'fresh': 'fresh.bin', 'edit': 'edit.bin', 'shift': 'shift.bin',
                       'sparse': 'sparse.img'}[scenario]
        basis_name = 'base.bin' if scenario in ('edit', 'shift') else None
        meta = self.fixtures[source_name]
        family, _, streams = tool.partition(':')
        remote_run = f'runs/{tid}'
        local_run = self.work / 'runs' / tid
        local_run.mkdir(parents=True)
        r.run(f'mkdir -p {remote_run}')
        dest_name = source_name

        # Untimed preparation: tools with an in-place delta (rsync) get the prior
        # version at the destination name; SRP/2 gets an explicit basis path.
        if family == 'rsync' and basis_name:
            if direction == 'push':
                r.run(f'cp src/{basis_name} {remote_run}/{dest_name}')
            else:
                (local_run / dest_name).write_bytes(self.fixtures[basis_name]['path'].read_bytes())
        server = None
        version = 'srp3' if family in ('srp3', 'srp3q') else family
        if version in ('srp1', 'srp2', 'srp3'):
            serve_dir = remote_run if direction == 'push' else 'src'
            server_basis = f'src/{basis_name}' if (version != 'srp1' and basis_name and direction == 'push') else None
            server = self.start_server_marked(version, serve_dir, server_basis, tid)

        local_file = meta['path']
        remote_spec = f'{r.target}:{r.directory}'
        if family == 'scp':
            if direction == 'push':
                cmd = ['scp', '-q', *self.ssh_timed,
                       str(local_file), f'{remote_spec}/{remote_run}/{dest_name}']
            else:
                cmd = ['scp', '-q', *self.ssh_timed,
                       f'{remote_spec}/src/{source_name}', str(local_run / dest_name)]
        elif family == 'rsync':
            flags = ['-I', '--no-whole-file', '--stats']
            if scenario == 'sparse':
                flags += ['-S', '-z']
            if direction == 'push':
                cmd = ['rsync', *flags, '-e', shlex.join(['ssh', *self.ssh_timed]), str(local_file),
                       f'{remote_spec}/{remote_run}/{dest_name}']
            else:
                cmd = ['rsync', *flags, '-e', shlex.join(['ssh', *self.ssh_timed]), f'{remote_spec}/src/{source_name}',
                       str(local_run / dest_name)]
        else:
            binary = str(self.binaries[version])
            common = ['--port', str(a.port), '--token-file', str(self.token), '--pin', self.pin,
                      '--streams', streams or 'auto',
                      '--json', '--quiet', '--timeout', '120']
            if version != 'srp1':
                common += ['--protocol', '2']  # 0.1.0 predates the flag and only speaks SRP/1
            if family == 'srp3q':
                common += ['--transport', 'quic']
            if direction == 'push':
                cmd = [binary, 'send', str(local_file), r.host, '--name', dest_name, *common]
            else:
                cmd = [binary, 'receive', r.host, source_name, '--output', str(local_run / dest_name),
                       *common]
                if version != 'srp1' and basis_name:
                    cmd += ['--basis', str(self.fixtures[basis_name]['path'])]

        started = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        elapsed = time.perf_counter() - started

        if server:
            self.stop_server(server, tid)
        record = {'trial': tid, 'scenario': scenario, 'direction': direction, 'tool': tool,
                  'repetition': rep, 'seconds': round(elapsed, 3), 'exit': proc.returncode,
                  'logical_bytes': meta['size'], 'command': self.redact(cmd)}
        if proc.returncode:
            record['error'] = (proc.stderr or proc.stdout)[-800:]
        else:
            if direction == 'push':
                got = r.sha256(f'{remote_run}/{dest_name}')
                blocks = int(r.run(f'stat -c %b {remote_run}/{dest_name}')) * 512
            else:
                got = sha256(local_run / dest_name)
                blocks = (local_run / dest_name).stat().st_blocks * 512
            record['verified'] = got == meta['sha256']
            record['allocated_bytes'] = blocks
            if version in ('srp1', 'srp2', 'srp3'):
                try:
                    record['shardrush'] = json.loads(proc.stdout.strip().splitlines()[-1])
                except (ValueError, IndexError):
                    pass
            if family == 'rsync':
                sent = re.search(r'Total bytes sent: ([\d,]+)', proc.stdout)
                recv = re.search(r'Total bytes received: ([\d,]+)', proc.stdout)
                if sent and recv:
                    record['rsync_bytes'] = {'sent': int(sent.group(1).replace(',', '')),
                                             'received': int(recv.group(1).replace(',', ''))}
            record['mib_per_second'] = round(meta['size'] / MIB / elapsed, 2)
        r.run(f'rm -rf {remote_run}')
        subprocess.run(['rm', '-rf', str(local_run)])
        status = 'ok' if record.get('verified') else 'FAIL'
        print(f'{tid:40s} {elapsed:8.2f}s  {record.get("mib_per_second", 0):7.2f} MiB/s  {status}',
              flush=True)
        self.records.append(record)

    def redact(self, cmd):
        # Results are meant to be published: drop host names, users and local paths.
        target, host = self.remote.target, self.remote.host
        out = []
        for arg in cmd:
            arg = arg.replace(target, 'user@REMOTE').replace(host, 'REMOTE').replace(str(self.work), 'WORK')
            arg = re.sub(r'UserKnownHostsFile=\S+', 'UserKnownHostsFile=WORK/known_hosts', arg)
            out.append(Path(arg).name if arg.startswith('/') else arg)
        return out

    def start_server_marked(self, version, serve_dir, basis, tid):
        # The trial id goes on the command line (via env) so pkill can find exactly this server.
        cmd = (f'exec env SRBENCH_TRIAL={tid} timeout 1800 bin/{version} serve --dir {serve_dir} '
               f'--host 0.0.0.0 --port {self.args.port} --cert creds/cert.pem --key creds/key.pem '
               f'--token-file creds/token')
        if basis:
            cmd += f' --basis {basis}'
        if version == 'srp3':
            cmd += ' --transport auto'  # TCP and QUIC listeners; TCP clients are unaffected
        proc = self.remote.popen(cmd)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if 'listening on' in line:
                return proc
            if not line and proc.poll() is not None:
                break
        raise RuntimeError(f'server did not start for {tid}')

    def stop_server(self, proc, tid):
        # `env` execs into timeout, so match the timeout process's parent cmdline via its env var.
        self.remote.run(f"for p in $(pgrep -u $(id -u) -f 'bin/srp[123] serve'); do "
                        f"tr '\\0' '\\n' < /proc/$p/environ 2>/dev/null | grep -qx 'SRBENCH_TRIAL={tid}' "
                        f"&& kill $p; done; true", check=False)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


MATRIX = {
    ('fresh', 'push'): ['scp', 'rsync', 'srp1:auto', 'srp2:1', 'srp2:auto', 'srp2:8'],
    ('fresh', 'pull'): ['scp', 'rsync', 'srp1:auto', 'srp2:1', 'srp2:auto', 'srp2:8'],
    ('edit', 'push'): ['scp', 'rsync', 'srp2:auto'],
    ('edit', 'pull'): ['scp', 'rsync', 'srp2:auto'],
    ('shift', 'push'): ['rsync', 'srp2:auto'],
    ('sparse', 'push'): ['rsync', 'srp2:auto'],
}


# 0.3.0 against 0.2.0 and the established tools on the same path.
MATRIX_V3 = {
    ('fresh', 'push'): ['scp', 'rsync', 'srp2:auto', 'srp2:8', 'srp3:auto', 'srp3:8', 'srp3q:auto'],
    ('fresh', 'pull'): ['scp', 'rsync', 'srp2:auto', 'srp2:8', 'srp3:auto', 'srp3:8', 'srp3q:auto'],
    ('edit', 'push'): ['rsync', 'srp2:auto', 'srp3:auto', 'srp3q:auto'],
    ('edit', 'pull'): ['rsync', 'srp2:auto', 'srp3:auto', 'srp3q:auto'],
    ('shift', 'push'): ['rsync', 'srp2:auto', 'srp3:auto', 'srp3q:auto'],
    ('sparse', 'push'): ['rsync', 'srp2:auto', 'srp3:auto'],
}


def summarize(records):
    groups = {}
    for rec in records:
        groups.setdefault((rec['scenario'], rec['direction'], rec['tool']), []).append(rec)
    rows = []
    for (scenario, direction, tool), recs in groups.items():
        ok = [r['seconds'] for r in recs if r.get('verified')]
        rows.append({'scenario': scenario, 'direction': direction, 'tool': tool,
                     'runs': len(recs), 'verified': len(ok),
                     'median_seconds': round(statistics.median(ok), 3) if ok else None,
                     'min_seconds': min(ok) if ok else None, 'max_seconds': max(ok) if ok else None})
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--remote', required=True, help='user@host reachable by SSH and on --port')
    p.add_argument('--remote-dir', default='shardrush-bench')
    p.add_argument('--v1', required=True)
    p.add_argument('--v2', required=True, help='Shard Rush 0.2.0 executable')
    p.add_argument('--v3', help='Shard Rush 0.3.0 executable (adds srp3 and srp3q tools)')
    p.add_argument('--matrix', choices=('v2', 'v3'), default='v2')
    p.add_argument('--size-mib', type=int, default=128)
    p.add_argument('--sparse-mib', type=int, default=1024)
    p.add_argument('--reps', type=int, default=3)
    p.add_argument('--port', type=int, default=8737)
    p.add_argument('--ssh-option', action='append', default=[], help='extra ssh -o option (repeatable)')
    p.add_argument('--reuse-ssh', action='store_true',
                   help='time scp/rsync over the persistent master connection instead of a fresh one')
    p.add_argument('--only', help='comma list of scenario:direction keys')
    p.add_argument('--work', default=str(ROOT / 'benchmarks' / 'work' / 'wan'))
    p.add_argument('--output', required=True)
    args = p.parse_args()

    bench = Bench(args)
    bench.prepare()
    matrix = MATRIX_V3 if args.matrix == 'v3' else MATRIX
    if args.only:
        keep = {tuple(k.split(':')) for k in args.only.split(',')}
        matrix = {k: v for k, v in MATRIX.items() if k in keep}
    started = datetime.now(timezone.utc).isoformat()
    rng = random.Random(9)
    for rep in range(args.reps):
        keys = list(matrix)
        rng.shuffle(keys)
        for key in keys:
            tools = list(matrix[key])
            # Rotate tool order each repetition so no tool always runs first or last.
            shift = rep % len(tools)
            for tool in tools[shift:] + tools[:shift]:
                bench.trial(key[0], key[1], tool, rep)
    result = {
        'started': started, 'finished': datetime.now(timezone.utc).isoformat(),
        'local': {'kernel': platform.release(), 'cpus': os.cpu_count()},
        'options': {'size_mib': args.size_mib, 'sparse_mib': args.sparse_mib, 'reps': args.reps,
                    'reuse_ssh': args.reuse_ssh},
        'remote': {'kernel': bench.remote_info[0], 'cpus': bench.remote_info[1],
                   'filesystem': bench.remote_info[2], 'congestion': bench.remote_info[3]},
        'fixtures': {k: {'size': v['size'], 'sha256': v['sha256']} for k, v in bench.fixtures.items()},
        'summary': summarize(bench.records), 'runs': bench.records,
    }
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result['summary'], indent=1))


if __name__ == '__main__':
    main()
