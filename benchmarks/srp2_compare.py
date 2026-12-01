#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Compare a genuine SRP/1 release against SRP/2 through the installed CLI."""

import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import random
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from peer_support import (HOST, Server, SharedRateRelay, create_credentials, digest_file,
                          write_fixture)
from run import measured_command

MIB = 1 << 20
UNIT = 64 << 10
SCENARIOS = ('capped_fresh', 'capped_delta', 'capped_shift', 'direct_fresh', 'direct_sparse')


class CountedRelay(SharedRateRelay):
    """One token budget for both directions and all sockets, including TLS control."""

    def __init__(self, port, bytes_per_second):
        self.counts = {'to_receiver': 0, 'to_sender': 0}
        super().__init__(port, bytes_per_second)

    def _pair(self, client, upstream):
        # Relay scheduling should not add a Nagle/delayed-ACK penalty to small messages.
        for sock in (client, upstream):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super()._pair(client, upstream)

    def _pipe(self, source, destination):
        try:
            direction = 'to_sender' if source.getpeername()[1] == self.upstream_port else 'to_receiver'
            while not self.stopped.is_set():
                data = source.recv(32 << 10)
                if not data:
                    break
                with self.rate_lock:
                    # Finish time, not start time: even the first slice is charged.
                    self.next_send = max(self.next_send, time.monotonic()) + len(data) / self.bytes_per_second
                    due = self.next_send
                if self.stopped.wait(max(0, due - time.monotonic())):
                    break
                destination.sendall(data)
                with self.rate_lock:
                    self.counts[direction] += len(data)
        except OSError:
            pass  # socket close at normal process shutdown; CLI status and digest are authoritative
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def total(self):
        # The timed client has already exited. Allow its last encrypted close records through.
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            with self.lock:
                if not self.sockets:
                    break
            time.sleep(.002)
        else:
            raise RuntimeError('Relay connections did not drain after client exit')
        with self.rate_lock:
            return dict(self.counts)


def sync_file(path):
    with path.open('rb') as file:
        os.fdatasync(file.fileno())


def prepare(root, shaped_mib, direct_mib, scenarios):
    fixtures = {}
    if any(x.startswith('capped') for x in scenarios):
        size = shaped_mib * MIB
        basis = root / 'previous.bin'
        basis_hash = write_fixture(basis, size, seed=146)
        sync_file(basis)
        fixtures['capped_fresh'] = (basis, basis_hash, None, {})
        if 'capped_delta' in scenarios:
            changed = root / 'revised.bin'
            shutil.copyfile(basis, changed)
            rng = random.Random(322)
            n = 0
            with changed.open('r+b') as file:
                for i in range(0, size // UNIT, 97):
                    file.seek(i * UNIT)
                    file.write(rng.randbytes(UNIT))
                    n += UNIT
            sync_file(changed)
            fixtures['capped_delta'] = (changed, digest_file(changed), basis,
                                         {'basis_sha256': basis_hash, 'changed_bytes': n,
                                          'change_block_bytes': UNIT, 'change_stride_blocks': 97})
        if 'capped_shift' in scenarios:
            inserted = random.Random(531).randbytes(137)
            shifted = root / 'shifted.bin'
            with basis.open('rb') as old, shifted.open('wb') as new:
                new.write(old.read(MIB))
                new.write(inserted)
                shutil.copyfileobj(old, new, 1 << 20)
            sync_file(shifted)
            fixtures['capped_shift'] = (shifted, digest_file(shifted), basis,
                                         {'basis_sha256': basis_hash, 'inserted_bytes': len(inserted),
                                          'insertion_offset': MIB})
    if 'direct_fresh' in scenarios:
        source = root / 'direct.bin'
        digest = write_fixture(source, direct_mib * MIB, seed=448)
        sync_file(source)
        fixtures['direct_fresh'] = (source, digest, None, {})
    if 'direct_sparse' in scenarios:
        sparse = root / 'sparse-image.bin'
        size = direct_mib * MIB
        extent = min(4 * MIB, size)
        rng = random.Random(875)
        positions = sorted(rng.sample(range(size // extent), max(1, round(0.01 * size / extent))))
        with sparse.open('wb') as file:
            file.truncate(size)
            for unit in positions:
                file.seek(unit * extent)
                file.write(rng.randbytes(extent))
        sync_file(sparse)
        fixtures['direct_sparse'] = (sparse, digest_file(sparse), None,
                                      {'extent_bytes': extent, 'extent_indices': positions,
                                       'populated_bytes': extent * len(positions)})
    return fixtures


def trial(root, binary, version, scenario, fixture, credentials, rate_mib, timeout):
    source, expected, previous, _ = fixture
    with tempfile.TemporaryDirectory(dir=root, prefix='out-') as name:
        dest = Path(name)
        basis = previous if version == 2 else None
        with Server(binary, dest, credentials[2], credentials[0], credentials[1], timeout=timeout,
                    max_streams=4, window=4, basis=basis) as server:
            port = server.port
            hop = CountedRelay(port, rate_mib * MIB) if scenario.startswith('capped') else nullcontext()
            with hop as relay:
                args = ['send', str(source), HOST, '--name', 'received.bin', '--port',
                        str(relay.port if relay else port), '--token-file', str(credentials[2]),
                        '--pin', credentials[3], '--streams', '4', '--max-streams', '4',
                        '--chunk-size', '4MiB', '--window', '4', '--compression', 'auto',
                        '--timeout', str(timeout), '--quiet', '--json']
                if version == 2:
                    args.extend(('--protocol', '2'))
                result = measured_command([str(binary), *args], server.process.pid, timeout=timeout * 3)
                metrics = result['protocol']
                if result['returncode'] or not metrics:
                    raise RuntimeError(f"Transfer failed, status {result['returncode']}: {result['stderr']} {server.logs()}")
                if version == 2 and metrics.get('protocol') != 2:
                    raise RuntimeError('Client did not confirm negotiation of SRP/2')
                elapsed = result['elapsed_seconds']
                counts = relay.total() if relay else None
            output = dest / 'received.bin'
            actual = digest_file(output)
            stat = output.stat()
            size = stat.st_size
            allocated = stat.st_blocks * 512
            if actual != expected or size != source.stat().st_size:
                raise RuntimeError('Independent destination SHA-256 or size verification failed')
    return {'scenario': scenario, 'protocol': version, 'seconds': elapsed,
            'logical_mib_s': size / MIB / elapsed,
            'sha256': actual, 'size_bytes': size, 'verified': True,
            'allocated_destination_bytes': allocated,
            'tls_stream_bytes': counts, 'cli_metrics': metrics,
            'resource_usage': {k: v for k, v in result.items() if 'cpu_seconds' in k or 'rss_kib' in k}}


def describe(path):
    version = subprocess.check_output([str(path), 'version'], text=True).strip()
    return {'sha256': digest_file(path), 'version': version}


def summarize(rows):
    summary = {}
    for scenario in dict.fromkeys(row['scenario'] for row in rows):
        pair = {}
        for version in (1, 2):
            runs = [r for r in rows if r['scenario'] == scenario and r['protocol'] == version]
            times = [r['seconds'] for r in runs]
            byte_counts = [sum(r['tls_stream_bytes'].values()) for r in runs if r['tls_stream_bytes']]
            pair[str(version)] = {'median_s': statistics.median(times), 'range_s': [min(times), max(times)],
                                  'median_logical_mib_s': statistics.median(r['logical_mib_s'] for r in runs),
                                  'median_tls_stream_bytes': statistics.median(byte_counts) if byte_counts else None}
        pair['wall_speedup'] = pair['1']['median_s'] / pair['2']['median_s']
        summary[scenario] = pair
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--v1', required=True, type=Path, help='0.1.0 executable from published commit 5daafeb')
    parser.add_argument('--v2', type=Path, default=ROOT / 'build/shardrush')
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--shaped-mib', type=int, default=96)
    parser.add_argument('--rate-mib-s', type=int, default=12, help='combined link capacity in MiB/s')
    parser.add_argument('--direct-mib', type=int, default=1024)
    parser.add_argument('--scenarios', nargs='+', choices=SCENARIOS, default=SCENARIOS)
    parser.add_argument('--work-parent', type=Path, default=ROOT / 'benchmarks/work')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if min(args.repeats, args.shaped_mib, args.rate_mib_s, args.direct_mib) < 1:
        parser.error('All counts and sizes must be positive')
    if len(set(args.scenarios)) != len(args.scenarios):
        parser.error('Duplicate scenario')
    args.work_parent.mkdir(parents=True, exist_ok=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='srp2-bench-', dir=args.work_parent) as name:
        root = Path(name).resolve()
        binaries = {}
        for version, path in ((1, args.v1), (2, args.v2)):
            binaries[version] = root / f'v{version}'
            shutil.copy2(path, binaries[version])
        versions = {str(v): describe(binary) for v, binary in binaries.items()}
        if 'Shard Rush 0.1.0 (SRP/1)' not in versions['1']['version']:
            parser.error('--v1 must be the published 0.1.0 baseline')
        fixtures = prepare(root, args.shaped_mib, args.direct_mib, args.scenarios)
        credentials = create_credentials(binaries[1], root)
        environment = dict(kernel=platform.release(), machine=platform.machine(),
                           visible_cpus=len(os.sched_getaffinity(0)),
                           cpu_model=next((line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')), 'unknown'),
                           filesystem=subprocess.check_output(['findmnt', '-no', 'FSTYPE', '-T', str(root)], text=True).strip())
        rows = []
        document = {'recorded_utc': datetime.now(timezone.utc).isoformat(), 'versions': versions,
                    'environment': environment,
                    'settings': {'repeats': args.repeats, 'shaped_mib': args.shaped_mib,
                                 'rate_mib_s': args.rate_mib_s, 'direct_mib': args.direct_mib,
                                 'scenarios': list(args.scenarios), 'streams': 4, 'chunk_bytes': 4*MIB,
                                 'window': 4, 'compression': 'auto', 'tls': '1.3', 'random_seed': 59518,
                                 'cache': 'buffered, synchronized reusable inputs, no cache eviction'},
                    'fixtures': {k: dict(source_sha256=v[1], allocated_source_bytes=v[0].stat().st_blocks * 512, **v[3]) for k, v in fixtures.items() if k in args.scenarios},
                    'runs': rows}
        rng = random.Random(59518)
        # Balance version order within each scenario across repetitions, then permute scenario order.
        initial = {case: rng.choice((1, 2)) for case in args.scenarios}
        for repeat in range(args.repeats):
            scenarios = list(args.scenarios)
            rng.shuffle(scenarios)
            for scenario in scenarios:
                first = 3 - initial[scenario] if repeat % 2 else initial[scenario]
                for version in (first, 3-first):
                    result = trial(root, binaries[version], version, scenario, fixtures[scenario],
                                   credentials, args.rate_mib_s, max(30, args.shaped_mib // args.rate_mib_s + 15))
                    result['repeat'] = repeat + 1
                    rows.append(result)
                    args.output.write_text(json.dumps(document, indent=2) + '\n')
                    print(f'{scenario} SRP/{version} [{repeat + 1}] {result["seconds"]:.3f}s verified', flush=True)
        document['summary'] = summarize(rows)
        args.output.write_text(json.dumps(document, indent=2) + '\n')
        print(json.dumps(document['summary'], indent=2))


if __name__ == '__main__':
    main()
