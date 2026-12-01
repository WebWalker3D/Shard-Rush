#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Verified local SRP/1 benchmark with reproducible JSON and CSV evidence.

Default matrix: 128 MiB, three repeats, streams 1/2/4/8/auto, plain/TLS,
incompressible/structured mixed fixtures, compression disabled. This measures
same-host loopback software throughput, not physical-NIC or WAN performance.

Example quick validation:
  python3 benchmarks/run.py --size 8MiB --repeats 1 --streams 1,2 \
      --output-dir /tmp/shardrush-benchmark-check
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import csv
from datetime import datetime, timezone
import itertools
import json
import os
from pathlib import Path
import platform
import random
import re
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from peer_support import (  # noqa: E402
    DEFAULT_BINARY, HOST, Server, create_credentials, digest_file,
    json_result, write_fixture,
)


def parse_size(value: str) -> int:
    match = re.fullmatch(r"([1-9][0-9]*)(B|KiB|MiB|GiB|KB|MB|GB)?", value, re.IGNORECASE)
    if not match:
        raise argparse.ArgumentTypeError("Use a positive byte size, for example 128MiB")
    scales = {"b": 1, "kib": 1024, "mib": 1024**2, "gib": 1024**3,
              "kb": 1000, "mb": 1000**2, "gb": 1000**3}
    return int(match[1]) * scales.get((match[2] or "b").lower(), 1)


def comma_values(value: str, allowed: set[str], label: str) -> list[str]:
    values = value.split(",")
    if not values or any(item not in allowed for item in values):
        raise ValueError(f"Invalid {label}: {value}; choose from {', '.join(sorted(allowed))}")
    if len(values) != len(set(values)):
        raise ValueError(f"Duplicate {label}: {value}")
    return values


def read_optional(path: str) -> str | None:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def process_rss_kib(pid: int) -> int:
    text = read_optional(f"/proc/{pid}/status") or ""
    match = re.search(r"^VmRSS:\s+(\d+)\s+kB", text, re.MULTILINE)
    return int(match[1]) if match else 0


def process_cpu_seconds(pid: int) -> float | None:
    text = read_optional(f"/proc/{pid}/stat")
    if not text:
        return None
    fields = text.rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def measured_command(command: list[str], server_pid: int, timeout: float) -> dict[str, Any]:
    before_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    before_server_cpu = process_cpu_seconds(server_pid)
    started = time.perf_counter()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    stop_sampling = threading.Event()
    peaks = {"client": 0, "server": 0}

    def sample() -> None:
        while True:
            peaks["client"] = max(peaks["client"], process_rss_kib(process.pid))
            peaks["server"] = max(peaks["server"], process_rss_kib(server_pid))
            if stop_sampling.wait(0.01):
                return

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        stdout, stderr = process.communicate(timeout=5)
    elapsed = time.perf_counter() - started
    stop_sampling.set()
    sampler.join(timeout=2)
    after_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    after_server_cpu = process_cpu_seconds(server_pid)
    server_cpu = None if before_server_cpu is None or after_server_cpu is None else after_server_cpu - before_server_cpu
    return {
        "elapsed_seconds": elapsed,
        "returncode": process.returncode,
        "timed_out": timed_out,
        "client_user_cpu_seconds": after_usage.ru_utime - before_usage.ru_utime,
        "client_system_cpu_seconds": after_usage.ru_stime - before_usage.ru_stime,
        "server_cpu_seconds": server_cpu,
        "sampled_client_peak_rss_kib": peaks["client"],
        "sampled_server_peak_rss_kib": peaks["server"],
        "protocol": json_result(stdout),
        "stdout": stdout[-10000:],
        "stderr": stderr[-10000:],
    }


def filesystem_for(path: Path) -> dict[str, Any]:
    resolved = str(path.resolve())
    best: list[str] | None = None
    for line in (read_optional("/proc/mounts") or "").splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        mount = fields[1].replace("\\040", " ")
        if resolved == mount or resolved.startswith(mount.rstrip("/") + "/"):
            if best is None or len(mount) > len(best[1]):
                best = [fields[0], mount, fields[2], fields[3]]
    stat = os.statvfs(path)
    return {
        "path": resolved,
        "mount": None if best is None else best[1],
        "type": None if best is None else best[2],
        "block_size": stat.f_frsize,
        "available_bytes_at_start": stat.f_bavail * stat.f_frsize,
    }


def environment(binary: Path, work: Path) -> dict[str, Any]:
    cpuinfo = read_optional("/proc/cpuinfo") or ""
    model = re.search(r"^model name\s*:\s*(.+)", cpuinfo, re.MULTILINE)
    version = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=5)
    return {
        "platform": platform.platform(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_model": None if model is None else model[1],
        "logical_cpus": os.cpu_count(),
        "affinity_cpus": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
        "cgroup_cpu_max": read_optional("/sys/fs/cgroup/cpu.max"),
        "cgroup_memory_max": read_optional("/sys/fs/cgroup/memory.max"),
        "binary": str(binary),
        "binary_sha256": digest_file(binary),
        "binary_version_output": (version.stdout + version.stderr).strip(),
        "filesystem": filesystem_for(work),
        "invocation": sys.argv,
    }


GROUP_KEYS = ("transport", "direction", "fixture", "compression", "requested_streams")


def summaries(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for case in cases:
        groups.setdefault(tuple(case[key] for key in GROUP_KEYS), []).append(case)
    output = []
    for keys, group in sorted(groups.items()):
        passed = [case for case in group if case["verified"]]
        speeds = [case["logical_mib_per_second"] for case in passed]
        elapsed = [case["elapsed_seconds"] for case in passed]
        output.append({
            **dict(zip(GROUP_KEYS, keys)),
            "attempts": len(group), "verified_runs": len(passed),
            "median_mib_per_second": statistics.median(speeds) if speeds else None,
            "minimum_mib_per_second": min(speeds) if speeds else None,
            "maximum_mib_per_second": max(speeds) if speeds else None,
            "median_elapsed_seconds": statistics.median(elapsed) if elapsed else None,
        })
    return output


CSV_FIELDS = [
    "case", "repeat", *GROUP_KEYS, "logical_bytes", "actual_streams", "verified",
    "elapsed_seconds", "logical_mib_per_second", "logical_gbit_per_second",
    "client_user_cpu_seconds", "client_system_cpu_seconds", "server_cpu_seconds",
    "sampled_client_peak_rss_kib", "sampled_server_peak_rss_kib", "returncode", "timed_out",
    "sha256", "protocol_seconds", "protocol_wire_bytes", "protocol_resumed_bytes",
    "protocol_manifest_sha256", "error",
]


def save_report(output: Path, report: dict[str, Any]) -> None:
    report["summary"] = summaries(report["cases"])
    temporary = output / "results.json.tmp"
    temporary.write_text(json.dumps(report, indent=2) + "\n")
    temporary.replace(output / "results.json")
    with (output / "results.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for case in report["cases"]:
            protocol = case.get("protocol") or {}
            writer.writerow({
                **case,
                "protocol_seconds": protocol.get("seconds"),
                "protocol_wire_bytes": protocol.get("wire_bytes"),
                "protocol_resumed_bytes": protocol.get("resumed_bytes"),
                "protocol_manifest_sha256": protocol.get("manifest_sha256"),
            })


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--size", type=parse_size, default=parse_size("128MiB"))
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--streams", default="1,2,4,8,auto")
    parser.add_argument("--max-streams", type=int, default=8)
    parser.add_argument("--transports", default="plain,tls")
    parser.add_argument("--kinds", default="incompressible,compressible")
    parser.add_argument("--compression", choices=("off", "auto", "on"), default="off")
    parser.add_argument("--direction", choices=("push", "pull", "both"), default="push")
    parser.add_argument("--chunk-size", default="4MiB")
    parser.add_argument("--window", type=int, default=8)
    parser.add_argument("--case-timeout", type=float, default=180)
    parser.add_argument("--order-seed", type=int, default=2026)
    parser.add_argument("--work-dir", type=Path, default=ROOT / "benchmarks" / "work", help="Parent directory for temporary input/output fixtures (default: project benchmarks/work)")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "benchmarks" / "results" / stamp)
    parser.add_argument("--fail-fast", action="store_true")
    args = parser.parse_args()
    source_binary = args.binary.resolve()
    if not source_binary.is_file():
        parser.error(f"Executable not found: {source_binary}; build first or pass --binary")
    if args.repeats < 1 or not 1 <= args.max_streams <= 32 or not 1 <= args.window <= 32 or args.case_timeout <= 0:
        parser.error("Repeats/timeout must be positive; stream and window bounds must be between 1 and 32")
    try:
        streams = comma_values(args.streams, {"auto", *map(str, range(1, args.max_streams + 1))}, "streams")
        transports = comma_values(args.transports, {"plain", "tls"}, "transports")
        kinds = comma_values(args.kinds, {"incompressible", "compressible"}, "fixture kinds")
        chunk_bytes = parse_size(args.chunk_size)
    except (ValueError, argparse.ArgumentTypeError) as error:
        parser.error(str(error))
    if not 4096 <= chunk_bytes <= 4 * 1024 * 1024:
        parser.error("This implementation supports chunk sizes between 4 KiB and 4 MiB")
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any((output / name).exists() for name in ("results.json", "results.csv", "shardrush-benchmark.bin")):
        parser.error(f"Refusing to replace existing benchmark results in {output}")
    # All persistent servers and successive clients must use identical bytes,
    # even when another developer rebuilds the working executable during a run.
    binary = output / "shardrush-benchmark.bin"
    shutil.copy2(source_binary, binary)
    if digest_file(binary) != digest_file(source_binary):
        parser.error("The executable changed while it was being copied; retry with a finished build")
    if args.work_dir is not None:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()
    directions = ["push", "pull"] if args.direction == "both" else [args.direction]
    matrix = list(itertools.product(transports, directions, kinds, streams, range(1, args.repeats + 1)))
    random.Random(args.order_seed).shuffle(matrix)
    with tempfile.TemporaryDirectory(prefix="shardrush-benchmark-", dir=args.work_dir) as name:
        work = Path(name)
        remote, local, inputs = work / "remote", work / "local", work / "inputs"
        for directory in (remote, local, inputs):
            directory.mkdir()
        report: dict[str, Any] = {
            "schema_version": 1, "started_utc": started, "finished_utc": None,
            "environment": environment(binary, work),
            "method": {
                "scope": "Same-host 127.0.0.1 TCP loopback; sender and receiver share CPUs, memory, filesystem and page cache. This is not a physical-NIC or WAN benchmark.",
                "cache_condition": "Uncontrolled buffered page cache. Fixtures are generated and fsynced before timing, then reused, so source reads are likely warm. No global cache flush or O_DIRECT is used.",
                "elapsed_definition": "Wall-clock client process launch through exit after the protocol's file/directory synchronization and completion exchange; server startup, fixture generation, independent SHA-256 validation and cleanup are outside timing. Consult the recorded filesystem type: tmpfs does not represent power-loss-durable storage.",
                "integrity": "Every successful destination is checked against an independently computed conventional whole-file SHA-256 and exact logical size after timing. Protocol per-shard verification remains enabled.",
                "wire_bytes": "The protocol's reported wire_bytes counts DATA headers, encoded payloads and digest trailers; it excludes control/authentication frames and TCP/TLS/IP overhead, and is not NIC byte accounting.",
                "streams": "actual_streams preserves the protocol's cumulative number of registered data lanes, including any later retired by the automatic controller; it is not the mean or final active concurrency.",
                "memory": "Client/server RSS is sampled every 10 ms during each case and may miss brief peaks; it excludes kernel socket memory and filesystem page cache.",
                "cpu": "Client CPU is the child-process user/system delta; server CPU is the /proc process tick delta over the measured interval.",
                "fixture_definitions": {"incompressible": "Deterministic pseudorandom bytes, independently generated per 1 MiB block.", "compressible": "Each block contains 75% repeated structured text and 25% deterministic pseudorandom bytes; not a zero-only fixture."},
                "case_order": f"Shuffled once with deterministic seed {args.order_seed}",
                "binary_snapshot": f"All clients and servers use a frozen executable copied from {source_binary} into the results directory before fixture creation.",
                "repeats": args.repeats, "bytes_per_fixture": args.size,
                "chunk_size_bytes": chunk_bytes, "window": args.window,
                "automatic_stream_cap": args.max_streams,
            },
            "fixtures": {}, "cases": [], "summary": [],
        }
        print(f"Generating {len(kinds)} fixtures of {args.size / 1024**2:.1f} MiB outside timed intervals.", file=sys.stderr, flush=True)
        fixtures: dict[str, Path] = {}
        for index, kind in enumerate(kinds):
            path = inputs / f"{kind}.bin"
            expected = write_fixture(path, args.size, kind, seed=731 + index)
            with path.open("rb") as handle:
                os.fsync(handle.fileno())
            fixtures[kind] = path
            report["fixtures"][kind] = {"bytes": args.size, "sha256": expected, "generator_seed": 731 + index}
            if "pull" in directions:
                os.link(path, remote / f"fixture-{kind}.bin")
        certificate, key, token, fingerprint = create_credentials(binary, work)
        save_report(output, report)
        with ExitStack() as stack:
            servers = {}
            for transport in transports:
                server = Server(binary, remote, token, certificate if transport == "tls" else None, key if transport == "tls" else None, timeout=max(10, int(args.case_timeout)), max_streams=args.max_streams, window=args.window)
                servers[transport] = stack.enter_context(server)
            for number, (transport, direction, kind, lanes, repeat) in enumerate(matrix, 1):
                server = servers[transport]
                leaf = f"case-{number}-{kind}.bin"
                options = [
                    "--port", str(server.port), "--token-file", str(token),
                    "--streams", lanes, "--max-streams", str(args.max_streams),
                    "--chunk-size", args.chunk_size, "--window", str(args.window),
                    "--compression", args.compression, "--timeout", str(max(10, int(args.case_timeout))),
                    "--json", "--quiet",
                    *( ["--pin", fingerprint] if transport == "tls" else ["--plain"] ),
                ]
                if direction == "push":
                    target = remote / leaf
                    command = [str(binary), "send", str(fixtures[kind]), HOST, "--name", leaf, *options]
                else:
                    target = local / leaf
                    command = [str(binary), "receive", HOST, f"fixture-{kind}.bin", "--output", str(target), *options]
                measured = measured_command(command, server.process.pid, args.case_timeout)
                actual_hash = None
                error = None
                if measured["returncode"] != 0:
                    error = f"Client exit {measured['returncode']}: {measured['stderr'][-3000:]}"
                elif not target.is_file():
                    error = "Client reported success without publishing a destination file"
                elif target.stat().st_size != args.size:
                    error = f"Destination size mismatch: {target.stat().st_size} != {args.size}"
                else:
                    actual_hash = digest_file(target)
                    if actual_hash != report["fixtures"][kind]["sha256"]:
                        error = "Independent SHA-256 mismatch"
                if not measured["protocol"] and error is None:
                    error = "Successful command did not produce the requested JSON metrics"
                elapsed = measured["elapsed_seconds"]
                case = {
                    "case": number, "repeat": repeat, "transport": transport,
                    "direction": direction, "fixture": kind, "compression": args.compression,
                    "requested_streams": lanes, "logical_bytes": args.size,
                    "actual_streams": (measured["protocol"] or {}).get("streams"),
                    "verified": error is None, "sha256": actual_hash,
                    "logical_mib_per_second": args.size / 1024**2 / elapsed if error is None else None,
                    "logical_gbit_per_second": args.size * 8 / 1e9 / elapsed if error is None else None,
                    "error": error, **measured,
                }
                if error is None:
                    case.pop("stdout", None)
                    case.pop("stderr", None)
                else:
                    case["server_log_tail"] = server.logs()[-12000:]
                    case["server_returncode"] = server.process.poll()
                report["cases"].append(case)
                save_report(output, report)
                status = f"{case['logical_mib_per_second']:.2f} MiB/s, verified" if error is None else f"FAILED: {error}"
                print(f"[{number}/{len(matrix)}] {transport} {direction} {kind} streams={lanes} repeat={repeat}: {status}", file=sys.stderr, flush=True)
                if target.exists():
                    target.unlink()
                if error and args.fail_fast:
                    break
        report["finished_utc"] = datetime.now(timezone.utc).isoformat()
        report["all_verified"] = len(report["cases"]) == len(matrix) and all(case["verified"] for case in report["cases"])
        save_report(output, report)
    print(json.dumps({
        "results_json": str(output / "results.json"),
        "results_csv": str(output / "results.csv"),
        "cases": len(report["cases"]), "all_verified": report["all_verified"],
    }))
    return 0 if report["all_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
