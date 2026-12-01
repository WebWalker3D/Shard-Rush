#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Synthetic HTTP comparison with an explicit per-connection rate cap.

This proves behavior under that fixture's bottleneck, not Internet speed.
Both programs must complete independent SHA256 verification and fdatasync.
"""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import random
import re
import shutil
import statistics
import subprocess
import tempfile
import threading
import time


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, *_):
        pass


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def setup(self):
        super().setup()
        self.sent = 0
        self.started = None

    def do_GET(self):
        if self.path != "/fixture.bin":
            self.send_error(404)
            return
        if self.started is None:
            self.started = time.monotonic()
        payload = self.server.payload
        start, end = 0, len(payload) - 1
        etag = '"' + self.server.digest + '"'
        if self.headers.get("If-Match", etag) != etag:
            self.send_response(412)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        requested = self.headers.get("Range")
        if requested:
            match = re.fullmatch(r"bytes=(\d+)-(\d+)", requested)
            if not match:
                self.send_error(400)
                return
            start, end = int(match[1]), min(int(match[2]), end)
            if start > end:
                self.send_error(416)
                return
        self.send_response(206 if requested else 200)
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", etag)
        if requested:
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(payload)}")
        self.end_headers()
        for offset in range(start, end + 1, 65536):
            block = payload[offset:min(end + 1, offset + 65536)]
            self.sent += len(block)
            due = self.started + self.sent / self.server.rate
            if due > time.monotonic():
                time.sleep(due - time.monotonic())
            self.wfile.write(block)
            self.wfile.flush()


def file_hash(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", type=Path, default=Path("build/shardrush"))
    p.add_argument("--output", type=Path, default=Path("benchmarks/http-results.json"))
    p.add_argument("--size-mib", type=int, default=32)
    p.add_argument("--per-connection-mib", type=float, default=4)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--work-dir", type=Path, default=Path("benchmarks/work"))
    args = p.parse_args()
    if args.size_mib < 1 or args.per_connection_mib <= 0 or args.repeats < 1:
        p.error("size, rate and repeats must be positive")
    payload = random.Random(20261130).randbytes(args.size_mib * 1024 * 1024)
    digest = hashlib.sha256(payload).hexdigest()
    records = []
    args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="shardrush-http-bench-", dir=args.work_dir) as root:
        root = Path(root)
        binary = root / "shardrush"
        shutil.copy2(args.binary, binary)
        binary_digest = file_hash(binary)
        with Server(("127.0.0.1", 0), Handler) as server:
            server.payload, server.digest = payload, digest
            server.rate = args.per_connection_mib * 1024 * 1024
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = f"http://127.0.0.1:{server.server_port}/fixture.bin"
            cases = [(mode, n) for mode in ("curl", "sr-1", "sr-4", "sr-auto") for n in range(args.repeats)]
            random.Random(2026).shuffle(cases)
            try:
                for mode, iteration in cases:
                    target = root / f"{mode}-{iteration}.bin"
                    if mode == "curl":
                        command = ["curl", "--fail", "--silent", "--show-error", url, "--output", str(target)]
                    else:
                        command = [str(binary), "download", url, "--output", str(target),
                                   "--streams", mode[3:], "--chunk-size", "1MiB",
                                   "--sha256", digest, "--json", "--quiet"]
                    start = time.perf_counter()
                    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
                    if result.returncode:
                        raise RuntimeError(f"{mode} failed: {result.stderr}")
                    native = None
                    if mode == "curl":
                        if file_hash(target) != digest:
                            raise RuntimeError("curl fixture hash mismatch")
                        with target.open("rb") as f:
                            os.fdatasync(f.fileno())
                        directory = os.open(root, os.O_DIRECTORY)
                        try:
                            os.fsync(directory)
                        finally:
                            os.close(directory)
                    else:
                        native = json.loads(result.stdout.strip().splitlines()[-1])
                        if native["sha256"] != digest:
                            raise RuntimeError("native digest mismatch")
                    elapsed = time.perf_counter() - start
                    # Independent verification outside SR's measured native work.
                    if target.stat().st_size != len(payload) or file_hash(target) != digest:
                        raise RuntimeError("independent fixture verification failed")
                    record = dict(mode=mode, repeat=iteration, seconds=elapsed,
                                  mib_per_second=args.size_mib / elapsed, native=native)
                    records.append(record)
                    print(f"{mode}: {elapsed:.3f}s, {args.size_mib/elapsed:.2f} MiB/s", flush=True)
                    target.unlink()
            finally:
                server.shutdown()
                thread.join()
    summary = {}
    for mode in sorted({r["mode"] for r in records}):
        group = [r for r in records if r["mode"] == mode]
        summary[mode] = dict(median_seconds=statistics.median(r["seconds"] for r in group),
                             median_mib_per_second=statistics.median(r["mib_per_second"] for r in group),
                             min_seconds=min(r["seconds"] for r in group), max_seconds=max(r["seconds"] for r in group))
    report = dict(scenario="local HTTP/1.1, explicit per-connection cap; synthetic, not WAN",
                  size_bytes=len(payload), per_connection_bytes_per_second=args.per_connection_mib*1024*1024,
                  file_sha256=digest, binary_sha256=binary_digest, repeats=args.repeats,
                  timing="process start through native digest+durable publication; curl includes external SHA256+fdatasync+directory fsync",
                  differences="curl writes final name directly; SR uses safe partial+no-overwrite publication and also per-piece hashes",
                  records=records, summary=summary)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
