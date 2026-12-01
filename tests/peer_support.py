# SPDX-License-Identifier: CPAL-1.0
"""Standard-library helpers for independent ShardRush CLI tests and benchmarks."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import random
import socket
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINARY = Path(os.environ.get("SHARDRUSH_BIN", ROOT / "build" / "shardrush"))
HOST = "127.0.0.1"


def digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_fixture(path: Path, size: int, kind: str = "incompressible", seed: int = 731) -> str:
    """Generate deterministic nonzero-only fixtures outside measured intervals."""
    rng = random.Random(seed)
    digest = hashlib.sha256()
    remaining = size
    with path.open("wb") as handle:
        while remaining:
            count = min(1024 * 1024, remaining)
            if kind == "incompressible":
                block = rng.randbytes(count)
            elif kind == "compressible":
                line = (
                    b'{"service":"archive","event":"upload_complete",'
                    b'"region":"eu-west","status":200,"owner":"example",'
                    b'"description":"Representative structured text with repeated fields."}\n'
                )
                text_size = count * 3 // 4
                text = (line * (text_size // len(line) + 1))[:text_size]
                block = text + rng.randbytes(count - text_size)
            else:
                raise ValueError(f"Unknown fixture kind: {kind}")
            handle.write(block)
            digest.update(block)
            remaining -= count
    return digest.hexdigest()


def json_result(output: str) -> dict[str, Any] | None:
    for line in reversed(output.splitlines()):
        try:
            candidate = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict):
            return candidate
    return None


@dataclass
class CommandResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed_seconds: float

    @property
    def metrics(self) -> dict[str, Any] | None:
        return json_result(self.stdout)

    def diagnostic(self) -> str:
        return (
            f"Command: {self.command!r}\nExit: {self.returncode}\n"
            f"stdout:\n{self.stdout}\nstderr:\n{self.stderr}"
        )


def run_cli(binary: Path, arguments: list[str], timeout: float = 30) -> CommandResult:
    command = [str(binary), *map(str, arguments)]
    started = time.perf_counter()
    completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    return CommandResult(
        command, completed.returncode, completed.stdout, completed.stderr,
        time.perf_counter() - started,
    )


def unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def create_credentials(binary: Path, directory: Path) -> tuple[Path, Path, Path, str]:
    certificate = directory / "server.crt"
    key = directory / "server.key"
    token = directory / "token.txt"
    result = run_cli(binary, [
        "keygen", "--cert", str(certificate), "--key", str(key),
        "--token-file", str(token),
    ])
    if result.returncode:
        raise RuntimeError(result.diagnostic())
    result = subprocess.run(
        ["openssl", "x509", "-in", str(certificate), "-noout", "-fingerprint", "-sha256"],
        check=True, capture_output=True, text=True, timeout=10,
    )
    fingerprint = result.stdout.strip().split("=", 1)[1].replace(":", "").lower()
    if len(fingerprint) != 64 or any(ch not in "0123456789abcdef" for ch in fingerprint):
        raise RuntimeError(f"Invalid certificate fingerprint: {result.stdout!r}")
    return certificate, key, token, fingerprint


class Server:
    def __init__(
        self, binary: Path, directory: Path, token_file: Path,
        certificate: Path | None = None, key: Path | None = None,
        timeout: int = 5, once: bool = False, max_streams: int = 8, window: int = 8,
        basis: Path | None = None, extra: list[str] | None = None,
    ):
        self.port = unused_port()
        self.log = tempfile.TemporaryFile(mode="w+b")
        arguments = [
            str(binary), "serve", "--dir", str(directory), "--host", HOST,
            "--port", str(self.port), "--token-file", str(token_file),
            "--timeout", str(timeout), "--max-streams", str(max_streams),
            "--window", str(window),
        ]
        if basis is not None:
            arguments.extend(["--basis", str(basis)])
        arguments.extend(extra or [])
        if once:
            arguments.append("--once")
        if certificate is None:
            arguments.append("--plain")
        else:
            arguments.extend(["--cert", str(certificate), "--key", str(key)])
        self.process = subprocess.Popen(arguments, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 10
        try:
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    raise RuntimeError(f"Server exited during startup:\n{self.logs()}")
                try:
                    with socket.create_connection((HOST, self.port), timeout=0.1):
                        return
                except OSError:
                    time.sleep(0.025)
            raise TimeoutError(f"Server did not listen:\n{self.logs()}")
        except BaseException:
            self.close()
            raise

    def logs(self) -> str:
        self.log.flush()
        data = os.pread(self.log.fileno(), os.fstat(self.log.fileno()).st_size, 0)
        return data.decode("utf-8", errors="replace")

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        self.log.close()

    def __enter__(self) -> "Server":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class ThrottledRelay:
    """Transparent, deliberately synthetic per-connection TCP rate limit.

    Used to create reproducible mid-transfer interruptions, not to claim WAN
    performance or emulate TCP congestion, latency, or packet loss.
    """

    def __init__(self, upstream_port: int, bytes_per_second: int = 2 * 1024 * 1024):
        self.upstream_port = upstream_port
        self.bytes_per_second = bytes_per_second
        self.stopped = threading.Event()
        self.sockets: set[socket.socket] = set()
        self.lock = threading.Lock()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((HOST, 0))
        self.listener.listen(32)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self) -> None:
        while not self.stopped.is_set():
            try:
                client, _ = self.listener.accept()
                upstream = socket.create_connection((HOST, self.upstream_port), timeout=5)
                # A control connection can legitimately remain idle while
                # separate data lanes work; the native peer owns its deadlines.
                client.settimeout(30)
                upstream.settimeout(30)
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.sockets.update((client, upstream))
            threading.Thread(target=self._pair, args=(client, upstream), daemon=True).start()

    def _pipe(self, source: socket.socket, destination: socket.socket) -> None:
        next_send = time.monotonic()
        try:
            while not self.stopped.is_set():
                data = source.recv(32 * 1024)
                if not data:
                    break
                delay = next_send - time.monotonic()
                if delay > 0 and self.stopped.wait(delay):
                    break
                destination.sendall(data)
                next_send = max(next_send, time.monotonic()) + len(data) / self.bytes_per_second
        except OSError:
            pass
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _pair(self, client: socket.socket, upstream: socket.socket) -> None:
        forward = threading.Thread(target=self._pipe, args=(client, upstream), daemon=True)
        forward.start()
        self._pipe(upstream, client)
        forward.join(timeout=6)
        for sock in (client, upstream):
            try:
                sock.close()
            except OSError:
                pass
        with self.lock:
            self.sockets.difference_update((client, upstream))

    def close(self) -> None:
        self.stopped.set()
        self.listener.close()
        with self.lock:
            sockets = list(self.sockets)
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        self.thread.join(timeout=2)

    def __enter__(self) -> "ThrottledRelay":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class FaultRelay(ThrottledRelay):
    """Inject one explicit framing fault into a plain SRP/1 test connection."""

    def __init__(self, upstream_port: int, mode: str):
        if mode not in ("corrupt_data", "drop_commit"):
            raise ValueError(mode)
        self.mode = mode
        self.injected = threading.Event()
        super().__init__(upstream_port)

    @staticmethod
    def _read_exact(sock: socket.socket, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            block = sock.recv(size - len(data))
            if not block:
                raise EOFError
            data.extend(block)
        return bytes(data)

    def _pipe(self, source: socket.socket, destination: socket.socket) -> None:
        try:
            while not self.stopped.is_set():
                header = self._read_exact(source, 32)
                magic, version, message, _flags, _identity, _offset, length = struct.unpack(">4sBBHQQQ", header)
                if magic != b"SRP1" or version != 1 or length > 8 * 1024 * 1024:
                    raise ValueError("FaultRelay accepts bounded plain SRP/1 frames only")
                payload = self._read_exact(source, length)
                with self.lock:
                    should_inject = not self.injected.is_set() and (
                        (self.mode == "corrupt_data" and message == 18 and length > 32)
                        or (self.mode == "drop_commit" and message == 21)
                    )
                    if should_inject:
                        self.injected.set()
                if should_inject and self.mode == "drop_commit":
                    return
                if should_inject:
                    payload = bytes([payload[0] ^ 1]) + payload[1:]
                destination.sendall(header)
                if payload:
                    destination.sendall(payload)
        except (OSError, EOFError, ValueError):
            pass
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass


class SharedRateRelay(ThrottledRelay):
    """One synthetic aggregate bandwidth budget shared by every TCP lane."""

    def __init__(self, upstream_port: int, bytes_per_second: int):
        self.rate_lock = threading.Lock()
        self.next_send = time.monotonic()
        super().__init__(upstream_port, bytes_per_second)

    def _pipe(self, source: socket.socket, destination: socket.socket) -> None:
        try:
            while not self.stopped.is_set():
                data = source.recv(32 * 1024)
                if not data:
                    break
                with self.rate_lock:
                    scheduled = max(self.next_send, time.monotonic())
                    self.next_send = scheduled + len(data) / self.bytes_per_second
                delay = scheduled - time.monotonic()
                if delay > 0 and self.stopped.wait(delay):
                    break
                destination.sendall(data)
        except OSError:
            pass
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass


class LongPathRelay(ThrottledRelay):
    """Synthetic long path: a per-connection rate cap plus fixed one-way delay.

    Each TCP lane is limited independently, as a flow on a high-latency path is
    limited by its own congestion window, so added lanes add capacity. Buffering
    per direction is bounded so senders still see backpressure. This is a
    controller test fixture, not a model of real congestion or packet loss.
    """

    def __init__(self, upstream_port: int, bytes_per_second: int, delay: float, buffer: int = 512 * 1024):
        self.delay = delay
        self.buffer = buffer
        super().__init__(upstream_port, bytes_per_second)

    def _pipe(self, source: socket.socket, destination: socket.socket) -> None:
        import collections
        queue: collections.deque[tuple[float, bytes]] = collections.deque()
        queued = 0
        condition = threading.Condition()
        finished = threading.Event()

        def writer() -> None:
            nonlocal queued
            next_send = time.monotonic()
            try:
                while True:
                    with condition:
                        while not queue and not finished.is_set() and not self.stopped.is_set():
                            condition.wait(0.1)
                        if not queue:
                            return
                        due, data = queue[0]
                    wait = max(due, next_send) - time.monotonic()
                    if wait > 0 and self.stopped.wait(wait):
                        return
                    destination.sendall(data)
                    next_send = max(next_send, time.monotonic()) + len(data) / self.bytes_per_second
                    with condition:
                        queue.popleft()
                        queued -= len(data)
                        condition.notify_all()
            except OSError:
                pass
            finally:
                try:
                    destination.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        try:
            while not self.stopped.is_set():
                data = source.recv(32 * 1024)
                if not data:
                    break
                with condition:
                    while queued >= self.buffer and not self.stopped.is_set():
                        condition.wait(0.1)
                    queue.append((time.monotonic() + self.delay, data))
                    queued += len(data)
                    condition.notify_all()
        except OSError:
            pass
        finally:
            finished.set()
            with condition:
                condition.notify_all()
            thread.join(timeout=30)


class UdpLongPathRelay:
    """UDP counterpart of LongPathRelay for QUIC: per-flow rate cap, fixed
    one-way delay and a bounded queue that drops when full, like a router.

    Each client address (one QUIC connection) gets its own upstream socket and
    budget. Pass `port` to listen on the same number as a TCP relay so one
    client address reaches both transports.
    """

    def __init__(self, upstream_port: int, bytes_per_second: int, delay: float,
                 port: int, buffer: int = 512 * 1024):
        import heapq
        self.heapq = heapq
        self.upstream = (HOST, upstream_port)
        self.rate, self.delay, self.buffer = bytes_per_second, delay, buffer
        self.stopped = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.listener.bind((HOST, port))
        self.listener.settimeout(0.05)
        self.port = port
        self.flows: dict[Any, dict[str, Any]] = {}
        self.queue: list[tuple[float, int, Any, bytes, Any]] = []
        self.sequence = 0
        self.lock = threading.Condition()
        self.threads = [threading.Thread(target=self._from_clients, daemon=True),
                        threading.Thread(target=self._scheduler, daemon=True)]
        for thread in self.threads:
            thread.start()

    def _schedule(self, flow: dict[str, Any], direction: str, data: bytes, target: Any) -> None:
        with self.lock:
            if flow[direction + "_queued"] + len(data) > self.buffer:
                return  # Queue full: drop, as a router would.
            now = time.monotonic()
            start = max(now + self.delay, flow[direction + "_next"])
            flow[direction + "_next"] = start + len(data) / self.rate
            flow[direction + "_queued"] += len(data)
            self.sequence += 1
            self.heapq.heappush(self.queue, (start, self.sequence, (flow, direction), data, target))
            self.lock.notify()

    def _from_clients(self) -> None:
        while not self.stopped.is_set():
            try:
                data, address = self.listener.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            flow = self.flows.get(address)
            if flow is None:
                upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                upstream.connect(self.upstream)
                upstream.settimeout(0.05)
                flow = {"socket": upstream, "up_next": 0.0, "up_queued": 0, "down_next": 0.0, "down_queued": 0}
                self.flows[address] = flow
                threading.Thread(target=self._from_server, args=(flow, address), daemon=True).start()
            self._schedule(flow, "up", data, None)

    def _from_server(self, flow: dict[str, Any], address: Any) -> None:
        while not self.stopped.is_set():
            try:
                data = flow["socket"].recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            self._schedule(flow, "down", data, address)

    def _scheduler(self) -> None:
        while not self.stopped.is_set():
            with self.lock:
                while not self.queue and not self.stopped.is_set():
                    self.lock.wait(0.05)
                if self.stopped.is_set():
                    return
                due = self.queue[0][0]
                wait = due - time.monotonic()
                if wait > 0:
                    self.lock.wait(min(wait, 0.05))
                    continue
                _, _, (flow, direction), data, target = self.heapq.heappop(self.queue)
                flow[direction + "_queued"] -= len(data)
            try:
                if direction == "up":
                    flow["socket"].send(data)
                else:
                    self.listener.sendto(data, target)
            except OSError:
                pass

    def close(self) -> None:
        self.stopped.set()
        with self.lock:
            self.lock.notify_all()
        self.listener.close()
        for flow in list(self.flows.values()):
            flow["socket"].close()

    def __enter__(self) -> "UdpLongPathRelay":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
