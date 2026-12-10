# SPDX-License-Identifier: CPAL-1.0
"""Independent SRP/3 interoperability, manifest and lane-fault tests."""
import hashlib
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest

from peer_support import DEFAULT_BINARY, HOST, FaultRelay, ThrottledRelay, Server, create_credentials, digest_file, run_cli, write_fixture

CHUNK = 256 * 1024


def manifest(path):
    h = lambda data: hashlib.sha256(data).digest()
    nodes = []
    with path.open("rb") as stream:
        while data := stream.read(CHUNK):
            nodes.append(h(b"\x00" + struct.pack(">Q", len(nodes)) + h(data)))
    count = len(nodes)
    if not nodes:
        nodes = [h(b"\x02")]
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [h(b"\x01" + nodes[i] + nodes[i+1]) for i in range(0, len(nodes), 2)]
    return h(b"SRP/3 merkle manifest\x00" + struct.pack(">QQQ", path.stat().st_size, CHUNK, count) + nodes[0]).hex()


class V3FaultRelay(ThrottledRelay):
    """Plain authenticated fixture: break one data lane or corrupt its digest."""
    def __init__(self, port, corrupt=False):
        self.corrupt = corrupt
        self.injected = threading.Event()
        super().__init__(port)

    def _pipe(self, source, destination):
        recipes = 0
        try:
            while not self.stopped.is_set():
                header = FaultRelay._read_exact(source, 32)
                magic, version, kind, _, _, _, size = struct.unpack(">4sBBHQQQ", header)
                if (magic, version) not in ((b"SRP1", 1), (b"SRP3", 3)) or size > 8*1024*1024:
                    raise ValueError("unexpected frame")
                payload = FaultRelay._read_exact(source, size)
                inject = False
                if magic == b"SRP3" and kind == 43:
                    recipes += 1
                    with self.lock:
                        if not self.injected.is_set() and (self.corrupt or recipes >= 2):
                            self.injected.set()
                            inject = True
                if inject and not self.corrupt:
                    destination.sendall(header + payload[:16])
                    for sock in (source, destination):
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                    return
                if inject:
                    payload = payload[:-1] + bytes([payload[-1] ^ 1])
                destination.sendall(header + payload)
        except (OSError, EOFError, ValueError):
            pass
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass


class Srp3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = DEFAULT_BINARY.resolve()
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.cert, cls.key, cls.token, cls.pin = create_credentials(cls.binary, Path(temp.name))

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.remote = self.root / "remote"
        self.remote.mkdir()

    def server(self, plain=False, basis=None, extra=None):
        server = Server(self.binary, self.remote, self.token, None if plain else self.cert,
                        None if plain else self.key, timeout=5, basis=basis, extra=extra)
        self.addCleanup(server.close)
        return server

    def options(self, port, plain=False, streams=3, protocol=3):
        return ["--protocol", str(protocol), "--port", str(port), "--token-file", str(self.token),
                "--timeout", "5", "--streams", str(streams), "--chunk-size", str(CHUNK),
                "--window", "4", "--compression", "off", "--json", "--quiet",
                *(["--plain"] if plain else ["--pin", self.pin])]

    def assert_result(self, result, source, dest):
        self.assertEqual(result.returncode, 0, result.diagnostic())
        metrics = result.metrics
        self.assertEqual(metrics["protocol"], 3, metrics)
        self.assertEqual(metrics["manifest_sha256"], manifest(source), metrics)
        self.assertEqual(metrics["manifest_kind"], "merkle-v3")
        self.assertEqual(digest_file(source), digest_file(dest))
        self.assertEqual(sum(metrics[k] for k in ("literal_bytes", "basis_bytes", "repeat_bytes",
                                                  "zero_bytes", "resumed_bytes")), source.stat().st_size)
        return metrics

    def test_tls_push_pull_and_tree_edges(self):
        server = self.server()
        source = self.root / "source"
        for size in (0, 1, 3*CHUNK+17, 17*CHUNK+1):
            with self.subTest(size=size):
                write_fixture(source, size, seed=size)
                leaf = f"push-{size}"
                push = run_cli(self.binary, ["send", str(source), HOST, "--name", leaf, *self.options(server.port)])
                self.assert_result(push, source, self.remote / leaf)
                output = self.root / f"pull-{size}"
                pull = run_cli(self.binary, ["receive", HOST, leaf, "--output", str(output), *self.options(server.port)])
                self.assert_result(pull, source, output)

    def test_tls_basis_and_single_lane(self):
        basis = self.root / "old"
        write_fixture(basis, 8*CHUNK+99)
        source = self.root / "new"
        source.write_bytes(basis.read_bytes())
        with source.open("r+b") as stream:
            stream.seek(12345)
            stream.write(b"new")
        server = self.server(basis=basis)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "delta", *self.options(server.port, streams=1)])
        metrics = self.assert_result(result, source, self.remote / "delta")
        self.assertGreater(metrics["basis_bytes"], source.stat().st_size // 2)

    def test_live_lane_recovery_push_and_pull(self):
        server = self.server(plain=True)
        source = self.root / "source"
        write_fixture(source, 48*CHUNK+17)
        for direction in ("send", "receive"):
            with self.subTest(direction=direction), V3FaultRelay(server.port) as relay:
                if direction == "send":
                    dest = self.remote / "pushed"
                    args = ["send", str(source), HOST, "--name", dest.name]
                else:
                    (self.remote / "served").write_bytes(source.read_bytes())
                    dest = self.root / "pulled"
                    args = ["receive", HOST, "served", "--output", str(dest)]
                result = run_cli(self.binary, [*args, *self.options(relay.port, plain=True)], timeout=30)
                self.assertTrue(relay.injected.is_set(), result.diagnostic())
                metrics = self.assert_result(result, source, dest)
                self.assertGreater(metrics["retry_shards"], 0, metrics)
                self.assertGreater(metrics["recovered_lanes"], 0, metrics)

    def test_corruption_is_fatal(self):
        server = self.server(plain=True)
        source = self.root / "source"
        write_fixture(source, 12*CHUNK+1)
        with V3FaultRelay(server.port, corrupt=True) as relay:
            result = run_cli(self.binary, ["send", str(source), HOST, "--name", "bad",
                                         *self.options(relay.port, plain=True)], timeout=30)
            self.assertTrue(relay.injected.is_set(), result.diagnostic())
            self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertFalse((self.remote / "bad").exists())

    def test_explicit_v3_never_downgrades(self):
        server = self.server(extra=["--protocol", "2"])
        source = self.root / "source"
        write_fixture(source, CHUNK)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "rejected", *self.options(server.port, streams=1)])
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertFalse((self.remote / "rejected").exists())
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "legacy", *self.options(server.port, protocol=2)])
        self.assertEqual(result.returncode, 0, result.diagnostic())
        self.assertEqual(result.metrics["protocol"], 2)
        self.assertEqual(digest_file(source), digest_file(self.remote / "legacy"))


if __name__ == "__main__":
    unittest.main()
