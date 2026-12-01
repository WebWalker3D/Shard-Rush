# SPDX-License-Identifier: CPAL-1.0
"""Black-box SRP/2 tests. Verify the published file with Python's SHA-256."""

from pathlib import Path
import random
import socket
import struct
import subprocess
import tempfile
import time
import threading
import unittest

from peer_support import (
    LongPathRelay,
    DEFAULT_BINARY, HOST, FaultRelay, Server, SharedRateRelay, ThrottledRelay, create_credentials, digest_file,
    run_cli, write_fixture,
)

MIB = 1024 * 1024
BLOCK = 64 * 1024


class RecipeFaultRelay(ThrottledRelay):
    """Change one field of a locally generated, authenticated plaintext transfer."""

    def __init__(self, port, fault):
        self.fault = fault
        self.injected = threading.Event()
        super().__init__(port)

    def _pipe(self, source, destination):
        read = FaultRelay._read_exact
        try:
            while not self.stopped.is_set():
                header = read(source, 32)
                magic, version, kind, _, _, _, size = struct.unpack(">4sBBHQQQ", header)
                if (magic, version) not in ((b"SRP1", 1), (b"SRP2", 2)) or size > 8*MIB:
                    raise ValueError("unexpected fixture frame")
                payload = read(source, size)
                if magic == b"SRP2" and kind == 43 and size >= 4 + 13 + 32:
                    with self.lock:
                        if not self.injected.is_set():
                            payload = bytearray(payload)
                            if self.fault == "reserved":
                                # RAW, the only instruction for this cold random shard,
                                # requires both argument fields to be zero.
                                if payload[4] != 0:
                                    raise ValueError("expected a RAW recipe")
                                payload[16] = 1
                            elif self.fault == "digest":
                                payload[-1] ^= 1
                            self.injected.set()
                destination.sendall(header)
                if payload:
                    destination.sendall(payload)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass


class Srp2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = DEFAULT_BINARY.resolve()
        cls.credentials = tempfile.TemporaryDirectory(prefix="shardrush-v2-credentials-")
        cls.addClassCleanup(cls.credentials.cleanup)
        cls.cert, cls.key, cls.token, cls.pin = create_credentials(cls.binary, Path(cls.credentials.name))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="shardrush-v2-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.remote = self.root / "remote"
        self.remote.mkdir()

    def server(self, *, basis=None, plain=False):
        server = Server(self.binary, self.remote, self.token,
                        None if plain else self.cert, None if plain else self.key,
                        timeout=10, basis=basis)
        self.addCleanup(server.close)
        return server

    def options(self, port, *, plain=False, streams=2, window=4, chunk="1MiB", compression="off"):
        return ["--protocol", "2", "--port", str(port), "--token-file", str(self.token),
                "--timeout", "10", "--streams", str(streams), "--window", str(window),
                "--chunk-size", chunk, "--compression", compression, "--json", "--quiet",
                *(["--plain"] if plain else ["--pin", self.pin])]

    def send(self, source, server, leaf="received", **options):
        return run_cli(self.binary, ["send", str(source), HOST, "--name", leaf,
                                     *self.options(server.port, **options)])

    def assert_published(self, result, source, output):
        self.assertEqual(result.returncode, 0, result.diagnostic())
        metrics = result.metrics
        self.assertIsInstance(metrics, dict, result.diagnostic())
        self.assertEqual(metrics["protocol"], 2, metrics)
        self.assertEqual(metrics["logical_bytes"], source.stat().st_size)
        total = sum(metrics[field] for field in ("basis_bytes", "repeat_bytes", "zero_bytes", "literal_bytes", "resumed_bytes"))
        self.assertEqual(total, metrics["logical_bytes"], metrics)
        self.assertEqual(source.stat().st_size, output.stat().st_size)
        self.assertEqual(digest_file(source), digest_file(output))
        return metrics

    def test_tls_push_fresh_random_and_short_tails(self):
        server = self.server()
        source = self.root / "source"
        for size in (0, 1, BLOCK-1, BLOCK, BLOCK+1, 4*MIB+137):
            with self.subTest(size=size):
                write_fixture(source, size, seed=size)
                leaf = f"received-{size}"
                result = self.send(source, server, leaf)
                metrics = self.assert_published(result, source, self.remote / leaf)
                if size >= BLOCK:
                    self.assertEqual(metrics["literal_bytes"], size, metrics)

    def test_auto_streams_scale_on_long_path(self):
        # Each lane is capped independently and delayed, as flows on a long
        # path are, so added lanes add capacity. Automatic mode must find that.
        source = self.root / "served"
        write_fixture(source, 96 * MIB, seed=96)
        (self.remote / "served").write_bytes(source.read_bytes())
        server = self.server()
        output = self.root / "pulled"
        with LongPathRelay(server.port, 3 * MIB, 0.06) as relay:
            options = self.options(relay.port, streams="auto", window=8)
            result = run_cli(self.binary, ["receive", HOST, "served", "--output", str(output),
                                           "--max-streams", "8", *options], timeout=120)
        metrics = self.assert_published(result, source, output)
        self.assertGreaterEqual(metrics["streams"], 6, metrics)

    def test_tls_push_scattered_delta_preserves_read_only_basis(self):
        source = self.root / "new"
        basis = self.root / "old"
        original_digest = write_fixture(basis, 8*MIB + 31)
        source.write_bytes(basis.read_bytes())
        with source.open("r+b") as stream:
            for offset in (39, MIB + 412, 4*MIB + 109, 8*MIB + 22):
                stream.seek(offset)
                stream.write(b"CHANGED")
        basis.chmod(0o400)
        server = self.server(basis=basis)
        metrics = self.assert_published(self.send(source, server), source, self.remote / "received")
        self.assertGreater(metrics["basis_bytes"], source.stat().st_size * 0.9, metrics)
        self.assertLess(metrics["wire_bytes"], source.stat().st_size // 5, metrics)
        self.assertEqual(digest_file(basis), original_digest)

    def test_tls_pull_with_client_selected_basis(self):
        source = self.remote / "source"
        basis = self.root / "local-basis"
        original_digest = write_fixture(basis, 3*MIB+127)
        source.write_bytes(basis.read_bytes())
        with source.open("r+b") as stream:
            stream.seek(2*MIB+333)
            stream.write(b"changed local basis example")
        server = self.server()
        output = self.root / "result"
        result = run_cli(self.binary, ["receive", HOST, source.name, "--output", str(output),
                                      "--basis", str(basis), *self.options(server.port)])
        metrics = self.assert_published(result, source, output)
        self.assertGreater(metrics["basis_bytes"], 2*MIB, metrics)
        self.assertEqual(digest_file(basis), original_digest)

    def test_fresh_repeat_and_zero_overwrite_stale_partial_bytes(self):
        source = self.root / "mixed"
        repeated = random.Random(937).randbytes(BLOCK)
        source.write_bytes((repeated + bytes(BLOCK)) * 32 + repeated[:BLOCK-7])
        # A previous run may allocate and write bytes, then stop before its first ACK.
        # Reconstructing a zero range must clear these stale, unjournaled bytes.
        (self.remote / ".received.srp.part").write_bytes(b"x" * source.stat().st_size)
        server = self.server()
        result = self.send(source, server, streams=1, chunk="4MiB")
        metrics = self.assert_published(result, source, self.remote / "received")
        self.assertGreaterEqual(metrics["zero_bytes"], MIB, metrics)
        self.assertGreaterEqual(metrics["repeat_bytes"], MIB, metrics)
        self.assertLess(metrics["wire_bytes"], source.stat().st_size // 5, metrics)

    def test_sparse_file_with_data_island_replaces_stale_partial(self):
        source = self.root / "disk-image"
        with source.open("wb") as stream:
            stream.truncate(9*MIB + 137)
            stream.seek(6*MIB + 508)
            stream.write(random.Random(20).randbytes(8192))
        # Includes whole zero shards, a mixed shard, and a trailing short zero shard.
        (self.remote / ".received.srp.part").write_bytes(b"x" * source.stat().st_size)
        result = self.send(source, self.server())
        metrics = self.assert_published(result, source, self.remote / "received")
        self.assertGreaterEqual(metrics["zero_bytes"], 8*MIB, metrics)
        self.assertLess(metrics["wire_bytes"], MIB, metrics)

    def test_zstd_literal_round_trip(self):
        # Sequence numbers make every 64 KiB tile unique, while repeated record
        # prefixes leave useful work for the Zstandard literal encoder.
        source = self.root / "structured"
        rng = random.Random(35)
        data = b"".join(b"position" + index.to_bytes(4, "big") + rng.randbytes(4)
                        for index in range(65536))
        source.write_bytes(data)
        server = self.server()
        for compression in ("on", "auto"):
            with self.subTest(compression=compression):
                result = self.send(source, server, compression, compression=compression)
                metrics = self.assert_published(result, source, self.remote / compression)
                self.assertEqual(metrics["literal_bytes"], len(data), metrics)
                self.assertLess(metrics["wire_bytes"], len(data)*0.9, metrics)

    def test_interrupted_tls_push_revalidates_and_finishes(self):
        source = self.root / "random"
        write_fixture(source, 8*MIB+13)
        server = self.server()
        journal = self.remote / ".received.srp.state"
        with SharedRateRelay(server.port, 3*MIB) as relay:
            args = [str(self.binary), "send", str(source), HOST, "--name", "received",
                    *self.options(relay.port, streams=1, window=1)]
            process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                end = time.monotonic() + 10
                while time.monotonic() < end:
                    if process.poll() is not None:
                        self.fail(f"Client returned before the interruption: {process.communicate()}")
                    if journal.exists() and journal.stat().st_size >= 24 + 2 * 40:
                        break
                    time.sleep(0.01)
                else:
                    self.fail("Two completed shard records never appeared")
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
        output = self.remote / "received"
        self.assertFalse(output.exists())
        # The previous session may be releasing the ordinary destination lock.
        end = time.monotonic() + 10
        while True:
            result = self.send(source, server)
            if result.returncode == 0 or "another transfer" not in result.stderr or time.monotonic() > end:
                break
            time.sleep(0.05)
        metrics = self.assert_published(result, source, output)
        self.assertGreaterEqual(metrics["resumed_bytes"], 2*MIB, metrics)
        self.assertLess(metrics["resumed_bytes"], source.stat().st_size, metrics)

    def test_unaligned_insertion_reuses_shifted_basis(self):
        basis = self.root / "previous"
        write_fixture(basis, 7*MIB+579)
        source = self.root / "new"
        data = basis.read_bytes()
        source.write_bytes(data[:137] + b"unaligned-insertion" + data[137:])
        result = self.send(source, self.server(basis=basis), streams=1, chunk="4MiB")
        metrics = self.assert_published(result, source, self.remote / "received")
        self.assertGreater(metrics["basis_bytes"], 5*MIB, metrics)

    def test_insertion_matches_across_shard_edges_push_and_pull(self):
        # A small insertion shifts every later shard edge relative to the
        # basis. Tiles that cross shard edges must still match.
        basis = self.root / "previous"
        write_fixture(basis, 24*MIB + 579, seed=24)
        data = basis.read_bytes()
        source = self.remote / "new"
        source.write_bytes(data[:MIB] + random.Random(5).randbytes(137) + data[MIB:])
        expected = source.stat().st_size
        with self.subTest(direction="push"):
            pushed = self.root / "new-local"
            pushed.write_bytes(source.read_bytes())
            result = self.send(pushed, self.server(basis=basis), "pushed", streams=2, chunk="1MiB")
            metrics = self.assert_published(result, pushed, self.remote / "pushed")
            self.assertLess(metrics["literal_bytes"], 256*1024, metrics)
            self.assertGreater(metrics["basis_bytes"], expected - 256*1024, metrics)
        with self.subTest(direction="pull"):
            output = self.root / "pulled"
            result = run_cli(self.binary, ["receive", HOST, "new", "--output", str(output),
                                           "--basis", str(basis), *self.options(self.server().port, chunk="1MiB")])
            metrics = self.assert_published(result, source, output)
            self.assertLess(metrics["literal_bytes"], 256*1024, metrics)

    def test_scattered_small_edits_resend_little(self):
        basis = self.root / "previous"
        write_fixture(basis, 16*MIB, seed=16)
        data = bytearray(basis.read_bytes())
        edits = random.Random(16)
        for index in range(16):
            offset = index * MIB + 300*1024
            data[offset:offset + 4096] = edits.randbytes(4096)
        source = self.root / "edited"
        source.write_bytes(bytes(data))
        result = self.send(source, self.server(basis=basis), streams=2, chunk="4MiB")
        metrics = self.assert_published(result, source, self.remote / "received")
        # 64 KiB actually changed; 16 KiB-average tiles keep each edit's resend small.
        self.assertLess(metrics["literal_bytes"], 800*1024, metrics)

    def quic_build(self):
        version = run_cli(self.binary, ["version"]).stdout
        if "peer QUIC yes" not in version:
            self.skipTest("this build has no QUIC (OpenSSL older than 3.5)")

    def test_quic_push_pull_and_revision(self):
        self.quic_build()
        source = self.root / "source"
        write_fixture(source, 20*MIB + 333, seed=41)
        server = Server(self.binary, self.remote, self.token, self.cert, self.key, timeout=10,
                        extra=["--transport", "auto"])
        self.addCleanup(server.close)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "forced-quic",
                                       "--transport", "quic", *self.options(server.port, streams="auto")])
        metrics = self.assert_published(result, source, self.remote / "forced-quic")
        self.assertEqual(metrics["transport"], "quic", metrics)
        output = self.root / "pulled"
        result = run_cli(self.binary, ["receive", HOST, "forced-quic", "--output", str(output),
                                       "--transport", "quic", *self.options(server.port, streams="auto")])
        metrics = self.assert_published(result, source, output)
        self.assertEqual(metrics["transport"], "quic", metrics)
        # Anchored basis tiles over QUIC.
        data = source.read_bytes()
        revised = self.root / "revised"
        revised.write_bytes(data[:MIB] + b"inserted" + data[MIB:])
        result = run_cli(self.binary, ["receive", HOST, "forced-quic", "--output", str(self.root / "rebuilt"),
                                       "--basis", str(revised), "--transport", "quic",
                                       *self.options(server.port, chunk="1MiB")])
        metrics = self.assert_published(result, source, self.root / "rebuilt")
        self.assertEqual(metrics["transport"], "quic", metrics)
        self.assertLess(metrics["literal_bytes"], 256*1024, metrics)

    def test_transport_selection_and_fallback(self):
        source = self.root / "source"
        write_fixture(source, 6*MIB, seed=42)
        server = self.server()
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "forced-tcp",
                                       "--transport", "tcp", *self.options(server.port)])
        metrics = self.assert_published(result, source, self.remote / "forced-tcp")
        self.assertEqual(metrics["transport"], "tcp", metrics)
        tcp_only = Server(self.binary, self.remote, self.token, self.cert, self.key, timeout=10)
        self.addCleanup(tcp_only.close)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "fell-back",
                                       "--transport", "auto", *self.options(tcp_only.port)])
        metrics = self.assert_published(result, source, self.remote / "fell-back")
        self.assertEqual(metrics["transport"], "tcp", metrics)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "required",
                                       "--transport", "quic", *self.options(tcp_only.port)])
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertFalse((self.remote / "required").exists())

    def test_missing_pull_basis_fails_without_publication(self):
        (self.remote / "source").write_bytes(b"hello")
        output = self.root / "received"
        server = self.server()
        result = run_cli(self.binary, ["receive", HOST, "source", "--output", str(output),
                                      "--basis", str(self.root / "missing"), *self.options(server.port)])
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertIn("basis", result.stderr.lower(), result.diagnostic())
        self.assertFalse(output.exists())

    def test_rejects_invalid_recipe_and_digest_before_publication(self):
        source = self.root / "random"
        write_fixture(source, 2*BLOCK)
        server = self.server(plain=True)
        for fault in ("reserved", "digest"):
            with self.subTest(fault=fault), RecipeFaultRelay(server.port, fault) as relay:
                result = self.send(source, relay, fault, plain=True, streams=1)
                self.assertTrue(relay.injected.is_set(), result.diagnostic())
                self.assertNotEqual(result.returncode, 0, result.diagnostic())
                self.assertFalse((self.remote / fault).exists())

    def test_existing_output_remains_unchanged(self):
        source = self.root / "different"
        source.write_bytes(b"different")
        output = self.remote / "received"
        output.write_bytes(b"already here")
        result = self.send(source, self.server())
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertEqual(output.read_bytes(), b"already here")


if __name__ == "__main__":
    unittest.main()
