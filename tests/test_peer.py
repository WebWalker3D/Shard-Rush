#!/usr/bin/env python3
# SPDX-License-Identifier: CPAL-1.0
"""Independent end-to-end SRP/1 tests; run: python3 -m unittest discover -s tests -v.

Set SHARDRUSH_BIN to test another build. Fixtures use only temporary directories.
Tests compare ordinary whole-file SHA-256 independently of the protocol manifest.
"""

from __future__ import annotations

from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import unittest

from peer_support import (
    DEFAULT_BINARY, HOST, CommandResult, FaultRelay, Server, SharedRateRelay, ThrottledRelay,
    create_credentials, digest_file, run_cli, write_fixture,
)


MIB = 1024 * 1024


class PeerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = DEFAULT_BINARY.resolve()
        if not cls.binary.is_file():
            raise FileNotFoundError(f"Build the executable first: {cls.binary}")
        cls.temporary = tempfile.TemporaryDirectory(prefix="shardrush-peer-tests-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        cls.remote = cls.root / "remote"
        cls.local = cls.root / "local"
        cls.remote.mkdir()
        cls.local.mkdir()
        cls.certificate, cls.key, cls.token, cls.fingerprint = create_credentials(cls.binary, cls.root)
        cls.plain = Server(cls.binary, cls.remote, cls.token)
        cls.addClassCleanup(cls.plain.close)
        cls.tls = Server(cls.binary, cls.remote, cls.token, cls.certificate, cls.key)
        cls.addClassCleanup(cls.tls.close)

    def name(self, suffix: str) -> str:
        return f"{self._testMethodName}-{suffix}"

    def options(
        self, *, tls: bool = False, streams: str = "2", compression: str = "off",
        chunk: str = "1MiB", port: int | None = None,
    ) -> list[str]:
        server = self.tls if tls else self.plain
        return [
            "--protocol", "1", "--port", str(server.port if port is None else port),
            "--token-file", str(self.token), "--streams", streams,
            "--max-streams", "8", "--chunk-size", chunk, "--window", "4",
            "--compression", compression, "--timeout", "10", "--json", "--quiet",
            *( ["--pin", self.fingerprint] if tls else ["--plain"] ),
        ]

    def assert_ok(self, result: CommandResult) -> dict:
        self.assertEqual(result.returncode, 0, result.diagnostic())
        self.assertIsInstance(result.metrics, dict, result.diagnostic())
        return result.metrics or {}

    def assert_same(self, source: Path, destination: Path) -> None:
        self.assertTrue(destination.is_file(), str(destination))
        self.assertEqual(destination.stat().st_size, source.stat().st_size)
        self.assertEqual(digest_file(destination), digest_file(source))

    def send(self, source: Path, leaf: str, **options) -> CommandResult:
        return run_cli(self.binary, [
            "send", str(source), HOST, "--name", leaf, *self.options(**options),
        ])

    def receive(self, leaf: str, destination: Path, **options) -> CommandResult:
        return run_cli(self.binary, [
            "receive", HOST, leaf, "--output", str(destination), *self.options(**options),
        ])

    def test_keygen_creates_private_material(self) -> None:
        self.assertGreaterEqual(len(self.token.read_text().strip()), 32)
        self.assertEqual(self.key.stat().st_mode & 0o077, 0)
        self.assertEqual(self.token.stat().st_mode & 0o077, 0)

    def test_plain_push_empty_and_chunk_boundaries(self) -> None:
        for size in (0, 1, 65535, MIB - 1, MIB, MIB + 1, 3 * MIB + 137):
            with self.subTest(size=size):
                leaf = self.name(str(size))
                source = self.local / leaf
                write_fixture(source, size, seed=size)
                self.assert_ok(self.send(source, leaf))
                self.assert_same(source, self.remote / leaf)
                self.assertFalse((self.remote / f".{leaf}.srp.part").exists())

    def test_plain_pull_arbitrary_binary(self) -> None:
        leaf = self.name("binary.bin")
        source = self.remote / leaf
        source.write_bytes(bytes(range(256)) * 8193 + b"\x00\xff\x00end")
        output = self.local / leaf
        self.assert_ok(self.receive(leaf, output, streams="3", chunk="256KiB"))
        self.assert_same(source, output)

    def test_compression_on_and_auto(self) -> None:
        source = self.local / self.name("source")
        write_fixture(source, 4 * MIB + 17, kind="compressible")
        for mode in ("on", "auto"):
            with self.subTest(compression=mode):
                leaf = self.name(mode)
                metrics = self.assert_ok(self.send(source, leaf, compression=mode))
                self.assert_same(source, self.remote / leaf)
                self.assertLess(metrics["wire_bytes"], source.stat().st_size // 2, metrics)

    def test_many_shards_four_streams(self) -> None:
        leaf = self.name("payload")
        source = self.local / leaf
        write_fixture(source, 8 * MIB + 137)
        self.assert_ok(self.send(source, leaf, streams="4", chunk="256KiB"))
        self.assert_same(source, self.remote / leaf)

    def test_auto_streams(self) -> None:
        leaf = self.name("payload")
        source = self.local / leaf
        write_fixture(source, 4 * MIB + 137)
        self.assert_ok(self.send(source, leaf, streams="auto", chunk="256KiB"))
        self.assert_same(source, self.remote / leaf)

    def test_auto_controller_retires_unhelpful_lane(self) -> None:
        leaf = self.name("payload")
        source = self.local / leaf
        # Two lanes with a four-shard window saturate the shared budget, so the
        # doubling to four adds nothing and must be retired. The file is large
        # enough for the controller's settle and 2 s measurement windows.
        size = 128 * MIB
        write_fixture(source, size)
        journal = self.remote / f".{leaf}.srp.state"
        with SharedRateRelay(self.plain.port, 16 * MIB) as relay:
            options = self.options(streams="auto", port=relay.port)
            options[options.index("--window") + 1] = "4"
            options[options.index("--max-streams") + 1] = "4"
            command = [str(self.binary), "send", str(source), HOST, "--name", leaf, *options]
            started = time.monotonic()
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            peak_threads = 0
            retired_before_completion = False
            try:
                while process.poll() is None and time.monotonic() - started < 20:
                    try:
                        threads = len(list(Path(f"/proc/{process.pid}/task").iterdir()))
                        peak_threads = max(peak_threads, threads)
                        records = (journal.stat().st_size - 24) // 40
                        # Count reduction while >4 MiB remain distinguishes
                        # deliberate retirement from normal end-of-file exit.
                        if peak_threads >= 4 and threads < peak_threads and records < size // MIB - 4:
                            retired_before_completion = True
                    except FileNotFoundError:
                        pass
                    time.sleep(0.025)
                self.assertIsNotNone(process.poll(), "Automatic transfer exceeded the synthetic test deadline")
            finally:
                if process.poll() is None:
                    process.kill()
                stdout, stderr = process.communicate(timeout=5)
            result = CommandResult(command, process.returncode, stdout, stderr, time.monotonic() - started)
        metrics = self.assert_ok(result)
        self.assertGreaterEqual(metrics["streams"], 3, metrics)
        self.assertLessEqual(metrics["streams"], 4, metrics)
        self.assertTrue(retired_before_completion, f"No lane retirement observed before completion; peak_threads={peak_threads}, metrics={metrics}")
        self.assert_same(source, self.remote / leaf)

    def test_tls_push_and_pull(self) -> None:
        source = self.local / self.name("source")
        write_fixture(source, 3 * MIB + 123, kind="compressible")
        leaf = self.name("remote")
        self.assert_ok(self.send(source, leaf, tls=True, streams="3", compression="auto"))
        output = self.local / self.name("download")
        self.assert_ok(self.receive(leaf, output, tls=True, streams="2", compression="on"))
        self.assert_same(source, output)

    def test_wrong_token_rejected(self) -> None:
        source = self.local / self.name("source")
        source.write_bytes(b"Private authentication-test content")
        wrong = self.local / self.name("wrong-token")
        wrong.write_text("f" * 64 + "\n")
        for tls in (False, True):
            with self.subTest(tls=tls):
                leaf = self.name(str(tls))
                arguments = self.options(tls=tls)
                arguments[arguments.index("--token-file") + 1] = str(wrong)
                result = run_cli(self.binary, ["send", str(source), HOST, "--name", leaf, *arguments])
                self.assertNotEqual(result.returncode, 0, result.diagnostic())
                self.assertFalse((self.remote / leaf).exists())

    def test_wrong_tls_fingerprint_rejected(self) -> None:
        source = self.local / self.name("source")
        source.write_bytes(b"Pin validation")
        leaf = self.name("remote")
        arguments = self.options(tls=True)
        arguments[arguments.index("--pin") + 1] = "0" * 64
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", leaf, *arguments])
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertFalse((self.remote / leaf).exists())

    def test_false_plaintext_flag_is_rejected(self) -> None:
        source = self.local / self.name("source")
        source.write_bytes(b"A false plaintext flag must not enable plaintext")
        leaf = self.name("remote")
        options = self.options()
        options[options.index("--plain")] = "--plain=false"
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", leaf, *options])
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertFalse((self.remote / leaf).exists())

    def test_existing_remote_file_is_not_overwritten(self) -> None:
        leaf = self.name("existing")
        target = self.remote / leaf
        target.write_bytes(b"Preserve the original destination")
        source = self.local / leaf
        source.write_bytes(b"Different incoming content")
        original = target.read_bytes()
        result = self.send(source, leaf)
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertEqual(target.read_bytes(), original)

    def test_existing_local_file_is_not_overwritten(self) -> None:
        leaf = self.name("existing")
        (self.remote / leaf).write_bytes(b"Remote replacement")
        output = self.local / leaf
        output.write_bytes(b"Keep my local file")
        original = output.read_bytes()
        result = self.receive(leaf, output)
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertEqual(output.read_bytes(), original)

    def test_upload_traversal_rejected(self) -> None:
        source = self.local / self.name("source")
        source.write_bytes(b"Must stay inside the served directory")
        escaped = self.root / self.name("escaped")
        for leaf in ("../" + escaped.name, "subdir/name", str(escaped), ".", ".."):
            with self.subTest(leaf=leaf):
                result = self.send(source, leaf)
                self.assertNotEqual(result.returncode, 0, result.diagnostic())
                self.assertFalse(escaped.exists())

    def test_download_traversal_rejected(self) -> None:
        outside = self.root / self.name("outside")
        outside.write_bytes(b"Outside the served root")
        output = self.local / self.name("output")
        result = self.receive("../" + outside.name, output)
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertFalse(output.exists())

    def test_symlink_remote_destination_rejected(self) -> None:
        victim = self.root / self.name("victim")
        victim.write_bytes(b"Do not follow this destination symlink")
        leaf = self.name("link")
        (self.remote / leaf).symlink_to(victim)
        source = self.local / self.name("source")
        source.write_bytes(b"Unwanted overwrite")
        result = self.send(source, leaf)
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertEqual(victim.read_bytes(), b"Do not follow this destination symlink")
        self.assertTrue((self.remote / leaf).is_symlink())

    def test_symlink_local_destination_rejected(self) -> None:
        leaf = self.name("source")
        (self.remote / leaf).write_bytes(b"Replacement")
        victim = self.root / self.name("victim")
        victim.write_bytes(b"Local victim")
        output = self.local / self.name("link")
        output.symlink_to(victim)
        result = self.receive(leaf, output)
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertEqual(victim.read_bytes(), b"Local victim")
        self.assertTrue(output.is_symlink())

    def test_symlink_source_cannot_escape_serve_directory(self) -> None:
        victim = self.root / self.name("outside")
        victim.write_bytes(b"Not in the served directory")
        leaf = self.name("link")
        (self.remote / leaf).symlink_to(victim)
        output = self.local / self.name("output")
        result = self.receive(leaf, output)
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertFalse(output.exists())

    @staticmethod
    def read_exact(sock: socket.socket, length: int) -> bytes:
        result = bytearray()
        while len(result) < length:
            block = sock.recv(length - len(result))
            if not block:
                raise EOFError("Connection ended before the complete header")
            result.extend(block)
        return bytes(result)

    def test_malformed_and_oversized_headers_are_rejected(self) -> None:
        malformed = (
            (b"NOPE", 1, 32),
            (b"SRP1", 255, 32),
            (b"SRP1", 1, 1 << 40),
        )
        for magic, version, size in malformed:
            with self.subTest(magic=magic, version=version, payload_length=size):
                with socket.create_connection((HOST, self.plain.port), timeout=2) as sock:
                    sock.settimeout(2)
                    challenge = struct.unpack(">4sBBHQQQ", self.read_exact(sock, 32))
                    self.assertEqual(challenge[0], b"SRP1")
                    self.assertLessEqual(challenge[-1], 4096)
                    self.read_exact(sock, challenge[-1])
                    sock.sendall(struct.pack(">4sBBHQQQ", magic, version, 2, 0, 0, 0, size))
                    try:
                        reply = self.read_exact(sock, 32)
                    except (ConnectionResetError, EOFError):
                        reply = b""
                    if reply:
                        response = struct.unpack(">4sBBHQQQ", reply)
                        self.assertEqual(response[:3], (b"SRP1", 1, 4), response)
                        self.assertLessEqual(response[-1], 4096)
                        self.read_exact(sock, response[-1])
        self.assertIsNone(self.plain.process.poll(), self.plain.logs())
        source = self.local / self.name("source")
        source.write_bytes(b"Server remains usable after malformed clients")
        leaf = self.name("valid")
        self.assert_ok(self.send(source, leaf))
        self.assert_same(source, self.remote / leaf)

    def test_invalid_transfer_limits_rejected(self) -> None:
        source = self.local / self.name("source")
        source.write_bytes(b"Small valid source")
        for option, value in (("--streams", "0"), ("--chunk-size", "0"), ("--chunk-size", "128MiB"), ("--window", "0")):
            with self.subTest(option=option, value=value):
                options = self.options()
                options[options.index(option) + 1] = value
                result = run_cli(self.binary, ["send", str(source), HOST, "--name", self.name("invalid"), *options])
                self.assertNotEqual(result.returncode, 0, result.diagnostic())

    def test_corrupt_wire_payload_is_not_committed(self) -> None:
        source = self.local / self.name("source")
        write_fixture(source, 2 * MIB + 17)
        leaf = self.name("remote")
        with FaultRelay(self.plain.port, "corrupt_data") as relay:
            result = self.send(source, leaf, streams="1", port=relay.port)
            self.assertTrue(relay.injected.is_set(), "No DATA payload was changed")
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assertFalse((self.remote / leaf).exists(), "Corrupted transfer was published")

    def test_lost_commit_does_not_report_success(self) -> None:
        source = self.local / self.name("source")
        write_fixture(source, MIB + 17)
        leaf = self.name("remote")
        with FaultRelay(self.plain.port, "drop_commit") as relay:
            result = self.send(source, leaf, streams="1", port=relay.port)
            self.assertTrue(relay.injected.is_set(), "No COMMIT was suppressed")
        self.assertNotEqual(result.returncode, 0, result.diagnostic())
        self.assert_same(source, self.remote / leaf)

    def test_payload_progress_can_outlast_one_timeout_interval(self) -> None:
        source = self.local / self.name("source")
        write_fixture(source, 4 * MIB + 17)
        leaf = self.name("remote")
        with Server(self.binary, self.remote, self.token, timeout=1) as server:
            with ThrottledRelay(server.port, 2 * MIB) as relay:
                result = self.send(source, leaf, streams="1", chunk="4MiB", port=relay.port)
            self.assert_ok(result)
            self.assert_same(source, self.remote / leaf)

    def test_authentication_trickle_has_absolute_deadline(self) -> None:
        with Server(self.binary, self.remote, self.token, timeout=1) as server:
            with socket.create_connection((HOST, server.port), timeout=2) as sock:
                challenge = struct.unpack(">4sBBHQQQ", self.read_exact(sock, 32))
                self.assertLessEqual(challenge[-1], 4096)
                self.read_exact(sock, challenge[-1])
                authentication = struct.pack(">4sBBHQQQ", b"SRP1", 1, 2, 0, 0, 0, 64)
                started = time.monotonic()
                closed = False
                reply = bytearray()
                sock.settimeout(0.03)
                for byte in authentication:
                    try:
                        sock.sendall(bytes([byte]))
                        try:
                            received = sock.recv(4096)
                            if not received:
                                closed = True
                                break
                            reply.extend(received)
                            if len(reply) >= 6 and reply[:4] == b"SRP1" and reply[5] == 4:
                                closed = True
                                break
                        except socket.timeout:
                            pass
                    except (BrokenPipeError, ConnectionResetError):
                        closed = True
                        break
                    if time.monotonic() - started > 2.5:
                        break
                    time.sleep(0.12)
                self.assertTrue(closed, "Partial AUTH bytes kept an unauthenticated connection open beyond its absolute deadline")
                self.assertLess(time.monotonic() - started, 2.5)

    def test_once_exits_nonzero_for_existing_destination(self) -> None:
        leaf = self.name("existing")
        (self.remote / leaf).write_bytes(b"Original destination")
        source = self.local / self.name("source")
        source.write_bytes(b"Replacement content")
        with Server(self.binary, self.remote, self.token, once=True) as server:
            result = self.send(source, leaf, port=server.port)
            self.assertNotEqual(result.returncode, 0, result.diagnostic())
            self.assertNotEqual(server.process.wait(timeout=5), 0, server.logs())
        self.assertEqual((self.remote / leaf).read_bytes(), b"Original destination")

    def test_once_exits_nonzero_for_interrupted_upload(self) -> None:
        with Server(self.binary, self.remote, self.token, once=True) as server:
            self.interrupted_upload("oneshot", server=server)
            self.assertNotEqual(server.process.wait(timeout=5), 0, server.logs())

    def interrupted_upload(self, suffix: str, server: Server | None = None) -> tuple[Path, str, Path]:
        server = server or self.plain
        leaf = self.name(suffix)
        source = self.local / leaf
        write_fixture(source, 24 * MIB + 137, seed=912)
        partial = self.remote / f".{leaf}.srp.part"
        journal = self.remote / f".{leaf}.srp.state"
        with source.open("rb") as handle:
            first_chunks = handle.read(3 * MIB)
        with ThrottledRelay(server.port) as relay:
            options = self.options(streams="1", port=relay.port)
            options[options.index("--window") + 1] = "1"
            process = subprocess.Popen(
                [str(self.binary), "send", str(source), HOST, "--name", leaf, *options],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            ready = False
            deadline = time.monotonic() + 15
            try:
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        stdout, stderr = process.communicate()
                        self.fail(f"Transfer ended before interruption: {process.returncode}\n{stdout}\n{stderr}")
                    if journal.exists() and partial.exists():
                        size = journal.stat().st_size
                        if size >= 24 + 3 * 40:
                            with partial.open("rb") as handle:
                                ready = handle.read(len(first_chunks)) == first_chunks
                            if ready:
                                break
                    time.sleep(0.025)
                self.assertTrue(ready, f"No verified partial progress before timeout.\n{server.logs()}")
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
        self.assertFalse((self.remote / leaf).exists(), "Interrupted file was published")
        self.assertTrue(partial.is_file())
        self.assertTrue(journal.is_file())
        return source, leaf, partial

    def resume_upload(self, source: Path, leaf: str) -> dict:
        deadline = time.monotonic() + 12
        while True:
            result = self.send(source, leaf, streams="2")
            if result.returncode == 0:
                return self.assert_ok(result)
            text = (result.stdout + result.stderr).lower()
            if not any(word in text for word in ("busy", "locked", "in progress", "active", "another transfer")) or time.monotonic() >= deadline:
                self.fail(result.diagnostic())
            time.sleep(0.1)

    def test_interrupted_upload_resumes_verified_shards(self) -> None:
        source, leaf, _ = self.interrupted_upload("resume")
        metrics = self.resume_upload(source, leaf)
        self.assert_same(source, self.remote / leaf)
        self.assertGreater(metrics.get("resumed_bytes", 0), 0, metrics)
        self.assertLess(metrics["resumed_bytes"], source.stat().st_size, metrics)

    def test_resume_repairs_corrupt_partial_and_changed_source(self) -> None:
        source, leaf, partial = self.interrupted_upload("repair")
        with partial.open("r+b") as handle:
            handle.seek(1024)
            handle.write(b"CORRUPTED DESTINATION" * 128)
        with source.open("r+b") as handle:
            handle.seek(MIB + 2048)
            handle.write(b"CHANGED SOURCE CONTENT" * 128)
        self.resume_upload(source, leaf)
        self.assert_same(source, self.remote / leaf)


if __name__ == "__main__":
    unittest.main(verbosity=2)
