# SPDX-License-Identifier: CPAL-1.0
"""Independent SRP/4 interoperability and progressive verification tests."""
from pathlib import Path
import json
import os
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from peer_support import DEFAULT_BINARY, HOST, Server, create_credentials, digest_file, run_cli, write_fixture
from srp4_support import (OPEN, OFFER, DEMAND, DESCRIPTOR, DECISION, DATA, SEAL_REQUEST, SEAL,
                         RECEIPT, RECEIPT_ACK, CLOSE, CLOSE_ACK, FixtureServer, FrameRelay,
                         NativePeer, chunk_digest, fixture_offer, frame_tag, mac, manifest_file,
                         raw_frame, seal)

CHUNK = 256 * 1024
ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "build" / "test_srp4_source"
GUARD = ROOT / "build" / "srp4_io_guard.so"


class SourceDriver:
    def __init__(self, arguments):
        self.process = subprocess.Popen([str(DRIVER), *map(str, arguments)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, bufsize=1)
        self.info = self.result()

    def result(self):
        line = self.process.stdout.readline()
        if not line:
            self.process.wait(timeout=3)
            error = self.process.stderr.read()
            raise RuntimeError(error)
        return json.loads(line)

    def request(self, operation):
        self.process.stdin.write(operation + "\n")
        self.process.stdin.flush()
        return self.result()

    def close(self):
        if self.process.poll() is None:
            try:
                self.process.stdin.write("quit\n")
                self.process.stdin.flush()
                self.process.wait(timeout=3)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                self.process.kill()
                self.process.wait(timeout=3)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class SRP4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["make", "-s", "build/test_srp4_source", "build/srp4_io_guard.so"],
                       cwd=ROOT, check=True, timeout=60)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.remote = self.root / "remote"
        self.remote.mkdir()
        self.binary = DEFAULT_BINARY
        self.cert, self.key, self.token, self.pin = create_credentials(self.binary, self.root)

    def server(self, *, plain=False, **kwargs):
        kwargs.setdefault("max_streams", 1)
        kwargs.setdefault("window", 1)
        result = Server(self.binary, self.remote, self.token,
                        None if plain else self.cert, None if plain else self.key,
                        **kwargs)
        self.addCleanup(result.close)
        return result

    def options(self, port, *, plain=False):
        return ["--port", str(port), "--token-file", str(self.token),
                *( ["--plain"] if plain else ["--pin", self.pin] ),
                "--protocol", "4", "--streams", "1", "--max-streams", "1",
                "--window", "1", "--compression", "off", "--chunk-size", str(CHUNK),
                "--json", "--quiet", "--timeout", "5"]

    def reader_options(self, port, *, name="object", plain=False, block=CHUNK, cache=None):
        return ["--host", HOST, "--name", name, "--port", str(port), "--token-file", str(self.token),
                *( ["--plain"] if plain else ["--pin", self.pin] ), "--timeout", "10",
                "--chunk-size", str(block), *( ["--cache", str(cache)] if cache else [] )]

    def assert_result(self, result, source, destination):
        self.assertEqual(result.returncode, 0, result.diagnostic())
        metrics = result.metrics
        self.assertEqual(metrics["protocol"], 4)
        self.assertEqual(metrics["manifest_kind"], "merkle-v4")
        self.assertEqual(metrics["manifest_sha256"], manifest_file(source, CHUNK))
        self.assertEqual(metrics["verified_bytes"], source.stat().st_size)
        self.assertEqual(metrics["streams"], 1)
        self.assertEqual(metrics["window"], 1)
        self.assertEqual(metrics["retry_shards"], 0)
        self.assertTrue(metrics["complete"])
        self.assertTrue(metrics["published"])
        self.assertEqual(digest_file(source), digest_file(destination))
        return metrics

    def test_tls_push_pull(self):
        server = self.server()
        source = self.root / "source"
        for size in (0, 1, 3*CHUNK+17, 17*CHUNK+1):
            with self.subTest(size=size):
                write_fixture(source, size, seed=size)
                name = f"object-{size}"
                push = run_cli(self.binary, ["send", str(source), HOST, "--name", name,
                                             *self.options(server.port)])
                self.assert_result(push, source, self.remote / name)
                output = self.root / f"pulled-{size}"
                pull = run_cli(self.binary, ["receive", HOST, name, "--output", str(output),
                                             *self.options(server.port)])
                self.assert_result(pull, source, output)

    def test_plain_frames_are_authenticated_push_pull(self):
        server = self.server(plain=True)
        source = self.root / "source"
        write_fixture(source, 3*CHUNK+19)
        push = run_cli(self.binary, ["send", str(source), HOST, "--name", "object",
                                    *self.options(server.port, plain=True)])
        self.assert_result(push, source, self.remote / "object")
        output = self.root / "output"
        pull = run_cli(self.binary, ["receive", HOST, "object", "--output", str(output),
                                    *self.options(server.port, plain=True)])
        self.assert_result(pull, source, output)

    def test_auto_server_caps_do_not_claim_native_parallelism(self):
        server = self.server(max_streams=8, window=8)
        source = self.root / "source"
        write_fixture(source, CHUNK+1)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "object",
                                       *self.options(server.port)])
        self.assert_result(result, source, self.remote / "object")

    def test_explicit_old_server_rejection_without_downgrade(self):
        server = self.server(extra=["--protocol", "2"])
        source = self.root / "source"
        write_fixture(source, CHUNK+1)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "object",
                                       *self.options(server.port)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("disabled", result.stderr)
        self.assertFalse((self.remote / "object").exists())
        options = self.options(server.port)
        options[options.index("--protocol")+1] = "2"
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "legacy", *options])
        self.assertEqual(result.returncode, 0, result.diagnostic())
        self.assertEqual(result.metrics["protocol"], 2)

    def test_old_wire_server_error_does_not_trigger_fallback(self):
        opens = []

        def old_server(sock, opening, token):
            opens.append(opening)
            sock.sendall(raw_frame(4, b"expected OPEN or LANE after authentication", version=1))

        with FixtureServer(self.token.read_bytes().strip(), old_server) as fixture:
            result = run_cli(self.binary, ["receive", HOST, "object", "--output", str(self.root / "out"),
                                           *self.options(fixture.port, plain=True)])
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(len(opens), 1)
        self.assertFalse((self.root / "out").exists())

    def test_partial_last_chunk_before_unrelated_prefix_can_be_read(self):
        source = self.remote / "object"
        write_fixture(source, 8*CHUNK+17)
        with mock.patch.dict(os.environ, {"LD_PRELOAD": str(GUARD), "SRP4_TEST_GUARD_PATH": str(source),
                                          "SRP4_TEST_MIN_OFFSET": str(8*CHUNK)}):
            server = self.server()
        with SourceDriver(self.reader_options(server.port)) as reader:
            self.assertEqual(reader.info["size"], source.stat().st_size)
            self.assertEqual(reader.info["trust"], "origin-authorized-generation")
            self.assertEqual(reader.request("stats")["requests"], 0)
            result = reader.request(f"read {8*CHUNK+4} 13")
            self.assertEqual(bytes.fromhex(result["data"]), source.read_bytes()[-13:])
            self.assertEqual(result["requests"], 1)
            self.assertEqual(result["fetched_bytes"], 17)
            self.assertEqual(result["verified_bytes"], 17)
            again = reader.request(f"read {8*CHUNK+4} 13")
            self.assertEqual(result, again)
            # Prove the barrier is active: completion cannot read the prefix.
            with self.assertRaisesRegex(RuntimeError, "Input/output|read"):
                reader.request("complete")
        self.assertEqual(sorted(path.name for path in self.remote.iterdir()), ["object"])

    def test_reader_maximum_block_frame_and_complete_without_publication(self):
        block = 64*1024*1024
        source = self.remote / "object"
        with source.open("wb") as stream:
            stream.truncate(block+1)
            stream.seek(block)
            stream.write(b"Z")
        server = self.server()
        with SourceDriver(self.reader_options(server.port, block=block)) as reader:
            self.assertEqual(reader.request(f"read {block} 1")["data"], "5a")
            self.assertEqual(reader.request("read 0 1")["data"], "00")
            stats = reader.request("complete")
            self.assertEqual(stats["verified_bytes"], block+1)
            self.assertEqual(stats["fetched_bytes"], block+1)
            self.assertEqual(stats["requests"], 2)
            self.assertEqual(reader.request("complete"), stats)
        self.assertEqual(sorted(path.name for path in self.remote.iterdir()), ["object"])

    def test_reader_bounds_and_irrelevant_options(self):
        source = self.remote / "object"
        source.write_bytes(b"abc")
        server = self.server()
        with SourceDriver(self.reader_options(server.port)) as reader:
            self.assertEqual(reader.request("read 3 0")["data"], "")
            self.assertEqual(reader.request("stats")["requests"], 0)
        for offset, length, message in ((3, 1, "bounds"), (2**64-1, 2, "bounds"), (0, 8*1024*1024+1, "8 MiB")):
            with self.subTest(offset=offset, length=length), SourceDriver(self.reader_options(server.port)) as reader:
                with self.assertRaisesRegex(RuntimeError, message):
                    reader.request(f"read {offset} {length}")
        result = subprocess.run([str(DRIVER), *self.reader_options(server.port), "--streams", "1"],
                                capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsupported peer source option", result.stderr)

    def test_independent_descriptor_generation_and_seal_vectors(self):
        source = self.remote / "object"
        write_fixture(source, 3*CHUNK+19)
        server = self.server(plain=True)
        token = self.token.read_bytes().strip()
        peer = NativePeer(server.port, token, "object", CHUNK)
        self.addCleanup(peer.close)
        st = source.stat()
        generation = mac(token, b"SRP/4 generation\0" + struct.pack(">QQQQQQQQ", st.st_dev, st.st_ino,
            st.st_size, st.st_mtime_ns//10**9, st.st_mtime_ns%10**9, st.st_ctime_ns//10**9,
            st.st_ctime_ns%10**9, CHUNK))
        self.assertEqual(peer.generation, generation)
        digests = {}
        for index in (3, 1, 0, 2):
            data, digest = peer.chunk(index)
            self.assertEqual(data, source.read_bytes()[index*CHUNK:(index+1)*CHUNK])
            digests[index] = digest
        # Repeated descriptors remain byte-for-byte identical.
        self.assertEqual(peer.descriptor(3), digests[3])
        peer.wire.send(DECISION, b"\0", 3, 3*CHUNK)
        peer.wire.send(SEAL_REQUEST)
        kind, index, offset, body = peer.wire.receive()
        self.assertEqual((kind, index, offset), (SEAL, 0, 0))
        self.assertEqual(body, generation + struct.pack(">QQQ", st.st_size, CHUNK, 4) +
                         seal(st.st_size, CHUNK, [digests[i] for i in range(4)]))
        peer.wire.send(CLOSE)
        self.assertEqual(peer.wire.receive(), (CLOSE_ACK, 0, 0, b""))

    def test_seal_cannot_precede_complete_catalog(self):
        (self.remote / "object").write_bytes(b"abc")
        server = self.server(plain=True)
        peer = NativePeer(server.port, self.token.read_bytes().strip(), "object", CHUNK)
        self.addCleanup(peer.close)
        peer.wire.send(SEAL_REQUEST)
        with self.assertRaisesRegex(RuntimeError, "before the complete catalog"):
            peer.wire.receive()

    def test_source_change_during_reader_and_after_descriptor(self):
        source = self.remote / "object"
        write_fixture(source, 2*CHUNK+19)
        server = self.server(plain=True)
        with SourceDriver(self.reader_options(server.port, plain=True)) as reader:
            reader.request("read 0 1")
            with source.open("r+b") as stream:
                stream.seek(CHUNK)
                stream.write(b"changed")
            with self.assertRaisesRegex(RuntimeError, "source changed"):
                reader.request(f"read {CHUNK} 1")
        peer = NativePeer(server.port, self.token.read_bytes().strip(), "object", CHUNK)
        self.addCleanup(peer.close)
        peer.descriptor(0)
        with source.open("r+b") as stream:
            stream.write(b"also changed")
        peer.wire.send(DECISION, b"\1", 0, 0)
        with self.assertRaisesRegex(RuntimeError, "source changed"):
            peer.wire.receive()

    def test_plain_open_filename_tamper_is_rejected(self):
        (self.remote / "object").write_bytes(b"approved")
        (self.remote / "tampER").write_bytes(b"other")
        server = self.server(plain=True)

        def tamper(relay, version, kind, index, payload):
            if kind == OPEN and not relay.injected.is_set():
                relay.injected.set()
                # Same-length name substitution leaves framing intact.
                return payload[:5] + b"tampER" + payload[11:]
            return payload

        with FrameRelay(server.port, tamper) as relay:
            result = run_cli(self.binary, ["receive", HOST, "object", "--output", str(self.root / "out"),
                                           *self.options(relay.port, plain=True)])
            self.assertTrue(relay.injected.is_set())
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("OPEN authentication", result.stderr)
        self.assertFalse((self.root / "out").exists())

    def test_plain_descriptor_tamper_is_fatal_in_both_directions(self):
        source = self.root / "source"
        write_fixture(source, 2*CHUNK+19)
        (self.remote / "object").write_bytes(source.read_bytes())
        server = self.server(plain=True)

        def tamper(relay, version, kind, index, payload):
            if kind == DESCRIPTOR and not relay.injected.is_set():
                relay.injected.set()
                return payload[:88] + bytes([payload[88] ^ 1]) + payload[89:]
            return payload

        for sending in (True, False):
            with self.subTest(sending=sending), FrameRelay(server.port, tamper) as relay:
                destination = self.remote / "bad" if sending else self.root / "out"
                args = (["send", str(source), HOST, "--name", destination.name] if sending else
                        ["receive", HOST, "object", "--output", str(destination)])
                result = run_cli(self.binary, [*args, *self.options(relay.port, plain=True)])
                self.assertTrue(relay.injected.is_set())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("authentication", result.stderr)
                self.assertFalse(destination.exists())

    def malicious_origin(self, size, block, *, bad_data=False, short_data=False, bad_seal=False, rewrite=False, replay=False):
        demanded = []

        def handler(sock, opening, token):
            wire, _ = fixture_offer(sock, opening, token, size, block)
            digests = {}
            while True:
                kind, index, offset, body = wire.receive()
                if kind == DEMAND:
                    length = min(block, size-offset)
                    data = bytes([65+index%26]) * length
                    digest = chunk_digest(data)
                    if rewrite and index in demanded:
                        digest = bytes([digest[0] ^ 1]) + digest[1:]
                    demanded.append(index)
                    descriptor = b"G"*32 + struct.pack(">QQQQQQ", size, block, (size+block-1)//block,
                                                       index, offset, length) + digest
                    packet = wire.encode(DESCRIPTOR, descriptor, index, offset)
                    sock.sendall(packet)
                    kind, ident, off, decision = wire.receive()
                    self.assertEqual((kind, ident, off), (DECISION, index, offset))
                    digests[index] = digest
                    if decision == b"\1":
                        if replay:
                            sock.sendall(packet)
                            return
                        if bad_data:
                            data = bytes([data[0] ^ 1]) + data[1:]
                        if short_data:
                            data = data[:-1]
                        wire.send(DATA, data, index, offset)
                        if bad_data or short_data:
                            return
                    del data
                elif kind == SEAL_REQUEST:
                    root = seal(size, block, [digests[i] for i in range(len(digests))])
                    if bad_seal:
                        root = bytes([root[0] ^ 1]) + root[1:]
                    wire.send(SEAL, b"G"*32 + struct.pack(">QQQ", size, block, (size+block-1)//block) + root)
                    if bad_seal:
                        return
                elif kind == RECEIPT:
                    wire.send(RECEIPT_ACK)
                    return
                elif kind == CLOSE:
                    wire.send(CLOSE_ACK)
                    return
                else:
                    raise AssertionError(f"unexpected fixture request {kind}")

        return FixtureServer(self.token.read_bytes().strip(), handler), demanded

    def test_authenticated_wrong_data_and_wrong_final_seal_are_fatal(self):
        for option, message in (("bad_data", "chunk digest"), ("short_data", "chunk digest"),
                                ("bad_seal", "Merkle seal"), ("replay", "sequence")):
            with self.subTest(option=option):
                fixture, demanded = self.malicious_origin(17, CHUNK, **{option: True})
                with fixture:
                    destination = self.root / option
                    result = run_cli(self.binary, ["receive", HOST, "object", "--output", str(destination),
                                                   *self.options(fixture.port, plain=True)])
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
                    self.assertFalse(destination.exists())
                    self.assertEqual(demanded, [0])

    def test_oversized_raw_error_during_data_is_rejected_before_payload(self):
        block = 4096
        for send_body in (True, False):
            with self.subTest(send_body=send_body):
                def oversized_error(sock, opening, token):
                    wire, _ = fixture_offer(sock, opening, token, block, block)
                    self.assertEqual(wire.receive(), (DEMAND, 0, 0, b""))
                    descriptor = b"G"*32 + struct.pack(">QQQQQQ", block, block, 1, 0, 0, block)
                    wire.send(DESCRIPTOR, descriptor + chunk_digest(b"A"*block))
                    self.assertEqual(wire.receive(), (DECISION, 0, 0, b"\1"))
                    packet = raw_frame(4, b"X"*4100)
                    sock.sendall(packet if send_body else packet[:32])

                with FixtureServer(self.token.read_bytes().strip(), oversized_error) as fixture:
                    result = subprocess.run([str(DRIVER), *self.reader_options(fixture.port, plain=True, block=block)],
                                            input="read 0 1\n", capture_output=True, text=True, timeout=5)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertLess(len(result.stderr), 256)
                    self.assertIn("SRP/4 fatal error exceeds 4096 bytes", result.stderr)
                    self.assertEqual(len(result.stdout.splitlines()), 1)  # Info only; no unverified read.

    def test_reader_trickle_close_has_absolute_deadline(self):
        def trickle_close(sock, opening, token):
            wire, _ = fixture_offer(sock, opening, token, 0, CHUNK)
            self.assertEqual(wire.receive(), (CLOSE, 0, 0, b""))
            packet = wire.encode(CLOSE_ACK)
            sock.sendall(packet[:32])
            for byte in packet[32:]:
                sock.sendall(bytes([byte]))
                time.sleep(0.075)

        with FixtureServer(self.token.read_bytes().strip(), trickle_close) as fixture:
            with SourceDriver(self.reader_options(fixture.port, plain=True)) as reader:
                started = time.monotonic()
                reader.process.stdin.write("quit\n")
                reader.process.stdin.flush()
                self.assertEqual(reader.process.wait(timeout=6), 0)
                self.assertLess(time.monotonic()-started, 2.0)

    def test_authenticated_descriptor_rewrite_after_bounded_cache_eviction(self):
        block = 32*1024*1024
        fixture, demanded = self.malicious_origin(5*block, block, rewrite=True)
        with fixture, SourceDriver(self.reader_options(fixture.port, plain=True, block=block)) as reader:
            for index in range(5):
                self.assertEqual(reader.request(f"read {index*block} 1")["data"], bytes([65+index]).hex())
            with self.assertRaisesRegex(RuntimeError, "descriptor rewritten"):
                reader.request("read 0 1")
        self.assertEqual(demanded, [0, 1, 2, 3, 4, 0])

    def test_offer_replay_cannot_cross_fresh_sessions(self):
        saved = []

        def first(sock, opening, token):
            wire, packet = fixture_offer(sock, opening, token, 17, CHUNK)
            saved.append(packet)
            self.assertEqual(wire.receive(), (CLOSE, 0, 0, b""))
            wire.send(CLOSE_ACK)

        with FixtureServer(self.token.read_bytes().strip(), first) as fixture:
            with SourceDriver(self.reader_options(fixture.port, plain=True)):
                pass

        def replay(sock, opening, token):
            sock.sendall(saved[0])

        with FixtureServer(self.token.read_bytes().strip(), replay) as fixture:
            result = subprocess.run([str(DRIVER), *self.reader_options(fixture.port, plain=True)],
                                    capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn("authentication", result.stderr)

    def interrupt_upload(self, server, source, name):
        def stop(relay, version, kind, index, payload):
            if kind == DATA and index == 2:
                relay.injected.set()
                return None
            return payload

        with FrameRelay(server.port, stop) as relay:
            result = run_cli(self.binary, ["send", str(source), HOST, "--name", name,
                                           *self.options(relay.port, plain=True)])
            self.assertTrue(relay.injected.is_set())
            self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.remote / name).exists())
        state = (self.remote / f".{name}.srp4.state").read_bytes()
        self.assertEqual(state[:8], b"SRP4ST01")
        self.assertEqual((state[64], state[97]), (1, 1))

    def test_offer_catalog_resource_limit_before_allocation(self):
        def oversized(sock, opening, token):
            fixture_offer(sock, opening, token, (1048576+1)*CHUNK, CHUNK)

        with FixtureServer(self.token.read_bytes().strip(), oversized) as fixture:
            result = subprocess.run([str(DRIVER), *self.reader_options(fixture.port, plain=True)],
                                    capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn("catalog exceeds", result.stderr)

    def test_resume_corruption_rehash_and_fresh_descriptor_validation(self):
        source = self.root / "source"
        write_fixture(source, 5*CHUNK+19)
        server = self.server(plain=True)
        self.interrupt_upload(server, source, "resumed")
        part = self.remote / ".resumed.srp4.part"
        with part.open("r+b") as stream:
            stream.seek(19)
            stream.write(b"corrupt")
        with FrameRelay(server.port, lambda relay, version, kind, index, payload: payload) as relay:
            result = run_cli(self.binary, ["send", str(source), HOST, "--name", "resumed",
                                           *self.options(relay.port, plain=True)])
            metrics = self.assert_result(result, source, self.remote / "resumed")
            self.assertEqual(metrics["reused_bytes"], CHUNK)
            self.assertEqual(metrics["fetched_bytes"], source.stat().st_size-CHUNK)
            self.assertEqual([index for version, kind, index, offset in relay.observed if kind == DESCRIPTOR],
                             list(range(6)))
            self.assertNotIn(1, [index for version, kind, index, offset in relay.observed if kind == DATA])
        self.assertFalse(part.exists())
        self.assertFalse((self.remote / ".resumed.srp4.state").exists())

    def test_resume_source_generation_change_preserves_partial(self):
        source = self.root / "source"
        write_fixture(source, 4*CHUNK+19)
        server = self.server(plain=True)
        self.interrupt_upload(server, source, "changed")
        with source.open("r+b") as stream:
            stream.write(b"new generation")
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "changed",
                                       *self.options(server.port, plain=True)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("saved generation", result.stderr)
        self.assertFalse((self.remote / "changed").exists())
        self.assertTrue((self.remote / ".changed.srp4.part").exists())

    def test_reader_disk_cache_revalidates_matching_and_corrupted_bytes(self):
        source = self.remote / "object"
        write_fixture(source, 2*CHUNK+19)
        server = self.server(plain=True)
        cache = self.root / "cache"
        options = self.reader_options(server.port, plain=True, cache=cache)
        with SourceDriver(options) as reader:
            original_identity = reader.info["identity"]
            self.assertEqual(reader.request(f"read {CHUNK} 1")["fetched_bytes"], CHUNK)
        with SourceDriver(options) as reader:
            self.assertEqual(reader.info["identity"], original_identity)
            result = reader.request(f"read {CHUNK} 1")
            self.assertEqual(result["fetched_bytes"], 0)
            self.assertEqual(result["reused_bytes"], CHUNK)
            self.assertEqual(result["requests"], 1)
        cached = next(cache.glob("*.block"))
        with cached.open("r+b") as stream:
            stream.write(b"corrupt cache")
        with SourceDriver(options) as reader:
            result = reader.request(f"read {CHUNK} 1")
            self.assertEqual(result["fetched_bytes"], CHUNK)
            self.assertEqual(result["reused_bytes"], 0)
            self.assertEqual(bytes.fromhex(result["data"]), source.read_bytes()[CHUNK:CHUNK+1])

    def test_cache_cannot_release_bytes_before_descriptor_authentication(self):
        source = self.remote / "object"
        write_fixture(source, CHUNK)
        server = self.server(plain=True)
        cache = self.root / "cache"
        with SourceDriver(self.reader_options(server.port, plain=True, cache=cache)) as reader:
            reader.request("read 0 1")

        def tamper(relay, version, kind, index, payload):
            if kind == DESCRIPTOR:
                relay.injected.set()
                return payload[:-1] + bytes([payload[-1] ^ 1])
            return payload

        with FrameRelay(server.port, tamper) as relay:
            with SourceDriver(self.reader_options(relay.port, plain=True, cache=cache)) as reader:
                with self.assertRaisesRegex(RuntimeError, "authentication"):
                    reader.request("read 0 1")
            self.assertTrue(relay.injected.is_set())
            self.assertFalse(any(kind == DECISION for version, kind, index, offset in relay.observed))

    def test_no_overwrite_and_atomic_publication_race(self):
        source = self.root / "source"
        write_fixture(source, CHUNK+19)
        server = self.server(plain=True)
        occupied = self.remote / "occupied"
        occupied.write_bytes(b"keep")
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", occupied.name,
                                       *self.options(server.port, plain=True)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(occupied.read_bytes(), b"keep")

        def race(relay, version, kind, index, payload):
            if kind == SEAL and not relay.injected.is_set():
                relay.injected.set()
                (self.remote / "race").write_bytes(b"competitor")
            return payload

        with FrameRelay(server.port, race) as relay:
            result = run_cli(self.binary, ["send", str(source), HOST, "--name", "race",
                                           *self.options(relay.port, plain=True)])
            self.assertTrue(relay.injected.is_set())
            self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.remote / "race").read_bytes(), b"competitor")
        output = self.root / "occupied"
        output.write_bytes(b"keep local")
        result = run_cli(self.binary, ["receive", HOST, "occupied", "--output", str(output),
                                       *self.options(server.port, plain=True)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(output.read_bytes(), b"keep local")

    def test_post_publication_durability_failure_is_distinct(self):
        source = self.root / "source"
        source.write_bytes(b"durable data")
        with mock.patch.dict(os.environ, {"LD_PRELOAD": str(GUARD), "SRP4_TEST_GUARD_PATH": str(self.remote),
                                          "SRP4_TEST_FAIL_FSYNC": "1"}):
            server = self.server(plain=True, once=True)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "published",
                                       *self.options(server.port, plain=True)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("destination published", result.stderr)
        self.assertIn("durability failed", result.stderr)
        self.assertEqual((self.remote / "published").read_bytes(), source.read_bytes())
        self.assertEqual(server.process.wait(timeout=5), 1)

    def test_one_shot_success_failure_and_partial_reader_close(self):
        source = self.root / "source"
        source.write_bytes(b"one-shot")
        server = self.server(once=True)
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "object", *self.options(server.port)])
        self.assert_result(result, source, self.remote / "object")
        self.assertEqual(server.process.wait(timeout=5), 0)
        rejected = self.server(once=True, extra=["--protocol", "2"])
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "rejected", *self.options(rejected.port)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(rejected.process.wait(timeout=5), 1)
        partial = self.server(once=True)
        with SourceDriver(self.reader_options(partial.port)) as reader:
            self.assertEqual(reader.request("read 0 1")["data"], "6f")
        self.assertEqual(partial.process.wait(timeout=5), 0)

    def test_truthful_option_validation_and_server_raw_chunk_cap(self):
        source = self.root / "source"
        source.write_bytes(b"abc")
        for key, value in (("streams", "2"), ("streams", "auto"), ("max-streams", "2"), ("window", "2"),
                           ("compression", "on"), ("compression", "auto"), ("transport", "auto"), ("basis", str(source))):
            with self.subTest(key=key, value=value):
                options = self.options(1, plain=True)
                if "--"+key in options:
                    options[options.index("--"+key)+1] = value
                else:
                    options += ["--"+key, value]
                result = run_cli(self.binary, ["send", str(source), HOST, "--name", "object", *options])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("SRP/4", result.stderr)
                self.assertNotIn("connect", result.stderr)
        server = self.server(extra=["--protocol", "4", "--chunk-size", "8KiB"])
        result = run_cli(self.binary, ["send", str(source), HOST, "--name", "object", *self.options(server.port)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exceeds server limit", result.stderr)


if __name__ == "__main__":
    unittest.main()
