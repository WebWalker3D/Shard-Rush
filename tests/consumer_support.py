# SPDX-License-Identifier: CPAL-1.0
"""Real native/KAIRO carrier helpers shared by tests and qualification scripts.

Only the KAIRO HTTP origin and optional TCP observation/fault relay are fixtures.
The verified sources, persistent Unix bridge, SDK, and inference code are real.
"""
import contextlib
import hashlib
import io
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "sdk/python"), str(ROOT / "examples")]
from shardrush_stream import GGUFIndex, StreamClient, SourceError
from stream_moe import make_fixture, infer, eager_reference, json_result
from peer_support import Server, ThrottledRelay, FaultRelay
from kairo_support import fixture, repack, serving


class ObservedPeer(ThrottledRelay):
    """Forward actual authenticated SRP/4 frames unchanged, optionally corrupt one.

    The relay is not a source and cannot produce an authenticated replacement.
    Recording DATA coordinates independently proves which tensor blocks arrived.
    """
    def __init__(self, upstream_port, corrupt_at=None):
        self.ranges = []
        self.corrupt_at = corrupt_at
        self.injected = threading.Event()
        super().__init__(upstream_port, bytes_per_second=1 << 30)

    def _pipe(self, source, destination):
        try:
            while not self.stopped.is_set():
                header = FaultRelay._read_exact(source, 32)
                magic, version, kind, flags, ident, offset, size = struct.unpack("!4sBBHQQQ", header)
                if version not in (1, 4) or magic != f"SRP{version}".encode() or size > 64*1024*1024+1024:
                    raise ValueError("unexpected carrier frame")
                payload = FaultRelay._read_exact(source, size)
                if version == 4 and kind == 55:
                    if size < 40:
                        raise ValueError("short authenticated DATA")
                    length = size - 40
                    with self.lock:
                        self.ranges.append((offset, length))
                    if (self.corrupt_at is not None and not self.injected.is_set()
                            and offset <= self.corrupt_at < offset+length):
                        body = bytearray(payload)
                        body[8+self.corrupt_at-offset] ^= 1
                        payload = bytes(body)
                        self.injected.set()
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


class Bridge:
    def __init__(self, binary, options, directory, name="bridge"):
        self.socket_directory = tempfile.TemporaryDirectory(prefix="srp4-bridge-")
        self.path = Path(self.socket_directory.name) / "stream.sock"
        self.log = (Path(directory) / (name+".log")).open("xb")
        self.process = subprocess.Popen([str(binary), "stream", "--socket", str(self.path), *options],
                                        stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 8
        try:
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    raise RuntimeError("bridge exited before binding")
                if self.path.exists():
                    break
                time.sleep(.01)
            else:
                raise RuntimeError("bridge did not bind")
        except BaseException:
            self.close()
            raise

    def wait_success(self):
        code = self.process.wait(timeout=5)
        if code:
            raise RuntimeError("bridge exited unsuccessfully: " + str(code))

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        self.log.close()
        self.socket_directory.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()


@contextlib.contextmanager
def peer_bridge(binary, directory, data, *, corrupt_at=None, once=False):
    directory = Path(directory)
    files = directory / "origin"
    files.mkdir(mode=0o700)
    (files / "model.gguf").write_bytes(data)
    token = directory / "token"
    token.write_text("test-only-consumer-qualification-token-" + "4"*32 + "\n")
    token.chmod(0o600)
    with Server(Path(binary), files, token, once=once, max_streams=1, window=1,
                extra=["--protocol", "4"]) as origin:
        with ObservedPeer(origin.port, corrupt_at) as relay:
            options = ["--source", "peer", "--host", "127.0.0.1", "--port", str(relay.port),
                       "--name", "model.gguf", "--plain", "--token-file", str(token),
                       "--chunk-size", "64KiB", "--timeout", "5"]
            with Bridge(binary, options, directory) as bridge:
                yield dict(bridge=bridge, ranges=lambda: list(relay.ranges), relay=relay, origin=origin)


def gguf_kairo_fixture(directory, data):
    fx = fixture(directory)
    fx["manifest"]["entries"] = [dict(path="model.gguf", kind="file", mode=0o644,
        mod_time_ns=1700000000000000000, size=0, offset=0, sha256="", target="")]
    fx["files"] = {"model.gguf": data}
    fx["manifest"].update(block_size=65536, pack_size=131072)
    repack(fx)
    return fx


def kairo_ranges(fx, requests):
    result = []
    for path, requested, _authorization, _encoding in list(requests):
        if requested is None:
            continue
        match = re.fullmatch(r"bytes=(\d+)-(\d+)", requested)
        if not match:
            raise AssertionError("unexpected request range")
        first, last = map(int, match.groups())
        matches = [p for p in fx["manifest"]["packs"] if path.split("?", 1)[0] == f"/packs/{p['sha256']}.pack"]
        if not matches:
            raise AssertionError("range requested an unknown pack")
        result.extend((pack["offset"]+first, last-first+1) for pack in matches)
    return result


@contextlib.contextmanager
def kairo_bridge(binary, directory, data, *, corrupt_at=None):
    directory = Path(directory)
    fx = gguf_kairo_fixture(directory, data)
    if corrupt_at is not None:
        for pack in fx["manifest"]["packs"]:
            if pack["offset"] <= corrupt_at < pack["offset"]+pack["size"]:
                key = f"/packs/{pack['sha256']}.pack"
                changed = bytearray(fx["objects"][key])
                changed[corrupt_at-pack["offset"]] ^= 1
                fx["objects"][key] = bytes(changed)
                break
    with serving(fx["objects"]) as (origin, base):
        options = ["--source", "kairo", "--base-url", base, "--manifest", str(fx["path"]),
                   "--manifest-sha256", fx["pin"], "--entry", "model.gguf", "--timeout", "5"]
        with Bridge(binary, options, directory) as bridge:
            yield dict(bridge=bridge, ranges=lambda: kairo_ranges(fx, origin.requests),
                       origin=origin, fixture=fx)


def overlaps(ranges, offset, length):
    return any(start < offset+length and start+size > offset for start, size in ranges)


def qualify_moe(binary, directory, carrier):
    import numpy as np
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    data = make_fixture()
    expected = eager_reference(io.BytesIO(data))
    begin = time.monotonic()
    manager = peer_bridge if carrier == "peer" else kairo_bridge
    with manager(binary, directory, data) as session:
        with StreamClient(session["bridge"].path) as client:
            first_started = time.monotonic()
            first = client.read_at(0, 32)
            first_verified = time.monotonic() - begin
            first_read_seconds = time.monotonic() - first_started
            if first != data[:32]:
                raise AssertionError("first verified model range differs")
            result = infer(client)
            result["first_verified_range_seconds"] = first_verified
            result["session_first_result_seconds"] = time.monotonic() - begin
            result["first_read_seconds"] = first_read_seconds
            np.testing.assert_array_equal(result["logits"], expected["logits"])
            result["eager_logits_identical"] = True
            result["source"] = client.info()
            ranges = session["ranges"]()
            untouched = [name for name, item in result["unselected_expert_tensors"].items()
                         if not overlaps(ranges, item["offset"], item["nbytes"])]
            if "expert.7.up.weight" not in untouched or "expert.7.down.weight" not in untouched:
                raise AssertionError("genuine unselected expert was already fetched")
            if result["coverage"]["verified_bytes"] >= len(data):
                raise AssertionError("early answer required complete model coverage")
            result["untouched_expert_tensors"] = untouched
            result["fetched_ranges_at_first_result"] = ranges
            result["carrier"] = carrier
            result["model_sha256"] = hashlib.sha256(data).hexdigest()
            complete_started = time.monotonic()
            client.complete()
            result["completion_seconds"] = time.monotonic() - begin
            result["completion_call_seconds"] = time.monotonic() - complete_started
            result["complete_stats"] = client.stats()
            if not result["complete_stats"]["complete"]:
                raise AssertionError("source completion was not recorded")
        session["bridge"].wait_success()
    return json_result(result)


def qualify_selected_corruption(binary, directory, carrier):
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    data = make_fixture()
    index = GGUFIndex(io.BytesIO(data))
    corrupt_at = index.tensors["expert.0.up.weight"].offset + 65536
    manager = peer_bridge if carrier == "peer" else kairo_bridge
    with manager(binary, directory, data, corrupt_at=corrupt_at) as session:
        with StreamClient(session["bridge"].path) as client:
            try:
                infer(client)
            except SourceError:
                pass
            else:
                raise AssertionError("selected expert corruption produced an answer")
        code = session["bridge"].process.wait(timeout=5)
        if code == 0:
            raise AssertionError("corrupted source did not fail the bridge")
        if carrier == "peer" and not session["relay"].injected.is_set():
            raise AssertionError("native corruption was not injected")
    return dict(carrier=carrier, selected_expert_corruption_rejected=True,
                answer_produced=False, corrupted_offset=corrupt_at)
