# SPDX-License-Identifier: CPAL-1.0
"""Bridge scheduling tests use an explicit independently verifying TEST source.

Actual peer/KAIRO and pretrained inference are separate integration tests.
"""
import array
import fcntl
import io
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from shardrush_stream import StreamClient, StreamError, SourceError


def expected(offset, length):
    return bytes(((x * 17 + 3) % 251) for x in range(offset, offset + length))


class StreamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["make", "build/test_stream_source"], cwd=ROOT, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "bridge.sock"
        self.log = Path(self.tmp.name) / "source.log"
        self.proc = None

    def finish_process(self):
        proc, self.proc = self.proc, None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate(timeout=3)
            finally:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()

    def tearDown(self):
        try:
            self.finish_process()
        finally:
            self.tmp.cleanup()

    def start(self, delay=0, bad=-1, path=None, blocks=12):
        self.finish_process()
        path = path or self.path
        self.proc = subprocess.Popen([str(ROOT / "build/test_stream_source"),
                                      str(path), str(self.log), str(delay), str(bad), str(blocks)],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        limit = time.monotonic() + 4
        while time.monotonic() < limit:
            if self.proc.poll() is not None:
                self.fail(self.proc.communicate()[1].decode())
            if path.exists():
                return StreamClient(path)
            time.sleep(.01)
        self.fail("bridge did not bind")

    def test_verified_partial_reads_stats_identity_and_file_wrapper(self):
        with self.start() as client:
            info = client.info()
            self.assertEqual(info["size"], 12 * 65536)
            self.assertEqual(info["identity"], "independent-test-source-v1")
            self.assertEqual(client.read_at(65530, 19), expected(65530, 19))
            self.assertEqual(client.read_at(info["size"], 0), b"")
            with client.open() as reader:
                self.assertTrue(reader.readable())
                self.assertFalse(reader.writable())
                self.assertEqual(reader.seek(-9, 2), info["size"] - 9)
                self.assertEqual(reader.read(30), expected(info["size"] - 9, 9))
                self.assertEqual(reader.read(1), b"")
                self.assertEqual(reader.tell(), info["size"])
                with self.assertRaises(io.UnsupportedOperation):
                    reader.write(b"x")
            self.assertEqual(client.info(), info)
            stats = client.stats()
            self.assertEqual(stats["verified_bytes"], 3 * 65536)
            self.assertFalse(stats["complete"])
            client.complete()
            self.assertTrue(client.stats()["complete"])
        self.proc.wait(timeout=2)
        self.assertFalse(self.path.exists())

    def test_out_of_bounds_and_invalid_integer_fail_before_read(self):
        with self.start() as client:
            for offset, length in [(12*65536, 1), (-1, 1), (0, -1), (2**64, 1), (True, 1)]:
                with self.subTest(offset=offset, length=length):
                    with self.assertRaises((ValueError, StreamError)):
                        client.read_at(offset, length)
            self.assertEqual(client.stats()["requests"], 0)

    def test_selected_corruption_returns_no_requested_bytes(self):
        client = self.start(bad=3)
        with self.assertRaises(SourceError):
            client.read_at(3 * 65536 - 8, 16)
        client.close()
        self.proc.wait(timeout=2)
        self.assertNotEqual(self.proc.returncode, 0)

    def test_priority_demand_runs_before_next_prefetch_unit(self):
        with self.start(delay=180) as client:
            self.assertGreater(client.prefetch(0, 8 * 65536), 0)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if self.log.exists() and "start 0" in self.log.read_text():
                    break
                time.sleep(.005)
            self.assertEqual(client.read_at(10 * 65536 + 1, 9), expected(10 * 65536 + 1, 9))
            starts = [int(line.split()[1]) for line in self.log.read_text().splitlines()
                      if line.startswith("start ")]
            self.assertEqual(starts[:2], [0, 10], starts)

    def test_duplicate_prefetch_is_coalesced(self):
        with self.start(delay=50) as client:
            first = client.prefetch(0, 8 * 65536)
            second = client.prefetch(0, 8 * 65536)
            self.assertGreater(first, 0)
            self.assertLessEqual(second, 1)  # completed first probe may be requested again
            deadline = time.monotonic() + 4
            while client.stats()["prefetch_pending"] and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertEqual(client.stats()["verified_bytes"], 8 * 65536)

    def test_disconnect_and_signal_cancel_slow_source(self):
        for by_signal in (False, True):
            with self.subTest(by_signal=by_signal):
                client = self.start(delay=5000)
                client.prefetch(0, 65536)
                time.sleep(.05)
                started = time.monotonic()
                if by_signal:
                    self.proc.send_signal(signal.SIGTERM)
                else:
                    client._socket.close()  # abrupt client death, no protocol CLOSE
                self.proc.wait(timeout=2)
                self.assertLess(time.monotonic() - started, 1.5)
                self.assertFalse(self.path.exists())
                client.close()

    def test_second_active_client_is_rejected(self):
        with self.start() as first:
            with self.assertRaises((StreamError, OSError)):
                StreamClient(self.path, timeout=1)
            self.assertEqual(first.read_at(0, 2), expected(0, 2))

    def test_close_cancels_an_active_read_with_bounded_shutdown(self):
        client = self.start(delay=5000)
        client._socket.sendall(struct.pack("!4sHBBQQQII", b"SRB1", 1, 2, 0, 1, 0, 1, 0, 0))
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not self.log.exists():
            time.sleep(.005)
        self.assertTrue(self.log.exists())
        begin = time.monotonic()
        client._socket.sendall(struct.pack("!4sHBBQQQII", b"SRB1", 1, 6, 0, 2, 0, 0, 0, 0))
        reply = struct.unpack("!4sHBBQQQII", client._receive_exact(40))
        self.assertEqual(reply[2:5], (6, 0, 2))
        self.proc.wait(timeout=2)
        self.assertLess(time.monotonic() - begin, 1.5)
        client.close()

    def test_close_bounds_backpressured_response_despite_continued_progress(self):
        client = self.start(blocks=128)
        self.addCleanup(client.close)
        payload_size = 8 * 1024 * 1024
        client._socket.sendall(struct.pack("!4sHBBQQQII", b"SRB1", 1, 2, 0, 1,
                                           0, payload_size, 0, 0))
        reply = struct.unpack("!4sHBBQQQII", client._receive_exact(40))
        self.assertEqual(reply[2:5], (2, 0, 1))
        self.assertEqual(reply[7], payload_size)
        # The response exists and has filled the socket before CLOSE arrives.
        # Observe the actual Linux receive queue instead of assuming its capacity.
        queued = array.array("i", [0])
        time.sleep(.1)
        fcntl.ioctl(client._socket.fileno(), termios.FIONREAD, queued, True)
        initially_queued = queued[0]
        self.assertGreater(initially_queued, 0)
        self.assertLess(initially_queued, payload_size)
        time.sleep(.05)
        fcntl.ioctl(client._socket.fileno(), termios.FIONREAD, queued, True)
        self.assertEqual(queued[0], initially_queued, "response was not yet backpressured")

        begin = time.monotonic()
        client._socket.sendall(struct.pack("!4sHBBQQQII", b"SRB1", 1, 6, 0, 2, 0, 0, 0, 0))
        client._socket.settimeout(.1)
        drained = 0
        while self.proc.poll() is None and time.monotonic() - begin < 3:
            try:
                piece = client._socket.recv(65536)
            except socket.timeout:
                piece = b""
            drained += len(piece)
            time.sleep(.05)
        elapsed = time.monotonic() - begin
        # More bytes than were queued require fresh successful server writes.
        # At this drain rate the 8 MiB response remains incomplete at the bound.
        self.assertGreater(drained, initially_queued + 65536)
        self.assertLess(drained, payload_size)
        self.assertIsNotNone(self.proc.poll(), "close deadline was extended by write progress")
        self.assertEqual(self.proc.returncode, 0)
        self.assertLess(elapsed, 3, "two-second absolute bound plus scheduling allowance exceeded")
        self.assertFalse(self.path.exists())

    def test_pending_prefetch_capacity_rejects_whole_request(self):
        client = self.start(delay=50)
        # Distinct starts cause distinct probes; all demands arrive before work.
        client._socket.sendall(b"".join(struct.pack("!4sHBBQQQII", b"SRB1", 1, 3, 0,
                                                  ident, ident, 10*65536, 0, 0)
                                          for ident in range(1, 25)))
        statuses = []
        for ident in range(1, 25):
            reply = struct.unpack("!4sHBBQQQII", client._receive_exact(40))
            self.assertEqual(reply[4], ident)
            statuses.append(reply[3])
            client._receive_exact(reply[7])
        self.assertIn(4, statuses)
        client._next_id = 25
        self.assertLessEqual(client.stats()["prefetch_pending"], 256)
        client.close()

    def test_command_queue_is_bounded(self):
        client = self.start(delay=5000)
        client._socket.sendall(struct.pack("!4sHBBQQQII", b"SRB1", 1, 2, 0, 1, 0, 1, 0, 0))
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not self.log.exists():
            time.sleep(.005)
        client._socket.sendall(b"".join(struct.pack("!4sHBBQQQII", b"SRB1", 1, 4, 0, ident, 0, 0, 0, 0)
                                       for ident in range(2, 36)))
        reply = struct.unpack("!4sHBBQQQII", client._receive_exact(40))
        self.assertEqual(reply[3], 4)
        client._receive_exact(reply[7])
        self.proc.wait(timeout=2)
        client.close()

    def test_replaced_socket_inode_is_not_removed_at_shutdown(self):
        with self.start() as client:
            self.path.unlink()
            self.path.write_bytes(b"replacement must survive")
            self.assertEqual(client.read_at(0, 1), expected(0, 1))
        self.proc.wait(timeout=2)
        self.assertEqual(self.path.read_bytes(), b"replacement must survive")

    def test_existing_socket_path_and_unsafe_parent_not_overwritten(self):
        self.path.write_bytes(b"keep")
        p = subprocess.run([str(ROOT / "build/test_stream_source"), str(self.path),
                            str(self.log), "0", "-1"], capture_output=True, timeout=2)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.path.read_bytes(), b"keep")
        self.path.unlink()
        os.chmod(self.tmp.name, 0o755)
        p = subprocess.run([str(ROOT / "build/test_stream_source"), str(self.path),
                            str(self.log), "0", "-1"], capture_output=True, timeout=2)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(self.path.exists())
        os.chmod(self.tmp.name, 0o700)

    def test_oversize_raw_header_rejected_without_payload(self):
        client = self.start()
        client._socket.sendall(struct.pack("!4sHBBQQQII", b"SRB1", 1, 2, 0, 1,
                                           0, 8 * 1024 * 1024 + 1, 0, 0))
        header = client._receive_exact(40)
        self.assertEqual(struct.unpack("!4sHBBQQQII", header)[3], 2)
        client._socket.close()
        self.proc.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
