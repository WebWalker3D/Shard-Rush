# SPDX-License-Identifier: CPAL-1.0
"""In-process client wire tests; these do not qualify the real Unix bridge."""
from pathlib import Path
import io
import struct
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python"))
from shardrush_stream import StreamClient, StreamError, ProtocolError, SourceError, MAX_READ

HEADER = struct.Struct("!4sHBBQQQII")


class WirePeer:
    def __init__(self, transform=None):
        self.pending = b""
        self.calls = []
        self.transform = transform
        self.closed = False

    def sendall(self, raw):
        fields = list(HEADER.unpack(raw))
        self.calls.append(fields)
        op, length = fields[2], fields[6]
        payload = b"x" * length if op == 2 else b""
        if op == 1:
            payload = struct.pack("!QQII", MAX_READ+17, 65536, 2, 4) + b"idtest"
        if op == 4:
            payload = struct.pack("!8Q", 0, 0, 0, 0, 0, 0, 0, 0)
        fields[7] = len(payload)
        if self.transform:
            fields, payload = self.transform(fields, payload)
        self.pending = HEADER.pack(*fields) + payload

    def recv_into(self, destination):
        size = min(len(destination), len(self.pending), 4093)  # fragmented replies
        destination[:size] = self.pending[:size]
        self.pending = self.pending[size:]
        return size

    def close(self):
        self.closed = True


def client(peer):
    result = StreamClient.__new__(StreamClient)
    result._socket = peer
    result._lock = threading.RLock()
    result._next_id = 1
    result._closed = False
    result._info = None
    return result


class SDKTests(unittest.TestCase):
    def test_readonly_file_view_rejects_writes_with_supported_io_error(self):
        peer = WirePeer()
        with client(peer) as stream:
            with stream.open() as reader:
                self.assertFalse(reader.writable())
                before = len(peer.calls)
                with self.assertRaises(io.UnsupportedOperation):
                    reader.write(b"x")
                with self.assertRaises(io.UnsupportedOperation):
                    reader.writelines([b"x"])
                self.assertEqual(len(peer.calls), before)
                self.assertEqual(reader.read(1), b"x")
            with self.assertRaises(ValueError):
                reader.write(b"x")

    def test_fragmentation_and_large_read_split(self):
        peer = WirePeer()
        with client(peer) as stream:
            self.assertEqual(stream.read_at(0, MAX_READ+17), b"x"*(MAX_READ+17))
            self.assertEqual([c[6] for c in peer.calls if c[2] == 2], [MAX_READ, 17])
            with stream.open() as reader:
                reader.seek(-3, 2)
                self.assertEqual(reader.read(99), b"xxx")
                self.assertEqual(reader.read(1), b"")
                reader.seek(100, 2)
                self.assertEqual(reader.read(), b"")
        self.assertTrue(peer.closed)

    def test_mismatched_and_oversized_headers_reject_before_payload(self):
        for index, value in [(0, b"BAD!"), (1, 2), (2, 4), (3, 8), (4, 7),
                             (5, 3), (6, 5), (7, 2**32-1), (8, 1)]:
            def change(fields, payload):
                fields[index] = value
                return fields, payload
            peer = WirePeer(change)
            stream = client(peer)
            with self.subTest(field=index):
                with self.assertRaises(ProtocolError):
                    stream._request(2, 0, 3)
                self.assertTrue(peer.closed)
                self.assertEqual(len(peer.pending), 3)

    def test_source_error_fails_closed(self):
        def fail(fields, payload):
            fields[3], fields[7] = 3, 14
            return fields, b"source failure"
        peer = WirePeer(fail)
        with self.assertRaises(SourceError):
            client(peer)._request(2, 0, 3)
        self.assertTrue(peer.closed)

    def test_truncated_read_fails_closed_without_returning_partial_bytes(self):
        peer = WirePeer(lambda fields, payload: (fields, payload[:-1]))
        stream = client(peer)
        with self.assertRaises(StreamError):
            stream._request(2, 0, 3)
        self.assertTrue(stream._closed)
        self.assertTrue(peer.closed)

    def test_repeated_info_is_immutable(self):
        peer = WirePeer()
        stream = client(peer)
        self.assertEqual(stream.info()["identity"], "id")
        def changed(fields, payload):
            return fields, payload[:-6] + b"XXtest"
        peer.transform = changed
        with self.assertRaises(ProtocolError):
            stream.info()


if __name__ == "__main__":
    unittest.main()
