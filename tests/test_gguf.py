# SPDX-License-Identifier: CPAL-1.0
"""Independent GGUF builders: never infer lengths from adjacent tensor offsets."""
import io
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python"))
from shardrush_stream import GGUFError, GGUFIndex


def text(value):
    value = value.encode() if isinstance(value, str) else value
    return struct.pack("<Q", len(value)) + value


def fixture(tensors=None, metadata=(), version=3, payload=None):
    if tensors is None:
        tensors = [("first", (2, 3), 0, 0), ("second", (4,), 1, 32)]
    header = b"GGUF" + struct.pack("<IQQ", version, len(tensors), len(metadata))
    for name, kind, value in metadata:
        header += text(name) + struct.pack("<I", kind) + value
    for name, shape, kind, offset in tensors:
        header += text(name) + struct.pack("<I", len(shape))
        header += b"".join(struct.pack("<Q", n) for n in shape)
        header += struct.pack("<IQ", kind, offset)
    header += bytes((-len(header)) % 32)
    if payload is None:
        payload = struct.pack("<6f", *range(6)) + bytes(8) + struct.pack("<4e", 1, 2, 3, 4)
    return header + payload


class GGUFTests(unittest.TestCase):
    def test_exact_f32_f16_ranges(self):
        index = GGUFIndex(io.BytesIO(fixture()))
        self.assertEqual(index.tensors["first"].shape, (2, 3))
        self.assertEqual(index.tensors["first"].nbytes, 24)
        self.assertEqual(index.tensors["second"].nbytes, 8)
        self.assertEqual(index.read_tensor("first"), struct.pack("<6f", *range(6)))
        self.assertEqual(index.read_tensor("second"), struct.pack("<4e", 1, 2, 3, 4))
        self.assertEqual(index.data_offset % 32, 0)

    def assert_bad(self, data):
        with self.assertRaises(GGUFError):
            GGUFIndex(io.BytesIO(data))

    def test_unknown_encoding_rejected_even_with_following_offset(self):
        self.assert_bad(fixture([("a", (4,), 999, 0), ("b", (4,), 0, 32)]))

    def test_bounds_overlap_alignment_and_counts(self):
        cases = [
            fixture(version=2),
            b"FUGG" + fixture()[4:],
            fixture([("a", (0,), 0, 0)]),
            fixture([("a", (2**63, 8), 0, 0)]),
            fixture([("a", (1,), 0, 1)]),
            fixture([("a", (16,), 0, 0), ("b", (4,), 0, 32)]),
            fixture([("a", (4,), 0, 0), ("a", (4,), 0, 32)]),
            fixture([("a", (100,), 0, 0)]),
            fixture(metadata=[("general.alignment", 4, struct.pack("<I", 3))]),
            fixture(metadata=[("split.count", 2, struct.pack("<H", 2))]),
            b"GGUF" + struct.pack("<IQQ", 3, 2**63, 0),
            b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + struct.pack("<Q", 2**63),
        ]
        for data in cases:
            with self.subTest(prefix=data[:32].hex()):
                self.assert_bad(data)

    def test_metadata_types_arrays_and_utf8(self):
        values = [("general.name", 8, text("sample")),
                  ("list", 9, struct.pack("<IQiii", 5, 3, -1, 0, 1)),
                  ("ok", 7, b"\x01")]
        index = GGUFIndex(io.BytesIO(fixture(metadata=values)))
        self.assertEqual(index.metadata["list"], (-1, 0, 1))
        self.assertEqual(index.metadata["general.name"], "sample")
        self.assertIs(index.metadata["ok"], True)
        for metadata in [
            [("bad", 7, b"\x02")],
            [("bad", 9, struct.pack("<IQ", 9, 1))],
            [("bad", 9, struct.pack("<IQ", 0, 2**63))],
            [("bad", 8, text(b"\xff"))],
            [("same", 4, struct.pack("<I", 1)), ("same", 4, struct.pack("<I", 2))],
        ]:
            self.assert_bad(fixture(metadata=metadata))

    def test_all_truncations_reject(self):
        data = fixture()
        for length in range(len(data)):
            with self.subTest(length=length):
                self.assert_bad(data[:length])


if __name__ == "__main__":
    unittest.main()
