# SPDX-License-Identifier: CPAL-1.0
import os
from pathlib import Path
import tempfile
import unittest

from consumer_support import peer_bridge, qualify_moe, qualify_selected_corruption
from shardrush_stream import StreamClient

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("SHARDRUSH_BIN", ROOT / "build/shardrush"))
try:
    import numpy
except ImportError:
    numpy = None


class RealStreamTests(unittest.TestCase):
    def test_peer_partial_read_closes_one_shot_origin_cleanly(self):
        data = bytes(range(251)) * 700
        with tempfile.TemporaryDirectory(prefix="srp4-consumer-") as temp:
            with peer_bridge(BINARY, Path(temp), data, once=True) as session:
                with StreamClient(session["bridge"].path) as client:
                    self.assertEqual(client.read_at(65531, 19), data[65531:65550])
                    self.assertFalse(client.stats()["complete"])
                    self.assertEqual(client.info()["trust"], "origin-authorized-generation")
                session["bridge"].wait_success()
                origin = session["origin"]
                self.assertEqual(origin.process.wait(timeout=5), 0, origin.logs())

    @unittest.skipUnless(numpy is not None, "optional NumPy small-MoE demonstration dependency is unavailable")
    def test_real_carriers_early_moe_and_selected_corruption(self):
        with tempfile.TemporaryDirectory(prefix="srp4-consumer-") as temp:
            for carrier in ("peer", "kairo"):
                with self.subTest(carrier=carrier):
                    result = qualify_moe(BINARY, Path(temp)/carrier, carrier)
                    self.assertTrue(result["eager_logits_identical"])
                    self.assertIn("expert.7.up.weight", result["untouched_expert_tensors"])
                    failure = qualify_selected_corruption(BINARY, Path(temp)/(carrier+"-corrupt"), carrier)
                    self.assertFalse(failure["answer_produced"])


if __name__ == "__main__":
    unittest.main()
