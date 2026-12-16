"""Unit tests for benchmark harness helpers (seambench.py and iocpbench.py).

Tests deterministic ordering, framing, and byte verification only — never
asserts performance numbers (AGENTS.md).
"""

import importlib.util
import struct
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, TOOLS_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SEAMBENCH = load_module("seambench", "seambench.py")
IOCPBENCH = load_module("iocpbench", "iocpbench.py")


class BenchmarkHelpersTest(unittest.TestCase):
    def test_balanced_group_orders(self):
        orders = SEAMBENCH.build_group_orders(["a", "b", "c"], 6)
        self.assertEqual(len(orders), 6)
        # Every group contains each variant exactly once.
        for order in orders:
            self.assertEqual(sorted(order), ["a", "b", "c"])
        # Across 6 groups (2 full cycles with mirror reversal), each variant
        # appears in every position twice.
        for pos in range(3):
            counts = {k: sum(1 for o in orders if o[pos] == k) for k in ("a", "b", "c")}
            self.assertEqual(counts, {"a": 2, "b": 2, "c": 2})

    def test_client_frame_masking_roundtrip(self):
        for size in (0, 20, 125, 126, 1024, 65535, 65536):
            payload = bytes((i * 37 + 11) & 0xFF for i in range(size))
            frame = SEAMBENCH.build_client_frame(0x2, payload)
            self.assertEqual(frame[0], 0x82)
            self.assertTrue(frame[1] & 0x80)
            low = frame[1] & 0x7F
            if size <= 125:
                self.assertEqual(low, size)
                off = 2
            elif size <= 65535:
                self.assertEqual(low, 126)
                self.assertEqual(struct.unpack("!H", frame[2:4])[0], size)
                off = 4
            else:
                self.assertEqual(low, 127)
                self.assertEqual(struct.unpack("!Q", frame[2:10])[0], size)
                off = 10
            mask = frame[off:off + 4]
            masked = frame[off + 4:]
            self.assertEqual(len(masked), size)
            unmasked = bytes(b ^ mask[i & 3] for i, b in enumerate(masked))
            self.assertEqual(unmasked, payload)

    def test_iocpbench_binary_frame_matches_seambench(self):
        payload = b"hello-iocp-10k"
        frame = IOCPBENCH.build_masked_binary_frame(payload)
        self.assertEqual(frame[0], 0x82)
        self.assertEqual(frame[1], 0x80 | len(payload))
        mask = frame[2:6]
        unmasked = bytes(b ^ mask[i & 3] for i, b in enumerate(frame[6:]))
        self.assertEqual(unmasked, payload)

    def test_parse_variant_validation(self):
        self.assertEqual(SEAMBENCH.parse_variant_spec("0.1.0=/bin/echo"), ("0.1.0", "/bin/echo"))
        with self.assertRaises(Exception):
            SEAMBENCH.parse_variant_spec("missing-equals")

    def test_abba_counterbalanced_orders(self):
        orders = SEAMBENCH.build_abba_orders(["a1", "b1", "a2", "b2"], 8)
        self.assertEqual(len(orders), 8)
        # Every block is time-symmetric (mean slot index of A == mean slot index of B == 1.5).
        for order in orders:
            self.assertEqual(sorted(order), ["a1", "a2", "b1", "b2"])
            a_pos = [i for i, x in enumerate(order) if x.startswith("a")]
            b_pos = [i for i, x in enumerate(order) if x.startswith("b")]
            self.assertEqual(sum(a_pos), 3)
            self.assertEqual(sum(b_pos), 3)
        # Across 8 blocks (2 four-block cycles), every variant sits in every slot twice.
        for pos in range(4):
            counts = {k: sum(1 for o in orders if o[pos] == k) for k in ("a1", "b1", "a2", "b2")}
            self.assertEqual(counts, {"a1": 2, "b1": 2, "a2": 2, "b2": 2})

    def test_parse_cpu_list(self):
        self.assertEqual(SEAMBENCH.parse_cpu_list("0-3,8,16-17"), [0, 1, 2, 3, 8, 16, 17])

    def test_paired_uncertainty_bounds(self):
        # Tightly clustered around -0.5% -> 95% CI excludes regression beyond -2%.
        u_pass = SEAMBENCH.paired_uncertainty([-0.6, -0.4, -0.5, -0.3, -0.7, -0.5, -0.4, -0.6])
        self.assertTrue(u_pass["ci95_excludes_regression_beyond_threshold"])
        self.assertAlmostEqual(u_pass["mean_pct"], -0.5, places=3)
        # Wide noise crossing -2% -> does not exclude regression beyond -2%.
        u_noisy = SEAMBENCH.paired_uncertainty([-4.0, 2.0, -3.5, 1.5, -2.5, 0.5])
        self.assertFalse(u_noisy["ci95_excludes_regression_beyond_threshold"])

    def test_load_test_window_completeness_rejection(self):
        # Published 14s method requires 1 ramp + 2 post-ramp windows (min_windows=3).
        with self.assertRaises(ValueError):
            SEAMBENCH.score_load_test_windows([110932.75, 53620.25], min_windows=3)
        with self.assertRaises(ValueError):
            SEAMBENCH.score_load_test_windows([110932.75], min_windows=3)
        scored = SEAMBENCH.score_load_test_windows([100000.0, 120000.0, 118000.0], min_windows=3)
        self.assertEqual(scored["ramp_window"], 100000.0)
        self.assertEqual(scored["post_ramp_windows"], [120000.0, 118000.0])
        self.assertEqual(scored["best_post_ramp"], 120000.0)
        self.assertAlmostEqual(scored["mean_post_ramp"], 119000.0, places=3)


if __name__ == "__main__":
    unittest.main()
