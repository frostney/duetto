"""Unit tests for benchmark harness helpers (seambench.py and iocpbench.py).

Tests deterministic ordering, framing, and byte verification only — never
asserts performance numbers (AGENTS.md).
"""

import asyncio
import base64
import hashlib
import importlib.util
import io
import os
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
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
        self.assertTrue(u_pass["inference_available"])
        self.assertTrue(u_pass["ci95_excludes_regression_beyond_threshold"])
        self.assertAlmostEqual(u_pass["mean_pct"], -0.5, places=3)
        # Wide noise crossing -2% -> does not exclude regression beyond -2%.
        u_noisy = SEAMBENCH.paired_uncertainty([-4.0, 2.0, -3.5, 1.5, -2.5, 0.5])
        self.assertTrue(u_noisy["inference_available"])
        self.assertFalse(u_noisy["ci95_excludes_regression_beyond_threshold"])

    def test_paired_uncertainty_single_block_has_no_ci_conclusion(self):
        # One block cannot support a 95% confidence interval or threshold exclusion.
        u_one = SEAMBENCH.paired_uncertainty([-0.5])
        self.assertFalse(u_one["inference_available"])
        self.assertIsNone(u_one["stdev_pct"])
        self.assertIsNone(u_one["se_pct"])
        self.assertIsNone(u_one["t_ci95_pct"])
        self.assertIsNone(u_one["boot_mean_ci95_pct"])
        self.assertIsNone(u_one["boot_median_ci95_pct"])
        self.assertIsNone(u_one["t_stat_vs_threshold"])
        self.assertIsNone(u_one["ci95_excludes_regression_beyond_threshold"])
        with self.assertRaises(ValueError):
            SEAMBENCH.paired_uncertainty([])

    def test_seambench_cli_rejects_single_block_comparisons(self):
        err = io.StringIO()
        with redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                SEAMBENCH.parse_args([
                    "--load-test", "/bin/true",
                    "--groups", "1",
                    "--variant", "a=/bin/echo",
                    "--variant", "b=/bin/echo",
                    "--compare-pair", "a", "b",
                ])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("--groups >= 2", err.getvalue())

        err2 = io.StringIO()
        with redirect_stderr(err2):
            with self.assertRaises(SystemExit) as cm2:
                SEAMBENCH.parse_args([
                    "--load-test", "/bin/true",
                    "--groups", "1",
                    "--variant", "a=/bin/echo",
                    "--variant", "b=/bin/echo",
                    "--compare-groups", "a", "b",
                ])
        self.assertEqual(cm2.exception.code, 2)
        self.assertIn("--groups >= 2", err2.getvalue())

    def test_seambench_cli_validates_comparison_and_control_labels(self):
        base = [
            "--load-test", "/bin/true",
            "--groups", "4",
            "--variant", "A1=/bin/echo",
            "--variant", "B1=/bin/echo",
            "--variant", "A2=/bin/echo",
            "--variant", "B2=/bin/echo",
        ]
        # Valid counterbalanced ABBA group comparison succeeds.
        parsed = SEAMBENCH.parse_args(
            base + [
                "--order-mode", "abba",
                "--control-pair", "A1", "A2",
                "--control-pair", "B1", "B2",
                "--compare-groups", "A1,A2", "B1,B2",
            ]
        )
        self.assertEqual(parsed.order_mode, "abba")

        # Unknown, empty, duplicate, overlapping, and non-ABBA-paired labels fail.
        for bad_extra, expected in (
            (["--order-mode", "abba", "--compare-groups", "A1,A2", "B1,B2-typo"], "unknown --compare-groups"),
            (["--compare-groups", "", "B1"], "non-empty"),
            (["--compare-groups", "A1,A1", "B1"], "unique"),
            (["--compare-groups", "A1,B1", "B1,B2"], "overlap"),
            (["--order-mode", "abba", "--compare-groups", "A1,B1", "A2,B2"], "counterbalanced"),
            (["--compare-pair", "A1", "missing"], "unknown --compare-pair"),
            (["--compare-pair", "A1", "A1"], "distinct"),
            (["--control-pair", "A1", "missing"], "unknown --control-pair"),
            (["--control-pair", "A1", "A1"], "distinct"),
            (["--sizes", "20", "20"], "--sizes values must be unique"),
            (["--sizes", "-1"], "--sizes values must be non-negative"),
        ):
            buf = io.StringIO()
            with redirect_stderr(buf):
                with self.assertRaises(SystemExit) as cm:
                    SEAMBENCH.parse_args(base + bad_extra)
            self.assertEqual(cm.exception.code, 2, f"expected error for {bad_extra}")
            self.assertIn(expected, buf.getvalue(), f"unexpected stderr for {bad_extra}: {buf.getvalue()}")

    def test_iocpbench_cli_rejects_duplicate_labels_and_bad_args(self):
        err = io.StringIO()
        with redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                IOCPBENCH.parse_args([
                    "--variant", "A=/bin/old",
                    "--variant", "A=/bin/new",
                ])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("unique", err.getvalue())

        for bad_args in (
            ["--variant", "A="],
            ["--variant", "=/bin/bin"],
            ["--variant", "A=/bin/bin", "--startup-timeout", "0"],
            ["--variant", "A=/bin/bin", "--io-timeout", "nan"],
            ["--variant", "A=/bin/bin", "--connections", "0"],
        ):
            buf = io.StringIO()
            with redirect_stderr(buf):
                with self.assertRaises(SystemExit) as cm_bad:
                    IOCPBENCH.parse_args(bad_args)
            self.assertEqual(cm_bad.exception.code, 2, f"expected parse error for {bad_args}")

    def test_iocpbench_startup_timeout_and_unexpected_output_reap_child(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmp:
                def make_launcher(name, body):
                    script = Path(tmp) / f"{name}.py"
                    script.write_text(body)
                    if sys.platform == "win32":
                        launcher = Path(tmp) / f"{name}.cmd"
                        launcher.write_text(f'@"{sys.executable}" "{script}" %*\r\n')
                    else:
                        launcher = Path(tmp) / f"{name}.sh"
                        launcher.write_text(f"#!/bin/sh\nexec {sys.executable!r} {str(script)!r}\n")
                        os.chmod(launcher, 0o755)
                    return str(launcher)

                # Silent child that never writes a listening line must time out and be reaped.
                pid_file = Path(tmp) / "child.pid"
                silent_launcher = make_launcher(
                    "silent_srv",
                    "import os, pathlib, time\n"
                    f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
                    "time.sleep(30)\n",
                )
                with self.assertRaises(TimeoutError):
                    await IOCPBENCH.start_wsecho(
                        silent_launcher, None, [], startup_timeout=0.8
                    )
                self.assertTrue(pid_file.exists(), "silent child did not start")
                child_pid = int(pid_file.read_text().strip())
                with self.assertRaises(OSError):
                    os.kill(child_pid, 0)

                # Unexpected output while staying alive must fail promptly and reap child.
                pid_file2 = Path(tmp) / "child2.pid"
                noisy_launcher = make_launcher(
                    "noisy_srv",
                    "import os, pathlib, time\n"
                    f"pathlib.Path({str(pid_file2)!r}).write_text(str(os.getpid()))\n"
                    "print('unexpected banner', flush=True)\n"
                    "time.sleep(30)\n",
                )
                with self.assertRaises(RuntimeError):
                    await IOCPBENCH.start_wsecho(
                        noisy_launcher, None, [], startup_timeout=1.0
                    )
                self.assertTrue(pid_file2.exists(), "unexpected-output child did not start")
                child_pid2 = int(pid_file2.read_text().strip())
                with self.assertRaises(OSError):
                    os.kill(child_pid2, 0)

        asyncio.run(_run())

    def test_iocpbench_silent_upgrade_and_silent_echo_time_out(self):
        async def _run():
            # Silent upgrade server: accepts TCP, reads request, never responds.
            async def handle_silent_upgrade(reader, writer):
                try:
                    await reader.read(1024)
                    await asyncio.sleep(5)
                finally:
                    writer.close()

            srv1 = await asyncio.start_server(handle_silent_upgrade, "127.0.0.1", 0)
            port1 = srv1.sockets[0].getsockname()[1]
            try:
                with self.assertRaises(TimeoutError):
                    await IOCPBENCH.open_ws_connection("127.0.0.1", port1, timeout=0.2)
            finally:
                srv1.close()
                await srv1.wait_closed()

            # Silent echo server: completes HTTP 101 handshake, reads frame, never echoes.
            async def handle_silent_echo(reader, writer):
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                    key = None
                    for line in head.decode("iso-8859-1").split("\r\n")[1:]:
                        if ":" in line:
                            k, v = line.split(":", 1)
                            if k.strip().lower() == "sec-websocket-key":
                                key = v.strip().encode("ascii")
                                break
                    accept = base64.b64encode(
                        hashlib.sha1(key + IOCPBENCH.WS_GUID).digest()
                    ).decode("ascii")
                    writer.write(
                        f"HTTP/1.1 101 Switching Protocols\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode("ascii")
                    )
                    await writer.drain()
                    await reader.read(1024)
                    await asyncio.sleep(5)
                finally:
                    writer.close()

            srv2 = await asyncio.start_server(handle_silent_echo, "127.0.0.1", 0)
            port2 = srv2.sockets[0].getsockname()[1]
            try:
                reader, writer = await IOCPBENCH.open_ws_connection("127.0.0.1", port2, timeout=1.0)
                try:
                    with self.assertRaises(TimeoutError):
                        await IOCPBENCH.echo_one(reader, writer, b"ping-silent", timeout=0.2)
                finally:
                    IOCPBENCH.abort_socket_writer(writer)
            finally:
                srv2.close()
                await srv2.wait_closed()

        asyncio.run(_run())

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
