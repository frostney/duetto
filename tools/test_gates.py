"""Offline checks for the reports and CI evidence used by a release."""

import copy
import hashlib
import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import release_gate

CHECKER = Path(__file__).with_name("autobahn-check.py")
SUITE = runpy.run_path(str(CHECKER))


def fixture(direction):
    agents = {}
    expected = {
        "server": {"duetto": True, "duetto-nodeflate": False},
        "server-macos": {"duetto-macos": True, "duetto-macos-nodeflate": False},
        "client": {"duetto": False, "duetto-deflate": True},
    }
    for name, compression in expected[direction].items():
        agents[name] = {}
        for case in SUITE["CASES"]:
            behavior = close = "OK"
            if case in ("7.1.6", "7.13.1", "7.13.2"):
                behavior = close = "INFORMATIONAL"
            elif case.startswith(("12.", "13.")) and not compression:
                behavior = "UNIMPLEMENTED"
            agents[name][case] = {"behavior": behavior, "behaviorClose": close}
    return agents


class Reports(unittest.TestCase):
    def judge(self, direction, *reports, success=False):
        with tempfile.TemporaryDirectory() as root:
            paths = []
            for number, report in enumerate(reports):
                path = Path(root, f"{number}.json")
                path.write_text(json.dumps(report))
                paths.append(str(path))
            result = subprocess.run([sys.executable, str(CHECKER), "--direction", direction,
                                     *paths], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0 if success else 1,
                             (result.stdout + result.stderr)[:500])
            self.assertNotIn("Traceback", result.stderr)

    def test_coverage(self):
        self.assertEqual(len(SUITE["CASES"]), 517)
        # Each of the six agent inventories in the pinned 25.10.1 reports.
        inventory = " ".join(sorted(SUITE["CASES"])).encode()
        self.assertEqual(hashlib.sha256(inventory).hexdigest(),
                         "231e92b39f1d96128821130bda81f23473a5a85cea7c6dcc31139bf3f529caac")
        for direction in ("client", "server", "server-macos"):
            with self.subTest(direction=direction):
                valid = fixture(direction)
                self.judge(direction, valid, success=True)
                self.judge(direction, {})
                one = next(iter(valid))
                self.judge(direction, {one: valid[one]})
                swapped = copy.deepcopy(valid)
                swapped["unexpected"] = swapped.pop(one)
                self.judge(direction, swapped)
                incomplete = copy.deepcopy(valid)
                del incomplete[one]["6.22.34"]
                self.judge(direction, incomplete)
                incomplete[one]["6.22.35"] = valid[one]["6.22.34"]
                self.judge(direction, incomplete)
                valid[one]["1.1.1"] = None
                self.judge(direction, valid)

    def test_exceptions(self):
        for direction in ("client", "server", "server-macos"):
            with self.subTest(direction=direction):
                valid = fixture(direction)
                enabled = next(n for n, on in SUITE["AGENTS"][direction].items() if on)
                for case, field, value in (
                        ("1.1.1", "behavior", "UNIMPLEMENTED"),
                        ("12.3.18", "behavior", "UNIMPLEMENTED"),
                        ("13.7.18", "behaviorClose", "UNIMPLEMENTED"),
                        ("6.1.1", "behaviorClose", "UNCLEAN"),
                        ("7.13.2", "behavior", "FAILED"),
                        ("2.1", "behavior", "INFORMATIONAL")):
                    broken = copy.deepcopy(valid)
                    broken[enabled][case][field] = value
                    self.judge(direction, broken)
                valid[enabled]["1.1.1"]["behavior"] = "NON-STRICT"
                self.judge(direction, valid, success=direction != "client")

    def test_split(self):
        valid = fixture("server")
        subgroups = ("base", "12.1", "12.2", "12.3", "12.4", "12.5",
                     "13.1", "13.2", "13.3", "13.4", "13.5", "13.6", "13.7")
        parts = []
        for group in subgroups:
            parts.append({name: {case: value for case, value in cases.items()
                                 if (".".join(case.split(".")[:2])
                                     if case.startswith(("12.", "13."))
                                     else "base") == group}
                          for name, cases in valid.items()})
        self.assertEqual([len(p["duetto"]) for p in parts], [301] + [18] * 12)
        self.judge("server", *parts, success=True)
        self.judge("server", *parts[:-1])
        self.judge("server", *parts, parts[0])


class Release(unittest.TestCase):
    sha = "a" * 40

    def setUp(self):
        passed = {"status": "completed", "conclusion": "success"}
        self.run_data = dict(passed, event="push", head_branch="main", head_sha=self.sha,
                             id=5, html_url="example")
        # Successful steps from main push 47333292628, independent of the
        # checker. Only the Linux x86_64 leg runs the four quality checks.
        steps = [
            "lwpt install --frozen (verify lockfile + committed modules)",
            "lwpt build (all programs)", "lwpt test (co-located unit suites)",
            "wsinterop (live-socket battery, own client vs own server)",
            "crosscheck vs python websockets (reference implementation)",
        ]
        jobs = {f"test ({target})": steps for target in (
            "aarch64-linux", "aarch64-darwin", "x86_64-darwin", "i386-win32", "x86_64-win64")}
        jobs["test (x86_64-linux)"] = steps + [
            "lwpt format --check (one runner)", "lwpt agents --check (one runner)",
            "lwpt health (complexity ceilings, one runner)",
            "lwpt duplication (clone ceiling, one runner)"]
        jobs["autobahn"] = [
            "lwpt install + build (wsecho + wsautobahn)",
            "Autobahn fuzzingclient vs wsecho (server under test)",
            "Autobahn fuzzingserver vs wsautobahn (client under test)"]
        jobs["autobahn-macos"] = [
            "Build wsecho", "Autobahn fuzzingclient vs wsecho (native, both agents)"]
        self.jobs = [dict(passed, run_id=5, head_sha=self.sha, name=name,
                          steps=[dict(passed, name=step) for step in steps])
                     for name, steps in jobs.items()]

    def get(self, path):
        if path.startswith("actions/workflows/ci.yml/runs?"):
            self.assertIn("head_sha=" + self.sha, path)
            return {"workflow_runs": [self.run_data]}
        self.assertTrue(path.startswith("actions/runs/5/jobs?"))
        return {"jobs": self.jobs, "total_count": len(self.jobs)}

    def test_success(self):
        self.assertEqual(len(self.jobs), 8)
        self.assertEqual(release_gate.verify(self.sha, self.get), "example")

    def test_no_run(self):
        with self.assertRaises(ValueError):
            release_gate.verify(self.sha, lambda path: {"workflow_runs": []})

    def test_unfinished_or_wrong_revision(self):
        for key, wrong in (("head_sha", "b" * 40), ("head_branch", "topic"),
                           ("event", "workflow_dispatch"), ("status", "in_progress"),
                           ("conclusion", "failure")):
            with self.subTest(key=key), patch.dict(self.run_data, {key: wrong}):
                with self.assertRaises(ValueError):
                    release_gate.verify(self.sha, self.get)

    def test_incomplete_matrix(self):
        for job in self.jobs:
            with self.subTest(name=job["name"]):
                for record in (job, *job["steps"]):
                    with patch.dict(record, conclusion="skipped"), self.assertRaises(ValueError):
                        release_gate.verify(self.sha, self.get)
                with patch.dict(job, head_sha="b" * 40), self.assertRaises(ValueError):
                    release_gate.verify(self.sha, self.get)
        self.jobs.pop()
        with self.assertRaises(ValueError):
            release_gate.verify(self.sha, self.get)

    def test_missing_evidence_prevents_tag(self):
        with patch.object(sys, "argv", ["gate", self.sha, "--tag", "1.0.0"]), \
                patch.dict("os.environ", GITHUB_REPOSITORY="example/project"), \
                patch.object(subprocess, "check_output", return_value=b'{"workflow_runs":[]}'), \
                patch.object(subprocess, "run") as tag:
            with self.assertRaises(ValueError):
                release_gate.main()
            tag.assert_not_called()

    def test_publication_uses_the_same_manifest(self):
        with patch.object(sys, "argv", ["gate", self.sha, "--check-version", "1.0.0"]), \
                patch.dict("os.environ", GITHUB_REPOSITORY="example/project"), \
                patch.object(release_gate, "verify", return_value="example"), \
                patch.object(subprocess, "check_output") as read, \
                patch.object(subprocess, "run") as tag:
            read.return_value = '[package]\nversion = "1.0.0" # release'
            release_gate.main()
            read.return_value = '[package]\nversion = "1.0.1"'
            with self.assertRaises(ValueError):
                release_gate.main()
            tag.assert_not_called()

    def test_required_steps_match_ci_workflow(self):
        workflow = (Path(__file__).resolve().parent.parent /
                    ".github" / "workflows" / "ci.yml").read_text()
        for target in release_gate.PLATFORMS:
            self.assertIn(f"target: {target}", workflow)
        for steps in release_gate.REQUIRED.values():
            for step in steps:
                self.assertIn(f"name: {step}", workflow)

    def test_empty_tag_is_rejected(self):
        with patch.object(sys, "argv", ["gate", self.sha, "--tag", ""]), \
                patch.dict("os.environ", GITHUB_REPOSITORY="example/project"), \
                patch.object(release_gate, "verify", return_value="example"), \
                patch.object(subprocess, "run") as tag:
            with self.assertRaises(ValueError):
                release_gate.main()
            tag.assert_not_called()
