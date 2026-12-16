"""Offline checks for the reports and CI evidence used by a release."""

import copy
import hashlib
import json
import os
import runpy
import shutil
import stat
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
        subgroups = ("base", "12.1", "12.2", "12.3", "12.4", "12.5",
                     "13.1", "13.2", "13.3", "13.4", "13.5", "13.6", "13.7")
        for direction in ("server", "client"):
            with self.subTest(direction=direction):
                valid = fixture(direction)
                parts = []
                for group in subgroups:
                    parts.append({name: {case: value for case, value in cases.items()
                                         if (".".join(case.split(".")[:2])
                                             if case.startswith(("12.", "13."))
                                             else "base") == group}
                                  for name, cases in valid.items()})
                self.assertEqual([len(p["duetto"]) for p in parts], [301] + [18] * 12)
                self.judge(direction, *parts, success=True)
                self.judge(direction, *parts[:-1])
                self.judge(direction, *parts, parts[0])

    def test_runner_split_and_optional_telemetry(self):
        repo = Path(__file__).resolve().parent.parent
        valid = fixture("server")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("tools/autobahn.sh", "tools/autobahn-check.py",
                        "tools/autobahn-memory.py", "tests/autobahn/fuzzingclient.json"):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(repo / rel, dst)
            build_dir = root / "build"
            build_dir.mkdir()
            wsecho = build_dir / "wsecho"
            wsecho.write_text(
                "#!/usr/bin/env bash\n"
                "port=9002\n"
                "for a in \"$@\"; do case \"$a\" in --port=*) port=${a#--port=};; esac; done\n"
                "echo \"listening on $port\"\n"
                "trap 'exit 0' TERM INT\n"
                "while :; do sleep 1; done\n")
            wsecho.chmod(wsecho.stat().st_mode | stat.S_IXUSR)

            bins = root / "bin"
            bins.mkdir()
            (bins / "uname").write_text("#!/usr/bin/env bash\necho Linux\n")
            (bins / "uname").chmod(0o755)
            fixture_path = root / "fixture.json"
            fixture_path.write_text(json.dumps(valid))
            calls_log = root / "docker-calls.jsonl"
            docker_stub = bins / "docker"
            docker_stub.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "from pathlib import Path\n"
                f"fixture = json.loads(Path({str(fixture_path)!r}).read_text())\n"
                f"log = Path({str(calls_log)!r})\n"
                "args = sys.argv[1:]\n"
                "if not args:\n"
                "    sys.exit(0)\n"
                "if args[0] == 'exec':\n"
                "    # Simulate Linux without cgroup v2 memory.peak counter.\n"
                "    print('VmRSS: 1024')\n"
                "    print('VmHWM: 2048')\n"
                "    sys.exit(0)\n"
                "if args[0] == 'rm':\n"
                "    sys.exit(0)\n"
                "if args[0] == 'run':\n"
                "    name = args[args.index('--name') + 1]\n"
                "    vol = args[args.index('-v') + 1].split(':')[0]\n"
                "    spec = json.loads((Path(vol) / 'spec.json').read_text())\n"
                "    with log.open('a') as h:\n"
                "        h.write(json.dumps({'name': name, 'cases': spec.get('cases'),\n"
                "                            'exclude': spec.get('exclude-cases')}) + '\\n')\n"
                "    cases_sel = spec.get('cases', ['*'])\n"
                "    excl = spec.get('exclude-cases', [])\n"
                "    out = {}\n"
                "    for agent, items in fixture.items():\n"
                "        kept = {}\n"
                "        for cid, val in items.items():\n"
                "            if cases_sel == ['*']:\n"
                "                if any(cid.startswith(e[:-1]) for e in excl if e.endswith('*')):\n"
                "                    continue\n"
                "                kept[cid] = val\n"
                "            elif any(cid.startswith(c[:-1]) for c in cases_sel if c.endswith('*')):\n"
                "                kept[cid] = val\n"
                "        out[agent] = kept\n"
                "    server_dir = Path(vol) / 'server'\n"
                "    server_dir.mkdir(parents=True, exist_ok=True)\n"
                "    (server_dir / 'index.json').write_text(json.dumps(out))\n"
                "    sys.exit(0)\n")
            docker_stub.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{bins}:{env['PATH']}"
            env.pop("AUTOBAHN_SPLIT", None)
            env.pop("AUTOBAHN_REQUIRE_MEMORY", None)

            # Default split run: 13 subgroup containers, succeeds even without cgroup peak.
            res = subprocess.run(["bash", str(root / "tools/autobahn.sh"), "server"],
                                 cwd=root, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            calls = [json.loads(line) for line in calls_log.read_text().splitlines()]
            self.assertEqual(len(calls), 13)
            self.assertEqual(calls[0]["exclude"], ["12.*", "13.*"])
            self.assertEqual([c["cases"] for c in calls[1:]],
                             [[f"{g}.*"] for g in ("12.1", "12.2", "12.3", "12.4", "12.5",
                                                   "13.1", "13.2", "13.3", "13.4", "13.5", "13.6", "13.7")])
            self.assertTrue(all("." not in c["name"] for c in calls))

            # Explicit AUTOBAHN_REQUIRE_MEMORY=1 fails when cgroup counters are missing.
            calls_log.unlink()
            env_req = dict(env, AUTOBAHN_REQUIRE_MEMORY="1")
            res_req = subprocess.run(["bash", str(root / "tools/autobahn.sh"), "server"],
                                     cwd=root, env=env_req, capture_output=True, text=True)
            self.assertNotEqual(res_req.returncode, 0)
            self.assertIn("complete memory samples", res_req.stderr)

            # Explicit AUTOBAHN_SPLIT=0 runs one full container.
            calls_log.unlink()
            env_full = dict(env, AUTOBAHN_SPLIT="0")
            res_full = subprocess.run(["bash", str(root / "tools/autobahn.sh"), "server"],
                                      cwd=root, env=env_full, capture_output=True, text=True)
            self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
            full_calls = [json.loads(line) for line in calls_log.read_text().splitlines()]
            self.assertEqual(len(full_calls), 1)
            self.assertEqual(full_calls[0]["cases"], ["*"])
            self.assertEqual(full_calls[0]["exclude"], [])

    def test_runner_client_split_and_failure_diagnostics(self):
        repo = Path(__file__).resolve().parent.parent
        valid = fixture("client")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("tools/autobahn.sh", "tools/autobahn-check.py",
                        "tests/autobahn/fuzzingserver.json"):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(repo / rel, dst)
            build_dir = root / "build"
            build_dir.mkdir()
            bins = root / "bin"
            bins.mkdir()
            fixture_path = root / "fixture.json"
            fixture_path.write_text(json.dumps(valid))
            active_vol = root / "active-vol.txt"
            docker_log = root / "docker-events.jsonl"
            driver_log = root / "driver-calls.jsonl"

            wsautobahn = build_dir / "wsautobahn"
            wsautobahn.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "from pathlib import Path\n"
                f"fixture = json.loads(Path({str(fixture_path)!r}).read_text())\n"
                f"vol = Path(Path({str(active_vol)!r}).read_text().strip())\n"
                f"dlog = Path({str(driver_log)!r})\n"
                "args = sys.argv[1:]\n"
                "agent = next(a.split('=', 1)[1] for a in args if a.startswith('--agent='))\n"
                "deflate = '--deflate' in args\n"
                "with dlog.open('a') as h:\n"
                "    h.write(json.dumps({'agent': agent, 'deflate': deflate}) + '\\n')\n"
                "if os.environ.get('STUB_FAIL_AGENT') == agent:\n"
                "    sys.exit(7)\n"
                "spec = json.loads((vol / 'spec.json').read_text())\n"
                "cases_sel = spec.get('cases', ['*'])\n"
                "excl = spec.get('exclude-cases', [])\n"
                "kept = {}\n"
                "for cid, val in fixture[agent].items():\n"
                "    if cases_sel == ['*']:\n"
                "        if any(cid.startswith(e[:-1]) for e in excl if e.endswith('*')):\n"
                "            continue\n"
                "        kept[cid] = val\n"
                "    elif any(cid.startswith(c[:-1]) for c in cases_sel if c.endswith('*')):\n"
                "        kept[cid] = val\n"
                "client_dir = vol / 'client'\n"
                "client_dir.mkdir(parents=True, exist_ok=True)\n"
                "idx = client_dir / 'index.json'\n"
                "data = json.loads(idx.read_text()) if idx.exists() else {}\n"
                "data[agent] = kept\n"
                "idx.write_text(json.dumps(data))\n")
            wsautobahn.chmod(0o755)

            docker_stub = bins / "docker"
            docker_stub.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                f"active = Path({str(active_vol)!r})\n"
                f"log = Path({str(docker_log)!r})\n"
                "args = sys.argv[1:]\n"
                "cmd = args[0] if args else ''\n"
                "if cmd == 'run':\n"
                "    name = args[args.index('--name') + 1]\n"
                "    vol = args[args.index('-v') + 1].split(':')[0]\n"
                "    active.write_text(vol)\n"
                "    spec = json.loads((Path(vol) / 'spec.json').read_text())\n"
                "    with log.open('a') as h:\n"
                "        h.write(json.dumps({'cmd': 'run', 'name': name, 'cases': spec.get('cases'),\n"
                "                            'exclude': spec.get('exclude-cases')}) + '\\n')\n"
                "elif cmd == 'inspect':\n"
                "    print('ExitCode=137 OOMKilled=true Error= FinishedAt=now')\n"
                "    with log.open('a') as h:\n"
                "        h.write(json.dumps({'cmd': 'inspect', 'name': args[1]}) + '\\n')\n"
                "elif cmd == 'logs':\n"
                "    print('stub container failure log')\n"
                "    with log.open('a') as h:\n"
                "        h.write(json.dumps({'cmd': 'logs', 'name': args[-1]}) + '\\n')\n"
                "elif cmd in ('stop', 'rm'):\n"
                "    with log.open('a') as h:\n"
                "        h.write(json.dumps({'cmd': cmd, 'name': args[-1]}) + '\\n')\n")
            docker_stub.chmod(0o755)

            nc_stub = bins / "nc"
            nc_stub.write_text(
                "#!/usr/bin/env bash\n"
                "[ \"${STUB_NC_FAIL:-0}\" = 1 ] && exit 1\n"
                "exit 0\n")
            nc_stub.chmod(0o755)

            sleep_stub = bins / "sleep"
            sleep_stub.write_text("#!/usr/bin/env bash\nexit 0\n")
            sleep_stub.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{bins}:{env['PATH']}"
            env.pop("AUTOBAHN_SPLIT", None)

            # Default split run: 13 disjoint subgroup containers, both agents per container.
            res = subprocess.run(["bash", str(root / "tools/autobahn.sh"), "client"],
                                 cwd=root, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            events = [json.loads(line) for line in docker_log.read_text().splitlines()]
            runs = [e for e in events if e["cmd"] == "run"]
            stops = [e for e in events if e["cmd"] == "stop"]
            rms = [e for e in events if e["cmd"] == "rm"]
            drivers = [json.loads(line) for line in driver_log.read_text().splitlines()]
            self.assertEqual(len(runs), 13)
            self.assertEqual(len(stops), 13)
            self.assertEqual(len(rms), 13)
            self.assertEqual(runs[0]["exclude"], ["12.*", "13.*"])
            self.assertEqual([c["cases"] for c in runs[1:]],
                             [[f"{g}.*"] for g in ("12.1", "12.2", "12.3", "12.4", "12.5",
                                                   "13.1", "13.2", "13.3", "13.4", "13.5", "13.6", "13.7")])
            self.assertTrue(all("." not in c["name"] for c in runs))
            self.assertEqual(drivers,
                             [{"agent": "duetto", "deflate": False},
                              {"agent": "duetto-deflate", "deflate": True}] * 13)

            # Explicit AUTOBAHN_SPLIT=0 runs one full container for both agents.
            docker_log.unlink()
            driver_log.unlink()
            res_full = subprocess.run(["bash", str(root / "tools/autobahn.sh"), "client"],
                                      cwd=root, env=dict(env, AUTOBAHN_SPLIT="0"),
                                      capture_output=True, text=True)
            self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
            full_runs = [e for e in (json.loads(line) for line in docker_log.read_text().splitlines())
                         if e["cmd"] == "run"]
            full_drivers = [json.loads(line) for line in driver_log.read_text().splitlines()]
            self.assertEqual(len(full_runs), 1)
            self.assertEqual(full_runs[0]["cases"], ["*"])
            self.assertEqual(full_runs[0]["exclude"], [])
            self.assertEqual(full_drivers,
                             [{"agent": "duetto", "deflate": False},
                              {"agent": "duetto-deflate", "deflate": True}])

            # Driver failure prints container diagnostics and removes the container.
            docker_log.unlink()
            driver_log.unlink()
            res_fail = subprocess.run(["bash", str(root / "tools/autobahn.sh"), "client"],
                                      cwd=root, env=dict(env, STUB_FAIL_AGENT="duetto-deflate"),
                                      capture_output=True, text=True)
            self.assertEqual(res_fail.returncode, 7)
            self.assertIn("OOMKilled=true", res_fail.stderr)
            self.assertIn("stub container failure log", res_fail.stderr)
            fail_events = [json.loads(line) for line in docker_log.read_text().splitlines()]
            self.assertEqual([e["cmd"] for e in fail_events], ["run", "inspect", "logs", "rm"])

            # Startup readiness failure skips drivers, prints diagnostics, and removes container.
            docker_log.unlink()
            driver_log.unlink()
            res_wait = subprocess.run(["bash", str(root / "tools/autobahn.sh"), "client"],
                                      cwd=root, env=dict(env, STUB_NC_FAIL="1"),
                                      capture_output=True, text=True)
            self.assertEqual(res_wait.returncode, 1)
            self.assertFalse(driver_log.exists())
            self.assertIn("nothing listening on port 9001", res_wait.stderr)
            self.assertIn("OOMKilled=true", res_wait.stderr)
            self.assertIn("stub container failure log", res_wait.stderr)
            wait_events = [json.loads(line) for line in docker_log.read_text().splitlines()]
            self.assertEqual([e["cmd"] for e in wait_events], ["run", "inspect", "logs", "rm"])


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
        self.assertIn("default: true", workflow)
        self.assertIn(
            "AUTOBAHN_SPLIT: ${{ (github.event_name != 'workflow_dispatch' || inputs.split_server) && '1' || '0' }}",
            workflow)

    def test_empty_tag_is_rejected(self):
        with patch.object(sys, "argv", ["gate", self.sha, "--tag", ""]), \
                patch.dict("os.environ", GITHUB_REPOSITORY="example/project"), \
                patch.object(release_gate, "verify", return_value="example"), \
                patch.object(subprocess, "run") as tag:
            with self.assertRaises(ValueError):
                release_gate.main()
            tag.assert_not_called()
