"""Exercise the installer's failure boundaries without downloading a compiler."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


INSTALL = Path(__file__).with_name("install-macos-fpc.sh").resolve()


class MacOSCompilerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "github-path"
        self.stub("curl", 'printf "%s\\n" "$@" > "$RUNNER_TEMP/arguments"; echo bad > bottle.tar.gz')
        self.stub("tar", 'touch "$RUNNER_TEMP/unpacked"; exit 1')

    def stub(self, name, script):
        command = self.root / name
        command.write_text("#!/bin/bash\nset -eu\n" + script + "\n", encoding="utf-8")
        command.chmod(0o755)

    def install(self, target, **values):
        return subprocess.run(
            [str(INSTALL), target],
            env=dict(os.environ, RUNNER_TEMP=str(self.root), GITHUB_PATH=str(self.path),
                     PATH=f"{self.root}{os.pathsep}{os.environ['PATH']}", **values),
            capture_output=True, text=True, check=False, timeout=30,
        )

    def test_unknown_target_never_downloads(self):
        self.assertNotEqual(self.install("i386-darwin").returncode, 0)
        self.assertFalse((self.root / "arguments").exists())
        self.assertFalse(self.path.exists())

    def test_unavailable_bottle_never_builds_from_source(self):
        self.stub("curl", "exit 22")
        self.stub("brew", 'touch "$RUNNER_TEMP/brew-called"; exit 1')
        result = self.install("x86_64-darwin")
        self.assertEqual(result.returncode, 22)
        for name in ("brew-called", "unpacked", "github-path"):
            self.assertFalse((self.root / name).exists(), name)

    def test_each_cpu_has_its_own_pin_and_corrupt_download_stops_before_tar(self):
        urls = set()
        for target in ("x86_64-darwin", "aarch64-darwin"):
            result = self.install(target)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("FAILED", result.stdout)
            urls.add(next(line for line in (self.root / "arguments").read_text().splitlines()
                          if line.startswith("https://ghcr.io/")))
            self.assertFalse((self.root / "unpacked").exists())
            self.assertFalse(self.path.exists())
        self.assertEqual(len(urls), 2)

    def test_only_publish_the_required_compiler(self):
        self.stub("shasum", "cat >/dev/null")
        self.stub("xcrun", "echo /sdk")
        self.stub("tar", r"""
mkdir bin etc
cat >bin/fpc <<'FPC'
#!/bin/bash
case "$1" in
    -iV) echo "$VERSION" ;;
    -iTP) echo x86_64; exit "${CPU_EXIT:-0}" ;;
    -iTO) echo darwin ;;
esac
FPC
printf '#!/bin/bash\nexit "${CONFIG_EXIT:-0}"\n' >bin/fpcmkcfg
chmod +x bin/*
""")
        values = dict(VERSION="3.2.2")
        for target, extra in (("aarch64-darwin", {}), ("x86_64-darwin", {"VERSION": "3.2.4"}),
                              ("x86_64-darwin", {"CONFIG_EXIT": "1"}),
                              ("x86_64-darwin", {"CPU_EXIT": "1"})):
            self.assertNotEqual(self.install(target, **{**values, **extra}).returncode, 0)
            self.assertFalse(self.path.exists())
        ok = self.install("x86_64-darwin", **values)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertTrue((Path(self.path.read_text().strip()) / "fpc").is_file())
