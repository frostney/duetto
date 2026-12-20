# Tooling

## Executive Summary

- FPC **3.2.2** (Delphi mode) is the pinned compiler; the [lwpt](https://github.com/frostney/lwpt) **0.12.0 release binary** is the single toolchain entry point for install / build / test / format.
- The Autobahn testsuite runs via Docker (`crossbario/autobahn-testsuite`) through `tools/autobahn.sh`, judged by `tools/autobahn-check.py`.
- Lefthook runs `lwpt format` pre-commit; markdownlint and the PR workflow are the blocking gates.
- CI: `pr.yml` is the pre-merge gate (native Linux, macOS and win64), `ci.yml` (push to main) adds the per-arch platform matrix and the Autobahn suite, and `release.yml` publishes the GitHub Release when a version tag is pushed.
- Changelog generation is git-cliff from Conventional Commits (`cliff.toml`).

## Toolchain

| Tool | Version / source | Role |
| --- | --- | --- |
| FPC | 3.2.2 (apt, pinned Homebrew bottles or Windows installer) | compiler, Delphi mode via `source/units/WS.Shared.inc` |
| lwpt | 0.12.0 release binary (checksum-verified archive, pinned as `LWPT_VERSION` in CI) | build, test discovery, formatter, dependency install |
| Lefthook | ≥ 1.5 | pre-commit formatter hook (`lefthook install`) |
| Docker | any recent | Autobahn testsuite container |
| git-cliff | latest | changelog generation from Conventional Commits |

## Commands

```bash
lwpt install         # resolve deps, regenerate lwpt.cfg + lwpt.lock
lwpt install --frozen  # CI mode: verify lockfile + committed modules, refuse network
lwpt format          # rewrite Pascal sources in place
lwpt format --check  # CI form: exit non-zero on drift (the hook rewrites in place)
lwpt agents --check  # CI form: the generated AGENTS.md block must be current
lwpt health          # complexity ceilings from [health] in lwpt.toml
lwpt duplication     # clone ceiling from [duplication] in lwpt.toml
lwpt build [target]  # binaries land under build/
lwpt test            # discovers source/units/*.Test.pas
./build/wsinterop    # live-socket E2E battery
./build/wsbench      # component benchmarks (measurement only — never a CI assertion)
tools/benchmatrix.sh # cross-implementation benchmark matrix (see Benchmarks)
tools/crosscheck.py  # validate against Python websockets, both directions
```

Run `wsinterop` on native hardware when its verdict matters:
Rosetta-translated x86_64 Linux VMs (OrbStack/UTM amd64 machines on
Apple Silicon) intermittently fail `recv`/`send` with `EFAULT` on valid
buffers — a translation-layer artifact, diagnosed against a native
arm64 VM on the same kernel — and the stress section reports it as a
mid-echo drop. The comment above the stress constants in
`source/apps/wsinterop.pas` carries the full evidence.

## Autobahn testsuite

Industry conformance fuzzing, run in both directions via
`crossbario/autobahn-testsuite` (Docker):

```bash
tools/autobahn.sh server   # suite fuzzes build/wsecho (Linux only: Docker host networking)
tools/autobahn.sh client   # suite's fuzzingserver fuzzes build/wsautobahn
```

- Configs live in `tests/autobahn/*.json`; reports land in
  `tests/autobahn/reports/` (gitignored; uploaded as a CI artifact).
- The server direction tests two `wsecho` instances: with deflate
  (agent `duetto`) and without (agent `duetto-nodeflate`).
- The client direction runs `wsautobahn` twice: agent `duetto` and agent
  `duetto-deflate` (permessage-deflate offered).
- Pass `--direction=client`, `server` or `server-macos` to
  `tools/autobahn-check.py` with one or more `index.json` paths.
  Each report must include both expected agents. Together the reports
  must cover all 517 cases in suite 25.10.1 exactly once per agent.
  Only the agent without compression skips cases 12 and 13 (216
  UNIMPLEMENTED results with OK close). Three informational cases
  require INFORMATIONAL for both outcomes. Remaining cases require
  OK for both outcomes, with NON-STRICT behaviour allowed only on the
  server. Update the case inventory when changing the suite version.
- Each invocation creates a fresh directory under the reports root.
  Linux server runs retain the log and `memory.csv` alongside each
  report. The CSV samples the last printed case, container usage and
  peak (when cgroup v2 exposes them), the test process's RSS and high
  water mark, and each server's RSS and lifetime high water mark. The two servers
  persist across all parts. A peak can occur between samples.
  The last case gives timing context and does not establish the cause.
- By default (`AUTOBAHN_SPLIT=1`, also the default on CI), both Linux
  server and client directions split base cases (`1.*`–`10.*`) and each
  compression subgroup (`12.1`–`12.5`, `13.1`–`13.7`) into fresh suite
  processes (with the two `wsecho` servers persisting across all 13
  server parts), bounding `wstest` RSS well below the runner's 15 GiB
  limit (observed <= 1.79 GiB per server subgroup vs 14.3 GiB for all of
  `12.*`, 15.7 GiB OOM in server `13.4.17`, and 14.0 GiB OOM in single-
  process client `fuzzingserver`). Pass `AUTOBAHN_SPLIT=0` (or
  `split_server=false` on a manual CI run for the server direction) to
  run a single-process comparison, and `AUTOBAHN_REQUIRE_MEMORY=1` when
  complete cgroup memory samples must be mandatory. Each direction still
  has 20 minutes.

## Benchmarks

Measurement tools only — never wire their numbers into CI assertions.
Build in release mode first (`lwpt build --mode release`); a dev build
keeps range and overflow checks on, and `wsbench`'s banner says which
one is running.

- `./build/wsbench` measures components and a socket-free round trip.
  It compresses an ordered stream with and without context takeover,
  checks the decoded bytes of all 201 messages and primes a fresh
  inflater with message zero before timing the remaining 200. The
  round trip checks both callback payloads before timing and echoes
  the received bytes. Byte rates use binary units.
- `tools/codecbench.py` measures server resident memory and echo
  latency on Linux loopback. Use Python 3.11+ with `websockets==17.1`.
  Raise the open-file limit above the connection count and allow several
  GiB for each process at 10,000 connections. It starts a fresh local
  `wsecho` for each trial, alternates the order within pairs, and emits
  one JSON record per process. The `--plain` control disables compression.
  With `--burst` the first payload is 2 MiB and the next comes after
  six idle seconds. Both echoes must match byte for byte.

  ```sh
  SERVER_CPU=2 CLIENT_CPU=4 python3 tools/codecbench.py --connections 10000 --pairs 4
  SERVER_CPU=2 CLIENT_CPU=4 python3 tools/codecbench.py --connections 10000 --plain
  SERVER_CPU=2 CLIENT_CPU=4 python3 tools/codecbench.py --connections 32 --burst --pairs 3
  ```

- `tools/seambench.py`: controlled alternating throughput harness over
  uWebSockets `load_test` (and `load_test_ssl` with `--ssl`). Uses pure
  Python 3 stdlib, runs a pre-flight byte-exact RFC 6455 binary and text
  echo check on every server before timing, pins server and generator
  with `--server-cpu`/`--client-cpu` (or `--auto-quiet-cores N` to scan
  `/proc/stat` and pick the two quietest physical cores sharing an L3
  cache), supports time-symmetric counterbalanced ABBA/BAAB blocks
  (`--order-mode abba --size-outer`), enforces complete 4-second window
  counts (`--min-windows 3`: 1 ramp plus 2 post-ramp windows, rejecting
  incomplete trials and logging any `--max-incomplete-retries` attempts
  in `invalid_records` independent of score), records per-trial SMT
  sibling utilization, CPU frequency, load average, and `%steal`, and
  computes same-binary controls plus Student-t and bootstrap 95%
  confidence intervals on paired block differences when at least two
  blocks are run (`--control-pair`, `--compare-groups`).

  ```bash
  python3 tools/seambench.py \
    --load-test ~/src/uWebSockets/benchmarks/load_test \
    --auto-quiet-cores 10 --order-mode abba --size-outer --groups 8 \
    --sizes 20 1024 \
    --variant 0.1.0=/path/to/wsecho-0.1.0 \
    --variant 0.3.0=/path/to/wsecho-0.3.0 \
    --variant 0.1.0-ctrl=/path/to/wsecho-0.1.0 \
    --variant 0.3.0-ctrl=/path/to/wsecho-0.3.0 \
    --control-pair 0.1.0 0.1.0-ctrl --control-pair 0.3.0 0.3.0-ctrl \
    --compare-groups 0.1.0,0.1.0-ctrl 0.3.0,0.3.0-ctrl \
    --out-json results.json --out-csv results.csv
  ```

- `tools/latbench`: single-threaded Tokio concurrent latency client
  (`ws://` and CA-verified `wss://` via `--ca-cert=PEM`, `TCP_NODELAY`
  on every socket). Build with `cargo build --release --locked`
  (`Cargo.lock` is committed; requires `rustc` 1.89+ and a C compiler for
  `aws-lc-sys`, with `cmake` as fallback on targets without direct `cc`
  builds) and run unit and loopback tests with `cargo test --locked`
  (requires the `openssl` CLI on `PATH` for ephemeral loopback `wss://`
  certificates; works with macOS system LibreSSL and OpenSSL 3/4). Supports
  closed-loop (`--rate=0`, 1 in-flight message per connection) and paced
  aggregate rates (`--rate=N`), validates finite representable timing
  arguments before connecting, bounds setup/measurement/close with
  `--io-timeout` (default 2 s, rejecting incomplete runs with non-zero
  exit and no JSON output), records latency for every request admitted
  during `[warmup_end, measure_end)` (draining late replies within
  `--io-timeout` while excluding warmup replies that finish after
  `warmup_end`), verifies every echoed payload byte for byte, and prints
  one JSON record with exact `p50`/`p90`/`p95`/`p99`/`p99.9` round-trip
  latency plus separate completion-window throughput
  (`completed_messages` and `throughput_msg_s`).

  ```bash
  taskset -c 8 tools/latbench/target/release/latbench \
    --url=ws://127.0.0.1:9001/ --conns=100 --size=1024 \
    --warmup=2 --duration=8 --rate=0
  ```

- `tools/iocpbench.py`: pure Python 3 stdlib `asyncio` memory harness
  for 10,000 idle connections on Windows (`ProactorEventLoop`/IOCP) and
  Linux (`epoll`). Verifies every HTTP 101 `Sec-WebSocket-Accept`
  header, records idle memory via Win32 `K32GetProcessMemoryInfo`
  (`WorkingSetSize`, `PrivateUsage`, `QuotaNonPagedPoolUsage`) and
  `GetProcessHandleCount` on Windows or `/proc/<pid>/smaps_rollup` and
  `/proc/<pid>/fd` on Linux, runs a byte-verified active echo sweep
  across all connections with bounded `--startup-timeout` and
  `--io-timeout` deadlines, rejects duplicate variant labels, reaps
  child servers on startup failures, and uses distinct `127.0.0.x`
  client addresses plus `SO_LINGER(1, 0)` to avoid ephemeral-port
  exhaustion across rotated trials.

  ```bash
  python3 tools/iocpbench.py \
    --variant no-pool=wsecho-nopool.exe \
    --variant slab-pool=wsecho-pool.exe \
    --variant head=build/wsecho.exe \
    --connections 10000 --pairs 3 --out-json iocp-results.json
  ```

- `tools/benchmatrix.sh` — uWebSockets `load_test` (100 connections)
  against duetto's `wsecho`, the reactor-shaped `tokio-websockets` echo
  in `tools/tokio-ws-echo`, the tungstenite echo in `tools/rust-echo`,
  an optional uWebSockets `EchoServer`, and the Python `websockets` echo
  in `tools/pyecho.py`, then a permessage-deflate pass driven by
  `tools/deflbench.py`. Every path is an environment override
  (`LOAD_TEST`, `DUETTO`, `TOKIO_WS_ECHO`, `RUST_ECHO`, `UWS_ECHO`,
  `PYTHON`); missing contenders are reported as skipped, and a run that
  produced no samples says so instead of scoring 0. Each score is the
  best full 4-second `load_test` window after the ramp-up (two per run
  at the default `DUR=14`). `SERVER_CPU` / `CLIENT_CPU` (Linux) pin the
  server and the generator with `taskset`: the same
  core for both reproduces the shared-core setup, separate physical
  cores stop the generator competing with the server. Needs GNU
  `stdbuf` and `timeout` (`gstdbuf` / `gtimeout` on macOS); the deflate
  pass needs Python `websockets` 14 or newer.

```bash
LOAD_TEST=~/src/uWebSockets/benchmarks/load_test \
  SERVER_CPU=2 CLIENT_CPU=4 tools/benchmatrix.sh
```

## CI

- **`.github/workflows/pr.yml`** — every PR: the full battery
  (`install --frozen` → `build` → `test` → `wsinterop`) on Linux, macOS,
  and win64 runners plus format-check and a blocking markdownlint job.
  The authoritative pre-merge gate; i386-win32 stays post-merge. Every
  leg — Windows included — verifies against the committed lockfile with
  `install --frozen` (lwpt 0.5.1 made the frozen digests
  platform-independent: the constraint fingerprint, the tree-hash
  content, and its fold order, lwpt#168).
- **`.github/workflows/ci.yml`** — push to main: native test matrix
  (x86_64/aarch64 Linux and macOS, x86_64/i386 Windows) plus the full
  Autobahn suite with report artifacts. Every leg builds the full program set and runs the
  unit suites, then runs wsinterop and `tools/crosscheck.py` against the
  python `websockets` reference. On
  arm64 macOS the `autobahn-macos` job additionally runs the full
  fuzzingclient battery natively (Intel python-2.7 under Rosetta — the
  Autobahn container needs Docker, which GitHub's macOS runners lack),
  giving the Network.framework transport the same Autobahn net as
  epoll; the client direction stays on the Linux job.
- **`.github/workflows/bench-windows-iocp.yml`**: manual
  `workflow_dispatch`-only measurement workflow on `windows-latest`
  (`x86_64-win64`). Builds release `wsecho.exe` (and optionally the
  pre-slab-pool `6a1251e` and slab-pool `dcb5af8` revisions for direct
  comparison), runs `tools/iocpbench.py` at 10,000 connections, and
  uploads the raw JSON and host environment report as a workflow
  artifact. Never triggered by pushes or pull requests and never asserts
  performance thresholds.
- **`.github/workflows/release.yml`** — version tag push: runs
  `tools/release_gate.py` to verify the main-push `ci.yml` run and check
  the tag against `version` in `lwpt.toml`, then publishes the GitHub
  Release with that version's `CHANGELOG.md` section as its notes. It
  builds nothing and attaches no assets, because consumers resolve
  duetto from the tag (see [deployment.md](deployment.md)).

The macOS jobs use `tools/install-macos-fpc.sh` to install FPC 3.2.2 from
a [pinned Homebrew formula](https://github.com/Homebrew/homebrew-core/blob/94c30bd1ad2d70aee21702e42d84ec7519a277c8/Formula/f/fpc.rb).
The installer verifies the archive digest and checks the compiler version,
CPU and OS before adding it to the job path.

All native test jobs set `WSINTEROP_REQUIRE_TLS=1`. The OpenSSL command on
PATH creates two temporary server identities, a signing CA and an unrelated
CA. Tests set client trust for the connection on Windows and macOS and
exercise certificate rotation. They leave the system trust store alone.
The macOS transport uses Network.framework and Windows uses SChannel.

The test, Autobahn, and manual Windows memory jobs use [setup-lwpt](https://github.com/frostney/setup-lwpt)
to verify and install the release named by `LWPT_VERSION`. The action
revision is pinned separately by commit. When updating it, change all
five calls in `pr.yml`, `ci.yml`, and `bench-windows-iocp.yml` together. The workflows install FPC
first. On Windows the action selects the compiler and units for the
CI job's `target` or the PR job's `fpc-win-target` from that installation.
Each job still verifies the committed modules and lockfile with
`lwpt install --frozen`.

### Dependency layout note

The `httpclient` / `testing` / `cli` deps are fetched from the
`frostney/lwpt` release tag with `include = ["packages/<name>/**"]`
filters, which preserve the `packages/<name>/` prefix inside
`.lwpt/modules/<name>/`. lwpt discovers each dep's units through
its nested manifest, so the project's own `units` array lists only
`source/units`. Dep test files are still excluded at fetch time (they
would otherwise enter `lwpt test` discovery), and `.lwpt/**` is carved
out of the formatter's scope.

## CI experimentation (spike pattern)

For anything that can only be validated in the runner environment
(toolchain provisioning, OS-specific behaviour, runner quirks), use a
**spike branch** instead of iterating on a real PR:

1. Branch `spike/<topic>` off main; commit a dedicated workflow with
   `on: push: branches: [spike/**]` so every push self-triggers — and a
   header banner marking it **never-merge**.
2. Iterate on the real runner; keep each push a single hypothesis.
3. Record the verdict and evidence (run links, key log lines) on the
   driving issue — the spike's output is knowledge, not code.
4. Graduate a validated recipe via a clean PR from main; **delete the
   spike branch with the verdict** (the workflow stays armed until the
   branch dies).

Proven by the native-Autobahn spike (issue #10, run 29694505585:
recipe validated in five pushes, graduated as the `autobahn-macos`
job).

## Windows without Windows (Wine)

`tools/win32-wine.sh` cross-compiles a program for i386-win32 and runs
it under Wine 8, both inside Docker (OrbStack or Docker Desktop, any host
architecture — the images are emulated where needed):

```bash
tools/win32-wine.sh                  # build the two images if missing, run wsinterop
DUETTO_WIN32_PUBLISH=9001 tools/win32-wine.sh wsecho --port=9001  # reachable on 127.0.0.1:9001
DUETTO_WIN32_REBUILD=1 tools/win32-wine.sh
```

The whole `wsinterop` battery — the IOCP transport, WinSock2 client,
the limits section — passes under Wine in about 20 seconds after the
one-off image builds (`duetto-win32-cross:3.2.2`, an FPC 3.2.2 cross
toolchain built from the checksum-verified source tarball, ~2 minutes;
`duetto-wine32:bookworm`, Wine on 32-bit Debian with its prefix
pre-created). It is the fast pre-push loop for anything touching
`WS.Transport.Iocp`, and it reproduces IOCP-specific behaviour the
other transports do not show (a dropped connection keeps draining
input behind its FIN until its close-drain deadline, for one). It is
not a substitute for the CI legs:
real kernel, SChannel, and win64 only run there — Wine's SChannel is
absent, so `wss://` stays untested locally, and win32 is the only Wine
target because Wine's win64 needs a 64-bit userland the i386 image
does not carry.

## Code review

Codex reviews the committed diff for the pull request. Record the head
SHA, the review result and the disposition of every finding. Check fixes
on the final revision, including a focused review of lifecycle and
concurrency changes. A skipped, incomplete or earlier review cannot
clear the change.

The [automation list](../.github/delivery/review-automations.json) is
empty because this review runs outside GitHub checks. The feedback
helper still inventories review comments and open threads. Its result
alone cannot establish that the Codex review ran. Triage any additional
bot comments like other feedback.

## Markdown

markdownlint-cli2 (config: `.markdownlint-cli2.jsonc`) lints the
committed Markdown files not listed in that config's `ignores` (fetched
skills, `CHANGELOG.md` and the like are excluded); the PR `docs` job is
blocking.
