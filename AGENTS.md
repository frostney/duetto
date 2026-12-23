# Agent Instructions

## Hard Constraints

- **FreePascal only.** FPC 3.2.2, Delphi mode, flags centralised in
  `source/units/WS.Shared.inc`. Do not introduce another compiled language or
  repeat compiler directives per unit.
- **lwpt is the only toolchain entry point** — install, build, test, format
  all go through it. Do not add another build system (no Make/CMake for
  builds) and do not invoke `fpc` directly except as `fpc @lwpt.cfg`.
- **`lwpt.cfg` and `lwpt.lock` are generated** by `lwpt install`; never
  hand-edit them. `lwpt.toml` is the manifest you edit.
- **The `units` array in `lwpt.toml` lists only `source/units`** —
  lwpt discovers dep units through nested manifests. Keep
  `[format] exclude = [".lwpt/**"]` so the formatter never rewrites
  fetched modules.
- **Programs parse flags via lwpt's `cli` package** (`CLI.Options`,
  `CLI.Parser`, `CLI.Help`) — no hand-rolled `ParamStr` loops in
  `source/apps/`.
- **Layout is fixed:** library units in `source/units/` (namespaced
  `WS.*.pas`, tests co-located as `WS.*.Test.pas`), program entry points in
  `source/apps/`, one-off automation in `tools/`, E2E corpora in `tests/`.
- **`build/` and `tests/autobahn/reports/` are generated** — never commit
  them.
- **No new dependencies** beyond lwpt's `httpclient`, `testing`, and `cli`
  packages without explicit maintainer approval.
- **`WS.Protocol` owns all RFC 6455 rules.** Protocol behaviour (close
  codes, fragmentation, masking policy, UTF-8 failure) must not leak into
  the client, the server, or the apps.
- **Hot paths avoid the RTL/FCL.** Performance rivals C/Rust by design:
  prefer direct OS APIs and hand-rolled primitives on hot paths when a
  `wsbench` measurement justifies it — see the RTL policy in
  [docs/code-style.md](docs/code-style.md).

## Runtime / Commands

lwpt is the **released binary on PATH** (checksum-verified tarball from
lwpt's GitHub releases — see `docs/quick-start.md`); no sibling checkout,
no bootstrap. Dependencies resolve from the lwpt release tag that
`lwpt.toml` pins, which may trail the binary's version.

```bash
lwpt install         # resolve deps, regenerate lwpt.cfg + lwpt.lock
lwpt install --frozen  # CI mode: verify lockfile + committed modules, no network
lwpt format --check  # formatter gate (no flag = rewrite in place)
lwpt health          # complexity ceilings ([health] in lwpt.toml)
lwpt duplication     # clone ceiling ([duplication] in lwpt.toml)
lwpt build           # all programs (Linux, macOS, Windows)
lwpt test            # co-located unit suites (source/units/*.Test.pas)
./build/wsinterop    # live-socket battery (all platforms), exit 0 = pass
tools/autobahn.sh server   # Autobahn fuzzingclient vs wsecho (Linux + Docker)
tools/autobahn.sh client   # Autobahn fuzzingserver vs wsautobahn (Docker)
```

`lwpt --help` and `lwpt <command> --help` describe the commands; `lwpt run`
lists the project's tasks.

## Code Organization

| Path | Role |
| --- | --- |
| `source/units/` | Library: `WS.Clock` (monotonic deadline clock), `WS.Frame`, `WS.Utf8`, `WS.Handshake`, `WS.Url` (client ws/wss URL parsing), `WS.Deflate`, `WS.Protocol` (sans-I/O core), `WS.Client`, `WS.Transport(.Epoll/.NetworkFramework/.Iocp)`, `WS.Transport.PostQueue` (cross-thread post hand-off), `WS.Transport.TlsServer` (server TLS for the fd-owning transports), `WS.Server` (session layer) |
| `source/apps/` | Programs: `wsecho`, `wsprobe`, `wsinterop`, `wsbench`, `wsautobahn` |
| `tests/autobahn/` | Autobahn testsuite configs (reports/ is generated) |
| `tools/` | Cross-implementation checks, benchmarks, Autobahn runner |
| `docs/` | Architecture, quick-start, tooling, code style, deployment, companion HTTP, comparison |

Layering is strictly bottom-up — see [docs/architecture.md](docs/architecture.md).
`WS.Server` is a platform-neutral session layer over the `WS.Transport`
completion seam — epoll on Linux, Network.framework on macOS, IOCP on
Windows (docs/adr/0001..0003). Transports move bytes only; no RFC 6455
rule may live in one.

## Testing

- `lwpt test` discovers `source/units/*.Test.pas`; tests are co-located with
  the unit they cover and must keep providing regression value.
- `wsinterop` is the in-repo E2E battery (own client ↔ own server over real
  sockets, plus raw-socket protocol violations).
- The Autobahn suite is the external conformance net (`tools/autobahn.sh`,
  judged by `tools/autobahn-check.py`); CI runs it on every push to main —
  Docker on Linux (both directions), native Rosetta python-2.7 on arm64
  macOS (server direction).
- `tools/crosscheck.py` validates against the Python `websockets` reference
  implementation in both directions.
- Nothing in the test stack touches the external network; everything runs
  against local sockets (Docker for the Autobahn container).

## Safety / Boundaries

- Follow the [release flow](docs/deployment.md#release-flow) during
  `/create-release`. Create the local tag only through
  `python3 tools/release_gate.py <merge-sha> --tag <version>`.

- Never commit generated state: `build/`, `tests/autobahn/reports/`,
  `reports-macos/`, `.lwpt/tmp/`, `.lwpt/sessions/`, `.lwpt/workers/`,
  `.lwpt/install.lock`.
- Benchmarks (`wsbench`, `tools/benchmatrix.sh`) are measurement tools;
  never wire their numbers into CI assertions.
- Edit shared instructions in `AGENTS.md`; `CLAUDE.md` contains only `@AGENTS.md`.
- Human contributors follow [CONTRIBUTING.md](CONTRIBUTING.md) (merge
  gate, commit format); it links here for the constraints rather than
  repeating them.

<!-- known-good-route:agents:begin -->

## Agent skills

Generated from the `metadata.agents-role` and `metadata.agents-text` of the skills installed in `.agents/skills`. Edit outside the `known-good-route:agents` markers only.

Delivery (defaults, no `ORCHESTRATION.md`): entry points that develop, review, test or publish a change continue through `/deliver` to the `merged` endpoint. A defaulted setting gives way to a default stated in the person's standing global agent instructions.

- Always apply `agent-writing`: Lead with the answer in plain words, define or drop unfamiliar labels, keep the evidence, re-run the check behind a claim before correcting it, and end work handoffs with a Left open block.
- Start with `/code-review`: Review a PR, branch, or worktree for evidence-backed findings.
- Start with `/codebase-audit`: Audit a repository or subsystem for systemic engineering risks.
- Start with `/create-issue`: File a project-aligned GitHub issue from a short description.
- Start with `/create-pr`: Publish the current change as a pull request and bring it to ready for review.
- Start with `/create-release`: Prepare or publish a release through the repository's release workflow.
- Start with `/deliver`: Carry one feature, bug, issue, branch, or PR to its verified delivery endpoint.
- Start with `/implement`: Develop an issue or idea until its requirements are verified.
- Start with `/milestone-rush`: Complete one confirmed milestone, from its work items to its release.
- Start with `/roadmap-review`: Turn current project evidence into a verified version plan.
- Start with `/run-retro`: Review a workstream and agree process improvements.
- Start with `/test-against-spec`: Test a change against its requirements through the real interface.
- Start with `/update-pr`: Push new changes to an existing pull request and refresh its metadata.

<!-- known-good-route:agents:end -->
