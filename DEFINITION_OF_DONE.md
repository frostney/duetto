# Definition of Done

A change is done only when every applicable requirement below is
satisfied. A requirement may be marked not applicable only with a
recorded reason.

## Implementation

- The delivered behaviour matches its investigated issue or
  user-confirmed mini-spec, including non-goals and failure behaviour.
- The change satisfies the [AGENTS.md](AGENTS.md) hard constraints —
  in particular: protocol rules live in `WS.Protocol` only, and no new
  dependencies arrive without explicit maintainer approval.
- Hot-path deviations from the RTL are justified by a `wsbench`
  measurement per the RTL policy in
  [code-style.md](docs/code-style.md); no hand-rolled crypto.
- The solution is the smallest complete change; no unrelated
  refactoring rides along.
- Terminology matches [CONTEXT.md](CONTEXT.md).

## Tests and verification

- The universal project gate passes:

  ```sh
  lwpt install --frozen
  lwpt format --check
  lwpt agents --check
  lwpt health
  lwpt duplication
  lwpt build            # every program, on Linux, macOS and Windows alike
  lwpt test
  ```

- Focused tests covering the changed behaviour pass first, including
  negative paths (violations must close with the right code).
- `./build/wsinterop` passes when client, server, or protocol behaviour
  changed — on the platform whose transport the change touches, and on
  all native platforms with `WSINTEROP_REQUIRE_TLS=1` when server TLS is
  involved. This makes missing TLS prerequisites fail the battery.
- Protocol-behaviour changes anticipate the Autobahn suite: it runs on
  every push to main in both directions and a red or skipped suite
  blocks release; run `tools/autobahn.sh` locally (Linux + Docker) when
  the change plausibly affects conformance.
- `tools/crosscheck.py` passes when wire-level interop behaviour
  changed.
- No test is silently skipped, disabled, or weakened to obtain a pass.
- Markdown changes pass markdownlint
  (`npx markdownlint-cli2 "**/*.md"`, config
  `.markdownlint-cli2.jsonc`) — the PR `docs` job is blocking.
- Benchmark numbers inform the PR description where relevant but never
  become CI assertions.

## Documentation and decisions

- Documentation describes shipped behaviour only; planned behaviour
  stays in issues (current truth beats aspiration).
- Durable architecture decisions made (or reversed) by this change are
  recorded as ADRs under [docs/adr/](docs/adr/) in the implementation
  PR; existing ADRs stay immutable except link maintenance.
- [comparison.md](docs/comparison.md) claims affected by the change are
  re-verified or re-measured, never left stale.

## Review and handoff

- The diff has been self-reviewed against the issue or mini-spec,
  criterion by criterion.
- Open the pull request ready for review. Complete and triage the
  [Codex review](docs/tooling.md#code-review) before merging. A skipped
  review or a successful automation check cannot establish completion.
- Required CI checks pass before the squash-merge; deferred follow-up
  work is explicit, not hidden.
- A fix that alters concurrency or lifecycle behaviour (locks, deferred
  frees, close/teardown ordering, cross-thread signalling) gets a
  focused external re-review of the fix diff before the PR is declared
  clear. A green rerun of the automated gate (the `pr.yml` battery) is
  necessary but not sufficient for this class: the drop-when-drained
  race in #15 shipped past an 8x-green battery, and only review of the
  final state catches what the tests cannot make deterministic.
- The PR body reports the validation commands run and their results.

## Live verifier

The live verifier exercises `duetto` over real sockets and against
independent WebSocket peers (`wsinterop`, `tools/crosscheck.py` against
Python `websockets`, and the Autobahn conformance testsuite against
`build/wsecho` and `build/wsautobahn`). It runs before handoff and, for
a `merged` delivery, again on the merge commit on `main`.

### Before handoff

- **Protocol, framing, compression, client, server, or transport
  changes**:
  - Pass the universal project gate above, `./build/wsinterop` (with
    `WSINTEROP_REQUIRE_TLS=1` when TLS is involved), and
    `tools/crosscheck.py` when wire-level interop behaviour changed.
  - When the change can affect Autobahn conformance, build the test
    peers (`lwpt build wsecho wsautobahn`) and run
    `./tools/autobahn.sh server` and `./tools/autobahn.sh client`
    locally on Linux with Docker.
  - Confirm `.github/workflows/pr.yml` (`build-and-test` across Linux,
    macOS, and Windows plus `docs`) passes on the final PR head.
- **Docs- or tooling-only changes** that do not alter `source/`: confirm
  `npx markdownlint-cli2 "**/*.md"` and `.github/workflows/pr.yml` pass
  on the final PR head.

### After merge (`merged` delivery)

- Wait for `.github/workflows/ci.yml` to finish on the merge commit on
  `main` (or on a later `main` commit containing it if superseded).
- **Protocol, framing, compression, client, server, or transport
  changes**: confirm every `test` target (all six targets across Linux,
  macOS, and Windows, running `wsinterop` with
  `WSINTEROP_REQUIRE_TLS=1` and `tools/crosscheck.py`) and both Autobahn
  jobs (`autobahn` on Linux with Docker in both directions, and
  `autobahn-macos` on arm64 macOS) pass on the merge commit. A `merged`
  delivery is not complete while `autobahn` or `autobahn-macos` is
  pending or failing.
- **Docs-, benchmark-, or CI-only changes** that do not alter `source/`:
  confirm the merged files and passing `ci.yml` on `main`.

## Release readiness

- Verify the main push of [ci.yml](.github/workflows/ci.yml) on the
  release PR's merge commit before tagging. Use the
  [release gate](docs/deployment.md#release-flow) for the full platform
  matrix and the Autobahn suite in both directions.
- The release goes through `/create-release`: changelog lands before
  the tag, the tag is unprefixed SemVer matching `version` in
  `lwpt.toml` (see [deployment.md](docs/deployment.md)).
