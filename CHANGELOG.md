# Changelog

All notable changes to duetto are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); entries are generated from Conventional Commits by git-cliff.

## [0.10.2] - 2026-12-20

### Bug Fixes

- bound established wss:// reads via TransportSecurityReadBounded (#155)

### Internal

- refresh project Agent Skills and pin updater to a22f1ec0 (#137)
- bump softprops/action-gh-release from 3.0.3 to 3.0.6 (#132)
- bump DavidAnson/markdownlint-cli2-action (#133)
- bump actions/upload-artifact from 7.0.1 to 7.0.2 (#115)

### Performance

- remove HandleData exception frame and complete #4 benchmarks (#154)

## [0.10.1] - 2026-12-16

### Bug Fixes

- verify Pong payload and post-ping echo, and sweep upgrade close splits (#150)

## [0.10.0] - 2026-12-16

### Bug Fixes

- handle BFINAL deflate blocks, UTF-8 close reasons, and RFC negotiation details (#140)

### Internal

- split client compression subgroups per process to prevent wstest OOM (#147)
- install LWPT with the shared release action (#145)
- synchronize server bad-close probe before reading flags (#143)
- split server compression subgroups per process to prevent wstest OOM (#141)
- enforce conformance and release gates and validate wsecho startup (#139)
- publish the weekly skills refresh as the skills App so its pull request checks run (#136)
- refresh project Agent Skills and move the weekly refresh to known-good-route 8ee85dc (#135)

### New Features

- harden transport lifecycle invariants and add output drain notifications (#144)
- unify upgrade close handling, expose peer close status, and add OnFragment (#142)
- enforce TLS handshake deadlines and fix connection timing and Windows TLS coverage (#138)

### Performance

- verify ordered benchmark input, trim idle codec scratch, and add LazyDeflate (#146)

## [0.9.0] - 2026-12-02

### Bug Fixes

- reject mid-fragment data sends and oversize control payloads (#129)
- add hysteresis and idle trim to >512 KiB buffer shrink (#130)
- poll inbound socket before idle timeout close (#101) (#128)
- guard TlsRead against SIGPIPE on Linux (#79) (#127)
- **Breaking:** 0.8.0 post-release audit cleanup and CI stability (#131)
  — Run now raises EWSTransport (sticky) on fatal reactor or listener failure across all three transports; server AddHeader/ResponseHeaders now reject reserved headers and duplicate non-Set-Cookie headers (returning 403 on bad ResponseHeaders); client AddHeader rejects duplicate names, ASCII control chars, Content-Length and Transfer-Encoding; conflicting TlsOptions (CaFile with TrustAnchorsPem, or ClientPkcs12Path with ClientPkcs12) raise; and client subprotocol negotiation rejects unoffered Sec-WebSocket-Protocol responses (introduced in 0.8.0).

## [0.8.0] - 2026-12-01

### Documentation

- update architecture, benchmarks, deployment, and ADRs for 0.8.0 (#125)

### New Features

- Happy Eyeballs v2, custom headers/subprotocols, TlsOptions, fragments, Linux SIGPIPE shield (#124)
- PeerAddress, Ping, subprotocol/101 headers, streaming fragments, ReloadTls (#123)
- ID-safe Post, coalesced Wake, PendingOutput, O(1) ConnMap (#121)

### Performance

- macOS #108/gather/pipeline, IOCP pools/GQCSEx/#99, epoll #101/#48/#47 (#122)
- fast UTF-8/masking, buffer shrink, idle sweeper, WS.Shared.inc (#119)

## [0.7.0] - 2026-11-27

### Bug Fixes

- stop macOS serving connections before your handlers are set (#111)

### Documentation

- import AGENTS.md through a regular CLAUDE.md (#112)

### Internal

- take httpclient, testing and cli from lwpt 0.10.0 (#117)
- refresh project Agent Skills (#109)
- builds use lwpt 0.8.0 and its v4 lockfile (#110)
- take the wsinterop battery out of analysis scope and lower the file ceilings (#105)
- add grilling, domain-modeling and codebase-design (#96)

## [0.6.0] - 2026-10-04

### Bug Fixes

- send an owed keepalive ping before judging the idle bound (#83)
- accept IPv6, userinfo and query-only ws URLs, send a correct Host and resolve IPv4 and IPv6 (#94)
- bound connect, handshake and close, and survive resets, TLS errors and EINTR (#91)
- bound the plaintext close drain and silence completions after SubmitClose (#84)
- let OnMessage answer a message before a failing frame's close (#87)
- stop truncating long handshakes and answer 431 past the header cap (#86)

### Documentation

- document the resource bounds, session clocks and close-drain budget (#90)

### Internal

- refresh project Agent Skills (#93)
- bump softprops/action-gh-release from 2.6.2 to 3.0.3 (#78)
- pin the project-skills caller to known-good-route c2c76e4 (#92)

### New Features

- add --bind and passphrase sources outside the command line (#85)
- **Breaking:** pass OnUpgradeRequest a mutable upgrade context (#89)
- **Breaking:** contain handler exceptions behind OnError (#88)
  — a raising OnClientClose no longer propagates out of Run (epoll, IOCP) or terminates the process (Network.framework); it is reported to OnError (reverses #58). Drops inside a Post proc are now deferred until it returns, as inside OnMessage.

## [0.5.1] - 2026-10-03

### Bug Fixes

- pass C bools to Network.framework as 0/1 (#75)

### Internal

- refresh project Agent Skills (#77)
- publish a GitHub Release for each version tag (#76)

## [0.5.0] - 2026-09-27

### Bug Fixes

- drive every deadline from a monotonic clock (#71)
- accept a compressed message exactly at the cap (#70)
- make the benchmark tooling runnable and accurate (#52)
- release on a raising OnClientClose, and pair it at Destroy (#58)
- bound the reads one readiness event takes (#53)
- audit correctness batch — inflater truncation, server teardown, wss reads, close codes (#33)
- keep the inflate window free of memory the peer never sent (#50)

### Documentation

- re-measure on the optimised build (#57)

### Internal

- use the shared excludeVendoredSkills instead of inline logic (#69)
- stop reviewing vendored Agent Skills, keep project-authored ones (#67)
- refresh project Agent Skills (#65)
- pin the skills updater to the hosted-runner fix (#64)
- refresh project Agent Skills and adopt the consolidated delivery loop (#36)
- run the battery as section procedures (#60)
- enforce analysis ceilings, require TLS coverage, pin actions, fix docs drift (#35)
- run the PR workflow for stacked pull requests (#59)
- bump lwpt to 0.7.0 (#31)

### New Features

- run the win32 battery under Wine in Docker (#51)
- resource bounds, peer clocks and transport accept/close hardening (#34)
- optional bind address and OnUpgradeRequest handshake hook (#32)

### Performance

- gather-write sends on the epoll transport (#56)
- fewer payload copies on the hot path (#55)

## [0.4.0] - 2026-08-14

### Documentation

- retro hardening — concurrency re-review rule + spike pattern (#18)

### Internal

- graduate native Autobahn onto the arm64 macOS merge leg (#17)

### New Features

- implement all remaining open issues (#19–#26) on lwpt 0.6.0 (#27)

## [0.3.0] - 2026-07-19

### Bug Fixes

- defer protocol-failure drops until pending output drains (#15)

### New Features

- Windows support — WinSock2 client, IOCP transport, win64+win32 CI (#14)

## [0.2.0] - 2026-07-19

### Internal

- scope the x86_64-darwin leg to build + unit suites (#12)

### New Features

- completion-shaped transport seam + Network.framework macOS transport (#9)

## [0.1.0] - 2026-07-19

### Bug Fixes

- post-merge review triage for #1 (#5)
- text echo check broke when the probe string was renamed
- guard SSE2 masking bench behind x86_64 Linux

### Documentation

- add VISION, Definition of Ready, and Definition of Done (#7)

### Internal

- upgrade to lwpt 0.2.0 and prepare the 0.1.0 release (#1)
- rename project from lwws to duetto
- install lwpt from its release instead of bootstrapping a checkout
- consume lwpt and its packages from the 0.1.0 release
- parse flags via lwpt's cli package
- add PR gate and main-branch workflows
- add Autobahn testsuite integration in both directions
- adopt known-good-route project structure
- split source into source/units and source/apps
- import lwws prototype spike


