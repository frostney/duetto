# duetto vs Rust, Python, C++ — measured where possible, honest where not

The 2026-09-25 Linux runs compare echo servers on Zen 5. The 2026-12
sections below cover the 2026-12-16 transport re-baseline,
`tokio-websockets`, concurrent `p50`/`p99` latency, `wss://` TLS, and
10,000-connection resident memory on Linux and native Windows IOCP,
followed by the 2026-12-20 admission-window latency runs on the merged
tree. Each section names its own host; compare rows only within one
experiment. The analytical section draws on documentation and published
benchmarks.

## Environment (read this first)

AMD Ryzen AI MAX+ 395 (Zen 5, 16 cores / 32 threads), Linux 7.0, loopback
only. The machine is shared with other work: runs were started only
after the 1-minute load average had stayed under 1 for two minutes, and
differences under ~3% should be read as noise. duetto: FPC 3.2.2,
`lwpt build --mode release` (`-O4 -dPRODUCTION`). tungstenite 0.21.0
built by rustc 1.98.1 (release, LTO). CPython 3.12.3 with `websockets`
16.0. uWebSockets `load_test` and `EchoServer` from uWebSockets 589c282
(gcc `-O3`, no SSL, epoll).

duetto's component numbers come from `./build/wsbench` and the
cross-implementation tables from `tools/benchmatrix.sh` (see
[tooling.md](tooling.md#benchmarks)). The stage-by-stage table, the
uWebSockets reference rows, the io_uring check and the starvation probe
used one-off scripts with the same `load_test` invocation and pinning.

Two pinnings, both with `taskset`:

- **Separate cores** — server on CPU 2, generator on CPU 4 (two physical
  cores). The generator no longer competes with the server; this is the
  shape of a real deployment and the headline table below.
- **Shared core** — server and generator both on CPU 2. The methodology
  of the previous edition of this page (a 1-vCPU sandbox); kept because
  it stresses scheduling behaviour the separate-core run hides.

`load_test` reports one throughput sample every 4 s and the first covers
the ramp-up; each score below is the best of the two full 4-second
windows that follow it.

## Component benchmarks (duetto internals, `wsbench`)

The 2026-09 Linux and 0.8.0 macOS component tables retain unaffected
medians from three release runs. The old decoder replayed the last block
of a context-takeover stream without its history. All 200 replies had
the right length, but none matched the input. The old round trip counted
callbacks and echoed the original buffer. Use the
[checked measurements](#compression-on-linux-arm64) below for these
operations. The tables label rates computed with powers of 1024 in
binary units.

| Subject | Result |
|---|---|
| Masking — naive byte loop | 3.3 GiB/s |
| Masking — UInt64 XOR (the portable path) | 57.7 GiB/s |
| Masking — SSE2 | 92.0 GiB/s |
| Payload copy, 16 KiB — RTL `Move` / `MovePayload` (libc `memcpy`) | 45.3 / 185.9 GiB/s |
| Payload copy, 256 KiB — RTL `Move` / `MovePayload` | 43.3 / 150.5 GiB/s |
| Masked chunk into a buffer, 16 KiB — copy then unmask / `ApplyMaskCopy` | 61.4 / 90.2 GiB/s |
| Masked chunk into a buffer, 256 KiB — copy then unmask / `ApplyMaskCopy` | 59.7 / 97.5 GiB/s |
| Frame header parse (mixed 7/16-bit lengths) | 174 M frames/s |
| UTF-8 — ASCII fast path | 6.0 GiB/s |
| UTF-8 — pure Höhrmann DFA | 0.95 GiB/s |
| UTF-8 — mixed CJK/ASCII | 0.75 GiB/s |
| Opening handshake (parse + respond) | 773 k/s (1.3 µs each) |

The 2026-09 table above preceded the `0.8.0` kernel series (64-byte unrolled
ASCII UTF-8 validation, paired AArch64 `ldp`/`stp` masking, Windows x86_64
SSE2 + `msvcrt.dll` `memcpy`, and gather sends on macOS Network.framework
and Windows IOCP).

### 0.8.0 component benchmarks (2026-12-01, Apple M5 Max)

Median of three release runs (`lwpt build --mode=release wsbench && ./build/wsbench`)
on Apple M5 Max (`aarch64-Darwin`, FPC 3.2.4, `0.8.0` commit `682492a` —
different hardware from the Zen 5 Linux tables above, reported separately):

| Subject | Result (median of 3) |
|---|---|
| Masking — naive byte loop | 1.78 GiB/s |
| Masking — UInt64 XOR | 51.52 GiB/s |
| Masking — AArch64 `ldp`/`stp` | **69.47 GiB/s** |
| Payload copy, 16 KiB — RTL `Move` / `MovePayload` | 94.8 / 87.8 GiB/s |
| Masked chunk into a buffer, 16 KiB — copy+unmask / `ApplyMaskCopy` | 54.1 / **95.9 GiB/s** |
| Masked chunk into a buffer, 256 KiB — copy+unmask / `ApplyMaskCopy` | 37.1 / **85.2 GiB/s** |
| Frame header parse (mixed 7/16-bit lengths) | 137.4 M frames/s |
| UTF-8 — 64-byte unrolled ASCII fast path | **77.81 GiB/s** |
| UTF-8 — pure Höhrmann DFA | 2.06 GiB/s |
| UTF-8 — mixed CJK/ASCII | 0.84 GiB/s |
| Opening handshake (parse + respond) | 829 k/s (1.2 µs each) |

### Historical protocol loop

The 2026-09 series below used the old callback-counting loop. These
medians describe the change in that loop only. They cannot establish
the cost of echoing the received bytes.

| Payload | Before | After | Change |
|---|---|---|---|
| 64 B | 12.29 M/s | 13.01 M/s | +6% |
| 1 KiB | 5.68 M/s | 8.40 M/s | +48% |
| 16 KiB | 509 k/s | 956 k/s | +88% |
| 256 KiB | 19.8 k/s | 30.3 k/s | +53% (25.0–31.3 k/s run to run) |

"Before" is main with `wsbench`'s clock fixed. The previous edition's
2.35 M round trips/s at 64 B was mostly its timer: the loop read
`SysUtils.Now` every iteration, and on this machine that build read
3.1 M/s where the fixed clock reads 12.3 M/s. Even a precise clock costs
when read every iteration, because FPC's `clock_gettime` is a raw
syscall: back to back on one core, reading it every iteration gave
7.1 M/s at 64 B and reading it once per 256 iterations (what the loop
now does) 12.1 M/s — about 40% of each iteration had been the clock.

### Compression on Linux ARM64

These measurements used FPC 3.2.2 release builds on a shared Linux
ARM64 VM. Treat them as a local baseline. The VM cannot resolve the
2% throughput budget in [#4](https://github.com/frostney/duetto/issues/4)
(resolved on bare-metal x86_64 Linux in the
[2026-12 follow-up measurements](#2026-12-follow-up-measurements-issue-4)
below).

`wsbench` verified all 201 messages of 677,022 bytes in order in both
modes. The timed decoder started with the first block already decoded.
Both protocol machines checked their received bytes before timing.
Medians of eight runs pinned to one virtual CPU follow.

| Ordered stream | Compress, MiB/s in | Inflate, MiB/s out |
| --- | ---: | ---: |
| Context takeover | 206.7 | 682.5 |
| No context takeover | 219.5 | 767.4 |

| Full protocol echo | 64 B | 1 KiB | 16 KiB | 256 KiB | 1 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Round trips/s | 11.94 M | 5.28 M | 575 k | 30.0 k | 7.5 k |

The same harness on the old buffer policy gave 688.0 and 809.3 MiB/s
for the two decode modes. Across eight alternating pairs the context
takeover change ranged from −7.8% to +9.9%. The median paired change
without takeover was −7.0% (range −12.6% to +8.0%). Reuse avoids
repeated growth, but these runs do not establish a throughput gain.

#### First use and idle recovery

The [connection benchmark](tooling.md#benchmarks) held 10,000 local
connections open with the server and Python client on separate virtual
CPUs. The client negotiated compression on every connection in the
first two rows. Server resident memory comes from `smaps_rollup`.
An active connection has completed one 23-byte binary echo.

| Server RSS (MiB) | After upgrade | 100 active | 1,000 active | 10,000 active |
| --- | ---: | ---: | ---: | ---: |
| Eager (default) | 1,749 | 1,752 | 1,780 | 2,063 |
| Lazy | 18 | 38 | 222 | 2,060 |
| Compression off | 18 | 18 | 18 | 18 |

| Echo latency (µs) | First p50 | First p99 | Second p50 | Second p99 |
| --- | ---: | ---: | ---: | ---: |
| Eager | 55 | 172 | 48 | 146 |
| Lazy | 888 | 3,492 | 47 | 140 |
| Compression off | 40 | 73 | 39 | 71 |

Each sweep measured one complete send and receive per connection,
sequentially, including Python client overhead. Values are medians of
four alternating pairs and two uncompressed control runs. Lazy setup
saves memory on quiet connections but moves allocation into the first
message. The allocator and workload affect that cost.

In three more pairs, 32 peers each echoed a 2 MiB message. After six
idle seconds server RSS fell from 208 to 18 MiB with eager setup and
from 207 to 80 MiB with lazy setup. Every subsequent 4 KiB message
decoded correctly with context takeover. Releasing a scratch buffer
does not guarantee that the allocator returns those pages to the OS.

## End-to-end echo (uWebSockets `load_test`, 100 connections)

`load_test` opens 100 connections, each ping-ponging one message; plain
echo, deflate off. uWebSockets' own C++ `EchoServer` is the reference
row.

**Separate cores:**

| Payload | duetto | tungstenite 0.21 | `websockets` 16.0 | uWebSockets (reference) |
|---|---|---|---|---|
| 20 B | **621,651 msg/s** | 448,870 | 85,525 | 715,243 |
| 1 KiB | **606,502 msg/s** | 432,624 | 79,432 | 696,182 |
| 16 KiB | **417,934 msg/s** | 224,825 | 83,380 | 439,722 |
| 256 KiB | **22,426 msg/s** | 10,578 | 12,386 | 25,206 |

duetto runs at 1.38× tungstenite at 20 B, 1.40× at 1 KiB, 1.86× at
16 KiB and 2.12× at 256 KiB, and at 87–95% of uWebSockets. At 16 KiB it
echoes ~6.8 GB/s of payload each way on one server core. The
`websockets` 16 KiB score comes from a run whose last window was
disturbed (65.7 k against 78.6 k and 83.4 k); duetto's and
tungstenite's windows in the same run agree within 1.5%.

**Shared core:**

| Payload | duetto | tungstenite 0.21 | `websockets` 16.0 | uWebSockets (reference) |
|---|---|---|---|---|
| 20 B | 247,301 msg/s | 249,020 | 61,132 | 265,352 |
| 1 KiB | 240,216 msg/s | 242,984 | 64,366 | 254,366 |
| 16 KiB | **186,345 msg/s** | 156,345 | 64,271 | 192,791 |
| 256 KiB | **18,730 msg/s** | 8,316 | 9,215 | 21,946 |

At 20 B and 1 KiB duetto and tungstenite are within noise of each
other; uWebSockets is 6–7% higher. The previous edition's "~1.4×
tungstenite" was measured in this setup on a 1-vCPU Xeon; on this
machine the two are indistinguishable there.

Architecture caveat: sync tungstenite (thread-per-connection) is its
documented server shape; the reactor-shaped Rust peer would be
tokio-websockets, not measured here (see the analytical section).

### The 2026-09 optimisation series

Separate cores, one run per build, a separate run from the headline
table above:

| Build | 20 B | 1 KiB | 16 KiB | 256 KiB |
|---|---|---|---|---|
| main before the series | 576,621 | 549,418 | 315,905 | 16,693 |
| + epoll: bounded reads per readiness event | 618,550 | 588,452 | 323,907 | 17,068 |
| main + payload-copy series (no read bound) | 573,232 | 556,398 | 377,995 | 20,707 |
| … + gather-write sends (no read bound) | 562,833 | 553,352 | 402,758 | 22,370 |
| everything | **626,842** | **602,744** | **413,101** | **24,548** |
| change | +9% | +10% | +31% | +47% |

What each stage does:

- **Bounded reads** — the epoll reactor stopped reading a socket until
  `EAGAIN`: it stops at a short read (the final `recv` was a wasted
  syscall per message) or after four full 256 KB reads (a flooding peer
  could hold the loop indefinitely). With one Python client flooding
  64 KiB frames, a second connection's ping echo took p50 40.7 ms /
  max 537 ms on main and p50 0.3 ms / max 0.3 ms with the bound (server
  on CPU 2, clients on CPUs 4–7).
- **Payload copies** — a complete, unfragmented, uncompressed frame is
  delivered from the read buffer instead of being copied into the
  assembly buffer; masked chunks that do need assembling (and a
  client's outgoing payload) are unmasked while copying rather than
  copied then unmasked; the remaining payload copies use libc `memcpy`
  on Unix, 3–4× faster than the RTL's `Move` here.
- **Gather-write sends** — when nothing is queued, a server frame of
  1 KiB or more goes out as one `sendmsg` of header + the caller's
  buffer, skipping the copy into the out queue (ADR-0004; epoll only).

The read bound has a price in the shared-core setup, measured in the
same session:

| Build (shared core) | 16 KiB | 256 KiB |
|---|---|---|
| main before the series | 174,978 | 21,963 |
| + bounded reads alone | 163,094 (−7%) | 13,946 (−37%) |
| everything | 186,587 (+7%) | 18,361 (−16%) |

With the generator on the server's core, main's drain-to-`EAGAIN` loop
stayed on one hot connection: the generator ran on each echo, wrote the
next frame, and the loop read it straight away (instrumented: 9
`epoll_wait` calls in 4 s at 256 KiB). The bounded loop walks all 100
connections per batch instead, which loses locality for large payloads.
Reading to `EAGAIN` under the same four-read cap recovers most of it but
gives back the separate-core gains (−9% at 20 B and 1 KiB); size
thresholds on the short read (8, 32, 64 KiB) did not help, and a variant
that re-reads only after a full read recovers about 40% of the 256 KiB
loss. The separate-core behaviour was kept: remote peers never share the
server's core. uSockets, under uWebSockets, also stops at a short read
(with no cap on full reads).

### io_uring (measured, not pursued)

uWebSockets' own `EchoServer` on its io_uring backend (liburing, same
commit) against its epoll build, separate cores, same session: +5.6% at
20 B (747,143 vs 707,594), +10.5% at 1 KiB (759,608 vs 687,467); the
io_uring backend crashed at 16 KiB and above. A 6–10% gain at small
payloads, from a backend that did not survive large ones, did not justify
a new transport.

### permessage-deflate

`load_test`'s deflate mode is excluded: it hardcodes
`server_will_compress = 0` and expects byte counts that only match a
uWS-specific configuration (decompress inbound, respond uncompressed),
so any RFC 7692 server that echoes compressed — duetto and `websockets`
alike — registers 0 msg/s. Substitute measurement with a neutral
generator (`tools/deflbench.py`: the same Python `websockets` client
driving both servers, 50 connections, 4 KiB JSON-ish, deflate
negotiated):

| Pinning | duetto | `websockets` |
|---|---|---|
| Separate cores | 46,340 msg/s | 45,639 |
| Shared core | 25,252 msg/s | 22,678 |

These are server throughputs as seen by one Python client, whose own
capacity was not measured separately. On separate cores the two servers
land within 2% of each other, which suggests the client limits both; on
a shared core duetto is 11% ahead, with the client competing for the
same core. The component benchmark times compression in memory on a
different workload. It cannot establish a server throughput ceiling.

## 2026-12 follow-up measurements (issue #4)

All Linux measurements below ran on one bare-metal AMD Ryzen 9 8945HX
(Zen 4, 16 physical cores / 32 threads across two 8-core L3 CCDs, Linux
7.0.0-42-generic, `amd-pstate-epp` `powersave` / `balance_performance`,
`0.0%` CPU steal, loopback only). Host settings and compiler
configurations were left untouched. Build toolchains: FPC 3.2.2 release
(`-O4 -dPRODUCTION`) via `lwpt 0.2.0` (for `0.1.0` and `0.3.0`),
`lwpt 0.11.0` (for the 2026-12-16 current-code builds), and `lwpt 0.12.0`
(for the 2026-12-20 latency runs), `rustc 1.100.1` (`--release --locked`,
`tokio-websockets 0.13.4` and `tungstenite 0.21.0`), CPython 3.12.3 with
`websockets 17.1`, `gcc 13.3.0` (`-O3`), pinned uWebSockets `589c282`
with uSockets `86097c4`, and system OpenSSL 3.0.13 (linked by both
`duetto` and `uWebSockets` in the matched `wss://` runs). Every
server passed a pre-flight byte-exact binary and text echo check before
timing. Windows IOCP memory was measured separately on native Windows
Server 2025 (`x86_64-win64`).

### Transport abstraction re-baseline (`0.1.0` vs `0.3.0`), diagnosis, and fix

The primary workload matches the 2026-09 runs: uWebSockets `load_test`,
100 concurrent connections, 14 s per run, best post-ramp 4-second window
(mean of both post-ramp windows also recorded). Each comparison used
predeclared, time-symmetric counterbalanced ABBA/BAAB blocks via
`tools/seambench.py --order-mode abba --size-outer` with two identical
copies of both binaries (`A1`, `A2`, `B1`, `B2`) per block, while
logging per-trial SMT sibling CPU busy%, CPU frequency, 1-minute load
average, and `%steal`.

#### Negative controls and noisy runs (kept on record)

Before qualifying the measurement, three noisier environments and windows
were recorded and kept without filtering:

- **4-vCPU KVM cloud VM (AMD EPYC, Linux 6.8, up to `1.82%` host steal,
  no guest frequency governor):** on separate pinned vCPUs (`1` / `2`,
  6 groups), the `0.1.0` vs `0.1.0-ctrl` same-binary control exceeded 2%
  in 6/6 groups at 20 B (median abs gap `17.5%`, max `39.4%`) and 5/6 at
  1 KiB (median `7.6%`, max `39.0%`). Disqualified for a 2% budget.
- **Shared bare-metal Linux during active background load:** an initial
  6-group `CPU 10 / 12` run started at `load1 = 3.73` (`20 B` control
  median `2.73%`, 5/6 > 2%, paired `0.3.0` vs `0.1.0` `-2.05%`); a
  12-block `CPU 9 / 8` ABBA run ran through a background spike
  (`load1 = 7..16`, median SMT sibling busy `22%` to `63%`), yielding
  block-paired means of `-3.14%` (`95% CI [-4.51%, -1.77%]`) at 20 B and
  `-3.25%` (`[-5.77%, -0.73%]`) at 1 KiB (OLS controlling for sibling
  busy%, frequency, and load: `-2.86%` and `-3.87%`); and a 4-group
  shared-core `CPU 10 / 10` run yielded paired medians of `-2.23%` at
  20 B and `-3.02%` at 1 KiB.

#### Quiet bare-metal qualification (`CPU 9 / 8`, 8 ABBA/BAAB blocks)

Running on the two quietest CCD1 physical cores (`CPU 9` server, `CPU 8`
generator, median SMT sibling busy `0.1%` to `0.8%`, `0.0%` steal)
brought the same-binary controls below 1% at 20 B (`0.44%` / `0.81%`)
and `0.91%` to `1.65%` at 1 KiB. All 16/16 blocks were negative with
point estimates around `-2.5%` (`-2.48%` at 20 B, `-2.59%` at 1 KiB),
while the 95% `t` confidence intervals (`[-3.72%, -1.25%]` and
`[-3.25%, -1.93%]`) still cross the `-2%` boundary:

| Size | `0.1.0` median [min..max] | `0.3.0` median [min..max] | Controls (`0.1.0` / `0.3.0` med abs) | Block-paired mean (`t` 95% CI) | Bootstrap mean 95% CI | Blocks < 0 |
| --- | --- | --- | --- | --- | --- | --- |
| 20 B | 184,299 [183.1k..190.0k] (`ctrl` 184,608) | 180,938 [164.3k..184.9k] (`ctrl` 181,372) | 0.44% / 0.81% | **-2.48%** [-3.72%, -1.25%] | [-3.49%, -1.65%] | 8/8 |
| 1 KiB | 180,921 [174.4k..186.3k] (`ctrl` 179,379) | 174,815 [173.7k..179.9k] (`ctrl` 174,588) | 1.65% / 0.91% | **-2.59%** [-3.25%, -1.93%] | [-3.06%, -2.05%] | 8/8 |

#### Diagnosis and fix on current code

On 2026-12-16, time-based `strace -c` diagnostic profiles on separate
ports at 10 connections (an earlier same-port attempt collided and was
discarded) showed similar syscall mixes with different call counts
between `0.1.0` and `0.3.0`: at 1 KiB, `157,718` vs `156,987` `sendto`,
`158,022` (`298` errors) vs `157,262` (`269` errors) `recvfrom`, and
`55` vs `51` `epoll_wait` (`21` `epoll_ctl` each); at 20 B, `157,158`
vs `158,057` `sendto`, `157,822` (`658` errors) vs `158,373` (`310`
errors) `recvfrom`, and `120` vs `61` `epoll_wait` (`18` `epoll_ctl`
each). Because those profiles were fixed-duration runs rather than
equal-work counts, they do not establish identical syscall counts or
equal per-request cost. In a separate 10-second `/proc/<pid>/stat`
sample at 100 connections and 1 KiB, `0.1.0` recorded `166` user and
`833` system ticks (`999` total) against `174` user and `824` system
ticks (`998` total) for `0.3.0`, which implies no precise attribution on
its own. Inspecting FPC 3.2.2 `-O4 -dPRODUCTION -al` assembly pointed to
an implicit exception frame on the hot read path:

- In `0.1.0`, `TWSServer.HandleReadable` had no managed locals and zero
  exception frames on the hot read path.
- In `0.3.0`, moving the read callback to `TWSServer.HandleData` placed
  `Left: TBytes` (used only for frames pipelined behind the HTTP upgrade)
  directly in `HandleData`, forcing FPC to emit an implicit
  `fpc_pushexceptaddr` / `fpc_setjmp` / `fpc_popaddrstack` /
  `fpc_finalize` frame on every single WebSocket read (`123` instructions).
- Current code (`727dca4`) still carried the same implicit frame in
  `HandleData` (`Left: TBytes` and `Resp: RawByteString`, `155`
  instructions) on top of `IngestAndFlush`'s explicit `try..except`.

Causal intervention and current-code proofs (counterbalanced ABBA/BAAB
blocks on `CPU 9 / 8`, 14 s, 100 connections):

| Experiment | Size | Blocks | Same-binary controls (med abs) | Block-paired mean (`t` 95% CI) | Bootstrap mean 95% CI | Freq-adjusted mean |
| --- | --- | --- | --- | --- | --- | --- |
| `0.3.0-noeh` vs `0.1.0` (only `HandleHandshakeData` extracted) | 20 B | 4 | 0.92% / 0.76% (1/4, 0/4 > 2%) | **-1.12%** [-2.36%, +0.12%] | [-1.62%, -0.34%] | +0.13% [-1.55%, +1.82%] |
| `0.3.0-noeh` vs `0.1.0` | 1 KiB | 4 | 0.95% / 1.18% (1/4, 0/4 > 2%) | **-1.43%** [-3.59%, +0.73%] | [-2.21%, -0.07%] | -2.33% [-2.87%, -1.79%] |
| `HEAD-fixed` vs `HEAD` (`727dca4`) | 20 B | 6 | 0.67% / 0.44% (2/6, 0/6 > 2%) | **+0.72%** [+0.08%, +1.37%] | [+0.24%, +1.08%] | **+2.18%** [+0.10%, +4.26%] |
| `HEAD-fixed` vs `HEAD` (sib 9–19%) | 1 KiB | 6 | 4.15% / 4.62% | -0.44% [-2.87%, +2.00%] | [-2.07%, +1.21%] | -0.11% [-2.20%, +1.98%] |
| `HEAD-fixed` vs `0.1.0` | 20 B | 6 | 7.34% / 2.00% | **+10.31%** [+5.75%, +14.87%] | [+6.98%, +13.10%] | **+10.56%** [+5.40%, +15.71%] |
| `HEAD-fixed` vs `0.1.0` | 1 KiB | 6 | 5.88% / 6.91% | **+4.05%** [+0.76%, +7.33%] | [+1.94%, +6.58%] | **+6.20%** [+3.23%, +9.18%] |

Extracting `HandleHandshakeData` reduced the raw block-paired point
estimate by `55%` at 20 B (`-2.48% -> -1.12%`) and `45%` at 1 KiB
(`-2.59% -> -1.43%`), while the 4-block 95% `t` intervals
(`[-2.36%, +0.12%]` and `[-3.59%, +0.73%]`) still cross the `-2%`
boundary (and frequency-adjusted 1 KiB remained `-2.33%`), identifying
the accidental exception frame as a major contributor without proving
it was the sole cause of the historical `0.3.0` vs `0.1.0` gap.
Applying the matching fix to `source/units/WS.Server.pas` (extracting
`HandleHandshakeData`, guarding `NoteActivity` when idle/ping timers are
off, and avoiding a duplicate `UpdateTrimClock` call in `IngestAndFlush`)
dropped `HandleData` from `155` to `42` instructions with zero exception
frames. Keep the two comparisons distinct:

- **Isolated fix effect on current code (`HEAD-fixed` vs `727dca4`):**
  statistically significant `+0.72%` raw (`t 95% CI [+0.08%, +1.37%]`)
  and `+2.18%` frequency-adjusted (`[+0.10%, +4.26%]`) at 20 B;
  inconclusive at 1 KiB (`-0.44%` raw, `-0.11%` frequency-adjusted,
  `t 95% CI [-2.87%, +2.00%]` under 9–19% SMT sibling contention).
- **Cumulative change from `0.1.0` (`HEAD-fixed` vs `0.1.0`, including
  the 2026-09 optimizations and this fix):** `+10.31%` at 20 B
  (`t 95% CI [+5.75%, +14.87%]`, `+10.56%` frequency-adjusted) and
  `+4.05%` at 1 KiB (`[+0.76%, +7.33%]`, `+6.20%` frequency-adjusted);
  both 95% CIs exclude any regression beyond `-2%` (`t = +6.94` and
  `+4.73`).

### Peer throughput including `tokio-websockets` (`load_test`, 100 connections)

Confirmatory runs with the `HEAD-fixed` candidate `duetto` binary on
`CPU 9 / 8` (2 rotated groups across 5 contenders, medians and
`[min..max]` ranges, `0.0%` steal):

| Payload | duetto | `tokio-websockets` 0.13.4 | `tungstenite` 0.21.0 | `websockets` 17.1 | uWebSockets (reference) |
| --- | --- | --- | --- | --- | --- |
| 20 B | **197,514** [195.6k..199.4k] | 191,733 [190.0k..193.4k] | 146,826 [146.8k..146.9k] | 41,334 [40.8k..41.8k] | 206,171 [204.5k..207.8k] |
| 1 KiB | **189,770** [187.7k..191.8k] | 185,197 [183.5k..186.9k] | 143,374 [143.3k..143.4k] | 40,688 [40.4k..41.0k] | 201,137 [200.2k..202.1k] |
| 16 KiB | **147,132** [143.5k..150.8k] | 129,268 [127.5k..131.0k] | 69,624 [68.8k..70.5k] | 36,152 [33.0k..39.3k] | 139,284 [134.1k..144.5k] |
| 256 KiB | 12,763 [12.5k..13.0k] | **13,993** [13.9k..14.1k] | 4,144 [3.9k..4.4k] | 6,475 [6.2k..6.8k] | 12,393 [11.9k..12.9k] |

In the confirmatory separate-core runs (and consistent with an earlier
3-rotated-group `CPU 10 / 12` series on pre-fix `main` `727dca4`:
duetto `200.4k` / `189.0k` / `140.1k` / `12.8k` vs `tokio-websockets`
`189.4k` / `181.0k` / `135.2k` / `14.6k`), `duetto` edges out
`tokio-websockets` at 20 B (`1.03x`), 1 KiB (`1.02x`), and 16 KiB
(`1.14x`; `1.04x` on `CPU 10 / 12` where sibling busy% was lower for
`tokio-websockets`), runs at `94%` to `96%` of uWebSockets at 20 B and
1 KiB, and trails `tokio-websockets` at 256 KiB (`0.91x`; `0.88x` on
`CPU 10 / 12`); the cause of the 256 KiB difference was not profiled
separately (duetto uses SSE2 masking on x86_64 while `tokio-websockets`
uses wider SIMD where available, alongside other transport and buffering
differences). Note that the `16 KiB` and `256 KiB` uWebSockets rows in
the `CPU 9 / 8` run saw `8%` to `24%` server SMT sibling contention
(`14.8k` on quieter `CPU 10 / 12`).

Shared-core (`CPU 10 / 10`, 2 rotated groups across 5 contenders, same
Zen 4 host, earlier pre-fix `main` `727dca4` build):

| Payload | duetto | `tokio-websockets` 0.13.4 | `tungstenite` 0.21.0 | `websockets` 17.1 | uWebSockets (reference) |
| --- | --- | --- | --- | --- | --- |
| 20 B | 77,753 [77.0k..78.5k] | 76,310 [74.9k..77.7k] | 75,513 [75.4k..75.7k] | 28,730 [28.3k..29.2k] | 79,433 [77.8k..81.1k] |
| 1 KiB | 76,049 [76.0k..76.1k] | 74,670 [74.3k..75.0k] | 69,554 [65.8k..73.3k] | 28,164 [28.0k..28.3k] | 80,042 [78.2k..81.9k] |
| 16 KiB | 65,581 [64.7k..66.5k] | 61,339 [61.3k..61.4k] | 46,999 [46.8k..47.2k] | 30,642 [30.0k..31.3k] | 65,469 [64.2k..66.7k] |
| 256 KiB | 8,883 [8.7k..9.1k] | 9,017 [8.8k..9.2k] | 3,576 [3.5k..3.6k] | 5,429 [5.3k..5.6k] | 9,841 [9.6k..10.1k] |

### Concurrent `p50`/`p99` latency on separate pinned cores (`tools/latbench`)

Unlike the sequential `codecbench.py` numbers above (one Python message
at a time), `tools/latbench` drives 100 concurrent `TCP_NODELAY`
connections from a single-threaded Tokio client pinned to `CPU 8`
against each server on `CPU 9` (`HEAD-fixed` candidate `duetto`, 2 s
warmup, 8 s measurement, 2 rotated groups across 4 contenders, every
echoed payload verified byte for byte).

Measurement-window disclosure: the 2026-12-16 latency percentiles in
this section (closed-loop, paced, and `wss://` below) were captured
with the then-current completion-window cutoff (`done` in
`[warmup_end, measure_end]`). Under that cutoff, warmup replies
completing after `warmup_end` were included and requests admitted before
`measure_end` that completed after `measure_end` were excluded (which
could omit a late stall crossing the cutoff). `tools/latbench` has since
been updated to record latency by admission window
`[warmup_end, measure_end)` and count completion-window throughput
separately; the recorded 2026-12-16 distributions below are preserved as
measured rather than rewritten or mixed with the
[2026-12-20 admission-window runs](#2026-12-20-admission-window-latency-runs-f18a313-lwpt-0120)
that follow.

**Closed-loop concurrent load (`--rate=0`, 1 in-flight message per connection, 2026-12-16 completion cutoff):**

| Payload | duetto `p50` / `p99` (`p99.9`) µs | `tokio-websockets` `p50` / `p99` (`p99.9`) µs | `tungstenite` `p50` / `p99` (`p99.9`) µs | uWebSockets `p50` / `p99` (`p99.9`) µs |
| --- | --- | --- | --- | --- |
| 20 B | 527.1 / 620.0 (672.7) [p99 556..684] | 525.6 / 550.6 (625.9) [548..553] | 681.2 / 723.0 (786.0) [722..724] | 527.2 / 561.0 (627.6) [555..567] |
| 1 KiB | **546.8 / 584.0** (694.2) [573..595] | 551.1 / 616.6 (749.4) [616..617] | 695.5 / 915.3 (1,242.0) [842..989] | 548.9 / 621.5 (742.2) [618..625] |
| 16 KiB | 810.7 / 881.0 (1,014.3) [867..896] | **782.9 / 839.6** (1,048.0) [830..849] | 1,377.2 / 1,816.6 (3,106.8) [1,812..1,821] | 843.3 / 904.2 (1,076.6) [882..926] |

Verified closed-loop throughputs in the same runs: `188.9k` / `182.4k` /
`122.8k` msg/s for `duetto`, `189.9k` / `179.2k` / `127.2k` for
`tokio-websockets`, `146.1k` / `143.4k` / `71.7k` for `tungstenite`, and
`189.1k` / `180.1k` / `118.2k` for `uWebSockets` (zero byte mismatches
across 36,796,884 verified echoes including warmup; 29,426,070 counted
in the 8 s measurement windows).

**Paced concurrent load (`--rate=25000` msg/s aggregate across 100 connections, 2026-12-16 completion cutoff):**

| Payload | duetto `p50` / `p99` (`p99.9`) µs | `tokio-websockets` `p50` / `p99` (`p99.9`) µs | `tungstenite` `p50` / `p99` (`p99.9`) µs | uWebSockets `p50` / `p99` (`p99.9`) µs |
| --- | --- | --- | --- | --- |
| 20 B | 109.4 / 316.2 (782.9) [p99 310..323] | 108.8 / 336.5 (638.6) [310..363] | 151.7 / 437.9 (774.3) [436..439] | 111.3 / 317.3 (708.2) [316..319] |
| 1 KiB | 91.9 / 549.6 (1,590.6) [519..581] | 96.3 / 575.0 (1,980.0) [454..696] | 119.5 / 435.2 (1,027.4) [396..475] | 90.7 / 360.6 (1,104.0) [288..434] |

Under quiet host conditions (`CPU 9 / 8`), `duetto`, `tokio-websockets`,
and `uWebSockets` cluster tightly around `~109–111 µs` `p50` and
`~316–337 µs` `p99` at 20 B (`tungstenite` at `151.7 / 437.9 µs`). On a
heavier-load earlier `CPU 10 / 12` series (pre-fix `main` `727dca4`),
paced `p99` expanded to `1,757–2,883 µs` across the reactor servers
(`7,488 µs` for `tungstenite`), reflecting shared-host scheduling jitter.

### TLS (`wss://`) throughput and concurrent latency

Both `duetto` (`HEAD-fixed` candidate `wsecho --pkcs12=...`,
`WS.Transport.TlsServer`) and uWebSockets (`SSLApp`) linked against the
same system OpenSSL 3.0.13 on `CPU 9 / 8` (`0.0%` steal; `load_test_ssl`
100 connections, 14 s, 3 rotated groups with strict `--min-windows 3`
completeness; `latbench` CA-verified via `--ca-cert`, 100 connections
closed-loop, 8 s, 2 alternating groups, 2026-12-16 completion cutoff):

| Payload | `duetto` `wss://` (`load_test_ssl`, msg/s) | uWebSockets `wss://` (`load_test_ssl`, msg/s) | `duetto` / uWS | `duetto` `wss://` `p50` / `p99` µs (`latbench`, 2026-12-16 cutoff) | uWebSockets `wss://` `p50` / `p99` µs (`latbench`, 2026-12-16 cutoff) |
| --- | --- | --- | --- | --- | --- |
| 20 B | 137,805 [136.4k..139.2k] | 169,226 [168.3k..169.7k] | 81% | 863.4 / 1,334.5 (`116.7k` msg/s) | 587.2 / 1,209.9 (`154.8k` msg/s) |
| 1 KiB | 123,527 [123.4k..128.7k] | 155,399 [152.1k..156.2k] | 79% | 851.4 / 2,196.7 (`99.4k` msg/s) | 754.4 / 1,411.5 (`126.8k` msg/s) |
| 16 KiB | 47,293 [42.7k..52.3k] | 45,826 [44.8k..46.2k] | 103% | 2,234.4 / 3,842.1 (`45.6k` msg/s) | 1,930.2 / 2,759.6 (`50.2k` msg/s) |
| 256 KiB | 3,613 [3.54k..3.67k] | 4,453 [4.33k..4.69k] | 81% | - | - |

`duetto`'s memory-BIO `WS.Transport.TlsServer` wrapper runs at `79%` to
`103%` of uWebSockets' direct OpenSSL `SSLApp` (reaching `~138k` msg/s
at 20 B under quiet `0.0%`–`0.6%` server SMT sibling activity and
`~739 MiB/s` each way at 16 KiB on one server core). The `16 KiB` and
`256 KiB` rows saw higher shared-host server sibling activity
(`4%`–`21%` at 16 KiB; `1%`–`32%` at 256 KiB).

Completeness disclosure: an earlier 2-group matched `wss://` run had one
incomplete trial (`duetto-wss` 16 KiB group 2 emitted only two 4-second
windows `[110932.75, 53620.25]` in 14.005 s, leaving one post-ramp
window; an earlier exploratory `wss://` pilot also had one 2-window
trial). `tools/seambench.py` was tightened to enforce `--min-windows 3`
(1 ramp + 2 complete post-ramp windows) and reject incomplete runs,
retrying solely on window-count completeness independent of score and
recording every rejected attempt in `invalid_records`. The 3-group table
above reflects the complete-window rerun (24/24 accepted trials carry
all 3 windows; one `uWS-wss` 256 KiB attempt emitted 1 window
`[13846.75]`, was rejected and disclosed, and passed on retry).

### 2026-12-20 admission-window latency runs (`f18a313`, `lwpt 0.12.0`)

Measured separately on 2026-12-20 on the same bare-metal Zen 4 Linux
host (`CPU 9` server, SMT sibling `CPU 25`; `CPU 8` client, SMT sibling
`CPU 24`) against merged `duetto` commit
`f18a3130d7617f3f5f266726eebc78f1e4298099` built with `lwpt 0.12.0` and
the updated admission-window `tools/latbench` (`100` concurrent
`TCP_NODELAY` connections, `2 s` warmup, `8 s` measurement, every echoed
payload verified byte for byte). Keep these results separate from the
2026-12-16 completion-cutoff tables above.

All tables below report the median of per-trial percentiles (`2` trials
per cell for plaintext, `4` trials per cell for matched `wss://`), not
pooled message samples, with per-trial `p99` `[min..max]` ranges in
brackets. Across the `64` included trials (`24` plaintext closed-loop,
`16` plaintext paced, `24` matched OpenSSL `3.0.13` `wss://`), `0`
trials failed or retried, covering `49,532,775` admitted latency
samples, `49,532,689` completion-window messages, and `62,032,997`
byte-verified echoes (`217,743,611,620` bytes including warmup and
post-cutoff drain). The shared host carried concurrent background load
throughout all three suites (`38/64` trials carried at least one
interference flag), so these runs do not represent an idle host, a
universal ranking, or an isolated root cause.

**Plaintext closed-loop (`--rate=0`, 24 trials, 2 rotated groups, 2026-12-20 admission window):**

| Payload | duetto `p50` / `p99` (`p99.9`) µs | `tokio-websockets` `p50` / `p99` (`p99.9`) µs | `tungstenite` `p50` / `p99` (`p99.9`) µs | uWebSockets `p50` / `p99` (`p99.9`) µs |
| --- | --- | --- | --- | --- |
| 20 B | 543.9 / 797.8 (981.3) [p99 781..815] | 544.6 / 778.6 (839.3) [746..811] | 701.8 / 1,189.4 (1,755.9) [1,188..1,191] | 540.0 / 764.0 (866.1) [761..767] |
| 1 KiB | 572.4 / 835.1 (1,002.4) [807..863] | 571.1 / 844.3 (924.9) [833..855] | 729.8 / 1,108.1 (1,462.8) [1,098..1,118] | 569.2 / 788.6 (1,025.4) [722..855] |
| 16 KiB | 859.7 / 1,283.7 (1,455.8) [1,270..1,298] | 804.3 / 1,240.7 (1,467.9) [1,162..1,320] | 1,465.0 / 3,391.8 (5,923.7) [2,902..3,882] | 833.8 / 1,282.1 (1,541.0) [1,232..1,332] |

Median completion-window throughputs in the same 24 closed-loop trials:
`178.2k` / `170.4k` / `113.0k` msg/s for `duetto`, `177.7k` / `167.9k` /
`119.6k` for `tokio-websockets`, `138.4k` / `132.5k` / `62.5k` for
`tungstenite`, and `181.8k` / `172.0k` / `115.8k` for `uWebSockets`
(`27,677,992` admitted and completed messages, `34,689,982` verified
echoes; pre-trial `load1` `5.27` to `31.92`, server sibling `2.4%` to `10.4%`,
client sibling `2.6%` to `17.6%`, `14/24` trials flagged).

**Plaintext paced (`--rate=25000` msg/s aggregate, 16 trials, 2 rotated groups, 2026-12-20 admission window):**

| Payload | duetto `p50` / `p99` (`p99.9`) µs | `tokio-websockets` `p50` / `p99` (`p99.9`) µs | `tungstenite` `p50` / `p99` (`p99.9`) µs | uWebSockets `p50` / `p99` (`p99.9`) µs |
| --- | --- | --- | --- | --- |
| 20 B | 87.6 / 703.5 (2,438.8) [p99 392..1,015] | 86.3 / 631.4 (1,913.9) [397..866] | 123.3 / 599.8 (1,852.7) [584..615] | 89.8 / 1,003.6 (2,565.7) [910..1,097] |
| 1 KiB | 103.8 / 1,376.7 (4,572.3) [1,073..1,680] | 107.0 / 1,413.6 (3,488.4) [1,028..1,799] | 154.7 / 1,695.6 (4,130.3) [1,677..1,714] | 110.9 / 1,808.5 (3,977.2) [1,705..1,912] |

All 16 paced trials sustained `24,995.0` to `25,003.4` msg/s
(`3,200,125` admitted, `3,200,038` completed in window, `3,999,635`
verified echoes; pre-trial `load1` `8.84` to `21.39`, server sibling `2.7%` to
`24.8%`, client sibling `2.6%` to `24.7%`, `7/16` trials flagged). Wide
two-trial `p99` spreads (such as `392..1,015 µs` at 20 B and
`1,073..1,680 µs` at 1 KiB for `duetto`) are consistent with shared-host
scheduling jitter.

**Matched OpenSSL `3.0.13` `wss://` closed-loop (`--rate=0`, CA-verified via `--ca-cert`, 24 trials, 4 alternating groups, 2026-12-20 admission window):**

Live `/proc/<pid>/maps` and SHA-256 verification confirmed that all
`24/24` trials mapped the identical system OpenSSL `3.0.13`
`libssl.so.3` and `libcrypto.so.3` in both `duetto`
(`WS.Transport.TlsServer`) and `uWebSockets` (`SSLApp`):

| Payload | `duetto` `wss://` `p50` / `p99` (`p99.9`) µs | uWebSockets `wss://` `p50` / `p99` (`p99.9`) µs | `duetto` `wss://` msg/s | uWebSockets `wss://` msg/s |
| --- | --- | --- | ---: | ---: |
| 20 B | 794.6 / 1,305.9 (1,777.1) [p99 1,287..1,383] | 649.6 / 1,268.9 (1,627.8) [1,267..1,292] | 118,326 [117.7k..119.9k] | 139,543 [134.6k..140.8k] |
| 1 KiB | 854.9 / 1,530.9 (2,053.2) [1,428..1,593] | 698.2 / 1,368.4 (1,814.8) [1,306..1,380] | 108,977 [108.3k..112.8k] | 128,225 [127.0k..132.5k] |
| 16 KiB | 2,345.0 / 4,902.3 (6,474.7) [4,233..5,499] | 2,016.6 / 3,656.7 (4,719.5) [3,361..3,833] | 40,462 [39.2k..43.3k] | 45,976 [43.9k..48.8k] |

Across all `12` alternating pairs (`4` per size; `18,654,658` admitted,
`18,654,659` completed, `23,343,380` verified echoes), `uWebSockets`
recorded lower per-trial `p50` and `p99` and higher throughput
(`duetto` / `uWebSockets` median within-pair ratios: `p50` `1.21x` /
`1.21x` / `1.14x`, `p99` `1.02x` / `1.11x` / `1.41x`, throughput
`0.85x` / `0.86x` / `0.87x` at 20 B / 1 KiB / 16 KiB). Host telemetry
showed pre-trial `load1` `10.33` to `14.52`, server sibling `10.3%` to `27.0%`,
and client sibling `13.1%` to `44.3%`, with `17/24` trials carrying at
least one interference flag (`server_sibling_busy>=25%`,
`client_sibling_busy>=25%`, or `psi_cpu_some_delta>=1s`). Matching the
runtime OpenSSL library rules out a library-version mismatch here, but
shared-host contention prevents isolating a single cause or quiet-host
margin.

Excluded earlier 2026-12-20 `wss://` series: `24` additional trials
across two 12-trial sets (`19,354,478` admitted messages, `24,371,825`
verified echoes, `0` failures) were excluded from the matched TLS table
above because `duetto` loaded system OpenSSL `3.0.13` while
`uWebSockets` linked a separate OpenSSL `4.1.1` library (alongside
asymmetric sibling contention up to `62.8%` on the server sibling and
`66.3%` on the client sibling).

### Resident memory at 10,000 idle connections (Linux epoll and native Windows IOCP)

#### Linux x86_64 epoll (Zen 4 host, `CPU 10 / 12`, pre-fix `main` `727dca4`)

Measured on 2026-12-16 against pre-fix `main` (`727dca4`) with
`tools/iocpbench.py` (plain, 3 trials) and `tools/codecbench.py`
(deflate, 2 alternating pairs + 2 plain controls) at 10,000
byte-verified connections (`0` swap, `10,007` open fds,
`/proc/<pid>/smaps_rollup`):

| Mode | Idle after upgrade | 100 active | 1,000 active | 10,000 active / post-echo | Per-conn idle |
| --- | ---: | ---: | ---: | ---: | ---: |
| Plain (`iocpbench.py`, 3 trials) | **18.68 MiB** [18.68..18.68] | 18.68 MiB | 18.68 MiB | **18.68 MiB** | **1.65 KiB** |
| Plain control (`codecbench.py`, 2 trials) | 18.8 MiB | 18.8 MiB | 18.8 MiB | 18.8 MiB | - |
| Deflate lazy (`codecbench.py`, 2 pairs) | 19.4 MiB | 32.3 MiB | 151.6 MiB | 1,344.7 MiB | - |
| Deflate eager (`codecbench.py`, 2 pairs) | 1,269.5 MiB | 1,270.3 MiB | 1,277.4 MiB | 1,348.8 MiB | - |

#### Native Windows x64 IOCP revision comparison (`6a1251e`, `dcb5af8`, `727dca4`)

Measured separately on 2026-12-16 on a native Windows runner
(`windows-latest`: Windows Server 2025 Datacenter 10.0.26100 Build
26100, AMD EPYC 7763 2c/4t, 15.99 GiB RAM) via `tools/iocpbench.py`
(3 rotated trials across three FPC 3.2.2 `x86_64-win64` release builds,
10,000 concurrent byte-verified connections, `10,118` to `10,124` live
OS handles confirmed per trial; reproducible via the manual
`.github/workflows/bench-windows-iocp.yml` workflow):

| Revision | Idle Working Set median [min..max] | Idle Private Bytes | Per-conn Working Set | Nonpaged pool | Post-10k-echo Working Set |
| --- | ---: | ---: | ---: | ---: | ---: |
| Pre-slab-pool (`6a1251e`, embedded 64 KiB recv + 256 KiB send) | 3,160.0 MiB [3,159.8..3,160.8] | 3,370.5 MiB | 322.8 KiB | 9.82 MiB | 3,160.0 MiB |
| Post-#122 (`dcb5af8`, adds IOCP slab pool + transport updates) | **661.8 MiB** [661.6..662.5] | **855.9 MiB** | **67.0 KiB** | 8.52 MiB | **661.8 MiB** |
| Pre-fix `main` (`727dca4`) | **667.6 MiB** [667.5..668.3] | **861.4 MiB** | **67.6 KiB** | 8.92 MiB | **667.6 MiB** |

Between `6a1251e` and `dcb5af8` (#122, which replaced the embedded
256 KiB per-connection `FSendBuffer` with a shared slab pool alongside
other transport changes in that commit), 10,000-idle-connection Working
Set dropped by **2,498.2 MiB (-79.1%, 4.77x smaller)** and Private Bytes
by **2,514.7 MiB (-74.6%)**. That reduction closely matches removing the
embedded 256 KiB per-connection `FSendBuffer` (`~2.44 GiB` / `2,500 MiB`
across 10,000 sockets); the remaining `~67 KiB/conn` corresponds to the
64 KiB `FReceiveBuffer` kept armed for each pending overlapped `WSARecv`
plus per-connection session state, and stays flat after sweeping 10,000
byte-verified echoes. Because this compares whole commits (`6a1251e`,
`dcb5af8`, `727dca4`) rather than an isolated single-mechanism toggle,
it reflects the full revision difference across those builds.

## Correctness, cross-checked

- Every co-located unit suite green (12 suites as of `0.8.0`):
  frame (RFC §5.7 vectors, strictness, masking and copy equivalence),
  UTF-8 (16.8 M-case exhaustive differential), handshake, deflate
  (including the bomb cap and buffer shrink), protocol (conformance with
  wire close codes in both roles, payload delivery, direct send,
  fragmented send/receive), transport (bind literals, `PeerAddress`
  normalization, gather default), TLS server flow control, post queue,
  connection map, IOCP buffer pool, URL, and monotonic clock.
- `wsinterop` over real TCP, including raw-socket violations (unmasked
  frame → 1002, invalid close code → 1002, fragmented ping → 1002,
  invalid UTF-8 → 1007) and an egress-backpressure probe.
- Bidirectional cross-check vs Python `websockets` 16.0
  (`tools/crosscheck.py`): text, multibyte, 512 KiB binary,
  fragmentation reassembly, ping, clean close, deflate, plus raw
  violations answered with the right codes.
- Autobahn testsuite, both directions, run natively on this machine for
  the measured build (CI runs it via Docker on every push to main):
  fuzzingclient vs `wsecho` — 1034 cases, 812 OK, 6 informational,
  216 unimplemented (the deflate cases of the no-deflate agent);
  fuzzingserver vs `wsautobahn` — 1034 cases, 812 OK, 6 informational,
  216 unimplemented, re-run via Docker after duetto#72 removed the last
  14 non-strict results. Every case acceptable under
  `tools/autobahn-check.py`, which now rejects non-strict in the client
  direction.

## Analytical comparison (not run locally — documentation and published numbers)

| Library | Language | I/O shape | Masking | Spec posture |
|---|---|---|---|---|
| **duetto** | FreePascal | sans-I/O core; epoll / IOCP / Network.framework server (gather send on all three), blocking Happy Eyeballs v2 client | SSE2 (Linux & Windows x86_64) / AArch64 `ldp`/`stp` / UInt64, in place or fused with the copy | strict; violations close with correct codes |
| tokio-websockets | Rust | tokio reactor | SIMD (AVX2/SSE2/NEON) | strict, passes Autobahn without relaxations (measured above in 2026-12) |
| fastwebsockets | Rust | hyper/tokio | SIMD UTF-8 via simdutf8 | non-strict per tokio-websockets' bench notes, which also flag soundness caveats |
| tungstenite | Rust | sync (or tokio via wrapper) | scalar | popular baseline; non-strict per the same notes |
| websocket.zig | Zig | blocking and nonblocking modes | in-place unmask of caller's mutable buffer | comptime-checked handlers; Autobahn-tested |
| uWebSockets | C++ | epoll/uSockets, corked writes | SIMD | the de-facto speed reference (measured above) |

Not measured here: fastwebsockets and websocket.zig (tokio-websockets is
now measured in the 2026-12 tables above).
websocket.zig's design reads closest to duetto — both unmask in place
in the caller's buffer and keep per-connection state small; the
difference is duetto's sans-I/O split, which is what makes the
conformance suites and the in-process round-trip bench possible with
zero sockets.

Published reference points, different hardware, not comparable to the
tables above: tokio-websockets' bench README (Ryzen 9 7950X) shows
tokio-tungstenite well behind tokio-websockets/uWS with this same
load_test method; the wtx ws-bench suite ranks CPython `websockets`
slowest of six by a wide margin, which matches the ~7× gap measured
here at 20 B and 1 KiB on separate cores (5× at 16 KiB).

## What I'd measure next

Remaining unmeasured areas after the 2026-12 follow-up:

- End-to-end socket throughput and concurrent latency on macOS
  Network.framework and Windows IOCP (both transports have conformance
  and IOCP now has 10k-idle memory evidence, but neither has loopback
  throughput tables yet).
- Profile the `256 KiB` gap against `tokio-websockets` (`0.88x–0.91x`),
  including whether wider x86_64 masking (AVX2 / AVX-512) closes it.
- Re-run admission-window `tools/latbench` (plaintext and matched
  OpenSSL `wss://`) on a quiet, isolated bare-metal Linux host to remove
  the shared-host sibling and CPU-pressure noise observed in the
  2026-12-20 runs and tighten `p99`/`p99.9` variance.
- Non-loopback NIC measurements over real Ethernet, including whether
  the shared-core large-payload cost of the epoll read bound shows up
  outside loopback.
- Dedicated single-tenant Linux runs with fixed CPU frequency to tighten
  variance on the `wss://` and 16 KiB / 256 KiB peer comparisons beyond
  what a shared host allows.
