# Architecture

## Executive Summary

- duetto implements RFC 6455 (WebSocket v13) and RFC 7692 (permessage-deflate) in ~8,700 lines of FreePascal (library units; twice that with tests and programs).
- The heart is `WS.Protocol`, a **sans-I/O state machine** — one instance per connection, either role — that never touches a file descriptor.
- Every RFC rule lives in that one testable place; the blocking client, the epoll server, and the in-process benchmark all sit behind the same machine unchanged.
- Layers are strictly bottom-up: frame codec → UTF-8 → handshake → deflate → protocol machine → client / server.
- The server is a platform-neutral session layer over a completion-shaped **transport** seam (ADR-0001/0003): epoll on Linux and IOCP on Windows (native `wss://` over lwpt's memory-BIO accept API — OpenSSL on Linux, SChannel on Windows x64 and win32 — shared through `WS.Transport.TlsServer`), Network.framework on macOS (native `wss://` inside the platform stack). The client runs on POSIX and Windows (direct WinSock2) with TLS delegated to lwpt's `TransportSecurity`.
- The server bounds what one peer can cost: six `TWSServer` properties cap unsent output, connection count and session clocks, and one sweeper thread posts clock checks onto each connection's execution context (ADR-0005).
- The server accepts nothing until `Start` or `Run`: `Create` binds and resolves `Port`, so handlers assigned before `Start` govern every connection on every transport ([ADR-0006](adr/0006-server-opens-on-start-not-create.md)).

## The sans-I/O core

The owner of a `TWSProtocol` feeds raw socket bytes into `Ingest` and writes
whatever `OutPtr`/`OutPending` holds back to the socket; the machine never
performs I/O itself. Fragmentation, mask-direction policing, control-frame
interleave, fail-fast streaming UTF-8, close-code validation, RSV bits, and
deflate negotiation are all decided inside the machine.

`Ingest` mutates its buffer (in-place unmask) and returns `False` exactly
once on protocol failure, after queueing the appropriate close frame
(1002 / 1007 / 1009): the owner flushes the pending output, then drops TCP.

## Layers, bottom-up

| Unit | Role |
|------|------|
| `WS.Clock` | `WSMonotonicMs`, the monotonic millisecond clock behind every deadline (session clocks, close drains, TLS handshake budgets, accept backoff, the client's bounded read); `CLOCK_UPTIME_RAW` on macOS, where FPC 3.2.2's `GetTickCount64` is wall-clock |
| `WS.Frame` | header parse/encode, strict minimal-length rules; masking via byte loop / UInt64 / SSE2 (Linux & Windows x86_64) / paired AArch64 `ldp`/`stp`, plus `MovePayload` (`libc` `memcpy` on Unix, `msvcrt.dll` `memcpy` on Windows) |
| `WS.Utf8` | Höhrmann DFA with a 64-byte unrolled ASCII fast path; resumable across fragments |
| `WS.Handshake` | upgrade request/response both directions, `Sec-WebSocket-Accept`, RFC 6455 subprotocol validation/matching (`HandshakeJoinProtocols`, `HandshakeHasProtocol`, `HandshakeMatchProtocol`), custom header validation, deflate parameter negotiation |
| `WS.Url` | RFC 6455 §3 `ws://` / `wss://` URIs for the client: case-insensitive scheme, ASCII registered names, IPv4 and bracketed IPv6 literals, RFC 3986 userinfo accepted and never sent (RFC 6455 has no URI credentials), port 1–65535 with the scheme default when absent, the §3 resource name (`ws://h?x=1` requests `/?x=1`), fragments refused (§3), control characters and spaces refused in host, path and query, and the §4.1 `Host` value (brackets kept, port only when it is not the scheme default) |
| `WS.Deflate` | RFC 7692 over paszlib: raw deflate, sync flush, 4-byte tail, context takeover control, `TWSDeflater.CompressTo` buffer reuse, inflate output cap, and 512 KiB `DeflateShrinkFloor` memory shrink |
| `WS.Protocol` | the sans-I/O machine above, including fragmented/streamed sends (`BeginMessage`/`SendFragment`/`EndMessage` with interleaved control frames), opt-in `OnFragment` streaming receive, 512 KiB `BufferShrinkFloor` hysteresis (`FOut`/`FMsg`/`FCarry`, read via `OutCapacity`/`MsgCapacity`/`CarryCapacity`, shrink after 8 below-floor cycles or on idle via `TrimBuffers`, triggered automatically by `TWSServer.BufferTrimIdleMs` — default 5 s even with keepalive off — and by `TWSClient.ReadMessage` on timeout), and loud `EWSProtocol` rejection of whole-message sends mid-fragment, negative lengths, and >125 B control payloads instead of silent drops |
| `WS.Client.Connect` | client TCP resolution (`getaddrinfo`, `AF_UNSPEC`) and RFC 8305 Happy Eyeballs v2 connection racer: IPv6/IPv4 interleaving, 250 ms stagger shortened to share a tight budget, 10 ms minimum spacing even after immediate failures, multi-socket `poll`/`select` readiness within one shared `ConnectTimeoutMs` deadline |
| `WS.Client` | blocking client, `ws://` and `wss://` (TLS via lwpt's `TransportSecurity`); URLs go through `WS.Url` and connects race via `WS.Client.Connect`; supports `Origin`, `AddHeader`/`ClearHeaders` (rejecting reserved and duplicate names and ASCII control chars), `SetProtocols`/`SelectedProtocol`, `TlsOptions`/`PeerCertificate` (custom PEM anchors, `CaFile`, `wtmAnchorsOnly`, PKCS#12 client auth, `InsecureSkipVerify`), and fragmented sends (`BeginMessage`/`SendFragment`/`EndMessage`); messages queue for `ReadMessage`, or go to an optional synchronous `OnMessage` or pre-connect `OnFragment` inside the read that completed them; a transport/peer failure after `Connect` never raises (`Open` goes False, `ReadMessage` returns False / `wrrClosed`), while `Connect` and caller API misuse (sending when disconnected, mid-fragment whole-message sends, negative lengths on `SendText`/`SendBinary`/`Ping`, or >125 B `Ping`) raise `EWSClient`; `ConnectTimeoutMs`, `HandshakeTimeoutMs` and `CloseTimeoutMs` (10 s, 10 s, 5 s by default) bound TCP connect, the opening handshake and the close echo — over `wss://`, a positive `HandshakeTimeoutMs` bounds TLS negotiation, the encrypted upgrade send and the 101 wait under one monotonic deadline via lwpt's `StartBoundedTransportSecurity` (disarmed by `TransportSecurityClearDeadline` before ordinary traffic so established sessions outlive the handshake budget, with `<= 0` opting out), while bounded `ReadMessage(..., ATimeoutMs)` (including `<= 0` non-blocking polls) and `CloseTimeoutMs` run through lwpt's `TransportSecurityReadBounded` so buffered TLS plaintext and complete buffered TLS records drain without waiting on the socket, partial TLS records time out without losing session state, and blocking mode is restored before returning — and `BufferTrimIdleMs` (5 s by default) trims idle >512 KiB protocol buffers on bounded `ReadMessage` timeouts once the quiet window has elapsed (polls retain oversized buffers until the configured quiet window has elapsed, after which `ReadMessage(..., 0)` or short bounded reads can also trim them); plaintext sends never raise `SIGPIPE` (`MSG_NOSIGNAL` on Linux, `SO_NOSIGPIPE` on Darwin), and Linux `wss://` OpenSSL socket BIO calls run inside a per-thread `SIGPIPE` shield (`FpSigProcMask` + `sigtimedwait`, duetto#79); `EINTR` is retried on plaintext sockets and on Unix `wss://` waits inside lwpt's `TransportSecurity`, and reconnects release everything the previous connection held |
| `WS.Transport` | the completion-shaped transport contract (ADR-0001, ADR-0007): submit sends/closes, receive data/lifecycle completions on the transport's execution context (ADR-0003), gather send (`SupportsGather` / `SubmitSendV`, ADR-0004), `PeerAddress`/`PeerPort` formatting (`WSFormatIPv4`/`WSFormatIPv6` normalizing `::ffff:a.b.c.d`), `PendingBytes`, `PollInbound` (non-blocking inbound drain before idle close, #101), `ReloadTls(APkcs12Path, APassphrase)`, `EWSTransport` error propagation out of `Run`, `IsStopped`, and `WSParseBindAddress` |
| `WS.Transport.ConnMap` | O(1) open-addressed connection-ID lookup table used by all three transports and `TWSServer` |
| `WS.Transport.BufferPool` | lock-free / single-thread slab pool for IOCP send (256 KiB) and receive (64 KiB) buffers |
| `WS.Transport.PostQueue` | thread-safe FIFO behind the reactor transports' `SubmitPost` with edge-triggered `Push(..., out AWasEmpty)` wakeups |
| `WS.Transport.TlsServer` | platform-neutral per-connection server TLS over lwpt's memory-BIO accept API: handshake pump, accepted-prefix re-offer, input/output flow accounting, `close_notify` drain, and live `Reload`; used by the fd-owning transports only |
| `WS.Transport.Epoll` | Linux transport: `accept4(O_NONBLOCK\|O_CLOEXEC)`, `FD_CLOEXEC`, bind `''` is IPv4-only and `::` sets `IPV6_V6ONLY=1` (IPv6-only on Linux), one shared 256 KB read buffer, bounded reads per readiness event, socket events processed ahead of cross-thread posts and per-socket `PollInbound` before idle closes (#101), zero-`epoll_ctl` steady-state backpressure, gather send via `sendmsg` on plaintext connections; native `wss://` + live `ReloadTls` through `WS.Transport.TlsServer`; reserve descriptor and accept backoff for descriptor exhaustion |
| `WS.Transport.NetworkFramework` | macOS transport (ADR-0002): `nw_listener`/`nw_connection` C API, bind `''` is dual-stack (does not set `IPV6_V6ONLY`), one serial dispatch queue per connection, gather send (`dispatch_data` free destructor), 8-slot pipelined sends (256 KiB budget), 256 KiB recv cap, cancellable `dispatch_source` close-drain timer (#108), native TLS via PKCS#12 `SecIdentity` with random keychain passphrase, dead-PID stale keychain sweep, and pre-validated listener rotation for live `ReloadTls` |
| `WS.Transport.Iocp` / `WS.Transport.Iocp.Native` | Windows transport: one completion-port thread with batched `GetQueuedCompletionStatusEx` (64 entries), bind `''` is IPv4-only and `::` is IPv6-only, `AcceptEx`/`WSARecv`/`WSASend` gather sends backed by `WS.Transport.BufferPool` slabs, deferred post delivery with non-blocking completion drain (`PollInbound` / pre-post drain, #101), bounded TLS and plaintext close drains (#99), native `wss://` (x64 and win32 via SChannel) + live `ReloadTls` through `WS.Transport.TlsServer`, sticky `Stop` with `PQCS` retry, and accept backoff |
| `WS.Server.Upgrade` | validates response headers for the upgrade hook. Applications can keep using `WS.Server.TWSUpgradeContext`. |
| `WS.Server` | platform-neutral session layer: handshake accumulation, protocol wiring, write-corking during `IngestAndFlush` (small non-gather sends coalesce until 32 KiB, `MaxPendingOutput`, or handler return — a handler blocking between sends delays the first reply until it returns), flush/backpressure policy over the transport seam; `SendText`/`SendBinary`/`BeginMessage`/`SendFragment`/`EndMessage`/`Ping` (raising `EWSProtocol` on mid-fragment whole-message sends, negative lengths on `SendText`/`SendBinary`/`Ping`, or >125 B pings instead of dropping silently) plus opt-in `OnFragment`; `PeerAddress`/`PeerPort`, `Handshake`/`Path`/`Host`/`Origin`/`Subprotocol`, `PendingOutput`, `Stopped`; locked `SetProtocols` and mutable `TWSUpgradeContext` (`SelectedProtocol`, `AddHeader`/`ResponseHeaders`, `UserData`); any-thread procedures `TWSServer.Post(AConnId, AProc)`, single-proc coalesced `Wake(AConnId, AProc)`, `PostAll(AProc)`, `ReloadTls(APkcs12Path, APassphrase)`, and legacy `Conn.Post`; handler fault containment (1011 + `OnError`); and six resource-bound properties checked by one zero-wakeup-when-idle sweeper thread (see [Server resource bounds](#server-resource-bounds)) |

Units higher in the table never depend on units lower down. The programs in
`source/apps/` depend on the library, never the other way around.

## Client delivery and close results

`Connect` accepts at most 65,536 bytes through the blank line of the
upgrade response. It feeds any trailing frames through the same path as
`ReadMessage`. If a peer sends its greeting and Close together, the client
flushes the echo and clears `Open`. Queued messages remain readable.

Choose one delivery mode. With neither callback, `ReadMessage` returns
whole messages. With `OnMessage`, the caller handles each message inside
the read. To receive pieces, assign `OnFragment` before `Connect`. Both
callbacks can run during `Connect` itself and allow sends. A nested read
or reconnect raises `EWSClient`. Calling `Close` there sends the frame and
leaves the wait to the pump. An escaping exception ends the connection.

`OnFragment(Client, Text, First, Final, P, Len)` borrows the bytes for
the call. A text character can span calls. Accumulate from `First` and
commit only on `Final`, which can carry zero bytes. Discard any unfinished
message if the connection ends. A compressed message arrives as one
validated fragment.

`CloseCode` and `CloseReason` retain a local close decision even if the
peer replies differently. `CloseReceived`, `PeerCloseCode` and
`PeerCloseReason` record the peer's first valid Close through cleanup,
until the next `Connect`. An empty Close gives 1005. A connection that
ends without a peer Close gives 1006 for the peer, including when the
client timed out waiting for an echo. Both are local indicators.

## Server resource bounds

`WS.Server` bounds what one peer can cost the host through six `TWSServer`
properties. `MaxConnections` is checked on the accept path, before a
session connection exists (the `Run` thread on epoll and IOCP, the listener
queue on Network.framework), so a change applies to later accepts. The
other five are judged on each connection's own execution context
(ADR-0003). `MaxPendingOutput` is read on every flush. Each clock takes its
property's value when it is armed: `HandshakeTimeoutMs` at accept,
`CloseTimeoutMs` when a close or drain begins, `IdleTimeoutMs` and
`PingIntervalMs` when the connection opens and whenever the peer sends. A
change therefore never moves a deadline that is already armed. Set them all
before `Run`. [deployment.md](deployment.md#server-limits-for-production-hosts)
says which ones a production host should set.

| Property | Default | What it bounds | When it trips |
|---|---|---|---|
| `MaxPendingOutput` | 4 × the constructor's message cap `AMaxMessage` (16 MiB, so 64 MiB), at least 1 MiB; 0 = unbounded | protocol output one connection holds unsent because the peer is not reading | Judged on every flush. Crossing it drops the connection without a close frame. A connection already draining towards its drop is exempt: `CloseTimeoutMs` bounds that drain, and with `CloseTimeoutMs = 0` nothing in the session does. |
| `MaxConnections` | 0 = unbounded | live session connections, handshaking ones included | An accept past the cap is closed at once, before any session state exists: no handshake, no `OnOpen`, no `OnClientClose`. |
| `HandshakeTimeoutMs` | 10 s; 0 = never | time from accept until the 101 is handed to the transport | Silent drop; `OnOpen` never fired. On a TLS listener this clock also starts at accept, so it bounds TLS handshake and HTTP upgrade together. |
| `CloseTimeoutMs` | 10 s; 0 = never | time a peer gets to answer a Close, or to read what drains ahead of a drop (a 403, an `OnPlainRequest` answer, a protocol-error or 1011 close frame) | Drop. The budget is armed once per drain; peer traffic does not extend it. |
| `IdleTimeoutMs` | 0 = never | time without a single byte from the peer on an open connection | 1001 `idle timeout` is queued best effort, then the connection is dropped without waiting for the echo; `OnClientClose` fires. |
| `PingIntervalMs` | 0 = never | quiet time before the server pings the peer | One ping per quiet period. Any byte from the peer, a pong included, restarts the ping and idle clocks, so a peer that answers pings is not idle. |

The opening handshake has a fixed cap that is not a property:
`WS_MAX_HANDSHAKE` in `WS.Handshake`, 16 KiB of request header block
(request line through the terminating blank line). Frames a client
pipelines behind a complete block do not count towards it. A block past
the cap is answered with `431 Request Header Fields Too Large` (RFC 6585),
best effort, and the connection is dropped. It never opened, so neither
`OnOpen` nor `OnClientClose` fires. The search for the blank line resumes
where the previous read stopped, so a trickled request costs linear time.

A handler fault is bounded the same way. An exception escaping `OnOpen`,
`OnMessage`, `OnClientClose` or a `Post` proc is caught where the server
called the handler, on every transport. If the connection it escaped
from is still open, it queues 1011; one that is already closing gets no
1011. Either way it is dropped once its queued output is on the wire, or
when `CloseTimeoutMs` lapses for a peer that is not reading. `TWSServer.OnError`
reports the exception on the failing handler's execution context, and `Run`
and every other connection carry on. A raising `OnClientClose` has nothing
left to close and is only reported. `OnUpgradeRequest` and `OnPlainRequest`
are outside this policy: an exception there is a refusal.

### Connection IDs and transport failures

Post and wake calls use nonzero IDs scoped to one server. Each ID is
issued at most once. If a new connection would wrap the counter, the
listener stops and `Run` raises `EWSTransport`. This applies to bounded
and blocking runs, including a later call after the failure. A 32-bit
process has 4,294,967,295 IDs per listener. See
[ADR 0008](adr/0008-connection-identity-and-publication.md).

A single `Stop` persists across wait boundaries. A fatal wait failure
also sets `Stopped` and raises from the current `Run`, even in the IOCP
drain before pending posts. Failure to resume a short Windows send closes
the affected session and returns its admission slot.

### Output drain notifications

`TWSConnection.NotifyWhenDrained` installs one callback for a producer
waiting for `PendingOutput` to fall to a low-water mark. While armed, the
transport also reports progress on fully accepted sends. The server
checks the count after flushing and again when its posted callback runs.
A refill above the threshold keeps the request armed. See
[ADR 0009](adr/0009-output-drain-notifications.md) and the
[producer example](deployment.md#resume-a-paused-producer).

### Session clocks and the sweeper

`HandshakeTimeoutMs`, `CloseTimeoutMs`, `IdleTimeoutMs`, `PingIntervalMs`
and `BufferTrimIdleMs` are session clocks. Each connection keeps its
deadline, its ping due time and (only while `HasOversizeBuffers` is True)
its idle buffer-trim due time in `WSMonotonicMs` milliseconds and writes
them only on its own execution context. Each `TWSServer` owns one sweeper
thread, started by the constructor and joined first by `Destroy`. Every
100 ms (`SweepIntervalMs`) it takes the registry lock, walks the live
connections and compares each one's earliest due time with the clock. For
a connection that is due, can receive posts and has no check queued, it posts `CheckClock`
onto that connection's execution context through the transport's
`SubmitPost`, the cross-thread hand-off behind `TWSConnection.Post`.
An overdue clock awaiting publication keeps its original deadline and
remains eligible on the next sweep. The
sweeper reads the due time without synchronizing with the connection and
may see a stale value: a stale earlier value costs a spare check, and a
stale later one defers the check to a following sweep. `CheckClock`
re-reads the clocks on the connection's own context and does the work
there: it drops a lapsed handshake, closes an idle connection with 1001,
drops a lapsed close or drain, sends a due ping, or calls `TrimBuffers`
to release idle >512 KiB protocol buffers once `BufferTrimIdleMs` has
elapsed without traffic. Clock events therefore keep ADR-0003's
per-connection serialization on every transport.
[ADR-0005](adr/0005-session-clock-sweeper-and-close-drain-budget.md)
records this decision.

Two consequences follow. A clock acts up to one sweep interval late, or
later when a stale read defers its check, plus however long the
connection's execution context is busy; on epoll and IOCP that context is
the one `Run` thread every connection shares. When no connection has an
armed clock (`FArmedClocks = 0`), the sweeper sleeps indefinitely on an
event until a clock is armed or the server shuts down, incurring zero idle
wakeups and zero idle lock contention (duetto#102); normal small-message
traffic never arms `BufferTrimIdleMs`, so the idle sweeper stays parked
unless a connection is holding an oversized (>512 KiB) buffer.

### Compression buffers

By default each connection allocates both codecs when it negotiates
permessage-deflate. Set `TWSServer.LazyDeflate` before accepting clients
or `TWSClient.LazyDeflate` before connecting to defer each allocation
until the first compressed message in that direction. A sans-I/O host
can pass `ALazyDeflate` to `TWSProtocol.Create`. The handshake and frame
rules stay the same. The server still routes compressed sends through
the encoder even before the encoder exists.

The inflater gives up oversized scratch space at the next message
after a single large output. Two consecutive outputs over 512 KiB let
it reuse capacity during a run. A small message ends that run. A small
send also releases a large compressor buffer. Both scratch buffers count
towards `HasOversizeBuffers`. Idle trimming preserves the compression
dictionary, partial messages and data borrowed by a callback.

### Transport bounds

- **Descriptor exhaustion (epoll).** A level-triggered listener that cannot
  accept stays readable, so an accept failure that is only returned would
  spin `epoll_wait`. `WS.Transport.Epoll` holds one reserve descriptor open
  on `/dev/null`. When `accept` fails with `EMFILE` or `ENFILE`, it closes
  the reserve, accepts the peer at the head of the backlog, closes that peer
  at once and reopens the reserve. The backlog is shed rather than spun on,
  at most 64 peers per listener event (`MaxShedPerEvent`). When the reserve
  cannot be had either, or accept fails with `ENOBUFS` or `ENOMEM`, the
  listener leaves the epoll interest set for 100 ms (`AcceptBackoffMs`) and
  `Run` re-arms it; a re-arm that fails retries after another 100 ms.
- **Accept backoff (IOCP).** When `WS.Transport.Iocp` cannot create an
  accept socket, or `AcceptEx` fails with anything other than a reset
  backlog entry (`WSAENOBUFS`, `WSAEMFILE` and the like), the listener stays
  unarmed for 100 ms and the completion loop re-arms it, instead of raising
  out of `Run`.
- **Close-drain budget.** `TWSTransportTls.HandshakeDeadlineMs` (default
  10 s) bounds the TLS handshake on the fd-owning transports and is reused,
  on all three transports, as the time a close that is still delivering its
  final bytes may hold the connection after the session dropped it. On
  epoll it bounds the TLS close drain (`close_notify` out, then FIN and the
  peer's EOF); a plaintext epoll connection closes at once and has no
  drain. On IOCP it bounds every graceful close, TLS or plaintext: an
  in-flight send ahead of `close_notify` or FIN (duetto#99), the
  `close_notify` drain, and the wait for the peer's EOF after FIN. On both,
  the transport's 100 ms deadline sweep closes the socket abortively when
  the budget lapses. On Network.framework the budget bounds any close
  deferred behind an in-flight send, TLS or not, via a cancellable
  `dispatch_source` timer on the connection's queue that cancels cleanly
  when the connection finishes draining (duetto#108). IOCP and
  Network.framework read the field with `Enabled = False` too.

The transport budget starts only after the session drops the connection.
A peer that stops reading can hold a descriptor for up to `CloseTimeoutMs`
in the session and then up to `HandshakeDeadlineMs` in the transport's
close drain. With `CloseTimeoutMs = 0` the session stage has no bound, so
the transport budget never starts for a peer that never reads. Connections
in that transport drain are already out of the session registry, so
`MaxConnections` no longer counts them.

## Validation strategy

Four nets, from innermost to outermost:

1. **Co-located unit suites** (`lwpt test`, 13 suites in `source/units/*.Test.pas`): RFC §5.7 frame
   vectors and strictness, an exhaustive 16.8M-case UTF-8 differential,
   handshake acceptance/rejection matrices (including subprotocol, explicit
   window sizes and version advertisement), deflate round-trips with takeover,
   byte-aligned final blocks inside a message, buffer shrink and
   bomb-cap checks, a protocol conformance suite asserting *wire* close
   codes in both roles plus direct-send and streaming-fragment behavior,
   `WS.Transport.PostQueue` (FIFO order, stop rendezvous, edge-triggered
   `AWasEmpty`), `WS.Transport.ConnMap` (O(1) insert/lookup/delete/grow),
   `WS.Transport.BufferPool` (slab pool reuse and bounds),
   `WS.Transport.TlsServer` (flow control and accepted-prefix carry),
   `WS.Transport` (bind-address parser, `PeerAddress` normalization, default
   gather), `WS.Url`, `WS.Clock`, and the `WS.Client.Connect` launch schedule.
2. **`wsinterop`**: own client ↔ own server over real TCP, plus raw-socket
   violations, client-delivery, client-robustness (including socket-level
   Happy Eyeballs v2 with controlled pending sockets, immediate failures,
   a live fallback and a Linux accept queue stall), client-URL, upgrade-hook, handler-fault,
   handshake-size, limits, plaintext egress-backpressure, `server-push`
   (ID-safe `Post`, coalesced `Wake`, `PostAll`, `PendingOutput`),
   `server-api` (`PeerAddress`/`PeerPort`, `Ping`, subprotocol negotiation,
   custom 101 headers, fragmented send and `OnFragment` streaming receive),
   `client-api` (`Origin`, custom headers, subprotocol negotiation,
   fragmented send, pre-connect `TlsOptions` validation), and a native
   `wss://` section on each platform (handshake, echo, scoped trust,
   peer certificate, live `ReloadTls` and close). Linux also checks
   flow control, `close_notify`, handshake deadline, inbound budget,
   isolated `SSL_CERT_FILE` and `SIGPIPE=SIG_DFL` teardown.
3. **The Autobahn testsuite** in both directions via Docker — the industry
   conformance net. See [tooling.md](tooling.md#autobahn-testsuite) for how
   it runs and is judged.
4. **Cross-implementation checks**: `tools/crosscheck.py` validates against
   the Python `websockets` reference library in both directions, including
   fragmentation reassembly and permessage-deflate; the client also passes
   against a Rust `tungstenite` server.

## Performance

See [comparison.md](comparison.md) for measured benchmarks against
tungstenite (Rust) and `websockets` (Python), plus an architectural
comparison with tokio-websockets, fastwebsockets, websocket.zig, and
uWebSockets.
