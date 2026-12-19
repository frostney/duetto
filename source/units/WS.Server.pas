unit WS.Server;

// Platform-neutral WebSocket server session layer. Per connection: a
// TWSProtocol does every byte of RFC 6455; this unit only moves bytes
// between the platform transport (WS.Transport, selected per platform
// below) and that machine. Handshakes are accumulated until the blank
// line, parsed by WS.Handshake, answered, and the connection flips from
// "handshaking" to "open". A well-formed non-upgrade request may
// instead be answered by the host via OnPlainRequest (single-shot,
// then close); with the hook unset it is refused exactly as before.
// Between parse and answer of a valid upgrade the host may veto it via
// OnUpgradeRequest (403, then close) or attach UserData to the
// connection it is about to open; with that hook unset every
// well-formed upgrade is accepted exactly as before.
//
// Concurrency (ADR-0003): callbacks fire on the transport's execution
// context — the Run thread on Linux (epoll) and Windows (IOCP),
// per-connection serial dispatch queues on macOS (Network.framework).
// Per-connection order is guaranteed everywhere; handlers for DIFFERENT
// connections may run concurrently on macOS, so cross-connection state
// in user handlers needs the user's own synchronization. The hot path
// here is confined to one connection and stays lock-free. The one lock
// guards the connection registry: it is taken on accept and close, by
// each Post's rendezvous, and by the clock sweeper for one walk of the
// live connections about every 100 ms (ADR-0005) — never on the
// receive or send path.
// TWSConnection.Post is the one cross-thread hand-off: it schedules a
// proc onto the connection's callback context via the transport seam,
// so server-driven pushes need no locks of their own.
//
// Containment: an exception escaping a user handler (OnOpen, OnMessage,
// OnClientClose, a Post proc) is caught where this unit called it and
// costs only that connection — see TWSServer.OnError.

{$I WS.Shared.inc}

interface

{$if defined(LINUX) or defined(DARWIN) or defined(WINDOWS)}

uses
  Classes,
  syncobjs,
  SysUtils,

  WS.Clock,
  WS.Handshake,
  WS.Protocol,
  WS.Server.Upgrade,
  WS.Transport,
  WS.Transport.ConnMap;

type
  TWSServer = class;
  TWSConnection = class;

  TWSConnState = (wcsHandshake, wcsOpen, wcsClosing);

  // FPC 3.2.2 has no anonymous methods ("reference to"), so a plain
  // method pointer is the closure type: two raw pointers, nothing to
  // heap-manage, and it carries the object state a push source needs.
  TWSConnProc = procedure(AConn: TWSConnection) of object;

  TWSConnection = class
  private
    FServer: TWSServer;
    FTConn: TWSTransportConn;
    // The transport's id, cached at accept: Id and Post must not reach
    // through FTConn once the transport may have freed it (Destroy).
    FId: NativeUInt;
    FState: TWSConnState;
    FProto: TWSProtocol;
    FHsBuf: RawByteString;     // handshake accumulator
    // Drop this connection as soon as its out queue drains. Set both by
    // the failure path (protocol error: get the close frame out, then
    // die) and by the successful single-shot plain-HTTP response (write
    // the body, then close — there is no keep-alive).
    FDropPending: Boolean;
    FDeliveryDepth: Integer;   // nested Ingest/OnOpen/Post delivery depth — drops defer while > 0
    FDropping: Boolean;        // teardown running; re-entrant drops no-op
    FDropDeferred: Boolean;    // dropped mid-delivery; freed on unwind
    // A handler raised on this connection: 1011 is queued, the drop
    // follows once it is on the wire, and peer bytes are no longer
    // ingested (the raise may have abandoned the machine's frame loop
    // mid-read, so its input state is not trusted again).
    FFaulted: Boolean;
    // Clock state, all in WSMonotonicMs milliseconds, written only on
    // this connection's execution context. FDeadline is when the peer
    // must have done what the current state is waiting for (finished
    // the handshake, answered a close, read a draining response, sent
    // any byte at all when idle timing is on); FPingDue is when the
    // keepalive ping goes out; 0 = not armed. FSweepAt is the earlier
    // of the two and the one field the sweeper thread reads without
    // synchronizing with this context: a stale earlier read costs a
    // spare post, and a stale later one defers the check to a later
    // sweep (the posted check re-judges against the authoritative
    // values on this context). FSweepPosted keeps the sweeper from
    // re-posting an already queued check; it is set right before each
    // post and cleared by that post's proc before it judges anything.
    // FClockArmed tracks whether this connection currently contributes
    // to FServer.FArmedClocks so the sweeper sleeps without waking when
    // no connection carries an armed clock.
    FDeadline: QWord;
    FPingDue: QWord;
    FTrimDue: QWord;
    FSweepAt: QWord;
    FSweepPosted: Boolean;
    FClockArmed: Boolean;
    // Own slot in FServer.FRegistry, or -1 when unregistered (set at
    // construction, before the object is reachable). Once registered,
    // written and read only under FServer.FLock; makes the Post
    // rendezvous O(1) instead of a scan of every live connection.
    FRegistryIndex: Integer;
    // Atomic latch for TWSServer.Wake: 1 while a coalesced wake is
    // queued for this connection, cleared just before AProc runs so a
    // concurrent producer event schedules a fresh wake and never misses.
    FWakePending: LongInt;
    FDrainProc: TWSConnProc;
    FDrainThreshold: NativeInt;
    FDrainPosted: Boolean;
    FCorked: Boolean;
    FHandshake: TWSServerHandshake;
    FPeerAddress: string;
    FPeerPort: Word;
    function CanNotifyDrain: Boolean;
    procedure CheckDrain;
    procedure DeliverDrain(AConn: TWSConnection);
    procedure Reschedule;
    procedure ArmDeadline(AMs: Integer);
    procedure BeginDrain;
    procedure NoteActivity;
    procedure UpdateTrimClock;
    procedure CheckClock(AConn: TWSConnection);
    procedure ProtoMessage(AText: Boolean; P: PByte; ALen: NativeInt);
    procedure ProtoFragment(AText, AFirst, AFinal: Boolean; P: PByte;
      ALen: NativeInt);
    function GetId: NativeUInt;
    function GetPath: string;
    function GetHost: string;
    function GetOrigin: string;
    function GetSubprotocol: string;
    // SendText/SendBinary. Where the transport can gather and the
    // protocol allows it, header + the caller's payload go out in one
    // write and only what the transport did not take is queued — no copy
    // into the protocol's out queue on the common path.
    function SendData(AText: Boolean; P: PByte; ALen: NativeInt): Boolean;
  public
    UserData: Pointer;
    constructor Create;
    destructor Destroy; override;
    // Callable from this connection's callback context (ADR-0003).
    // False = the transport reported the connection dead during the
    // flush: the connection was dropped and the reference must not be
    // touched again. OnClientClose fires as part of that drop —
    // nested inside this call when the drop is immediate, or after the
    // current OnMessage/OnOpen/Post delivery unwinds when it is deferred
    // (the free is deferred there so pipelined frames cannot be parsed
    // in freed memory). True = the connection is still alive,
    // including the no-op cases (not yet open, already closing). This
    // matches the pre-seam reactor's drop semantics; ignoring the
    // result is legal Pascal and keeps old callers valid.
    //
    // True is a liveness signal, NOT a delivery or queueing one: it is
    // also what you get when the call did nothing at all (state is not
    // wcsOpen — still handshaking, or already closing) and when the
    // protocol layer discarded the message after a close was queued or
    // the permessage-deflate compressor failed. The only thing this result
    // reports is False = dropped; if you need to know that bytes were
    // actually queued, track it at the protocol layer, not here. Inside
    // your own OnClientClose handler the connection is already being
    // dropped, so these return False without queueing anything.
    //
    // Caller misuse never drops silently: calling SendText/SendBinary
    // while the connection is open and a fragmented BeginMessage stream is
    // active, or passing ALen < 0 whenever the connection is not dropping,
    // raises EWSProtocol (which TWSServer's handler fault containment
    // turns into a 1011 close + OnError unless caught).
    function SendText(P: PByte; ALen: NativeInt): Boolean;
    function SendBinary(P: PByte; ALen: NativeInt): Boolean;
    // Queue and flush an application-initiated WebSocket Ping frame (#41).
    // Follows the same Boolean liveness contract as SendText/SendBinary;
    // raises EWSProtocol if ALen < 0 or ALen > WS_MAX_CONTROL_PAYLOAD
    // (RFC 6455 §5.5) whenever the connection is not dropping.
    function Ping(P: PByte; ALen: NativeInt): Boolean; overload;
    function Ping(const APayload: RawByteString = ''): Boolean; overload;
    // Fragmented / streamed send (#42). Control frames (Ping/Close) may
    // interleave between fragments.
    function BeginMessage(AText: Boolean): Boolean;
    function SendFragment(P: PByte; ALen: NativeInt;
      AFinal: Boolean = False): Boolean;
    function EndMessage(P: PByte = nil; ALen: NativeInt = 0): Boolean;
    // Same contract as SendText/SendBinary: False = the transport
    // declared the connection dead while the close frame flushed and
    // the connection was dropped (freed before Close returns, or right
    // after the current OnMessage/OnOpen/Post delivery unwinds) — do not
    // touch the reference again. True = still alive, including the
    // no-op case where the connection is already closing or not open.
    // AReason must be valid UTF-8 (trimmed to a complete UTF-8 prefix
    // within 123 bytes on the wire); invalid UTF-8 raises EWSProtocol
    // without altering connection state on open and already-closing
    // connections alike.
    function Close(ACode: Word = 1000; const AReason: string = ''): Boolean;
    // Runs AProc on this connection's callback context with the same
    // guarantees as OnMessage (ADR-0003): serialized with the
    // connection's other callbacks, in post order per calling thread.
    // Callable from ANY thread — the one cross-thread hand-off the API
    // has; SendText/SendBinary/Close inside AProc behave exactly as
    // they do inside OnMessage.
    //
    // Lifetime contract: hold connection references only from OnOpen
    // until your OnClientClose handler returns — inside that window
    // Self is guaranteed allocated, and Post on a connection that is
    // concurrently dropping is safe: the post is silently discarded.
    // Posts still in flight when the connection drops or the server
    // shuts down are discarded too (AProc never runs; the internal
    // envelope is freed). Posting after your OnClientClose returned,
    // or racing TWSServer.Destroy, is undefined behaviour (on the
    // Network.framework backend such a race can still deliver AProc
    // mid-teardown rather than discarding it).
    //
    // A nil AProc is a no-op: nothing is scheduled and nothing runs. An
    // exception escaping AProc is contained like one from OnMessage
    // (see TWSServer.OnError): the connection closes with 1011.
    procedure Post(AProc: TWSConnProc);
    // Outbound bytes currently buffered in the protocol queue plus any
    // bytes held in flight by the transport. TLS includes the remaining
    // plaintext of an unfinished write until the backend credits it,
    // even when it has already produced some of the ciphertext.
    // Callable from this
    // connection's callback context so streaming hosts (e.g. live video)
    // can drop or coalesce frames under backpressure before hitting
    // MaxPendingOutput.
    function PendingOutput: NativeInt;
    // On this connection's callback context, arm one later call when
    // PendingOutput falls to ALowWaterBytes or below. True means pause.
    // False means already low, closing, or explicitly cancelled (nil).
    // Replaces a previous request. Keep the handler alive until delivery,
    // replacement, cancellation or OnClientClose. Post containment applies.
    // A negative threshold raises EArgumentOutOfRangeException before
    // changing a previous request.
    function NotifyWhenDrained(ALowWaterBytes: NativeInt; AProc: TWSConnProc): Boolean;
    property Proto: TWSProtocol read FProto;
    property Id: NativeUInt read GetId;
    property PeerAddress: string read FPeerAddress;
    property PeerPort: Word read FPeerPort;
    property Handshake: TWSServerHandshake read FHandshake;
    property Path: string read GetPath;
    property Host: string read GetHost;
    property Origin: string read GetOrigin;
    property Subprotocol: string read GetSubprotocol;
  end;

  // P/Len are valid only for the duration of the callback: they may point
  // into a transport read buffer shared by every connection, overwritten
  // by the next read on any of them. Copy the bytes to keep them —
  // including before handing them to Post.
  TWSServerMessage = procedure(AConn: TWSConnection; AText: Boolean;
    P: PByte; Len: NativeInt) of object;
  TWSServerFragment = procedure(AConn: TWSConnection;
    AText, AFirst, AFinal: Boolean; P: PByte; Len: NativeInt) of object;
  TWSServerNotify = procedure(AConn: TWSConnection) of object;
  // See TWSServer.OnError. AError is the exception that escaped a
  // handler on AConn, or nil when the raised object is not an Exception.
  TWSServerError = procedure(AConn: TWSConnection;
    AError: Exception) of object;

  // Answer a plain HTTP request on the WebSocket port (see
  // TWSServer.OnPlainRequest). AHS carries the request as parsed by
  // WS.Handshake — Method, Path (the request-target) and Host are
  // filled; the WebSocket-only fields are not meaningful here.
  //
  // Path is the request-target exactly as received, NOT normalised. RFC
  // 7230 §5.3.2 lets a client send absolute-form ('GET
  // http://host/x HTTP/1.1', which proxies do and any client may), so a
  // hook that matches on Path must either accept absolute-form or
  // reject what it does not recognise — comparing Path = '/x' alone
  // will silently miss those requests.
  //
  // ARawRequest is exactly this request's header block (request line
  // through the terminating blank line) and nothing pipelined behind
  // it; query further headers with WS.Handshake.HeaderValue. Return
  // True with AResponse holding a complete HTTP/1.1 response — status
  // line, headers, body — and the bytes are written verbatim, then the
  // connection is closed (include a 'Connection: close' header so
  // well-behaved clients expect that). Return False (AResponse ignored)
  // for the standard refusal.
  //
  // Returning True with an EMPTY AResponse is treated as False: an
  // empty response would put a bare connection close on the wire,
  // indistinguishable from a network fault, so the standard refusal is
  // sent instead. An exception escaping the hook is likewise treated as
  // False — it is swallowed and the standard refusal is sent, so one
  // misbehaving handler cannot leak the connection or take down the
  // transport's execution context.
  TWSPlainRequestEvent = function(const AHS: TWSServerHandshake;
    const ARawRequest: RawByteString;
    out AResponse: RawByteString): Boolean of object;

  TWSUpgradeContext = WS.Server.Upgrade.TWSUpgradeContext;

  // Veto point on the opening handshake (see TWSServer.OnUpgradeRequest).
  // Return True to accept: the 101 follows and OnOpen fires as usual.
  // Return False to refuse: the server writes a 403 carrying
  // AContext.Reason as its body and closes the connection; OnOpen and
  // OnClientClose never fire for it. An exception escaping the hook is
  // swallowed and treated as False — one misbehaving handler must not
  // leak the connection or take down the transport's execution context.
  TWSUpgradeRequestEvent = function(
    var AContext: TWSUpgradeContext): Boolean of object;

  TWSServer = class
  private
    FTransport: TWSTransport;
    FAllowDeflate: Boolean;
    FLazyDeflate: Boolean;
    FMaxMessage: NativeInt;
    FRegistry: array of TWSConnection;
    FRegistryCount: Integer;
    FById: TWSConnMap;
    FLock: TCriticalSection;
    FOnMessage: TWSServerMessage;
    FOnFragment: TWSServerFragment;
    FOnOpen, FOnClose: TWSServerNotify;
    FOnError: TWSServerError;
    FOnPlainRequest: TWSPlainRequestEvent;
    FOnUpgradeRequest: TWSUpgradeRequestEvent;
    FProtocols: array of string;
    FMaxPendingOutput: NativeInt;
    FMaxConnections: Integer;
    FHandshakeTimeoutMs: Integer;
    FCloseTimeoutMs: Integer;
    FIdleTimeoutMs: Integer;
    FPingIntervalMs: Integer;
    FBufferTrimIdleMs: Integer;
    FSweeper: TThread;
    FSweepWake: TEvent;
    FArmedClocks: LongInt;
    FStarted: Boolean;

    procedure RegistryAdd(AConn: TWSConnection);
    procedure SweepClocks;
    procedure RegistryRemove(AConn: TWSConnection);
    procedure ReleaseConn(AConn: TWSConnection);
    // The except-block half of handler containment: marks AConn faulted,
    // queues 1011 when it is open, reports to OnError. Called while AConn
    // is still allocated; never raises.
    procedure HandlerRaised(AConn: TWSConnection);
    // Get what is queued (a plain answer, a 403, a close frame) onto the
    // wire, then drop: at once when it is out, once it drains otherwise.
    // Draining starts before the flush so the MaxPendingOutput cap, which
    // exempts a draining connection, cannot drop it with the final bytes
    // still queued.
    procedure DrainThenDrop(AConn: TWSConnection);
    // Run a user handler on AConn under the delivery guard (drops inside
    // it are deferred) with its exception contained, then settle.
    function DeliverContained(AConn: TWSConnection; AProc: TWSConnProc): Boolean;
    // After a delivery run: perform a deferred drop, or fail a faulted
    // connection. False = AConn is gone or closing — do not deliver to it
    // again.
    function SettleDelivery(AConn: TWSConnection): Boolean;
    // Caller-initiated teardown; returns False so drop sites can chain
    // "Exit(DropConn(...))". The connection is freed on return — or,
    // mid-delivery, as soon as the delivery site unwinds (deferred).
    function DropConn(AConn: TWSConnection): Boolean;
    // Hands pending protocol output to the transport. False = the
    // connection died and was dropped.
    function FlushConn(AConn: TWSConnection): Boolean;
    function FinishHandshake(AConn: TWSConnection; AHdrEnd: Integer): Boolean;
    function IngestAndFlush(AConn: TWSConnection; P: PByte;
      ALen: NativeInt): Boolean;

    // Post rendezvous: validates AConn against the registry under the
    // registry lock, then hands the transport a connection-id-keyed
    // envelope — never a connection pointer a foreign thread could
    // race against a free.
    procedure PostToConn(AConn: TWSConnection; AProc: TWSConnProc);

    procedure HandleAccept(ATConn: TWSTransportConn);
    // Cold handshake path: kept out of HandleData so its managed locals
    // (Left: TBytes, Resp: RawByteString) do not emit an implicit FPC
    // exception frame on every steady-state frame read.
    procedure HandleHandshakeData(ATConn: TWSTransportConn;
      AConn: TWSConnection; P: PByte; ALen: NativeInt);
    procedure HandleData(ATConn: TWSTransportConn; P: PByte; ALen: NativeInt);
    procedure HandleSendReady(ATConn: TWSTransportConn);
    procedure HandleClosed(ATConn: TWSTransportConn);
    procedure HandlePost(ATConn: TWSTransportConn; AData: Pointer);
    function GetPort: Word;
    function GetStopped: Boolean;
  public
    // ABindAddress selects the listening interface: '' (the default)
    // binds every interface exactly as before; an IPv4 dotted-quad
    // ('127.0.0.1') or an IPv6 literal without brackets ('::1') binds
    // that one address, choosing the socket family from the literal.
    // Anything else — a hostname, brackets, a zone id — raises here
    // with a message naming the address; names are never resolved.
    // Port 0 still means kernel-assigned, read back through Port.
    constructor Create(APort: Word; AAllowDeflate: Boolean = True;
      AMaxMessage: NativeInt = WS_DEFAULT_MAX_MESSAGE;
      const ABindAddress: string = ''); overload;
    constructor Create(APort: Word; const ATls: TWSTransportTls;
      AAllowDeflate: Boolean = True;
      AMaxMessage: NativeInt = WS_DEFAULT_MAX_MESSAGE;
      const ABindAddress: string = ''); overload;
    destructor Destroy; override;

    // Blocks. ATimeoutMs >= 0 returns after one completion round (test
    // use); -1 loops until Stop. Raises EWSTransport (from WS.Transport)
    // on a fatal transport failure (sticky across subsequent Run calls).
    // Open the transport. Create binds and resolves Port but serves no
    // connection: assign the handlers, then Start (or just Run, which
    // starts first). Idempotent. Handlers assigned after Start race
    // live connections — wire them before. Before Start, Network.framework
    // refuses a peer; IOCP leaves it in the kernel backlog until Start
    // arms accepts, and epoll until Run processes the listener event.
    procedure Start;
    {$ifdef DUETTO_TRANSPORT_TEST}
    property TestTransport: TWSTransport read FTransport;
    {$endif}
    procedure Run(ATimeoutMs: Integer = -1);
    procedure Stop;
    // Thread-safe TLS certificate rotation (#82): affects new handshakes
    // after this call returns while keeping open connections alive.
    procedure ReloadTls(const APkcs12Path, APassphrase: string);
    // Configure server-supported Sec-WebSocket-Protocol allow-list (#37).
    // The first client-offered token present in AProtocols is selected
    // automatically (OnUpgradeRequest may override SelectedProtocol).
    procedure SetProtocols(const AProtocols: array of string);
    // Set before Start for mostly idle connections. The first compressed
    // message in each direction pays the setup cost. Default False.
    property LazyDeflate: Boolean read FLazyDeflate write FLazyDeflate;

    // Thread-safe ID-addressed cross-thread hand-off. Unlike Conn.Post,
    // callers need only store the NativeUInt Conn.Id (no raw pointer
    // synchronization against OnClientClose is needed): if the
    // connection is gone, the call is a safe no-op.
    procedure Post(AConnId: NativeUInt; AProc: TWSConnProc);
    // Coalesced wake-once variant of Post(AConnId, AProc): guarantees at
    // most one pending wake per connection regardless of producer rate
    // (e.g. 120 fps frame producers). The latch clears immediately
    // before AProc runs so a producer event arriving mid-callback
    // schedules a fresh wake and never misses.
    //
    // Wake keeps a single proc per connection: calling Wake(id, ProcB)
    // while ProcA is still pending drops ProcB (ProcA runs once). Use
    // Wake with one stable drain callback per connection, and Post when
    // distinct procs must all execute.
    procedure Wake(AConnId: NativeUInt; AProc: TWSConnProc);
    // Fan-out helper: posts AProc to every currently open connection
    // under a single registry-lock snapshot.
    procedure PostAll(AProc: TWSConnProc);

    property Port: Word read GetPort;
    // True once Stop has been called or the transport stopped after a fatal error.
    property Stopped: Boolean read GetStopped;

    // Resource bounds. Every one of these is judged on the connection's
    // own execution context, so a change takes effect for connections
    // whose next event lands after it; set them before Run for clarity.
    //
    // Bytes of protocol output one connection may hold unsent — frames
    // the transport has not yet taken because the peer is not reading.
    // Crossing it drops the connection (no close frame: a peer that is
    // not reading would never see one). Without this a peer that floods
    // pings, or echoes, and never reads grows the queue at line rate.
    // Default 4 x the message cap, floor 1 MiB: one cap-sized message
    // plus a few behind it is normal backpressure, more is a peer that
    // has stopped. 0 = unbounded (the pre-0.5.0 behaviour).
    property MaxPendingOutput: NativeInt
      read FMaxPendingOutput write FMaxPendingOutput;
    // Live connections, handshaking ones included. An accept beyond
    // the cap is closed at once, before any session state exists —
    // no handshake, no OnOpen, no OnClientClose. 0 = unbounded
    // (default; the OS descriptor limit is then the only ceiling).
    property MaxConnections: Integer
      read FMaxConnections write FMaxConnections;
    // Milliseconds from accept until the 101 has been handed to the
    // transport. A peer that connects and trickles (or says nothing) is
    // dropped when it lapses, silently — OnOpen never fired. On a TLS
    // listener this clock also starts at accept, so it runs alongside
    // TWSTransportTls.HandshakeDeadlineMs (which covers only the TLS
    // handshake) and bounds TLS handshake plus HTTP upgrade together.
    // Default 10 s; 0 = never.
    property HandshakeTimeoutMs: Integer
      read FHandshakeTimeoutMs write FHandshakeTimeoutMs;
    // Milliseconds a peer gets to finish what the server is waiting on
    // at the end of a connection: answer a Close, or read a response
    // (403, plain-HTTP answer, protocol-error close frame) that is
    // draining ahead of the drop. Lapsing drops the connection.
    // Default 10 s; 0 = never.
    property CloseTimeoutMs: Integer
      read FCloseTimeoutMs write FCloseTimeoutMs;
    // Milliseconds without a single byte from the peer after which an
    // open connection is closed (1001 is queued best-effort, then it is
    // dropped; OnClientClose fires). Pongs count as bytes, so pair this
    // with PingIntervalMs to keep a live-but-quiet peer open (the close
    // can then come later than IdleTimeoutMs; see PingIntervalMs).
    // Default 0 = never: idle connections are legitimate for many hosts.
    property IdleTimeoutMs: Integer
      read FIdleTimeoutMs write FIdleTimeoutMs;
    // Milliseconds of quiet after which the server pings the peer; the
    // pong (or any other byte) resets the quiet clock. Default 0 =
    // never ping. Meaningful mostly together with IdleTimeoutMs, where
    // it turns "no traffic" into "no pong": IdleTimeoutMs should then
    // exceed PingIntervalMs by a round trip. The idle deadline is never
    // sooner than IdleTimeoutMs - PingIntervalMs after the ping is
    // queued: a server running behind its own schedule (a handler
    // holding the connection's context, a late sweep) pings before it
    // closes as idle, and the idle close moves back by as much as the
    // ping was late. Before closing an open connection as idle, the
    // server also polls the transport non-blockingly so a pong already
    // waiting at the OS boundary after another handler held the reactor
    // thread is credited first (#101).
    property PingIntervalMs: Integer
      read FPingIntervalMs write FPingIntervalMs;
    // Milliseconds of quiet after which a connection holding >512 KiB
    // protocol buffers releases them via TWSProtocol.TrimBuffers (default
    // 5 s; 0 = count-only hysteresis). Only armed for connections whose
    // buffers currently exceed the shrink floor, so idle servers with
    // small traffic still incur zero sweeper wakeups.
    property BufferTrimIdleMs: Integer
      read FBufferTrimIdleMs write FBufferTrimIdleMs;

    property OnMessage: TWSServerMessage read FOnMessage write FOnMessage;
    // Opt-in streaming receive callback (#42). When assigned, uncompressed
    // frames are delivered as fragments without copying into a full-message
    // assembly buffer; MaxMessage and streaming UTF-8 remain enforced.
    property OnFragment: TWSServerFragment read FOnFragment write FOnFragment;
    property OnOpen: TWSServerNotify read FOnOpen write FOnOpen;
    // Fires exactly once for every connection that saw OnOpen: when the
    // peer goes away, when the server drops it, and — for connections
    // still open at the time — from TWSServer.Destroy, on the thread
    // calling Destroy once the transport is quiesced (Shutdown is silent
    // on all three transports; there, sends and Close on any connection
    // report False and Post is discarded). Sends inside the handler
    // report False (the connection is already being torn down). An
    // exception escaping the handler is contained like one from any other
    // handler (see OnError): the connection is still released and closed
    // at the transport, and the server keeps serving every other
    // connection — Destroy included, which always finishes. This reverses
    // the 0.5 contract, under which it propagated out of Run on epoll and
    // IOCP and terminated the process on Network.framework.
    property OnClientClose: TWSServerNotify read FOnClose write FOnClose;
    // Handler containment. An exception escaping OnOpen, OnMessage,
    // OnClientClose or a Post proc is caught where the server called
    // the handler, on every transport: it never unwinds Run (epoll,
    // IOCP) and never reaches a GCD queue (Network.framework). The
    // connection it escaped from is closed with 1011, best effort: the
    // close frame is queued and the connection dropped as soon as the
    // frame is on the wire (within CloseTimeoutMs when the peer is not
    // reading), without waiting for the peer's echo. It gets no further
    // OnMessage — what the peer still sends is discarded — and its
    // OnClientClose fires as for any drop. A Post proc already queued
    // for it still runs while the close frame drains (its sends queue
    // nothing); should it raise as well, OnError hears of that too.
    // Every other connection keeps being served. A raising
    // OnClientClose has nothing left to close and is only reported.
    // The containment covers the whole delivery run, so an exception
    // raised by the server itself during one (out of memory, say) is
    // contained and reported the same way.
    //
    // OnError reports the exception: it is the place to log it or to
    // escalate (Stop the server, raise an alarm on another thread). It
    // fires on the failing handler's execution context — the Run thread
    // on Linux/Windows, the connection's dispatch queue on macOS, the
    // thread calling Destroy for an OnClientClose fired there — with
    // AConn still allocated: Id and UserData are readable, sends and
    // Close queue nothing (the connection is closing or already being
    // dropped). AError is the escaping exception and is freed when
    // OnError returns, so copy what you need (ClassName, Message)
    // rather than keeping it; it is nil when the raised object is not
    // an Exception. Unset, the exception is dropped once the connection
    // has been closed. An exception escaping OnError itself — AError
    // rethrown included — is swallowed. OnUpgradeRequest and
    // OnPlainRequest are not covered: a raising hook there is a
    // refusal, as documented on each, and does not reach OnError.
    property OnError: TWSServerError read FOnError write FOnError;
    // Opt-in single-port fallback: fired for a well-formed, body-less
    // HTTP request (GET or HEAD without Content-Length or
    // Transfer-Encoding) that is not a WebSocket upgrade attempt.
    // Upgrade attempts (valid or broken), malformed requests, and
    // requests advertising a body all keep the standard refusal —
    // as does everything when the property is unset. Single-shot: the
    // response is written, then the connection closes; there is no
    // keep-alive loop, no routing, no file serving. Fires on the
    // connection's execution context like every other callback
    // (ADR-0003): the Run thread on Linux/Windows, the connection's
    // dispatch queue on macOS. On a TLS listener the request arrives
    // already decrypted, exactly like handshake bytes.
    property OnPlainRequest: TWSPlainRequestEvent
      read FOnPlainRequest write FOnPlainRequest;
    // Opt-in handshake veto: fired for every well-formed upgrade request
    // after WS.Handshake accepted it and before the 101 is queued — the
    // place for Origin allow-lists, identity headers and the like.
    // Malformed requests never reach it (they get the standard 400 or,
    // when eligible, OnPlainRequest). Unset = accept everything,
    // unchanged behaviour. The hook may also set AContext.UserData,
    // which becomes the connection's UserData before OnOpen. Fires on
    // the connection's execution context like every other callback
    // (ADR-0003): the Run thread on Linux/Windows, the connection's
    // dispatch queue on macOS. On a TLS listener the request arrives
    // already decrypted.
    property OnUpgradeRequest: TWSUpgradeRequestEvent
      read FOnUpgradeRequest write FOnUpgradeRequest;
  end;

{$endif}

implementation

{$if defined(LINUX) or defined(DARWIN) or defined(WINDOWS)}

uses
  {$ifdef LINUX}
  WS.Transport.Epoll;
  {$endif}
  {$ifdef DARWIN}
  WS.Transport.NetworkFramework;
  {$endif}
  {$ifdef WINDOWS}
  WS.Transport.Iocp;
  {$endif}

const
  HandshakeTooLargeReason = 'request header block too large';
  // Smallest payload worth a gather write over a copy into the queue.
  // Set from load_test on epoll (separate cores): with no threshold the
  // two-element sendmsg ran ~2% behind copy + send at 20 B, and the two
  // were level at 1 KiB.
  DirectSendMin = 1024;
  CorkFlushThreshold = 32 * 1024;
  RegistryGrowth = 64;
  DefaultHandshakeTimeoutMs = 10000;
  DefaultCloseTimeoutMs = 10000;
  DefaultBufferTrimIdleMs = 5000;
  MinPendingOutput = 1024 * 1024;
  PendingOutputFactor = 4;
  // How often the sweeper looks for lapsed clocks. Coarse on purpose:
  // every deadline here is seconds long, and the walk is a lock plus
  // one compare per live connection.
  SweepIntervalMs = 100;

type
  // The one thread the session layer owns. Under the registry lock it
  // reads each connection's FSweepAt, checks/sets FSweepPosted to avoid
  // duplicate posts, and Posts CheckClock onto that connection's
  // execution context — the seam's cross-thread hook — where all real
  // state changes, pings and drops happen with ordinary per-connection
  // serialization (ADR-0003).
  TWSSweeper = class(TThread)
  private
    FServer: TWSServer;
  protected
    procedure Execute; override;
  end;

  // What travels through the transport's SubmitPost: a method pointer
  // is two pointers, one too many for the opaque AData slot.
  PWSPostEnvelope = ^TWSPostEnvelope;
  TWSPostEnvelope = record
    Proc: TWSConnProc;
    Coalesced: Boolean;
  end;

function NewEnvelope(AProc: TWSConnProc;
  ACoalesced: Boolean = False): PWSPostEnvelope;
begin
  New(Result);
  Result^.Proc := AProc;
  Result^.Coalesced := ACoalesced;
end;

{ TWSConnection }

constructor TWSConnection.Create;
begin
  inherited;
  // The sentinel lives in the type, not in a caller: a zero-initialized
  // index would alias registry slot 0 and let an unregistered
  // connection validate against — and swap-remove — someone else's.
  FRegistryIndex := -1;
end;

destructor TWSConnection.Destroy;
begin
  if FClockArmed and (FServer <> nil) then
  begin
    FClockArmed := False;
    InterLockedDecrement(FServer.FArmedClocks);
  end;
  FProto.Free;
  inherited;
end;

function TWSConnection.GetId: NativeUInt;
begin
  Result := FId;
end;

procedure TWSConnection.Reschedule;
var
  Armed: Boolean;
begin
  FSweepAt := FDeadline;
  if (FPingDue <> 0) and ((FSweepAt = 0) or (FPingDue < FSweepAt)) then
    FSweepAt := FPingDue;
  if (FTrimDue <> 0) and ((FSweepAt = 0) or (FTrimDue < FSweepAt)) then
    FSweepAt := FTrimDue;
  Armed := FSweepAt <> 0;
  if Armed <> FClockArmed then
  begin
    FClockArmed := Armed;
    if FServer <> nil then
    begin
      if Armed then
      begin
        if InterLockedIncrement(FServer.FArmedClocks) = 1 then
          FServer.FSweepWake.SetEvent;
      end
      else
        InterLockedDecrement(FServer.FArmedClocks);
    end;
  end;
end;

procedure TWSConnection.ArmDeadline(AMs: Integer);
begin
  if AMs > 0 then
    FDeadline := WSMonotonicMs + QWord(AMs)
  else
    FDeadline := 0;
  Reschedule;
end;

// Only queued output (a response, a close frame) stands between the
// connection and its drop: give it the close budget, once. Peer
// traffic must not extend it — NoteActivity skips a draining
// connection — and there is nothing left to ping for.
procedure TWSConnection.BeginDrain;
begin
  if FDropPending then Exit;
  FDropPending := True;
  FPingDue := 0;
  FTrimDue := 0;
  ArmDeadline(FServer.FCloseTimeoutMs);
end;

// Bytes arrived from the peer: an open connection's idle and ping
// clocks restart from now. Waiting states (handshake, close, drain)
// keep their deadline — progress there is judged by state changes,
// not by traffic, or a trickling peer could extend them forever.
procedure TWSConnection.NoteActivity;
var
  Now_: QWord;
begin
  // A connection draining ahead of its drop is waiting too, even while
  // FState is still wcsOpen (protocol failure, echoed Close).
  if (FState <> wcsOpen) or FDropPending then Exit;
  // Idle and ping both off (the defaults): no clock to restart, so no
  // clock read per receive — only the handshake deadline to clear once.
  if (FServer.FIdleTimeoutMs <= 0) and (FServer.FPingIntervalMs <= 0) then
  begin
    if (FDeadline <> 0) or (FPingDue <> 0) then
    begin
      FDeadline := 0;
      FPingDue := 0;
      Reschedule;
    end;
    Exit;
  end;
  Now_ := WSMonotonicMs;
  if FServer.FIdleTimeoutMs > 0 then
    FDeadline := Now_ + QWord(FServer.FIdleTimeoutMs)
  else
    FDeadline := 0;
  if FServer.FPingIntervalMs > 0 then
    FPingDue := Now_ + QWord(FServer.FPingIntervalMs)
  else
    FPingDue := 0;
  Reschedule;
end;

procedure TWSConnection.UpdateTrimClock;
var
  Oversize: Boolean;
begin
  Oversize := FProto.HasOversizeBuffers;
  if (FTrimDue = 0) and (not Oversize) then Exit;
  if (FState = wcsOpen) and (not FDropPending) and
     (FServer.FBufferTrimIdleMs > 0) and Oversize then
    FTrimDue := WSMonotonicMs + QWord(FServer.FBufferTrimIdleMs)
  else
    FTrimDue := 0;
  Reschedule;
end;

// Posted by the sweeper; runs on this connection's execution context.
// AConn is Self (the Post signature), kept for the method-pointer shape.
procedure TWSConnection.CheckClock(AConn: TWSConnection);
var
  Now_, AnswerBy: QWord;
begin
  FSweepPosted := False;
  if FDropping then Exit;
  Now_ := WSMonotonicMs;
  if (FTrimDue <> 0) and (Now_ >= FTrimDue) then
  begin
    FTrimDue := 0;
    if (FState = wcsOpen) and (FProto <> nil) then
      FProto.TrimBuffers;
    Reschedule;
  end;
  if (FPingDue <> 0) and (Now_ >= FPingDue) then
  begin
    // One ping per quiet period: the next is scheduled by the peer's
    // reply (NoteActivity), not by the clock, so an unanswered ping
    // simply lets the idle deadline run out. The ping is judged before
    // that deadline, and the deadline is never sooner than IdleTimeoutMs
    // - PingIntervalMs after the ping is queued: a check that runs
    // late (a handler holding this context, a sweep behind schedule)
    // finds both clocks lapsed, and judging idle first closed a live
    // peer the server had never asked.
    FPingDue := 0;
    if (FState = wcsOpen) and (FDeadline <> 0) and
      (FServer.FPingIntervalMs > 0) and
      (FServer.FIdleTimeoutMs > FServer.FPingIntervalMs) then
    begin
      AnswerBy := Now_ + QWord(FServer.FIdleTimeoutMs -
        FServer.FPingIntervalMs);
      if AnswerBy > FDeadline then FDeadline := AnswerBy;
    end;
    Reschedule;
    if (FState = wcsOpen) and ((FDeadline = 0) or (Now_ < FDeadline)) then
    begin
      FProto.SendPing(nil, 0);
      FServer.FlushConn(Self);
      Exit;
    end;
  end;
  if (FDeadline <> 0) and (Now_ >= FDeadline) then
  begin
    // #101: on shared-thread transports (epoll, IOCP), a peer's pong may
    // already be waiting at the OS boundary after another connection's
    // handler held Run past FDeadline. Poll non-blockingly before closing
    // a live peer with 1001.
    if (FState = wcsOpen) and (FTConn <> nil) then
    begin
      FTConn.PollInbound;
      if FDropping or FDropDeferred or FFaulted or (FState <> wcsOpen) then
        Exit;
      Now_ := WSMonotonicMs;
      if (FDeadline = 0) or (Now_ < FDeadline) then Exit;
    end;
    FDeadline := 0;
    case FState of
      wcsHandshake:
        FServer.DropConn(Self); // never opened: silent, like a 403
      wcsOpen:
        begin
          // Idle: say goodbye in case the peer is merely quiet, then go
          // without waiting for the echo — a peer that has fallen off
          // the network is the common case here.
          FProto.SendClose(1001, 'idle timeout');
          FState := wcsClosing;
          if FServer.FlushConn(Self) then FServer.DropConn(Self);
        end;
      wcsClosing:
        FServer.DropConn(Self);
    end;
  end;
end;

procedure TWSConnection.ProtoMessage(AText: Boolean; P: PByte; ALen: NativeInt);
begin
  // A send inside an earlier OnMessage of this same ingest run may have
  // found the connection dead; the drop is deferred (see DropConn) and
  // the remaining messages of the run are not the application's to see.
  if FDropDeferred then Exit;
  if Assigned(FServer.FOnMessage) then
    FServer.FOnMessage(Self, AText, P, ALen);
end;

procedure TWSConnection.ProtoFragment(AText, AFirst, AFinal: Boolean;
  P: PByte; ALen: NativeInt);
begin
  if FDropDeferred then Exit;
  if Assigned(FServer.FOnFragment) then
    FServer.FOnFragment(Self, AText, AFirst, AFinal, P, ALen);
end;

function TWSConnection.GetPath: string;
begin
  Result := FHandshake.Path;
end;

function TWSConnection.GetHost: string;
begin
  Result := FHandshake.Host;
end;

function TWSConnection.GetOrigin: string;
begin
  Result := FHandshake.Origin;
end;

function TWSConnection.GetSubprotocol: string;
begin
  Result := FHandshake.SelectedProtocol;
end;

function TWSConnection.SendData(AText: Boolean; P: PByte;
  ALen: NativeInt): Boolean;
var
  Hdr: TWSFrameHeaderBuf;
  HLen: Integer;
  Taken: NativeInt;
begin
  // Teardown already running (an OnClientClose handler sending into the
  // connection it is being told about): the transport side is gone, so
  // report the drop without touching it — a flush here would re-enter
  // DropConn and free the object a second time.
  if FDropping then Exit(False);
  WSValidateDataLength(ALen);
  Result := True;
  if FState <> wcsOpen then Exit;
  HLen := 0;
  if (ALen >= DirectSendMin) and FTConn.SupportsGather then
    HLen := FProto.DirectHeader(AText, ALen, Hdr);
  if HLen = 0 then
  begin
    if AText then
      FProto.SendText(P, ALen)
    else
      FProto.SendBinary(P, ALen);
    // Inside IngestAndFlush, coalesce small replies into the single
    // FlushConn at the end of the read (unless buffered bytes reach the
    // flush threshold or output cap; MaxPendingOutput <= 0 means unbounded).
    if FCorked and (FProto.OutPending < CorkFlushThreshold) and
       ((FServer.FMaxPendingOutput <= 0) or
        (FProto.OutPending < FServer.FMaxPendingOutput)) then
      Exit(True);
    Exit(FServer.FlushConn(Self));
  end;
  // Same drop contract as FlushConn: -1 = dead, dropped here.
  Taken := FTConn.SubmitSendV(@Hdr[0], HLen, P, ALen);
  if Taken < 0 then Exit(FServer.DropConn(Self));
  FProto.DirectSent(Hdr, HLen, P, ALen, Taken);
  // A tail left queued goes through FlushConn like any other pending
  // output, so every per-flush policy judges it; only a short write pays
  // for the extra offer (which the full socket declines).
  if FProto.OutPending > 0 then
    Result := FServer.FlushConn(Self);
end;

function TWSConnection.SendText(P: PByte; ALen: NativeInt): Boolean;
begin
  Result := SendData(True, P, ALen);
end;

function TWSConnection.SendBinary(P: PByte; ALen: NativeInt): Boolean;
begin
  Result := SendData(False, P, ALen);
end;

function TWSConnection.Ping(P: PByte; ALen: NativeInt): Boolean;
begin
  if FDropping then Exit(False);
  WSValidateControlLength(ALen);
  Result := True;
  if FState <> wcsOpen then Exit;
  FProto.SendPing(P, ALen);
  Result := FServer.FlushConn(Self);
end;

function TWSConnection.Ping(const APayload: RawByteString): Boolean;
begin
  if APayload <> '' then
    Result := Ping(PByte(@APayload[1]), Length(APayload))
  else
    Result := Ping(nil, 0);
end;

function TWSConnection.BeginMessage(AText: Boolean): Boolean;
begin
  if FDropping then Exit(False);
  if FState <> wcsOpen then Exit(False);
  Result := FProto.BeginMessage(AText);
end;

function TWSConnection.SendFragment(P: PByte; ALen: NativeInt;
  AFinal: Boolean): Boolean;
begin
  if FDropping then Exit(False);
  if FState <> wcsOpen then Exit(True);
  if not FProto.SendFragment(P, ALen, AFinal) then Exit(False);
  Result := FServer.FlushConn(Self);
end;

function TWSConnection.EndMessage(P: PByte; ALen: NativeInt): Boolean;
begin
  Result := SendFragment(P, ALen, True);
end;

function TWSConnection.PendingOutput: NativeInt;
begin
  Result := 0;
  if FProto <> nil then
    Inc(Result, FProto.OutPending);
  if (FTConn <> nil) and (not FDropping) then
    Inc(Result, FTConn.PendingBytes);
end;

function TWSConnection.CanNotifyDrain: Boolean;
begin
  Result := (FState = wcsOpen) and (not FDropping) and (not FDropDeferred)
    and (not FDropPending) and (not FFaulted) and (not FProto.CloseSent);
end;

function TWSConnection.NotifyWhenDrained(ALowWaterBytes: NativeInt;
  AProc: TWSConnProc): Boolean;
begin
  if ALowWaterBytes < 0 then
    raise EArgumentOutOfRangeException.Create('negative output threshold');
  FDrainProc := nil;
  if FTConn <> nil then FTConn.ObserveDrain := False;
  if not CanNotifyDrain then Exit(False);
  Result := Assigned(AProc) and (PendingOutput > ALowWaterBytes);
  FTConn.ObserveDrain := Result;
  if Result then
  begin
    FDrainThreshold := ALowWaterBytes;
    FDrainProc := AProc;
  end;
end;

procedure TWSConnection.CheckDrain;
begin
  if FDrainPosted or (not CanNotifyDrain) or
     (PendingOutput > FDrainThreshold) then Exit;
  // Never re-enter a producer from inside its own send or a read flush.
  FDrainPosted := True;
  Post(DeliverDrain);
end;

procedure TWSConnection.DeliverDrain(AConn: TWSConnection);
var
  Proc: TWSConnProc;
begin
  FDrainPosted := False;
  // A post ahead of us could refill the queue, replace or cancel the
  // request, or start closing. Disarm before allowing a fresh burst.
  if (not Assigned(FDrainProc)) or (not CanNotifyDrain) or
     (PendingOutput > FDrainThreshold) then Exit;
  Proc := FDrainProc;
  FDrainProc := nil;
  FTConn.ObserveDrain := False;
  Proc(AConn);
end;

procedure TWSConnection.Post(AProc: TWSConnProc);
begin
  FServer.PostToConn(Self, AProc);
end;

function TWSConnection.Close(ACode: Word; const AReason: string): Boolean;
begin
  if FDropping then Exit(False);
  Result := True;
  if FState = wcsOpen then
  begin
    FProto.SendClose(ACode, AReason);
    FState := wcsClosing;
    FPingDue := 0;
    FTrimDue := 0;
    ArmDeadline(FServer.FCloseTimeoutMs);
    Result := FServer.FlushConn(Self);
  end
  else if (FProto <> nil) and FProto.CloseSent then
    FProto.SendClose(ACode, AReason);
end;

{ TWSServer }

constructor TWSServer.Create(APort: Word; AAllowDeflate: Boolean;
  AMaxMessage: NativeInt; const ABindAddress: string);
begin
  Create(APort, WSTransportNoTls, AAllowDeflate, AMaxMessage, ABindAddress);
end;

constructor TWSServer.Create(APort: Word; const ATls: TWSTransportTls;
  AAllowDeflate: Boolean; AMaxMessage: NativeInt; const ABindAddress: string);
begin
  inherited Create;
  FAllowDeflate := AAllowDeflate;
  FMaxMessage := AMaxMessage;
  FMaxPendingOutput := AMaxMessage * PendingOutputFactor;
  if FMaxPendingOutput < MinPendingOutput then
    FMaxPendingOutput := MinPendingOutput;
  FHandshakeTimeoutMs := DefaultHandshakeTimeoutMs;
  FCloseTimeoutMs := DefaultCloseTimeoutMs;
  FBufferTrimIdleMs := DefaultBufferTrimIdleMs;
  FLock := TCriticalSection.Create;
  FSweepWake := TEvent.Create(nil, False, False, '');
  {$ifdef LINUX}
  FTransport := TWSEpollTransport.Create(APort, ATls, ABindAddress);
  {$endif}
  {$ifdef DARWIN}
  FTransport := TWSNetworkFrameworkTransport.Create(APort, ATls, ABindAddress);
  {$endif}
  {$ifdef WINDOWS}
  FTransport := TWSIocpTransport.Create(APort, ATls, ABindAddress);
  {$endif}
  FTransport.OnAccept := HandleAccept;
  FTransport.OnData := HandleData;
  FTransport.OnSendReady := HandleSendReady;
  FTransport.OnClosed := HandleClosed;
  FTransport.OnPost := HandlePost;
  // No Open here: the transport accepts nothing until Start (or Run), so
  // every handler the host assigns after Create governs every connection.
  FSweeper := TWSSweeper.Create(True);
  TWSSweeper(FSweeper).FServer := Self;
  FSweeper.Start;
end;

destructor TWSServer.Destroy;
var
  Open: array of TWSConnection;
  I: Integer;
begin
  // Quiesce the transport first: after Shutdown returns, no completion
  // can fire on any thread and every transport connection object is
  // gone — freeing the session connections is genuinely
  // single-threaded. (Callbacks racing the shutdown ran to completion
  // against still-valid state.) The nil guard keeps a transport
  // constructor failure from masking its own exception when FPC runs
  // this destructor on the partially constructed server.
  // The sweeper goes first: once it has joined, no new post can be
  // issued from this side, and the transport drain below settles the
  // ones in flight.
  if FSweeper <> nil then
  begin
    FSweeper.Terminate;
    FSweepWake.SetEvent;
    FSweeper.WaitFor;
    FSweeper.Free;
  end;
  if FTransport <> nil then
  begin
    FTransport.Shutdown;
    // Connections still open get their OnClientClose here, so every
    // OnOpen is paired and a handler holding references (the Post
    // lifetime contract) learns they are gone. The transport is
    // quiesced and has freed its connection objects, so first detach
    // every session connection from it at once: marked dropping (sends
    // and Close report False), out of the registry (Post drops), FTConn
    // cleared. Only then run the handlers — one may reach any other
    // connection (a "user left" broadcast), not just its own.
    FLock.Acquire;
    try
      Open := Copy(FRegistry, 0, FRegistryCount);
      FRegistryCount := 0;
      FById.Clear;
    finally
      FLock.Release;
    end;
    for I := 0 to High(Open) do
    begin
      Open[I].FRegistryIndex := -1;
      Open[I].FDropping := True;
      Open[I].FTConn := nil;
    end;
    // A raising OnClientClose is contained in ReleaseConn (reported to
    // OnError on this thread), so the destructor always finishes.
    for I := 0 to High(Open) do
      ReleaseConn(Open[I]);
    FTransport.Free;
  end;
  FSweepWake.Free;
  FLock.Free;
  inherited;
end;

{ TWSSweeper }

procedure TWSSweeper.Execute;
begin
  while not Terminated do
  begin
    if InterLockedExchangeAdd(FServer.FArmedClocks, 0) <= 0 then
    begin
      FServer.FSweepWake.WaitFor(INFINITE);
      Continue;
    end;
    FServer.FSweepWake.WaitFor(SweepIntervalMs);
    if Terminated then Break;
    FServer.SweepClocks;
  end;
end;

procedure TWSServer.SweepClocks;
var
  I: Integer;
  Now_: QWord;
  Conn: TWSConnection;
begin
  Now_ := WSMonotonicMs;
  FLock.Acquire;
  try
    for I := 0 to FRegistryCount - 1 do
    begin
      Conn := FRegistry[I];
      if (Conn.FSweepAt = 0) or (Now_ < Conn.FSweepAt) or
        Conn.FSweepPosted then Continue;
      // On Network.framework a due handshake may still be in OnAccept.
      // Leave its original absolute deadline due until SubmitPost can
      // reach its queue. A dropped post would never clear FSweepPosted.
      if not FTransport.PostTargetReady(Conn.FId) then Continue;
      Conn.FSweepPosted := True;
      // Same rendezvous PostToConn performs, done inline because the
      // lock is already held: only the transport-neutral id crosses to
      // the connection's context.
      FTransport.SubmitPost(Conn.FId, NewEnvelope(Conn.CheckClock));
    end;
  finally
    FLock.Release;
  end;
end;

procedure TWSServer.RegistryAdd(AConn: TWSConnection);
begin
  FLock.Acquire;
  try
    if FRegistryCount = Length(FRegistry) then
      SetLength(FRegistry, FRegistryCount + RegistryGrowth);
    FRegistry[FRegistryCount] := AConn;
    AConn.FRegistryIndex := FRegistryCount;
    Inc(FRegistryCount);
    FById.Put(AConn.FId, AConn);
  finally
    FLock.Release;
  end;
end;

procedure TWSServer.RegistryRemove(AConn: TWSConnection);
var
  I: Integer;
begin
  FLock.Acquire;
  try
    I := AConn.FRegistryIndex;
    // Not registered (already removed, or never added): nothing to do —
    // the same no-op the old full scan produced on a miss.
    if (I < 0) or (I >= FRegistryCount) or (FRegistry[I] <> AConn) then Exit;
    FById.Remove(AConn.FId);
    // Swap-remove; the connection moved into the hole learns its new
    // slot, or the hole WAS the tail and nothing moved.
    FRegistry[I] := FRegistry[FRegistryCount - 1];
    FRegistry[FRegistryCount - 1] := nil;
    if FRegistry[I] <> nil then
      FRegistry[I].FRegistryIndex := I;
    Dec(FRegistryCount);
    AConn.FRegistryIndex := -1;
  finally
    FLock.Release;
  end;
end;

// Shared teardown tail: unregister, notify (post-handshake conns only),
// free the session object.
procedure TWSServer.ReleaseConn(AConn: TWSConnection);
begin
  RegistryRemove(AConn);
  // A raising OnClientClose is contained here, so the connection is
  // always released and every caller's transport-side close still runs.
  if (AConn.FState <> wcsHandshake) and Assigned(FOnClose) then
    try
      FOnClose(AConn);
    except
      HandlerRaised(AConn);
    end;
  AConn.Free;
end;

procedure TWSServer.HandlerRaised(AConn: TWSConnection);
var
  Raised: TObject;
  E: Exception;
begin
  Raised := ExceptObject;
  if Raised is Exception then
    E := Exception(Raised)
  else
    E := nil;
  // Already being dropped (OnClientClose): nothing left to close.
  if not AConn.FDropping then
  begin
    AConn.FFaulted := True;
    if AConn.FState = wcsOpen then
    begin
      // 1011: the server met an unexpected condition (RFC 6455 §7.4.1).
      AConn.FProto.SendClose(1011, 'internal error');
      AConn.FState := wcsClosing;
    end;
  end;
  if Assigned(FOnError) then
    try
      FOnError(AConn, E);
    except
      // The last stop for this exception: OnError escalates by acting,
      // never by raising. A re-raised AError rides a second raise frame
      // with the same object; FPC frees it at the end of each except
      // block, so keep this frame from freeing it — the caller's frees
      // it once.
      if ExceptObject = Raised then AcquireExceptionObject;
    end;
end;

procedure TWSServer.DrainThenDrop(AConn: TWSConnection);
begin
  // No protocol object yet (a sweeper post faulting mid-handshake):
  // nothing queued to drain.
  if AConn.FProto = nil then
  begin
    DropConn(AConn);
    Exit;
  end;
  // If a prior send is still in flight the transport takes nothing now —
  // the drop waits for OnSendReady to drain the queue, or the final
  // bytes never reach the wire (races the 101 on fast loopback).
  AConn.BeginDrain;
  // Nested rather than `and`-ed: FlushConn returning False means the
  // connection was dropped and possibly freed, and the second test
  // would read OutPending out of it.
  if FlushConn(AConn) then
  begin
    if AConn.FProto.OutPending = 0 then
      DropConn(AConn);
  end;
end;

function TWSServer.DeliverContained(AConn: TWSConnection;
  AProc: TWSConnProc): Boolean;
begin
  Inc(AConn.FDeliveryDepth);
  try
    AProc(AConn);
  except
    HandlerRaised(AConn);
  end;
  Dec(AConn.FDeliveryDepth);
  Result := SettleDelivery(AConn);
end;

function TWSServer.SettleDelivery(AConn: TWSConnection): Boolean;
begin
  if AConn.FDeliveryDepth > 0 then
    Exit((not AConn.FDropDeferred) and (not AConn.FDropping) and
      (not AConn.FFaulted));
  Result := False;
  if AConn.FDropDeferred then
  begin
    AConn.FDropDeferred := False;
    if AConn.FTConn = nil then
      ReleaseConn(AConn) // transport already closed and freed ATConn in HandleClosed
    else
      DropConn(AConn);
  end
  else if AConn.FFaulted then
    DrainThenDrop(AConn) // the 1011 out, then the drop
  else
    Result := True;
end;

procedure TWSServer.PostToConn(AConn: TWSConnection; AProc: TWSConnProc);
var
  TransportId: NativeUInt;
  Live: Boolean;
  Idx: Integer;
begin
  // Nothing to schedule: an envelope carrying a nil proc would only
  // reach HandlePost and crash the connection's execution context.
  if not Assigned(AProc) then Exit;

  // Rendezvous under the registry lock. AConn.FRegistryIndex names the
  // connection's own slot, so validation is a single indexed compare
  // rather than a scan of every live connection — the documented
  // broadcast pattern (Post to each of N connections) was O(n^2) with
  // the accept path blocked behind the lock for the whole sweep.
  //
  // Why the dereference is safe: reading FRegistryIndex touches the
  // object, which the old scan deliberately did not do until it had
  // matched the pointer. It is contract-equivalent all the same. The
  // Post lifetime contract (see TWSConnection.Post) says a reference is
  // valid from OnOpen until your OnClientClose handler returns — inside
  // that window the object is allocated, so the read is a read of live
  // memory; the index may be stale (a concurrent drop can unregister
  // between our read and the compare) and the compare against
  // FRegistry[Idx] catches exactly that, under the lock, before we
  // touch anything else. Outside that window the caller has already
  // passed a dangling reference and the old scan was equally undefined:
  // it compared a freed pointer, and any match would have gone on to
  // dereference it. So the deref widens nothing the contract permits.
  //
  // Past this point only the transport-neutral id travels; the
  // transport revalidates it on the connection's own execution context,
  // so a drop that lands between here and delivery just discards the
  // post.
  TransportId := 0;
  FLock.Acquire;
  try
    Idx := AConn.FRegistryIndex;
    Live := (Idx >= 0) and (Idx < FRegistryCount) and (FRegistry[Idx] = AConn);
    if Live then
      TransportId := AConn.FId;
  finally
    FLock.Release;
  end;
  if not Live then Exit; // already gone: silently dropped
  FTransport.SubmitPost(TransportId, NewEnvelope(AProc));
end;

procedure TWSServer.Post(AConnId: NativeUInt; AProc: TWSConnProc);
var
  Live: Boolean;
begin
  if (AConnId = 0) or (not Assigned(AProc)) then Exit;
  FLock.Acquire;
  try
    Live := FById.Find(AConnId) <> nil;
  finally
    FLock.Release;
  end;
  if not Live then Exit;
  FTransport.SubmitPost(AConnId, NewEnvelope(AProc));
end;

procedure TWSServer.Wake(AConnId: NativeUInt; AProc: TWSConnProc);
var
  Conn: TWSConnection;
  ShouldPost: Boolean;
begin
  if (AConnId = 0) or (not Assigned(AProc)) then Exit;
  ShouldPost := False;
  FLock.Acquire;
  try
    Conn := TWSConnection(FById.Find(AConnId));
    if Conn <> nil then
      ShouldPost := InterLockedExchange(Conn.FWakePending, 1) = 0;
  finally
    FLock.Release;
  end;
  if not ShouldPost then Exit;
  FTransport.SubmitPost(AConnId, NewEnvelope(AProc, True));
end;

procedure TWSServer.PostAll(AProc: TWSConnProc);
var
  Ids: array of NativeUInt;
  I, N: Integer;
begin
  if not Assigned(AProc) then Exit;
  N := 0;
  FLock.Acquire;
  try
    SetLength(Ids, FRegistryCount);
    for I := 0 to FRegistryCount - 1 do
      if FRegistry[I].FState = wcsOpen then
      begin
        Ids[N] := FRegistry[I].FId;
        Inc(N);
      end;
  finally
    FLock.Release;
  end;
  for I := 0 to N - 1 do
    FTransport.SubmitPost(Ids[I], NewEnvelope(AProc));
end;

function TWSServer.DropConn(AConn: TWSConnection): Boolean;
var
  TConn: TWSTransportConn;
begin
  Result := False;
  // Mid-delivery (Ingest's frame loop, OnOpen with the caller still
  // reading conn state afterwards, or a Post proc with the containment
  // still ahead of it) the object must not be freed under
  // its own stack — the use-after-free the win64 stress battery
  // caught. Defer: the callers' contract (False = do not touch the
  // reference again) already covers it, and the delivery site performs
  // the real teardown as soon as it unwinds.
  if AConn.FDeliveryDepth > 0 then
  begin
    AConn.FDropDeferred := True;
    Exit;
  end;
  // Re-entrant drop — an OnClientClose handler sending into the dead
  // connection lands back here mid-teardown; a second ReleaseConn
  // would double-free.
  if AConn.FDropping then Exit;
  AConn.FDropping := True;
  TConn := AConn.FTConn;
  TConn.UserData := nil;
  // ReleaseConn contains a raising OnClientClose, so the transport side
  // is always closed behind the session object that owned it.
  ReleaseConn(AConn);
  TConn.SubmitClose;
end;

function TWSServer.FlushConn(AConn: TWSConnection): Boolean;
var
  W: NativeInt;
begin
  Result := True;
  if AConn.FProto.OutPending = 0 then
  begin
    if Assigned(AConn.FDrainProc) then AConn.CheckDrain;
    Exit;
  end;
  W := AConn.FTConn.SubmitSend(AConn.FProto.OutPtr, AConn.FProto.OutPending);
  if W < 0 then Exit(DropConn(AConn));
  AConn.FProto.OutConsume(W);
  // Anything still pending is backpressure: the transport fires
  // OnSendReady when it can take more — up to a point. Past the cap the
  // peer has stopped reading, and the only thing left to bound is our
  // memory. A draining connection is exempt: its queue was filled in
  // one step (a plain-HTTP answer, a 403, a close frame), nothing more
  // can join it, and CloseTimeoutMs already bounds a peer not reading.
  if (FMaxPendingOutput > 0) and not AConn.FDropPending
    and (AConn.FProto.OutPending > FMaxPendingOutput) then
    Exit(DropConn(AConn));
  AConn.UpdateTrimClock;
  if Assigned(AConn.FDrainProc) then AConn.CheckDrain;
end;

function TWSServer.FinishHandshake(AConn: TWSConnection;
  AHdrEnd: Integer): Boolean;
var
  HS: TWSServerHandshake;
  Resp, HdrBlock: RawByteString;
  Ctx: TWSUpgradeContext;
  ProtocolsSnap: array of string;
  Answered, Accepted: Boolean;
begin
  Result := False;
  // Parse THIS request only. AHdrEnd is the offset just past the
  // terminating blank line (HandshakeFindEnd), so with 1-based
  // RawByteString indexing Copy(FHsBuf, 1, AHdrEnd) is exactly the
  // header block. Handing the whole accumulator to the parser instead
  // folded a pipelined follow-up request's headers into this one (Host
  // came out as 'a, b') and let its Content-Length demote a legitimate
  // body-less GET from wrkPlain to wrkOther.
  HdrBlock := Copy(AConn.FHsBuf, 1, AHdrEnd);
  if not ServerParseRequest(HdrBlock, FAllowDeflate, HS) then
  begin
    // Single-port fallback: a well-formed body-less non-upgrade request
    // may be answered by the host (OnPlainRequest). The consumer's
    // bytes ride a fresh protocol out queue so a partial write shares
    // the standard backpressure/drain-then-drop path; the connection
    // closes once they are on the wire (single-shot, no keep-alive).
    Answered := False;
    if (HS.Kind = wrkPlain) and Assigned(FOnPlainRequest) then
      try
        // True with an empty response is treated as False: an empty
        // body would reach the client as a bare close, which it cannot
        // tell apart from a network fault. Send the standard refusal.
        Answered := FOnPlainRequest(HS, HdrBlock, Resp) and (Length(Resp) > 0);
      except
        // A raising hook is a False return, swallowed here. Letting it
        // escape would leave the connection half-built (FProto nil,
        // still registered until Destroy) and kill the transport's
        // execution context along with every other connection on it.
        Answered := False;
      end;
    if Answered then
    begin
      // HS.Deflate is Reset-default (Enabled=False) on every
      // non-upgrade path — ServerParseRequest negotiates only for a
      // validated upgrade — so this throwaway protocol object
      // allocates no deflater; it is here purely for the out queue.
      AConn.FProto := TWSProtocol.Create(wsrServer, Default(TWSDeflateParams), FMaxMessage);
      AConn.FProto.QueueRaw(@Resp[1], Length(Resp));
      AConn.FHsBuf := '';
      DrainThenDrop(AConn); // drop as soon as the response drains
      Exit;
    end;
    Resp := ServerBuildReject(400, HS.Failure, HS.UnsupportedVersion);
    AConn.FTConn.SubmitSend(@Resp[1], Length(Resp)); // best effort
    Exit(DropConn(AConn));
  end;

  FLock.Acquire;
  try
    ProtocolsSnap := FProtocols;
  finally
    FLock.Release;
  end;
  if Length(ProtocolsSnap) > 0 then
    HS.SelectedProtocol := HandshakeMatchProtocol(HS.Protocols, ProtocolsSnap);

  if Assigned(FOnUpgradeRequest) then
  begin
    // The hook gets a copy of HS: the 101 below is built from HS itself,
    // which keeps Request read-only no matter what the hook writes.
    Ctx := Default(TWSUpgradeContext);
    Ctx.Request := HS;
    Ctx.RawRequest := HdrBlock;
    Ctx.PeerAddress := AConn.FPeerAddress;
    Ctx.PeerPort := AConn.FPeerPort;
    Ctx.SelectedProtocol := HS.SelectedProtocol;
    try
      Accepted := FOnUpgradeRequest(Ctx);
    except
      // A raising hook is a refusal, swallowed here — the same reasoning
      // as OnPlainRequest above: an escaping exception would leave the
      // connection half-built and take the execution context with it.
      Accepted := False;
    end;
    // RFC 6455 §4.2.2: SelectedProtocol must be one of the offered tokens,
    // and ResponseHeaders must carry no CR/LF injection.
    if Accepted and (Ctx.SelectedProtocol <> '') then
      if (not HandshakeHasProtocol(HS.Protocols, Ctx.SelectedProtocol)) or
         (not HandshakeValidHeaderValue(Ctx.SelectedProtocol)) then
        Accepted := False;
    if Accepted and (not ValidateResponseHeaders(Ctx.ResponseHeaders)) then
      Accepted := False;
    if not Accepted then
    begin
      if Ctx.Reason = '' then Ctx.Reason := 'forbidden';
      Resp := ServerBuildReject(403, Ctx.Reason);
      // Same backpressure path as OnPlainRequest answers: queue the 403
      // through the protocol out buffer and drop once it drains. A bare
      // SubmitSend + DropConn can truncate under OnSendReady deferral.
      AConn.FProto := TWSProtocol.Create(wsrServer, Default(TWSDeflateParams), FMaxMessage);
      AConn.FProto.QueueRaw(@Resp[1], Length(Resp));
      AConn.FHsBuf := '';
      DrainThenDrop(AConn);
      // Still wcsHandshake: no OnOpen ever fired, so no OnClientClose.
      Exit;
    end;
    HS.SelectedProtocol := Ctx.SelectedProtocol;
    HS.ExtraHeaders := Ctx.ResponseHeaders;
    AConn.UserData := Ctx.UserData;
  end;

  AConn.FHandshake := HS;
  AConn.FProto := TWSProtocol.Create(wsrServer, HS.Deflate, FMaxMessage, FLazyDeflate);
  AConn.FProto.OnMessage := AConn.ProtoMessage;
  if Assigned(FOnFragment) then
    AConn.FProto.OnFragment := AConn.ProtoFragment;

  // Hand the 101 to the protocol's out queue so a partial send shares
  // the one backpressure path (ordered before any frame the open
  // handler queues).
  Resp := ServerBuildResponse(HS);
  AConn.FProto.QueueRaw(@Resp[1], Length(Resp));
  AConn.FHsBuf := '';
  // Open only once the 101 is on its way: a peer that resets right after
  // sending its request fails this flush, and the drop must not look
  // like a closed session to OnClientClose when OnOpen never ran.
  if not FlushConn(AConn) then Exit;
  AConn.FState := wcsOpen;
  AConn.NoteActivity;

  // Same deferral guard as the Ingest run: a send inside OnOpen may
  // find the peer dead, and the caller still reads Conn state after we
  // return — the drop must not free the object under it. False: the
  // caller must not touch Conn, nor replay frames pipelined behind the
  // request into a connection closing with 1011.
  if Assigned(FOnOpen) and not DeliverContained(AConn, FOnOpen) then Exit;
  Result := True;
end;

function TWSServer.IngestAndFlush(AConn: TWSConnection; P: PByte;
  ALen: NativeInt): Boolean;
var
  IngestOk, HadOutput: Boolean;
begin
  Result := False;
  // The guard makes DropConn defer while the protocol's frame loop is
  // live (a send inside OnMessage may find the peer dead with more
  // pipelined frames still unparsed); the deferred teardown runs here,
  // with Ingest unwound and the object safe to free.
  Inc(AConn.FDeliveryDepth);
  AConn.FCorked := True;
  // One exception frame per read, not one per message: a raising
  // OnMessage abandons the rest of this run mid-loop, and FFaulted keeps
  // the abandoned machine from ever being fed again (HandleData).
  try
    IngestOk := AConn.FProto.Ingest(P, ALen);
  except
    HandlerRaised(AConn);
    IngestOk := False;
  end;
  AConn.FCorked := False;
  Dec(AConn.FDeliveryDepth);
  // A handler fault settles here; a protocol failure below — both get
  // their close frame out, then die.
  if not SettleDelivery(AConn) then Exit;
  if not IngestOk then
  begin
    DrainThenDrop(AConn);
    Exit;
  end;
  HadOutput := AConn.FProto.OutPending > 0;
  if not FlushConn(AConn) then Exit;
  // FlushConn already calls UpdateTrimClock when OutPending > 0; only
  // update here when the flush took the empty-queue fast path (e.g. direct
  // gather send or inbound-only frame).
  if not HadOutput then
    AConn.UpdateTrimClock;
  if AConn.FProto.CloseDone then
  begin
    if AConn.FProto.OutPending = 0 then
      Exit(DropConn(AConn));
    // Our close echo is stuck behind a peer that is not reading: give
    // it the close budget, not forever.
    AConn.BeginDrain;
  end;
  Result := True;
end;

procedure TWSServer.HandleAccept(ATConn: TWSTransportConn);
var
  Conn: TWSConnection;
  Full: Boolean;
begin
  if FMaxConnections > 0 then
  begin
    FLock.Acquire;
    try
      Full := FRegistryCount >= FMaxConnections;
    finally
      FLock.Release;
    end;
    if Full then
    begin
      // Refused before any session state exists: the transport closes
      // it and no OnOpen/OnClientClose pair is owed to anyone.
      ATConn.SubmitClose;
      Exit;
    end;
  end;
  Conn := TWSConnection.Create;
  Conn.FServer := Self;
  Conn.FTConn := ATConn;
  Conn.FId := ATConn.Id;
  Conn.FPeerAddress := ATConn.PeerAddress;
  Conn.FPeerPort := ATConn.PeerPort;
  Conn.FState := wcsHandshake;
  Conn.ArmDeadline(FHandshakeTimeoutMs);
  ATConn.UserData := Conn;
  RegistryAdd(Conn);
end;

procedure TWSServer.HandleHandshakeData(ATConn: TWSTransportConn;
  AConn: TWSConnection; P: PByte; ALen: NativeInt);
var
  Off, HdrEnd, LeftLen: Integer;
  Left: TBytes;
  Resp: RawByteString;
begin
  // A plain response is draining towards the drop; anything else
  // the client pipelines (it was told Connection: close) is
  // discarded.
  if AConn.FDropPending then Exit;
  Off := Length(AConn.FHsBuf);
  SetLength(AConn.FHsBuf, Off + ALen);
  Move(P^, AConn.FHsBuf[Off + 1], ALen);
  // The first Off bytes were searched on earlier reads: resume
  // there, so the scan of a trickled request costs linear time.
  HdrEnd := HandshakeFindEnd(PByte(AConn.FHsBuf), Length(AConn.FHsBuf), Off);
  // The cap bounds the header block, not the frames a client may
  // pipeline behind a complete one. Past it, say why (RFC 6585 §5)
  // before dropping, best effort like the 400 refusal: nothing has
  // been sent on this connection yet, so unlike the 403 the reply
  // cannot queue behind earlier output. A peer still sending may
  // see a reset instead. The connection never opened: no OnOpen,
  // no OnClientClose.
  if ((HdrEnd = 0) and (Length(AConn.FHsBuf) > WS_MAX_HANDSHAKE)) or
    (HdrEnd > WS_MAX_HANDSHAKE) then
  begin
    Resp := ServerBuildReject(431, HandshakeTooLargeReason);
    ATConn.SubmitSend(@Resp[1], Length(Resp));
    DropConn(AConn);
    Exit;
  end;
  if HdrEnd = 0 then Exit;
  // Frames pipelined behind the request get replayed post-101.
  LeftLen := Length(AConn.FHsBuf) - HdrEnd;
  if LeftLen > 0 then
  begin
    SetLength(Left, LeftLen);
    Move(AConn.FHsBuf[HdrEnd + 1], Left[0], LeftLen);
  end;
  if not FinishHandshake(AConn, HdrEnd) then Exit;
  if (AConn.FState = wcsOpen) and (LeftLen > 0) then
    IngestAndFlush(AConn, @Left[0], LeftLen);
end;

procedure TWSServer.HandleData(ATConn: TWSTransportConn; P: PByte;
  ALen: NativeInt);
var
  Conn: TWSConnection;
begin
  Conn := TWSConnection(ATConn.UserData);
  if Conn = nil then Exit;

  if Conn.FState = wcsHandshake then
  begin
    HandleHandshakeData(ATConn, Conn, P, ALen);
    Exit;
  end;

  // Faulted: closing with 1011, its machine's input abandoned; what
  // the peer still sends is discarded until the drop.
  if Conn.FFaulted then Exit;
  if (FIdleTimeoutMs > 0) or (FPingIntervalMs > 0) or
    (Conn.FDeadline <> 0) or (Conn.FPingDue <> 0) then
    Conn.NoteActivity;
  IngestAndFlush(Conn, P, ALen);
end;

procedure TWSServer.HandleSendReady(ATConn: TWSTransportConn);
var
  Conn: TWSConnection;
begin
  Conn := TWSConnection(ATConn.UserData);
  if Conn = nil then Exit;
  // The TLS transports report send-ready after their own handshake
  // flight completes, before any HTTP upgrade has been parsed: nothing
  // is queued yet and no protocol object exists to flush.
  if Conn.FProto = nil then Exit;
  if not FlushConn(Conn) then Exit;
  if Conn.FDropPending and (Conn.FProto.OutPending = 0) then
  begin
    DropConn(Conn);
    Exit;
  end;
  if Conn.FProto.CloseDone and (Conn.FProto.OutPending = 0) then
    DropConn(Conn);
end;

procedure TWSServer.HandleClosed(ATConn: TWSTransportConn);
var
  Conn: TWSConnection;
begin
  Conn := TWSConnection(ATConn.UserData);
  if Conn = nil then Exit;
  ATConn.UserData := nil;
  Conn.FTConn := nil;
  // Same teardown marker DropConn sets: a send or Close inside the
  // OnClientClose handler must return False, not flush into the dead
  // transport connection and release the session object a second time.
  Conn.FDropping := True;
  if Conn.FDeliveryDepth > 0 then
    Conn.FDropDeferred := True
  else
    ReleaseConn(Conn);
  // The transport frees ATConn after this callback returns.
end;

procedure TWSServer.HandlePost(ATConn: TWSTransportConn; AData: Pointer);
var
  Env: PWSPostEnvelope;
  Conn: TWSConnection;
begin
  Env := PWSPostEnvelope(AData);
  try
    if ATConn = nil then Exit; // dropped in transit (conn gone/shutdown)
    Conn := TWSConnection(ATConn.UserData);
    if Conn = nil then Exit;   // session already let go of it
    // PostToConn already refuses a nil proc; re-check here so a stray
    // envelope can never turn into a call through a nil code pointer.
    if not Assigned(Env^.Proc) then Exit;
    // Clear the Wake latch BEFORE invoking AProc so any producer event
    // arriving while AProc drains schedules a fresh wake and never misses.
    if Env^.Coalesced then
      InterLockedExchange(Conn.FWakePending, 0);
    // Delivered like OnMessage: a drop inside AProc (a Send returning
    // False) is deferred until it returns, so Conn is still allocated
    // for the containment and is freed only after it.
    DeliverContained(Conn, Env^.Proc);
  finally
    Dispose(Env);
  end;
end;

function TWSServer.GetPort: Word;
begin
  Result := FTransport.Port;
end;

function TWSServer.GetStopped: Boolean;
begin
  Result := FTransport.IsStopped;
end;

procedure TWSServer.Start;
begin
  if FStarted then Exit;
  FStarted := True;
  FTransport.Open;
end;

procedure TWSServer.Run(ATimeoutMs: Integer);
begin
  Start;
  FTransport.Run(ATimeoutMs);
end;

procedure TWSServer.Stop;
begin
  FTransport.Stop;
end;

procedure TWSServer.ReloadTls(const APkcs12Path, APassphrase: string);
begin
  FTransport.ReloadTls(APkcs12Path, APassphrase);
end;

procedure TWSServer.SetProtocols(const AProtocols: array of string);
var
  Next: array of string;
  I: Integer;
begin
  SetLength(Next, Length(AProtocols));
  for I := 0 to High(AProtocols) do
    Next[I] := AProtocols[I];
  FLock.Acquire;
  try
    FProtocols := Next;
  finally
    FLock.Release;
  end;
end;

{$endif}

end.
