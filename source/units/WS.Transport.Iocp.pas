unit WS.Transport.Iocp;

// Windows transport: one IOCP thread implementing the WS.Transport
// completion contract. AcceptEx, WSARecv, and WSASend are always armed
// overlapped; every callback and deferred free runs on the thread in
// Run — with one documented exception: a DROPPED OnPost (AConn = nil)
// fires wherever the drop was noticed, which is the posting thread when
// SubmitPost finds the queue stopped, or the Shutdown thread when
// Shutdown reclaims what was still pending. See TWSTransportPostEvent.
//
// Server TLS (duetto#22) rides WS.Transport.TlsServer — the same
// platform-neutral session unit the epoll transport drives, so both
// fd-owning backends share one implementation of lwpt's flow-control
// contract and stay pure byte movers. This transport keeps the
// syscalls: it owns the socket, the completion port and the two
// reactor-owned guards (handshake deadline, inbound pre-handshake
// budget); the session unit owns every TLS state transition, the carry
// buffer, the watermark policy and all flow accounting. The two meet
// through guarded `if FTls <> nil` forks, so a plaintext listener runs
// the same code, with the same work per completion, as it did before
// TLS existed.
//
// Every graceful close, plaintext or TLS, is a drain: the FIN goes out
// behind the final bytes, the armed receive waits for the peer's EOF,
// and a close-drain deadline bounds a peer that never sends one. While
// any connection carries a deadline (that drain, or a TLS handshake
// pending), the GetQueuedCompletionStatus wait is bounded so a peer
// that goes silent still gets swept.
//
// The TLS additions to the completion loop proper are:
//   - the next WSARecv suppressed while lwpt reports encrypted-input
//     backpressure, re-armed on lwpt's own low-water hysteresis — the
//     Windows counterpart of the epoll reactor dropping EPOLLIN;
//   - the WSARecv length clamped to the configured encrypted-input
//     watermark, so that one number bounds a TLS connection's whole
//     inbound footprint rather than just lwpt's share of it;
//   - a self-posted completion that carries an OnSendReady debt no I/O
//     is left to carry (SendReadyCompletionKey, see
//     EnsureSendReadyCarrier) — the one thing level-triggered readiness
//     hands the epoll reactor for free and a completion port does not;
//   - a deferred close: close_notify has to reach the socket before the
//     FIN, which can outlive the SubmitClose that asked for it.

{$I WS.Shared.inc}

interface

{$ifdef WINDOWS}

uses
  SysUtils,
  Windows,

  TransportSecurity,
  WinSock2,
  WS.Clock,
  WS.Transport,
  WS.Transport.BufferPool,
  WS.Transport.ConnMap,
  WS.Transport.Iocp.Native,
  WS.Transport.PostQueue,
  WS.Transport.TlsServer;

const
  IocpReceiveBufferSize = 64 * 1024;
  IocpSendBufferSize = 256 * 1024;

type
  TWSIocpTransport = class;

  TWSIocpConn = class(TWSTransportConn)
  private
    FTransport: TWSIocpTransport;
    FSocket: TSocket;
    FReceiveOverlapped: TOverlapped;
    FSendOverlapped: TOverlapped;
    FReceiveBuffer: PByte;
    FSendBuffer: PByte;
    FOutstanding: Integer;
    FSendInFlight: Boolean;
    FSendPosted: DWORD;        // bytes posted in the current WSASend
    FSendOffset: DWORD;        // bytes already completed of that post
    FDead: Boolean;
    FLiveIndex: Integer;       // own slot in FTransport.FLive (-1 if untracked)
    FCloseRequested: Boolean;  // SubmitClose while a send is in flight
    FSentAny: Boolean;         // a WSASend completed; peer earned a FIN
    FFinSent: Boolean;         // graceful close begun; recv drains to EOF
    // Handed back by SubmitClose and draining: no callbacks, the close-
    // drain deadline running (BeginCloseDrain). Set on every graceful
    // close, so FFinSent implies it.
    FClosing: Boolean;
    FTimed: Boolean;           // counted in the transport's deadline sweep
    FDeadline: QWord;          // close-drain deadline (monotonic)
    // --- TLS only; all nil/False on a plaintext listener --------------
    FTls: TWSTlsServerSession;
    // No WSARecv is outstanding and none may be armed until lwpt's
    // encrypted-input low watermark clears. Exactly one receive is ever
    // in flight, so this single token is what the arm paths agree on.
    FRecvSuppressed: Boolean;
    FInPump: Boolean;          // inside a TLS pump; teardown defers
    FFreeDeferred: Boolean;    // SubmitClose landed mid-pump
    // A SubmitSend went short: the session layer is holding output and
    // waiting for the OnSendReady the transport contract promises. It
    // is tracked separately from what the TLS engine owes the WIRE,
    // because the two clear at different moments — lwpt's ciphertext
    // queue can empty in the very round that leaves the caller holding
    // output, and a send completion that skipped the callback there
    // strands the connection with no completion left to restart it.
    FSendReadyOwed: Boolean;
    // A SendReadyCompletionKey packet for this connection is in the
    // port and has not been dequeued yet, OR was dequeued and produced
    // no forward progress. Cleared only by a REAL I/O completion, which
    // is what keeps the carrier one-shot: a session that cannot make
    // progress goes quiet instead of spinning the port.
    FSendReadyPosted: Boolean;
    procedure ArmReceive;
    procedure CloseConnectionSocket;
    procedure BeginCloseDrain;
    procedure ExpireCloseDrain;
    procedure BeginGracefulClose;
    procedure HardClose;
    procedure ReleaseSendBuffer;
    function PostSendBuffer(AAccepted: NativeInt): NativeInt;
    function RawSend(P: PByte; ALen: NativeInt): NativeInt;
    function ResumeSend: Boolean;
    procedure TryFinalize;
    procedure SetTimed(AValue: Boolean);
    // TWSTlsServerSession callbacks.
    function TlsPlaintext(P: PByte; ALen: NativeInt): Boolean;
    function TlsCiphertext(P: PByte; ALen: NativeInt): NativeInt;
    function TlsSubmitSend(P: PByte; ALen: NativeInt): NativeInt;
    function TlsIngest(P: PByte; ALen: NativeInt): TWSTlsIngestResult;
    procedure ArmTlsReceive;
    procedure ResumeTlsReceive;
    procedure EnsureSendReadyCarrier;
    procedure BeginTlsClose;
    procedure StepTlsClose;
    procedure RunDeferredClose;
  public
    destructor Destroy; override;
    function SubmitSend(P: PByte; ALen: NativeInt): NativeInt; override;
    function SupportsGather: Boolean; override;
    function SubmitSendV(AFirst: PByte; AFirstLen: NativeInt; ASecond: PByte;
      ASecondLen: NativeInt): NativeInt; override;
    function PendingBytes: NativeInt; override;
    procedure PollInbound; override;
    procedure SubmitClose; override;
  end;

  TWSIocpTransport = class(TWSTransport)
  private
    FListenSocket: TSocket;
    FAcceptSocket: TSocket;
    FCompletionPort: THandle;
    FAcceptOverlapped: TOverlapped;
    // AcceptEx demands room for two addresses of the listener's family
    // plus 16 bytes each; sized for sockaddr_in6, which covers AF_INET
    // too. The peer address is never interpreted (no receive prefix).
    FAcceptBuffer: array[0..(2 * (SizeOf(TSockAddrIn6) + 16)) - 1] of Byte;
    FAcceptPending: Boolean;
    // Set when ArmAccept could not arm (WSAENOBUFS, WSAEMFILE, ...):
    // the listener is silent until the tick passes, then Run re-arms.
    // Raising out of ArmAccept instead would unwind the completion
    // thread and leave the listener unarmed for good.
    FAcceptBackoffUntil: QWord;
    FOpen: Boolean;
    FPortBroken: Boolean;
    FShutdownDone: Boolean;
    FInWaitAndDispatch: Boolean;
    {$ifdef DUETTO_TRANSPORT_TEST}
    FDeferSendTail: Boolean;
    {$endif}
    FHadPostWake: Boolean;
    FWakeRetryNeeded: LongInt;
    FWinSockStarted: Boolean;
    FFamily: Integer;          // AF_INET or AF_INET6, from the bind literal
    FLive: array of TWSIocpConn;
    FLiveCount: Integer;
    FById: TWSConnMap;         // O(1) id -> conn lookup
    FPosts: TWSPostQueue;      // cross-thread SubmitPost hand-off
    FSendPool: TWSBufferPool;  // pooled 256 KiB send slabs (held only while in flight)
    FRecvPool: TWSBufferPool;  // pooled 64 KiB receive slabs
    // TLS: one context for the listener's whole life, nil when off.
    FTlsContext: TTransportSecurityServerContext;
    FTlsPolicy: TWSTlsPolicy;
    FTimedCount: Integer;      // connections carrying a live deadline
    // How long a graceful close may drain before it is reset: the
    // TWSTransportTls.HandshakeDeadlineMs budget, plaintext or TLS.
    FCloseDrainMs: Integer;
    FTlsReadLen: DWORD;        // per-round WSARecv bound on a TLS conn
    FNextSweepTick: QWord;     // deadline sweeps are amortized on the clock
    procedure ArmAccept;
    procedure MaybeRearmAccept;
    procedure Track(AConn: TWSIocpConn);
    procedure Untrack(AConn: TWSIocpConn);
    procedure RemoteClosed(AConn: TWSIocpConn);
    procedure HandleAcceptCompletion(ASucceeded: Boolean);
    procedure HandleReceiveCompletion(AConn: TWSIocpConn;
      ABytes: DWORD; ASucceeded: Boolean);
    procedure HandleSendCompletion(AConn: TWSIocpConn;
      ABytes: DWORD; ASucceeded: Boolean);
    procedure HandleReceivedTls(AConn: TWSIocpConn; ABytes: DWORD);
    procedure HandleSendCompletionTls(AConn: TWSIocpConn);
    function PostSendReady(AConn: TWSIocpConn): Boolean;
    procedure DeliverSendReady(AConnId: NativeUInt);
    procedure SweepDeadlines(ANowTick: QWord);
    procedure MaybeSweepDeadlines;
    function DeadlineBoundedWait(ATimeout: DWORD): DWORD;
    procedure DispatchEntry(ACompletionKey: PtrUInt; AOverlapped: POverlapped;
      ABytes: DWORD; ASucceeded: Boolean);
    function WaitAndDispatch(ATimeout: DWORD): Boolean;
    procedure DrainReadyCompletions;
    procedure DeliverPosts(AChain: PWSPostNode; ADropped: Boolean);
    procedure SweepPosts;
  public
    // ABindAddress: '' = every interface; an IPv4 or IPv6 literal binds
    // that address (family chosen from the literal; see
    // WSParseBindAddress, which raises on anything else).
    constructor Create(APort: Word; const ATls: TWSTransportTls;
      const ABindAddress: string = '');
    destructor Destroy; override;
    procedure Run(ATimeoutMs: Integer = -1); override;
    procedure Stop; override;
    procedure Open; override;
    procedure Shutdown; override;
    procedure ReloadTls(const APkcs12Path, APassphrase: string); override;
    procedure SubmitPost(AConnId: NativeUInt; AData: Pointer); override;
    {$ifdef DUETTO_TRANSPORT_TEST}
    property LiveForTest: Integer read FLiveCount;
    property AcceptPendingForTest: Boolean read FAcceptPending;
    {$endif}
  end;

{$endif}

implementation

{$ifdef WINDOWS}

const
  IocpSendPoolCap = 64;
  IocpRecvPoolCap = 64;
  ListenerCompletionKey = PtrUInt(1);
  WakeCompletionKey = PtrUInt(2);
  PostCompletionKey = PtrUInt(3); // SubmitPost wake: drain FPosts
  // Self-posted OnSendReady carrier. The packet's "overlapped" slot is
  // not a pointer at all — it carries the connection's Id, because the
  // connection may be freed between the post and the dequeue and a raw
  // pointer would then be dangling. Dispatch looks the Id up in FById,
  // exactly like the post drain does.
  SendReadyCompletionKey = PtrUInt(4);
  LiveTableGrowth = 64;
  // Granularity of the deadline sweep. Only ever shortens a wait that
  // would otherwise park, and only while at least one connection carries
  // a deadline — a TLS handshake pending, or a close draining.
  DeadlinePollMs = 100;
  // How long the listener stays unarmed after AcceptEx (or the accept
  // socket's creation) failed for want of a resource. Short: the kernel
  // backlog is still completing handshakes meanwhile.
  AcceptBackoffMs = 100;

{ TWSIocpConn }

destructor TWSIocpConn.Destroy;
begin
  SetTimed(False);
  // Frees the lwpt session too (its destructor aborts); every teardown
  // path funnels here, so no branch can leak an OpenSSL session.
  FTls.Free;
  ReleaseSendBuffer;
  if FReceiveBuffer <> nil then
  begin
    FTransport.FRecvPool.Release(FReceiveBuffer);
    FReceiveBuffer := nil;
  end;
  inherited;
end;

procedure TWSIocpConn.CloseConnectionSocket;
begin
  if FSocket = INVALID_SOCKET then Exit;
  WinSock2.closesocket(FSocket);
  FSocket := INVALID_SOCKET;
end;

procedure TWSIocpConn.SetTimed(AValue: Boolean);
begin
  if FTimed = AValue then Exit;
  FTimed := AValue;
  if AValue then
    Inc(FTransport.FTimedCount)
  else
    Dec(FTransport.FTimedCount);
end;

procedure TWSIocpConn.TryFinalize;
begin
  if (not FDead) or (FOutstanding <> 0) then Exit;
  FTransport.Untrack(Self);
  Free;
end;

procedure TWSIocpConn.ArmReceive;
var
  Buffer: TWSIocpBuffer;
  Flags: DWORD;
begin
  if FDead then Exit;
  if FReceiveBuffer = nil then
    FReceiveBuffer := FTransport.FRecvPool.Acquire;
  FillChar(FReceiveOverlapped, SizeOf(FReceiveOverlapped), 0);
  // A TLS connection reads at most one encrypted-input watermark per
  // round: lwpt accepts no more than that per feed and the remainder
  // would sit in the per-connection carry buffer, so a full-buffer
  // read would let a flooding peer pin the configured bound PLUS the
  // difference. Same clamp, same reasoning, as the epoll reactor's.
  if FTls <> nil then
    Buffer.Len := FTransport.FTlsReadLen
  else
    Buffer.Len := IocpReceiveBufferSize;
  Buffer.Buf := PAnsiChar(FReceiveBuffer);
  Flags := 0;
  Inc(FOutstanding);
  if C_WSARecv(FSocket, @Buffer, 1, nil, @Flags,
      @FReceiveOverlapped, nil) = SOCKET_ERROR then
    if WSAGetLastError <> WinErrorIoPending then
    begin
      Dec(FOutstanding);
      FTransport.RemoteClosed(Self);
    end;
end;

procedure TWSIocpConn.ReleaseSendBuffer;
begin
  if FSendBuffer = nil then Exit;
  FTransport.FSendPool.Release(FSendBuffer);
  FSendBuffer := nil;
end;

// Re-post the unsent tail of the current send buffer. True = the
// overlapped operation is armed again (the completed op's pin carries
// over). On failure the completion handler still owns the pin, the
// buffer and the close notification.
function TWSIocpConn.ResumeSend: Boolean;
var
  Buffer: TWSIocpBuffer;
  S: TSocket;
begin
  Result := True;
  FillChar(FSendOverlapped, SizeOf(FSendOverlapped), 0);
  Buffer.Len := FSendPosted - FSendOffset;
  Buffer.Buf := PAnsiChar(FSendBuffer + FSendOffset);
  S := FSocket;
  {$ifdef DUETTO_TRANSPORT_TEST}
  if FTransport.FailShortSend then
  begin
    FTransport.FailShortSend := False;
    S := INVALID_SOCKET;
  end;
  {$endif}
  if C_WSASend(S, @Buffer, 1, nil, 0,
      @FSendOverlapped, nil) = SOCKET_ERROR then
    if WSAGetLastError <> WinErrorIoPending then
      Result := False;
end;

// Post FSendBuffer[0..AAccepted-1] as one overlapped WSASend. Caller
// owns FSendBuffer on entry; on synchronous failure it is released here.
function TWSIocpConn.PostSendBuffer(AAccepted: NativeInt): NativeInt;
var
  Buffer: TWSIocpBuffer;
begin
  FillChar(FSendOverlapped, SizeOf(FSendOverlapped), 0);
  Buffer.Len := DWORD(AAccepted);
  {$ifdef DUETTO_TRANSPORT_TEST}
  // The OS really completes a short prefix. ResumeSend then takes
  // the regular immediate WSASend failure path.
  if FTransport.FailShortSend and (AAccepted > 1) then Buffer.Len := 1;
  if FTransport.SplitDrainSend and ObserveDrain and (AAccepted > 1) then
    Buffer.Len := 1;
  {$endif}
  Buffer.Buf := PAnsiChar(FSendBuffer);
  FSendPosted := DWORD(AAccepted);
  FSendOffset := 0;
  FSendInFlight := True;
  Inc(FOutstanding);
  if C_WSASend(FSocket, @Buffer, 1, nil, 0,
      @FSendOverlapped, nil) = SOCKET_ERROR then
    if WSAGetLastError <> WinErrorIoPending then
    begin
      Dec(FOutstanding);
      FSendInFlight := False;
      ReleaseSendBuffer;
      FDead := True;
      CloseConnectionSocket;
      Exit(-1);
    end;
  Result := AAccepted;
end;

// Copy-on-send socket write, shared by the plaintext send path and the
// TLS ciphertext egress. Bytes taken (short is normal — the completion
// brings the caller back), 0 while a send is already in flight, -1 when
// the connection is dead. The signature is TWSTlsCiphertextEvent's by
// construction, so the session unit consumes exactly what the wire took.
function TWSIocpConn.RawSend(P: PByte; ALen: NativeInt): NativeInt;
var
  Accepted: NativeInt;
begin
  if FDead then Exit(-1);
  if FSendInFlight then Exit(0);
  if ALen <= 0 then Exit(0);
  Accepted := ALen;
  if Accepted > IocpSendBufferSize then Accepted := IocpSendBufferSize;
  FSendBuffer := FTransport.FSendPool.Acquire;
  Move(P^, FSendBuffer^, Accepted);
  Result := PostSendBuffer(Accepted);
end;

function TWSIocpConn.SupportsGather: Boolean;
begin
  Result := FTls = nil;
end;

function TWSIocpConn.SubmitSendV(AFirst: PByte; AFirstLen: NativeInt;
  ASecond: PByte; ASecondLen: NativeInt): NativeInt;
var
  Total, Accepted, FirstCopy, SecondCopy: NativeInt;
begin
  if FDead then Exit(-1);
  if FTls <> nil then
    Exit(inherited SubmitSendV(AFirst, AFirstLen, ASecond, ASecondLen));
  if FSendInFlight then Exit(0);
  Total := AFirstLen + ASecondLen;
  if Total <= 0 then Exit(0);
  Accepted := Total;
  if Accepted > IocpSendBufferSize then Accepted := IocpSendBufferSize;
  FSendBuffer := FTransport.FSendPool.Acquire;
  FirstCopy := AFirstLen;
  if FirstCopy > Accepted then FirstCopy := Accepted;
  if FirstCopy > 0 then Move(AFirst^, FSendBuffer^, FirstCopy);
  SecondCopy := Accepted - FirstCopy;
  if SecondCopy > 0 then Move(ASecond^, (FSendBuffer + FirstCopy)^, SecondCopy);
  Result := PostSendBuffer(Accepted);
end;

function TWSIocpConn.PendingBytes: NativeInt;
begin
  Result := 0;
  if FSendInFlight and (FSendPosted > FSendOffset) then
    Result := NativeInt(FSendPosted - FSendOffset);
  if FTls <> nil then
    Inc(Result, FTls.PendingOutput);
end;

procedure TWSIocpConn.PollInbound;
begin
  if FDead then Exit;
  FTransport.DrainReadyCompletions;
end;

function TWSIocpConn.SubmitSend(P: PByte; ALen: NativeInt): NativeInt;
begin
  if FDead then Exit(-1);
  // The one TLS fork on the send path: a plaintext listener pays a
  // single never-taken branch.
  if FTls <> nil then Exit(TlsSubmitSend(P, ALen));
  Result := RawSend(P, ALen);
end;

procedure TWSIocpConn.HardClose;
begin
  if not FDead then
  begin
    FDead := True;
    // No clock left to run: a dead connection must not be re-swept
    // while its pins drain.
    SetTimed(False);
    CloseConnectionSocket;
  end;
  TryFinalize;
end;

// Final bytes are flushed; put a FIN on the wire instead of resetting.
// closesocket with an armed overlapped WSARecv resets the connection on
// WinSock — the peer sees RST, and a Windows peer then DISCARDS
// buffered-but-unread data, losing the very bytes the deferred close
// existed to deliver (the win64 CI plain-request battery caught exactly
// this). shutdown(SD_SEND) sends the FIN while the armed receive stays
// outstanding; the peer's own close completes that receive, and the
// zero-byte/error completion performs the real teardown via
// RemoteClosed. A peer that never closes is reset by the close-drain
// deadline (BeginCloseDrain), which every FIN puts on the clock.
procedure TWSIocpConn.BeginGracefulClose;
begin
  if FDead or FFinSent then Exit;
  FFinSent := True;
  BeginCloseDrain;
  C_shutdown(FSocket, SdSend);
end;

// The session has handed this connection back (SubmitClose) and it is
// draining towards its teardown. From here on no callback fires for
// it: received bytes are dropped (the receive stays armed only so the
// peer's EOF completes it), the peer's EOF or an error reaps it
// silently (RemoteClosed), and posts and send-ready carriers skip it.
// The close-drain deadline starts once, here — nothing the peer does
// later restarts it — and the sweep resets a connection still draining
// when it passes: a peer that stopped reading behind a deferred send,
// or that never answers the FIN.
procedure TWSIocpConn.BeginCloseDrain;
begin
  if FClosing then Exit;
  FClosing := True;
  UserData := nil;
  FDeadline := WSMonotonicMs + QWord(FTransport.FCloseDrainMs);
  SetTimed(True);
end;

// The close-drain deadline passed: the peer is not reading, or never
// answered the FIN. Abort rather than close — the same call the
// Network.framework drain makes (a forced cancel). SO_LINGER 0 turns
// closesocket into a reset that discards what the peer never took, so
// neither the socket nor the kernel's send buffer outlives the budget
// in a background graceful close, and a peer still sending sees the
// reset. The explicit cancel releases the outstanding operations
// first: closesocket cancels them on Windows, but Wine (the local
// win32 check, tools/win32-wine.sh) leaves a pending WSASend armed,
// which keeps the socket open.
procedure TWSIocpConn.ExpireCloseDrain;
begin
  if not FDead then
    WSIocpAbortSocket(FSocket);
  HardClose;
end;

procedure TWSIocpConn.SubmitClose;
begin
  // Mid-pump: the plaintext delivery that triggered this is still on the
  // stack, and the session's frame loop above it may still parse
  // pipelined frames out of the buffer we would free. Defer to the
  // pump's unwind — the same rule WS.Server's own FDeliveryDepth guard
  // follows, and the caller's contract (drop every reference, expect no
  // further completions) already covers it.
  if FInPump then
  begin
    FFreeDeferred := True;
    Exit;
  end;
  // A send still in flight carries the final bytes (typically a close
  // frame or handshake rejection) — closesocket would cancel the
  // overlapped WSASend. Defer; the send completion finishes the close.
  // Start the close-drain clock immediately for both plaintext and TLS
  // (#99): a peer that stops reading mid-send never completes that
  // WSASend, so the deadline cannot wait for the send completion.
  if FSendInFlight and (not FDead) then
  begin
    FCloseRequested := True;
    BeginCloseDrain;
    Exit;
  end;
  // An activated TLS session owes the peer close_notify before FIN;
  // that can outlive this call when the socket is backed up.
  if (FTls <> nil) and (not FDead) and (not FClosing) and
    FTls.HandshakeDone and (not FTls.Dead) then
  begin
    BeginTlsClose;
    Exit;
  end;
  // Peers that were sent a reply get a graceful FIN (see
  // BeginGracefulClose); peers that never earned one — a handshake
  // flooder, a parse failure before any response — are reset, which
  // also frees their connection immediately.
  if (not FDead) and FSentAny then
    BeginGracefulClose
  else
    HardClose;
end;

{ TWSIocpConn — TLS }

// Plaintext sink. False tells the pump to stop: the delivery tore this
// connection down and the session unit must not touch anything else.
function TWSIocpConn.TlsPlaintext(P: PByte; ALen: NativeInt): Boolean;
begin
  if Assigned(FTransport.OnData) then FTransport.OnData(Self, P, ALen);
  Result := (not FFreeDeferred) and (not FDead);
end;

// Ciphertext egress. The session unit consumes exactly what this
// returns, so a short take costs nothing but a later send completion.
function TWSIocpConn.TlsCiphertext(P: PByte; ALen: NativeInt): NativeInt;
begin
  Result := RawSend(P, ALen);
end;

function TWSIocpConn.TlsIngest(P: PByte;
  ALen: NativeInt): TWSTlsIngestResult;
begin
  FInPump := True;
  try
    Result := FTls.Ingest(P, ALen);
  finally
    FInPump := False;
  end;
  if FFreeDeferred then Exit; // teardown pending; do not touch the clock
  // The handshake clock stops the moment the session activates; from
  // then on only a close drain puts this connection back in the sweep.
  if FTimed and (not FClosing) and FTls.HandshakeDone then SetTimed(False);
end;

function TWSIocpConn.TlsSubmitSend(P: PByte; ALen: NativeInt): NativeInt;
begin
  Result := FTls.Encrypt(P, ALen);
  if Result < 0 then
  begin
    FDead := True;
    SetTimed(False);
    CloseConnectionSocket;
    Exit(-1);
  end;
  // A short accept owes the caller an OnSendReady whatever caused it —
  // a send already in flight, or the encrypted-output capacity running
  // out while the socket stayed writable. Usually lwpt had ciphertext
  // to hand over, so a WSASend is outstanding and its completion is
  // what pays the debt; EnsureSendReadyCarrier covers the states where
  // it did not.
  if Result < ALen then
  begin
    FSendReadyOwed := True;
    EnsureSendReadyCarrier;
  end;
end;

// Arm the next receive unless lwpt's encrypted input is still
// backpressured. Exactly one WSARecv may ever be outstanding, so every
// arm on a TLS connection funnels here and FRecvSuppressed is the single
// token for "none is armed, and none may be until MayResume".
//
// Suppressing leaves a live connection with NO outstanding operation,
// which is safe on both counts that matter here. Finalization: the pin
// count guards against use-after-free, not against liveness, and
// TryFinalize only ever frees a connection already marked dead — so a
// suppressed connection at zero pins is reaped immediately by
// Shutdown's HardClose sweep rather than being missed by it. Liveness:
// backpressure the pump could not clear means lwpt still holds
// ciphertext the socket has not taken, so a WSASend is in flight and
// its completion re-drives the pump and calls ResumeTlsReceive.
procedure TWSIocpConn.ArmTlsReceive;
begin
  if FDead then Exit;
  // Draining close_notify: nothing the peer says can matter now, but a
  // receive stays armed so the peer's EOF still completes and reaps
  // this connection — the same role it plays in the plaintext graceful
  // close. Its bytes are dropped on the floor.
  if FClosing or FTls.MayResume then
  begin
    FRecvSuppressed := False;
    ArmReceive;
  end
  else
    FRecvSuppressed := True;
end;

// Called after any pump that may have cleared the backpressure. Only
// the holder of the suppression token arms, so a receive is never
// doubled.
procedure TWSIocpConn.ResumeTlsReceive;
begin
  if FRecvSuppressed then ArmTlsReceive;
end;

// The OnSendReady debt needs a CARRIER — some completion that will run
// HandleSendCompletionTls and pay it. Normally the short accept came
// with ciphertext lwpt handed the socket, so a WSASend is outstanding
// and its completion is the carrier. Two states owe the caller with
// nothing on the wire and nothing queued:
//
//   - an offer made before the session activated (Encrypt refuses
//     everything until the handshake is done);
//   - a write retry lwpt could not resume, parked on tssWantRead, so
//     ResumeWrite returns having produced no ciphertext at all.
//
// The epoll reactor survives both for free: level-triggered EPOLLOUT
// on a writable socket manufactures an event every round. A completion
// port manufactures nothing, so the debt would sit unpaid with no I/O
// left to restart the connection. Post the completion ourselves.
//
// INVARIANT: at most one carrier is outstanding per connection, and
// FSendReadyPosted is cleared only by a real I/O completion (see
// HandleConnectionCompletion). A session that is genuinely stuck
// therefore gets exactly one carrier per real completion — it goes
// quiet waiting for the input that unblocks it, instead of spinning
// the port on a debt it cannot pay.
procedure TWSIocpConn.EnsureSendReadyCarrier;
begin
  if FDead or FClosing or (FTls = nil) then Exit;
  if (not FSendReadyOwed) or FSendReadyPosted then Exit;
  // Something IS coming back: an in-flight send, or ciphertext the next
  // flush will put in flight.
  if FSendInFlight or (FTls.PendingCiphertext > 0) then Exit;
  // The token is set to what the post ACHIEVED, not to True unconditionally.
  // The double failure this carrier exists for is quota exhaustion, and a
  // post that failed put no carrier in the port — recording it as posted
  // anyway would leave FSendReadyPosted stuck True, blocking every future
  // carrier for this connection's life (a real completion clears it, but a
  // starved connection with nothing in flight produces none). On failure
  // the token stays False so the next pump re-attempts the post.
  FSendReadyPosted := FTransport.PostSendReady(Self);
end;

procedure TWSIocpConn.BeginTlsClose;
begin
  FCloseRequested := False;
  BeginCloseDrain;
  // A suppressed connection has no receive to notice the peer's EOF
  // with; the drain needs one. Inside a receive completion the token
  // reads False (the completion's own tail is the single place that
  // re-arms), so this cannot double an armed operation.
  ResumeTlsReceive;
  // A receive that failed to arm reaps the connection through
  // RemoteClosed; the caller's pin keeps the object alive to here, but
  // there is nothing left to drain.
  if FDead then Exit;
  StepTlsClose;
end;

// One step of the close_notify drain. Runs from BeginTlsClose and from
// a send completion — never from the deadline sweep, which does not
// step a stalled drain but ends it (ExpireCloseDrain on the close
// deadline).
procedure TWSIocpConn.StepTlsClose;
begin
  if FTls.DrainClose then
  begin
    // Nothing left to write. A session that died on the way out has no
    // orderly shutdown to offer, so it is reset; one that flushed its
    // close_notify earns the FIN — the peer must be able to READ what
    // it was just sent, and closesocket with an armed overlapped
    // receive resets instead (see BeginGracefulClose). The armed
    // receive then drains to the peer's EOF, and that completion
    // finalizes the connection — with the close-drain deadline left
    // running, so a peer that reads the alert and then never closes is
    // reaped by the sweep instead of holding the socket until Shutdown.
    if FTls.Dead then
      HardClose
    else
      BeginGracefulClose;
    Exit;
  end;
  // Still bytes to push. DrainClose already offered everything it had
  // to the socket, so a WSASend is outstanding and its completion steps
  // us again; the close-drain deadline bounds a peer that stopped
  // reading altogether.
end;

// A pump deferred its own teardown; it has now unwound.
procedure TWSIocpConn.RunDeferredClose;
begin
  FFreeDeferred := False;
  SubmitClose;
end;

{ TWSIocpTransport }

constructor TWSIocpTransport.Create(APort: Word;
  const ATls: TWSTransportTls; const ABindAddress: string);
var
  Bind: TWSBindAddress;
  Data: TWSAData;
  ResolvedPort: Word;
begin
  inherited Create;
  FListenSocket := INVALID_SOCKET;
  FAcceptSocket := INVALID_SOCKET;
  FPosts := TWSPostQueue.Create;
  FSendPool := TWSBufferPool.Create(IocpSendBufferSize, IocpSendPoolCap);
  FRecvPool := TWSBufferPool.Create(IocpReceiveBufferSize, IocpRecvPoolCap);
  // Validated before WinSock is even started: a bad literal fails the
  // constructor with nothing to clean up.
  Bind := WSParseBindAddress(ABindAddress);
  // Resolve and validate the whole TLS policy, and load the identity,
  // before the listener takes a port: a bad watermark or an unreadable
  // PKCS#12 must fail the constructor, not the first handshake.
  if ATls.Enabled then
  begin
    FTlsPolicy := WSTlsResolvePolicy(ATls);
    FTlsContext := WSTlsCreateServerContext(ATls, FTlsPolicy);
  end;
  // The close-drain budget (see TWSTransportTls.HandshakeDeadlineMs),
  // read as the Network.framework transport reads it: 0 or less means
  // the shared 10 s default. With TLS on, the policy above has already
  // refused a negative value, so this is the policy's own resolution.
  if ATls.HandshakeDeadlineMs > 0 then
    FCloseDrainMs := ATls.HandshakeDeadlineMs
  else
    FCloseDrainMs := WSTlsDefaultHandshakeDeadlineMs;
  // See ArmReceive: on a TLS connection this, not the buffer size, is
  // the per-round read bound.
  FTlsReadLen := IocpReceiveBufferSize;
  if (FTlsContext <> nil) and
    (DWORD(FTlsPolicy.InputHighWater) < FTlsReadLen) then
    FTlsReadLen := DWORD(FTlsPolicy.InputHighWater);

  if WSAStartup($0202, Data) <> 0 then
    raise Exception.Create('WSAStartup failed');
  FWinSockStarted := True;

  FListenSocket := WSIocpCreateListenSocket(APort, Bind, FFamily, ResolvedPort);
  SetPort(ResolvedPort);

  FCompletionPort := C_CreateIoCompletionPort(THandle(FListenSocket), 0,
    ListenerCompletionKey, 1);
  if FCompletionPort = 0 then
    raise Exception.CreateFmt('CreateIoCompletionPort() failed (%d)', [GetLastError]);
end;

destructor TWSIocpTransport.Destroy;
begin
  Shutdown;
  FPosts.Free;
  FSendPool.Free;
  FRecvPool.Free;
  // After Shutdown no connection holds a session against it any more.
  if FTlsContext <> nil then
    CloseTransportSecurityServerContext(FTlsContext);
  if FAcceptSocket <> INVALID_SOCKET then
    WinSock2.closesocket(FAcceptSocket);
  if FListenSocket <> INVALID_SOCKET then
    WinSock2.closesocket(FListenSocket);
  // The one place the port is closed (see Shutdown): Shutdown is
  // idempotent and any-thread, Destroy is the single-owner end of life.
  if FCompletionPort <> 0 then
  begin
    CloseHandle(FCompletionPort);
    FCompletionPort := 0;
  end;
  if FWinSockStarted then WSACleanup;
  inherited;
end;

procedure TWSIocpTransport.Track(AConn: TWSIocpConn);
begin
  if FLiveCount = Length(FLive) then
    SetLength(FLive, FLiveCount + LiveTableGrowth);
  FLive[FLiveCount] := AConn;
  AConn.FLiveIndex := FLiveCount;
  Inc(FLiveCount);
  FById.Put(AConn.Id, AConn);
end;

procedure TWSIocpTransport.Untrack(AConn: TWSIocpConn);
var
  I: Integer;
begin
  FById.Remove(AConn.Id);
  I := AConn.FLiveIndex;
  if (I < 0) or (I >= FLiveCount) or (FLive[I] <> AConn) then Exit;
  FLive[I] := FLive[FLiveCount - 1];
  FLive[FLiveCount - 1] := nil;
  if FLive[I] <> nil then
    FLive[I].FLiveIndex := I;
  Dec(FLiveCount);
  AConn.FLiveIndex := -1;
end;

procedure TWSIocpTransport.RemoteClosed(AConn: TWSIocpConn);
begin
  if AConn.FDead then Exit;
  // A connection draining a close (plaintext or TLS, see
  // BeginCloseDrain) has already been handed back to the transport —
  // the session dropped its reference and UserData is nil — so it is
  // reaped silently rather than announced a second time. The single
  // guard covers every caller: both completion paths, the deadline
  // sweep, and a receive that failed to arm.
  if AConn.FClosing then
  begin
    AConn.HardClose;
    Exit;
  end;
  AConn.FDead := True;
  // Out of the deadline sweep before any callback: a dead connection
  // has no clock left to run. The lwpt session is released when the
  // object is finalized (its destructor aborts) — the one funnel.
  AConn.SetTimed(False);
  AConn.CloseConnectionSocket;
  // Pin the object until OnClosed returns, including immediate arm
  // failures where there is no completed operation holding the pin.
  // Released in a finally: a raising OnClosed would otherwise strand
  // the pin, TryFinalize would never fire, and Shutdown's drain would
  // spin on FLiveCount forever.
  Inc(AConn.FOutstanding);
  try
    if Assigned(OnClosed) then OnClosed(AConn);
  finally
    Dec(AConn.FOutstanding);
    AConn.TryFinalize;
  end;
end;

procedure TWSIocpTransport.ArmAccept;
begin
  if IsStopped or FAcceptPending then Exit;
  if not WSIocpArmAccept(FListenSocket, FFamily, @FAcceptBuffer[0],
      @FAcceptOverlapped, FAcceptSocket) then
  begin
    // Out of a resource (WSAENOBUFS, WSAEMFILE, ...): leave the listener
    // unarmed for a beat rather than for good, and let Run try again.
    FAcceptBackoffUntil := WSMonotonicMs + QWord(AcceptBackoffMs);
    Exit;
  end;
  FAcceptBackoffUntil := 0;
  FAcceptPending := True;
end;

procedure TWSIocpTransport.HandleAcceptCompletion(ASucceeded: Boolean);
var
  AcceptedSocket: TSocket;
  Id: NativeUInt;
  Conn: TWSIocpConn;
  TlsFailed: Boolean;
  PeerAddr: string;
  PeerPort: Word;
begin
  FAcceptPending := False;
  AcceptedSocket := FAcceptSocket;
  FAcceptSocket := INVALID_SOCKET;
  // The re-arm lives in the outer finally: a raising OnAccept (or a
  // raise out of the pin's own finally) must not leave the listener
  // permanently unarmed — a host that catches the exception and
  // re-enters Run would otherwise serve nothing while the kernel
  // backlog keeps completing handshakes nobody reads.
  try
  if ASucceeded and not IsStopped then
  begin
    if WSIocpFinishAccept(AcceptedSocket, FListenSocket,
        PeerAddr, PeerPort) then
    begin
      Id := AllocateId;
      if Id = 0 then
      begin
        WinSock2.closesocket(AcceptedSocket);
        Exit;
      end;
      Conn := TWSIocpConn.Create;
      Conn.FLiveIndex := -1;
      Conn.FTransport := Self;
      Conn.FSocket := AcceptedSocket;
      Conn.PeerAddress := PeerAddr;
      Conn.PeerPort := PeerPort;
      if C_CreateIoCompletionPort(THandle(AcceptedSocket), FCompletionPort,
          PtrUInt(Pointer(Conn)), 0) <> 0 then
      begin
        Conn.Id := Id;
        TlsFailed := False;
        if FTlsContext <> nil then
          try
            Conn.FTls := TWSTlsServerSession.Create(FTlsContext, FTlsPolicy,
              Conn.TlsPlaintext, Conn.TlsCiphertext);
          except
            // A session lwpt refuses is this connection's problem, not
            // the listener's: drop it and keep accepting.
            TlsFailed := True;
          end;
        if TlsFailed then
        begin
          Conn.CloseConnectionSocket;
          Conn.Free;
        end
        else
        begin
          Track(Conn);
          // The handshake clock starts at accept and is enforced by
          // this transport, not by lwpt: a peer that connects and says
          // nothing is exactly the case no TLS engine can time out.
          if Conn.FTls <> nil then Conn.SetTimed(True);
          // OnAccept is allowed to close. Keep the object alive until
          // the callback returns, then either reclaim it or arm the
          // first recv. The tail runs in a finally: a raising OnAccept
          // must not strand the pin, or TryFinalize never fires and
          // Shutdown's drain spins forever.
          Inc(Conn.FOutstanding);
          try
            if Assigned(OnAccept) then OnAccept(Conn);
          finally
            Dec(Conn.FOutstanding);
            if Conn.FDead then
              Conn.TryFinalize
            else
              Conn.ArmReceive;
          end;
        end;
      end
      else
      begin
        Conn.CloseConnectionSocket;
        Conn.Free;
      end;
    end
    else
      WinSock2.closesocket(AcceptedSocket);
  end
  else if AcceptedSocket <> INVALID_SOCKET then
    WinSock2.closesocket(AcceptedSocket);
  finally
    if not IsStopped then ArmAccept;
  end;
end;

procedure TWSIocpTransport.HandleReceiveCompletion(AConn: TWSIocpConn;
  ABytes: DWORD; ASucceeded: Boolean);
begin
  // The completed WSARecv's pin is ours to release. In a finally: a
  // raising OnData (or OnClosed, underneath RemoteClosed) must not
  // strand it — TryFinalize would never fire and Shutdown's drain
  // would spin forever.
  try
    if not AConn.FDead then
    begin
      if (not ASucceeded) or (ABytes = 0) then
        // A connection draining a close is reaped silently here —
        // RemoteClosed owns that distinction.
        RemoteClosed(AConn)
      // The one TLS fork on the receive path: a plaintext listener
      // pays a single never-taken branch per completion.
      else if AConn.FTls <> nil then
        HandleReceivedTls(AConn, ABytes)
      // Draining a close: the session has let go, so the bytes are
      // dropped; the re-arm below stays so the EOF behind them reaps.
      else if (not AConn.FClosing) and Assigned(OnData) then
        OnData(AConn, AConn.FReceiveBuffer, ABytes);
    end;
  finally
    Dec(AConn.FOutstanding);
    if AConn.FDead then
      AConn.TryFinalize
    else if AConn.FTls <> nil then
    begin
      // Carrier bookkeeping FIRST: an arm that fails synchronously
      // reaps the connection through RemoteClosed, and nothing may
      // touch the object after that.
      AConn.EnsureSendReadyCarrier;
      AConn.ArmTlsReceive;
    end
    else
      AConn.ArmReceive;
  end;
end;

procedure TWSIocpTransport.HandleSendCompletion(AConn: TWSIocpConn;
  ABytes: DWORD; ASucceeded: Boolean);
begin
  if ASucceeded and (not AConn.FDead) then
  begin
    AConn.FSentAny := True; // this peer has earned a graceful FIN
    // A stream WSASend may complete short under memory pressure; the
    // caller was told the full accepted count, so the tail must go
    // out before anything else touches the send buffer.
    Inc(AConn.FSendOffset, ABytes);
    if AConn.FSendOffset < AConn.FSendPosted then
    begin
      if AConn.ResumeSend then
      begin
        {$ifdef DUETTO_TRANSPORT_TEST}
        if SplitDrainSend and AConn.ObserveDrain then
        begin
          SplitDrainSend := False;
          FDeferSendTail := True;
        end;
        {$endif}
        // This prefix can cross the low-water mark even if the tail
        // stalls. Its new operation owns the pin and the send buffer.
        if AConn.ObserveDrain and not AConn.FClosing and
          not AConn.FCloseRequested and Assigned(OnSendReady) then
          OnSendReady(AConn);
        Exit;
      end;
      ASucceeded := False; // same ownership as a failed completion
    end;
  end;
  AConn.FSendInFlight := False;
  AConn.ReleaseSendBuffer;
  // Only from here is the completed WSASend's pin ours to release —
  // the ResumeSend path above exits with it deliberately carried over
  // to the re-armed operation, so the guarded region starts below it.
  // Everything from here on can reach user code, and a raising
  // handler must not strand the pin: TryFinalize would never fire and
  // Shutdown's drain would spin forever.
  try
    if not AConn.FDead then
    begin
      if not ASucceeded then
        RemoteClosed(AConn)
      // The one TLS fork on the send path: a plaintext listener pays
      // a single never-taken branch per completion.
      else if AConn.FTls <> nil then
        HandleSendCompletionTls(AConn)
      else if AConn.FCloseRequested then
        // The deferred close's final bytes just went out; FIN, don't
        // reset (see BeginGracefulClose). The armed receive drains to
        // the peer's EOF, whose completion tears the connection down;
        // the drain deadline SubmitClose started keeps running.
        AConn.BeginGracefulClose
      else if Assigned(OnSendReady) then
        OnSendReady(AConn);
    end
    else if AConn.FCloseRequested then
      AConn.HardClose;
  finally
    Dec(AConn.FOutstanding);
    if AConn.FDead then AConn.TryFinalize;
  end;
end;

// The TLS twin of the OnData delivery. Same completed WSARecv, same
// buffer; the difference is that bytes go to the TLS session instead of
// straight to OnData (plaintext surfaces through TlsPlaintext), and
// that the completion's tail may decline to re-arm while lwpt reports
// encrypted-input backpressure.
procedure TWSIocpTransport.HandleReceivedTls(AConn: TWSIocpConn;
  ABytes: DWORD);
begin
  // Draining close_notify: no session callbacks are left to make, and
  // nothing the peer says now can matter. Its bytes are dropped and the
  // receive is re-armed only so the EOF behind them still reaps us.
  if AConn.FClosing then Exit;
  if AConn.TlsIngest(AConn.FReceiveBuffer, NativeInt(ABytes)) =
    wtiFailed then
  begin
    // A plaintext delivery may have dropped this connection first; that
    // free waited for the pump to unwind, which it just did.
    if AConn.FFreeDeferred then
      AConn.RunDeferredClose
    else
      RemoteClosed(AConn);
    Exit;
  end;
  if AConn.FFreeDeferred then AConn.RunDeferredClose;
end;

// A TLS connection's send completion is ciphertext leaving the wire, so
// it drives the engine before it touches the session layer: the pump
// flushes whatever lwpt still has queued (starting the next WSASend),
// resumes a write lwpt could not finish, drives a pending handshake and
// decrypts what the input buffer holds — which is also what frees
// encrypted-input space and lets a suppressed receive re-arm.
procedure TWSIocpTransport.HandleSendCompletionTls(AConn: TWSIocpConn);
begin
  if AConn.FClosing then
  begin
    if AConn.FCloseRequested then
    begin
      // SubmitClose landed while a send was in flight and started the
      // drain clock immediately (#99). Now that send has drained; start
      // close_notify if the TLS session is active, else finish closing.
      AConn.FCloseRequested := False;
      if AConn.FTls.HandshakeDone and (not AConn.FTls.Dead) then
        AConn.BeginTlsClose
      else if AConn.FTls.Dead then
        AConn.HardClose
      else
        AConn.BeginGracefulClose;
    end
    else
      AConn.StepTlsClose;
    Exit;
  end;
  if AConn.TlsIngest(nil, 0) = wtiFailed then
  begin
    if AConn.FFreeDeferred then
      AConn.RunDeferredClose
    else
      RemoteClosed(AConn);
    Exit;
  end;
  if AConn.FFreeDeferred then
  begin
    AConn.RunDeferredClose;
    Exit;
  end;
  if AConn.FDead then Exit;
  if AConn.FCloseRequested then
  begin
    // A SubmitClose that landed while this send was in flight. Its
    // final bytes are out; an activated session still owes close_notify
    // before the FIN, anything else is the plaintext path.
    if AConn.FTls.HandshakeDone and (not AConn.FTls.Dead) then
      AConn.BeginTlsClose
    else
    begin
      AConn.FCloseRequested := False;
      AConn.BeginGracefulClose;
    end;
    Exit;
  end;
  // Hand the session layer the re-offer it is owed. Skipped only while
  // the engine still owes the WIRE and the caller is owed nothing — a
  // further completion is already on its way in that case. The two are
  // tracked apart because they clear at different moments: lwpt's queue
  // can empty in the very round that leaves the caller holding output,
  // and a completion that skipped the callback there would strand the
  // connection with nothing left to restart it (the epoll reactor hit
  // exactly this, as a wedged 512 KiB echo).
  if AConn.FSendReadyOwed or AConn.ObserveDrain or
     (not AConn.FTls.NeedsWritable) then
  begin
    // Pay the debt before the callback, so a send inside it that goes
    // short can record a fresh one.
    AConn.FSendReadyOwed := False;
    // The callback runs outside any pump, so a drop inside it takes the
    // immediate path — and the completion's own pin keeps the object
    // alive until the finally, so testing FDead here is enough.
    if Assigned(OnSendReady) then OnSendReady(AConn);
    if AConn.FDead or AConn.FClosing then Exit;
  end;
  // Before ResumeTlsReceive, which can reap the connection on an arm
  // failure. A re-offer inside the callback above may have gone short
  // against a state with nothing on the wire; that debt needs a carrier
  // just as much as the first one did.
  AConn.EnsureSendReadyCarrier;
  AConn.ResumeTlsReceive;
end;

// Put the OnSendReady carrier in the port (see EnsureSendReadyCarrier).
// The Id rides the overlapped slot rather than a pointer to the
// connection: the packet can outlive the object it names, and the
// dispatch resolves it by lookup instead of dereference. The listener
// never reuses an ID, including after the connection has closed.
function TWSIocpTransport.PostSendReady(AConn: TWSIocpConn): Boolean;
begin
  Result := WSIocpPostRetry(FCompletionPort, SendReadyCompletionKey,
    POverlapped(Pointer(AConn.Id)));
end;

// Deliver a self-posted carrier. Drain-style and id-validated, like the
// post path: the connection may have died and been freed between the
// post and this dequeue, and one that is dead, finalizing or draining
// a close has nothing left to be paid.
procedure TWSIocpTransport.DeliverSendReady(AConnId: NativeUInt);
var
  Conn: TWSIocpConn;
begin
  Conn := TWSIocpConn(FById.Find(AConnId));
  if (Conn = nil) or Conn.FDead or Conn.FClosing or (Conn.FTls = nil) then
    Exit;
  // Deliberately does NOT clear FSendReadyPosted: the token stays set
  // until a real completion arrives, which is what stops a session that
  // cannot make progress from re-posting a carrier per round.
  //
  // Pin across the callback like every other path that can reach user
  // code, and release it in a finally — a raising handler would
  // otherwise strand the pin and hang Shutdown's drain forever.
  Inc(Conn.FOutstanding);
  try
    // Exactly what a send completion does: pump the engine, then pay
    // the debt and re-arm intake.
    HandleSendCompletionTls(Conn);
  finally
    Dec(Conn.FOutstanding);
    if Conn.FDead then Conn.TryFinalize;
  end;
end;

// Reactor-owned deadlines. Two kinds:
//   - TLS handshake pending: a peer that connected and then went quiet
//     (or trickles just enough to look alive) is aborted;
//   - graceful close draining, plaintext or TLS: a peer that stopped
//     reading (behind a deferred send or a close_notify that does not
//     fit) or never answers the FIN must not pin the socket forever.
//
// The skip precondition is deliberately the same one the epoll sweep
// uses — "not carrying a clock, or already reaped" — even though the
// two transports spell "already reaped" differently: this transport has
// a pending-finalize state (FDead with pins still outstanding) and must
// test it, while epoll untracks synchronously and has nothing to test.
// The reap condition matches too: a session that is dead can never
// activate, so it leaves on the same pass a timed-out one does.
procedure TWSIocpTransport.SweepDeadlines(ANowTick: QWord);
var
  I: Integer;
  Conn: TWSIocpConn;
begin
  I := 0;
  while I < FLiveCount do
  begin
    Conn := FLive[I];
    if (Conn = nil) or (not Conn.FTimed) or Conn.FDead then
    begin
      Inc(I);
      Continue;
    end;
    // A draining close is tested first: it is the only deadline a
    // plaintext connection carries, and it has no session to consult.
    if Conn.FClosing then
    begin
      if ANowTick >= Conn.FDeadline then Conn.ExpireCloseDrain;
    end
    else if (Conn.FTls <> nil) and
      (Conn.FTls.Dead or Conn.FTls.DeadlineExpired) then
      RemoteClosed(Conn);
    // Untrack swaps the last entry into this slot, so an index that
    // still holds the same object is the only one safe to advance past.
    //
    // Known imprecision, deliberately not fixed: a reap here can reach a
    // user handler (OnClosed) that closes a DIFFERENT, still-unvisited
    // connection. Untrack then swaps the tail entry into that connection's
    // slot; if the slot sits BELOW I it is an unvisited entry landing in
    // an already-swept position, so it is missed for this pass. That costs
    // it at most one sweep interval (DeadlinePollMs, 100 ms) before the
    // next scan catches it — a bounded delay on a deadline that is seconds
    // long, not a leak. A precise fix would need a visited set or a second
    // pass, neither worth the cost against a 100 ms slip.
    if (I < FLiveCount) and (FLive[I] = Conn) then Inc(I);
  end;
end;

// The sweep is O(live connections), so running it after every single
// completion is O(N) per completion — and under handshake churn
// FTimedCount is permanently positive, so "only while a deadline
// exists" is no bound at all. Gate it on the clock instead: the
// deadline resolution is DeadlinePollMs either way (that is already
// the GetQueuedCompletionStatus bound a live deadline imposes), so
// amortizing to one scan per poll interval costs nothing and removes
// the per-completion cost.
procedure TWSIocpTransport.MaybeSweepDeadlines;
var
  NowTick: QWord;
begin
  if FTimedCount <= 0 then Exit;
  NowTick := WSMonotonicMs;
  if NowTick < FNextSweepTick then Exit;
  FNextSweepTick := NowTick + QWord(DeadlinePollMs);
  SweepDeadlines(NowTick);
end;

procedure TWSIocpTransport.DispatchEntry(ACompletionKey: PtrUInt;
  AOverlapped: POverlapped; ABytes: DWORD; ASucceeded: Boolean);
var
  Conn: TWSIocpConn;
begin
  // Post wakes carry a nil overlapped, so this check precedes the nil
  // guard. Defer post delivery to SweepPosts after the completion batch
  // (mirroring epoll's HadWake) so inbound completions in the same batch
  // run first and PollInbound's non-blocking drains never deliver posts
  // out of order (#101).
  if ACompletionKey = PostCompletionKey then
  begin
    FHadPostWake := True;
    Exit;
  end;
  // Same shape, and for the same reason it precedes the nil guard: the
  // carrier's "overlapped" is an Id, not a pointer, and may be any
  // value the connection counter produced.
  if ACompletionKey = SendReadyCompletionKey then
  begin
    DeliverSendReady(NativeUInt(PtrUInt(AOverlapped)));
    Exit;
  end;
  // Stop's wake is a WakeCompletionKey with a nil overlapped and is
  // consumed right here, together with a timeout's empty return —
  // there is nothing to dispatch either way, and Run re-tests IsStopped.
  if AOverlapped = nil then Exit;
  if ACompletionKey = ListenerCompletionKey then
  begin
    if AOverlapped = @FAcceptOverlapped then
      HandleAcceptCompletion(ASucceeded);
    Exit;
  end;
  Conn := TWSIocpConn(Pointer(ACompletionKey));
  // A real I/O completion is the only thing that clears the carrier
  // token: it is the round in which something outside this process
  // could have changed, so a debt still unpaid after it deserves a
  // fresh carrier. Clearing it in the carrier's own delivery instead
  // would let a permanently stuck session re-post forever.
  Conn.FSendReadyPosted := False;
  if AOverlapped = @Conn.FReceiveOverlapped then
    HandleReceiveCompletion(Conn, ABytes, ASucceeded)
  else if AOverlapped = @Conn.FSendOverlapped then
    HandleSendCompletion(Conn, ABytes, ASucceeded);
end;

function TWSIocpTransport.WaitAndDispatch(ATimeout: DWORD): Boolean;
var
  Entries: TWSIocpEntryArray;
  PortHandle: THandle;
  Removed: ULONG;
  I: Integer;
  CompletionKey: PtrUInt;
  Overlapped: POverlapped;
  SingleSucceeded, UsedBatch, Broken, Succeeded: Boolean;
begin
  PortHandle := FCompletionPort;
  {$ifdef DUETTO_TRANSPORT_TEST}
  if FailWaitNumber > 0 then
  begin
    Dec(FailWaitNumber);
    if FailWaitNumber = 0 then PortHandle := 0;
  end;
  {$endif}
  Removed := WSIocpDequeueBatch(PortHandle, ATimeout, Entries,
    SingleSucceeded, UsedBatch, Broken, not FPortBroken);
  if Broken then
  begin
    FPortBroken := True;
    InterLockedExchange(FStopping, 1);
    Exit(False);
  end;
  Result := True;
  FInWaitAndDispatch := True;
  try
    for I := 0 to Integer(Removed) - 1 do
    begin
      CompletionKey := Entries[I].lpCompletionKey;
      Overlapped := Entries[I].lpOverlapped;
      Succeeded := WSIocpEntrySucceeded(UsedBatch, SingleSucceeded,
        CompletionKey, PostCompletionKey, SendReadyCompletionKey, Overlapped);
      DispatchEntry(CompletionKey, Overlapped,
        Entries[I].dwNumberOfBytesTransferred, Succeeded);
    end;
  finally
    FInWaitAndDispatch := False;
  end;
end;

// Non-blocking drain of already-queued IOCP completions (#101): called
// inside SweepPosts before DeliverPosts (and as a backstop from
// PollInbound) so a timely pong whose WSARecv completed while another
// handler held Run is credited before CheckClock runs. Bounded to one
// non-blocking batch so a busy echo storm cannot starve posted work.
// Because DispatchEntry only flags PostCompletionKey into FHadPostWake
// without delivering posts, this cannot reorder posts.
procedure TWSIocpTransport.DrainReadyCompletions;
begin
  if FInWaitAndDispatch or IsStopped then Exit;
  {$ifdef DUETTO_TRANSPORT_TEST}
  // Leave the real rearmed tail in the port until the next wait. This
  // models a stalled remainder even on a fast loopback connection.
  if FDeferSendTail then
  begin
    FDeferSendTail := False;
    Exit;
  end;
  {$endif}
  WaitAndDispatch(0);
end;

// Completion-thread only (or Shutdown, with Run returned): serialized
// with every other completion by construction. ADropped skips the conn
// lookup so shutdown reclaims envelopes without touching connections.
procedure TWSIocpTransport.DeliverPosts(AChain: PWSPostNode;
  ADropped: Boolean);
var
  Node, Next: PWSPostNode;
  Conn: TWSIocpConn;
begin
  Node := AChain;
  try
    while Node <> nil do
    begin
      Conn := nil;
      if not ADropped and not FPortBroken then
      begin
        Conn := TWSIocpConn(FById.Find(Node^.ConnId));
        if (Conn <> nil) and (Conn.FDead or Conn.FClosing) then Conn := nil;
      end;
      Next := Node^.Next;
      try
        if Conn <> nil then
        begin
          // The posted proc may close the connection; pin the object
          // across the callback like the accept path does. The pin is
          // released even if the proc raises — a leaked pin would keep
          // FOutstanding above zero and hang Shutdown's drain forever.
          Inc(Conn.FOutstanding);
          try
            if Assigned(OnPost) then OnPost(Conn, Node^.Data);
          finally
            Dec(Conn.FOutstanding);
            if Conn.FDead then Conn.TryFinalize;
          end;
        end
        else if Assigned(OnPost) then
          OnPost(nil, Node^.Data);
      finally
        Dispose(Node);
        Node := Next;
      end;
    end;
  finally
    // An OnPost that raises unwinds Run like any other callback (WS.Server
    // contains its handlers' exceptions, so this is defensive), but the
    // rest of the chain must not leak: hand each envelope back
    // as dropped (nil conn frees it in the session) and reclaim nodes.
    while Node <> nil do
    begin
      Next := Node^.Next;
      if Assigned(OnPost) then OnPost(nil, Node^.Data);
      Dispose(Node);
      Node := Next;
    end;
  end;
end;

procedure TWSIocpTransport.SubmitPost(AConnId: NativeUInt; AData: Pointer);
var
  WasEmpty: Boolean;
begin
  if not FPosts.Push(AConnId, AData, WasEmpty) then
  begin
    // Stopped: dropped on the calling thread.
    if Assigned(OnPost) then OnPost(nil, AData);
    Exit;
  end;
  // Wake the completion-port thread on the empty -> non-empty edge, or
  // retry if a previous wake failed both PostQueuedCompletionStatus tries.
  WSIocpWakeIfNeeded(FCompletionPort, PostCompletionKey, WasEmpty,
    FWakeRetryNeeded);
end;

procedure TWSIocpTransport.Open;
begin
  if FOpen then Exit;
  FOpen := True;
  ArmAccept;
end;

// Wake-independent backstop, once per completion round: a post whose
// PostQueuedCompletionStatus wake was lost would otherwise sit in the
// queue until Shutdown. The dirty HasPending read costs one predictable
// branch per dispatched completion, never one per connection.
// Not absolute: an idle Run(-1) thread parked in GetQueuedCompletionStatus
// produces no completion round, so a post whose PQCS wake failed twice
// waits for traffic or Shutdown. The sweep covers the realistic case —
// wake lost or post landing behind a drain on a live server.
procedure TWSIocpTransport.SweepPosts;
begin
  FHadPostWake := False;
  if not FPosts.HasPending then Exit;
  DrainReadyCompletions;
  DeliverPosts(FPosts.Drain, FPortBroken);
end;

// A parked GetQueuedCompletionStatus cannot notice a deadline pass.
// While any connection carries one, bound the park — this only ever
// SHORTENS the wait, so the Run(>= 0) contract still holds, and while
// nothing is handshaking or draining a close FTimedCount is zero and
// the wait is untouched. If a pre-post drain or PollInbound dequeued a
// post wake, return 0 so the next Run tick delivers it without parking.
function TWSIocpTransport.DeadlineBoundedWait(ATimeout: DWORD): DWORD;
begin
  Result := WSIocpBoundWait(ATimeout, FHadPostWake, FAcceptBackoffUntil <> 0,
    FTimedCount, DWORD(AcceptBackoffMs), DWORD(DeadlinePollMs));
end;

// A backed-off listener is re-armed from the completion thread once
// its tick has passed; ArmAccept itself decides whether it can.
procedure TWSIocpTransport.MaybeRearmAccept;
begin
  if (FAcceptBackoffUntil = 0) or IsStopped or FAcceptPending then Exit;
  if WSMonotonicMs < FAcceptBackoffUntil then Exit;
  ArmAccept;
end;

procedure TWSIocpTransport.Run(ATimeoutMs: Integer);
var
  Timeout: DWORD;
begin
  if ATimeoutMs < 0 then Timeout := InfiniteWait else Timeout := DWORD(ATimeoutMs);
  while RunAllowed do
  begin
    WaitAndDispatch(DeadlineBoundedWait(Timeout));
    if FPortBroken then Break;
    MaybeRearmAccept;
    SweepPosts;
    if FPortBroken then Break;
    MaybeSweepDeadlines;
    if ATimeoutMs >= 0 then Break;
  end;
  // This includes failure in the non-blocking pre-post drain and
  // PollInbound. The current dispatch has released all of its pins.
  if FPortBroken then
    raise EWSTransport.Create('IOCP completion port failed');
  if IsStopped then CheckIdLimit;
end;

procedure TWSIocpTransport.Stop;
begin
  InterLockedExchange(FStopping, 1);
  WSIocpPostRetry(FCompletionPort, WakeCompletionKey, nil);
end;

procedure TWSIocpTransport.ReloadTls(const APkcs12Path, APassphrase: string);
begin
  if FShutdownDone then
    raise EWSTlsServer.Create('ReloadTls called after Shutdown');
  WSTlsReloadServerContext(FTlsContext, APkcs12Path, APassphrase);
end;

procedure TWSIocpTransport.Shutdown;
var
  Conn: TWSIocpConn;
  I: Integer;
  SingleWait: Boolean;
begin
  if FShutdownDone then Exit;
  FShutdownDone := True;
  InterLockedExchange(FStopping, 1);

  // Stop the post queue first: pending posts are delivered once as
  // dropped (AConn = nil) so the session reclaims their envelopes, and
  // any SubmitPost racing us is refused at Push and dropped by its own
  // caller thread. Stale post wakes still sitting in the port dequeue
  // into an empty drain (harmless) or are discarded when Destroy closes
  // the port.
  DeliverPosts(FPosts.Stop, True);

  if FListenSocket <> INVALID_SOCKET then
  begin
    WinSock2.closesocket(FListenSocket);
    FListenSocket := INVALID_SOCKET;
  end;
  if FAcceptSocket <> INVALID_SOCKET then
  begin
    WinSock2.closesocket(FAcceptSocket);
    FAcceptSocket := INVALID_SOCKET;
  end;

  // HardClose, never SubmitClose: a TLS connection's SubmitClose may
  // defer for a close_notify drain, and Shutdown's contract is that no
  // completion can EVER fire again once it returns. A quiescing
  // listener aborts its TLS sessions (the abort rides the object's
  // destructor, the single teardown funnel). A connection suppressed by
  // encrypted-input backpressure carries no outstanding operation at
  // all, so HardClose reclaims it here and now instead of leaving the
  // drain below waiting for a completion that could never arrive.
  I := 0;
  while I < FLiveCount do
  begin
    Conn := FLive[I];
    Conn.HardClose; // abort in-flight I/O; the drain below reaps
    if (I < FLiveCount) and (FLive[I] = Conn) then Inc(I);
  end;

  // A failed dequeue ends Run, but doesn't cancel or unpin the reads,
  // writes and accept above. Drain their completions on the owned port
  // with the single-entry API after a failure. If even that wait fails,
  // never spin or recycle a slab that may still belong to the OS.
  while FAcceptPending or (FLiveCount > 0) do
  begin
    SingleWait := FPortBroken;
    if not WaitAndDispatch(InfiniteWait) and SingleWait then Break;
  end;
  // The port handle is deliberately NOT closed here. SubmitPost reads
  // FCompletionPort without synchronization, and closing it in a
  // quiesce that any thread may call would put a straggler
  // PostQueuedCompletionStatus on a freed (or recycled) handle. Destroy
  // closes it instead — by then the caller has, by contract, stopped
  // using the transport altogether.
end;

{$endif}

end.
