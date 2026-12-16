unit WS.Transport;

// The completion-shaped transport contract (ADR-0001, ADR-0003). A
// transport owns listening, connection lifecycle, and byte movement for
// one platform; the session layer (WS.Server) owns handshakes, protocol
// wiring, and flush policy. Nothing in a transport may know an RFC 6455
// rule.
//
// Execution context (ADR-0003): every completion fires on the
// transport's execution context — the Run thread for the epoll
// transport, per-connection serial dispatch queues for the
// Network.framework transport. Per-connection completions are always
// serialized; completions for DIFFERENT connections may run
// concurrently. Connection methods (SubmitSend, SubmitClose) are
// callable only from that connection's callback context. The two
// cross-thread entry points are Stop and SubmitPost — the latter is
// the scheduling hook that hands work to a connection's context from
// any thread.
//
// Buffer rules: the pointer handed to OnData is transport-owned and
// valid only for the duration of the callback. SubmitSend accepts up to
// ALen bytes immediately and returns the count taken (-1 = connection
// is dead; caller must SubmitClose); when it returns short, the
// transport fires OnSendReady once it can take more — the caller then
// re-offers its current pending output. OnSendReady may also fire after
// a send that took everything. While ObserveDrain is set it must also
// report progress on bytes still held after a full submission.
//
// Accept and receive are transport-armed rather than submitted — a
// narrower surface than ADR-0001 sketches, completion-shaped all the
// same; a completion-port transport hosts it by arming its own receives
// internally.
//
// Ownership: transport connection objects are created by the transport
// (surfaced via OnAccept) and freed by the transport. After SubmitClose
// (caller-initiated teardown) the caller must drop every reference and
// receives no further completions; the actual free may be deferred
// internally (the Network.framework transport frees on the cancelled
// state, the last event on the connection's queue). After OnClosed
// returns (remote close / transport error) the same applies. Neither
// the connection object nor the OnData buffer may be touched afterwards.

{$I WS.Shared.inc}

interface

uses
  SysUtils;

type
  // Raised by TWSTransport.Run on a fatal transport/reactor failure
  // (persistent epoll_wait error, Network.framework listener FAILED after
  // READY, or broken IOCP completion port) so callers never mistake a
  // broken transport for a normal Stop.
  EWSTransport = class(Exception);

  {$ifdef DUETTO_TRANSPORT_TEST}
  TWSTransportBarrier = procedure of object;
  {$endif}

  TWSTransportConn = class
  private
    FId: NativeUInt;
    FObserveDrain: Boolean;
    FPeerAddress: string;
    FPeerPort: Word;
  public
    // The session layer's per-connection object; opaque to the transport.
    UserData: Pointer;

    // Accept up to ALen bytes for delivery now; returns bytes taken, or
    // -1 when the connection is dead. Short return arms OnSendReady.
    function SubmitSend(P: PByte; ALen: NativeInt): NativeInt; virtual; abstract;

    // Gather send (ADR-0004): SubmitSend's contract over AFirst then
    // ASecond, in one write where the transport can. A transport opts in
    // with SupportsGather only where it keeps neither pointer past the
    // call; epoll does (sendmsg), the completion transports have not yet
    // (they copy on submit, and could gather into that one copy). The
    // default below is a contract fallback nothing calls while
    // SupportsGather is False: two SubmitSends, never offering the
    // second buffer after a short first.
    function SupportsGather: Boolean; virtual;
    function SubmitSendV(AFirst: PByte; AFirstLen: NativeInt; ASecond: PByte;
      ASecondLen: NativeInt): NativeInt; virtual;

    // Bytes currently held in flight inside the transport (not yet
    // handed off to the kernel or completed). Default 0 (readiness
    // transports pass bytes synchronously); completion transports
    // override this so TWSConnection.PendingOutput reflects true
    // outbound backpressure.
    function PendingBytes: NativeInt; virtual;
    // Owned by the connection's callback context. Only producers
    // waiting for a low-water mark need completion notifications.
    property ObserveDrain: Boolean read FObserveDrain write FObserveDrain;

    // Non-blocking drain of inbound bytes/completions already waiting at
    // the OS boundary (#101). Called on the connection's execution context
    // right before an idle-timeout verdict so a pong that arrived while
    // another handler held a shared reactor thread is credited before
    // closing a live peer. On epoll this polls this connection's socket;
    // on IOCP it drains already-completed port I/O without delivering
    // posts out of order. May fire OnData or OnClosed synchronously;
    // default is a no-op (per-connection queue transports serialize
    // receives and posts on the same queue).
    procedure PollInbound; virtual;

    // Teardown. The caller must drop every reference before calling and
    // receives no further completions; OnClosed does not fire. The
    // transport frees this object (possibly deferred — see the
    // ownership rules above).
    procedure SubmitClose; virtual; abstract;

    // Transport-neutral monotonic connection identifier.
    property Id: NativeUInt read FId write FId;
    // Peer IP literal (IPv4 dotted-quad or compressed IPv6, without brackets)
    // and port captured at accept. Pure transport data; no DNS resolution.
    property PeerAddress: string read FPeerAddress write FPeerAddress;
    property PeerPort: Word read FPeerPort write FPeerPort;
  end;

  TWSTransportAcceptEvent = procedure(AConn: TWSTransportConn) of object;
  TWSTransportDataEvent = procedure(AConn: TWSTransportConn; P: PByte;
    ALen: NativeInt) of object;
  TWSTransportReadyEvent = procedure(AConn: TWSTransportConn) of object;
  TWSTransportClosedEvent = procedure(AConn: TWSTransportConn) of object;
  // SubmitPost delivery. AConn <> nil: the target connection, on its
  // execution context. AConn = nil: the post was dropped (connection
  // gone or transport stopping) and fires on whichever context noticed,
  // which is any one of:
  //   - the POSTING thread — SubmitPost itself found the connection
  //     gone, or found the queue already stopped;
  //   - the RUN / completion thread — the drop was noticed while
  //     delivering a queued batch;
  //   - the SHUTDOWN thread — Shutdown reclaimed what was still
  //     pending;
  //   - (Network.framework only) the target CONNECTION'S dispatch
  //     queue — the post was dispatched, then the connection went away
  //     before the block ran.
  // A dropped delivery may therefore only reclaim AData; nothing in the
  // handler may assume a particular thread.
  //
  // OnPost is consequently NOT serialized against itself: an inline
  // drop on a posting thread can run concurrently with a delivery on
  // the Run thread, and an inline drop can overtake an earlier post
  // from the SAME caller that is still queued. Per-caller FIFO is a
  // guarantee of the delivered path only (AConn <> nil, on that
  // connection's execution context); drops carry no ordering at all.
  TWSTransportPostEvent = procedure(AConn: TWSTransportConn;
    AData: Pointer) of object;

  // Server-side TLS configuration. Identity arrives as a PKCS#12 file —
  // the one file-based input Apple's Security framework imports cleanly,
  // and the shape lwpt's TransportSecurity server context takes too.
  //
  // Two families of backend consume this record:
  //
  //   - Network.framework (macOS) terminates TLS inside the platform
  //     stack. It reads Enabled/Pkcs12Path/Pkcs12Passphrase, and
  //     HandshakeDeadlineMs solely as its close-drain budget (below);
  //     it IGNORES the rest: the flow-control watermarks and the
  //     inbound budget are properties of the OpenSSL memory-BIO
  //     pipeline that only the fd-owning transports drive, and
  //     nw_connection does its own buffering and its own handshake
  //     timeout.
  //   - epoll (Linux) and IOCP (Windows) terminate TLS themselves over
  //     lwpt's TransportSecurity server API (WS.Transport.TlsServer).
  //     Every field here applies; IOCP also reads HandshakeDeadlineMs
  //     with Enabled = False, as its plaintext close-drain budget.
  //
  // All the tuning fields take 0 to mean "the default" so
  // WSTransportNoTls — and any zero-initialized record — is a valid
  // configuration.
  TWSTransportTls = record
    Enabled: Boolean;
    Pkcs12Path: string;
    Pkcs12Passphrase: string;

    // Encrypted-input high watermark, in bytes: how much ciphertext one
    // connection may hold undigested before the transport stops reading
    // its socket. 0 = lwpt's default (64 KiB). Must sit within lwpt's
    // TLS_SERVER_MIN/MAX_INPUT_CAPACITY (17 KiB … 256 KiB) — the floor
    // is one maximum-size TLS record, so a connection can always make
    // progress. OpenSSL backends only.
    //
    // It is also the PER-ROUND SOCKET READ BOUND on a TLS connection.
    // lwpt accepts at most this much per feed and the transport carries
    // the remainder in a per-connection buffer, so reading a whole
    // transport-sized buffer (256 KiB on epoll, 64 KiB on IOCP) would
    // let a flooding peer pin [read size − watermark] bytes per
    // connection on top of the bound configured here — and pin a
    // different amount on each backend. Clamping the read to the
    // watermark makes this one number the whole per-connection inbound
    // bound, identically on both.
    InputHighWater: Integer;

    // Encrypted-input low watermark, in bytes: intake resumes only once
    // buffered ciphertext has fallen back to this. The hysteresis that
    // keeps a busy connection from toggling EPOLLIN on every record.
    // 0 = half the resolved high watermark. Must be below it.
    // OpenSSL backends only.
    InputLowWater: Integer;

    // Encrypted-output capacity, in bytes: the ceiling on ciphertext
    // produced but not yet handed to the socket. Bounds how much
    // plaintext one SubmitSend can absorb (the rest is re-offered
    // through OnSendReady). 0 = lwpt's default (64 KiB); range is
    // TLS_SERVER_MIN/MAX_OUTPUT_CAPACITY (17 KiB … 256 KiB).
    // Independent of the input capacities. OpenSSL backends only.
    OutputCapacity: Integer;

    // Reactor-owned monotonic budget, in milliseconds, from accept until
    // the TLS handshake completes. A connection that has not finished by
    // then is aborted. 0 = WSTlsDefaultHandshakeDeadlineMs (10 s).
    // The slow-loris guard on the clock axis. OpenSSL backends only.
    //
    // The graceful-close drain REUSES this budget as its own deadline:
    // pushing close_notify out and waiting for the peer's FIN is the
    // same "a peer that went quiet must not pin an fd forever" problem
    // on the same time scale, and a second knob for it would be a
    // configuration surface with no distinct decision behind it. The
    // Network.framework transport reads it for exactly that drain —
    // how long a close may wait behind a send the peer is not taking
    // — and for nothing else; it applies there with Enabled = False
    // too, since plaintext closes defer behind sends the same way. So
    // does IOCP's: a plaintext close there also waits behind its final
    // send and then for the peer's FIN, and this budget bounds both.
    // (A plaintext epoll close is immediate and has no drain to bound.)
    HandshakeDeadlineMs: Integer;

    // Total ciphertext, in bytes, one connection may push at the server
    // BEFORE its handshake completes; exceeding it aborts the
    // connection. 0 = the LARGER of WSTlsDefaultInboundHandshakeBudget
    // (64 KiB — an order of magnitude above any real
    // ClientHello/certificate flight) and the resolved InputHighWater,
    // so a listener that widened its encrypted-input buffer never has a
    // handshake rejected at a volume that buffer was sized to hold. Must
    // resolve to at least InputHighWater; a smaller explicit value is a
    // configuration error. The slow-loris guard on the volume axis: it
    // stops a peer from
    // trickling well-formed-looking records forever, which the deadline
    // alone would only catch after the full timeout, and stops a
    // garbage flood from being re-offered indefinitely.
    // OpenSSL backends only.
    InboundHandshakeBudget: Integer;
  end;

  // A parsed listener bind address (see WSParseBindAddress). wbfAny is
  // the empty string — every interface, exactly as before the option
  // existed. The other two carry the literal's bytes in network order:
  // 4 significant for wbfInet4, 16 for wbfInet6.
  TWSBindFamily = (wbfAny, wbfInet4, wbfInet6);
  TWSBindAddress = record
    Family: TWSBindFamily;
    Text: string;                 // the literal as given ('' for wbfAny)
    Bytes: array[0..15] of Byte;
  end;

  TWSTransport = class
    {$ifdef DUETTO_TRANSPORT_TEST}
  public
    AfterRunCheck, BeforePublish, UnpublishedClock: TWSTransportBarrier;
    FailWaitNumber: Integer;
    FailShortSend, SplitDrainSend: Boolean;
    {$endif}
  private
    FPort: Word;
    FLastId: NativeUInt;
    FIdsExhausted: LongInt;
    FOnAccept: TWSTransportAcceptEvent;
    FOnData: TWSTransportDataEvent;
    FOnSendReady: TWSTransportReadyEvent;
    FOnClosed: TWSTransportClosedEvent;
    FOnPost: TWSTransportPostEvent;
  protected
    FStopping: LongInt; // sticky, written from any thread
    function RunAllowed: Boolean; inline;
    function AllocateId: NativeUInt;
    procedure CheckIdLimit;
    procedure SetPort(AValue: Word);
  public
    {$ifdef DUETTO_TRANSPORT_TEST}
    // Per-listener controls compiled only into the live-socket battery.
    property LastIdForTest: NativeUInt read FLastId write FLastId;
    {$endif}
    // Blocks until Stop; with ATimeoutMs >= 0 returns after at most that
    // long (the epoll transport additionally completes at most one
    // readiness round per call; queue-driven transports do their work on
    // their own queues and simply wait here). Raises EWSTransport on a
    // fatal reactor or listener failure (sticky across subsequent calls).
    //
    // "At most" is literal, and server TLS makes it observable: while
    // any connection carries a TLS deadline (a handshake pending, a
    // close_notify draining) the fd-owning transports bound their park
    // so the deadline can be swept. A bounded Run(N) may therefore
    // return EARLY — never later — and a host that treats the call as a
    // fixed-length tick must re-check its own clock rather than count
    // Run returns.
    procedure Run(ATimeoutMs: Integer = -1); virtual; abstract;

    // Thread-safe. Unblocks Run and stops accepting new connections.
    // Connection teardown belongs to Shutdown/destruction.
    procedure Stop; virtual; abstract;

    // True once Stop has been called or a fatal transport error stopped
    // the listener. Allows bounded Run(N) loops to exit cleanly instead of
    // spinning after Stop.
    function IsStopped: Boolean; virtual;

    // Constructors bind and resolve Port but deliver no completions;
    // connections arriving before Open are not served (Network.framework
    // cancels them; epoll and IOCP leave them in the kernel backlog).
    // Wire the events, then Open — closes the window where an accept
    // could fire with no session attached. TWSServer calls Open from
    // Start (or Run), never from its constructor, so the host's own
    // handlers are in place too (ADR-0006). Open must be idempotent.
    procedure Open; virtual;

    // Accept and post publication can happen on different queues.
    // The clock thread leaves a due check eligible until publication.
    // This is a snapshot. A connection can still close before SubmitPost.
    function PostTargetReady(AConnId: NativeUInt): Boolean; virtual;

    // Thread-safe scheduling hook: deliver OnPost exactly once per
    // call — with the live connection whose Id is AConnId, on that
    // connection's execution context, serialized with its completions
    // and in per-caller FIFO order (delivered posts only — a dropped
    // one carries no ordering); or with AConn = nil when the connection
    // is already gone or the transport is stopping (see
    // TWSTransportPostEvent for the dropped-delivery contexts). AData is
    // opaque to the transport and is always handed back through OnPost,
    // so the caller can reclaim it — with OnPost unassigned the
    // envelope is silently dropped, so wire OnPost before the first
    // SubmitPost (the session does, before Open). Pure scheduling: no
    // bytes, no protocol.
    procedure SubmitPost(AConnId: NativeUInt; AData: Pointer); virtual; abstract;

    // Quiesce: cancel every connection and block until no completion
    // can ever fire again. Must be called (with Run returned) before
    // the session frees its per-connection state; the transport frees
    // its connection objects during the drain. Pending posts are
    // dropped (delivered once with AConn = nil), never leaked.
    //
    // Network.framework diverges on one point: a post already
    // dispatched onto a still-live connection's queue when Shutdown
    // begins may be DELIVERED (AConn <> nil) rather than dropped —
    // "pending" there means "queued in the transport", and a dispatched
    // post has left that queue. The drain guarantees every such post
    // has run to completion before Shutdown returns, so the exactly-once
    // and no-leak guarantees hold either way.
    procedure Shutdown; virtual; abstract;

    // Thread-safe TLS certificate rotation (#82): affects handshakes
    // beginning after the call returns; open connections keep their
    // existing identity. Raises on plaintext listeners, after Shutdown,
    // or if the new identity cannot be loaded (keeping the old one).
    procedure ReloadTls(const APkcs12Path, APassphrase: string); virtual;

    // The bound port (kernel-assigned when the transport was created
    // with port 0); valid as soon as the constructor returns.
    property Port: Word read FPort;

    property OnAccept: TWSTransportAcceptEvent read FOnAccept write FOnAccept;
    property OnData: TWSTransportDataEvent read FOnData write FOnData;
    property OnSendReady: TWSTransportReadyEvent read FOnSendReady write FOnSendReady;
    property OnClosed: TWSTransportClosedEvent read FOnClosed write FOnClosed;
    property OnPost: TWSTransportPostEvent read FOnPost write FOnPost;
  end;

function WSTransportNoTls: TWSTransportTls;

// Accepts '' (all interfaces), an IPv4 dotted-quad ('127.0.0.1') or an
// IPv6 literal without brackets ('::1', '2001:db8::1', '::ffff:1.2.3.4').
// Anything else — a hostname, brackets, a zone id, garbage — raises an
// Exception naming the input. Never resolves names: a listener's bind
// address is a policy decision and DNS must not get a vote in it.
// Pure string work shared by every transport so the three platforms
// agree byte for byte on what is and is not a literal.
function WSParseBindAddress(const AText: string): TWSBindAddress;

// Format a network-order IPv4 or IPv6 address into a canonical string
// literal (IPv4-mapped IPv6 ::ffff:a.b.c.d is rendered as IPv4 a.b.c.d).
function WSFormatIPv4(AA0, AA1, AA2, AA3: Byte): string;
function WSFormatIPv6(const ABytes: array of Byte): string;

implementation

{ TWSTransportConn }

function TWSTransportConn.PendingBytes: NativeInt;
begin
  Result := 0;
end;

procedure TWSTransportConn.PollInbound;
begin
end;

function TWSTransportConn.SupportsGather: Boolean;
begin
  Result := False;
end;

function TWSTransportConn.SubmitSendV(AFirst: PByte; AFirstLen: NativeInt; ASecond: PByte;
  ASecondLen: NativeInt): NativeInt;
var
  W: NativeInt;
begin
  Result := SubmitSend(AFirst, AFirstLen);
  if (Result < AFirstLen) or (ASecondLen <= 0) then Exit;
  W := SubmitSend(ASecond, ASecondLen);
  if W < 0 then Exit(-1);
  Inc(Result, W);
end;

function WSTransportNoTls: TWSTransportTls;
begin
  Result.Enabled := False;
  Result.Pkcs12Path := '';
  Result.Pkcs12Passphrase := '';
  Result.InputHighWater := 0;
  Result.InputLowWater := 0;
  Result.OutputCapacity := 0;
  Result.HandshakeDeadlineMs := 0;
  Result.InboundHandshakeBudget := 0;
end;

// --- bind-address literals -------------------------------------------------

// Strict dotted-quad: exactly four decimal fields of 1..3 digits, each
// 0..255. No octal, no hex, no shorthand ('127.1'), no whitespace.
function TryParseInet4(const S: string; P: PByte): Boolean;
var
  I, Field, Value, Digits: Integer;
begin
  Result := False;
  Field := 0;
  Value := 0;
  Digits := 0;
  for I := 1 to Length(S) do
    case S[I] of
      '0'..'9':
        begin
          Value := Value * 10 + (Ord(S[I]) - Ord('0'));
          Inc(Digits);
          if (Digits > 3) or (Value > 255) then Exit;
        end;
      '.':
        begin
          if (Digits = 0) or (Field = 3) then Exit;
          P[Field] := Value;
          Inc(Field);
          Value := 0;
          Digits := 0;
        end;
    else
      Exit;
    end;
  if (Field <> 3) or (Digits = 0) then Exit;
  P[3] := Value;
  Result := True;
end;

// One colon-separated run of IPv6 groups into P (2 bytes per group);
// the last group may be an embedded dotted-quad (two groups' worth).
// AGroups returns how many 16-bit groups were consumed.
function ParseInet6Run(const S: string; P: PByte; out AGroups: Integer): Boolean;
var
  Rest, Item: string;
  Colon, I, Value: Integer;
begin
  Result := False;
  AGroups := 0;
  if S = '' then Exit(True);
  Rest := S;
  repeat
    Colon := Pos(':', Rest);
    if Colon = 0 then
    begin
      Item := Rest;
      Rest := '';
    end
    else
    begin
      Item := Copy(Rest, 1, Colon - 1);
      Rest := Copy(Rest, Colon + 1, MaxInt);
      if Rest = '' then Exit; // trailing single colon
    end;
    if Item = '' then Exit;
    if AGroups > 7 then Exit;
    if (Pos('.', Item) > 0) then
    begin
      // Embedded IPv4 is legal only as the final two groups.
      if (Rest <> '') or (AGroups > 6) then Exit;
      if not TryParseInet4(Item, P + AGroups * 2) then Exit;
      Inc(AGroups, 2);
      Exit(True);
    end;
    if Length(Item) > 4 then Exit;
    Value := 0;
    for I := 1 to Length(Item) do
      case Item[I] of
        '0'..'9': Value := Value * 16 + (Ord(Item[I]) - Ord('0'));
        'a'..'f': Value := Value * 16 + (Ord(Item[I]) - Ord('a') + 10);
        'A'..'F': Value := Value * 16 + (Ord(Item[I]) - Ord('A') + 10);
      else
        Exit;
      end;
    P[AGroups * 2] := Value shr 8;
    P[AGroups * 2 + 1] := Value and $FF;
    Inc(AGroups);
  until Rest = '';
  Result := True;
end;

// RFC 4291 §2.2 text forms: eight hex groups, at most one '::' standing
// in for a run of zero groups, an optional trailing dotted-quad. Brackets
// and zone ids ('%en0') are rejected — a listener address is a plain
// literal, not a URL host component.
function TryParseInet6(const S: string; P: PByte): Boolean;
var
  Gap: Integer;
  Head, Tail: string;
  HeadBytes, TailBytes: array[0..15] of Byte;
  HeadGroups, TailGroups: Integer;
begin
  Result := False;
  if Pos(':', S) = 0 then Exit;
  FillChar(HeadBytes, SizeOf(HeadBytes), 0);
  FillChar(TailBytes, SizeOf(TailBytes), 0);
  Gap := Pos('::', S);
  if Gap = 0 then
  begin
    if not ParseInet6Run(S, @HeadBytes[0], HeadGroups) then Exit;
    if HeadGroups <> 8 then Exit;
    Move(HeadBytes[0], P^, 16);
    Exit(True);
  end;
  Head := Copy(S, 1, Gap - 1);
  Tail := Copy(S, Gap + 2, MaxInt);
  if Pos('::', Tail) > 0 then Exit; // a second '::' is ambiguous
  if Pos('.', Head) > 0 then Exit; // embedded IPv4 must end the literal
  if not ParseInet6Run(Head, @HeadBytes[0], HeadGroups) then Exit;
  if not ParseInet6Run(Tail, @TailBytes[0], TailGroups) then Exit;
  if HeadGroups + TailGroups > 7 then Exit; // '::' must cover >= 1 group
  FillChar(P^, 16, 0);
  Move(HeadBytes[0], P^, HeadGroups * 2);
  Move(TailBytes[0], (P + 16 - TailGroups * 2)^, TailGroups * 2);
  Result := True;
end;

function WSParseBindAddress(const AText: string): TWSBindAddress;
begin
  Result.Family := wbfAny;
  Result.Text := AText;
  FillChar(Result.Bytes, SizeOf(Result.Bytes), 0);
  if AText = '' then Exit;
  if TryParseInet4(AText, @Result.Bytes[0]) then
    Result.Family := wbfInet4
  else if TryParseInet6(AText, @Result.Bytes[0]) then
    Result.Family := wbfInet6
  else
    raise Exception.CreateFmt(
      'bind address ''%s'' is not an IPv4 or IPv6 literal (hostnames are ' +
      'never resolved)', [AText]);
end;

function WSFormatIPv4(AA0, AA1, AA2, AA3: Byte): string;
begin
  Result := IntToStr(AA0) + '.' + IntToStr(AA1) + '.' +
    IntToStr(AA2) + '.' + IntToStr(AA3);
end;

function WSFormatIPv6(const ABytes: array of Byte): string;
var
  Words: array[0..7] of Word;
  I, BestStart, BestLen, CurStart, CurLen: Integer;
begin
  if Length(ABytes) < 16 then Exit('');
  // IPv4-mapped IPv6 (::ffff:a.b.c.d) -> canonical dotted-quad.
  if (ABytes[0] = 0) and (ABytes[1] = 0) and (ABytes[2] = 0) and
     (ABytes[3] = 0) and (ABytes[4] = 0) and (ABytes[5] = 0) and
     (ABytes[6] = 0) and (ABytes[7] = 0) and (ABytes[8] = 0) and
     (ABytes[9] = 0) and (ABytes[10] = $FF) and (ABytes[11] = $FF) then
    Exit(WSFormatIPv4(ABytes[12], ABytes[13], ABytes[14], ABytes[15]));

  for I := 0 to 7 do
    Words[I] := (Word(ABytes[I * 2]) shl 8) or ABytes[I * 2 + 1];

  BestStart := -1;
  BestLen := 1;
  CurStart := -1;
  CurLen := 0;
  for I := 0 to 7 do
  begin
    if Words[I] = 0 then
    begin
      if CurStart < 0 then CurStart := I;
      Inc(CurLen);
      if CurLen > BestLen then
      begin
        BestStart := CurStart;
        BestLen := CurLen;
      end;
    end
    else
    begin
      CurStart := -1;
      CurLen := 0;
    end;
  end;

  Result := '';
  I := 0;
  while I < 8 do
  begin
    if (BestStart >= 0) and (I = BestStart) then
    begin
      if Result = '' then Result := '::' else Result := Result + '::';
      Inc(I, BestLen);
      Continue;
    end;
    if (Result <> '') and (Result[Length(Result)] <> ':') then
      Result := Result + ':';
    Result := Result + LowerCase(IntToHex(Words[I], 1));
    Inc(I);
  end;
end;

procedure TWSTransport.Open;
begin
  // Readiness-driven transports accept only inside Run; nothing to arm.
end;

function TWSTransport.IsStopped: Boolean;
begin
  Result := InterLockedExchangeAdd(FStopping, 0) <> 0;
end;

function TWSTransport.RunAllowed: Boolean;
begin
  Result := not IsStopped;
  {$ifdef DUETTO_TRANSPORT_TEST}
  // Pause with the value already sampled. Stop may race the caller's
  // next instruction, including entry to the very first wait.
  if Result and Assigned(AfterRunCheck) then AfterRunCheck;
  {$endif}
end;

// Only the listener's accept context advances this counter. Keep the
// public NativeUInt type and never reuse an Id, even after disconnect:
// a worker can still hold one long after its connection disappeared.
function TWSTransport.AllocateId: NativeUInt;
begin
  if FLastId = High(NativeUInt) then
  begin
    // Surface the error from Run, never across a native callback or
    // halfway through a batch of already dequeued completions.
    InterLockedExchange(FIdsExhausted, 1);
    Stop;
    Exit(0);
  end;
  Inc(FLastId);
  Result := FLastId;
end;

procedure TWSTransport.CheckIdLimit;
begin
  if InterLockedExchangeAdd(FIdsExhausted, 0) <> 0 then
    raise EWSTransport.Create('connection ID space exhausted');
end;

function TWSTransport.PostTargetReady(AConnId: NativeUInt): Boolean;
begin
  // Epoll and IOCP publish the Id before calling OnAccept.
  Result := True;
end;

procedure TWSTransport.ReloadTls(const APkcs12Path, APassphrase: string);
begin
  raise Exception.Create('TLS is not enabled on this transport');
end;

procedure TWSTransport.SetPort(AValue: Word);
begin
  FPort := AValue;
end;

end.
