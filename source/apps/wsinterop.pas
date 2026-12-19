program wsinterop;

// Live-socket battery: duetto TWSClient against duetto TWSServer over real
// TCP (loopback), plus a raw-socket section that injects protocol
// violations a conforming client cannot produce and asserts the close
// codes RFC 6455 (and Autobahn cases 4.x/7.x) require, a client-delivery
// section (a raw peer playing Autobahn 3.2 at TWSClient: the OnMessage
// echo must leave ahead of the 1002 close; Close from the handler
// completes and ReadMessage from it raises), a client-robustness
// section (SIGPIPE-safe sends into a reset peer, connect / handshake /
// close timeouts, a TLS handshake failure raising EWSClient, EINTR on a
// blocking read, reconnects after undrained messages and after a
// raising OnMessage), a client-URL section (CR/LF in a URL refused
// before connecting, userinfo never sent, '/?query' for a query without
// a path, the Host port, ws://[::1] against a server bound to ::1, or a
// skip line where IPv6 loopback is unavailable), a plain-request
// section covering the single-port OnPlainRequest fallback, an
// upgrade-hook section (a server bound to 127.0.0.1 explicitly whose
// OnUpgradeRequest vetoes one Origin with a 403, treats a raising hook
// the same way, and attaches UserData that OnOpen reads back on the same
// connection), a handler-fault section (a raising OnMessage, OnOpen or
// Post proc costs only its connection: 1011, reported to OnError, the
// rest keep being served; a raising OnClientClose or an OnError
// rethrowing is only reported), a handshake-size section (an oversized
// request header block answered 431, a client path past 2 KiB
// upgraded), and a
// concurrent-connections stress section — 33 client threads (28 echo,
// 4 abrupt-drop, 1 pusher) of echo/burst/clean-close cycles racing
// abrupt raw-socket drops and server-initiated pushes, ended by a
// Shutdown with connections still open.
//
// The wss:// section creates an ephemeral CA and two server identities
// with the openssl CLI. Windows and macOS exercise native TLS using
// per-client trust anchors. WSINTEROP_REQUIRE_TLS makes coverage mandatory
// on every native CI target.
//
// Exit 0 = every check passed.

{$I WS.Shared.inc}

uses
  {$ifdef UNIX} cthreads, BaseUnix, {$endif}
  {$ifdef WINDOWS} WS.Transport.Iocp, WS.Transport.Iocp.Native, {$endif}
  syncobjs,
  SysUtils, Classes, Sockets, Process,
  TransportSecurity,
  WS.Client, WS.Client.Connect, WS.Clock, WS.Frame, WS.Handshake,
  WS.Protocol, WS.Server, WS.Transport, WS.Transport.TlsServer;

{$ifdef WINDOWS}
// Declared here rather than pulling the whole Windows unit into a file
// that already speaks Sockets: the watchdog needs exactly one symbol.
procedure ExitProcess(AExitCode: UInt32); stdcall;
  external 'kernel32' name 'ExitProcess';
{$endif}

type
  {$ifdef UNIX}
  TInteropTimeVal = record
    Seconds: PtrInt;
    Microseconds: PtrInt;
  end;
  {$endif}

  // struct linger: int pair on Unix, u_short pair on WinSock.
  TInteropLinger = record
    {$ifdef WINDOWS}
    OnOff: Word;
    Seconds: Word;
    {$else}
    OnOff: LongInt;
    Seconds: LongInt;
    {$endif}
  end;

  TEcho = class
    procedure OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte; Len: NativeInt);
  end;

  // Single-port fallback host for the plain-request section. Answers with
  // a body derived from the request line, so the client can assert the
  // exact bytes the server put on the wire, and records what the hook was
  // handed — the raw block must be the one request that completed, not
  // whatever else the client pipelined behind it.
  TPlainHost = class
  private
    FLock: TCriticalSection;
    FHits: Integer;
    FLastRaw: RawByteString;
  public
    constructor Create;
    destructor Destroy; override;
    // Matches TWSPlainRequestEvent; runs on the connection's execution
    // context, hence the lock around the two fields the battery reads.
    function Answer(const AHS: TWSServerHandshake;
      const ARawRequest: RawByteString; out AResponse: RawByteString): Boolean;
    procedure Snapshot(out AHits: Integer; out ALastRaw: RawByteString);
  end;

  // OnUpgradeRequest host for the hook section: refuses one Origin with
  // a reason, raises instead when told to, and counts what the server
  // went on to do — a refused handshake must produce neither OnOpen nor
  // OnClientClose. A request for /<n> gets n as its UserData, which
  // OnOpen sends back on that same connection. Its OnClientClose also
  // sends into the connection it is being told about (the "user left"
  // broadcast that still lists the leaver): every such send must report False, and the close must be
  // delivered exactly once — a flush into the dead transport used to
  // release the session object a second time. Runs on the connection's
  // execution context, hence the lock around the counters the battery
  // reads.
  TUpgradeGate = class
  private
    FLock: TCriticalSection;
    FHits, FOpens, FCloses, FCloseSendsAlive: Integer;
    FRaiseMode: Boolean;
  public
    constructor Create;
    destructor Destroy; override;
    function Check(var AContext: TWSUpgradeContext): Boolean;
    procedure HandleOpen(AConn: TWSConnection);
    procedure HandleClose(AConn: TWSConnection);
    procedure SetRaiseMode(AValue: Boolean);
    procedure Snapshot(out AHits, AOpens, ACloses, ACloseSendsAlive: Integer);
  end;

  // Host for the limits section: echoes, closes on a cue message so the
  // battery can put the SERVER on the closing side, and counts the
  // open/close pairs. Runs on the connection's execution context, hence
  // the lock around the counters.
  TLimitsHost = class
  private
    FLock: TCriticalSection;
    FOpens, FCloses: Integer;
  public
    constructor Create;
    destructor Destroy; override;
    procedure OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte;
      Len: NativeInt);
    procedure HandleOpen(AConn: TWSConnection);
    procedure HandleClose(AConn: TWSConnection);
    procedure Snapshot(out AOpens, ACloses: Integer);
  end;

  TServerThread = class(TThread)
  public
    Srv: TWSServer;
    procedure Execute; override;
  end;

  // Close-handler lifecycle section: counts OnOpen / OnClientClose,
  // tries a send inside every OnClientClose, raises from it on demand,
  // and counts what OnError reports. Counters are interlocked (handlers
  // run on the server thread, on the thread calling Destroy, or on
  // Network.framework's connection queues); the two flags are set only
  // between checks.
  TCloseHost = class
  private
    FLock: TCriticalSection;
    FOpen: TFPList; // connections between OnOpen and OnClientClose
  public
    Opens, Closes, SendsAccepted, Broadcasts, Errors: LongInt;
    RaiseOnClose: Boolean;
    // "user left": OnClientClose also sends to every other open connection
    BroadcastOnClose: Boolean;
    constructor Create;
    destructor Destroy; override;
    procedure HandleOpen(AConn: TWSConnection);
    procedure HandleClose(AConn: TWSConnection);
    procedure HandleError(AConn: TWSConnection; AError: Exception);
  end;

  // Handler-fault section host: echoes, and raises from whichever
  // handler a cue names. A connection is marked (UserData) just before
  // its handler raises, so OnError can show it was handed exactly that
  // connection and that exception. Counters are interlocked (handlers
  // run on Network.framework's connection queues); the flags are set
  // only between checks.
  TFaultHost = class
  public
    Opens, Closes, Errors, Matched, PipelinedAfterFault: LongInt;
    RaiseOnOpen: Boolean;
    // OnError rethrows the exception it was handed ("log and rethrow").
    ReraiseOnError: Boolean;
    procedure OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte;
      Len: NativeInt);
    procedure RaiseFromPost(AConn: TWSConnection);
    procedure HandleOpen(AConn: TWSConnection);
    procedure HandleClose(AConn: TWSConnection);
    procedure HandleError(AConn: TWSConnection; AError: Exception);
  end;

  // A server thread that survives exceptions escaping Run and counts
  // them, so a section can still report. Handlers are contained, so
  // nothing may escape: Escaped must stay 0.
  TCatchingServerThread = class(TThread)
  public
    Srv: TWSServer;
    Escaped: LongInt;
    procedure Execute; override;
  end;

procedure TEcho.OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte; Len: NativeInt);
begin
  if AText then AConn.SendText(P, Len) else AConn.SendBinary(P, Len);
end;

{ TUpgradeGate }

const
  ForbiddenOrigin = 'http://evil.example';
  ForbiddenReason = 'origin not allowed';

constructor TUpgradeGate.Create;
begin
  inherited;
  FLock := TCriticalSection.Create;
end;

destructor TUpgradeGate.Destroy;
begin
  FLock.Free;
  inherited;
end;

function TUpgradeGate.Check(var AContext: TWSUpgradeContext): Boolean;
var
  RaiseNow: Boolean;
begin
  FLock.Acquire;
  try
    Inc(FHits);
    RaiseNow := FRaiseMode;
  finally
    FLock.Release;
  end;
  if RaiseNow then
    raise Exception.Create('hook exploded on purpose');
  // The parsed Origin and the raw block must agree — the hook is
  // promised exactly this request's headers.
  Result := (AContext.Request.Origin <> ForbiddenOrigin) and
    (HeaderValue(AContext.RawRequest, 'Origin') = AContext.Request.Origin);
  // Both are set on every call: the server reads Reason only on refusal
  // and UserData only on accept. A bare / leaves UserData nil.
  AContext.Reason := ForbiddenReason;
  AContext.UserData := Pointer(PtrUInt(StrToIntDef(
    Copy(AContext.Request.Path, 2, MaxInt), 0)));
end;

procedure TUpgradeGate.HandleOpen(AConn: TWSConnection);
var
  Ticket: RawByteString;
begin
  // UserData set by Check for this very handshake: report it on the
  // connection it was attached to.
  if AConn.UserData <> nil then
  begin
    Ticket := 'ticket ' + IntToStr(PtrUInt(AConn.UserData));
    AConn.SendText(@Ticket[1], Length(Ticket));
  end;
  FLock.Acquire;
  try
    Inc(FOpens);
  finally
    FLock.Release;
  end;
end;

procedure TUpgradeGate.HandleClose(AConn: TWSConnection);
const
  Bye: RawByteString = 'someone left';
var
  Alive: Boolean;
begin
  Alive := AConn.SendText(@Bye[1], Length(Bye));
  Alive := AConn.Close(1001, 'going away') or Alive;
  FLock.Acquire;
  try
    Inc(FCloses);
    if Alive then Inc(FCloseSendsAlive);
  finally
    FLock.Release;
  end;
end;

procedure TUpgradeGate.SetRaiseMode(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FRaiseMode := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TUpgradeGate.Snapshot(out AHits, AOpens, ACloses,
  ACloseSendsAlive: Integer);
begin
  FLock.Acquire;
  try
    AHits := FHits;
    AOpens := FOpens;
    ACloses := FCloses;
    ACloseSendsAlive := FCloseSendsAlive;
  finally
    FLock.Release;
  end;
end;

{ TPlainHost }

const
  PlainBodyTag: RawByteString = 'duetto-plain ';

// The one place the response bytes are defined — the hook returns them,
// the assertions rebuild them, so a mismatch is a real wire difference.
function PlainResponse(const AMethod, APath: string): RawByteString;
var
  Body: RawByteString;
begin
  Body := PlainBodyTag + AMethod + ' ' + APath;
  Result := 'HTTP/1.1 200 OK'#13#10 +
    'Content-Type: text/plain'#13#10 +
    'Connection: close'#13#10 +
    'Content-Length: ' + IntToStr(Length(Body)) + #13#10#13#10 + Body;
end;

constructor TPlainHost.Create;
begin
  inherited;
  FLock := TCriticalSection.Create;
end;

destructor TPlainHost.Destroy;
begin
  FLock.Free;
  inherited;
end;

function TPlainHost.Answer(const AHS: TWSServerHandshake;
  const ARawRequest: RawByteString; out AResponse: RawByteString): Boolean;
begin
  FLock.Acquire;
  try
    Inc(FHits);
    FLastRaw := ARawRequest;
  finally
    FLock.Release;
  end;
  AResponse := PlainResponse(AHS.Method, AHS.Path);
  Result := True;
end;

procedure TPlainHost.Snapshot(out AHits: Integer; out ALastRaw: RawByteString);
begin
  FLock.Acquire;
  try
    AHits := FHits;
    ALastRaw := FLastRaw;
  finally
    FLock.Release;
  end;
end;

{ TLimitsHost }

const
  // The limits section's close-budget case runs where the peer sees the
  // drop through the server's RST: epoll (Linux) and IOCP (Windows).
  LimitsCloseBudgetCase = {$if defined(LINUX) or defined(WINDOWS)}True
    {$else}False{$endif};
  // Sessions the limits section opens; each must see one OnClientClose.
  // The keepalive cases add three on every platform (#80, #101).
  LimitsOpens = 10 + Ord(LimitsCloseBudgetCase);

const
  CloseCue = 'close-me';
  // The keepalive cases' idle bound: 4x the section's 200 ms ping
  // interval, so a pong has 600 ms from its ping leaving (#80).
  KeepaliveIdleMs = 800;
  // Echoed, then holds the connection's execution context past
  // KeepaliveIdleMs, so the check posted when the 200 ms keepalive ping
  // fell due runs only after the idle deadline has lapsed too. The echo
  // marks the stall's start in the stream: a ping behind it was sent
  // after the stall began.
  StallCue = 'stall-past-idle';
  StallMs = 1000;
  // How long the host-busy peer holds its pong: past the next 100 ms
  // sweep (which would close a connection whose deadline was not moved),
  // well inside the 600 ms answer window the late ping must open.
  PongDelayMs = 200;

constructor TLimitsHost.Create;
begin
  inherited;
  FLock := TCriticalSection.Create;
end;

destructor TLimitsHost.Destroy;
begin
  FLock.Free;
  inherited;
end;

procedure TLimitsHost.OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte;
  Len: NativeInt);
begin
  if AText and (Len = Length(CloseCue)) and
    CompareMem(P, @CloseCue[1], Len) then
    AConn.Close(1000, 'bye')
  else if AText and (Len = Length(StallCue)) and
    CompareMem(P, @StallCue[1], Len) then
  begin
    AConn.SendText(P, Len);
    Sleep(StallMs);
  end
  else if AText then
    AConn.SendText(P, Len)
  else
    AConn.SendBinary(P, Len);
end;

procedure TLimitsHost.HandleOpen(AConn: TWSConnection);
begin
  FLock.Acquire;
  try
    Inc(FOpens);
  finally
    FLock.Release;
  end;
end;

procedure TLimitsHost.HandleClose(AConn: TWSConnection);
begin
  FLock.Acquire;
  try
    Inc(FCloses);
  finally
    FLock.Release;
  end;
end;

procedure TLimitsHost.Snapshot(out AOpens, ACloses: Integer);
begin
  FLock.Acquire;
  try
    AOpens := FOpens;
    ACloses := FCloses;
  finally
    FLock.Release;
  end;
end;

const
  CloseRaiseText = 'OnClientClose raised on purpose';

constructor TCloseHost.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FOpen := TFPList.Create;
end;

destructor TCloseHost.Destroy;
begin
  FOpen.Free;
  FLock.Free;
  inherited;
end;

procedure TCloseHost.HandleOpen(AConn: TWSConnection);
begin
  InterLockedIncrement(Opens);
  FLock.Acquire;
  try
    FOpen.Add(AConn);
  finally
    FLock.Release;
  end;
end;

procedure TCloseHost.HandleClose(AConn: TWSConnection);
const
  Farewell: RawByteString = 'farewell';
var
  Others: TFPList;
  I: Integer;
begin
  // Counted when the handler has finished (the finally also runs after the
  // intentional raise): the section waits on Closes before it flips the
  // flags below, and a handler still running would read the new values.
  try
    Others := TFPList.Create;
    try
      FLock.Acquire;
      try
        FOpen.Remove(AConn);
        Others.Assign(FOpen);
      finally
        FLock.Release;
      end;
      if not BroadcastOnClose then Others.Clear;
      for I := 0 to Others.Count - 1 do
        if TWSConnection(Others[I]).SendText(@Farewell[1], Length(Farewell)) then
          InterLockedIncrement(SendsAccepted);
    finally
      Others.Free;
    end;
    if BroadcastOnClose then
      InterLockedIncrement(Broadcasts); // the loop above ran to the end
    if AConn.SendText(@Farewell[1], Length(Farewell)) then
      InterLockedIncrement(SendsAccepted);
    if RaiseOnClose then
      raise Exception.Create(CloseRaiseText);
  finally
    InterLockedIncrement(Closes);
  end;
end;

// Every report counts: the checks expect exactly the section's own
// raises, so anything else reaching OnError overshoots them.
procedure TCloseHost.HandleError(AConn: TWSConnection; AError: Exception);
begin
  InterLockedIncrement(Errors);
end;

{ TFaultHost }

const
  FaultText = 'handler raised on purpose';
  FaultCueMessage: RawByteString = 'raise-in-message';
  FaultCuePost: RawByteString = 'raise-in-post';
  FaultCueClose: RawByteString = 'raise-in-close';

var
  // AConn.UserData = @FaultMark: this connection's handler has raised.
  // = @CloseMark: its OnClientClose is to raise.
  FaultMark, CloseMark: Byte;

procedure RaiseFault(AConn: TWSConnection);
begin
  AConn.UserData := @FaultMark;
  raise Exception.Create(FaultText);
end;

procedure TFaultHost.OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte;
  Len: NativeInt);
var
  Cue: RawByteString;
begin
  SetString(Cue, PAnsiChar(P), Len);
  if Cue = FaultCueMessage then
    RaiseFault(AConn)
  else if Cue = FaultCuePost then
    AConn.Post(RaiseFromPost)
  else
  begin
    if Cue = 'after-fault' then InterLockedIncrement(PipelinedAfterFault);
    if Cue = FaultCueClose then AConn.UserData := @CloseMark;
    AConn.SendText(P, Len); // echo; for the close cue, the go-ahead
  end;
end;

procedure TFaultHost.RaiseFromPost(AConn: TWSConnection);
begin
  RaiseFault(AConn);
end;

procedure TFaultHost.HandleOpen(AConn: TWSConnection);
begin
  InterLockedIncrement(Opens);
  if RaiseOnOpen then RaiseFault(AConn);
end;

procedure TFaultHost.HandleClose(AConn: TWSConnection);
begin
  InterLockedIncrement(Closes);
  if AConn.UserData = @CloseMark then RaiseFault(AConn);
end;

procedure TFaultHost.HandleError(AConn: TWSConnection; AError: Exception);
begin
  InterLockedIncrement(Errors);
  if (AConn.UserData = @FaultMark) and (AError <> nil) and
    (AError.Message = FaultText) then
    InterLockedIncrement(Matched);
  if ReraiseOnError and (AError <> nil) then raise AError;
end;

procedure TCatchingServerThread.Execute;
begin
  while not Terminated do
    try
      Srv.Run(50);
    except
      on E: Exception do
      begin
        InterLockedIncrement(Escaped);
        WriteLn('       exception escaped Run: ', E.ClassName, ': ',
          E.Message);
      end;
    end;
end;

procedure TServerThread.Execute;
begin
  // A transport/session exception would otherwise vanish into
  // FatalException until (never-reached) teardown; dump it at throw
  // time — dev-mode builds carry -gl, so frames resolve to file:line.
  // This trace is what pinned the mid-ingest use-after-free the win64
  // stress leg caught.
  try
    while not Terminated do
      Srv.Run(50);
  except
    on E: Exception do
    begin
      WriteLn('server thread exception: ', E.ClassName, ': ', E.Message);
      DumpExceptionBackTrace(Output);
      Flush(Output);
      raise;
    end;
  end;
end;

var
  Failures: Integer = 0;

var
  LastTick: QWord;

procedure Check(ACond: Boolean; const AName: string);
var
  Now_: QWord;
begin
  Now_ := GetTickCount64;
  if ACond then
    Write('ok   - ', AName)
  else
  begin
    Write('FAIL - ', AName);
    Inc(Failures);
  end;
  WriteLn('  [+', Now_ - LastTick, ' ms]');
  LastTick := Now_;
  Flush(Output);
end;

// ---------------------------------------------------------------------------
// Raw socket helpers for the violation section
// ---------------------------------------------------------------------------

// AReadTimeout = False leaves the socket without SO_RCVTIMEO. The TLS
// probe needs that: lwpt's blocking OpenSSL read treats a receive
// timeout as "retry" and would spin on it forever, where a plain block
// simply waits for the bytes or the hangup (the battery watchdog is the
// backstop). ARecvBuf > 0 shrinks SO_RCVBUF before the connect, which
// is how the backpressure probe forces the SERVER's egress to stall.
// TCP_NODELAY, like WS.Client: a frame sent behind an unacknowledged
// one (a probe right after a pong) must not wait out a delayed ACK.
function RawConnectEx(APort: Word; AReadTimeout: Boolean;
  ARecvBuf: Integer = 0): Tsocket;
var
  SA: TInetSockAddr;
  One: LongInt;
  {$ifdef WINDOWS}
  TimeoutMs: Cardinal;
  {$else}
  TV: TInteropTimeVal;
  {$endif}
begin
  Result := fpSocket(AF_INET, SOCK_STREAM, 0);
  One := 1;
  fpSetSockOpt(Result, IPPROTO_TCP, TCP_NODELAY, @One, SizeOf(One));
  if ARecvBuf > 0 then
    fpSetSockOpt(Result, SOL_SOCKET, SO_RCVBUF, @ARecvBuf, SizeOf(ARecvBuf));
  if AReadTimeout then
  begin
    {$ifdef WINDOWS}
    TimeoutMs := 5000;
    fpSetSockOpt(Result, SOL_SOCKET, SO_RCVTIMEO, @TimeoutMs,
      SizeOf(TimeoutMs));
    {$else}
    TV.Seconds := 5; TV.Microseconds := 0;
    fpSetSockOpt(Result, SOL_SOCKET, SO_RCVTIMEO, @TV, SizeOf(TV));
    {$endif}
  end;
  FillChar(SA, SizeOf(SA), 0);
  SA.sin_family := AF_INET;
  SA.sin_port := htons(APort);
  SA.sin_addr.s_addr := htonl($7F000001); // 127.0.0.1
  if fpConnect(Result, @SA, SizeOf(SA)) <> 0 then
  begin
    CloseSocket(Result); // the descriptor is ours until we raise past it
    raise Exception.Create('raw connect failed');
  end;
end;

function RawConnect(APort: Word): Tsocket;
begin
  Result := RawConnectEx(APort, True);
end;

// Speak the opening handshake on a raw socket; returns leftover bytes
// (frames pipelined behind the 101), if any.
function RawHandshake(AFd: Tsocket): TBytes;
var
  Req, Raw: RawByteString;
  Buf: array[0..4095] of Byte;
  Got, HdrEnd: Integer;
begin
  Result := nil;
  Req := ClientBuildRequest('127.0.0.1', '/', ClientGenerateKey, False);
  fpSend(AFd, @Req[1], Length(Req), 0);
  Raw := '';
  repeat
    Got := fpRecv(AFd, @Buf[0], SizeOf(Buf), 0);
    if Got <= 0 then raise Exception.Create('raw handshake: connection lost');
    SetLength(Raw, Length(Raw) + Got);
    Move(Buf[0], Raw[Length(Raw) - Got + 1], Got);
    HdrEnd := HandshakeFindEnd(Raw);
  until HdrEnd > 0;
  if Pos('101', Copy(Raw, 1, 16)) = 0 then
    raise Exception.Create('raw handshake: no 101');
  SetLength(Result, Length(Raw) - HdrEnd);
  if Length(Result) > 0 then
    Move(Raw[HdrEnd + 1], Result[0], Length(Result));
end;

// Send an upgrade request carrying AExtraHeaders (complete CRLF-terminated
// lines, or '') and return the response header block — whatever status
// it carries. AEof reports whether the server closed the socket behind
// it (read until EOF once the block is complete; a 101 leaves the socket
// open, so that read is only attempted when the status is not 101).
function RawUpgrade(AFd: Tsocket; const AExtraHeaders: RawByteString;
  out AEof: Boolean): RawByteString;
var
  Req: RawByteString;
  Buf: array[0..4095] of Byte;
  Got, HdrEnd: Integer;
begin
  Req := ClientBuildRequest('127.0.0.1', '/', ClientGenerateKey, False);
  // Splice the extra lines in ahead of the terminating blank line.
  Insert(AExtraHeaders, Req, Length(Req) - 1);
  fpSend(AFd, @Req[1], Length(Req), 0);
  Result := '';
  AEof := False;
  repeat
    Got := fpRecv(AFd, @Buf[0], SizeOf(Buf), 0);
    if Got <= 0 then Exit;
    SetLength(Result, Length(Result) + Got);
    Move(Buf[0], Result[Length(Result) - Got + 1], Got);
    HdrEnd := HandshakeFindEnd(Result);
  until HdrEnd > 0;
  if Pos(' 101 ', Copy(Result, 1, 16)) > 0 then Exit;
  repeat
    Got := fpRecv(AFd, @Buf[0], SizeOf(Buf), 0);
    if Got <= 0 then Break;
    SetLength(Result, Length(Result) + Got);
    Move(Buf[0], Result[Length(Result) - Got + 1], Got);
  until False;
  AEof := Got = 0;
end;

type
  PTlsSession = ^TTransportSecurityConnection;

// The next whole frame: its opcode and its (server-sent, so unmasked)
// payload. ATls = nil reads the raw socket AFd; otherwise the TLS
// session (AFd is then unused) — one frame walk for both, so the two
// cannot drift. ABuf carries bytes read past the frame into the next
// call. False, with AOpcode 0, on EOF, a read error or timeout, or a
// malformed header.
function ReadFrame(AFd: Tsocket; ATls: PTlsSession; var ABuf: TBytes;
  out AOpcode: Byte; out APayload: RawByteString): Boolean;
var
  Len, Got: NativeInt;
  H: TWSFrameHeader;
  R: TWSParseResult;
begin
  Result := False;
  AOpcode := 0;
  APayload := '';
  repeat
    Len := Length(ABuf);
    R := ParseFrameHeader(PByte(ABuf), Len, H);
    if R = wprProtocolError then Exit;
    if (R = wprOK) and (Len - H.HeaderLen >= H.PayloadLen) then
    begin
      AOpcode := H.Opcode;
      SetLength(APayload, H.PayloadLen);
      if H.PayloadLen > 0 then
        Move(ABuf[H.HeaderLen], APayload[1], H.PayloadLen);
      Delete(ABuf, 0, H.HeaderLen + H.PayloadLen);
      Exit(True);
    end;
    SetLength(ABuf, Len + 4096);
    if ATls = nil then
      Got := fpRecv(AFd, @ABuf[Len], 4096, 0)
    else
      Got := TransportSecurityRead(ATls^, PWSByteSpan(@ABuf[Len])^, 4096);
    if Got < 0 then Got := 0;
    SetLength(ABuf, Len + Got);
    if Got = 0 then Exit;
  until False;
end;

// Read frames until a close frame arrives; return its status code (0 if
// the peer hung up without one, or sent a close frame without a code).
// Frames before it (an echo, a ping) are skipped.
function ReadCloseCode(AFd: Tsocket; ATls: PTlsSession;
  const ALeftover: TBytes): Word;
var
  Buf: TBytes;
  Op: Byte;
  Payload: RawByteString;
begin
  Result := 0;
  Buf := Copy(ALeftover);
  while ReadFrame(AFd, ATls, Buf, Op, Payload) do
    if Op = WS_OP_CLOSE then
    begin
      if Length(Payload) >= 2 then
        Result := (Ord(Payload[1]) shl 8) or Ord(Payload[2]);
      Exit;
    end;
end;

// One complete frame as bytes — the wire form both the raw-socket and
// the TLS probe senders push, so the two cannot drift apart.
function BuildFrameBytes(AOpcode: Byte; const APayload: RawByteString;
  AMasked: Boolean): RawByteString;
var
  Hdr: array[0..WS_MAX_HEADER - 1] of Byte;
  HLen: Integer;
  Key: UInt32;
  Body: TBytes;
begin
  Key := $A1B2C3D4;
  HLen := WriteFrameHeader(@Hdr[0], True, False, AOpcode, AMasked, Key,
    Length(APayload));
  SetLength(Result, HLen + Length(APayload));
  Move(Hdr[0], Result[1], HLen);
  if APayload = '' then Exit;
  SetLength(Body, Length(APayload));
  Move(APayload[1], Body[0], Length(APayload));
  if AMasked then
    ApplyMask(PByte(Body), Length(Body), Key, 0);
  Move(Body[0], Result[HLen + 1], Length(Body));
end;

// False = the peer is already gone (the send failed or went short). Only
// the abrupt-drop workers act on it; the violation sections below send
// into a socket the server has just accepted, where a failure would
// surface as the missing close code they assert anyway.
function RawSendFrame(AFd: Tsocket; AOpcode: Byte; const APayload: RawByteString;
  AMasked: Boolean): Boolean;
var
  Wire: RawByteString;
begin
  Wire := BuildFrameBytes(AOpcode, APayload, AMasked);
  Result := fpSend(AFd, @Wire[1], Length(Wire), 0) = Length(Wire);
end;

// Read until the peer closes; AEof distinguishes a real EOF from the
// 5 s SO_RCVTIMEO expiring (which would mean the server never hung up).
function RawReadToEof(AFd: Tsocket; out AEof: Boolean): RawByteString;
var
  Buf: array[0..4095] of Byte;
  Got: Integer;
begin
  Result := '';
  repeat
    Got := fpRecv(AFd, @Buf[0], SizeOf(Buf), 0);
    if Got <= 0 then Break;
    SetLength(Result, Length(Result) + Got);
    Move(Buf[0], Result[Length(Result) - Got + 1], Got);
  until False;
  AEof := Got = 0;
end;

// Connect and upgrade in one go: the socket, open on a 101, or -1 with
// the socket already closed when the server answered anything else.
function RawUpgraded(APort: Word; ARecvBuf: Integer = 0): Tsocket;
var
  Resp: RawByteString;
  Eof: Boolean;
begin
  Result := RawConnectEx(APort, True, ARecvBuf);
  Resp := RawUpgrade(Result, '', Eof);
  if Pos(' 101 ', Copy(Resp, 1, 16)) = 0 then
  begin
    CloseSocket(Result);
    Result := -1;
  end;
end;

// SO_SNDTIMEO or SO_RCVTIMEO (AOption) of AMs milliseconds.
procedure RawSetTimeout(AFd: Tsocket; AOption, AMs: Integer);
var
  {$ifdef WINDOWS}
  TimeoutMs: Cardinal;
  {$else}
  TV: TInteropTimeVal;
  {$endif}
begin
  {$ifdef WINDOWS}
  TimeoutMs := AMs;
  fpSetSockOpt(AFd, SOL_SOCKET, AOption, @TimeoutMs, SizeOf(TimeoutMs));
  {$else}
  TV.Seconds := AMs div 1000; TV.Microseconds := (AMs mod 1000) * 1000;
  fpSetSockOpt(AFd, SOL_SOCKET, AOption, @TV, SizeOf(TV));
  {$endif}
end;

// Bound a blocking send: a flood into a server that has stopped reading
// must return to the battery rather than sit on a full send buffer.
procedure RawSetSendTimeout(AFd: Tsocket; AMs: Integer);
begin
  RawSetTimeout(AFd, SO_SNDTIMEO, AMs);
end;

// Wait for the server to hang up on a raw (non-TLS) socket. Returns the
// elapsed milliseconds, or -1 when it never did within ABoundMs.
function RawWaitForClose(AFd: Tsocket; ABoundMs: Integer): Integer;
var
  Buf: array[0..1023] of Byte;
  Got: Integer;
  Start: QWord;
begin
  Start := GetTickCount64;
  repeat
    // EOF (0) and RST (-1) both mean "dropped"; the socket carries a
    // 5 s SO_RCVTIMEO, so anything under the (much smaller) bound the
    // caller asserts can only be a real drop.
    Got := fpRecv(AFd, @Buf[0], SizeOf(Buf), 0);
    if Got <= 0 then Exit(Integer(GetTickCount64 - Start));
  until GetTickCount64 - Start > QWord(ABoundMs);
  Result := -1;
end;

// What ReadFrame returned, for a check message (opcode 0: no frame — the
// server never sends a continuation here).
function DescribeFrame(AOpcode: Byte; const APayload: RawByteString): string;
begin
  if AOpcode = 0 then
    Result := 'no frame (EOF, error, 5 s timeout or bad header)'
  else if AOpcode = WS_OP_PING then
    Result := 'ping'
  else if (AOpcode = WS_OP_CLOSE) and (Length(APayload) >= 2) then
    Result := Format('close %d', [(Ord(APayload[1]) shl 8) or
      Ord(APayload[2])])
  else
    Result := Format('opcode %d', [AOpcode]);
end;

// Play the quiet-but-live peer on a raw socket until ASpanMs after
// AStart: answer every ping, send nothing else. True when the span
// passed on pings alone; False on the first other frame (left in
// AOpcode/APayload) or when no frame comes (AOpcode 0). ALog gets
// each frame read, in ms since AStart; a ping's pong leaves at once. The
// server arms its one ping per quiet period only on crediting a pong, so
// each next ping lands one ping interval (plus up to one 100 ms sweep)
// after the previous pong was credited.
function RawAnswerPings(AFd: Tsocket; var ABuf: TBytes; AStart: QWord;
  ASpanMs: Integer; var APings: Integer; var ALog: string;
  out AOpcode: Byte; out APayload: RawByteString): Boolean;
begin
  AOpcode := 0;
  APayload := '';
  while GetTickCount64 - AStart < QWord(ASpanMs) do
  begin
    ReadFrame(AFd, nil, ABuf, AOpcode, APayload);
    ALog := ALog + Format(' %s@%d', [DescribeFrame(AOpcode, APayload),
      GetTickCount64 - AStart]);
    if AOpcode <> WS_OP_PING then Exit(False);
    Inc(APings);
    RawSendFrame(AFd, WS_OP_PONG, APayload, True);
  end;
  Result := True;
end;

// ---------------------------------------------------------------------------
// Server TLS section helpers (duetto#22, #82)
// ---------------------------------------------------------------------------

const
  TlsPassphrase = 'duetto-interop';

function BytesEqual(const A, B: TBytes): Boolean;
begin
  if Length(A) <> Length(B) then Exit(False);
  if Length(A) = 0 then Exit(True);
  Result := CompareMem(@A[0], @B[0], Length(A));
end;

// The external tool creates fixtures only. Client and server use the
// platform's TLS implementation and never install a test root.
function TlsOpenSsl: string;
begin
  Result := FileSearch({$ifdef WINDOWS}'openssl.exe'{$else}'openssl'{$endif},
    GetEnvironmentVariable('PATH'), [sfoStripQuotes]);
end;

procedure RemoveTlsIdentity(const ADir: string);
var
  Entry: TSearchRec;
begin
  if FindFirst(ADir + '*', faAnyFile, Entry) = 0 then
  try
    repeat
      if (Entry.Attr and faDirectory) = 0 then DeleteFile(ADir + Entry.Name);
    until FindNext(Entry) <> 0;
  finally
    FindClose(Entry);
  end;
  RemoveDir(ADir);
end;

function TlsGenerateIdentity(out ADir: string): Boolean;
var
  ID: TGuid;
  Cnf: TStringList;
  OpenSsl: string;

  function Run(const Args: array of string): Boolean;
  var
    Output: string;
  begin
    Result := RunCommandInDir(ADir, OpenSsl, Args, Output, [poStderrToOutput]);
    if not Result then WriteLn('       openssl ', Args[0], ': ', Output);
  end;

  function NewRoot(const AName: string): Boolean;
  begin
    Result := Run(['req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-days',
      '2', '-nodes', '-keyout', AName + '.key', '-out', AName + '.crt',
      '-subj', '/CN=duetto-' + AName, '-config', 'leaf.cnf', '-extensions', 'ca_ext']);
  end;

  function NewLeaf(const ASuffix: string): Boolean;
  var
    Leaf: string;
  begin
    Leaf := 'leaf' + ASuffix;
    Result := Run(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout',
      Leaf + '.key', '-out', Leaf + '.csr', '-subj', '/CN=localhost' + ASuffix]) and
      Run(['x509', '-req', '-in', Leaf + '.csr', '-CA', 'ca.crt', '-CAkey',
      'ca.key', '-CAcreateserial', '-out', Leaf + '.crt', '-days', '2',
      '-sha256', '-extfile', 'leaf.cnf', '-extensions', 'ext']) and
      Run(['pkcs12', '-export', '-out', 'identity' + ASuffix + '.p12', '-inkey',
      Leaf + '.key', '-in', Leaf + '.crt', '-certfile', 'ca.crt',
      '-passout', 'pass:' + TlsPassphrase]);
  end;

begin
  Result := False;
  OpenSsl := TlsOpenSsl;
  if (OpenSsl = '') or (CreateGUID(ID) <> 0) then Exit;
  ADir := IncludeTrailingPathDelimiter(GetTempDir) + 'duetto-' + GUIDToString(ID);
  if not CreateDir(ADir) then Exit;
  ADir := IncludeTrailingPathDelimiter(ADir);
  try
    Cnf := TStringList.Create;
    try
      Cnf.Add('[req]');
      Cnf.Add('distinguished_name = req_dn');
      Cnf.Add('[req_dn]');
      Cnf.Add('[ca_ext]');
      Cnf.Add('basicConstraints = critical, CA:TRUE');
      Cnf.Add('keyUsage = critical, keyCertSign, cRLSign');
      Cnf.Add('[ext]');
      // Cover both hostname matching and literal IP verification.
      Cnf.Add('subjectAltName = DNS:localhost, DNS:127.0.0.1, IP:127.0.0.1');
      Cnf.Add('basicConstraints = CA:FALSE');
      Cnf.Add('keyUsage = digitalSignature, keyEncipherment');
      Cnf.Add('extendedKeyUsage = serverAuth');
      Cnf.SaveToFile(ADir + 'leaf.cnf');
    finally
      Cnf.Free;
    end;
    Result := NewRoot('ca') and NewLeaf('') and NewLeaf('2') and NewRoot('other-ca');
  finally
    if not Result then RemoveTlsIdentity(ADir);
  end;
end;

{$ifdef LINUX}

const
  // Deliberately at lwpt's floor so a 512 KiB message is chopped into
  // ~30 input windows: every one of them exercises the accepted-prefix
  // re-offer path, and a single lost, duplicated or reordered byte
  // would break the record stream outright.
  TlsInputHighWater = 17 * 1024;
  TlsOutputCapacity = 17 * 1024;
  // Short enough to assert against inside a battery, long enough that a
  // loaded CI box cannot trip it with a real handshake.
  TlsHandshakeDeadlineMs = 700;
  TlsInboundBudget = 20 * 1024;
  TlsBigEchoBytes = 512 * 1024;
  TlsCloseBoundMs = 4000;
  // Bytes pipelined immediately behind the close frame in the
  // RST-safety check. Sized against two bounds: comfortably more than
  // one clamped read window (TlsInputHighWater), so the server cannot
  // have consumed them all before its drain begins and they are
  // genuinely UNREAD when it closes; and small enough to sit in the
  // loopback socket buffers, so the probe's own write never blocks.
  TlsClosePipelineBytes = 128 * 1024;
  // Backpressure probe: a deliberately tiny receive buffer on the
  // client side so the SERVER's socket backs up after a few kilobytes
  // of echo, which is what stalls its decryption and fills the
  // encrypted-input window. The burst total stays far below the
  // send-side headroom (server receive buffer plus client send buffer)
  // so the probe's own write never blocks against the paused server.
  TlsBurstRecvBuf = 64 * 1024;
  TlsBurstLeadSize = 256 * 1024;
  TlsBurstTailCount = 8;
  TlsBurstTailSize = 4096;
  // MSG_NOSIGNAL: the flood probe keeps writing into a socket the
  // server is entitled to drop mid-write, and SIGPIPE would kill the
  // battery instead of failing a check.
  TlsSendFlags = $4000;

// setenv, not the RTL: OpenSSL reads SSL_CERT_FILE through libc getenv
// when SSL_CTX_set_default_verify_paths loads the trust store, so the
// value has to land in the C environment (and before the first client
// TLS use, which is why the whole section runs after it).
function C_setenv(AName: PAnsiChar; AValue: PAnsiChar;
  AOverwrite: Integer): Integer; cdecl; external name 'setenv';
function C_unsetenv(AName: PAnsiChar): Integer; cdecl;
  external name 'unsetenv';
function C_getenv(AName: PAnsiChar): PAnsiChar; cdecl; external name 'getenv';

// Raw TLS probe. TWSClient closes its socket as part of Close(), so an
// orderly TLS shutdown is invisible from there; this speaks the
// opening handshake and the frame layer directly over lwpt's client
// TLS so the close_notify can be observed.
function TlsProbeWrite(var ATls: TTransportSecurityConnection;
  const AData: RawByteString): Boolean;
begin
  Result := TransportSecurityWrite(ATls, @AData[1], Length(AData)) =
    Length(AData);
end;

function TlsProbeHandshake(var ATls: TTransportSecurityConnection;
  APort: Word): TBytes;
var
  Req, Raw: RawByteString;
  Buf: array[0..4095] of Byte;
  Got, HdrEnd: Integer;
begin
  Result := nil;
  Req := ClientBuildRequest('127.0.0.1:' + IntToStr(APort), '/',
    ClientGenerateKey, False);
  if not TlsProbeWrite(ATls, Req) then
    raise Exception.Create('tls probe: handshake send failed');
  Raw := '';
  repeat
    Got := TransportSecurityRead(ATls, Buf, SizeOf(Buf));
    if Got <= 0 then raise Exception.Create('tls probe: connection lost');
    SetLength(Raw, Length(Raw) + Got);
    Move(Buf[0], Raw[Length(Raw) - Got + 1], Got);
    HdrEnd := HandshakeFindEnd(Raw);
  until HdrEnd > 0;
  if Pos('101', Copy(Raw, 1, 16)) = 0 then
    raise Exception.Create('tls probe: no 101');
  SetLength(Result, Length(Raw) - HdrEnd);
  if Length(Result) > 0 then
    Move(Raw[HdrEnd + 1], Result[0], Length(Result));
end;

// True when the peer's TLS layer shut down in an orderly way: lwpt's
// blocking read returns 0 on close_notify and RAISES on a reset or a
// bare FIN, so this is exactly the distinction the check needs.
function TlsProbeSawCloseNotify(var ATls: TTransportSecurityConnection): Boolean;
var
  Buf: array[0..255] of Byte;
begin
  try
    Result := TransportSecurityRead(ATls, Buf, SizeOf(Buf)) = 0;
  except
    Result := False;
  end;
end;

// One burst message, distinct per index so a reordered or duplicated
// echo cannot pass the compare.
function TlsBurstPayload(AIndex, ASize: Integer): RawByteString;
var
  I: Integer;
begin
  SetLength(Result, ASize);
  for I := 1 to ASize do
    Result[I] := AnsiChar(Byte((AIndex * 7 + I * 31 + 13) and $FF));
end;

// Verify the next echoes, in order, against the payloads their indices
// generate. Used by the backpressure probe, where every byte has to
// come back exactly once and in sequence across an input pause.
function TlsProbeVerifyEchoes(var ATls: TTransportSecurityConnection;
  const ALeftover: TBytes; const ASizes: array of Integer): Boolean;
var
  Buf: TBytes;
  Len, Got, Used: NativeInt;
  H: TWSFrameHeader;
  R: TWSParseResult;
  Index: Integer;
  Want: RawByteString;
begin
  Buf := Copy(ALeftover);
  Len := Length(Buf);
  Index := 0;
  while Index <= High(ASizes) do
  begin
    R := ParseFrameHeader(PByte(Buf), Len, H);
    if (R = wprOK) and (Len - H.HeaderLen >= H.PayloadLen) then
    begin
      Used := H.HeaderLen;
      if H.Opcode = WS_OP_BINARY then
      begin
        Want := TlsBurstPayload(Index, ASizes[Index]);
        if (H.PayloadLen <> ASizes[Index]) or
          (not CompareMem(@Buf[Used], @Want[1], ASizes[Index])) then
          Exit(False);
        Inc(Index);
      end;
      Delete(Buf, 0, Used + H.PayloadLen);
      Dec(Len, Used + H.PayloadLen);
      Continue;
    end;
    if R = wprProtocolError then Exit(False);
    SetLength(Buf, Len + 65536);
    Got := TransportSecurityRead(ATls, PWSByteSpan(@Buf[Len])^, 65536);
    if Got <= 0 then Exit(False);
    Len := Len + Got;
    SetLength(Buf, Len);
  end;
  Result := True;
end;

// Structural FIN-vs-RST discriminator on the raw fd, read AFTER lwpt's
// TLS layer has already reported close_notify. A bare recv returns 0 for
// an orderly FIN and -1 (ECONNRESET) for a reset, so this is the
// deterministic signal the close_notify checks need on top of the racy
// "SSL_read returned 0": a server that turned the FIN into an RST (failed
// to drain unread input) shows the reset here even when the buffered
// close_notify was read first. A short receive timeout is armed so the
// call can never block — a peer that sends neither reads as "not an
// orderly close" rather than hanging the battery.
function RawSawOrderlyFin(AFd: Tsocket): Boolean;
var
  B: array[0..15] of Byte;
  TV: TInteropTimeVal;
begin
  TV.Seconds := 2;
  TV.Microseconds := 0;
  fpSetSockOpt(AFd, SOL_SOCKET, SO_RCVTIMEO, @TV, SizeOf(TV));
  Result := fpRecv(AFd, @B[0], SizeOf(B), 0) = 0;
end;

// A well-formed TLS handshake byte stream that never completes, for the
// inbound-budget probe. It is a run of valid handshake records (content
// type 0x16, a TLS 1.0 record version — the widest a server accepts
// before it has picked one — each at the 16 KiB record ceiling) carrying
// a single ClientHello whose declared length is larger than the stream
// ever delivers. OpenSSL accepts every record at the record layer and
// buffers the partial ClientHello in WANT_READ: no content-type or
// record-length parse error is reachable, so a server that drops this
// connection can only be enforcing the inbound byte budget — which is
// exactly what the probe needs to distinguish the budget from a lucky
// parse failure. Returns at least AMinBytes bytes, rounded up to whole
// records (never fewer than two, so more than one clamped read window
// must accrue before the budget can fire).
function TlsHandshakeFlood(AMinBytes: Integer): TBytes;
const
  RecordBody = 16384;            // TLS record payload ceiling (2^14)
  RecordSize = 5 + RecordBody;
var
  Records, Total, R, Off, I: Integer;
  MsgLen: Cardinal;
begin
  Records := (AMinBytes + RecordSize - 1) div RecordSize;
  if Records < 2 then Records := 2;
  Total := Records * RecordSize;
  SetLength(Result, Total);
  // Declared one whole record beyond everything the stream carries, so
  // the ClientHello is provably never complete however far the server
  // reads before the budget stops it.
  MsgLen := Cardinal((Records + 1) * RecordBody);
  Off := 0;
  for R := 0 to Records - 1 do
  begin
    Result[Off] := $16;          // handshake record
    Result[Off + 1] := $03;      // record version TLS 1.0
    Result[Off + 2] := $01;
    Result[Off + 3] := RecordBody shr 8;
    Result[Off + 4] := RecordBody and $FF;
    Inc(Off, 5);
    if R = 0 then
    begin
      Result[Off] := $01;        // ClientHello handshake type
      Result[Off + 1] := Byte((MsgLen shr 16) and $FF);
      Result[Off + 2] := Byte((MsgLen shr 8) and $FF);
      Result[Off + 3] := Byte(MsgLen and $FF);
      for I := 4 to RecordBody - 1 do
        Result[Off + I] := Byte((R * 31 + I * 7) and $FF);
    end
    else
      for I := 0 to RecordBody - 1 do
        Result[Off + I] := Byte((R * 31 + I * 7) and $FF);
    Inc(Off, RecordBody);
  end;
end;

{$endif}

// WSINTEROP_REQUIRE_TLS turns a skipped wss section into a hard failure —
// the CI knob (see the header) that stops server-TLS coverage from
// silently evaporating on a runner that is meant to exercise it.
function TlsRequired: Boolean;
begin
  Result := GetEnvironmentVariable('WSINTEROP_REQUIRE_TLS') <> '';
end;

// ---------------------------------------------------------------------------
// Concurrent-connections stress section
// ---------------------------------------------------------------------------
// 33 client threads against the one server instance — 28 echo workers
// looping connect / single echo / pipelined burst / clean close, 4
// abrupt-drop workers killing raw sockets mid-conversation (no closing
// handshake), and one pusher thread Posting server-initiated messages
// into every live connection while the clients are reading. Framing
// keeps the two streams distinguishable — binary frames are echoes, text
// frames are pushes — so each worker verifies its echo payloads
// round-trip intact and in order while push serials stay consecutive per
// connection.
//
// No timing assertions: the wall-clock budget and the cycle caps only
// bound how long the loops run (whichever ends first), and the only
// failure clock is a generous stall limit so a wedged stream fails
// instead of hanging CI. Payloads are derived from (seed, cycle,
// message index) rather than a random source — reproducible given the
// same cycle, though which payloads a run actually sends depends on how
// many cycles the budget allowed.
//
// Known-benign flake under Rosetta-translated x86_64 Linux (OrbStack /
// UTM amd64 machines on Apple Silicon): recv/send intermittently fail
// with EFAULT on provably valid single-owner buffers, surfacing here as
// "connection closed mid-echo (code 1005)" or "EWSClient: not
// connected" at a few-percent-per-run rate. Diagnosed 2026-08-11: the
// same binary logged EFAULT only under Rosetta; zero occurrences on
// native macOS and on native arm64 Linux sharing the *same kernel* as
// the Rosetta VM, and Rosetta has documented non-atomic mmap behaviour
// that corrupts process memory maps (colima#1452). Not a duetto bug —
// run the battery natively when it matters.

const
  StressEchoWorkerCount = 28;
  StressDropWorkerCount = 4;
  StressLingerCount = 4;
  StressBudgetMs = 3000;
  StressBurstLen = 4;
  StressReadSliceMs = 1000;
  StressStallLimitMs = 30000;
  StressConnectAttempts = 5;
  StressPayloadMin = 64;
  StressPayloadSpread = 1400;
  // Connection-churn caps. Every cleanly closed loopback connection
  // parks a TIME_WAIT entry for 2*MSL (30 s on macOS) in the same
  // ~16 k ephemeral-port range both ends share, so uncapped reconnect
  // cycles make connect() fail process-wide a few consecutive runs
  // later. The caps keep a whole run under ~1 k such entries; the
  // drop workers contribute none (RST via SO_LINGER 0).
  StressEchoCycleCap = 30;
  StressDropCycleCap = 150;
  StressDropPauseMs = 5;
  // Whole-section watchdog: storm budget plus generous headroom for a
  // slow CI VM. Purely a wedge detector, never a speed assertion.
  StressWatchdogMs = StressBudgetMs + 120000;
  StressPushTail: RawByteString = 'duetto-push';

type
  // Holds connection references from OnOpen until OnClientClose returns
  // — exactly the window the TWSConnection.Post lifetime contract
  // allows. PushSweep Posts while holding the lock: a connection
  // dropping concurrently blocks in HandleClose until the sweep ends,
  // so the reference stays allocated, and the server re-validates it
  // against its registry anyway (a stale Post is silently discarded).
  TStressTracker = class
  private
    FLock: TCriticalSection;
    FConns: array of TWSConnection;
    FCount: Integer;
  public
    constructor Create;
    destructor Destroy; override;
    procedure HandleOpen(AConn: TWSConnection);
    procedure HandleClose(AConn: TWSConnection);
    procedure PushToConn(AConn: TWSConnection);
    procedure PushSweep;
    procedure Clear;
  end;

  TStressWorker = class(TThread)
  public
    // Points at the main thread's deadline, written immediately after
    // the last worker starts so the wall-clock budget covers the window
    // in which every worker is actually running (a worker scheduled late
    // would otherwise burn its budget before its first cycle). Read per
    // iteration. Unsynchronised on purpose: whatever a torn read on a
    // 32-bit leg yields (including a value off by 2^32 ms if the low
    // dword wraps between the two writes), the loops stay bounded by
    // the cycle caps and the repeat-until guarantees one cycle, and
    // nothing asserts on elapsed time — so no torn value can produce a
    // false failure.
    DeadlinePtr: PQWord;
    Cycles: Integer;
    Ok: Boolean;
    FailMsg: string;
    procedure MarkFailed(const AMsg: string);
  end;

  TStressEchoWorker = class(TStressWorker)
  private
    FNextPushSerial: NativeUInt;
    function BuildPayload(AMsgIdx: Integer): TBytes;
    procedure VerifyPush(const AData: TBytes);
    procedure EchoRound(ACli: TWSClient; ACount: Integer;
      var AMsgIdx: Integer);
  public
    Seed: Integer;
    Url: string;
    Pushes: Integer;
    // Push-stream correctness is tracked apart from echo correctness so
    // a serial violation composes into the push check instead of failing
    // the echo check line.
    PushOk: Boolean;
    PushFailMsg: string;
    // Decremented on exit; the pusher and the drop workers use it to
    // leave once there is no echo traffic left to race.
    LiveEchoPtr: PLongInt;
    procedure MarkPushFailed(const AMsg: string);
    procedure Execute; override;
  end;

  TStressDropWorker = class(TStressWorker)
  public
    Seed: Integer;
    Port: Word;
    // Caught transient failures (loopback churn). Reported, not fatal —
    // only a consecutive streak fails the worker.
    TransientTotal: Integer;
    LiveEchoPtr: PLongInt;
    procedure Execute; override;
  end;

  TStressPusher = class(TThread)
  public
    Tracker: TStressTracker;
    DeadlinePtr: PQWord;
    LiveEchoPtr: PLongInt;
    Ok: Boolean;
    FailMsg: string;
    procedure Execute; override;
  end;

  // Converts a wedged server into a fast, attributable failure: a dead
  // accept path leaves TCP connects completing against the kernel
  // backlog while the 101 never arrives, which blocks the client's
  // unbounded Connect — and would hang the process (and a CI job)
  // until an external timeout with no output. If the section has not
  // signalled completion inside the watchdog bound, report and
  // hard-exit.
  TStressWatchdog = class(TThread)
  public
    // Written by the main thread, polled here. No atomics: the poll loop
    // reloads it after Sleep, an opaque call the compiler cannot hoist
    // the load across, and a missed update costs at most one 250 ms
    // slice — the flag only ever transitions False -> True.
    Done: PBoolean;
    Srv: TThread;   // the server thread, for FatalException on expiry
    // Last phase marker the main thread recorded. ShortString on
    // purpose: value semantics, no refcounted heap pointer, so a torn
    // cross-thread read garbles the text at worst instead of crashing.
    Phase: ^ShortString;
    procedure Execute; override;
  end;

// Connect with a bounded retry: loopback churn can drop the odd SYN or
// leave the ephemeral-port range momentarily tight; a persistent
// refusal still surfaces as the original exception.
function StressConnect(const AUrl: string): TWSClient;
var
  Attempt: Integer;
begin
  Attempt := 0;
  repeat
    Inc(Attempt);
    Result := TWSClient.Create;
    try
      Result.Connect(AUrl);
      Exit;
    except
      on E: EWSClient do
      begin
        FreeAndNil(Result);
        if Attempt >= StressConnectAttempts then raise;
        Sleep(10 * Attempt);
      end;
      // Anything else is not a retryable connect failure, but the client
      // is still ours until it is returned — free it, then let it out.
      on E: Exception do
      begin
        FreeAndNil(Result);
        raise;
      end;
    end;
  until False;
end;

{ TStressTracker }

constructor TStressTracker.Create;
begin
  inherited;
  FLock := TCriticalSection.Create;
end;

destructor TStressTracker.Destroy;
begin
  FLock.Free;
  inherited;
end;

procedure TStressTracker.HandleOpen(AConn: TWSConnection);
begin
  FLock.Acquire;
  try
    if FCount = Length(FConns) then
      SetLength(FConns, FCount + 32);
    FConns[FCount] := AConn;
    Inc(FCount);
  finally
    FLock.Release;
  end;
end;

procedure TStressTracker.HandleClose(AConn: TWSConnection);
var
  I: Integer;
begin
  FLock.Acquire;
  try
    for I := 0 to FCount - 1 do
      if FConns[I] = AConn then
      begin
        FConns[I] := FConns[FCount - 1];
        FConns[FCount - 1] := nil;
        Dec(FCount);
        Break;
      end;
  finally
    FLock.Release;
  end;
end;

// Runs on the connection's callback context, serialized with its
// OnMessage — so the per-connection serial can live lock-free in
// UserData, and the receiver can assert the serials it sees are exactly
// 0, 1, 2, ... for the lifetime of the connection.
procedure TStressTracker.PushToConn(AConn: TWSConnection);
var
  Serial: NativeUInt;
  Payload: RawByteString;
begin
  Serial := NativeUInt(AConn.UserData);
  AConn.UserData := Pointer(Serial + 1);
  Payload := 'P' + IntToStr(Serial) + ':' + StressPushTail;
  // False = dropped and freed mid-call; AConn is not touched again.
  AConn.SendText(@Payload[1], Length(Payload));
end;

procedure TStressTracker.PushSweep;
var
  I: Integer;
begin
  FLock.Acquire;
  try
    for I := 0 to FCount - 1 do
      FConns[I].Post(PushToConn);
  finally
    FLock.Release;
  end;
end;

// TWSServer.Destroy fires OnClientClose for connections still open,
// which takes them out of the tracker — but on Network.framework those
// arrive from the connection queues during Shutdown. Clearing first as
// well means a tracker that outlives the server never holds a freed
// pointer, whatever the transport's shutdown order; HandleClose
// tolerates the empty table.
procedure TStressTracker.Clear;
begin
  FLock.Acquire;
  try
    FConns := nil;
    FCount := 0;
  finally
    FLock.Release;
  end;
end;

{ TStressWorker }

procedure TStressWorker.MarkFailed(const AMsg: string);
begin
  if Ok then
  begin
    Ok := False;
    FailMsg := AMsg;
  end;
end;

{ TStressEchoWorker }

procedure TStressEchoWorker.MarkPushFailed(const AMsg: string);
begin
  if PushOk then
  begin
    PushOk := False;
    PushFailMsg := AMsg;
  end;
end;

function TStressEchoWorker.BuildPayload(AMsgIdx: Integer): TBytes;
var
  Len, J: Integer;
begin
  Len := StressPayloadMin +
    ((Seed * 131 + Cycles * 29 + AMsgIdx * 17) mod StressPayloadSpread);
  SetLength(Result, Len);
  for J := 0 to Len - 1 do
    Result[J] := Byte((Seed + Cycles * 31 + AMsgIdx * 7 + J * 13) and $FF);
end;

procedure TStressEchoWorker.VerifyPush(const AData: TBytes);
var
  I, Colon: Integer;
  SerialText: string;
  Serial: Int64;
begin
  Colon := 0;
  if (Length(AData) >= 2) and (AData[0] = Ord('P')) then
    for I := 1 to Length(AData) - 1 do
      if AData[I] = Ord(':') then
      begin
        Colon := I;
        Break;
      end;
  if Colon < 2 then
  begin
    MarkPushFailed('malformed push frame');
    Exit;
  end;
  SetLength(SerialText, Colon - 1);
  Move(AData[1], SerialText[1], Colon - 1);
  Serial := StrToInt64Def(SerialText, -1);
  if Serial <> Int64(FNextPushSerial) then
  begin
    MarkPushFailed(Format('push serial %s, expected %d',
      [SerialText, Int64(FNextPushSerial)]));
    // Resynchronise so one gap reports once instead of cascading.
    if Serial >= 0 then FNextPushSerial := NativeUInt(Serial) + 1;
    Exit;
  end;
  if (Length(AData) - Colon - 1 <> Length(StressPushTail)) or
    not CompareMem(@AData[Colon + 1], @StressPushTail[1],
      Length(StressPushTail)) then
  begin
    MarkPushFailed('push tail corrupt');
    Exit;
  end;
  Inc(FNextPushSerial);
  Inc(Pushes);
end;

// Send ACount pipelined binary messages, then read until every echo is
// back — intact and in order — verifying any text push that interleaves.
procedure TStressEchoWorker.EchoRound(ACli: TWSClient; ACount: Integer;
  var AMsgIdx: Integer);
var
  Sent: array of TBytes;
  I, GotCount: Integer;
  IsText: Boolean;
  Data: TBytes;
  LastEchoTick: QWord;
begin
  SetLength(Sent, ACount);
  for I := 0 to ACount - 1 do
  begin
    Sent[I] := BuildPayload(AMsgIdx + I);
    ACli.SendBinary(@Sent[I][0], Length(Sent[I]));
  end;
  GotCount := 0;
  // Wall clock since the last *echo*, not since the last message of any
  // kind: the pusher keeps text arriving on this connection throughout,
  // so a stall clock that any message resets — or one that only ticks on
  // read timeouts, which pushes prevent from ever happening — would let
  // a wedged echo stream hide behind live push traffic forever.
  LastEchoTick := GetTickCount64;
  while Ok and (GotCount < ACount) do
  begin
    case ACli.ReadMessage(IsText, Data, StressReadSliceMs) of
      wrrMessage:
        if IsText then
          VerifyPush(Data)
        else
        begin
          LastEchoTick := GetTickCount64;
          if (Length(Data) <> Length(Sent[GotCount])) or
            not CompareMem(@Data[0], @Sent[GotCount][0], Length(Data)) then
            MarkFailed(Format('echo corrupt (cycle %d, message %d)',
              [Cycles, AMsgIdx + GotCount]))
          else
            Inc(GotCount);
        end;
      wrrTimeout: ; // nothing readable this slice; the clock below judges
      wrrClosed:
        MarkFailed(Format('connection closed mid-echo (code %d)',
          [ACli.CloseCode]));
    end;
    if GetTickCount64 - LastEchoTick >= StressStallLimitMs then
      MarkFailed('echo stream stalled');
  end;
  Inc(AMsgIdx, ACount);
end;

procedure TStressEchoWorker.Execute;
var
  Cli: TWSClient;
  MsgIdx: Integer;
begin
  Ok := True;
  PushOk := True;
  try
    // repeat, not while: however late this thread is scheduled, it
    // completes at least one cycle, so Cycles = 0 means the worker never
    // ran rather than "the budget was already spent when it woke up".
    repeat
      Cli := StressConnect(Url);
      try
        FNextPushSerial := 0;
        MsgIdx := 0;
        EchoRound(Cli, 1, MsgIdx);
        if Ok then
          EchoRound(Cli, StressBurstLen, MsgIdx);
        if Ok then
        begin
          Cli.Close(1000, '');
          if not Cli.CloseReceived or (Cli.PeerCloseCode <> 1000) then
            MarkFailed(Format('clean close echoed %d, expected 1000',
              [Cli.PeerCloseCode]));
        end;
      finally
        Cli.Free;
      end;
      Inc(Cycles);
    until (not Ok) or (GetTickCount64 >= DeadlinePtr^) or
      (Cycles >= StressEchoCycleCap);
  except
    on E: Exception do
      MarkFailed(E.ClassName + ': ' + E.Message);
  end;
  InterlockedDecrement(LiveEchoPtr^);
end;

{ TStressDropWorker }

procedure TStressDropWorker.Execute;
var
  Fd: Tsocket;
  Payload: RawByteString;
  HardClose: TInteropLinger;
  Transient: Integer;
begin
  Ok := True;
  Transient := 0;
  // SO_LINGER 0 turns CloseSocket into a hard RST: the most abrupt
  // teardown TCP offers, and it parks no TIME_WAIT entries that would
  // starve the shared loopback port range across runs.
  HardClose.OnOff := 1;
  HardClose.Seconds := 0;
  repeat
    try
      Fd := RawConnect(Port);
      try
        fpSetSockOpt(Fd, SOL_SOCKET, SO_LINGER, @HardClose,
          SizeOf(HardClose));
        RawHandshake(Fd);
        if (Cycles and 1) = 0 then
        begin
          // Two echoes in flight when the socket dies; odd cycles die
          // straight after the 101 so teardown races the open path too.
          // A send that fails just means this peer died first — that
          // ends the cycle, it is not a battery failure.
          Payload := 'abrupt-' + IntToStr(Seed) + '-' + IntToStr(Cycles);
          if RawSendFrame(Fd, WS_OP_BINARY, Payload, True) then
            RawSendFrame(Fd, WS_OP_BINARY, Payload, True);
        end;
        // No closing handshake: the RST lands while the echoes (and any
        // pushes) are still in flight server-side.
      finally
        CloseSocket(Fd);
      end;
      Inc(Cycles);
      Transient := 0;
    except
      on E: Exception do
      begin
        // Loopback churn can drop the odd SYN or handshake read; only a
        // persistent streak is a failure.
        Inc(Transient);
        Inc(TransientTotal);
        if Transient >= StressConnectAttempts then
          MarkFailed(E.ClassName + ': ' + E.Message);
      end;
    end;
    Sleep(StressDropPauseMs);
    // Once the last echo worker is gone there is no live traffic left to
    // drop against; the deadline stays the upper bound.
  until (not Ok) or (GetTickCount64 >= DeadlinePtr^) or
    (Cycles >= StressDropCycleCap) or (LiveEchoPtr^ <= 0);
end;

{ TStressPusher }

procedure TStressPusher.Execute;
begin
  Ok := True;
  // Same guard as the other workers: an exception here would otherwise
  // sit in FatalException and read as a silent no-push run.
  try
    // Sweeping past the last echo worker's exit only pushes into the
    // linger connections; the deadline stays the upper bound.
    while (not Terminated) and (GetTickCount64 < DeadlinePtr^) and
      (LiveEchoPtr^ > 0) do
    begin
      Tracker.PushSweep;
      Sleep(1);
    end;
  except
    on E: Exception do
    begin
      Ok := False;
      FailMsg := E.ClassName + ': ' + E.Message;
    end;
  end;
end;

procedure TStressWatchdog.Execute;
var
  Waited: Integer;
begin
  Waited := 0;
  while Waited < StressWatchdogMs do
  begin
    Sleep(250);
    Inc(Waited, 250);
    if Done^ then Exit;
  end;
  if Done^ then Exit; // completion at the boundary is not an expiry
  WriteLn('FAIL - stress: watchdog expired after ', StressWatchdogMs,
    ' ms; section did not complete (wedged server, or pathological ',
    'slowness — per-worker diagnostics were discarded)');
  WriteLn('       phase: ', Phase^);
  if (Srv <> nil) and (Srv.FatalException <> nil) then
    WriteLn('       server thread died: ',
      Exception(Srv.FatalException).Message)
  else
    WriteLn('       server thread alive (no FatalException)');
  Flush(Output);
  // Raw process exit, not Halt: Halt runs unit finalization on this
  // secondary thread while the main thread is wedged inside the very
  // subsystem being finalized — the watchdog would hang exactly where
  // it is supposed to cut through. The diagnostics above are already
  // flushed, so there is nothing left worth unwinding for.
  {$ifdef WINDOWS}
  ExitProcess(2);
  {$else}
  fpExit(2);
  {$endif}
end;

// ---------------------------------------------------------------------------
// Egress backpressure probe (plaintext)
// ---------------------------------------------------------------------------

const
  // Eight 1 MiB echoes against a 64 KiB client receive buffer: on Linux
  // with the default net.ipv4.tcp_wmem ceiling (4 MiB) that is more than
  // the send buffer can absorb, so the epoll server's gather write goes
  // short mid-message. A host with a larger ceiling, and the other
  // platforms, run the same probe as a plain backpressure check.
  EgressCount = 8;
  EgressSize = 1024 * 1024;
  EgressRecvBuf = 64 * 1024;
  EgressStallMs = 300;
  ShutBoth = 2; // SHUT_RDWR / SD_BOTH

type
  // Writes the frames from its own thread, so the probe can stall its
  // reader without deadlocking against a transport that stops reading
  // while its output is backed up.
  TEgressSender = class(TThread)
  public
    Fd: Tsocket;
    Ok: Boolean;
    procedure Execute; override;
  end;

function EgressPayload(AIndex: Integer): RawByteString;
var
  I: Integer;
begin
  SetLength(Result, EgressSize);
  for I := 1 to EgressSize do
    Result[I] := AnsiChar((I * 13 + AIndex * 71) and $FF);
end;

// Blocking send of every byte (a 1 MiB frame need not go in one call);
// stops at the first failure, e.g. the socket shut down under it.
procedure TEgressSender.Execute;
var
  I: Integer;
  Wire: RawByteString;
  Off, Sent: NativeInt;
begin
  Ok := True;
  for I := 0 to EgressCount - 1 do
  begin
    Wire := BuildFrameBytes(WS_OP_BINARY, EgressPayload(I), True);
    Off := 0;
    while Off < Length(Wire) do
    begin
      Sent := fpSend(Fd, @Wire[Off + 1], Length(Wire) - Off, 0);
      if Sent <= 0 then
      begin
        Ok := False;
        Exit;
      end;
      Inc(Off, Sent);
    end;
  end;
end;

// Read exactly the EgressCount unmasked binary frames the server must
// send back and compare them byte for byte (headers, payloads, order).
// False on EOF / timeout or any mismatch.
function RawReadEgressEchoes(AFd: Tsocket; const ALeftover: TBytes): Boolean;
var
  Want: RawByteString;
  Buf: TBytes;
  Len, Got: NativeInt;
  I: Integer;
begin
  Want := '';
  for I := 0 to EgressCount - 1 do
    Want := Want + BuildFrameBytes(WS_OP_BINARY, EgressPayload(I), False);
  Buf := Copy(ALeftover);
  Len := Length(Buf);
  SetLength(Buf, Length(Want));
  while Len < Length(Want) do
  begin
    Got := fpRecv(AFd, @Buf[Len], Length(Want) - Len, 0);
    if Got <= 0 then Exit(False);
    Inc(Len, Got);
  end;
  Result := CompareMem(@Buf[0], @Want[1], Length(Want));
end;

// The epoll gather-write probe, as its own section.
procedure RunEgressSection(APort: Word; var AStressPhase: ShortString);
var
  Fd: Tsocket;
  Left: TBytes;
  Ok: Boolean;
  EgressSender: TEgressSender;
begin
  // --- server egress backpressure (plaintext) ----------------------------
  // A reader with a small receive buffer holds off while EgressCount
  // large frames go out: the server's echo overflows the socket, so (on
  // Linux, deterministically) its write goes short and the rest of that
  // frame — and every echo behind it — waits in the out queue for
  // OnSendReady. Everything must arrive intact and in order.
  AStressPhase := 'egress backpressure';
  Fd := RawConnectEx(APort, True, EgressRecvBuf);
  Left := RawHandshake(Fd);
  EgressSender := TEgressSender.Create(True);
  EgressSender.Fd := Fd;
  EgressSender.Start;
  Sleep(EgressStallMs);
  Ok := RawReadEgressEchoes(Fd, Left);
  // A failed read may leave the sender blocked in a full socket: shut it
  // down so WaitFor returns instead of waiting on the watchdog.
  if not Ok then
    fpShutdown(Fd, ShutBoth);
  EgressSender.WaitFor;
  Ok := Ok and EgressSender.Ok;
  EgressSender.Free;
  CloseSocket(Fd);
  Check(Ok, Format('%d x %d KiB echoed through a stalled reader, in order',
    [EgressCount, EgressSize div 1024]));
end;

// ---------------------------------------------------------------------------
// Client delivery ahead of a failing frame (duetto#72)
// ---------------------------------------------------------------------------

const
  FailingPeerMessage: RawByteString = 'Hello, world!';
  // Long enough for the client to be past its 101 read when the frames
  // land, so they reach it through the pump rather than the handshake
  // read. Either way the section asserts the same order.
  FailingPeerUpgradeGapMs = 200;

type
  // A one-shot raw server that plays Autobahn case 3.2 at TWSClient: it
  // answers the upgrade, then writes a valid text message, an RSV2 frame
  // and a ping in a single send — glued to the 101 when Pipelined — and
  // records every byte the client sends until the client hangs up.
  TFailingPeer = class(TThread)
  public
    Listener: Tsocket;
    Pipelined: Boolean;
    Received: RawByteString;
    Failure: string;
    procedure Execute; override;
  end;

  // TWSClient.OnMessage that counts and echoes — or, when told to, closes
  // or tries to read from inside the handler instead.
  TClientEcho = class
  public
    Calls: Integer;
    CloseInside, ReadInside: Boolean;
    procedure Echo(AClient: TWSClient; AText: Boolean; P: PByte;
      Len: NativeInt);
  end;

procedure TClientEcho.Echo(AClient: TWSClient; AText: Boolean; P: PByte;
  Len: NativeInt);
var
  S: RawByteString;
  IsText: Boolean;
  Data: TBytes;
begin
  Inc(Calls);
  if ReadInside then
    // Must raise: the read is in progress. The bounded form with nothing
    // queued or readable is the case that would otherwise return quietly.
    AClient.ReadMessage(IsText, Data, 0)
  else if CloseInside then
    AClient.Close(1000, 'handler done')
  else
  begin
    SetLength(S, Len);
    if Len > 0 then Move(P^, S[1], Len);
    AClient.SendText(S);
  end;
end;

procedure TFailingPeer.Execute;
var
  Fd: Tsocket;
  Raw, Frames, Bad: RawByteString;
  HS: TWSServerHandshake;
  Buf: array[0..4095] of Byte;
  Got: Integer;
  Eof: Boolean;
begin
  Fd := fpAccept(Listener, nil, nil);
  if Fd < 0 then
  begin
    Failure := 'accept failed';
    Exit;
  end;
  try
    Raw := '';
    repeat
      Got := fpRecv(Fd, @Buf[0], SizeOf(Buf), 0);
      if Got <= 0 then
      begin
        Failure := 'upgrade request lost';
        Exit;
      end;
      SetLength(Raw, Length(Raw) + Got);
      Move(Buf[0], Raw[Length(Raw) - Got + 1], Got);
    until HandshakeFindEnd(Raw) > 0;
    if not ServerParseRequest(Raw, False, HS) then
    begin
      Failure := 'upgrade request rejected: ' + HS.Failure;
      Exit;
    end;

    Bad := BuildFrameBytes(WS_OP_TEXT, FailingPeerMessage, False);
    Bad[1] := AnsiChar(Ord(Bad[1]) or $20); // RSV2: nothing negotiated it
    Frames := BuildFrameBytes(WS_OP_TEXT, FailingPeerMessage, False) + Bad +
      BuildFrameBytes(WS_OP_PING, FailingPeerMessage, False);
    Raw := ServerBuildResponse(HS);
    if Pipelined then
      Raw := Raw + Frames
    else
    begin
      fpSend(Fd, @Raw[1], Length(Raw), 0);
      Sleep(FailingPeerUpgradeGapMs);
      Raw := Frames;
    end;
    fpSend(Fd, @Raw[1], Length(Raw), 0);

    // Everything the client answers, up to its hang-up.
    Received := RawReadToEof(Fd, Eof);
  finally
    CloseSocket(Fd);
  end;
end;

// Split what a client sent into frames: opcode and unmasked payload each.
// False on a frame that is malformed, unmasked or cut short.
function SplitClientFrames(const ARaw: RawByteString;
  out AOpcodes: TBytes; out APayloads: array of RawByteString;
  out ACount: Integer): Boolean;
var
  Off: NativeInt;
  H: TWSFrameHeader;
  Body: RawByteString;
begin
  ACount := 0;
  SetLength(AOpcodes, 0);
  Off := 0;
  while Off < Length(ARaw) do
  begin
    if (ACount > High(APayloads)) or
       (ParseFrameHeader(@ARaw[Off + 1], Length(ARaw) - Off, H) <> wprOK) or
       (not H.Masked) or
       (Off + H.HeaderLen + NativeInt(H.PayloadLen) > Length(ARaw)) then
      Exit(False);
    Body := Copy(ARaw, Off + H.HeaderLen + 1, H.PayloadLen);
    if Body <> '' then
      ApplyMask(@Body[1], Length(Body), H.MaskKey, 0);
    SetLength(AOpcodes, ACount + 1);
    AOpcodes[ACount] := H.Opcode;
    APayloads[ACount] := Body;
    Inc(ACount);
    Inc(Off, H.HeaderLen + NativeInt(H.PayloadLen));
  end;
  Result := True;
end;

// A listening socket on 127.0.0.1 at a kernel-assigned port; -1 when
// any step fails (the socket is then already closed).
function OpenLoopbackListener(out APort: Word;
  ARecvBuf: LongInt = 0): Tsocket;
var
  SA: TInetSockAddr;
  Len: LongInt; // socklen_t on POSIX, int on WinSock: 32 bits on both
begin
  Result := fpSocket(AF_INET, SOCK_STREAM, 0);
  if Result < 0 then Exit(-1);
  if ARecvBuf > 0 then
    fpSetSockOpt(Result, SOL_SOCKET, SO_RCVBUF, @ARecvBuf, SizeOf(ARecvBuf));
  FillChar(SA, SizeOf(SA), 0);
  SA.sin_family := AF_INET;
  SA.sin_addr.s_addr := htonl($7F000001);
  Len := SizeOf(SA);
  if (fpBind(Result, @SA, SizeOf(SA)) <> 0) or (fpListen(Result, 1) <> 0) or
     (fpGetSockName(Result, @SA, @Len) <> 0) then
  begin
    CloseSocket(Result);
    Exit(-1);
  end;
  APort := ntohs(SA.sin_port);
end;

// One TWSClient with OnMessage against one TFailingPeer. The client must
// echo the valid message ahead of the 1002 close the RSV2 frame provokes,
// and answer nothing after it (no pong for the trailing ping).
procedure RunFailingPeerCase(APipelined: Boolean; const ALabel: string);
var
  Listener: Tsocket;
  PeerPort: Word;
  Peer: TFailingPeer;
  Handler: TClientEcho;
  Client: TWSClient;
  IsText: Boolean;
  Data: TBytes;
  Opcodes: TBytes;
  Payloads: array[0..3] of RawByteString;
  Count: Integer;
  Split: Boolean;
  ClientError: string;
begin
  Listener := OpenLoopbackListener(PeerPort);
  if Listener < 0 then
  begin
    Check(False, ALabel + ' (no loopback listener)');
    Exit;
  end;
  Peer := TFailingPeer.Create(True);
  Peer.Listener := Listener;
  Peer.Pipelined := APipelined;
  Peer.Start;
  Handler := TClientEcho.Create;
  ClientError := '';
  Client := TWSClient.Create;
  try
    try
      Client.OnMessage := Handler.Echo;
      Client.Connect(Format('ws://127.0.0.1:%d/', [PeerPort]));
      // With the handler set ReadMessage only pumps, until the failure.
      while Client.ReadMessage(IsText, Data) do ;
      Client.Close; // releases the socket: the peer sees its hang-up
    except
      on E: Exception do
        ClientError := E.ClassName + ': ' + E.Message;
    end;
  finally
    Client.Free;
  end;
  if ClientError <> '' then
  begin
    // The check below fails on it. A client that died before the peer
    // accepted would leave the peer in accept: a throwaway connection
    // releases it (it then fails on the empty request).
    WriteLn('       client: ', ClientError);
    try
      CloseSocket(RawConnectEx(PeerPort, False));
    except
      // the peer accepted earlier; nothing to release
    end;
  end;
  Peer.WaitFor;
  CloseSocket(Listener);

  Split := SplitClientFrames(Peer.Received, Opcodes, Payloads, Count);
  if Peer.Failure <> '' then
    WriteLn('       peer: ', Peer.Failure);
  Check((ClientError = '') and (Peer.Failure = '') and Split and (Count = 2) and
    (Handler.Calls = 1) and
    (Opcodes[0] = WS_OP_TEXT) and (Payloads[0] = FailingPeerMessage) and
    (Opcodes[1] = WS_OP_CLOSE) and (Length(Payloads[1]) >= 2) and
    (((Ord(Payloads[1][1]) shl 8) or Ord(Payloads[1][2])) = 1002),
    ALabel);
  Peer.Free;
  Handler.Free;
end;

// What the handler may do besides sending, against the echo server at
// AUrl: Close sends the close frame and the pumping ReadMessage sees the
// handshake through; ReadMessage (here the bounded form) raises and ends
// the connection.
procedure RunClientHandlerCalls(const AUrl: string);
var
  Handler: TClientEcho;
  Client: TWSClient;
  IsText, Raised: Boolean;
  Data: TBytes;
begin
  Handler := TClientEcho.Create;
  Client := TWSClient.Create;
  try
    Handler.CloseInside := True;
    Client.OnMessage := Handler.Echo;
    Client.Connect(AUrl);
    Client.SendText('close from the handler');
    while Client.ReadMessage(IsText, Data) do ;
    Check((Handler.Calls = 1) and (not Client.Open) and
      Client.CloseReceived and (Client.PeerCloseCode = 1000),
      'client Close inside OnMessage completes through the pumping read');
  finally
    Client.Free;
  end;

  Handler.Calls := 0;
  Handler.CloseInside := False;
  Handler.ReadInside := True;
  Client := TWSClient.Create;
  try
    Client.OnMessage := Handler.Echo;
    Client.Connect(AUrl);
    Client.SendText('read from the handler');
    Raised := False;
    try
      // Bounded, so a handler that returned quietly fails the check
      // below instead of parking the battery on the idle connection.
      Client.ReadMessage(IsText, Data, 2000);
    except
      on EWSClient do Raised := True;
    end;
    Check(Raised and (Handler.Calls = 1) and (not Client.Open),
      'client ReadMessage inside OnMessage raises and ends the connection');
  finally
    Client.Free;
    Handler.Free;
  end;
end;

procedure RunClientDeliverySection(const AUrl: string;
  var AStressPhase: ShortString);
begin
  // --- client OnMessage ahead of a failing frame (Autobahn 3.2) ----------
  AStressPhase := 'client delivery before a failing frame';
  RunFailingPeerCase(False,
    'client OnMessage echo leaves before the RSV2 close 1002');
  RunFailingPeerCase(True,
    'client OnMessage echo of a message pipelined behind the 101 ' +
    'leaves before the RSV2 close 1002');
  RunClientHandlerCalls(AUrl);
end;

// ---------------------------------------------------------------------------
// Client robustness section (duetto#44)
// ---------------------------------------------------------------------------
// TWSClient against local peers that misbehave on purpose: one that hangs
// up and resets while the client sends (with SIGPIPE back at its default
// action, so a missing MSG_NOSIGNAL / SO_NOSIGPIPE kills the battery), a
// socket held pending for the connect timeout, one that
// accepts and stays silent (handshake timeout), one that never echoes
// the close (Close timeout), a plaintext peer behind wss:// (Connect
// raises EWSClient), a signal landing in a blocking read (EINTR), and
// reconnects that must not inherit the previous connection's queue or
// socket. The mid-stream TLS failures live in the wss section, which has
// the TLS server they need.

const
  RobustTimeoutMs = 400;
  // Upper slack on every timeout check, for a loaded CI box. The lower
  // bound is what proves the timeout, not an early failure, ended the
  // call.
  RobustSlackMs = 2500;
  RobustPeerMessage: RawByteString = 'from the first peer';
  RobustDelayMs = 300;
  RobustSendAttempts = 64;
  RobustPeerEndMs = 2000;
  RobustPeerReadMs = 5000;

type
  // A one-shot raw peer. It accepts one connection and, except in
  // rpmHangUpAtOnce and the TLS stalls, answers the upgrade. rpmHangUp closes,
  // rpmSilent says nothing more, rpmMessage sends one text message after
  // DelayMs (and, with Gate set, once Gate^ > 0), rpmAnswerClose sends
  // one when the client's close frame arrives instead of echoing it.
  // Every mode but the hang-ups then reads until the client goes away,
  // so Finished says the client released its socket.
  TRobustPeerMode = (rpmHangUpAtOnce, rpmHangUp, rpmSilent, rpmMessage,
    rpmAnswerClose, rpmSilentTls, rpmPartialTls, rpmGreeting, rpmHeaderLimit,
    rpmHeaderOverflow, rpmBufferedClose, rpmEmptyClose, rpmOtherClose,
    rpmFragments, rpmBadFragment, rpmTruncatedFragment);

  TRobustPeer = class(TThread)
  private
    function UpgradeBytes(const AHS: TWSServerHandshake): RawByteString;
    procedure CheckAnswers(const AWire: RawByteString);
  public
    Listener: Tsocket;
    Mode: TRobustPeerMode;
    DelayMs: Integer;
    Gate: PLongInt;
    Failure: string;
    // The upgrade request as read, and its parsed Host and target.
    Request: RawByteString;
    RequestHost, RequestTarget: string;
    procedure Execute; override;
  end;

  EInteropHandlerRaise = class(Exception);

  TRaisingHandler = class
  public
    procedure Fail(AClient: TWSClient; AText: Boolean; P: PByte;
      Len: NativeInt);
    procedure FailFragment(AClient: TWSClient; AText, AFirst, AFinal: Boolean;
      P: PByte; Len: NativeInt);
  end;

procedure TRaisingHandler.Fail(AClient: TWSClient; AText: Boolean;
  P: PByte; Len: NativeInt);
begin
  raise EInteropHandlerRaise.Create('handler raised on purpose');
end;

procedure TRaisingHandler.FailFragment(AClient: TWSClient;
  AText, AFirst, AFinal: Boolean; P: PByte; Len: NativeInt);
begin
  Fail(AClient, AText, P, Len);
end;

// Send the 101 and the first frames together. Keep TCP open until the
// client releases it, so an extra read after Close would have to time out.
function TRobustPeer.UpgradeBytes(const AHS: TWSServerHandshake): RawByteString;
const
  Prefix = 'X-Pad: ';
var
  Size: Integer;
begin
  Result := ServerBuildResponse(AHS);
  case Mode of
    rpmGreeting, rpmHeaderLimit, rpmHeaderOverflow:
      begin
        Size := 64000;
        if Mode = rpmHeaderLimit then Size := 65536;
        if Mode = rpmHeaderOverflow then Size := 65537;
        Insert(Prefix + StringOfChar('x', Size - Length(Result) -
          Length(Prefix) - 2) + #13#10, Result, Length(Result) - 1);
        if Mode <> rpmHeaderOverflow then
          Result := Result + BuildFrameBytes(WS_OP_BINARY, StringOfChar('b', 4096), False);
      end;
    rpmBufferedClose:
      Result := Result + BuildFrameBytes(WS_OP_TEXT, 'OK', False) +
        BuildFrameBytes(WS_OP_CLOSE, #$03#$E8'bye', False);
    rpmEmptyClose: Result := Result + BuildFrameBytes(WS_OP_CLOSE, '', False);
    rpmFragments:
      // U+00E9 across a Ping, then compressed "Hello" from RFC 7692.
      Result := Result + #$01#1#$C3#$89#1'p'#$80#1#$A9 +
        #$C1#7#$F2#$48#$CD#$C9#$C9#$07#$00 +
        BuildFrameBytes(WS_OP_CLOSE, #$03#$E8, False);
    rpmBadFragment: Result := Result + #$01#1#$C3#$80#1'x';
    rpmTruncatedFragment: Result := Result + #$01#1#$C3#$80#0;
  end;
end;

procedure TRobustPeer.CheckAnswers(const AWire: RawByteString);
var
  Ops: TBytes;
  Payloads: array[0..1] of RawByteString;
  N: Integer;
begin
  if not (Mode in [rpmBufferedClose, rpmFragments, rpmBadFragment,
      rpmTruncatedFragment]) then Exit;
  if not SplitClientFrames(AWire, Ops, Payloads, N) or (N = 0) or
     (Ops[N - 1] <> WS_OP_CLOSE) then
    Failure := 'missing client Close'
  else if Mode in [rpmBadFragment, rpmTruncatedFragment] then
  begin
    if Copy(Payloads[N - 1], 1, 2) <> #$03#$EF then Failure := 'expected 1007';
  end
  else if Copy(Payloads[N - 1], 1, 2) <> #$03#$E8 then
    Failure := 'expected Close echo 1000'
  else if (Mode = rpmFragments) and ((N <> 2) or (Ops[0] <> WS_OP_PONG) or
          (Payloads[0] <> 'p')) then Failure := 'missing interleaved Pong';
end;

function SendAllRaw(ASock: Tsocket; P: PByte; ALen: Integer): Boolean;
var
  Sent, W: Integer;
begin
  Sent := 0;
  while Sent < ALen do
  begin
    W := fpSend(ASock, P + Sent, ALen - Sent, 0);
    if W <= 0 then Exit(False);
    Inc(Sent, W);
  end;
  Result := True;
end;

procedure TRobustPeer.Execute;
var
  Fd: Tsocket;
  Raw: RawByteString;
  HS: TWSServerHandshake;
  Buf: array[0..4095] of Byte;
  Got: Integer;
  Eof: Boolean;
begin
  Fd := fpAccept(Listener, nil, nil);
  if Fd < 0 then
  begin
    Failure := 'accept failed';
    Exit;
  end;
  // Bounded reads: a client that leaks its socket fails a check instead
  // of parking this thread, and the battery, for good.
  RawSetTimeout(Fd, SO_RCVTIMEO, RobustPeerReadMs);
  try
    if Mode = rpmHangUpAtOnce then Exit;
    if Mode in [rpmSilentTls, rpmPartialTls] then
    begin
      // Observe an actual ClientHello before stalling. Even when the
      // socket becomes readable it may lack the rest of the TLS record.
      Got := fpRecv(Fd, @Buf[0], SizeOf(Buf), 0);
      if (Got <= 0) or (Buf[0] <> $16) then
        Failure := 'expected a TLS ClientHello'
      else if Mode = rpmPartialTls then
      begin
        Raw := #$16#$03;
        if fpSend(Fd, @Raw[1], Length(Raw), 0) <> Length(Raw) then
          Failure := 'could not send the partial TLS record';
      end;
      RawReadToEof(Fd, Eof);
      Exit;
    end;
    Raw := '';
    repeat
      Got := fpRecv(Fd, @Buf[0], SizeOf(Buf), 0);
      if Got <= 0 then
      begin
        Failure := 'upgrade request lost';
        Exit;
      end;
      SetLength(Raw, Length(Raw) + Got);
      Move(Buf[0], Raw[Length(Raw) - Got + 1], Got);
    until HandshakeFindEnd(Raw) > 0;
    Request := Raw;
    if not ServerParseRequest(Raw, Mode = rpmFragments, HS) then
    begin
      Failure := 'upgrade request rejected: ' + HS.Failure;
      Exit;
    end;
    RequestHost := HS.Host;
    RequestTarget := HS.Path;
    Raw := UpgradeBytes(HS);
    if (Length(Raw) > 0) and not SendAllRaw(Fd, @Raw[1], Length(Raw)) then
    begin
      Failure := 'upgrade response lost';
      Exit;
    end;
    if Mode = rpmHangUp then Exit;
    if Mode = rpmMessage then
    begin
      Sleep(DelayMs);
      Got := 0;
      while (Gate <> nil) and (Gate^ = 0) and (Got < RobustPeerReadMs) do
      begin
        Sleep(10);
        Inc(Got, 10);
      end;
      RawSendFrame(Fd, WS_OP_TEXT, RobustPeerMessage, False);
    end;
    if (Mode = rpmAnswerClose) and
       (fpRecv(Fd, @Buf[0], SizeOf(Buf), 0) > 0) then
      RawSendFrame(Fd, WS_OP_TEXT, RobustPeerMessage, False);
    if (Mode = rpmOtherClose) and
       (fpRecv(Fd, @Buf[0], SizeOf(Buf), 0) > 0) then
      RawSendFrame(Fd, WS_OP_CLOSE, #$03#$E9'leaving', False);
    CheckAnswers(RawReadToEof(Fd, Eof));
  finally
    CloseSocket(Fd);
  end;
end;

function AsText(const AData: TBytes): RawByteString;
begin
  SetLength(Result, Length(AData));
  if Length(AData) > 0 then Move(AData[0], Result[1], Length(AData));
end;

// Polls rather than WaitFor, which may only run once per thread.
function WaitFinished(AThread: TThread; ABoundMs: Integer): Boolean;
var
  Deadline: QWord;
begin
  Deadline := GetTickCount64 + QWord(ABoundMs);
  while not AThread.Finished and (GetTickCount64 < Deadline) do
    Sleep(10);
  Result := AThread.Finished;
end;

function StartRobustPeer(AMode: TRobustPeerMode; out AListener: Tsocket;
  out APort: Word): TRobustPeer;
begin
  AListener := OpenLoopbackListener(APort);
  if AListener < 0 then
    raise Exception.Create('no loopback listener');
  Result := TRobustPeer.Create(True);
  Result.Listener := AListener;
  Result.Mode := AMode;
  Result.DelayMs := RobustDelayMs;
  Result.Start;
end;

// True when APeer succeeded within ABoundMs. Either way it is waited for and
// freed with its listener: a client that never reached it leaves it in
// accept, and a throwaway connection releases it.
function FinishRobustPeer(APeer: TRobustPeer; AListener: Tsocket;
  APort: Word; ABoundMs: Integer): Boolean;
begin
  Result := WaitFinished(APeer, ABoundMs);
  if not Result then
  try
    CloseSocket(RawConnectEx(APort, False));
  except
    // the peer accepted earlier; the client going away releases it
  end;
  APeer.WaitFor;
  if APeer.Failure <> '' then
  begin
    WriteLn('       peer: ', APeer.Failure);
    Result := False;
  end;
  APeer.Free;
  CloseSocket(AListener);
end;

// Connect, timed. AError is '' on success, else the exception, class
// included, so a check can tell EWSClient from anything else escaping.
function TimedConnect(AClient: TWSClient; const AUrl: string;
  out AError: string): Integer;
var
  Start: QWord;
begin
  AError := '';
  Start := WSMonotonicMs;
  try
    AClient.Connect(AUrl);
  except
    on E: Exception do AError := E.ClassName + ': ' + E.Message;
  end;
  Result := Integer(WSMonotonicMs - Start);
end;

function WithinTimeout(AElapsedMs, ATimeoutMs: Integer): Boolean;
begin
  // A few ms of clock granularity below the bound, slack above.
  Result := (AElapsedMs >= ATimeoutMs - 20) and
    (AElapsedMs <= ATimeoutMs + RobustSlackMs);
end;

// A peer that hangs up, then resets on the client's next bytes: the send
// after that one fails with EPIPE, and without MSG_NOSIGNAL (Linux) or
// SO_NOSIGPIPE (Darwin) the kernel raises SIGPIPE. The battery ignores
// SIGPIPE process-wide, so the check restores the default action around
// itself: a regression kills the battery instead of passing quietly.
procedure RunClientResetSendCase;
var
  Peer: TRobustPeer;
  Listener: Tsocket;
  PeerPort: Word;
  Client: TWSClient;
  Error, Escaped: string;
  Sends: Integer;
  IsText: Boolean;
  Data: TBytes;
begin
  Peer := StartRobustPeer(rpmHangUp, Listener, PeerPort);
  Client := TWSClient.Create;
  Escaped := '';
  Sends := 0;
  {$ifdef UNIX}
  fpSignal(SIGPIPE, SignalHandler(SIG_DFL));
  {$endif}
  try
    TimedConnect(Client, Format('ws://127.0.0.1:%d/', [PeerPort]), Error);
    // Hung up: the client's first bytes draw the reset.
    WaitFinished(Peer, RobustPeerEndMs);
    try
      while (Error = '') and Client.Open and (Sends < RobustSendAttempts) do
      begin
        Client.SendText('into a peer that hung up');
        Inc(Sends);
        Sleep(10); // let the reset land before the next send
      end;
    except
      on E: Exception do Escaped := E.ClassName + ': ' + E.Message;
    end;
  finally
    {$ifdef UNIX}
    fpSignal(SIGPIPE, SignalHandler(SIG_IGN));
    {$endif}
  end;
  if Error <> '' then WriteLn('       connect: ', Error);
  if Escaped <> '' then WriteLn('       send: ', Escaped);
  Check((Error = '') and (Escaped = '') and (Sends >= 1) and
    (not Client.Open) and (not Client.ReadMessage(IsText, Data)),
    'client: sends into a peer that hung up and reset end the connection ' +
    'without raising, and SIGPIPE at its default action leaves the ' +
    'process alive');
  Client.Free;
  FinishRobustPeer(Peer, Listener, PeerPort, 0);
end;

// Connect completion means writable or failed. A listening loopback
// socket with no peers stays neither, independent of whether the local
// kernel drops a SYN, resets a client or accepts past the backlog limit.
// Verify that precondition before handing each descriptor to the real
// poll/select loop. The last endpoint dials the live listener normally.
type
  TPendingRace = class(TWSConnectRace)
  public
    PendingCount, Started: Integer;
    FailFirst: Boolean;
    FirstLaunch, LastLaunch: QWord;
  protected
    function StartAttempt(AIndex, AFamily: Integer; AAddress: PWSConnectAddress;
      ALength: Integer; out ASock: TWSPlatformSocket;
      out AErr: string): TWSConnectAttempt; override;
  end;

function TPendingRace.StartAttempt(AIndex, AFamily: Integer;
  AAddress: PWSConnectAddress; ALength: Integer; out ASock: TWSPlatformSocket;
  out AErr: string): TWSConnectAttempt;
var
  Pending: Tsocket;
  UnusedPort: Word;
begin
  Inc(Started);
  LastLaunch := WSMonotonicMs;
  if AIndex = 0 then FirstLaunch := LastLaunch;
  if AIndex >= PendingCount then
    Exit(inherited StartAttempt(AIndex, AFamily, AAddress, ALength, ASock, AErr));
  ASock := WSSocketInvalid;
  if FailFirst then
  begin
    AErr := 'immediate failure';
    Exit(wcaFailed);
  end;
  Pending := OpenLoopbackListener(UnusedPort);
  if Pending < 0 then raise Exception.Create('no pending socket');
  if WaitSocket(Pending, True, 0) <> 0 then
  begin
    CloseSocket(Pending);
    raise Exception.Create('pending socket already writable or failed');
  end;
  ASock := Pending;
  Result := wcaPending;
end;

procedure RunClientConnectTimeoutCase;
var
  Race: TPendingRace;
  Winner: TWSPlatformSocket;
  Error: string;
  Started: QWord;
  Elapsed: Integer;
begin
  Race := TPendingRace.Create;
  try
    Race.PendingCount := 1;
    Error := '';
    Started := WSMonotonicMs;
    try
      Winner := Race.ConnectEndpoints(['127.0.0.1'], [1], RobustTimeoutMs);
      CloseSocketHandle(Winner);
    except
      on E: EWSClientConnect do Error := E.Message;
    end;
    Elapsed := Integer(WSMonotonicMs - Started);
    Check((Race.Started = 1) and (Pos('timed out', Error) > 0) and
      WithinTimeout(Elapsed, RobustTimeoutMs),
      Format('client: pending socket times out after %d ms (observed %d ms)',
        [RobustTimeoutMs, Elapsed]));
  finally
    Race.Free;
  end;
end;

procedure RunFallbackCase(APending, ABudget, AMinimum, AMaximum: Integer;
  AFailFirst: Boolean; const ALabel: string);
var
  Race: TPendingRace;
  Listener: Tsocket;
  LivePort: Word;
  Winner: TWSPlatformSocket;
  Hosts: array of string;
  Ports: array of Word;
  I, Elapsed: Integer;
  Ok: Boolean;
begin
  Listener := OpenLoopbackListener(LivePort);
  if Listener < 0 then
  begin
    Check(False, ALabel + ' (no listener)');
    Exit;
  end;
  Race := TPendingRace.Create;
  try
    Race.PendingCount := APending;
    Race.FailFirst := AFailFirst;
    SetLength(Hosts, APending + 1);
    SetLength(Ports, APending + 1);
    for I := 0 to APending do
    begin
      Hosts[I] := '127.0.0.1';
      Ports[I] := LivePort;
    end;
    Ok := False;
    try
      Winner := Race.ConnectEndpoints(Hosts, Ports, ABudget);
      try
        Elapsed := Integer(Race.LastLaunch - Race.FirstLaunch);
        Ok := (Race.Started = APending + 1) and
          (Elapsed >= AMinimum) and (Elapsed < AMaximum) and
          (WaitSocket(Listener, False, 200) > 0);
        WriteLn('       fallback after ', Elapsed, ' ms, launches ', Race.Started);
      finally
        CloseSocketHandle(Winner);
      end;
    except
      on E: Exception do WriteLn('       ', E.Message);
    end;
    Check(Ok, ALabel);
  finally
    Race.Free;
    CloseSocket(Listener);
  end;
end;

{$ifdef LINUX}
// Linux also drops new SYNs when the accept queue is full. Keep both
// completed sockets open and check the real client against that stall.
procedure RunBacklogTimeoutCase;
var
  Listener: Tsocket;
  Port: Word;
  Fillers: array[0..1] of TWSPlatformSocket;
  I, Elapsed: Integer;
  Client: TWSClient;
  Error: string;
begin
  Listener := OpenLoopbackListener(Port);
  if Listener < 0 then
  begin
    Check(False, 'client: no backlog listener');
    Exit;
  end;
  for I := 0 to High(Fillers) do Fillers[I] := WSSocketInvalid;
  Client := TWSClient.Create;
  try
    for I := 0 to High(Fillers) do
      Fillers[I] := WSClientConnectEndpoints(['127.0.0.1'], [Port], RobustTimeoutMs);
    Client.ConnectTimeoutMs := RobustTimeoutMs;
    Client.HandshakeTimeoutMs := 1;
    Elapsed := TimedConnect(Client, Format('ws://127.0.0.1:%d/', [Port]), Error);
    Check((Pos('EWSClient: connect to', Error) = 1) and
      (Pos('timed out', Error) > 0) and WithinTimeout(Elapsed, RobustTimeoutMs),
      'client: ConnectTimeoutMs bounds a Linux backlog stall');
  finally
    Client.Free;
    for I := 0 to High(Fillers) do
      if Fillers[I] <> WSSocketInvalid then CloseSocketHandle(Fillers[I]);
    CloseSocket(Listener);
  end;
end;
{$endif}

// TCP completes from the listener's backlog; nobody ever answers.
procedure RunClientHandshakeTimeoutCase;
var
  Listener: Tsocket;
  ListenPort: Word;
  Client: TWSClient;
  Error: string;
  Elapsed: Integer;
begin
  Listener := OpenLoopbackListener(ListenPort);
  if Listener < 0 then
  begin
    Check(False, 'client: handshake timeout (no loopback listener)');
    Exit;
  end;
  Client := TWSClient.Create;
  try
    Client.HandshakeTimeoutMs := RobustTimeoutMs;
    Elapsed := TimedConnect(Client,
      Format('ws://127.0.0.1:%d/', [ListenPort]), Error);
  finally
    Client.Free;
  end;
  CloseSocket(Listener);
  WriteLn('       connect: ', Error, ' (', Elapsed, ' ms)');
  Check((Pos('EWSClient', Error) = 1) and (Pos('timed out', Error) > 0) and
    WithinTimeout(Elapsed, RobustTimeoutMs),
    Format('client: HandshakeTimeoutMs %d bounds the wait for a 101 from a ' +
    'silent listener', [RobustTimeoutMs]));
end;

procedure RunTlsHandshakeStall(AMode: TRobustPeerMode; const ALabel: string);
var
  Peer: TRobustPeer;
  Listener: Tsocket;
  PeerPort: Word;
  Client: TWSClient;
  Error: string;
  Elapsed: Integer;
  Released: Boolean;
begin
  Peer := StartRobustPeer(AMode, Listener, PeerPort);
  Client := TWSClient.Create;
  try
    Client.HandshakeTimeoutMs := RobustTimeoutMs;
    Elapsed := TimedConnect(Client, Format('wss://127.0.0.1:%d/', [PeerPort]), Error);
    // The failed Connect must release its socket before the client is freed.
    Released := FinishRobustPeer(Peer, Listener, PeerPort, RobustPeerEndMs);
    WriteLn('       connect: ', Error, ' (', Elapsed, ' ms)');
    Check(Released and (not Client.Open) and
      (Pos('EWSClient', Error) = 1) and (Pos('timed out', Error) > 0) and
      WithinTimeout(Elapsed, RobustTimeoutMs), ALabel);
  finally
    Client.Free;
  end;
end;

// lwpt's TLS handshake fails against a peer that hangs up instead of
// answering the ClientHello; Connect must raise EWSClient, not lwpt's
// ETransportSecurityError, and leave nothing open.
procedure RunClientTlsHandshakeFailureCase;
var
  Peer: TRobustPeer;
  Listener: Tsocket;
  PeerPort: Word;
  Client: TWSClient;
  Error: string;
begin
  Peer := StartRobustPeer(rpmHangUpAtOnce, Listener, PeerPort);
  Client := TWSClient.Create;
  try
    TimedConnect(Client, Format('wss://127.0.0.1:%d/', [PeerPort]), Error);
    WriteLn('       connect: ', Error);
    Check((Pos('EWSClient', Error) = 1) and (Pos('TLS', Error) > 0) and
      (not Client.Open),
      'client: a TLS handshake failure raises EWSClient out of Connect');
  finally
    Client.Free;
  end;
  FinishRobustPeer(Peer, Listener, PeerPort, 0);
end;

// The peer takes the close frame and never answers it.
procedure RunClientCloseTimeoutCase;
var
  Peer: TRobustPeer;
  Listener: Tsocket;
  PeerPort: Word;
  Client: TWSClient;
  Error, Escaped: string;
  Start: QWord;
  Elapsed: Integer;
  Released: Boolean;
begin
  Peer := StartRobustPeer(rpmSilent, Listener, PeerPort);
  Client := TWSClient.Create;
  Escaped := '';
  try
    Client.CloseTimeoutMs := RobustTimeoutMs;
    TimedConnect(Client, Format('ws://127.0.0.1:%d/', [PeerPort]), Error);
    Start := GetTickCount64;
    try
      Client.Close;
    except
      on E: Exception do Escaped := E.ClassName + ': ' + E.Message;
    end;
    Elapsed := Integer(GetTickCount64 - Start);
    Released := FinishRobustPeer(Peer, Listener, PeerPort, RobustPeerEndMs);
    WriteLn('       close: ', Elapsed, ' ms ', Error, Escaped);
    Check((Error = '') and (Escaped = '') and (not Client.Open) and
      (Client.CloseCode = 1000) and (not Client.CloseReceived) and
      (Client.PeerCloseCode = 1006) and
      WithinTimeout(Elapsed, RobustTimeoutMs) and Released,
      Format('client: CloseTimeoutMs %d bounds Close against a peer that ' +
      'never echoes, and the socket is released', [RobustTimeoutMs]));
  finally
    Client.Free;
  end;
end;

// OnMessage raising while Close waits for the echo: the exception comes
// out of Close, but only after the socket has been released.
procedure RunClientCloseRaiseCase;
var
  Peer: TRobustPeer;
  Listener: Tsocket;
  PeerPort: Word;
  Handler: TRaisingHandler;
  Client: TWSClient;
  Error: string;
  Raised, Released: Boolean;
begin
  Peer := StartRobustPeer(rpmAnswerClose, Listener, PeerPort);
  Handler := TRaisingHandler.Create;
  Client := TWSClient.Create;
  Raised := False;
  try
    Client.OnMessage := Handler.Fail;
    TimedConnect(Client, Format('ws://127.0.0.1:%d/', [PeerPort]), Error);
    try
      Client.Close;
    except
      on EInteropHandlerRaise do Raised := True;
    end;
    Released := FinishRobustPeer(Peer, Listener, PeerPort, RobustPeerEndMs);
    if Error <> '' then WriteLn('       connect: ', Error);
    Check((Error = '') and Raised and Released and (not Client.Open),
      'client: OnMessage raising during Close propagates only after the ' +
      'socket is released');
  finally
    Client.Free;
    Handler.Free;
  end;
end;

// Echoes queued during Close stay readable after it, and the next
// Connect drops whatever is still undrained: the first read on the new
// connection is the new peer's.
procedure RunClientReconnectQueueCase(const AUrl: string);
var
  Client: TWSClient;
  IsText, Kept: Boolean;
  Data: TBytes;
begin
  Client := TWSClient.Create;
  try
    try
      Client.Connect(AUrl);
      Client.SendText('stale one');
      Client.SendText('stale two');
      Client.SendText('stale three');
      Client.Close; // the echoes queue while Close waits for its own
      Kept := Client.ReadMessage(IsText, Data) and
        (AsText(Data) = 'stale one');
      Client.Connect(AUrl);
      Client.SendText('fresh');
      Check(Kept and Client.ReadMessage(IsText, Data) and
        (AsText(Data) = 'fresh'),
        'client: messages queued before Close stay readable, and a ' +
        'reconnect drops the rest: the first read is the new peer''s');
      Client.Close;
    except
      on E: Exception do
        Check(False, 'client: reconnect queue case raised ' +
          E.ClassName + ': ' + E.Message);
    end;
  finally
    Client.Free;
  end;
end;

// A raising callback ends the connection inside ReadMessage and leaves
// its socket for the next Connect to release: the old peer must see the
// client go away, and the new connection must work.
procedure RunClientReconnectAfterRaiseCase(const AUrl: string; AFragments: Boolean);
var
  Peer: TRobustPeer;
  Listener: Tsocket;
  PeerPort: Word;
  Handler: TRaisingHandler;
  Client: TWSClient;
  IsText, Raised, Released, Echoed: Boolean;
  Data: TBytes;
  Error: string;
begin
  Peer := StartRobustPeer(rpmMessage, Listener, PeerPort);
  Handler := TRaisingHandler.Create;
  Client := TWSClient.Create;
  Raised := False;
  Echoed := False;
  try
    if AFragments then Client.OnFragment := Handler.FailFragment
    else Client.OnMessage := Handler.Fail;
    // Usually delivered by ReadMessage, or by Connect if both reads coalesce.
    TimedConnect(Client, Format('ws://127.0.0.1:%d/', [PeerPort]), Error);
    Raised := Pos('EInteropHandlerRaise:', Error) = 1;
    if Error = '' then
      try
        Client.ReadMessage(IsText, Data, RobustDelayMs + RobustSlackMs);
      except
        on EInteropHandlerRaise do Raised := True;
      end;
    Raised := Raised and not Client.Open and not Client.CloseReceived;
    if AFragments then Client.OnFragment := nil
    else Client.OnMessage := nil;
    TimedConnect(Client, AUrl, Error);
    Released := FinishRobustPeer(Peer, Listener, PeerPort, RobustPeerEndMs);
    if Error = '' then
    begin
      Client.SendText('after the raise');
      Echoed := Client.ReadMessage(IsText, Data) and
        (AsText(Data) = 'after the raise');
      Client.Close;
    end
    else
      WriteLn('       reconnect: ', Error);
    if AFragments then
      Check(Raised and Released and Echoed,
        'client: a reconnect after a raising OnFragment releases the old socket and works')
    else
      Check(Raised and Released and Echoed,
        'client: a reconnect after a raising OnMessage releases the old socket and works');
  finally
    Client.Free;
    Handler.Free;
  end;
end;

{$ifdef UNIX}
function C_pthread_kill(AThread: TThreadID; ASignal: cint): cint; cdecl;
  external 'c' name 'pthread_kill';

var
  RobustSignals: LongInt = 0;

procedure RobustSignalHandler(ASignal: cint); cdecl;
begin
  InterlockedIncrement(RobustSignals);
end;

type
  // Signals the battery's main thread a few times while it blocks in a
  // read. The handler is installed without SA_RESTART, so each one fails
  // the blocking recv with EINTR instead of resuming it.
  TRobustSignaller = class(TThread)
  public
    Target: TThreadID;
    procedure Execute; override;
  end;

procedure TRobustSignaller.Execute;
var
  I: Integer;
begin
  for I := 1 to 4 do
  begin
    Sleep(RobustDelayMs div 6);
    C_pthread_kill(Target, SIGUSR1);
  end;
end;

procedure RunClientInterruptedReadCase;
var
  Peer: TRobustPeer;
  Listener: Tsocket;
  PeerPort: Word;
  Signaller: TRobustSignaller;
  Client: TWSClient;
  Action, Prior: SigActionRec;
  IsText, Got: Boolean;
  Data: TBytes;
  Error: string;
begin
  FillChar(Action, SizeOf(Action), 0);
  Action.sa_handler := SigActionHandler(@RobustSignalHandler);
  Action.sa_flags := 0; // no SA_RESTART: the read sees EINTR
  fpSigAction(SIGUSR1, @Action, @Prior);
  RobustSignals := 0;
  Got := False;
  Peer := StartRobustPeer(rpmMessage, Listener, PeerPort);
  // The message waits for a delivered signal, so the read it ends is
  // one a signal has already interrupted.
  Peer.Gate := @RobustSignals;
  Client := TWSClient.Create;
  try
    TimedConnect(Client, Format('ws://127.0.0.1:%d/', [PeerPort]), Error);
    if Error = '' then
    begin
      Signaller := TRobustSignaller.Create(True);
      Signaller.Target := GetCurrentThreadId;
      Signaller.Start;
      // Unbounded: a blocking recv, which the signals interrupt before
      // the peer's message arrives.
      Got := Client.ReadMessage(IsText, Data) and
        (AsText(Data) = RobustPeerMessage);
      Signaller.WaitFor;
      Signaller.Free;
    end
    else
      WriteLn('       connect: ', Error);
  finally
    Client.Free;
    fpSigAction(SIGUSR1, @Prior, nil);
  end;
  FinishRobustPeer(Peer, Listener, PeerPort, 0);
  Check(Got and (RobustSignals > 0),
    Format('client: a blocking read interrupted by %d signals (EINTR) ' +
    'resumes and delivers the message', [RobustSignals]));
end;
{$endif}

type
  TClientFragments = class
  public
    Starts, Ends, Calls, Guards: Integer;
    Bytes: RawByteString;
    CompressedOnce: Boolean;
    procedure Receive(AClient: TWSClient; AText, AFirst, AFinal: Boolean;
      P: PByte; Len: NativeInt);
  end;

procedure TClientFragments.Receive(AClient: TWSClient;
  AText, AFirst, AFinal: Boolean; P: PByte; Len: NativeInt);
var
  IsText: Boolean;
  Data: TBytes;
  Old: Integer;
begin
  if not AText then raise Exception.Create('expected text fragment');
  Inc(Calls);
  if AFirst then Inc(Starts);
  if Calls = 1 then
  begin
    try
      AClient.ReadMessage(IsText, Data, 0);
    except
      on EWSClient do Inc(Guards);
    end;
    try
      AClient.Connect('ws://127.0.0.1/');
    except
      on EWSClient do Inc(Guards);
    end;
    try
      AClient.OnFragment := nil;
    except
      on EWSClient do Inc(Guards);
    end;
  end;
  Old := Length(Bytes);
  SetLength(Bytes, Old + Len);
  if Len > 0 then Move(P^, Bytes[Old + 1], Len);
  if AFinal then
  begin
    Inc(Ends);
    if Ends = 2 then CompressedOnce := AFirst and (Len = 5);
  end;
end;

procedure RunClientFragmentCase(AMode: TRobustPeerMode);
var
  Listener: Tsocket;
  Port: Word;
  Peer: TRobustPeer;
  Client: TWSClient;
  Sink: TClientFragments;
  Other: TRaisingHandler;
  IsText, Closed, Released: Boolean;
  Data: TBytes;
begin
  Peer := StartRobustPeer(AMode, Listener, Port);
  Client := TWSClient.Create;
  Sink := TClientFragments.Create;
  Other := TRaisingHandler.Create;
  try
    Client.OnMessage := Other.Fail;
    try
      Client.OnFragment := Sink.Receive;
    except
      on EWSClient do Inc(Sink.Guards);
    end;
    Client.OnMessage := nil;
    Client.OnFragment := Sink.Receive;
    try
      Client.OnMessage := Other.Fail;
    except
      on EWSClient do Inc(Sink.Guards);
    end;
    Client.Connect(Format('ws://127.0.0.1:%d/', [Port]), True);
    Closed := Client.ReadMessage(IsText, Data, RobustPeerEndMs) = wrrClosed;
    Client.Close;
    if AMode = rpmFragments then
      Check(Closed and (Sink.Guards = 5) and (Sink.Starts = 2) and
        (Sink.Ends = 2) and (Sink.Calls >= 3) and Sink.CompressedOnce and
        (Sink.Bytes = #$C3#$A9'Hello') and (Client.PeerCloseCode = 1000),
        'client: pre-connect fragments, split UTF-8, Ping, compressed message and guards')
    else if AMode = rpmBadFragment then
      Check(Closed and (Sink.Starts = 1) and (Sink.Ends = 0) and
        (Client.CloseCode = 1007) and not Client.CloseReceived and
        (Client.PeerCloseCode = 1006),
        'client: late invalid text never delivers a final fragment or a peer Close')
    else
      Check(Closed and (Sink.Starts = 1) and (Sink.Ends = 0) and
        (Client.CloseCode = 1007) and not Client.CloseReceived and
        (Client.PeerCloseCode = 1006),
        'client: truncated UTF-8 at FIN fails terminal validation with 1007');
  finally
    Client.Free;
    Sink.Free;
    Other.Free;
    Released := FinishRobustPeer(Peer, Listener, Port, RobustPeerEndMs);
    Check(Released, 'client: raw peer received the expected control frames');
  end;
end;

procedure RunClientGreetingCase(AMode: TRobustPeerMode; ASize: Integer);
var
  Listener: Tsocket;
  Port: Word;
  Peer: TRobustPeer;
  Client: TWSClient;
  Error: string;
  IsText: Boolean;
  Data: TBytes;
begin
  Peer := StartRobustPeer(AMode, Listener, Port);
  Client := TWSClient.Create;
  try
    TimedConnect(Client, Format('ws://127.0.0.1:%d/', [Port]), Error);
    if AMode = rpmHeaderOverflow then
      Check(not Client.Open and (Pos('handshake response too large', Error) > 0),
        'client: refuses a 65537-byte header')
    else
      Check((Error = '') and
        (Client.ReadMessage(IsText, Data, RobustPeerEndMs) = wrrMessage) and
        not IsText and (AsText(Data) = StringOfChar('b', 4096)),
        Format('client: a %d-byte header excludes the binary greeting', [ASize]));
  finally
    Client.Free;
    Check(FinishRobustPeer(Peer, Listener, Port, RobustPeerEndMs),
      'client: released the greeting socket');
  end;
end;

procedure RunClientPeerCloseCase(AMode: TRobustPeerMode);
var
  Listener: Tsocket;
  Port: Word;
  Peer: TRobustPeer;
  Client: TWSClient;
  IsText, Closed, Raised, Queued: Boolean;
  Data: TBytes;
begin
  Peer := StartRobustPeer(AMode, Listener, Port);
  Client := TWSClient.Create;
  try
    Client.Connect(Format('ws://127.0.0.1:%d/', [Port]));
    if AMode = rpmOtherClose then Client.Close(1000, 'done');
    Queued := (AMode = rpmBufferedClose) and
      (Client.ReadMessage(IsText, Data, RobustPeerEndMs) = wrrMessage) and
      IsText and (AsText(Data) = 'OK');
    Closed := (Client.ReadMessage(IsText, Data, RobustPeerEndMs) = wrrClosed)
      and not Client.Open;
    case AMode of
      rpmBufferedClose:
        begin
          Raised := False;
          try
            Client.SendText('too late');
          except
            on EWSClient do Raised := True;
          end;
          Check(Queued and Raised and Closed and Client.CloseReceived and
            (Client.PeerCloseCode = 1000) and (Client.PeerCloseReason = 'bye'),
            'client: greeting before Close survives, echo ends the pump before TCP EOF');
        end;
      rpmEmptyClose:
        Check(Closed and Client.CloseReceived and (Client.PeerCloseCode = 1005)
          and (Client.CloseCode = 1005), 'client: statusless Close is 1005');
      rpmHangUp:
        Check(Closed and not Client.CloseReceived and (Client.PeerCloseCode = 1006)
          and (Client.CloseCode = 1006), 'client: EOF without Close is 1006');
      rpmOtherClose:
        Check(Closed and Client.CloseReceived and (Client.PeerCloseCode = 1001) and
          (Client.PeerCloseReason = 'leaving') and (Client.CloseCode = 1000) and
          (Client.CloseReason = 'done'), 'client: keeps local and peer close results apart');
    end;
  finally
    Client.Free;
    Check(FinishRobustPeer(Peer, Listener, Port, RobustPeerEndMs),
      'client: peer verified closing exchange');
  end;
end;

procedure RunClientRobustnessSection(const AUrl: string;
  var AStressPhase: ShortString);
begin
  AStressPhase := 'client robustness';
  RunClientGreetingCase(rpmGreeting, 64000);
  RunClientGreetingCase(rpmHeaderLimit, 65536);
  RunClientGreetingCase(rpmHeaderOverflow, 65537);
  RunClientPeerCloseCase(rpmBufferedClose);
  RunClientPeerCloseCase(rpmEmptyClose);
  RunClientPeerCloseCase(rpmOtherClose);
  RunClientPeerCloseCase(rpmHangUp);
  RunClientFragmentCase(rpmFragments);
  RunClientFragmentCase(rpmBadFragment);
  RunClientFragmentCase(rpmTruncatedFragment);
  RunClientResetSendCase;
  RunClientConnectTimeoutCase;
  {$ifdef LINUX}
  RunBacklogTimeoutCase;
  {$endif}
  RunFallbackCase(1, 1200, 180, 900, False,
    'client: Happy Eyeballs v2 races a pending address');
  RunFallbackCase(1, 180, 60, 180, False,
    'client: Happy Eyeballs v2 shortens the stagger within a 180 ms budget');
  RunFallbackCase(9, 3500, 1800, 3500, False,
    'client: Happy Eyeballs v2 connects past nine pending slots');
  RunFallbackCase(1, 1000, 10, 250, True,
    'client: immediate failure still leaves 10 ms between launches');
  RunClientHandshakeTimeoutCase;
  RunClientTlsHandshakeFailureCase;
  RunClientCloseTimeoutCase;
  RunClientCloseRaiseCase;
  RunClientReconnectQueueCase(AUrl);
  RunClientReconnectAfterRaiseCase(AUrl, False);
  RunClientReconnectAfterRaiseCase(AUrl, True);
  {$ifdef UNIX}
  RunClientInterruptedReadCase;
  {$endif}
end;

// ---------------------------------------------------------------------------
// Client URL section (duetto#39)
// ---------------------------------------------------------------------------
// What TWSClient makes of a URL, observed on the wire: a URL carrying
// CR/LF is refused before any socket exists; userinfo is never sent; a
// query without a path requests '/?query'; the Host header carries a
// non-default port; and a bracketed IPv6 literal connects over AF_INET6
// to a server bound to ::1, with the literal bracketed in Host. The
// hostname section's ws://localhost check covers name resolution.

const
  UrlUserinfo = 'alice9:s3cr3t-pw';
  UrlProbe: RawByteString = 'over ::1';

type
  // OnUpgradeRequest hook that accepts everything and records the Host
  // and target of the last request, for the ::1 server.
  TUpgradeRecorder = class
  private
    FLock: TCriticalSection;
    FHost, FTarget: string;
  public
    constructor Create;
    destructor Destroy; override;
    function Accept(var AContext: TWSUpgradeContext): Boolean;
    procedure Snapshot(out AHost, ATarget: string);
  end;

constructor TUpgradeRecorder.Create;
begin
  inherited;
  FLock := TCriticalSection.Create;
end;

destructor TUpgradeRecorder.Destroy;
begin
  FLock.Free;
  inherited;
end;

function TUpgradeRecorder.Accept(var AContext: TWSUpgradeContext): Boolean;
begin
  FLock.Acquire;
  try
    FHost := AContext.Request.Host;
    FTarget := AContext.Request.Path;
  finally
    FLock.Release;
  end;
  Result := True;
end;

procedure TUpgradeRecorder.Snapshot(out AHost, ATarget: string);
begin
  FLock.Acquire;
  try
    AHost := FHost;
    ATarget := FTarget;
  finally
    FLock.Release;
  end;
end;

// One raw peer that accepts a single connection. The two URLs carrying
// CR/LF go first: had either reached a socket, the peer would have
// recorded its request instead of the one that follows.
procedure RunClientUrlRequestCase;
var
  Peer: TRobustPeer;
  Listener: Tsocket;
  PeerPort: Word;
  Client: TWSClient;
  PathError, HostError, Error, Host, Target: string;
  Request: RawByteString;
  Finished: Boolean;
begin
  Peer := StartRobustPeer(rpmSilent, Listener, PeerPort);
  Client := TWSClient.Create;
  Client.CloseTimeoutMs := 0; // the peer never echoes a close
  try
    TimedConnect(Client, Format('ws://127.0.0.1:%d/x', [PeerPort]) +
      #13#10'X-Injected: 1', PathError);
    TimedConnect(Client, Format('ws://127.0.0.1'#13#10'X-Injected: 1:%d/',
      [PeerPort]), HostError);
    TimedConnect(Client, Format('WS://%s@127.0.0.1:%d?x=1',
      [UrlUserinfo, PeerPort]), Error);
    Client.Close;
  finally
    Client.Free;
  end;
  Finished := WaitFinished(Peer, RobustPeerEndMs);
  Request := Peer.Request;
  Host := Peer.RequestHost;
  Target := Peer.RequestTarget;
  FinishRobustPeer(Peer, Listener, PeerPort, 0);

  Check((PathError =
    'EWSClient: control character or space in URL path or query') and
    (HostError = 'EWSClient: invalid character in URL host') and
    (Pos('X-Injected', Request) = 0),
    'client: a URL with CR/LF in its path or host raises EWSClient ' +
    'before connecting');
  if Error <> '' then WriteLn('       connect: ', Error);
  Check(Finished and (Error = '') and (Target = '/?x=1') and
    (Host = Format('127.0.0.1:%d', [PeerPort])),
    'client: WS:// with a query and no path requests /?x=1, ' +
    'Host carries the non-default port');
  // Target pins the request read as the one from the userinfo URL.
  Check(Finished and (Target = '/?x=1') and (Pos('alice9', Request) = 0) and
    (Pos('s3cr3t', Request) = 0) and
    (Pos('Authorization', Request) = 0),
    'client: URL userinfo is accepted and never sent');
end;

// True when this host can bind ::1 at all: the only condition under which
// the IPv6 case skips. A server that then fails to bind ::1 is a failure.
function IPv6LoopbackAvailable(out AReason: string): Boolean;
var
  Fd: Tsocket;
  SA: TInetSockAddr6;
begin
  Result := False;
  Fd := fpSocket(AF_INET6, SOCK_STREAM, 0);
  if Fd < 0 then
  begin
    AReason := 'no AF_INET6 sockets';
    Exit;
  end;
  FillChar(SA, SizeOf(SA), 0);
  SA.sin6_family := AF_INET6;
  SA.sin6_addr.u6_addr8[15] := 1; // ::1, port 0
  Result := fpBind(Fd, @SA, SizeOf(SA)) = 0;
  if not Result then AReason := 'cannot bind ::1';
  CloseSocket(Fd);
end;

// ws://[::1]:port/ against a server bound to ::1. A host without IPv6
// loopback says so on a skip line and moves on.
procedure RunClientUrlIPv6Case;
var
  Recorder: TUpgradeRecorder;
  Echoer: TEcho;
  SrvThread: TServerThread;
  Server: TWSServer;
  SrvPort: Word;
  Client: TWSClient;
  Error, Host, Target: string;
  Echoed, IsText: Boolean;
  Data: TBytes;
begin
  if not IPv6LoopbackAvailable(Error) then
  begin
    WriteLn('skip - client: IPv6 loopback unavailable (', Error,
      '); ws://[::1] not exercised');
    Exit;
  end;
  try
    Server := TWSServer.Create(0, True, 16 * 1024 * 1024, '::1');
  except
    on E: Exception do
    begin
      Check(False, 'client: a server binds ::1 (' + E.Message + ')');
      Exit;
    end;
  end;
  Recorder := TUpgradeRecorder.Create;
  Echoer := TEcho.Create;
  SrvThread := TServerThread.Create(True);
  SrvThread.Srv := Server;
  Server.OnMessage := Echoer.OnMsg;
  Server.OnUpgradeRequest := Recorder.Accept;
  SrvPort := Server.Port;
  Server.Start;
  SrvThread.Start;

  Client := TWSClient.Create;
  Echoed := False;
  try
    TimedConnect(Client, Format('ws://[::1]:%d/six?v=6', [SrvPort]), Error);
    if Error = '' then
    begin
      Client.SendText(UrlProbe);
      Echoed := (Client.ReadMessage(IsText, Data, 5000) = wrrMessage) and
        IsText and (AsText(Data) = UrlProbe);
      Client.Close(1000, 'done');
    end;
  finally
    Client.Free;
  end;
  Recorder.Snapshot(Host, Target);
  if Error <> '' then WriteLn('       connect: ', Error);
  Check((Error = '') and Echoed,
    'client: ws://[::1]:port/ connects over IPv6 to a ::1-bound server, echo');
  Check((Host = Format('[::1]:%d', [SrvPort])) and (Target = '/six?v=6'),
    'client: IPv6 literal stays bracketed in Host, with the port');

  SrvThread.Terminate;
  Server.Stop;
  SrvThread.WaitFor;
  Server.Free;
  SrvThread.Free;
  Recorder.Free;
  Echoer.Free;
end;

procedure RunClientUrlSection(var AStressPhase: ShortString);
begin
  AStressPhase := 'client URL section';
  RunClientUrlRequestCase;
  RunClientUrlIPv6Case;
end;

{$ifdef LINUX}
type
  // How TTlsCutRelay breaks the client's TLS stream once Cut becomes True:
  //   tcmGarbage:          send non-TLS bytes
  //   tcmReset:            hard TCP reset via SO_LINGER {1, 0}
  //   tcmCorruptThenReset: corrupt application-data record, FIN, then RST
  TTlsCutMode = (tcmGarbage, tcmReset, tcmCorruptThenReset);

  // Sits between a wss client and the TLS server, copying bytes both ways
  // until Cut; then breaks the client's TLS stream according to Mode.
  TTlsCutRelay = class(TThread)
  public
    Listener: Tsocket;
    UpstreamPort: Word;
    Cut: Boolean;
    Mode: TTlsCutMode;
    procedure Execute; override;
  end;

function RelayCopy(AFrom, ATo: Tsocket): Boolean;
var
  Buf: array[0..16383] of Byte;
  Got, Sent, Off: Integer;
begin
  Got := fpRecv(AFrom, @Buf[0], SizeOf(Buf), 0);
  if Got <= 0 then Exit(False);
  Off := 0;
  while Off < Got do
  begin
    Sent := fpSend(ATo, @Buf[Off], Got - Off, TlsSendFlags);
    if Sent <= 0 then Exit(False);
    Inc(Off, Sent);
  end;
  Result := True;
end;

procedure TTlsCutRelay.Execute;
var
  Down, Up: Tsocket;
  PFD: array[0..1] of TPollFd;
  Hard: TInteropLinger;
  Junk: RawByteString;
begin
  Down := fpAccept(Listener, nil, nil);
  if Down < 0 then Exit;
  Up := -1;
  try
    Up := RawConnectEx(UpstreamPort, False);
    while not Cut do
    begin
      PFD[0].fd := Down;
      PFD[0].events := POLLIN;
      PFD[0].revents := 0;
      PFD[1].fd := Up;
      PFD[1].events := POLLIN;
      PFD[1].revents := 0;
      if FpPoll(@PFD[0], 2, 50) <= 0 then Continue;
      if (PFD[0].revents <> 0) and not RelayCopy(Down, Up) then Exit;
      if (PFD[1].revents <> 0) and not RelayCopy(Up, Down) then Exit;
    end;
    case Mode of
      tcmCorruptThenReset:
      begin
        // Valid TLS application-data record header with 32 bytes of corrupt
        // ciphertext so OpenSSL decrypts, fails the tag check, and tries to
        // send a fatal alert inside SSL_read. First half-close with FIN so
        // the client socket enters TCP_CLOSE_WAIT, then send RST: on Linux
        // an RST in TCP_CLOSE_WAIT sets sk_err = EPIPE, so OpenSSL's very
        // first alert write inside SSL_read raises SIGPIPE unless guarded.
        Junk := #$17#$03#$03#$00#$20 + StringOfChar(#$AA, 32);
        fpSend(Down, @Junk[1], Length(Junk), TlsSendFlags);
        fpShutdown(Down, SHUT_WR);
        Sleep(30);
        Hard.OnOff := 1;
        Hard.Seconds := 0;
        fpSetSockOpt(Down, SOL_SOCKET, SO_LINGER, @Hard, SizeOf(Hard));
      end;
      tcmReset:
      begin
        Hard.OnOff := 1;
        Hard.Seconds := 0;
        fpSetSockOpt(Down, SOL_SOCKET, SO_LINGER, @Hard, SizeOf(Hard));
      end;
      tcmGarbage:
      begin
        Junk := 'this is no TLS record';
        fpSend(Down, @Junk[1], Length(Junk), TlsSendFlags);
      end;
    end;
  finally
    CloseSocket(Down);
    if Up >= 0 then CloseSocket(Up);
  end;
end;

// A wss session through the relay: one echo proves the path, then the
// relay breaks the stream according to AMode. Reading (garbage or
// corrupt+RST) or sending (reset) must end the connection through the
// client's own contract — wrrClosed, Open False — with no lwpt exception
// escaping ReadMessage, SendText or Close. When ADefaultSigPipe is True,
// SIGPIPE is temporarily restored to SIG_DFL to verify the per-thread
// TlsRead SIGPIPE shield (#79).
procedure RunClientTlsFailureCase(ATlsPort: Word; AMode: TTlsCutMode;
  const ALabel: string; ADefaultSigPipe: Boolean = False);
var
  Relay: TTlsCutRelay;
  Listener: Tsocket;
  RelayPort: Word;
  Client: TWSClient;
  Escaped: string;
  Echoed: Boolean;
  Res: TWSReadResult;
  Sends: Integer;
  IsText: Boolean;
  Data: TBytes;
begin
  Listener := OpenLoopbackListener(RelayPort);
  Relay := TTlsCutRelay.Create(True);
  Relay.Listener := Listener;
  Relay.UpstreamPort := ATlsPort;
  Relay.Mode := AMode;
  Relay.Start;
  Client := TWSClient.Create;
  Escaped := '';
  Echoed := False;
  Res := wrrTimeout;
  if ADefaultSigPipe then
    fpSignal(SIGPIPE, SignalHandler(SIG_DFL));
  try
    try
      Client.Connect(Format('wss://127.0.0.1:%d/', [RelayPort]));
      Client.SendText(RobustPeerMessage);
      Echoed := Client.ReadMessage(IsText, Data, 5000) = wrrMessage;
      Relay.Cut := True;
      if AMode <> tcmGarbage then
        WaitFinished(Relay, RobustPeerEndMs); // the reset has gone out
      if AMode = tcmReset then
      begin
        Sends := 0;
        while Client.Open and (Sends < RobustSendAttempts) do
        begin
          Client.SendText(RobustPeerMessage);
          Inc(Sends);
          Sleep(10);
        end;
      end;
      Res := Client.ReadMessage(IsText, Data, 5000);
      Client.Close;
    except
      on E: Exception do Escaped := E.ClassName + ': ' + E.Message;
    end;
    if Escaped <> '' then WriteLn('       client: ', Escaped);
    Check(Echoed and (Escaped = '') and (Res = wrrClosed) and
      (not Client.Open), ALabel);
  finally
    Client.Free;
    if ADefaultSigPipe then
      fpSignal(SIGPIPE, SignalHandler(SIG_IGN));
  end;
  if not Relay.Finished then
  try
    CloseSocket(RawConnectEx(RelayPort, False));
  except
    // the relay accepted earlier
  end;
  Relay.Cut := True;
  Relay.WaitFor;
  Relay.Free;
  CloseSocket(Listener);
end;
{$endif}

// ---------------------------------------------------------------------------

const
  HelloProbe: RawByteString = 'hello duetto';
  PipelinedMsgs: array[0..2] of RawByteString = ('one', 'two', 'three');
  LingerProbe: RawByteString = 'linger';

// --- resource limits -------------------------------------------------------
// A third server with every bound set tight enough to observe inside the
// battery: a peer that stalls, goes mute, idles, stops reading or arrives
// one too many must each be shed within its budget, and a live peer that
// merely says nothing must be kept by the keepalive.
// OnClientClose robustness: a raising handler must not leak the socket
// or the session object, nor escape Run, and a server destroyed with
// connections still open owes each of them its OnClientClose.
const
  // Two raw connections and one client before the Destroy check, then
  // the three held open.
  CloseSectionOpens = 6;
  CloseSectionBroadcasts = {$ifdef DARWIN} 0 {$else} 3 {$endif};
  // Raises reported to OnError: the two raising checks, then the three
  // Destroy-time ones. None may escape Run (or reach GCD on Darwin).
  CloseSectionErrors = 5;

procedure RunCloseHandlerSection(var AStressPhase: ShortString);
var
  Host: TCloseHost;
  EchoHost: TEcho;
  SrvT: TCatchingServerThread;
  Port: Word;
  Fd: Tsocket;
  Hard: TInteropLinger;
  Cli: array[0..2] of TWSClient;
  I: Integer;
  Eof, IsText: Boolean;
  Data: TBytes;
  Deadline: QWord;
begin
  AStressPhase := 'close-handler section';
  Host := TCloseHost.Create;
  EchoHost := TEcho.Create;
  SrvT := TCatchingServerThread.Create(True);
  SrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  SrvT.Srv.OnMessage := EchoHost.OnMsg;
  SrvT.Srv.OnOpen := Host.HandleOpen;
  SrvT.Srv.OnClientClose := Host.HandleClose;
  SrvT.Srv.OnError := Host.HandleError;
  Port := SrvT.Srv.Port;
  SrvT.Srv.Start;
  SrvT.Start;

  // The two raising-handler checks: the exception reaches OnError and
  // never Run — nor GCD on Network.framework, where it used to
  // terminate the process.
  Host.RaiseOnClose := True;
  // Server-side drop (a protocol violation) with a raising handler: the
  // socket must still be closed behind the close frame.
  Fd := RawUpgraded(Port);
  RawSendFrame(Fd, WS_OP_TEXT, 'unmasked', False);
  Check(ReadCloseCode(Fd, nil, nil) = 1002, 'violation -> 1002 (raising close handler)');
  RawReadToEof(Fd, Eof);
  CloseSocket(Fd);
  Check(Eof, 'raising OnClientClose on a server drop: socket still closed');

  // Peer reset with a raising handler: the server keeps serving.
  Hard.OnOff := 1;
  Hard.Seconds := 0;
  Fd := RawUpgraded(Port);
  fpSetSockOpt(Fd, SOL_SOCKET, SO_LINGER, @Hard, SizeOf(Hard));
  CloseSocket(Fd);
  Deadline := GetTickCount64 + 5000;
  while (Host.Errors < 2) and (GetTickCount64 < Deadline) do Sleep(10);
  Host.RaiseOnClose := False;
  Cli[0] := TWSClient.Create;
  Cli[0].Connect(Format('ws://127.0.0.1:%d/', [Port]));
  Cli[0].SendText(HelloProbe);
  Check((Host.Errors = 2) and (SrvT.Escaped = 0) and
    Cli[0].ReadMessage(IsText, Data) and (Length(Data) = Length(HelloProbe)),
    'both raising handlers reached OnError once each, not Run; ' +
    'the server still echoes');
  Cli[0].Close(1000, 'done');
  Cli[0].Free;

  // Destroy with three connections still open. Every OnOpen must get its
  // OnClientClose, and every handler raises. Off Darwin these run on
  // this thread after Shutdown, so every handler also broadcasts to the
  // others: their transport objects are gone, every send must report
  // the drop and every broadcast must finish. On Network.framework,
  // Shutdown's cancel delivers them as ordinary remote closes on the
  // connection queues instead, where a broadcast may still reach a
  // sibling that is not yet closed.
  for I := 0 to High(Cli) do
  begin
    Cli[I] := TWSClient.Create;
    Cli[I].Connect(Format('ws://127.0.0.1:%d/', [Port]));
    Cli[I].SendText(HelloProbe);
    Cli[I].ReadMessage(IsText, Data); // OnOpen has run
  end;
  // A graceful close from the earlier check may still be in flight:
  // settle the counters before Destroy is judged.
  Deadline := GetTickCount64 + 5000;
  while (Host.Closes < Host.Opens - Length(Cli)) and
    (GetTickCount64 < Deadline) do Sleep(10);
  Host.RaiseOnClose := True;
  {$ifndef DARWIN}
  Host.BroadcastOnClose := True;
  {$endif}
  AStressPhase := 'close-handler section: destroy';
  SrvT.Terminate;
  SrvT.Srv.Stop;
  SrvT.WaitFor;
  SrvT.Srv.Free;
  Check((Host.Opens = CloseSectionOpens) and (Host.Closes = Host.Opens) and
    (Host.SendsAccepted = 0) and (Host.Broadcasts = CloseSectionBroadcasts) and
    (Host.Errors = CloseSectionErrors) and (SrvT.Escaped = 0),
    Format('Destroy pairs every OnOpen with one OnClientClose; sends to any ' +
    'connection report the drop (opens %d, closes %d, sends taken %d, ' +
    'broadcasts finished %d, reported to OnError %d, escaped Run %d)',
    [Host.Opens, Host.Closes, Host.SendsAccepted, Host.Broadcasts, Host.Errors,
    SrvT.Escaped]));
  SrvT.Free;
  for I := 0 to High(Cli) do Cli[I].Free;
  Host.Free;
  EchoHost.Free;
end;

// --- handler faults ---------------------------------------------------------
// One raising handler costs only its connection: its peer sees 1011
// (OnClientClose has nothing left to close), OnError is handed that
// connection and that exception, a bystander connection still echoes
// afterwards, and nothing escapes Run — not even an OnError that
// rethrows what it was handed.
const
  // OnMessage, OnMessage with OnError rethrowing, OnOpen, OnOpen with
  // pipelined frame (#102), a Post proc, pipelined 3-frame mid-read raise
  // (#102), OnClientClose.
  FaultSectionCases = 7;
  // The bystander plus one connection per case.
  FaultSectionOpens = FaultSectionCases + 1;

// Send an HTTP WebSocket upgrade request with a masked text frame pipelined
// in the same write against a server whose OnOpen raises (#102): the server
// must return 101 + 1011 close frame and never deliver the pipelined frame.
function PipelinedOpenFaultCase(AHost: TFaultHost; APort: Word): Boolean;
var
  Fd: Tsocket;
  Req, Wire, Resp, Tail: RawByteString;
  Before, HdrEnd, CloseCode: Integer;
  R: TWSParseResult;
  H: TWSFrameHeader;
  Eof: Boolean;
begin
  Result := False;
  Before := AHost.Matched;
  Fd := RawConnect(APort);
  if Fd < 0 then Exit;
  try
    Req := ClientBuildRequest(Format('127.0.0.1:%d', [APort]), '/',
      ClientGenerateKey, False);
    Wire := Req + BuildFrameBytes(WS_OP_TEXT, 'after-fault', True);
    if fpSend(Fd, @Wire[1], Length(Wire), 0) <> Length(Wire) then Exit;
    Resp := RawReadToEof(Fd, Eof);
    HdrEnd := HandshakeFindEnd(Resp);
    if (HdrEnd <= 0) or (Pos(' 101 ', Copy(Resp, 1, 16)) = 0) then Exit;
    Tail := Copy(Resp, HdrEnd + 1, MaxInt);
    if Length(Tail) < 4 then Exit;
    R := ParseFrameHeader(PByte(@Tail[1]), Length(Tail), H);
    if (R <> wprOK) or (H.Opcode <> WS_OP_CLOSE) or (H.PayloadLen < 2) or
       (H.HeaderLen + NativeInt(H.PayloadLen) <> Length(Tail)) then
      Exit;
    CloseCode := (Ord(Tail[H.HeaderLen + 1]) shl 8) or Ord(Tail[H.HeaderLen + 2]);
    Result := Eof and (CloseCode = 1011) and
      (AHost.Matched = Before + 1) and (AHost.PipelinedAfterFault = 0);
  finally
    CloseSocket(Fd);
  end;
end;

// Build three masked client text frames into one raw buffer so a single
// socket send delivers them in one read: frame 1 echoes, frame 2 raises,
// frame 3 ('after-fault') must never be delivered (#102).
function PipelinedFaultCase(AHost: TFaultHost; APort: Word): Boolean;
var
  Fd: Tsocket;
  Wire, Resp, FirstPayload: RawByteString;
  Before: LongInt;
  R: TWSParseResult;
  H: TWSFrameHeader;
  Off, CloseCode: Integer;
  Eof, GotFirstEcho, GotClose1011: Boolean;
begin
  Result := False;
  Before := AHost.Matched;
  Fd := RawUpgraded(APort);
  if Fd < 0 then Exit;
  try
    Wire := BuildFrameBytes(WS_OP_TEXT, 'before-fault', True) +
      BuildFrameBytes(WS_OP_TEXT, FaultCueMessage, True) +
      BuildFrameBytes(WS_OP_TEXT, 'after-fault', True);
    if fpSend(Fd, @Wire[1], Length(Wire), 0) <> Length(Wire) then Exit;

    Resp := RawReadToEof(Fd, Eof);
    GotFirstEcho := False;
    GotClose1011 := False;
    Off := 0;
    while Off < Length(Resp) do
    begin
      R := ParseFrameHeader(PByte(@Resp[Off + 1]), Length(Resp) - Off, H);
      if R <> wprOK then Exit(False);
      if Off + H.HeaderLen + NativeInt(H.PayloadLen) > Length(Resp) then Exit(False);
      if H.Opcode = WS_OP_TEXT then
      begin
        if GotClose1011 or GotFirstEcho then Exit(False);
        FirstPayload := Copy(Resp, Off + H.HeaderLen + 1, H.PayloadLen);
        if FirstPayload <> 'before-fault' then Exit(False);
        GotFirstEcho := True;
      end
      else if (H.Opcode = WS_OP_CLOSE) and (H.PayloadLen >= 2) then
      begin
        if (not GotFirstEcho) or GotClose1011 then Exit(False);
        CloseCode := (Ord(Resp[Off + H.HeaderLen + 1]) shl 8) or
          Ord(Resp[Off + H.HeaderLen + 2]);
        if CloseCode <> 1011 then Exit(False);
        GotClose1011 := True;
      end
      else
        Exit(False);
      Inc(Off, H.HeaderLen + NativeInt(H.PayloadLen));
    end;
    Result := Eof and (Off = Length(Resp)) and GotFirstEcho and GotClose1011 and
      (AHost.Matched = Before + 1) and (AHost.PipelinedAfterFault = 0);
  finally
    CloseSocket(Fd);
  end;
end;

// One raising case on a fresh connection: send ACue ('' = none, the raise
// is OnOpen's), then expect the server's 1011 and exactly one more
// matching OnError — already counted, as OnError runs before the close
// frame is handed to the transport.
function FaultCase(AHost: TFaultHost; APort: Word;
  const ACue: RawByteString): Boolean;
var
  C: TWSClient;
  Before: LongInt;
  IsText: Boolean;
  Data: TBytes;
begin
  Before := AHost.Matched;
  C := TWSClient.Create;
  try
    C.Connect(Format('ws://127.0.0.1:%d/', [APort]));
    if ACue <> '' then C.SendText(ACue);
    Result := (not C.ReadMessage(IsText, Data)) and (C.CloseCode = 1011) and
      (AHost.Matched = Before + 1);
  finally
    C.Free;
  end;
end;

procedure RunHandlerFaultSection(var AStressPhase: ShortString);
var
  Host: TFaultHost;
  SrvT: TCatchingServerThread;
  Port: Word;
  Bystander, Cli: TWSClient;
  CaseOk, IsText: Boolean;
  Data: TBytes;
  Deadline: QWord;
begin
  AStressPhase := 'handler-fault section';
  Host := TFaultHost.Create;
  SrvT := TCatchingServerThread.Create(True);
  SrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  SrvT.Srv.OnMessage := Host.OnMsg;
  SrvT.Srv.OnOpen := Host.HandleOpen;
  SrvT.Srv.OnClientClose := Host.HandleClose;
  SrvT.Srv.OnError := Host.HandleError;
  Port := SrvT.Srv.Port;
  SrvT.Srv.Start;
  SrvT.Start;

  Bystander := TWSClient.Create;
  Bystander.Connect(Format('ws://127.0.0.1:%d/', [Port]));

  Check(FaultCase(Host, Port, FaultCueMessage),
    'raising OnMessage: its peer sees 1011, OnError gets that connection ' +
    'and exception');
  // A rethrown AError rides a second raise frame with the same object:
  // it must be swallowed without a double free.
  Host.ReraiseOnError := True;
  CaseOk := FaultCase(Host, Port, FaultCueMessage);
  Host.ReraiseOnError := False;
  Check(CaseOk and (SrvT.Escaped = 0), 'OnError rethrowing its exception: ' +
    'swallowed, the peer still sees 1011');
  Host.RaiseOnOpen := True;
  CaseOk := FaultCase(Host, Port, '');
  Host.RaiseOnOpen := False;
  Check(CaseOk, 'raising OnOpen: its peer sees 1011, OnError gets that ' +
    'connection and exception');
  Host.RaiseOnOpen := True;
  CaseOk := PipelinedOpenFaultCase(Host, Port);
  Host.RaiseOnOpen := False;
  Check(CaseOk, 'raising OnOpen with pipelined frame: 1011 sent, pipelined ' +
    'frame never delivered (#102)');
  Check(FaultCase(Host, Port, FaultCuePost),
    'raising Post proc: its peer sees 1011, OnError gets that connection ' +
    'and exception');
  Check(PipelinedFaultCase(Host, Port),
    'raising mid-read across 3 pipelined frames: frame 1 echoes, 1011 sent, ' +
    'frame 3 never delivered');

  // The cue marks the connection (its echo is the go-ahead), then a
  // clean close lets OnClientClose raise: nothing left to close, but
  // the close completes and OnError still hears of it.
  Cli := TWSClient.Create;
  Cli.Connect(Format('ws://127.0.0.1:%d/', [Port]));
  Cli.SendText(FaultCueClose);
  Cli.ReadMessage(IsText, Data);
  Cli.Close(1000, 'done');
  Deadline := GetTickCount64 + 5000;
  // Matched, not Errors: OnError counts Errors first, so waiting on it
  // could read Matched a step early.
  while (Host.Matched < FaultSectionCases) and (GetTickCount64 < Deadline) do
    Sleep(10);
  Check(Cli.CloseReceived and (Cli.PeerCloseCode = 1000) and
    (Host.Matched = FaultSectionCases),
    'raising OnClientClose: the close completes, OnError gets that ' +
    'connection and exception');
  Cli.Free;

  Bystander.SendText(HelloProbe);
  Check(Bystander.ReadMessage(IsText, Data) and
    (Length(Data) = Length(HelloProbe)) and
    (Host.Errors = FaultSectionCases) and (SrvT.Escaped = 0),
    'a bystander still echoes after every raise; none escaped Run');
  Bystander.Close(1000, 'done');
  Bystander.Free;
  Deadline := GetTickCount64 + 5000;
  while (Host.Closes < FaultSectionOpens) and (GetTickCount64 < Deadline) do
    Sleep(10);
  Check((Host.Opens = FaultSectionOpens) and (Host.Closes = Host.Opens),
    Format('every faulted connection still gets its OnClientClose ' +
    '(opens %d, closes %d)', [Host.Opens, Host.Closes]));

  SrvT.Terminate;
  SrvT.Srv.Stop;
  SrvT.WaitFor;
  SrvT.Srv.Free;
  SrvT.Free;
  Host.Free;
end;

procedure RunLimitsSection(var AStressPhase: ShortString);
var
  Limits: TLimitsHost;
  LimTls: TWSTransportTls;
  LimSrvT: TServerThread;
  LimPort: Word;
  Fd, FdA, FdB, FdC: Tsocket;
  Elapsed, Pings, SentBytes, I, Opens, Closes: Integer;
  Chunk, Got, Payload: RawByteString;
  Ok, Eof: Boolean;
  Op: Byte;
  KBuf, KBufB: TBytes;
  Log: string;
  Deadline, Start: QWord;
begin
  AStressPhase := 'limits section';
  Limits := TLimitsHost.Create;
  LimSrvT := TServerThread.Create(True);
  // Plaintext, but the TLS record still carries the one transport-level
  // budget: how long a close may wait behind a send the peer is not
  // taking (the fd-owning transports' close-drain deadline, and the
  // Network.framework transport's).
  LimTls := WSTransportNoTls;
  LimTls.HandshakeDeadlineMs := 300;
  LimSrvT.Srv := TWSServer.Create(0, LimTls, True, 16 * 1024 * 1024,
    '127.0.0.1');
  LimSrvT.Srv.OnMessage := Limits.OnMsg;
  LimSrvT.Srv.OnOpen := Limits.HandleOpen;
  LimSrvT.Srv.OnClientClose := Limits.HandleClose;
  LimSrvT.Srv.HandshakeTimeoutMs := 300;
  LimSrvT.Srv.CloseTimeoutMs := 300;
  LimSrvT.Srv.IdleTimeoutMs := 600;
  LimSrvT.Srv.PingIntervalMs := 200;
  LimSrvT.Srv.MaxPendingOutput := 1024 * 1024;
  LimSrvT.Srv.MaxConnections := 2;
  LimPort := LimSrvT.Srv.Port;
  LimSrvT.Srv.Start;
  LimSrvT.Start;

  // A peer that connects and trickles half a request line.
  Fd := RawConnect(LimPort);
  Chunk := 'GET / HTTP/1.1'#13#10;
  fpSend(Fd, @Chunk[1], Length(Chunk), 0);
  Elapsed := RawWaitForClose(Fd, 3000);
  CloseSocket(Fd);
  Limits.Snapshot(Opens, Closes);
  Check((Elapsed >= 150) and (Elapsed < 1500) and (Opens = 0) and (Closes = 0),
    Format('stalled handshake dropped by the 300 ms budget (after %d ms), ' +
    'no OnOpen/OnClientClose', [Elapsed]));

  // The server closes; the peer reads the close frame and never answers.
  Fd := RawUpgraded(LimPort);
  RawSendFrame(Fd, WS_OP_TEXT, CloseCue, True);
  Ok := ReadCloseCode(Fd, nil, nil) = 1000;
  Elapsed := RawWaitForClose(Fd, 3000);
  CloseSocket(Fd);
  Check(Ok and (Elapsed >= 0) and (Elapsed < 1500),
    Format('server-side Close with a mute peer dropped by the 300 ms ' +
    'budget (after %d ms)', [Elapsed]));

  // A peer that says nothing after the handshake: pinged, never pongs,
  // told 1001 at the idle bound, then dropped.
  Fd := RawUpgraded(LimPort);
  LastTick := GetTickCount64;
  Ok := ReadCloseCode(Fd, nil, nil) = 1001;
  Elapsed := Integer(GetTickCount64 - LastTick);
  Ok := Ok and (RawWaitForClose(Fd, 3000) >= 0);
  CloseSocket(Fd);
  Check(Ok and (Elapsed >= 400) and (Elapsed < 2000),
    Format('silent open peer closed 1001 by the 600 ms idle bound ' +
    '(after %d ms), then dropped', [Elapsed]));

  // A host busy past the idle bound: the handler holds the connection's
  // execution context for StallMs, so the check the sweeper posted when
  // the ping fell due runs only after the idle deadline has lapsed too.
  // The owed ping must go out first, with a fresh 600 ms answer window —
  // a live peer the server never asked is not idle. The cue's echo comes
  // first, so the ping behind it is the one owed across the stall (a
  // ping ahead of it means the cue reached the handler too late to test
  // anything). The pong is held PongDelayMs so the window itself is
  // pinned, then the close handshake must be a clean 1000, not the idle
  // 1001.
  LimSrvT.Srv.IdleTimeoutMs := KeepaliveIdleMs;
  Fd := RawConnect(LimPort);
  KBuf := RawHandshake(Fd); // a ping may ride in behind the 101
  Start := GetTickCount64;
  RawSendFrame(Fd, WS_OP_TEXT, StallCue, True);
  ReadFrame(Fd, nil, KBuf, Op, Payload);
  Ok := (Op = WS_OP_TEXT) and (Payload = StallCue);
  Log := Format('first frame: %s', [DescribeFrame(Op, Payload)]);
  if Ok then
  begin
    ReadFrame(Fd, nil, KBuf, Op, Payload);
    Ok := Op = WS_OP_PING;
    Log := Format('frame after the stall began: %s after %d ms',
      [DescribeFrame(Op, Payload), GetTickCount64 - Start]);
  end;
  if Ok then
  begin
    Sleep(PongDelayMs);
    RawSendFrame(Fd, WS_OP_PONG, Payload, True);
    RawSendFrame(Fd, WS_OP_CLOSE, #$03#$E8, True);
    I := ReadCloseCode(Fd, nil, KBuf);
    Ok := I = 1000;
    Log := Log + Format(', close %d after %d ms', [I, GetTickCount64 - Start]);
  end;
  CloseSocket(Fd);
  Check(Ok, Format('host busy %d ms past the idle bound pings the peer ' +
    'and waits for a pong held %d ms (%s)', [StallMs - KeepaliveIdleMs,
    PongDelayMs, Log]));

  // #101: connection A stays quiet until pinged; as soon as A receives
  // the ping, connection B sends StallCue (holding the shared Run thread
  // for 1000 ms past A's extended 600 ms answer window), and A answers
  // with a pong 20 ms later. When B's handler returns, A's pong is
  // already waiting at the OS boundary and must be credited before the
  // queued sweeper CheckClock can close A with 1001 idle timeout.
  FdA := RawConnect(LimPort);
  KBuf := RawHandshake(FdA);
  FdB := RawConnect(LimPort);
  KBufB := RawHandshake(FdB);
  Start := GetTickCount64;
  Ok := ReadFrame(FdA, nil, KBuf, Op, Payload) and (Op = WS_OP_PING);
  Log := Format('A first frame: %s after %d ms',
    [DescribeFrame(Op, Payload), GetTickCount64 - Start]);
  if Ok then
  begin
    RawSendFrame(FdB, WS_OP_TEXT, StallCue, True);
    Sleep(20);
    RawSendFrame(FdA, WS_OP_PONG, Payload, True);
    // Wait for B's 1000 ms stall to finish before probing A. On shared-reactor
    // transports (epoll/IOCP), B holds Run so A receives no further pings
    // until B finishes. On per-connection-queue transports (Network.framework),
    // A keeps running on its own queue during B's stall and receives further
    // keepalive pings, so poll both sockets and answer any ping on A while
    // waiting for B's StallCue echo.
    repeat
      if (Length(KBuf) > 0) or (WaitSocket(FdA, False, 10) > 0) then
      begin
        if not ReadFrame(FdA, nil, KBuf, Op, Payload) then
        begin
          Ok := False;
          Log := Log + '; A EOF during B stall';
          Break;
        end;
        if Op = WS_OP_PING then
        begin
          RawSendFrame(FdA, WS_OP_PONG, Payload, True);
          Continue;
        end;
        Ok := False;
        Log := Log + Format('; A unexpected %s during B stall after %d ms',
          [DescribeFrame(Op, Payload), GetTickCount64 - Start]);
        Break;
      end;
      if (Length(KBufB) > 0) or (WaitSocket(FdB, False, 10) > 0) then
      begin
        if not ReadFrame(FdB, nil, KBufB, Op, Payload) then
        begin
          Ok := False;
          Log := Log + '; B EOF';
          Break;
        end;
        if Op = WS_OP_PING then Continue;
        Ok := (Op = WS_OP_TEXT) and (Payload = StallCue);
        Log := Log + Format('; B echo: %s after %d ms',
          [DescribeFrame(Op, Payload), GetTickCount64 - Start]);
        Break;
      end;
      if GetTickCount64 - Start > 5000 then
      begin
        Ok := False;
        Log := Log + '; B echo timeout';
        Break;
      end;
    until False;
  end;
  if Ok then
  begin
    RawSendFrame(FdA, WS_OP_TEXT, HelloProbe, True);
    // A subsequent keepalive ping may cross the echo; answer any ping,
    // fail immediately on 1001 close.
    repeat
      if not ReadFrame(FdA, nil, KBuf, Op, Payload) then
      begin
        Ok := False;
        Log := Log + '; A EOF';
        Break;
      end;
      if Op = WS_OP_PING then
      begin
        RawSendFrame(FdA, WS_OP_PONG, Payload, True);
        Continue;
      end;
      Ok := (Op = WS_OP_TEXT) and (Payload = HelloProbe);
      Log := Log + Format('; A reply: %s after %d ms',
        [DescribeFrame(Op, Payload), GetTickCount64 - Start]);
      Break;
    until False;
  end;
  if Ok then
  begin
    RawSendFrame(FdA, WS_OP_CLOSE, #$03#$E8, True);
    I := ReadCloseCode(FdA, nil, KBuf);
    Ok := I = 1000;
    Log := Log + Format(', close %d', [I]);
  end;
  CloseSocket(FdA);
  RawSendFrame(FdB, WS_OP_CLOSE, #$03#$E8, True);
  ReadCloseCode(FdB, nil, KBufB);
  CloseSocket(FdB);
  Check(Ok, Format('keepalive (#101): peer answering ping while another ' +
    'handler holds Run past idle deadline is not closed 1001 (%s)', [Log]));

  // A live peer that merely has nothing to say outlives three idle
  // bounds by answering the keepalive pings, then echoes. The idle bound
  // is 4x the ping interval here, so each pong has 600 ms from its ping
  // leaving to be credited, where loopback needs well under 1 ms: the
  // margin absorbs a shared CI runner descheduling either side (#80).
  // A raw peer, so a failure prints when each ping arrived.
  Fd := RawConnect(LimPort);
  KBuf := RawHandshake(Fd); // a ping may ride in behind the 101
  Log := '';
  Pings := 0;
  Start := GetTickCount64;
  Ok := RawAnswerPings(Fd, KBuf, Start, 3 * KeepaliveIdleMs, Pings, Log, Op,
    Payload);
  if Ok then
  begin
    RawSendFrame(Fd, WS_OP_TEXT, HelloProbe, True);
    // A ping may still cross the echo; it gets a full idle bound.
    RawAnswerPings(Fd, KBuf, Start, Integer(GetTickCount64 - Start) +
      KeepaliveIdleMs, Pings, Log, Op, Payload);
    Ok := (Op = WS_OP_TEXT) and (Payload = HelloProbe);
    RawSendFrame(Fd, WS_OP_CLOSE, #$03#$E8, True);
    ReadCloseCode(Fd, nil, KBuf);
  end;
  CloseSocket(Fd);
  LimSrvT.Srv.IdleTimeoutMs := 600;
  if Ok then Log := '' else Log := '; frames, ms since upgrade:' + Log;
  Check(Ok, Format('quiet but live peer outlives three %d ms idle bounds ' +
    'on the 200 ms keepalive (%d pings answered), then echoes%s',
    [KeepaliveIdleMs, Pings, Log]));

  // A peer that floods echo requests and never reads: with a 4 KiB
  // receive window on its side the server's egress stalls, and the
  // pending output crosses the 1 MiB cap long before 10 MiB of echoes
  // could be delivered. The volume is deliberately far above the cap:
  // the kernel's send buffer and, on macOS, Network.framework's own
  // staging absorb a few MiB before the transport reports the stall
  // back as backpressure, and the cap is judged on what is stuck
  // behind that.
  // What the peer can observe on every transport: far fewer echo bytes
  // come back than went in, and the connection ends. How the flood's
  // own sends fare differs — epoll resets at once so they fail
  // part-way, Network.framework stops reading so they block (hence the
  // send bound), IOCP reads and drops input behind its close so they
  // land until its drain ends — and the transport's 300 ms close drain
  // (a close deferred behind a send the peer never takes, or a FIN the
  // peer never answers) bounds the end on the transports that defer.
  // Idle and ping off for this case, so only the cap (and the close
  // drain behind it) can end the connection: the idle bound must not be
  // what passes it.
  LimSrvT.Srv.IdleTimeoutMs := 0;
  LimSrvT.Srv.PingIntervalMs := 0;
  Fd := RawUpgraded(LimPort, 4096);
  RawSetSendTimeout(Fd, 1000);
  SetLength(Chunk, 64 * 1024);
  FillChar(Chunk[1], Length(Chunk), Ord('x'));
  SentBytes := 0;
  for I := 1 to 160 do
  begin
    if not RawSendFrame(Fd, WS_OP_BINARY, Chunk, True) then Break;
    Inc(SentBytes, Length(Chunk));
  end;
  LastTick := GetTickCount64;
  Got := RawReadToEof(Fd, Eof);
  Elapsed := Integer(GetTickCount64 - LastTick);
  CloseSocket(Fd);
  Check((Length(Got) < SentBytes) and (Elapsed < 4000),
    Format('non-reading flood dropped by the 1 MiB output cap ' +
    '(%d KiB accepted, %d KiB echoed back, connection ended %d ms ' +
    'after the flood)', [SentBytes div 1024, Length(Got) div 1024,
    Elapsed]));

  // A peer that sends Close, never reads the echo, and keeps sending:
  // the echo is stuck behind megabytes of queued output (the cap is off
  // here so the queue can build), so the server drains it under the
  // 300 ms CloseTimeoutMs — and the peer's later bytes must not restart
  // that budget. Linux and Windows: the peer sees the drop through the
  // RST the server's socket answers further data with — at once on
  // epoll, which closes outright; on IOCP only when the transport's own
  // 300 ms close drain resets a close the peer never lets finish (it
  // waits behind a send the peer is not taking, then for a FIN), so
  // here the case also pins that drain deadline.
{$if LimitsCloseBudgetCase}
  LimSrvT.Srv.MaxPendingOutput := 0;
  Fd := RawUpgraded(LimPort, 4096);
  RawSetSendTimeout(Fd, 1000);
  for I := 1 to 160 do
    if not RawSendFrame(Fd, WS_OP_BINARY, Chunk, True) then Break;
  Ok := RawSendFrame(Fd, WS_OP_CLOSE, #$03#$E8, True);
  LastTick := GetTickCount64;
  repeat
    Sleep(50);
    if not RawSendFrame(Fd, WS_OP_TEXT, 'x', True) then Break;
  until GetTickCount64 - LastTick > 4000;
  Elapsed := Integer(GetTickCount64 - LastTick);
  CloseSocket(Fd);
  LimSrvT.Srv.MaxPendingOutput := 1024 * 1024;
  Check(Ok and (Elapsed < 2500),
    Format('peer traffic after its Close does not extend the 300 ms ' +
    'close budget (dropped %d ms after the Close)', [Elapsed]));
{$endif}
  LimSrvT.Srv.IdleTimeoutMs := 600;
  LimSrvT.Srv.PingIntervalMs := 200;

  // Connection cap: two in, the third is closed before any response;
  // once one leaves, the next is admitted.
  FdA := RawUpgraded(LimPort);
  FdB := RawUpgraded(LimPort);
  // Refused before any session state: closed with no bytes at all (FIN
  // or RST — the transports differ on which they send here).
  FdC := RawUpgraded(LimPort);
  Ok := (FdA <> -1) and (FdB <> -1) and (FdC = -1);
  RawSendFrame(FdA, WS_OP_CLOSE, #$03#$E8, True);
  ReadCloseCode(FdA, nil, nil);
  RawWaitForClose(FdA, 3000);
  CloseSocket(FdA);
  // The slot frees when the server has released the connection, which
  // trails the peer's view of the close by a scheduling round.
  Deadline := GetTickCount64 + 3000;
  repeat
    FdC := RawUpgraded(LimPort);
    if FdC <> -1 then Break;
    Sleep(20);
  until GetTickCount64 > Deadline;
  Ok := Ok and (FdC <> -1);
  RawSendFrame(FdC, WS_OP_CLOSE, #$03#$E8, True);
  ReadCloseCode(FdC, nil, nil);
  CloseSocket(FdC);
  RawSendFrame(FdB, WS_OP_CLOSE, #$03#$E8, True);
  ReadCloseCode(FdB, nil, nil);
  CloseSocket(FdB);
  Check(Ok, 'third connection refused at MaxConnections = 2, admitted ' +
    'once a slot frees');

  Deadline := GetTickCount64 + 3000;
  repeat
    Limits.Snapshot(Opens, Closes);
    if (Opens = Closes) then Break;
    Sleep(10);
  until GetTickCount64 > Deadline;
  Check((Opens = LimitsOpens) and (Closes = LimitsOpens),
    Format('limits section: every OnOpen paired with one OnClientClose ' +
    '(%d/%d)', [Opens, Closes]));

  AStressPhase := 'limits section: teardown';
  LimSrvT.Terminate;
  LimSrvT.Srv.Stop;
  LimSrvT.WaitFor;
  LimSrvT.Srv.Free;
  LimSrvT.Free;
  Limits.Free;
end;

var
  Echo: TEcho;
  SrvT: TServerThread;
  Port: Word;
  Url: string;
  Cli: TWSClient;
  IsText: Boolean;
  Data: TBytes;
  Big: TBytes;
  S: RawByteString;
  I: Integer;
  Ok: Boolean;
  Fd: Tsocket;
  Left: TBytes;
  Code: Word;
  Tracker: TStressTracker;
  Pusher: TStressPusher;
  EchoWorkers: array[0..StressEchoWorkerCount - 1] of TStressEchoWorker;
  DropWorkers: array[0..StressDropWorkerCount - 1] of TStressDropWorker;
  Linger: array[0..StressLingerCount - 1] of TWSClient;
  LingerOk: array[0..StressLingerCount - 1] of Boolean;
  LingerVerified: Integer;
  LingerBad: string;
  Deadline: QWord;
  LiveEcho: LongInt;
  Watchdog: TStressWatchdog;
  StressDone: Boolean;
  StressPhase: ShortString;
  TotalCycles, TotalPushes, TotalDrops, TotalTransient: Integer;
  AllOk, PushAllOk: Boolean;
  Eof: Boolean;
  ReadRes: TWSReadResult;

// ---------------------------------------------------------------------------
// The battery's sections, run in order by the main body. They share the
// program-level state above (the main server, its port and URL, the
// stress tracker, the watchdog phase marker).
// ---------------------------------------------------------------------------

type
  TClientPongProbe = class
  public
    Expected: RawByteString;
    Matched: Boolean;
    procedure HandlePong(P: PByte; ALen: NativeInt);
  end;

procedure TClientPongProbe.HandlePong(P: PByte; ALen: NativeInt);
begin
  if (ALen = Length(Expected)) and
     ((ALen = 0) or ((P <> nil) and CompareMem(P, @Expected[1], ALen))) then
    Matched := True;
end;

procedure RunClientServerSection;
var
  PongProbe: TClientPongProbe;
begin
  // --- duetto client vs duetto server ---------------------------------------
  PongProbe := TClientPongProbe.Create;
  Cli := TWSClient.Create;
  try
    Cli.Connect(Url);
    Cli.SendText(HelloProbe);
    Check(Cli.ReadMessage(IsText, Data) and IsText and
      (Length(Data) = Length(HelloProbe)) and
      CompareMem(@Data[0], @HelloProbe[1], Length(HelloProbe)),
      'text echo round-trip');

    SetLength(Big, 1024 * 1024);
    for I := 0 to High(Big) do
      Big[I] := Byte((I * 31 + 7) and $FF);
    Cli.SendBinary(@Big[0], Length(Big));
    Check(Cli.ReadMessage(IsText, Data) and (not IsText) and
      (Length(Data) = Length(Big)) and CompareMem(@Data[0], @Big[0], Length(Big)),
      'binary echo 1 MiB');

    Cli.SendText('one');
    Cli.SendText('two');
    Cli.SendText('three');
    Ok := True;
    for I := 0 to 2 do
    begin
      S := PipelinedMsgs[I];
      Ok := Ok and Cli.ReadMessage(IsText, Data) and IsText and
        (Length(Data) = Length(S)) and CompareMem(@Data[0], @S[1], Length(S));
    end;
    Check(Ok, 'three pipelined messages, in order');

    PongProbe.Expected := 'beat';
    Cli.Proto.OnPong := PongProbe.HandlePong;
    Cli.Ping(PongProbe.Expected);
    S := 'after ping';
    Cli.SendText(S);
    Check(Cli.ReadMessage(IsText, Data) and IsText and
      (Length(Data) = Length(S)) and CompareMem(@Data[0], @S[1], Length(S)),
      'post-ping text echo undisturbed');

    Cli.Close(1000, 'done');
    Check(PongProbe.Matched, 'ping auto-ponged with matching payload');
    Check(Cli.CloseReceived and (Cli.PeerCloseCode = 1000), 'clean close echoes 1000');
  finally
    if Cli.Proto <> nil then Cli.Proto.OnPong := nil;
    Cli.Free;
    PongProbe.Free;
  end;
end;

procedure RunHostnameSection;
var
  V4SrvT: TServerThread;
  V4Echo: TEcho;
begin
  // --- hostname resolution (getaddrinfo, AF_UNSPEC) ------------------------
  // The client resolves through getaddrinfo with AF_UNSPEC on every
  // platform, so localhost comes from the hosts file before DNS (FPC's
  // DNS-only netdb path failed it on plain glibc resolvers). Where
  // localhost lists ::1 ahead of an address this server is not
  // listening on, that address is refused and the next one connects;
  // whether a host's resolver exercises that fallback depends on its
  // hosts file, so this check pins resolution, not the fallback.
  StressPhase := 'localhost resolution section';
  Cli := TWSClient.Create;
  S := 'via-hosts-file';
  Ok := False;
  try
    Cli.Connect(Format('ws://localhost:%d/', [Port]));
    Cli.SendText(S);
    Ok := Cli.ReadMessage(IsText, Data) and IsText and
      (Length(Data) = Length(S)) and CompareMem(@Data[0], @S[1], Length(S));
    Cli.Close(1000, 'done');
  except
    on E: Exception do
      WriteLn('       connect: ', E.ClassName, ': ', E.Message);
  end;
  Cli.Free;
  Check(Ok, 'ws://localhost echo (getaddrinfo, AF_UNSPEC)');

  // Explicit IPv4-only listener reached via ws://localhost through
  // TWSClient.Connect: exercises resolve + InterleaveAddresses + Happy
  // Eyeballs fallback when localhost resolves to ::1 before 127.0.0.1.
  V4Echo := TEcho.Create;
  V4SrvT := TServerThread.Create(True);
  V4SrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  V4SrvT.Srv.OnMessage := V4Echo.OnMsg;
  V4SrvT.Srv.Start;
  V4SrvT.Start;
  try
    Cli := TWSClient.Create;
    Ok := False;
    try
      Cli.Connect(Format('ws://localhost:%d/', [V4SrvT.Srv.Port]));
      S := 'he-resolve-v4';
      Cli.SendText(S);
      Ok := Cli.ReadMessage(IsText, Data) and IsText and
        (Length(Data) = Length(S)) and CompareMem(@Data[0], @S[1], Length(S));
      Cli.Close(1000, 'done');
    except
      on E: Exception do
        WriteLn('       localhost IPv4-only connect: ', E.ClassName, ': ', E.Message);
    end;
    Cli.Free;
    Check(Ok, 'ws://localhost resolves and connects to IPv4-only listener via TWSClient.Connect');
  finally
    V4SrvT.Terminate;
    V4SrvT.Srv.Stop;
    V4SrvT.WaitFor;
    V4SrvT.Srv.Free;
    V4SrvT.Free;
    V4Echo.Free;
  end;
end;

procedure RunBoundedReadSection;
begin
  // --- bounded ReadMessage (ws:// only) -----------------------------------
  StressPhase := 'bounded-read section';
  Cli := TWSClient.Create;
  Cli.Connect(Url);
  // Nothing in flight: the bounded form must come back and say so. Only
  // the outcome is asserted — how quickly it returns is not a contract.
  Check(Cli.ReadMessage(IsText, Data, 200) = wrrTimeout,
    'bounded read on an idle stream reports wrrTimeout');

  // ATimeoutMs = 0 is a pure poll, never a wait, so it keeps reporting
  // wrrTimeout until the echo has actually landed in the queue. Polling
  // until it does is what proves the queued case returns wrrTimeout's
  // opposite without the call ever blocking.
  Cli.SendText(HelloProbe);
  Deadline := GetTickCount64 + StressStallLimitMs;
  repeat
    ReadRes := Cli.ReadMessage(IsText, Data, 0);
    if ReadRes = wrrTimeout then Sleep(1);
  until (ReadRes <> wrrTimeout) or (GetTickCount64 >= Deadline);
  Check((ReadRes = wrrMessage) and IsText and
    (Length(Data) = Length(HelloProbe)) and
    CompareMem(@Data[0], @HelloProbe[1], Length(HelloProbe)),
    'zero-timeout read polls, then delivers the queued message');

  Cli.Close(1000, '');
  Check(Cli.ReadMessage(IsText, Data, 200) = wrrClosed,
    'bounded read after a clean close reports wrrClosed');
  Cli.Free;
end;

procedure RunDeflateSection;
begin
  // --- permessage-deflate over the wire ----------------------------------
  Cli := TWSClient.Create;
  Cli.Connect(Url, True);
  Check(Cli.Deflate.Enabled, 'deflate negotiated when offered');
  S := '';
  for I := 1 to 8192 do
    S := S + 'compressible payload line ' + IntToStr(I and 7) + #10;
  Cli.SendText(S);
  Check(Cli.ReadMessage(IsText, Data) and IsText and
    (Length(Data) = Length(S)) and CompareMem(@Data[0], @S[1], Length(S)),
    'deflate echo ~200 KiB content-identical');
  Cli.Close;
  Cli.Free;
end;

procedure RunViolationSection;
begin
  // --- raw-socket violations ---------------------------------------------
  StressPhase := 'violation sections';
  // A client frame without a mask: MUST fail the connection, 1002 (§5.1).
  Fd := RawConnect(Port);
  Left := RawHandshake(Fd);
  RawSendFrame(Fd, WS_OP_TEXT, 'naughty', False);
  Code := ReadCloseCode(Fd, nil, Left);
  CloseSocket(Fd);
  Check(Code = 1002, 'unmasked client frame -> close 1002');

  // Close frame carrying reserved code 999: protocol error, 1002 (§7.4).
  Fd := RawConnect(Port);
  Left := RawHandshake(Fd);
  RawSendFrame(Fd, WS_OP_CLOSE, Chr(999 shr 8) + Chr(999 and $FF), True);
  Code := ReadCloseCode(Fd, nil, Left);
  CloseSocket(Fd);
  Check(Code = 1002, 'close with invalid code 999 -> close 1002');

  // Fragmented control frame (FIN=0 ping): 1002 (§5.5).
  Fd := RawConnect(Port);
  Left := RawHandshake(Fd);
  S := #$09#$80; // FIN=0, opcode=9, masked, len 0
  S := S + #0#0#0#0; // mask key
  fpSend(Fd, @S[1], Length(S), 0);
  Code := ReadCloseCode(Fd, nil, Left);
  CloseSocket(Fd);
  Check(Code = 1002, 'fragmented ping -> close 1002');

  // Text frame with invalid UTF-8: 1007 (§8.1).
  Fd := RawConnect(Port);
  Left := RawHandshake(Fd);
  RawSendFrame(Fd, WS_OP_TEXT, #$FF#$FE'broken', True);
  Code := ReadCloseCode(Fd, nil, Left);
  CloseSocket(Fd);
  Check(Code = 1007, 'invalid UTF-8 text -> close 1007');
end;

procedure RunPlainRequestSection;
var
  PlainHost: TPlainHost;
  PlainSrvT: TServerThread;
  PlainPort: Word;
  PlainReq, PlainGot, PlainRaw: RawByteString;
  PlainHits, PlainHitsBefore: Integer;
begin
  // --- plain HTTP on the WebSocket port (OnPlainRequest) ------------------
  // A second, short-lived server carries the hook: the fallback is
  // opt-in, so the main instance must stay hook-less for the refusal
  // check at the end of this section to mean anything.
  StressPhase := 'plain-request section';
  PlainHost := TPlainHost.Create;
  PlainSrvT := TServerThread.Create(True);
  PlainSrvT.Srv := TWSServer.Create(0, True);
  PlainSrvT.Srv.OnPlainRequest := PlainHost.Answer;
  PlainPort := PlainSrvT.Srv.Port;
  PlainSrvT.Srv.Start;
  PlainSrvT.Start;

  // GET: the hook's bytes reach the wire verbatim, and the connection is
  // closed behind them — single-shot, no keep-alive.
  Fd := RawConnect(PlainPort);
  PlainReq := 'GET / HTTP/1.1'#13#10'Host: 127.0.0.1'#13#10#13#10;
  fpSend(Fd, @PlainReq[1], Length(PlainReq), 0);
  PlainGot := RawReadToEof(Fd, Eof);
  CloseSocket(Fd);
  Check((PlainGot = PlainResponse('GET', '/')) and Eof,
    'plain GET answered by the hook byte-for-byte, then EOF');

  // HEAD is eligible too (body-less by definition).
  Fd := RawConnect(PlainPort);
  PlainReq := 'HEAD /head HTTP/1.1'#13#10'Host: 127.0.0.1'#13#10#13#10;
  fpSend(Fd, @PlainReq[1], Length(PlainReq), 0);
  PlainGot := RawReadToEof(Fd, Eof);
  CloseSocket(Fd);
  Check((PlainGot = PlainResponse('HEAD', '/head')) and Eof,
    'plain HEAD reaches the hook');

  // A request advertising a body is never eligible, hook or no hook: the
  // standard refusal, and the hook is not consulted at all.
  PlainHost.Snapshot(PlainHitsBefore, PlainRaw);
  Fd := RawConnect(PlainPort);
  PlainReq := 'POST / HTTP/1.1'#13#10'Host: 127.0.0.1'#13#10 +
    'Content-Length: 0'#13#10#13#10;
  fpSend(Fd, @PlainReq[1], Length(PlainReq), 0);
  PlainGot := RawReadToEof(Fd, Eof);
  CloseSocket(Fd);
  PlainHost.Snapshot(PlainHits, PlainRaw);
  Check((Copy(PlainGot, 1, 12) = 'HTTP/1.1 400') and
    (PlainHits = PlainHitsBefore),
    'plain POST advertising a body refused 400, hook not consulted');

  // Two complete requests in one segment. Single-shot means exactly one
  // response and then EOF; the pipelined request is discarded, and the
  // hook is handed only the request block that completed — never the
  // bytes trailing it.
  PlainHost.Snapshot(PlainHitsBefore, PlainRaw);
  Fd := RawConnect(PlainPort);
  PlainReq := 'GET / HTTP/1.1'#13#10'Host: 127.0.0.1'#13#10#13#10 +
    'GET /second HTTP/1.1'#13#10'Host: 127.0.0.1'#13#10#13#10;
  fpSend(Fd, @PlainReq[1], Length(PlainReq), 0);
  PlainGot := RawReadToEof(Fd, Eof);
  CloseSocket(Fd);
  PlainHost.Snapshot(PlainHits, PlainRaw);
  Check((PlainGot = PlainResponse('GET', '/')) and Eof and
    (PlainHits = PlainHitsBefore + 1) and (Pos('/second', PlainRaw) = 0),
    'pipelined plain requests: one response, the second discarded');

  StressPhase := 'plain-request section: teardown';
  PlainSrvT.Terminate;
  PlainSrvT.Srv.Stop;
  PlainSrvT.WaitFor;
  PlainSrvT.Srv.Free;
  PlainSrvT.Free;
  PlainHost.Free;

  // Unset hook (the main server): the same request gets the refusal.
  Fd := RawConnect(Port);
  PlainReq := 'GET / HTTP/1.1'#13#10'Host: 127.0.0.1'#13#10#13#10;
  fpSend(Fd, @PlainReq[1], Length(PlainReq), 0);
  PlainGot := RawReadToEof(Fd, Eof);
  CloseSocket(Fd);
  Check(Copy(PlainGot, 1, 12) = 'HTTP/1.1 400',
    'plain GET refused 400 when no hook is set');
end;

procedure RunUpgradeHookSection;
var
  Gate: TUpgradeGate;
  HookSrvT: TServerThread;
  HookPort: Word;
  HookResp: RawByteString;
  Hits, Opens, Closes, CloseSendsAlive: Integer;
  Cli2: TWSClient;
const
  Ticket7: RawByteString = 'ticket 7';
  Ticket9: RawByteString = 'ticket 9';
begin
  // --- bind address + OnUpgradeRequest -----------------------------------
  // A second server, bound to 127.0.0.1 explicitly (port 0 still
  // kernel-assigned) and carrying the veto hook; the main instance stays
  // hook-less so the sections above keep meaning "accept everything".
  StressPhase := 'upgrade-hook section';
  Gate := TUpgradeGate.Create;
  HookSrvT := TServerThread.Create(True);
  HookSrvT.Srv := TWSServer.Create(0, True, 16 * 1024 * 1024, '127.0.0.1');
  HookSrvT.Srv.OnMessage := Echo.OnMsg;
  HookSrvT.Srv.OnOpen := Gate.HandleOpen;
  HookSrvT.Srv.OnClientClose := Gate.HandleClose;
  HookSrvT.Srv.OnUpgradeRequest := Gate.Check;
  HookPort := HookSrvT.Srv.Port;
  HookSrvT.Srv.Start;
  HookSrvT.Start;
  Check(HookPort <> 0, 'server bound to 127.0.0.1 resolves its port');

  // Refusals first, while no connection has ever been opened on this
  // server: afterwards the open/close counters must still read zero.
  Fd := RawConnect(HookPort);
  HookResp := RawUpgrade(Fd, 'Origin: ' + ForbiddenOrigin + #13#10, Eof);
  CloseSocket(Fd);
  Check((Copy(HookResp, 1, 22) = 'HTTP/1.1 403 Forbidden') and Eof and
    (Pos(#13#10#13#10 + ForbiddenReason, HookResp) > 0),
    'forbidden Origin -> 403 with the hook''s reason, then EOF');

  Gate.SetRaiseMode(True);
  Fd := RawConnect(HookPort);
  HookResp := RawUpgrade(Fd, '', Eof);
  CloseSocket(Fd);
  Gate.SetRaiseMode(False);
  Check((Copy(HookResp, 1, 22) = 'HTTP/1.1 403 Forbidden') and Eof and
    (Pos(#13#10#13#10'forbidden', HookResp) > 0),
    'raising hook -> 403 ''forbidden'', then EOF');

  Gate.Snapshot(Hits, Opens, Closes, CloseSendsAlive);
  Check((Hits = 2) and (Opens = 0) and (Closes = 0),
    'refused handshakes: hook consulted, no OnOpen, no OnClientClose');

  // No Origin at all (a non-browser client): accepted, and the
  // connection is a normal one — echo proves OnOpen ran ahead of it.
  Cli := TWSClient.Create;
  Cli.Connect(Format('ws://127.0.0.1:%d/', [HookPort]));
  Cli.SendText(HelloProbe);
  Check(Cli.ReadMessage(IsText, Data) and IsText and
    (Length(Data) = Length(HelloProbe)) and
    CompareMem(@Data[0], @HelloProbe[1], Length(HelloProbe)),
    'loopback-bound server: client handshake without Origin -> 101, echo');
  Cli.Close(1000, 'done');
  Cli.Free;

  // An allowed Origin: 101, and the socket stays open for frames.
  Fd := RawConnect(HookPort);
  HookResp := RawUpgrade(Fd, 'Origin: http://good.example'#13#10, Eof);
  Ok := Pos(' 101 ', Copy(HookResp, 1, 16)) > 0;
  if Ok then
  begin
    RawSendFrame(Fd, WS_OP_TEXT, 'still here', True);
    RawSendFrame(Fd, WS_OP_CLOSE, #$03#$E8, True); // 1000
    Ok := ReadCloseCode(Fd, nil, nil) = 1000;
  end;
  CloseSocket(Fd);
  Check(Ok, 'allowed Origin -> 101, frames flow, clean close');

  Gate.Snapshot(Hits, Opens, Closes, CloseSendsAlive);
  Check((Hits = 4) and (Opens = 2),
    'accepted handshakes: hook consulted, OnOpen fired for each');

  // A peer that vanishes without a close frame: the transport reports
  // the hangup, OnClientClose runs, and the handler's send into the
  // connection it is losing must come back False — once. The two
  // orderly closes above take the DropConn route; this one takes
  // HandleClosed, which used to leave the connection sendable.
  Fd := RawConnect(HookPort);
  HookResp := RawUpgrade(Fd, 'Origin: http://good.example'#13#10, Eof);
  Ok := Pos(' 101 ', Copy(HookResp, 1, 16)) > 0;
  CloseSocket(Fd);
  Deadline := GetTickCount64 + 5000;
  repeat
    Gate.Snapshot(Hits, Opens, Closes, CloseSendsAlive);
    if Closes >= 3 then Break;
    Sleep(10);
  until GetTickCount64 > Deadline;
  Check(Ok and (Opens = 3) and (Closes = 3) and (CloseSendsAlive = 0),
    'send inside OnClientClose after an abrupt hangup: False, closed once');

  // UserData the hook sets lands on its own connection before OnOpen:
  // two connections open side by side with different tickets, and each
  // OnOpen sends back the ticket it found on the connection it got.
  Cli := TWSClient.Create;
  Cli2 := TWSClient.Create;
  Cli.Connect(Format('ws://127.0.0.1:%d/7', [HookPort]));
  Cli2.Connect(Format('ws://127.0.0.1:%d/9', [HookPort]));
  Ok := (Cli2.ReadMessage(IsText, Data, 5000) = wrrMessage) and IsText and
    (Length(Data) = Length(Ticket9)) and
    CompareMem(@Data[0], @Ticket9[1], Length(Ticket9));
  Ok := (Cli.ReadMessage(IsText, Data, 5000) = wrrMessage) and IsText and
    (Length(Data) = Length(Ticket7)) and
    CompareMem(@Data[0], @Ticket7[1], Length(Ticket7)) and Ok;
  Check(Ok, 'hook UserData reaches OnOpen on the connection it was set for');
  Cli.Close(1000, 'done');
  Cli2.Close(1000, 'done');
  Cli.Free;
  Cli2.Free;

  StressPhase := 'upgrade-hook section: teardown';
  HookSrvT.Terminate;
  HookSrvT.Srv.Stop;
  HookSrvT.WaitFor;
  HookSrvT.Srv.Free;
  HookSrvT.Free;
  Gate.Free;
end;

// An upgrade request whose header block is exactly ABlockBytes long,
// padded by one extra header line.
function PaddedUpgradeRequest(ABlockBytes: Integer): RawByteString;
const
  PadName = 'X-Pad: ';
begin
  Result := ClientBuildRequest('127.0.0.1', '/', ClientGenerateKey, False);
  Insert(PadName + StringOfChar('p', ABlockBytes - Length(Result) -
    Length(PadName) - 2) + #13#10, Result, Length(Result) - 1);
end;

// Send AReq on a fresh socket and read the answer through to EOF; True
// when it is a 431 whose Content-Length matches the body behind it.
function RawGetsTooLarge(APort: Word; const AReq: RawByteString): Boolean;
var
  Sock: Tsocket;
  Got: RawByteString;
  SawEof: Boolean;
  HdrEnd: Integer;
begin
  Sock := RawConnect(APort);
  fpSend(Sock, @AReq[1], Length(AReq), 0);
  Got := RawReadToEof(Sock, SawEof);
  CloseSocket(Sock);
  HdrEnd := HandshakeFindEnd(Got);
  Result := (Copy(Got, 1, 44) = 'HTTP/1.1 431 Request Header Fields Too Large')
    and SawEof and (HdrEnd > 0) and
    (HeaderValue(Got, 'Content-Length') = IntToStr(Length(Got) - HdrEnd));
end;

procedure RunHandshakeSizeSection;
const
  // The cap plus one: it trips on the very read that brings the last
  // byte, so the server has consumed the whole request and closes with a
  // FIN, never an RST that could discard the 431 still sitting in our
  // receive buffer.
  OversizedRequestBytes = WS_MAX_HANDSHAKE + 1;
  LongPathBytes = 5000;
var
  Sizes: TLimitsHost;
  SizeSrvT: TServerThread;
  SizePort: Word;
  Req, Got: RawByteString;
  HdrEnd, Opens, Closes: Integer;
begin
  // --- handshake size: no silent truncation, no silent drop --------------
  // Its own server with open/close counters: the oversized request must
  // reach neither OnOpen nor OnClientClose.
  StressPhase := 'handshake-size section';
  Sizes := TLimitsHost.Create;
  SizeSrvT := TServerThread.Create(True);
  SizeSrvT.Srv := TWSServer.Create(0, True);
  SizeSrvT.Srv.OnMessage := Sizes.OnMsg;
  SizeSrvT.Srv.OnOpen := Sizes.HandleOpen;
  SizeSrvT.Srv.OnClientClose := Sizes.HandleClose;
  SizePort := SizeSrvT.Srv.Port;
  SizeSrvT.Srv.Start;
  SizeSrvT.Start;

  // A request line that never ends, one byte past the cap: 431 with a
  // truthful Content-Length, then EOF.
  Check(RawGetsTooLarge(SizePort,
    'GET /' + StringOfChar('a', OversizedRequestBytes - 5)),
    'oversized request -> 431 with a truthful Content-Length, then EOF');
  // A complete header block one byte past the cap is refused the same way.
  Check(RawGetsTooLarge(SizePort, PaddedUpgradeRequest(OversizedRequestBytes)),
    'terminated header block past the cap -> 431, then EOF');
  // Counted before any connection opens, so a legitimate close later in
  // the section cannot mask a stray callback from the refusals.
  Sizes.Snapshot(Opens, Closes);
  Check((Opens = 0) and (Closes = 0),
    Format('431 refusals fired no OnOpen / OnClientClose (%d/%d)',
    [Opens, Closes]));

  // The cap bounds the header block, not the frames pipelined behind it:
  // a block exactly at the cap with frames in the same write upgrades.
  Fd := RawConnect(SizePort);
  Req := PaddedUpgradeRequest(WS_MAX_HANDSHAKE) +
    BuildFrameBytes(WS_OP_TEXT, HelloProbe, True) +
    BuildFrameBytes(WS_OP_CLOSE, #$03#$E8, True);
  fpSend(Fd, @Req[1], Length(Req), 0);
  Got := RawReadToEof(Fd, Eof);
  CloseSocket(Fd);
  HdrEnd := HandshakeFindEnd(Got);
  Check((Copy(Got, 1, 12) = 'HTTP/1.1 101') and Eof and (HdrEnd > 0) and
    (Pos(HelloProbe, Copy(Got, HdrEnd + 1, MaxInt)) > 0),
    'header block at the cap with pipelined frames -> 101, echo');

  // The issue's reproduction: a path past the builders' 2 KiB stack
  // buffer used to go out without its blank line and hang both sides.
  Cli := TWSClient.Create;
  Cli.Connect(Format('ws://127.0.0.1:%d/?token=%s',
    [SizePort, StringOfChar('t', LongPathBytes)]));
  Cli.SendText(HelloProbe);
  Check(Cli.ReadMessage(IsText, Data) and IsText and
    (Length(Data) = Length(HelloProbe)) and
    CompareMem(@Data[0], @HelloProbe[1], Length(HelloProbe)),
    'client path longer than 2 KiB -> 101, echo');
  Cli.Close(1000, 'done');
  Cli.Free;

  // Only the two upgrades opened and closed.
  Deadline := GetTickCount64 + 3000;
  repeat
    Sizes.Snapshot(Opens, Closes);
    if Closes >= 2 then Break;
    Sleep(10);
  until GetTickCount64 > Deadline;
  Check((Opens = 2) and (Closes = 2),
    Format('handshake-size section: two opens, two closes (%d/%d)',
    [Opens, Closes]));

  StressPhase := 'handshake-size section: teardown';
  SizeSrvT.Terminate;
  SizeSrvT.Srv.Stop;
  SizeSrvT.WaitFor;
  SizeSrvT.Srv.Free;
  SizeSrvT.Free;
  Sizes.Free;
end;

function AsRaw(const B: TBytes): RawByteString;
begin
  Result := '';
  if Length(B) > 0 then SetString(Result, PAnsiChar(@B[0]), Length(B));
end;

procedure RunTlsDrainCase(const ATls: TWSTransportTls; const ACaFile: string); forward;
procedure RunTlsBoundedReadCases(const ATls: TWSTransportTls;
  const ACaFile: string); forward;

procedure CheckTlsAfterDeadline(AClient: TWSClient; const AUrl: string);
const
  BudgetMs = 1500;
var
  Data: TBytes;
  IsText: Boolean;
begin
  AClient.HandshakeTimeoutMs := BudgetMs;
  AClient.Connect(AUrl);
  Sleep(BudgetMs + 50);
  AClient.SendText('still-open');
  Check((AClient.ReadMessage(IsText, Data, 5000) = wrrMessage) and IsText and
    (AsRaw(Data) = 'still-open'), 'tls: the session outlives its handshake budget');
end;

type
  TSlowTlsUpgradeHook = class
  public
    DelayMs: Integer;
    Entered: LongInt;
    function Accept(var AContext: TWSUpgradeContext): Boolean;
  end;

function TSlowTlsUpgradeHook.Accept(var AContext: TWSUpgradeContext): Boolean;
begin
  InterlockedIncrement(Entered);
  Sleep(DelayMs);
  Result := True;
end;

procedure CheckTlsUpgradeStall(const ATls: TWSClientTls;
  const ATlsCfg: TWSTransportTls);
var
  Hook: TSlowTlsUpgradeHook;
  SrvT: TServerThread;
  Cli: TWSClient;
  Error: string;
  Elapsed, OptOutElapsed: Integer;
  ReachedUpgrade, OptOutOk, IsText: Boolean;
  Data: TBytes;
  StartMs: QWord;
begin
  Hook := TSlowTlsUpgradeHook.Create;
  Hook.DelayMs := RobustTimeoutMs + 400;
  Hook.Entered := 0;
  SrvT := nil;
  Cli := nil;
  try
    SrvT := TServerThread.Create(True);
    SrvT.Srv := TWSServer.Create(0, ATlsCfg, True);
    SrvT.Srv.OnUpgradeRequest := Hook.Accept;
    SrvT.Srv.OnMessage := Echo.OnMsg;
    SrvT.Srv.Start;
    SrvT.Start;
    Cli := TWSClient.Create;
    Cli.TlsOptions := ATls;
    Cli.HandshakeTimeoutMs := RobustTimeoutMs;
    Elapsed := TimedConnect(Cli,
      Format('wss://127.0.0.1:%d/', [SrvT.Srv.Port]), Error);
    ReachedUpgrade := InterlockedCompareExchange(Hook.Entered, 0, 0) >= 1;
    WriteLn('       tls upgrade stall: ', Error, ' (', Elapsed, ' ms, entered=',
      ReachedUpgrade, ')');
    Check(ReachedUpgrade and (not Cli.Open) and (Pos('EWSClient', Error) = 1) and
      (Pos('timed out', Error) > 0) and WithinTimeout(Elapsed, RobustTimeoutMs),
      'tls: HandshakeTimeoutMs bounds an encrypted 101 stall after TLS negotiation');

    // Same delayed upgrade peer with HandshakeTimeoutMs = 0: must wait past
    // RobustTimeoutMs, complete the delayed 101 upgrade, and echo cleanly.
    FreeAndNil(Cli);
    Cli := TWSClient.Create;
    Cli.TlsOptions := ATls;
    Cli.HandshakeTimeoutMs := 0;
    OptOutOk := False;
    StartMs := WSMonotonicMs;
    try
      Cli.Connect(Format('wss://127.0.0.1:%d/', [SrvT.Srv.Port]));
      OptOutElapsed := Integer(WSMonotonicMs - StartMs);
      Cli.SendText('unbounded-ok');
      OptOutOk := (InterlockedCompareExchange(Hook.Entered, 0, 0) >= 2) and
        (OptOutElapsed >= RobustTimeoutMs) and
        (Cli.ReadMessage(IsText, Data, 5000) = wrrMessage) and IsText and
        (AsRaw(Data) = 'unbounded-ok');
      Cli.Close(1000, '');
    except
      on E: Exception do
      begin
        OptOutElapsed := Integer(WSMonotonicMs - StartMs);
        WriteLn('       tls unbounded opt-out probe: ', E.Message);
      end;
    end;
    WriteLn('       tls unbounded opt-out: ok=', OptOutOk, ' (', OptOutElapsed,
      ' ms, entered=', InterlockedCompareExchange(Hook.Entered, 0, 0), ')');
    Check(OptOutOk,
      'tls: HandshakeTimeoutMs <= 0 opts out of bounded TLS startup on a delayed upgrade');
  finally
    FreeAndNil(Cli);
    if SrvT <> nil then
    begin
      SrvT.Terminate;
      if SrvT.Srv <> nil then
      begin
        SrvT.Srv.Stop;
        SrvT.WaitFor;
        SrvT.Srv.Free;
      end;
      SrvT.Free;
    end;
    Hook.Free;
  end;
end;

type
  TTlsWriteStallProxy = class(TThread)
  public
    Listener: Tsocket;
    ServerPort: Word;
    Stalled: LongInt;
    PeerReleased: Boolean;
    DrainEvent: TEvent;
    procedure Execute; override;
  end;

procedure TTlsWriteStallProxy.Execute;
const
  // A client TLS handshake without client auth sends well under 2 KiB,
  // so reaching 8 KiB proves TLS negotiation completed and the client
  // entered the encrypted upgrade request write.
  StallAfterClientBytes = 8192;
var
  CliFd, SrvFd: Tsocket;
  RecvBuf: LongInt;
  Buf: array[0..4095] of Byte;
  Got, ClientBytes, WaitLeft: Integer;
  StopAt: QWord;
begin
  PeerReleased := False;
  CliFd := fpAccept(Listener, nil, nil);
  if CliFd < 0 then Exit;
  SrvFd := -1;
  try
    RecvBuf := 8192;
    fpSetSockOpt(CliFd, SOL_SOCKET, SO_RCVBUF, @RecvBuf, SizeOf(RecvBuf));
    SrvFd := RawConnectEx(ServerPort, False);
    if SrvFd < 0 then Exit;
    ClientBytes := 0;
    StopAt := WSMonotonicMs + 5000;
    while (not Terminated) and (ClientBytes < StallAfterClientBytes) and
          (WSMonotonicMs < StopAt) do
    begin
      if WaitSocket(SrvFd, False, 5) > 0 then
      begin
        Got := fpRecv(SrvFd, @Buf[0], SizeOf(Buf), 0);
        if (Got <= 0) or not SendAllRaw(CliFd, @Buf[0], Got) then Break;
      end;
      if WaitSocket(CliFd, False, 5) > 0 then
      begin
        Got := fpRecv(CliFd, @Buf[0], SizeOf(Buf), 0);
        if Got <= 0 then Break;
        Inc(ClientBytes, Got);
        if not SendAllRaw(SrvFd, @Buf[0], Got) then Break;
      end;
    end;
    if ClientBytes >= StallAfterClientBytes then
    begin
      InterlockedExchange(Stalled, 1);
      DrainEvent.WaitFor(5000);
    end;
    // Drain any buffered ciphertext until the peer closes (FIN or RST)
    // before RobustPeerReadMs. A leaked open socket stalls WaitSocket
    // until StopAt and leaves PeerReleased False.
    StopAt := WSMonotonicMs + RobustPeerReadMs;
    while True do
    begin
      WaitLeft := RemainingMs(StopAt);
      if WaitLeft <= 0 then Break;
      Got := WaitSocket(CliFd, False, WaitLeft);
      if Got <= 0 then Break;
      Got := fpRecv(CliFd, @Buf[0], SizeOf(Buf), 0);
      if Got <= 0 then
      begin
        PeerReleased := True;
        Break;
      end;
    end;
  finally
    if SrvFd >= 0 then CloseSocket(SrvFd);
    CloseSocket(CliFd);
  end;
end;

procedure CheckTlsUpgradeWriteStall(const ATls: TWSClientTls;
  const ATlsCfg: TWSTransportTls);
var
  CleanCfg: TWSTransportTls;
  SrvT: TServerThread;
  Proxy: TTlsWriteStallProxy;
  Listener: Tsocket;
  ProxyPort: Word;
  Cli: TWSClient;
  Pad, Error: string;
  Elapsed: Integer;
  ReachedWrite, Released: Boolean;
begin
  CleanCfg := ATlsCfg;
  CleanCfg.HandshakeDeadlineMs := 0;
  CleanCfg.InboundHandshakeBudget := 0;
  SrvT := nil;
  Proxy := nil;
  Listener := -1;
  Cli := nil;
  try
    SrvT := TServerThread.Create(True);
    SrvT.Srv := TWSServer.Create(0, CleanCfg, True);
    SrvT.Srv.OnMessage := Echo.OnMsg;
    SrvT.Srv.Start;
    SrvT.Start;

    Listener := OpenLoopbackListener(ProxyPort, 8192);
    if Listener < 0 then
    begin
      Check(False, 'tls: HandshakeTimeoutMs bounds a stalled encrypted upgrade write (no listener)');
      Exit;
    end;
    Proxy := TTlsWriteStallProxy.Create(True);
    Proxy.Listener := Listener;
    Proxy.ServerPort := SrvT.Srv.Port;
    Proxy.Stalled := 0;
    Proxy.DrainEvent := TEvent.Create(nil, True, False, '');
    Proxy.Start;

    Cli := TWSClient.Create;
    Cli.TlsOptions := ATls;
    Cli.HandshakeTimeoutMs := RobustTimeoutMs;
    Pad := StringOfChar('a', 4 * 1024 * 1024);
    Cli.AddHeader('X-Pad-0', Pad);
    Cli.AddHeader('X-Pad-1', Pad);
    Elapsed := TimedConnect(Cli,
      Format('wss://127.0.0.1:%d/', [ProxyPort]), Error);
    ReachedWrite := InterlockedCompareExchange(Proxy.Stalled, 0, 0) = 1;
    // Wake the proxy before freeing Cli so PeerReleased proves Connect
    // itself released the socket on timeout rather than relying on Free.
    if Listener >= 0 then
    begin
      CloseSocket(Listener);
      Listener := -1;
    end;
    Proxy.DrainEvent.SetEvent;
    Proxy.WaitFor;
    Released := Proxy.PeerReleased;
    WriteLn('       tls upgrade write stall: ', Error, ' (', Elapsed,
      ' ms, stalled=', ReachedWrite, ', released=', Released, ')');
    Check(ReachedWrite and Released and (not Cli.Open) and
      (Pos('EWSClient', Error) = 1) and (Pos('timed out', Error) > 0) and
      WithinTimeout(Elapsed, RobustTimeoutMs),
      'tls: HandshakeTimeoutMs bounds a stalled encrypted upgrade write');
  finally
    FreeAndNil(Cli);
    if Proxy <> nil then
    begin
      Proxy.Terminate;
      if Proxy.DrainEvent <> nil then Proxy.DrainEvent.SetEvent;
      if Listener >= 0 then
      begin
        CloseSocket(Listener);
        Listener := -1;
      end;
      Proxy.WaitFor;
      Proxy.DrainEvent.Free;
      Proxy.Free;
    end
    else if Listener >= 0 then
      CloseSocket(Listener);
    if SrvT <> nil then
    begin
      SrvT.Terminate;
      if SrvT.Srv <> nil then
      begin
        SrvT.Srv.Stop;
        SrvT.WaitFor;
        SrvT.Srv.Free;
      end;
      SrvT.Free;
    end;
  end;
end;

procedure RunServerTlsSection;
var
  TlsDir, TlsUrl: string;
  TlsCfg: TWSTransportTls;
  CliTls: TWSClientTls;
  TlsSrvT: TServerThread;
  TlsCli, TlsCli2: TWSClient;
  CertBefore, CertAfter: TBytes;
  TlsPort: Word;
  TlsOk: Boolean;
  {$ifdef LINUX}
  TlsProbe: TTransportSecurityConnection;
  TlsProbeFd: Tsocket;
  TlsLeft, Garbage: TBytes;
  TlsSizes: array of Integer;
  TlsCode: Word;
  TlsElapsed: Integer;
  // SSL_CERT_FILE is process-global and OpenSSL caches its trust store at
  // first client use; capture whatever it held so teardown can restore it
  // (or unset) before the CA file is deleted, rather than leaving it
  // pointing at a path that no longer exists.
  TlsPriorCert: PAnsiChar;
  TlsHadPriorCert: Boolean;
  TlsPriorCertVal: AnsiString;
  {$endif}
begin
  StressPhase := 'tls section';
  if (TlsOpenSsl = '') or not TransportSecurityServerBackendAvailable then
  begin
    if TlsRequired then
      Check(False, 'tls: required but openssl CLI or server backend unavailable')
    else
      WriteLn('skip - tls: openssl CLI or server backend unavailable');
    Exit;
  end;
  if not TlsGenerateIdentity(TlsDir) then
  begin
    Check(False, 'tls: could not create the loopback identities');
    Exit;
  end;

  try
    {$ifdef LINUX}
    // Before the first client TLS use in this process: the client's
    // OpenSSL context loads its trust store once, at connect time.
    // Capture whatever SSL_CERT_FILE held so teardown can put it back
    // (or unset) before the CA file is deleted.
    TlsPriorCert := C_getenv('SSL_CERT_FILE');
    TlsHadPriorCert := TlsPriorCert <> nil;
    if TlsHadPriorCert then TlsPriorCertVal := AnsiString(TlsPriorCert);
    C_setenv('SSL_CERT_FILE', PAnsiChar(AnsiString(TlsDir + 'ca.crt')), 1);

    TlsSrvT := nil;
    try
      TlsCfg := WSTransportNoTls;
      TlsCfg.Enabled := True;
      TlsCfg.Pkcs12Path := TlsDir + 'identity.p12';
      TlsCfg.Pkcs12Passphrase := TlsPassphrase;
      RunTlsDrainCase(TlsCfg, TlsDir + 'ca.crt');
      TlsCfg.InputHighWater := TlsInputHighWater;
      TlsCfg.OutputCapacity := TlsOutputCapacity;
      TlsCfg.HandshakeDeadlineMs := TlsHandshakeDeadlineMs;
      TlsCfg.InboundHandshakeBudget := TlsInboundBudget;
      TlsSrvT := TServerThread.Create(True);
      TlsSrvT.Srv := TWSServer.Create(0, TlsCfg, True);
      TlsSrvT.Srv.OnMessage := Echo.OnMsg;
      TlsPort := TlsSrvT.Srv.Port;
      // The leaf carries 127.0.0.1 as a DNS SAN as well as an IP one, so
      // the client's hostname check passes without a name lookup — the
      // rest of the battery dials the loopback address for the same
      // reason.
      TlsUrl := Format('wss://127.0.0.1:%d/', [TlsPort]);
      TlsSrvT.Srv.Start;
      TlsSrvT.Start;

      // The wss client session: handshake + echo, pipelining, the big
      // carry-path echo, clean close. Guarded like every probe below, so
      // a raise out of Connect/ReadMessage becomes one red check line
      // instead of an unhandled exception out of the section.
      StressPhase := 'tls section: wss client session';
      TlsCli := nil;
      try
        TlsCli := TWSClient.Create;
        TlsCli.Connect(TlsUrl);
        TlsCli.SendText(HelloProbe);
        Check(TlsCli.ReadMessage(IsText, Data) and IsText and
          (Length(Data) = Length(HelloProbe)) and
          CompareMem(@Data[0], @HelloProbe[1], Length(HelloProbe)),
          'tls: wss handshake and text echo');

        for I := 0 to 2 do
          TlsCli.SendText(PipelinedMsgs[I]);
        Ok := True;
        for I := 0 to 2 do
        begin
          S := PipelinedMsgs[I];
          Ok := Ok and TlsCli.ReadMessage(IsText, Data) and IsText and
            (Length(Data) = Length(S)) and
            CompareMem(@Data[0], @S[1], Length(S));
        end;
        Check(Ok, 'tls: three pipelined messages over wss, in order');

        // The flow-control proof. With the encrypted input window at
        // lwpt's floor, every 256 KB socket read is accepted a fraction
        // at a time and the remainder re-offered from the carry buffer;
        // with the output capacity at the floor, the echo is absorbed in
        // ~30 capacity-sized bites re-offered through OnSendReady. Any
        // byte lost, duplicated or reordered on either side breaks the
        // record stream long before the payload compare.
        SetLength(Big, TlsBigEchoBytes);
        for I := 0 to High(Big) do
          Big[I] := Byte((I * 131 + 17) and $FF);
        TlsCli.SendBinary(@Big[0], Length(Big));
        Check(TlsCli.ReadMessage(IsText, Data) and (not IsText) and
          (Length(Data) = Length(Big)) and
          CompareMem(@Data[0], @Big[0], Length(Big)),
          Format('tls: %d KiB echo intact and in order through %d-byte ' +
          'input/output windows',
          [TlsBigEchoBytes div 1024, TlsInputHighWater]));

        // The bounded form over wss: a multi-KiB echo arrives as one TLS
        // record, which the client used to ingest one byte per read —
        // the first byte woke the poll, the rest sat decrypted inside
        // the TLS layer where a readiness poll cannot see them, and the
        // call reported wrrTimeout with the message stuck. Generous
        // bound; only the outcome is asserted.
        SetLength(Big, 12 * 1024);
        for I := 0 to High(Big) do
          Big[I] := Byte((I * 7 + 3) and $FF);
        TlsCli.SendBinary(@Big[0], Length(Big));
        Check((TlsCli.ReadMessage(IsText, Data, 5000) = wrrMessage) and
          (not IsText) and (Length(Data) = Length(Big)) and
          CompareMem(@Data[0], @Big[0], Length(Big)),
          'tls: bounded read over wss delivers a 12 KiB echo whole');
        Check(TlsCli.ReadMessage(IsText, Data, 200) = wrrTimeout,
          'tls: bounded read on an idle wss stream reports wrrTimeout');

        TlsCli.Close(1000, 'done');
        Check(TlsCli.CloseReceived and (TlsCli.PeerCloseCode = 1000),
          'tls: clean close echoes 1000 over wss');
      except
        on E: Exception do
          Check(False, 'tls: wss client session raised: ' + E.Message);
      end;
      FreeAndNil(TlsCli);

      // TWSClient's own failure contract over wss (duetto#44): a TLS
      // stream that breaks mid-session ends the connection through
      // wrrClosed and Open, never through an lwpt exception.
      StressPhase := 'tls section: client TLS failure mid-stream';
      RunClientTlsFailureCase(TlsPort, tcmGarbage,
        'tls: a broken TLS record mid-stream ends the client connection ' +
        '(wrrClosed, Open False), nothing escapes ReadMessage or Close');
      RunClientTlsFailureCase(TlsPort, tcmReset,
        'tls: a reset under a wss send ends the client connection ' +
        '(wrrClosed, Open False), nothing escapes SendText or Close');
      RunClientTlsFailureCase(TlsPort, tcmCorruptThenReset,
        'tls: Linux wss:// survives alert write during TlsRead with SIGPIPE=SIG_DFL (#79)',
        True);

      // close_notify before FIN, observed from a probe that keeps its
      // socket open past the WebSocket close: lwpt's blocking read
      // returns 0 on an orderly TLS shutdown and raises on a reset. On
      // top of that TLS-level signal we require a structural FIN on the
      // raw fd (a bare recv returning 0, not an RST), so the check turns
      // on a real orderly close, not a race that read 0 first.
      StressPhase := 'tls section: close_notify probe';
      TlsOk := False;
      TlsProbeFd := RawConnectEx(TlsPort, False);
      try
        StartTransportSecurity(TlsProbe, TlsProbeFd, '127.0.0.1');
        TlsOk := TlsProbe.Active;
        TlsLeft := TlsProbeHandshake(TlsProbe, TlsPort);
        TlsOk := TlsOk and TlsProbeWrite(TlsProbe,
          BuildFrameBytes(WS_OP_CLOSE, #$03#$E8, True));
        TlsCode := ReadCloseCode(0, @TlsProbe, TlsLeft);
        TlsOk := TlsOk and (TlsCode = 1000) and
          TlsProbeSawCloseNotify(TlsProbe) and RawSawOrderlyFin(TlsProbeFd);
      except
        on E: Exception do
        begin
          TlsOk := False;
          WriteLn('       close_notify probe: ', E.Message);
        end;
      end;
      CloseTransportSecurity(TlsProbe);
      CloseSocket(TlsProbeFd);
      Check(TlsOk,
        'tls: graceful close flushes close_notify before an orderly FIN');

      // The same close, with a trailer pipelined right behind the close
      // frame — bytes the server is still holding UNREAD when its drain
      // starts. That is the case the check above cannot see on its own,
      // because a probe that goes quiet leaves an empty receive queue:
      // close() on a socket with unread bytes sends RST instead of FIN,
      // and a peer that receives RST may discard its own buffered receive
      // data, alert included. Surviving this is what says the drain
      // half-closes and reads the rest away rather than closing outright
      // — and the raw-fd FIN check is what proves it structurally, since
      // the buffered close_notify can be read 0 even as an RST is pending.
      StressPhase := 'tls section: close_notify behind a pipelined trailer';
      TlsOk := False;
      TlsProbeFd := RawConnectEx(TlsPort, False);
      try
        StartTransportSecurity(TlsProbe, TlsProbeFd, '127.0.0.1');
        TlsLeft := TlsProbeHandshake(TlsProbe, TlsPort);
        // One write, so the trailer is already in flight while the server
        // is still digesting the first clamped input window — no sleep,
        // no reliance on the server losing a race. SIGPIPE is ignored
        // process-wide (installed at program start), so a broken server
        // resetting mid-write surfaces as an EPIPE the except arm reports
        // rather than a signal that kills the battery.
        TlsOk := TlsProbe.Active and TlsProbeWrite(TlsProbe,
          BuildFrameBytes(WS_OP_CLOSE, #$03#$E8, True) +
          BuildFrameBytes(WS_OP_BINARY,
          TlsBurstPayload(0, TlsClosePipelineBytes), True));
        TlsCode := ReadCloseCode(0, @TlsProbe, TlsLeft);
        TlsOk := TlsOk and (TlsCode = 1000) and
          TlsProbeSawCloseNotify(TlsProbe) and RawSawOrderlyFin(TlsProbeFd);
      except
        // A reset in place of an orderly shutdown surfaces as an exception
        // out of lwpt's blocking client. That IS the failure this check
        // exists to catch, so name it and go red.
        on E: Exception do
        begin
          TlsOk := False;
          WriteLn('       pipelined-close probe: ', E.Message);
        end;
      end;
      CloseTransportSecurity(TlsProbe);
      CloseSocket(TlsProbeFd);
      Check(TlsOk, Format('tls: close_notify + orderly FIN survive %d KiB ' +
        'pipelined behind the close frame (unread input must not turn the ' +
        'FIN into an RST)', [TlsClosePipelineBytes div 1024]));

      // A throttled peer. The probe asks for a receive buffer a fraction
      // of the echo it is about to earn (Linux rounds SO_RCVBUF up and
      // roughly doubles the request, so the effective window is ~2x the
      // number below — the point is only that it is far smaller than the
      // pending echo), and it writes everything — one large message plus
      // a pipelined tail of small ones — before reading a byte, so the
      // server holds several messages' worth of output while more input
      // keeps arriving. What this asserts is narrow: every message comes
      // back whole and in order, which a byte lost, duplicated or
      // reordered on the transport's re-offer path would break. It
      // exercises that path under overlap; it does not directly audit the
      // accounting (the big-echo check above already carries the plain
      // carry-path proof).
      //
      // Neither write can wedge: the lead message is fully consumed
      // before its echo begins, and the tail is small enough to sit in
      // the socket buffers of a server that has stopped reading.
      StressPhase := 'tls section: throttled peer';
      TlsOk := False;
      TlsProbeFd := RawConnectEx(TlsPort, False, TlsBurstRecvBuf);
      try
        StartTransportSecurity(TlsProbe, TlsProbeFd, '127.0.0.1');
        TlsLeft := TlsProbeHandshake(TlsProbe, TlsPort);
        SetLength(TlsSizes, TlsBurstTailCount + 1);
        TlsSizes[0] := TlsBurstLeadSize;
        for I := 1 to TlsBurstTailCount do
          TlsSizes[I] := TlsBurstTailSize;
        TlsOk := True;
        for I := 0 to TlsBurstTailCount do
        begin
          S := BuildFrameBytes(WS_OP_BINARY, TlsBurstPayload(I, TlsSizes[I]),
            True);
          TlsOk := TlsOk and TlsProbeWrite(TlsProbe, S);
        end;
        TlsOk := TlsOk and TlsProbeVerifyEchoes(TlsProbe, TlsLeft, TlsSizes);
      except
        on E: Exception do
        begin
          TlsOk := False;
          WriteLn('       throttled-peer probe: ', E.Message);
        end;
      end;
      CloseTransportSecurity(TlsProbe);
      CloseSocket(TlsProbeFd);
      Check(TlsOk, Format('tls: %d KiB + %d x %d B pipelined behind a ' +
        '~%d KiB requested receive window, every echo intact and in order',
        [TlsBurstLeadSize div 1024, TlsBurstTailCount, TlsBurstTailSize,
        TlsBurstRecvBuf div 1024]));

      // Slow loris: a plausible record header, then silence. Nothing in
      // the TLS engine can time this out — only the reactor's deadline.
      // Two-sided on purpose: the drop must land AFTER half the deadline
      // (so a removed or zeroed deadline, dropping at ~0 ms, fails) and
      // BEFORE the close bound (so a real drop, not a hang, is asserted).
      StressPhase := 'tls section: handshake deadline';
      TlsOk := False;
      TlsElapsed := -1;
      try
        Fd := RawConnect(TlsPort);
        try
          S := #$16#$03#$01#$00#$C0;
          fpSend(Fd, @S[1], Length(S), TlsSendFlags);
          TlsElapsed := RawWaitForClose(Fd, TlsCloseBoundMs + 2000);
        finally
          CloseSocket(Fd);
        end;
        TlsOk := (TlsElapsed >= TlsHandshakeDeadlineMs div 2) and
          (TlsElapsed < TlsCloseBoundMs);
      except
        on E: Exception do
        begin
          TlsOk := False;
          WriteLn('       handshake-deadline probe: ', E.Message);
        end;
      end;
      Check(TlsOk,
        Format('tls: silent peer dropped by the %d ms handshake deadline ' +
        '(after %d ms, past the %d ms floor)',
        [TlsHandshakeDeadlineMs, TlsElapsed, TlsHandshakeDeadlineMs div 2]));

      // Volume guard: a well-formed but never-completing TLS handshake,
      // far more ciphertext than any handshake needs. The stream is valid
      // records by construction (TlsHandshakeFlood), so no parse error is
      // reachable — the connection can die only from the inbound budget.
      // Two-sided against the deadline: the drop must land WELL under half
      // the deadline, so the fast budget is distinguished from the slow
      // deadline (a removed budget would leave the deadline as the only
      // killer, dropping ~700 ms in, and fail this floor).
      StressPhase := 'tls section: inbound budget';
      TlsOk := False;
      TlsElapsed := -1;
      try
        Fd := RawConnect(TlsPort);
        try
          Garbage := TlsHandshakeFlood(TlsInboundBudget * 8);
          fpSend(Fd, @Garbage[0], Length(Garbage), TlsSendFlags);
          TlsElapsed := RawWaitForClose(Fd, TlsCloseBoundMs + 2000);
        finally
          CloseSocket(Fd);
        end;
        TlsOk := (TlsElapsed >= 0) and
          (TlsElapsed < TlsHandshakeDeadlineMs div 2);
      except
        on E: Exception do
        begin
          TlsOk := False;
          WriteLn('       inbound-budget probe: ', E.Message);
        end;
      end;
      Check(TlsOk,
        Format('tls: %d KiB well-formed pre-handshake flood dropped by the ' +
        '%d KiB budget after %d ms (well under the %d ms deadline)',
        [Length(Garbage) div 1024, TlsInboundBudget div 1024, TlsElapsed,
        TlsHandshakeDeadlineMs]));

      // Both guards fire per connection, not per listener.
      StressPhase := 'tls section: survivor';
      TlsOk := False;
      TlsCli := nil;
      try
        TlsCli := TWSClient.Create;
        TlsCli.Connect(TlsUrl);
        TlsCli.SendText(HelloProbe);
        TlsOk := TlsCli.ReadMessage(IsText, Data) and IsText and
          (Length(Data) = Length(HelloProbe)) and
          CompareMem(@Data[0], @HelloProbe[1], Length(HelloProbe));
        TlsCli.Close(1000, '');
      except
        on E: Exception do
        begin
          TlsOk := False;
          WriteLn('       survivor probe: ', E.Message);
        end;
      end;
      FreeAndNil(TlsCli);
      Check(TlsOk, 'tls: the listener still serves wss after both guards fired');

      // Live certificate rotation (#82): bad reload raises EWSTlsServer
      // and leaves the server serving; valid reload to a DIFFERENT identity
      // keeps an open connection echoing and serves new handshakes with the
      // new certificate DER bytes.
      StressPhase := 'tls section: ReloadTls';
      TlsOk := False;
      try
        TlsSrvT.Srv.ReloadTls(TlsDir + 'identity.p12', 'wrong-passphrase');
      except
        on EWSTlsServer do TlsOk := True;
      end;
      Check(TlsOk, 'tls: ReloadTls with bad passphrase raises EWSTlsServer');

      TlsOk := False;
      try
        TlsSrvT.Srv.ReloadTls(TlsDir + 'missing-identity.p12', TlsPassphrase);
      except
        on EWSTlsServer do TlsOk := True;
      end;
      Check(TlsOk, 'tls: ReloadTls with missing file raises EWSTlsServer');

      TlsOk := False;
      try
        SrvT.Srv.ReloadTls(TlsDir + 'identity.p12', TlsPassphrase);
      except
        on EWSTlsServer do TlsOk := True;
      end;
      Check(TlsOk, 'tls: ReloadTls on plaintext server raises EWSTlsServer');

      TlsCli := nil;
      TlsCli2 := nil;
      CertBefore := nil;
      CertAfter := nil;
      try
        TlsCli := TWSClient.Create;
        TlsCli.Connect(TlsUrl);
        CertBefore := Copy(TlsCli.PeerCertificate);
        TlsCli.SendText('before-reload');
        TlsOk := (Length(CertBefore) > 100) and
          TlsCli.ReadMessage(IsText, Data) and
          (AsRaw(Data) = 'before-reload');
        TlsSrvT.Srv.ReloadTls(TlsDir + 'identity2.p12', TlsPassphrase);
        TlsCli.SendText('after-reload');
        TlsOk := TlsOk and TlsCli.ReadMessage(IsText, Data) and
          (AsRaw(Data) = 'after-reload');
        // A fresh handshake after reload must present the rotated cert.
        TlsCli2 := TWSClient.Create;
        TlsCli2.Connect(TlsUrl);
        CertAfter := Copy(TlsCli2.PeerCertificate);
        TlsCli2.SendText('new-cert-ok');
        TlsOk := TlsOk and (Length(CertAfter) > 100) and
          (not BytesEqual(CertBefore, CertAfter)) and
          TlsCli2.ReadMessage(IsText, Data) and
          (AsRaw(Data) = 'new-cert-ok');
        TlsCli2.Close(1000, '');
        TlsCli.Close(1000, '');
      except
        on E: Exception do
        begin
          TlsOk := False;
          WriteLn('       reload probe: ', E.Message);
        end;
      end;
      FreeAndNil(TlsCli2);
      FreeAndNil(TlsCli);
      Check(TlsOk, 'tls: ReloadTls rotates to a different cert while keeping open wss echoing (#82)');

      // Custom client TLS options (#40): unset SSL_CERT_FILE so default
      // trust cannot accept the throwaway CA, verify an unrelated CA is
      // rejected under wtmAnchorsOnly, then verify CaFile=ca.crt succeeds
      // and PeerCertificate returns non-empty DER bytes.
      StressPhase := 'tls section: client TlsOptions CaFile';
      TlsOk := False;
      TlsCli := nil;
      C_unsetenv('SSL_CERT_FILE');
      try
        // Unrelated CA must fail verification.
        CliTls := WSClientDefaultTls;
        CliTls.CaFile := TlsDir + 'other-ca.crt';
        CliTls.TrustMode := wtmAnchorsOnly;
        TlsCli := TWSClient.Create;
        try
          TlsCli.TlsOptions := CliTls;
          try
            TlsCli.Connect(TlsUrl);
            TlsOk := False;
          except
            on EWSClient do TlsOk := True;
          end;
        finally
          FreeAndNil(TlsCli);
        end;

        // Matching CA must succeed even with SSL_CERT_FILE unset.
        if TlsOk then
        begin
          TlsOk := False;
          try
            CliTls := WSClientDefaultTls;
            CliTls.CaFile := TlsDir + 'ca.crt';
            CliTls.TrustMode := wtmAnchorsOnly;
            TlsCli := TWSClient.Create;
            TlsCli.TlsOptions := CliTls;
            CheckTlsAfterDeadline(TlsCli, TlsUrl);
            TlsCli.SendText('ca-file-ok');
            TlsOk := (Length(TlsCli.PeerCertificate) > 100) and
              TlsCli.ReadMessage(IsText, Data) and
              (AsRaw(Data) = 'ca-file-ok');
            TlsCli.Close(1000, '');
          except
            on E: Exception do
            begin
              TlsOk := False;
              WriteLn('       client CaFile probe: ', E.Message);
            end;
          end;
          FreeAndNil(TlsCli);
        end;
        CliTls := WSClientDefaultTls;
        CliTls.CaFile := TlsDir + 'ca.crt';
        CliTls.TrustMode := wtmAnchorsOnly;
        CheckTlsUpgradeStall(CliTls, TlsCfg);
        CheckTlsUpgradeWriteStall(CliTls, TlsCfg);
      finally
        C_setenv('SSL_CERT_FILE', PAnsiChar(AnsiString(TlsDir + 'ca.crt')), 1);
      end;
      Check(TlsOk, 'tls: TWSClient TlsOptions.CaFile (wtmAnchorsOnly) + PeerCertificate');

      // SIGPIPE guard regression (#79, write path): restore SIG_DFL temporarily and
      // write into a peer whose server was torn down; process must survive
      // and Open must go False from the failed send before Close is called.
      StressPhase := 'tls section: SIGPIPE guard (#79)';
      TlsOk := False;
      TlsCli := nil;
      fpSignal(SIGPIPE, SignalHandler(SIG_DFL));
      try
        try
          CliTls := WSClientDefaultTls;
          CliTls.CaFile := TlsDir + 'ca.crt';
          CliTls.TrustMode := wtmAnchorsOnly;
          TlsCli := TWSClient.Create;
          TlsCli.TlsOptions := CliTls;
          TlsCli.Connect(TlsUrl);
          // Tear down the server side while TlsCli is still open so the
          // peer resets/closes the TCP connection underneath SSL_write.
          TlsSrvT.Terminate;
          TlsSrvT.Srv.Stop;
          TlsSrvT.WaitFor;
          TlsSrvT.Srv.Free;
          TlsSrvT.Srv := nil;
          Sleep(50);
          SetLength(Garbage, 64 * 1024);
          FillChar(Garbage[0], Length(Garbage), $42);
          for I := 1 to 16 do
            if TlsCli.Open then
              TlsCli.SendBinary(@Garbage[0], Length(Garbage));
          TlsOk := not TlsCli.Open;
          TlsCli.Close(1000, '');
          TlsOk := TlsOk and (not TlsCli.Open);
        except
          on E: Exception do
          begin
            TlsOk := False;
            WriteLn('       sigpipe probe: ', E.Message);
          end;
        end;
      finally
        FreeAndNil(TlsCli);
        fpSignal(SIGPIPE, SignalHandler(SIG_IGN));
      end;
      Check(TlsOk, 'tls: Linux wss:// survives write into dead peer with SIGPIPE=SIG_DFL (#79)');
    finally
      StressPhase := 'tls section: teardown';
      if TlsSrvT <> nil then
      begin
        TlsSrvT.Terminate;
        if TlsSrvT.Srv <> nil then
        begin
          TlsSrvT.Srv.Stop;
          TlsSrvT.WaitFor;
          TlsSrvT.Srv.Free;
        end;
        TlsSrvT.Free;
      end;
      // Drop SSL_CERT_FILE back to whatever it was BEFORE the CA file is
      // deleted, so a later/refactored client TLS use never resolves a
      // dangling trust path (lwpt raises on a missing SSL_CERT_FILE).
      if TlsHadPriorCert then
        C_setenv('SSL_CERT_FILE', PAnsiChar(TlsPriorCertVal), 1)
      else
        C_unsetenv('SSL_CERT_FILE');
    end;
    {$else}
    // Network.framework and SChannel use the same two scoped trust
    // configurations and the same live rotation check.
    TlsSrvT := nil;
    try
      TlsCfg := WSTransportNoTls;
      TlsCfg.Enabled := True;
      TlsCfg.Pkcs12Path := TlsDir + 'identity.p12';
      TlsCfg.Pkcs12Passphrase := TlsPassphrase;
      RunTlsDrainCase(TlsCfg, TlsDir + 'ca.crt');
      TlsSrvT := TServerThread.Create(True);
      TlsSrvT.Srv := TWSServer.Create(0, TlsCfg, True);
      TlsSrvT.Srv.OnMessage := Echo.OnMsg;
      TlsPort := TlsSrvT.Srv.Port;
      TlsUrl := Format('wss://127.0.0.1:%d/', [TlsPort]);
      TlsSrvT.Srv.Start;
      TlsSrvT.Start;

      // Unrelated CA must fail verification under wtmAnchorsOnly.
      TlsOk := False;
      CliTls := WSClientDefaultTls;
      CliTls.CaFile := TlsDir + 'other-ca.crt';
      CliTls.TrustMode := wtmAnchorsOnly;
      TlsCli := TWSClient.Create;
      try
        TlsCli.TlsOptions := CliTls;
        try
          TlsCli.Connect(TlsUrl);
          TlsOk := False;
        except
          on EWSClient do TlsOk := True;
        end;
      finally
        FreeAndNil(TlsCli);
      end;
      Check(TlsOk, 'tls: native wss rejects unrelated CA under wtmAnchorsOnly');

      // Matching CA succeeds and returns PeerCertificate.
      CliTls := WSClientDefaultTls;
      CliTls.CaFile := TlsDir + 'ca.crt';
      CliTls.TrustMode := wtmAnchorsOnly;

      // ReloadTls rejection paths (#82).
      TlsOk := False;
      try
        TlsSrvT.Srv.ReloadTls(TlsDir + 'identity.p12', 'wrong-passphrase');
      except
        on EWSTlsServer do TlsOk := True;
      end;
      Check(TlsOk, 'tls: native ReloadTls with bad passphrase raises EWSTlsServer');

      TlsOk := False;
      try
        TlsSrvT.Srv.ReloadTls(TlsDir + 'missing-identity.p12', TlsPassphrase);
      except
        on EWSTlsServer do TlsOk := True;
      end;
      Check(TlsOk, 'tls: native ReloadTls with missing file raises EWSTlsServer');

      TlsOk := False;
      try
        SrvT.Srv.ReloadTls(TlsDir + 'identity.p12', TlsPassphrase);
      except
        on EWSTlsServer do TlsOk := True;
      end;
      Check(TlsOk, 'tls: native ReloadTls on plaintext server raises EWSTlsServer');

      // Valid reload to identity2.p12 keeps open session echoing and serves
      // the new certificate DER on fresh handshakes.
      TlsOk := False;
      TlsCli := nil;
      TlsCli2 := nil;
      CertBefore := nil;
      CertAfter := nil;
      try
        TlsCli := TWSClient.Create;
        TlsCli.TlsOptions := CliTls;
        CheckTlsAfterDeadline(TlsCli, TlsUrl);
        CertBefore := Copy(TlsCli.PeerCertificate);
        TlsCli.SendText('before-reload');
        TlsOk := (Length(CertBefore) > 100) and
          TlsCli.ReadMessage(IsText, Data) and
          (AsRaw(Data) = 'before-reload');
        TlsSrvT.Srv.ReloadTls(TlsDir + 'identity2.p12', TlsPassphrase);
        TlsCli.SendText('after-reload');
        TlsOk := TlsOk and TlsCli.ReadMessage(IsText, Data) and
          (AsRaw(Data) = 'after-reload');
        TlsCli2 := TWSClient.Create;
        TlsCli2.TlsOptions := CliTls;
        TlsCli2.Connect(TlsUrl);
        CertAfter := Copy(TlsCli2.PeerCertificate);
        TlsCli2.SendText('new-cert');
        TlsOk := TlsOk and (Length(CertAfter) > 100) and
          (not BytesEqual(CertBefore, CertAfter)) and
          TlsCli2.ReadMessage(IsText, Data) and
          (AsRaw(Data) = 'new-cert');
        TlsCli2.Close(1000, '');
        TlsCli.Close(1000, '');
      except
        on E: Exception do
        begin
          TlsOk := False;
          WriteLn('       native tls/reload probe: ', E.Message);
        end;
      end;
      FreeAndNil(TlsCli2);
      FreeAndNil(TlsCli);
      Check(TlsOk, 'tls: native wss + ReloadTls rotates to a different cert while keeping open session (#82)');
      CheckTlsUpgradeStall(CliTls, TlsCfg);
      CheckTlsUpgradeWriteStall(CliTls, TlsCfg);
    finally
      if TlsSrvT <> nil then
      begin
        TlsSrvT.Terminate;
        if TlsSrvT.Srv <> nil then
        begin
          TlsSrvT.Srv.Stop;
          TlsSrvT.WaitFor;
          TlsSrvT.Srv.Free;
        end;
        TlsSrvT.Free;
      end;
    end;
    {$endif}
    TlsCfg := WSTransportNoTls;
    TlsCfg.Enabled := True;
    TlsCfg.Pkcs12Path := TlsDir + 'identity.p12';
    TlsCfg.Pkcs12Passphrase := TlsPassphrase;
    RunTlsBoundedReadCases(TlsCfg, TlsDir + 'ca.crt');
    StressPhase := 'tls section: handshake stall';
    RunTlsHandshakeStall(rpmSilentTls, 'tls: a silent peer times out during Connect');
    RunTlsHandshakeStall(rpmPartialTls, 'tls: an incomplete record times out during Connect');
  finally
    RemoveTlsIdentity(TlsDir);
  end;
end;

procedure RunStressSection;
begin
  // --- concurrent-connections stress -------------------------------------
  StressPhase := 'storm';
  // The budget is a floor under the window in which all 33 threads are
  // live, so it is taken after the last Start below — not here, where a
  // worker scheduled 200 ms late would find its budget already spent and
  // record zero cycles. Seeded now only so the value is never garbage.
  Deadline := GetTickCount64 + StressBudgetMs;
  LiveEcho := StressEchoWorkerCount;
  for I := 0 to High(EchoWorkers) do
  begin
    EchoWorkers[I] := TStressEchoWorker.Create(True);
    EchoWorkers[I].Seed := I;
    EchoWorkers[I].Url := Url;
    EchoWorkers[I].DeadlinePtr := @Deadline;
    EchoWorkers[I].LiveEchoPtr := @LiveEcho;
  end;
  for I := 0 to High(DropWorkers) do
  begin
    DropWorkers[I] := TStressDropWorker.Create(True);
    DropWorkers[I].Seed := I;
    DropWorkers[I].Port := Port;
    DropWorkers[I].DeadlinePtr := @Deadline;
    DropWorkers[I].LiveEchoPtr := @LiveEcho;
  end;
  Pusher := TStressPusher.Create(True);
  Pusher.Tracker := Tracker;
  Pusher.DeadlinePtr := @Deadline;
  Pusher.LiveEchoPtr := @LiveEcho;

  for I := 0 to High(EchoWorkers) do
    EchoWorkers[I].Start;
  for I := 0 to High(DropWorkers) do
    DropWorkers[I].Start;
  Pusher.Start;
  // Every thread now exists; start the clock they all read.
  Deadline := GetTickCount64 + StressBudgetMs;

  for I := 0 to High(EchoWorkers) do
    EchoWorkers[I].WaitFor;
  for I := 0 to High(DropWorkers) do
    DropWorkers[I].WaitFor;
  Pusher.Terminate;
  Pusher.WaitFor; // no Post may race the server teardown below

  AllOk := True;
  PushAllOk := True;
  TotalCycles := 0;
  TotalPushes := 0;
  for I := 0 to High(EchoWorkers) do
  begin
    // Every worker completes a cycle unless it never ran at all — say so
    // rather than failing the line with an empty diagnostic.
    if EchoWorkers[I].Cycles = 0 then
      EchoWorkers[I].MarkFailed('worker completed no cycles');
    AllOk := AllOk and EchoWorkers[I].Ok;
    PushAllOk := PushAllOk and EchoWorkers[I].PushOk;
    Inc(TotalCycles, EchoWorkers[I].Cycles);
    Inc(TotalPushes, EchoWorkers[I].Pushes);
  end;
  Check(AllOk, Format(
    'stress: %d echo workers, %d cycles, echoes intact and in order',
    [StressEchoWorkerCount, TotalCycles]));
  for I := 0 to High(EchoWorkers) do
    if not EchoWorkers[I].Ok then
      WriteLn('       echo worker ', I, ': ', EchoWorkers[I].FailMsg);

  // Push correctness is the push check's business: a serial violation
  // shows up here, not folded into the echo line above.
  Check(PushAllOk and (TotalPushes > 0), Format(
    'stress: %d pushes interleaved, serials consecutive per connection',
    [TotalPushes]));
  for I := 0 to High(EchoWorkers) do
    if not EchoWorkers[I].PushOk then
      WriteLn('       echo worker ', I, ' push stream: ',
        EchoWorkers[I].PushFailMsg);
  if not Pusher.Ok then
    WriteLn('       pusher thread: ', Pusher.FailMsg);
  if Pusher.FatalException <> nil then
    WriteLn('       pusher thread died: ',
      Exception(Pusher.FatalException).Message);
  Check(Pusher.Ok and (Pusher.FatalException = nil),
    'stress: pusher thread survived the storm');

  AllOk := True;
  TotalDrops := 0;
  TotalTransient := 0;
  for I := 0 to High(DropWorkers) do
  begin
    if DropWorkers[I].Cycles = 0 then
      DropWorkers[I].MarkFailed('worker completed no cycles');
    AllOk := AllOk and DropWorkers[I].Ok;
    Inc(TotalDrops, DropWorkers[I].Cycles);
    Inc(TotalTransient, DropWorkers[I].TransientTotal);
  end;
  // Transient failures are reported, not asserted on: loopback churn
  // makes the odd connect or handshake read fail, and only a consecutive
  // streak (the 5-in-a-row rule in the worker) fails the battery.
  Check(AllOk, Format(
    'stress: %d abrupt drops absorbed mid-traffic (%d transient retries)',
    [TotalDrops, TotalTransient]));
  for I := 0 to High(DropWorkers) do
    if not DropWorkers[I].Ok then
      WriteLn('       drop worker ', I, ': ', DropWorkers[I].FailMsg);

  for I := 0 to High(EchoWorkers) do
    EchoWorkers[I].Free;
  for I := 0 to High(DropWorkers) do
    DropWorkers[I].Free;
  Pusher.Free;

  // Prove the server is still healthy after the storm, then leave the
  // connections open so the teardown below is a Shutdown with live
  // connections — the drain must complete and the process exit cleanly.
  StressPhase := 'storm joined; workers freed';
  LingerVerified := 0;
  LingerBad := '';
  // Local class-reference array: FPC does not zero it, and the except
  // arm below survives a partial fill — the nil guards on the read and
  // free loops need real nils, not stack garbage.
  FillChar(Linger, SizeOf(Linger), 0);
  // Runs on the main thread, so a connect that exhausts its retries
  // would abort the process before the summary; catch it and turn it
  // into the failure this check exists to report.
  try
    for I := 0 to High(Linger) do
    begin
      StressPhase := 'linger connect ' + IntToStr(I);
      Linger[I] := StressConnect(Url);
      StressPhase := 'linger send ' + IntToStr(I);
      Linger[I].SendText(LingerProbe);
    end;
    // Every connection is read and judged on its own: a short-circuit
    // would leave the later reads unrun while claiming all of them.
    for I := 0 to High(Linger) do
    begin
      StressPhase := 'linger read ' + IntToStr(I);
      LingerOk[I] := (Linger[I].ReadMessage(IsText, Data,
        StressStallLimitMs) = wrrMessage) and IsText and
        (Length(Data) = Length(LingerProbe)) and
        CompareMem(@Data[0], @LingerProbe[1], Length(LingerProbe));
      if LingerOk[I] then
        Inc(LingerVerified)
      else
        LingerBad := LingerBad + ' ' + IntToStr(I);
    end;
    if LingerBad <> '' then
      WriteLn('       linger connections that did not echo:', LingerBad);
    Check(LingerVerified = StressLingerCount, Format(
      'stress: server healthy after the storm, %d/%d connections echoed ' +
      'and held open', [LingerVerified, StressLingerCount]));
  except
    on E: Exception do
      Check(False, 'stress: server healthy after the storm (' +
        E.Message + ')');
  end;

  StressPhase := 'teardown: stop + waitfor';
  SrvT.Terminate;
  SrvT.Srv.Stop;
  SrvT.WaitFor;
  // A transport exception (e.g. a fatal ArmAccept error) unwinds Run
  // and lands here, not in a crash — surface it instead of letting a
  // dead server thread masquerade as a mystery wedge.
  if SrvT.FatalException <> nil then
    WriteLn('       server thread died: ',
      Exception(SrvT.FatalException).Message);
  Check(SrvT.FatalException = nil, 'stress: server thread survived the storm');
  // Drop the tracker's pointers while they are still valid (see
  // TStressTracker.Clear).
  Tracker.Clear;
  StressPhase := 'teardown: server free (shutdown drain)';
  SrvT.Srv.Free; // Shutdown quiesces and drains with the linger conns open
  SrvT.Free;
  // The drain is only "clean" if the peers actually saw it: Destroy
  // frees registry connections without a closing handshake, so each
  // linger client should observe abrupt closure — wrrClosed, with no
  // close code to assert.
  Ok := True;
  for I := 0 to High(Linger) do
  begin
    StressPhase := 'teardown: linger closure ' + IntToStr(I);
    Ok := Ok and (Linger[I] <> nil) and
      (Linger[I].ReadMessage(IsText, Data, StressStallLimitMs) = wrrClosed);
  end;
  Check(Ok, Format('stress: shutdown with %d live connections drained ' +
    'cleanly, every peer saw the close', [StressLingerCount]));
  StressDone := True;
  Watchdog.WaitFor; // exits within one 250 ms poll slice
  Watchdog.Free;
end;

// ---------------------------------------------------------------------------
// Open-on-Start: handlers assigned after Create must govern every
// connection. Network.framework serves handshakes on GCD as soon as the
// transport is open, so a server that opened in its constructor answered
// early peers with whatever hooks were set at that instant (none).
// ---------------------------------------------------------------------------

type
  TStartHost = class
  public
    Calls, Opens: LongInt;
    function RejectAll(var AContext: TWSUpgradeContext): Boolean;
    function AcceptAll(var AContext: TWSUpgradeContext): Boolean;
    procedure HandleOpen(AConn: TWSConnection);
  end;

function TStartHost.RejectAll(var AContext: TWSUpgradeContext): Boolean;
begin
  InterLockedIncrement(Calls);
  AContext.Reason := 'not yet';
  Result := False;
end;

function TStartHost.AcceptAll(var AContext: TWSUpgradeContext): Boolean;
begin
  InterLockedIncrement(Calls);
  Result := True;
end;

procedure TStartHost.HandleOpen(AConn: TWSConnection);
begin
  InterLockedIncrement(Opens);
end;

// The response header block on AFd, or whatever arrived before EOF, an
// error or the 5 s SO_RCVTIMEO.
function RawReadHead(AFd: Tsocket): RawByteString;
var
  Buf: array[0..4095] of Byte;
  Got: Integer;
begin
  Result := '';
  repeat
    Got := fpRecv(AFd, @Buf[0], SizeOf(Buf), 0);
    if Got <= 0 then Exit;
    SetLength(Result, Length(Result) + Got);
    Move(Buf[0], Result[Length(Result) - Got + 1], Got);
  until HandshakeFindEnd(Result) > 0;
end;

function Is101(const AHead: RawByteString): Boolean;
begin
  Result := Pos(' 101 ', Copy(AHead, 1, 16)) > 0;
end;

procedure StopServerThread(ASrvT: TServerThread);
begin
  ASrvT.Terminate;
  ASrvT.Srv.Stop;
  ASrvT.WaitFor;
  ASrvT.Srv.Free;
  ASrvT.Free;
end;

// A peer that sends a full upgrade before any hook is wired must be
// judged by the hooks wired before Start, never by the empty set.
procedure RunStartRaceCase;
var
  Host: TStartHost;
  SrvT: TServerThread;
  Fd: Tsocket;
  Req, Head: RawByteString;
  Eof: Boolean;
begin
  Host := TStartHost.Create;
  SrvT := TServerThread.Create(True);
  SrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  Check(SrvT.Srv.Port <> 0, 'start: port 0 resolves to a real port before Start');
  Fd := -1;
  Head := '';
  try
    Fd := RawConnect(SrvT.Srv.Port);
    Req := ClientBuildRequest('127.0.0.1', '/', ClientGenerateKey, False);
    fpSend(Fd, @Req[1], Length(Req), 0);
  except
    // NF may refuse outright; that is the fixed behaviour too.
  end;
  Sleep(300);
  SrvT.Srv.OnUpgradeRequest := Host.RejectAll;
  SrvT.Srv.OnOpen := Host.HandleOpen;
  SrvT.Srv.Start;
  SrvT.Start;
  if Fd <> -1 then
  begin
    Head := RawReadHead(Fd);
    CloseSocket(Fd);
  end;
  Sleep(100);
  if Is101(Head) then
    WriteLn('       early peer got: ', Copy(Head, 1, 40));
  Check(not Is101(Head),
    'start: an upgrade sent before hooks were wired never gets a 101');
  Check(Host.Opens = 0,
    'start: OnOpen never fires for a peer the late-wired hook rejects (' +
    IntToStr(Host.Calls) + ' hook calls)');
  // The hook is live for a peer arriving after Start.
  Fd := RawConnect(SrvT.Srv.Port);
  Head := RawUpgrade(Fd, '', Eof);
  CloseSocket(Fd);
  Check((not Is101(Head)) and (Host.Calls >= 1) and (Host.Opens = 0),
    'start: the late-wired reject-all hook governs connections after Start');
  StopServerThread(SrvT);
  Host.Free;
end;

procedure RunStartContractCase;
var
  Host: TStartHost;
  SrvT: TServerThread;
  Fd: Tsocket;
  T0: QWord;
  Srv: TWSServer;
  {$ifdef DARWIN}
  Head: RawByteString;
  Eof: Boolean;
  {$endif}
begin
  // Start is idempotent: twice by hand, once more inside Run.
  Host := TStartHost.Create;
  SrvT := TServerThread.Create(True);
  SrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  SrvT.Srv.OnUpgradeRequest := Host.AcceptAll;
  SrvT.Srv.OnOpen := Host.HandleOpen;
  SrvT.Srv.Start;
  SrvT.Srv.Start;
  SrvT.Start;
  Fd := RawUpgraded(SrvT.Srv.Port);
  Check(Fd <> -1, 'start: Start twice then Run still serves (idempotent)');
  if Fd <> -1 then CloseSocket(Fd);
  StopServerThread(SrvT);

  // Run without an explicit Start serves. Retry briefly while the thread
  // enters Run() so Network.framework does not cancel a racey first connect.
  SrvT := TServerThread.Create(True);
  SrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  SrvT.Srv.OnUpgradeRequest := Host.AcceptAll;
  SrvT.Start;
  T0 := GetTickCount64;
  repeat
    Fd := RawUpgraded(SrvT.Srv.Port);
    if Fd = -1 then Sleep(10);
  until (Fd <> -1) or (GetTickCount64 - T0 >= 2000);
  Check(Fd <> -1, 'start: Run without Start serves');
  if Fd <> -1 then CloseSocket(Fd);
  StopServerThread(SrvT);

  // A never-started server tears down without hanging.
  T0 := GetTickCount64;
  Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  Srv.Free;
  Check(GetTickCount64 - T0 < 3000,
    'start: destroying a never-started server returns promptly');

  // Stop is sticky across all three transports (#47): Stop before Run
  // makes Run(-1) return immediately, and a second Run(-1) stays stopped.
  T0 := GetTickCount64;
  Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  try
    Srv.Stop;
    Srv.Run(-1);
    Srv.Run(-1);
  finally
    Srv.Free;
  end;
  Check(GetTickCount64 - T0 < 3000,
    'start: Stop before Run is sticky across repeated Run(-1) calls');

  {$ifdef DARWIN}
  // Network.framework refuses (cancels) a connection before Start; the
  // listener is already up, so the TCP connect itself may complete.
  SrvT := TServerThread.Create(True);
  SrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  SrvT.Srv.OnUpgradeRequest := Host.AcceptAll;
  Head := '';
  T0 := GetTickCount64;
  try
    Fd := RawConnect(SrvT.Srv.Port);
    Head := RawUpgrade(Fd, '', Eof);
    CloseSocket(Fd);
  except
  end;
  // A refused connection closes at once. One left pending would also
  // return no 101, but only after RawConnect's 5 s receive timeout.
  Check(GetTickCount64 - T0 < 3000,
    'start (NF): a connection before Start is closed promptly');
  Check(not Is101(Head), 'start (NF): a connection before Start is refused');
  SrvT.Srv.Start;
  SrvT.Start;
  Fd := RawUpgraded(SrvT.Srv.Port);
  Check(Fd <> -1, 'start (NF): a connection after Start succeeds');
  if Fd <> -1 then CloseSocket(Fd);
  StopServerThread(SrvT);
  {$endif}
  Host.Free;
end;

procedure RunStartSection(var AStressPhase: ShortString);
begin
  AStressPhase := 'start section';
  RunStartRaceCase;
  RunStartContractCase;
end;

{$I WS.Interop.Drain.inc}
{$I WS.Interop.TlsBoundedRead.inc}

type
  TPushHost = class
  public
    LastId: NativeUInt;
    WakeCalls, TaggedCalls: LongInt;
    Closed: LongInt;
    LastPending: NativeInt;
    procedure HandleOpen(AConn: TWSConnection);
    procedure HandleClose(AConn: TWSConnection);
    procedure SendTagged(AConn: TWSConnection);
    procedure SendWake(AConn: TWSConnection);
    procedure SendAllTag(AConn: TWSConnection);
  end;

procedure TPushHost.HandleOpen(AConn: TWSConnection);
begin
  LastId := AConn.Id;
end;

procedure TPushHost.HandleClose(AConn: TWSConnection);
begin
  InterLockedIncrement(Closed);
end;

procedure TPushHost.SendTagged(AConn: TWSConnection);
var
  Msg: RawByteString;
begin
  InterLockedIncrement(TaggedCalls);
  LastPending := AConn.PendingOutput;
  Msg := 'id-post';
  AConn.SendText(@Msg[1], Length(Msg));
end;

procedure TPushHost.SendWake(AConn: TWSConnection);
var
  Msg: RawByteString;
begin
  InterLockedIncrement(WakeCalls);
  Msg := 'wake-ok';
  AConn.SendText(@Msg[1], Length(Msg));
end;

procedure TPushHost.SendAllTag(AConn: TWSConnection);
var
  Msg: RawByteString;
begin
  Msg := 'all-ok';
  AConn.SendText(@Msg[1], Length(Msg));
end;

procedure RunServerPushSection(var AStressPhase: ShortString);
var
  Host: TPushHost;
  PushSrvT: TServerThread;
  PushPort: Word;
  C1, C2: TWSClient;
  Id1, Id2: NativeUInt;
  BeforeTag, BeforeWake: LongInt;
  IsText: Boolean;
  Data: TBytes;
  S1, S2: RawByteString;
  I: Integer;
  Deadline: QWord;
begin
  AStressPhase := 'server-push section';
  Host := TPushHost.Create;
  PushSrvT := TServerThread.Create(True);
  PushSrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  PushSrvT.Srv.OnOpen := Host.HandleOpen;
  PushSrvT.Srv.OnClientClose := Host.HandleClose;
  PushPort := PushSrvT.Srv.Port;
  PushSrvT.Srv.Start;
  PushSrvT.Start;

  C1 := TWSClient.Create;
  C2 := TWSClient.Create;
  try
    C1.Connect(Format('ws://127.0.0.1:%d/', [PushPort]));
    Deadline := GetTickCount64 + 3000;
    while (Host.LastId = 0) and (GetTickCount64 < Deadline) do Sleep(5);
    Id1 := Host.LastId;

    Host.LastId := 0;
    C2.Connect(Format('ws://127.0.0.1:%d/', [PushPort]));
    Deadline := GetTickCount64 + 3000;
    while (Host.LastId = 0) and (GetTickCount64 < Deadline) do Sleep(5);
    Id2 := Host.LastId;

    Host.LastPending := -1;
    PushSrvT.Srv.Post(Id1, Host.SendTagged);
    Check((C1.ReadMessage(IsText, Data, 2000) = wrrMessage) and
      (AsRaw(Data) = 'id-post') and (Host.LastPending = 0),
      'server-push: Server.Post(Id) delivers and PendingOutput reads 0 when idle');

    for I := 1 to 50 do
      PushSrvT.Srv.Wake(Id1, Host.SendWake);
    S1 := '';
    if C1.ReadMessage(IsText, Data, 2000) = wrrMessage then S1 := AsRaw(Data);
    Check((S1 = 'wake-ok') and (Host.WakeCalls >= 1) and
      (Host.WakeCalls < 50),
      Format('server-push: Server.Wake coalesced 50 burst calls into %d',
        [Host.WakeCalls]));
    while C1.ReadMessage(IsText, Data, 50) = wrrMessage do ;
    PushSrvT.Srv.Wake(Id1, Host.SendWake);
    Check((C1.ReadMessage(IsText, Data, 2000) = wrrMessage) and
      (AsRaw(Data) = 'wake-ok'),
      'server-push: Server.Wake re-arms after previous wake drained');

    PushSrvT.Srv.PostAll(Host.SendAllTag);
    S1 := '';
    S2 := '';
    if C1.ReadMessage(IsText, Data, 2000) = wrrMessage then S1 := AsRaw(Data);
    if C2.ReadMessage(IsText, Data, 2000) = wrrMessage then S2 := AsRaw(Data);
    Check((S1 = 'all-ok') and (S2 = 'all-ok'),
      'server-push: Server.PostAll delivers to every open connection');

    C2.Close(1000, 'done');
    Deadline := WSMonotonicMs + 2000;
    while (InterLockedExchangeAdd(Host.Closed, 0) = 0) and
      (WSMonotonicMs < Deadline) do Sleep(1);
    Check(Host.Closed = 1, 'server-push: second connection has retired');
    BeforeTag := InterLockedExchangeAdd(Host.TaggedCalls, 0);
    BeforeWake := InterLockedExchangeAdd(Host.WakeCalls, 0);
    PushSrvT.Srv.Post(Id2, Host.SendTagged);
    PushSrvT.Srv.Wake(Id2, Host.SendWake);
    PushSrvT.Srv.Post(999999, Host.SendTagged);
    PushSrvT.Srv.Wake(999999, Host.SendWake);
    PushSrvT.Srv.Post(Id1, Host.SendAllTag);
    Check((C1.ReadMessage(IsText, Data, 2000) = wrrMessage) and
      (AsRaw(Data) = 'all-ok') and
      (InterLockedExchangeAdd(Host.TaggedCalls, 0) = BeforeTag) and
      (InterLockedExchangeAdd(Host.WakeCalls, 0) = BeforeWake),
      'server-push: closed and unknown IDs run no callbacks before a live sentinel');
    C1.Close(1000, 'done');
  finally
    C2.Free;
    C1.Free;
    PushSrvT.Terminate;
    PushSrvT.Srv.Stop;
    PushSrvT.WaitFor;
    PushSrvT.Srv.Free;
    PushSrvT.Free;
    Host.Free;
  end;
end;

{$I WS.Interop.Transport.inc}

type
  TApiHost = class
  public
    Opened: TEvent;
    SeenUpgradePeer: string;
    SeenUpgradePort: Word;
    SeenOpenPeer: string;
    SeenOpenPort: Word;
    SeenPath: string;
    SeenSubproto: string;
    FragCalls: LongInt;
    FragBody: RawByteString;
    ForceInvalidProto: Boolean;
    MidFragRejected: Boolean;
    OversizePingRejected: Boolean;
    BadCloseRejected: Boolean;
    RepeatBadCloseRejected: Boolean;
    BadCloseDone: LongInt;
    HeaderMode: Integer; // 0=normal, 1=multi Set-Cookie, 2=reserved, 3=dup
    function HandleUpgrade(var AContext: TWSUpgradeContext): Boolean;
    procedure HandleOpen(AConn: TWSConnection);
    procedure HandleFragment(AConn: TWSConnection;
      AText, AFirst, AFinal: Boolean; P: PByte; Len: NativeInt);
  end;

function TApiHost.HandleUpgrade(var AContext: TWSUpgradeContext): Boolean;
begin
  SeenUpgradePeer := AContext.PeerAddress;
  SeenUpgradePort := AContext.PeerPort;
  if ForceInvalidProto then
    AContext.SelectedProtocol := 'not-offered'
  else if HeaderMode = 1 then
  begin
    AContext.AddHeader('Set-Cookie', 'a=1; Path=/');
    AContext.AddHeader('Set-Cookie', 'b=2; Path=/');
  end
  else if HeaderMode = 2 then
    AContext.ResponseHeaders := 'Content-Length: 0'#13#10
  else if HeaderMode = 3 then
    AContext.ResponseHeaders := 'X-Dup: 1'#13#10'x-dup: 2'#13#10
  else
    AContext.AddHeader('X-Duetto-Test', 'ok');
  Result := True;
end;

procedure TApiHost.HandleOpen(AConn: TWSConnection);
var
  BigPayload: RawByteString;
begin
  SeenOpenPeer := AConn.PeerAddress;
  SeenOpenPort := AConn.PeerPort;
  SeenPath := AConn.Path;
  SeenSubproto := AConn.Subprotocol;
  Opened.SetEvent;
  // Server-initiated Ping (#41) and fragmented reply (#42); verify misuse
  // fails loudly with EWSProtocol instead of silently dropping. Use a
  // >= 1024-byte payload mid-fragment so the gather-send path is exercised.
  AConn.Ping('srv-ping');
  try
    AConn.Ping(StringOfChar('x', 126));
  except
    on EWSProtocol do OversizePingRejected := True;
  end;
  if AConn.BeginMessage(True) then
  begin
    AConn.SendFragment(PByte(@RawByteString('frag-')[1]), 5, False);
    BigPayload := StringOfChar('b', 1024);
    try
      AConn.SendText(PByte(@BigPayload[1]), Length(BigPayload));
    except
      on EWSProtocol do MidFragRejected := True;
    end;
    AConn.EndMessage(PByte(@RawByteString('ok')[1]), 2);
  end;
end;

procedure TApiHost.HandleFragment(AConn: TWSConnection;
  AText, AFirst, AFinal: Boolean; P: PByte; Len: NativeInt);
var
  S: RawByteString;
begin
  InterLockedIncrement(FragCalls);
  if AFirst then
    FragBody := '';
  if Len > 0 then
  begin
    SetLength(S, Len);
    Move(P^, S[1], Len);
    FragBody := FragBody + S;
  end;
  if AFinal then
  begin
    if FragBody = 'cork-probe' then
    begin
      // Observable corking check: with MaxPendingOutput = 0, cork-a must
      // stay buffered until this callback finishes the 250 ms sleep.
      AConn.SendText(@RawByteString('cork-a')[1], 6);
      Sleep(250);
      AConn.SendText(@RawByteString('cork-b')[1], 6);
    end
    else if FragBody = 'bad-close-probe' then
    begin
      try
        try
          AConn.Close(1000, #$C3#$28);
        except
          on EWSProtocol do BadCloseRejected := True;
        end;
        if AConn.SendText(@RawByteString('still-open')[1], 10) then
        begin
          AConn.Close(1000, 'closing-ok');
          try
            AConn.Close(1000, #$C3#$28);
          except
            on EWSProtocol do RepeatBadCloseRejected := True;
          end;
        end;
      finally
        InterLockedExchange(BadCloseDone, 1);
      end;
    end
    else
      AConn.SendText(@FragBody[1], Length(FragBody));
  end;
end;

{$ifdef LINUX}
function CreateServerAndFindEpollFd(out ASrv: TWSServer): Integer;
var
  Before: array of Integer;
  SR: TSearchRec;
  Fd, I: Integer;
  Target: RawByteString;
  Seen: Boolean;
begin
  Result := -1;
  ASrv := nil;
  Before := nil;
  if FindFirst('/proc/self/fd/*', faAnyFile, SR) = 0 then
  try
    repeat
      if TryStrToInt(SR.Name, Fd) then
      begin
        Target := fpReadLink('/proc/self/fd/' + SR.Name);
        if Pos('eventpoll', Target) > 0 then
        begin
          SetLength(Before, Length(Before) + 1);
          Before[High(Before)] := Fd;
        end;
      end;
    until FindNext(SR) <> 0;
  finally
    FindClose(SR);
  end;
  ASrv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  if FindFirst('/proc/self/fd/*', faAnyFile, SR) = 0 then
  try
    repeat
      if TryStrToInt(SR.Name, Fd) then
      begin
        Target := fpReadLink('/proc/self/fd/' + SR.Name);
        if Pos('eventpoll', Target) > 0 then
        begin
          Seen := False;
          for I := 0 to High(Before) do
            if Before[I] = Fd then
            begin
              Seen := True;
              Break;
            end;
          if not Seen then
          begin
            Result := Fd;
            Break;
          end;
        end;
      end;
    until FindNext(SR) <> 0;
  finally
    FindClose(SR);
  end;
end;
{$endif}

procedure RunServerApiSection(var AStressPhase: ShortString);
const
  BadCloseWaitMs = 2000;
  BadClosePollMs = 5;
var
  ApiSrvT: TServerThread;
  Host: TApiHost;
  ApiPort: Word;
  Fd: Tsocket;
  Head, Wire, Resp: RawByteString;
  Eof, ReloadRejected, GotFrag: Boolean;
  Cli_: TWSClient;
  IsText: Boolean;
  Data, Data2: TBytes;
  CorkT0, CorkFirstMs, Deadline: QWord;
  {$ifdef LINUX}
  FaultSrv: TWSServer;
  EpFd: Integer;
  FirstErr, SecondErr: Boolean;
  {$endif}
begin
  AStressPhase := 'server-api section';
  Host := TApiHost.Create;
  Host.Opened := TEvent.Create(nil, True, False, '');
  ApiSrvT := TServerThread.Create(True);
  ApiSrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  ApiSrvT.Srv.SetProtocols(['chat', 'graphql-ws']);
  ApiSrvT.Srv.OnUpgradeRequest := Host.HandleUpgrade;
  ApiSrvT.Srv.OnOpen := Host.HandleOpen;
  ApiSrvT.Srv.OnFragment := Host.HandleFragment;
  ApiPort := ApiSrvT.Srv.Port;
  ApiSrvT.Srv.Start;
  ApiSrvT.Start;

  try
    // Raw upgrade with Sec-WebSocket-Protocol to verify 101 headers + custom header.
    Fd := RawConnect(ApiPort);
    Head := RawUpgrade(Fd,
      'Sec-WebSocket-Protocol: other, graphql-ws'#13#10, Eof);
    // Completion of the 101 can race OnOpen. Keep the peer alive until
    // the callback publishes its snapshot before inspecting its fields.
    Check(Host.Opened.WaitFor(3000) = wrSignaled,
      'server-api: OnOpen completed the peer snapshot');
    CloseSocket(Fd);
    Check(Is101(Head) and
      (HeaderValue(Head, 'Sec-WebSocket-Protocol') = 'graphql-ws') and
      (HeaderValue(Head, 'X-Duetto-Test') = 'ok'),
      'server-api: subprotocol negotiation and custom 101 response header');
    Check((Host.SeenUpgradePeer = '127.0.0.1') and (Host.SeenUpgradePort > 0) and
      (Host.SeenOpenPeer = '127.0.0.1') and (Host.SeenOpenPort > 0) and
      (Host.SeenPath = '/') and (Host.SeenSubproto = 'graphql-ws'),
      'server-api: PeerAddress/PeerPort, Path and Subprotocol populated');

    // Invalid SelectedProtocol (not offered by client) must be refused 403.
    Host.ForceInvalidProto := True;
    Fd := RawConnect(ApiPort);
    Head := RawUpgrade(Fd, 'Sec-WebSocket-Protocol: chat'#13#10, Eof);
    CloseSocket(Fd);
    Check(Pos('HTTP/1.1 403 ', Head) = 1,
      'server-api: unoffered SelectedProtocol refused 403');
    Host.ForceInvalidProto := False;

    // Multiple Set-Cookie response headers are allowed (RFC 9110 §5.3 / RFC 6265 §3).
    Host.HeaderMode := 1;
    Fd := RawConnect(ApiPort);
    Head := RawUpgrade(Fd, '', Eof);
    CloseSocket(Fd);
    Check(Is101(Head) and
      (Pos('Set-Cookie: a=1; Path=/', Head) > 0) and
      (Pos('Set-Cookie: b=2; Path=/', Head) > 0),
      'server-api: multiple Set-Cookie response headers allowed');

    // Reserved or duplicate non-Set-Cookie ResponseHeaders are refused 403.
    Host.HeaderMode := 2;
    Fd := RawConnect(ApiPort);
    Head := RawUpgrade(Fd, '', Eof);
    CloseSocket(Fd);
    Check(Pos('HTTP/1.1 403 ', Head) = 1,
      'server-api: reserved ResponseHeaders refused 403');

    Host.HeaderMode := 3;
    Fd := RawConnect(ApiPort);
    Head := RawUpgrade(Fd, '', Eof);
    CloseSocket(Fd);
    Check(Pos('HTTP/1.1 403 ', Head) = 1,
      'server-api: duplicate non-Set-Cookie ResponseHeaders refused 403');
    Host.HeaderMode := 0;

    // Client receives server Ping (auto-ponged) + server fragmented 'frag-ok',
    // then sends a message handled by OnFragment and gets it echoed back.
    // MaxPendingOutput = 0 (unbounded) must keep write corking active across
    // all transports (observable: 'cork-a' arrives only after the 250 ms sleep).
    ApiSrvT.Srv.MaxPendingOutput := 0;
    Host.FragCalls := 0;
    Host.FragBody := '';
    Cli_ := TWSClient.Create;
    try
      Cli_.Connect(Format('ws://127.0.0.1:%d/stream', [ApiPort]));
      GotFrag := (Cli_.ReadMessage(IsText, Data, 2000) = wrrMessage) and
        IsText and (AsRaw(Data) = 'frag-ok');
      Check(GotFrag and (Host.SeenPath = '/stream'),
        'server-api: server Ping + fragmented BeginMessage/SendFragment/EndMessage');
      Check(Host.MidFragRejected and Host.OversizePingRejected,
        'server-api: mid-fragment SendText and >125 B Ping raise EWSProtocol');
      Cli_.SendText('via-fragment-cb');
      Check((Cli_.ReadMessage(IsText, Data, 2000) = wrrMessage) and
        (AsRaw(Data) = 'via-fragment-cb') and (Host.FragCalls >= 1),
        'server-api: OnFragment streams inbound messages');
      CorkT0 := WSMonotonicMs;
      Cli_.SendText('cork-probe');
      CorkFirstMs := 0;
      if (Cli_.ReadMessage(IsText, Data, 2000) = wrrMessage) and
         (AsRaw(Data) = 'cork-a') then
        CorkFirstMs := WSMonotonicMs - CorkT0;
      Check((CorkFirstMs >= 180) and
        (Cli_.ReadMessage(IsText, Data2, 2000) = wrrMessage) and
        (AsRaw(Data2) = 'cork-b'),
        Format('server-api: write corking buffers replies when MaxPendingOutput = 0 (first reply %d ms)',
          [CorkFirstMs]));
      Host.BadCloseDone := 0;
      Cli_.SendText('bad-close-probe');
      GotFrag := (Cli_.ReadMessage(IsText, Data, 2000) = wrrMessage) and
        IsText and (AsRaw(Data) = 'still-open') and
        (Cli_.ReadMessage(IsText, Data2, 2000) = wrrClosed);
      // AConn.Close flushes immediately before the repeat invalid-UTF-8 Close
      // check runs on the server thread; wait for HandleFragment to finish.
      Deadline := WSMonotonicMs + BadCloseWaitMs;
      while (InterLockedCompareExchange(Host.BadCloseDone, 0, 0) = 0) and
            (WSMonotonicMs < Deadline) do
        Sleep(BadClosePollMs);
      Check(GotFrag and
        (InterLockedCompareExchange(Host.BadCloseDone, 0, 0) <> 0) and
        Host.BadCloseRejected and Host.RepeatBadCloseRejected and
        (Cli_.CloseCode = 1000) and (Cli_.CloseReason = 'closing-ok'),
        'server-api: invalid UTF-8 Close raises EWSProtocol on open and closing connections without tearing down');
    finally
      Cli_.Free;
    end;

    {$ifdef LINUX}
    // Fault-injected epoll_wait EBADF: Run raises EWSTransport and remains
    // sticky across repeated calls, and Stopped flips True (ADR-0007).
    EpFd := -1;
    FaultSrv := nil;
    FirstErr := False;
    SecondErr := False;
    try
      EpFd := CreateServerAndFindEpollFd(FaultSrv);
      if (FaultSrv <> nil) and (EpFd >= 0) then
      begin
        FaultSrv.Start;
        fpClose(EpFd);
        try
          FaultSrv.Run(100);
        except
          on EWSTransport do FirstErr := True;
        end;
        try
          FaultSrv.Run(100);
        except
          on EWSTransport do SecondErr := True;
        end;
        Check(FirstErr and SecondErr and FaultSrv.Stopped,
          'server-api: fatal epoll_wait raises sticky EWSTransport and sets Stopped');
      end
      else
        Check(False, 'server-api: locate epoll fd for EWSTransport fault test');
    finally
      FaultSrv.Free;
    end;
    {$endif}

    // ReloadTls on a plaintext server must raise.
    ReloadRejected := False;
    try
      ApiSrvT.Srv.ReloadTls('missing.p12', '');
    except
      on Exception do ReloadRejected := True;
    end;
    Check(ReloadRejected, 'server-api: ReloadTls on plaintext server raises');
    Check(not ApiSrvT.Srv.Stopped, 'server-api: Stopped is False while running');
  finally
    ApiSrvT.Terminate;
    ApiSrvT.Srv.Stop;
    ApiSrvT.WaitFor;
    Check(ApiSrvT.Srv.Stopped, 'server-api: Stopped is True after Stop');
    ApiSrvT.Srv.Free;
    ApiSrvT.Free;
    Host.Opened.Free;
    Host.Free;
  end;
  Wire := '';
  Resp := '';
  if Wire <> Resp then ;
end;

type
  TClientApiHost = class
  public
    SeenOrigin: string;
    SeenAuth: string;
    function HandleUpgrade(var AContext: TWSUpgradeContext): Boolean;
    procedure HandleMsg(AConn: TWSConnection; AText: Boolean; P: PByte;
      Len: NativeInt);
  end;

  TClientBadCloseHandler = class
  public
    RejectedInHandler: Boolean;
    StillOpenAfterReject: Boolean;
    EchoedAfterReject: Boolean;
    procedure HandleMsg(AClient: TWSClient; AText: Boolean; P: PByte;
      Len: NativeInt);
  end;

procedure TClientBadCloseHandler.HandleMsg(AClient: TWSClient; AText: Boolean;
  P: PByte; Len: NativeInt);
var
  Msg: RawByteString;
begin
  SetLength(Msg, Len);
  if Len > 0 then Move(P^, Msg[1], Len);
  if Msg = 'in-handler-bad-close' then
  begin
    try
      AClient.Close(1000, #$C3#$28);
    except
      on EWSClient do RejectedInHandler := True;
    end;
    StillOpenAfterReject := AClient.Open;
    if StillOpenAfterReject then
      AClient.SendText('after-handler-bad-close');
  end
  else if Msg = 'after-handler-bad-close' then
  begin
    EchoedAfterReject := True;
    AClient.Close(1000, 'handler-done');
  end;
end;

function TClientApiHost.HandleUpgrade(var AContext: TWSUpgradeContext): Boolean;
begin
  SeenOrigin := AContext.Request.Origin;
  SeenAuth := HeaderValue(AContext.RawRequest, 'Authorization');
  Result := True;
end;

procedure TClientApiHost.HandleMsg(AConn: TWSConnection; AText: Boolean;
  P: PByte; Len: NativeInt);
begin
  if AText then AConn.SendText(P, Len) else AConn.SendBinary(P, Len);
end;

procedure RunClientApiSection(var AStressPhase: ShortString);
var
  ApiSrvT: TServerThread;
  Host: TClientApiHost;
  ApiPort: Word;
  Cli_: TWSClient;
  CloseHandler: TClientBadCloseHandler;
  IsText, Rejected: Boolean;
  Data: TBytes;
  BadTls: TWSClientTls;
begin
  AStressPhase := 'client-api section';
  Host := TClientApiHost.Create;
  ApiSrvT := TServerThread.Create(True);
  ApiSrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  ApiSrvT.Srv.SetProtocols(['chat', 'graphql-ws']);
  ApiSrvT.Srv.OnUpgradeRequest := Host.HandleUpgrade;
  ApiSrvT.Srv.OnMessage := Host.HandleMsg;
  ApiPort := ApiSrvT.Srv.Port;
  ApiSrvT.Srv.Start;
  ApiSrvT.Start;

  try
    // Origin, custom headers, subprotocol negotiation, fragmented client send.
    Cli_ := TWSClient.Create;
    try
      Cli_.Origin := 'https://client.example';
      Cli_.AddHeader('Authorization', 'Bearer tok123');
      Cli_.SetProtocols(['v1', 'graphql-ws']);
      Cli_.Connect(Format('ws://127.0.0.1:%d/', [ApiPort]));
      Check((Cli_.SelectedProtocol = 'graphql-ws') and
        (Host.SeenOrigin = 'https://client.example') and
        (Host.SeenAuth = 'Bearer tok123'),
        'client-api: Origin, custom header, and Sec-WebSocket-Protocol negotiation');

      Check(Cli_.BeginMessage(True) and
        Cli_.SendFragment(PByte(@RawByteString('cli-')[1]), 4, False),
        'client-api: fragmented BeginMessage/SendFragment started');
      Rejected := False;
      try
        Cli_.SendText('nope');
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected and
        Cli_.EndMessage(PByte(@RawByteString('frag')[1]), 4) and
        (Cli_.ReadMessage(IsText, Data, 2000) = wrrMessage) and
        IsText and (AsRaw(Data) = 'cli-frag'),
        'client-api: mid-fragment SendText raises EWSClient and stream finishes cleanly');
      Rejected := False;
      try
        Cli_.Ping(StringOfChar('p', 126));
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected, 'client-api: >125 B Ping raises EWSClient');
      Rejected := False;
      try
        Cli_.Close(1000, #$C3#$28);
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected and Cli_.Open,
        'client-api: invalid UTF-8 Close raises EWSClient and keeps connection open');
      Cli_.SendText('after-bad-close');
      Check((Cli_.ReadMessage(IsText, Data, 2000) = wrrMessage) and
        IsText and (AsRaw(Data) = 'after-bad-close'),
        'client-api: connection stays usable after invalid UTF-8 Close');
      CloseHandler := TClientBadCloseHandler.Create;
      try
        Cli_.OnMessage := CloseHandler.HandleMsg;
        Cli_.SendText('in-handler-bad-close');
        Check((Cli_.ReadMessage(IsText, Data, 2000) = wrrClosed) and
          CloseHandler.RejectedInHandler and CloseHandler.StillOpenAfterReject and
          CloseHandler.EchoedAfterReject and (Cli_.CloseCode = 1000),
          'client-api: invalid UTF-8 Close inside OnMessage raises EWSClient without dropping connection');
      finally
        Cli_.OnMessage := nil;
        CloseHandler.Free;
      end;
    finally
      Cli_.Free;
    end;

    // Header injection guards (#38).
    Cli_ := TWSClient.Create;
    try
      Rejected := False;
      try
        Cli_.AddHeader('X-Bad', 'a'#13#10'Evil: 1');
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected, 'client-api: CR/LF in custom header value rejected');

      Rejected := False;
      try
        Cli_.Origin := 'https://x'#10'Evil: 1';
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected, 'client-api: CR/LF in Origin rejected');

      Rejected := False;
      try
        Cli_.AddHeader('Sec-WebSocket-Protocol', 'chat');
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected, 'client-api: reserved negotiation header in AddHeader rejected');

      Rejected := False;
      try
        Cli_.AddHeader('Content-Length', '0');
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected, 'client-api: Content-Length in AddHeader rejected');

      Rejected := False;
      try
        Cli_.AddHeader('X-Ctrl', 'bad'#7'val');
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected, 'client-api: ASCII control char in AddHeader value rejected');

      Cli_.AddHeader('X-Once', 'first');
      Rejected := False;
      try
        Cli_.AddHeader('x-once', 'second');
      except
        on EWSClient do Rejected := True;
      end;
      Cli_.ClearHeaders;
      Check(Rejected, 'client-api: duplicate header name in AddHeader rejected');

      Rejected := False;
      try
        Cli_.SetProtocols(['chat', 'chat']);
      except
        on EWSClient do Rejected := True;
      end;
      Check(Rejected, 'client-api: duplicate subprotocol in SetProtocols rejected');

      // Malformed TLS options fail before connecting (#40): assert the
      // pre-connect validation diagnostic specifically, not a TCP refusal.
      BadTls := WSClientDefaultTls;
      BadTls.TrustMode := wtmAnchorsOnly; // no anchors supplied
      Cli_.TlsOptions := BadTls;
      Rejected := False;
      try
        Cli_.Connect('wss://127.0.0.1:1/');
      except
        on E: EWSClient do
          Rejected := Pos('invalid TLS options', E.Message) > 0;
      end;
      Check(Rejected, 'client-api: invalid TlsOptions (anchors-only without anchors) rejected');

      BadTls := WSClientDefaultTls;
      BadTls.CaFile := '/tmp/ca.pem';
      SetLength(BadTls.TrustAnchorsPem, 4);
      Cli_.TlsOptions := BadTls;
      Rejected := False;
      try
        Cli_.Connect('wss://127.0.0.1:1/');
      except
        on E: EWSClient do
          Rejected := Pos('CaFile or TrustAnchorsPem', E.Message) > 0;
      end;
      Check(Rejected, 'client-api: conflicting CaFile + TrustAnchorsPem rejected');

      BadTls := WSClientDefaultTls;
      BadTls.ClientPkcs12Path := '/tmp/id.p12';
      SetLength(BadTls.ClientPkcs12, 4);
      Cli_.TlsOptions := BadTls;
      Rejected := False;
      try
        Cli_.Connect('wss://127.0.0.1:1/');
      except
        on E: EWSClient do
          Rejected := Pos('ClientPkcs12Path or ClientPkcs12', E.Message) > 0;
      end;
      Check(Rejected, 'client-api: conflicting ClientPkcs12Path + ClientPkcs12 rejected');
    finally
      Cli_.Free;
    end;
  finally
    ApiSrvT.Terminate;
    ApiSrvT.Srv.Stop;
    ApiSrvT.WaitFor;
    ApiSrvT.Srv.Free;
    ApiSrvT.Free;
    Host.Free;
  end;
end;

type
  TTrimProbeHost = class
  public
    ConnId: NativeUInt;
    Opened, Captured, Checked: TEvent;
    OpenedDeflater, OpenedInflater: Boolean;
    AfterDeflater, AfterInflater: Boolean;
    CapBefore, CapAfter: NativeInt;
    OversizeBefore, OversizeAfter: Boolean;
    procedure OnOpen(AConn: TWSConnection);
    procedure OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte; ALen: NativeInt);
    procedure ReadCapAfter(AConn: TWSConnection);
  end;

procedure TTrimProbeHost.OnOpen(AConn: TWSConnection);
begin
  ConnId := AConn.Id;
  OpenedDeflater := AConn.Proto.HasDeflater;
  OpenedInflater := AConn.Proto.HasInflater;
  if Opened <> nil then Opened.SetEvent;
end;

procedure TTrimProbeHost.OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte;
  ALen: NativeInt);
begin
  if not AConn.SendBinary(P, ALen) then Exit;
  // Capture pre-idle capacity inside the message callback before the idle
  // trim clock can elapse under host scheduling jitter.
  CapBefore := AConn.Proto.MsgCapacity;
  OversizeBefore := AConn.Proto.HasOversizeBuffers;
  AfterDeflater := AConn.Proto.HasDeflater;
  AfterInflater := AConn.Proto.HasInflater;
  Captured.SetEvent;
end;

procedure TTrimProbeHost.ReadCapAfter(AConn: TWSConnection);
begin
  CapAfter := AConn.Proto.MsgCapacity;
  OversizeAfter := AConn.Proto.HasOversizeBuffers;
  Checked.SetEvent;
end;

procedure RunIdleBufferTrimCase(ACompressed: Boolean);
var
  TrimSrvT: TServerThread;
  Host: TTrimProbeHost;
  Cli_: TWSClient;
  Big, Reply: TBytes;
  IsText: Boolean;
  Ready: Boolean;
  EchoDoneMs, PollElapsedMs: QWord;
  PollRes: TWSReadResult;
begin
  if ACompressed then StressPhase := 'compressed idle trim'
  else StressPhase := 'idle trim';
  Host := TTrimProbeHost.Create;
  Host.Opened := TEvent.Create(nil, True, False, '');
  Host.Captured := TEvent.Create(nil, True, False, '');
  Host.Checked := TEvent.Create(nil, True, False, '');
  TrimSrvT := TServerThread.Create(True);
  TrimSrvT.Srv := TWSServer.Create(0, ACompressed);
  TrimSrvT.Srv.LazyDeflate := ACompressed;
  // Default keepalive/idle clocks stay off (0); only shorten the idle trim
  // window so the test completes in under a second.
  TrimSrvT.Srv.BufferTrimIdleMs := 200;
  TrimSrvT.Srv.OnOpen := Host.OnOpen;
  TrimSrvT.Srv.OnMessage := Host.OnMsg;
  TrimSrvT.Srv.Start;
  TrimSrvT.Start;
  try
    Cli_ := TWSClient.Create;
    try
      Cli_.BufferTrimIdleMs := 200;
      Cli_.LazyDeflate := ACompressed;
      Cli_.Connect(Format('ws://127.0.0.1:%d/', [TrimSrvT.Srv.Port]), ACompressed);
      Check(Cli_.Deflate.Enabled = ACompressed,
        'idle-trim: negotiated compression ' + BoolToStr(ACompressed, True));
      if ACompressed then
      begin
        Check((not Cli_.Proto.HasDeflater) and (not Cli_.Proto.HasInflater),
          'lazy-deflate: client leaves both codecs nil after connect');
        Check((Host.Opened.WaitFor(2000) = wrSignaled) and
          (not Host.OpenedDeflater) and (not Host.OpenedInflater),
          'lazy-deflate: server leaves both codecs nil after handshake');
      end;
      SetLength(Big, 600 * 1024);
      FillChar(Big[0], Length(Big), $5A);
      Cli_.SendBinary(@Big[0], Length(Big));
      Check((Cli_.ReadMessage(IsText, Reply, 5000) = wrrMessage) and
        (not IsText) and (Length(Reply) = Length(Big)) and
        CompareMem(@Reply[0], @Big[0], Length(Big)),
        'idle-trim: 600 KiB echo round-trip succeeded');
      if ACompressed then
        Check(Cli_.Proto.HasDeflater and Cli_.Proto.HasInflater,
          'lazy-deflate: client allocates both codecs after compressed round-trip');
      EchoDoneMs := WSMonotonicMs;
      // A zero-timeout poll before the quiet window elapses must keep client
      // buffers warm so polling clients retain large-message performance.
      PollRes := Cli_.ReadMessage(IsText, Reply, 0);
      PollElapsedMs := WSMonotonicMs - EchoDoneMs;
      Check((PollRes = wrrTimeout) and
        ((PollElapsedMs >= QWord(Cli_.BufferTrimIdleMs)) or
         (Cli_.Proto.HasOversizeBuffers and (ACompressed or
          ((Cli_.Proto.MsgCapacity > 512 * 1024) and
           (Cli_.Proto.OutCapacity > 512 * 1024))))),
        Format('idle-trim: client 0 ms poll keeps >512 KiB buffers warm within quiet window (elapsed=%d ms, msg=%d, out=%d)',
          [PollElapsedMs, Cli_.Proto.MsgCapacity, Cli_.Proto.OutCapacity]));
      // Server's FMsg capacity captured in OnMsg before the quiet window.
      Ready := Host.Captured.WaitFor(2000) = wrSignaled;
      Check(Ready and Host.OversizeBefore and
        (ACompressed or (Host.CapBefore > 512 * 1024)),
        Format('idle-trim: server keeps >512 KiB buffer warm immediately after spike (got %d)',
          [Host.CapBefore]));
      if ACompressed then
        Check(Ready and Host.AfterDeflater and Host.AfterInflater,
          'lazy-deflate: server allocates both codecs after compressed round-trip');
      // After >2x BufferTrimIdleMs of silence (and client ReadMessage timeout),
      // both client and server idle trim clocks must release all >512 KiB
      // buffers even with PingIntervalMs=0 and IdleTimeoutMs=0.
      Check(Cli_.ReadMessage(IsText, Reply, 550) = wrrTimeout,
        'idle-trim: client ReadMessage timed out during quiet window');
      Check((not Cli_.Proto.HasOversizeBuffers) and
        (ACompressed or ((Cli_.Proto.MsgCapacity = 0) and
         (Cli_.Proto.OutCapacity = 0))),
        Format('idle-trim: client released idle >512 KiB buffers after quiet window (msg=%d, out=%d, oversize=%s)',
          [Cli_.Proto.MsgCapacity, Cli_.Proto.OutCapacity,
           BoolToStr(Cli_.Proto.HasOversizeBuffers, True)]));
      if Ready then TrimSrvT.Srv.Post(Host.ConnId, Host.ReadCapAfter);
      Ready := Ready and (Host.Checked.WaitFor(2000) = wrSignaled);
      Check(Ready and (Host.CapAfter = 0) and (not Host.OversizeAfter),
        Format('idle-trim: server released idle >512 KiB buffers with keepalive off (msg=%d, oversize=%s)',
          [Host.CapAfter, BoolToStr(Host.OversizeAfter, True)]));
      if ACompressed then
      begin
        Cli_.SendBinary(@Big[0], 4096);
        Check((Cli_.ReadMessage(IsText, Reply, 5000) = wrrMessage) and
          (not IsText) and (Length(Reply) = 4096) and
          CompareMem(@Reply[0], @Big[0], 4096),
          'idle-trim: compressed echo after idle keeps the dictionary');
      end;
      Cli_.Close(1000, '');
    finally
      Cli_.Free;
    end;
  finally
    TrimSrvT.Terminate;
    TrimSrvT.Srv.Stop;
    TrimSrvT.WaitFor;
    TrimSrvT.Srv.Free;
    TrimSrvT.Free;
    Host.Checked.Free;
    Host.Captured.Free;
    Host.Opened.Free;
    Host.Free;
  end;
end;

procedure RunEagerDeflateDefaultCase;
var
  SrvT_: TServerThread;
  Host: TTrimProbeHost;
  Cli_: TWSClient;
begin
  StressPhase := 'eager deflate default';
  Host := TTrimProbeHost.Create;
  Host.Opened := TEvent.Create(nil, True, False, '');
  SrvT_ := TServerThread.Create(True);
  SrvT_.Srv := TWSServer.Create(0, True);
  SrvT_.Srv.OnOpen := Host.OnOpen;
  SrvT_.Srv.Start;
  SrvT_.Start;
  try
    Cli_ := TWSClient.Create;
    try
      Check((not SrvT_.Srv.LazyDeflate) and (not Cli_.LazyDeflate),
        'eager-deflate: LazyDeflate defaults to False on client and server');
      Cli_.Connect(Format('ws://127.0.0.1:%d/', [SrvT_.Srv.Port]), True);
      Check(Cli_.Deflate.Enabled and Cli_.Proto.HasDeflater and
        Cli_.Proto.HasInflater,
        'eager-deflate: client allocates both codecs on connect by default');
      Check((Host.Opened.WaitFor(2000) = wrSignaled) and
        Host.OpenedDeflater and Host.OpenedInflater,
        'eager-deflate: server allocates both codecs on handshake by default');
      Cli_.Close(1000, '');
    finally
      Cli_.Free;
    end;
  finally
    SrvT_.Terminate;
    SrvT_.Srv.Stop;
    SrvT_.WaitFor;
    SrvT_.Srv.Free;
    SrvT_.Free;
    Host.Opened.Free;
    Host.Free;
  end;
end;

{$ifdef DARWIN}
type
  TMachTaskBasicInfo = packed record
    VirtualSize: QWord;
    ResidentSize: QWord;
    ResidentSizeMax: QWord;
    UserSec: LongInt;
    UserUsec: LongInt;
    SysSec: LongInt;
    SysUsec: LongInt;
    Policy: LongInt;
    SuspendCount: LongInt;
  end;

function MachTaskSelfTrap: UInt32; cdecl; external name 'task_self_trap';
function MachTaskInfo(ATargetTask: UInt32; AFlavor: LongInt;
  AInfo: Pointer; var ACount: UInt32): LongInt; cdecl; external name 'task_info';
{$endif}
{$ifdef LINUX}
function LinuxGetPageSize: cint; cdecl; external 'c' name 'getpagesize';
{$endif}

function CurrentRssBytes: Int64;
{$ifdef DARWIN}
const
  MACH_TASK_BASIC_INFO = 20;
var
  Info: TMachTaskBasicInfo;
  Cnt: UInt32;
begin
  Result := -1;
  FillChar(Info, SizeOf(Info), 0);
  Cnt := SizeOf(Info) div SizeOf(UInt32);
  if MachTaskInfo(MachTaskSelfTrap, MACH_TASK_BASIC_INFO, @Info, Cnt) = 0 then
    Result := Int64(Info.ResidentSize);
end;
{$else}{$ifdef LINUX}
var
  F: TextFile;
  Line, Tok: string;
  P1, P2: Integer;
  Pages, PageSz: Int64;
begin
  Result := -1;
  try
    AssignFile(F, '/proc/self/statm');
    Reset(F);
    try
      ReadLn(F, Line);
    finally
      CloseFile(F);
    end;
    P1 := Pos(' ', Line);
    if P1 > 0 then
    begin
      Delete(Line, 1, P1);
      P2 := Pos(' ', Line);
      if P2 > 0 then Tok := Copy(Line, 1, P2 - 1) else Tok := Line;
      if TryStrToInt64(Trim(Tok), Pages) then
      begin
        PageSz := LinuxGetPageSize;
        if PageSz <= 0 then PageSz := 4096;
        Result := Pages * PageSz;
      end;
    end;
  except
    Result := -1;
  end;
end;
{$else}
begin
  Result := -1;
end;
{$endif}{$endif}

// Process-wide atomic Pascal heap tracker: GetFPCHeapStatus is per-thread
// (threadvar freelists in heap.inc), so wrapping TMemoryManager with atomic
// counters tracks allocations and frees across all threads (client, epoll
// server, Network.framework GCD queues, IOCP workers).
var
  GBaseMM: TMemoryManager;
  {$ifdef CPU64}
  GLiveHeapBytes: Int64;
  {$else}
  GLiveHeapBytes: LongInt;
  {$endif}

function AddLiveHeapBytes(ADelta: PtrInt): Int64;
begin
  {$ifdef CPU64}
  Result := InterLockedExchangeAdd64(GLiveHeapBytes, Int64(ADelta));
  {$else}
  Result := InterLockedExchangeAdd(GLiveHeapBytes, LongInt(ADelta));
  {$endif}
end;

function TrackGetMem(ASize: PtrUInt): Pointer;
begin
  Result := GBaseMM.GetMem(ASize);
  if Result <> nil then
    AddLiveHeapBytes(PtrInt(GBaseMM.MemSize(Result)));
end;

function TrackFreeMem(APtr: Pointer): PtrUInt;
var
  Sz: PtrUInt;
begin
  if APtr <> nil then
  begin
    Sz := GBaseMM.MemSize(APtr);
    AddLiveHeapBytes(-PtrInt(Sz));
  end;
  Result := GBaseMM.FreeMem(APtr);
end;

function TrackFreeMemSize(APtr: Pointer; ASize: PtrUInt): PtrUInt;
var
  Sz: PtrUInt;
begin
  if APtr <> nil then
  begin
    Sz := GBaseMM.MemSize(APtr);
    AddLiveHeapBytes(-PtrInt(Sz));
  end;
  Result := GBaseMM.FreeMemSize(APtr, ASize);
end;

function TrackAllocMem(ASize: PtrUInt): Pointer;
begin
  Result := TrackGetMem(ASize);
  if (Result <> nil) and (ASize > 0) then
    FillChar(Result^, ASize, 0);
end;

function TrackReAllocMem(var APtr: Pointer; ASize: PtrUInt): Pointer;
var
  OldSz, NewSz: PtrUInt;
begin
  if APtr <> nil then OldSz := GBaseMM.MemSize(APtr) else OldSz := 0;
  Result := GBaseMM.ReAllocMem(APtr, ASize);
  if Result <> nil then NewSz := GBaseMM.MemSize(Result) else NewSz := 0;
  if NewSz <> OldSz then
    AddLiveHeapBytes(PtrInt(NewSz) - PtrInt(OldSz));
end;

procedure InstallTrackingMemoryManager;
var
  MM: TMemoryManager;
begin
  GetMemoryManager(GBaseMM);
  MM := GBaseMM;
  MM.GetMem := @TrackGetMem;
  MM.FreeMem := @TrackFreeMem;
  MM.FreeMemSize := @TrackFreeMemSize;
  MM.AllocMem := @TrackAllocMem;
  MM.ReAllocMem := @TrackReAllocMem;
  SetMemoryManager(MM);
end;

function CurrentLiveHeapBytes: Int64;
begin
  Result := AddLiveHeapBytes(0);
end;

// Connect/close churn test (#108): run 1,000 warm-up cycles then 1,000
// measured connect -> echo -> close cycles, asserting the slope between N
// and 2N:
// - Process-wide Pascal heap growth < 256 B/connection across ALL threads
//   (catches any server- or client-side duetto/Pascal connection or timer
//   retention, including the old 10 s dispatch_after hold on macOS).
// - Process RSS growth < 1 KiB/connection on Linux (catches C/OpenSSL/kernel
//   leaks as well). On macOS, Network.framework itself retains ~7.5 KiB per
//   accepted ephemeral client port in NWConcrete_nw_association even in a
//   minimal C ARC nw_listener; its RSS delta is logged for visibility while
//   duetto's own process-wide Pascal heap slope is strictly gated.
procedure RunChurnRssSection;
const
  WarmupCycles = 1000;
  ChurnCycles = 1000;
  MaxHeapGrowthBytes = 256 * ChurnCycles;
  {$ifdef LINUX}
  MaxLinuxRssGrowthBytes = 1024 * ChurnCycles;
  {$endif}
var
  ChurnSrvT: TServerThread;
  ChurnEcho: TEcho;
  ChurnCli: TWSClient;
  ChurnUrl: string;
  Cycle: Integer;
  HeapBefore, HeapAfter, HeapGrowth: Int64;
  RssBefore, RssAfter, RssGrowth: Int64;
  AllOk, TextFlag: Boolean;
  Reply: TBytes;
begin
  StressPhase := 'churn-rss section (#108)';
  ChurnEcho := TEcho.Create;
  ChurnSrvT := TServerThread.Create(True);
  ChurnSrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  ChurnSrvT.Srv.OnMessage := ChurnEcho.OnMsg;
  ChurnUrl := Format('ws://127.0.0.1:%d/', [ChurnSrvT.Srv.Port]);
  ChurnSrvT.Srv.Start;
  ChurnSrvT.Start;
  try
    AllOk := True;
    for Cycle := 1 to WarmupCycles do
    begin
      ChurnCli := TWSClient.Create;
      try
        ChurnCli.Connect(ChurnUrl);
        ChurnCli.SendText('churn-warmup');
        if not (ChurnCli.ReadMessage(TextFlag, Reply, 2000) = wrrMessage) then
          AllOk := False;
        ChurnCli.Close(1000, '');
      finally
        ChurnCli.Free;
      end;
    end;
    Sleep(100);
    HeapBefore := CurrentLiveHeapBytes;
    RssBefore := CurrentRssBytes;
    for Cycle := 1 to ChurnCycles do
    begin
      ChurnCli := TWSClient.Create;
      try
        ChurnCli.Connect(ChurnUrl);
        ChurnCli.SendText('churn-cycle');
        if not ((ChurnCli.ReadMessage(TextFlag, Reply, 2000) = wrrMessage) and
          (AsRaw(Reply) = 'churn-cycle')) then
          AllOk := False;
        ChurnCli.Close(1000, '');
      finally
        ChurnCli.Free;
      end;
    end;
    Sleep(200);
    HeapAfter := CurrentLiveHeapBytes;
    RssAfter := CurrentRssBytes;
    HeapGrowth := HeapAfter - HeapBefore;
    Check(AllOk and (HeapGrowth < MaxHeapGrowthBytes),
      Format('churn: %d->%d connect/close cycles stay flat in process-wide FPC heap (before=%d KiB, after=%d KiB, delta=%d B) (#108)',
        [WarmupCycles, WarmupCycles + ChurnCycles,
         HeapBefore div 1024, HeapAfter div 1024, HeapGrowth]));
    {$ifdef LINUX}
    if (RssBefore > 0) and (RssAfter > 0) then
    begin
      RssGrowth := RssAfter - RssBefore;
      Check(RssGrowth < MaxLinuxRssGrowthBytes,
        Format('churn: %d->%d connect/close cycles stay flat in Linux RSS (before=%d KiB, after=%d KiB, delta=%d KiB) (#108)',
          [WarmupCycles, WarmupCycles + ChurnCycles,
           RssBefore div 1024, RssAfter div 1024, RssGrowth div 1024]));
    end;
    {$else}
    if (RssBefore > 0) and (RssAfter > 0) then
    begin
      RssGrowth := RssAfter - RssBefore;
      WriteLn(Format('       churn RSS diagnostic (OS Network.framework association cache): before=%d KiB, after=%d KiB, delta=%d KiB',
        [RssBefore div 1024, RssAfter div 1024, RssGrowth div 1024]));
      Flush(Output);
    end;
    {$endif}
  finally
    StopServerThread(ChurnSrvT);
    ChurnEcho.Free;
  end;
end;

begin
  InstallTrackingMemoryManager;
  {$ifdef UNIX}
  // Ignore SIGPIPE once, up front and unconditionally — before any
  // section, present openssl or not — so the global signal disposition
  // is deterministic for the whole battery. The TLS close_notify probes
  // SSL_shutdown into a peer that may already be gone, and a write into a
  // reset socket would otherwise take the process down with a signal
  // instead of surfacing as an EPIPE a check can report.
  fpSignal(SIGPIPE, SignalHandler(SIG_IGN));
  {$endif}
  Echo := TEcho.Create;
  Tracker := TStressTracker.Create;
  SrvT := TServerThread.Create(True);
  SrvT.Srv := TWSServer.Create(0, True); // port 0 = kernel-assigned
  SrvT.Srv.OnMessage := Echo.OnMsg;
  // Wired before the server thread starts so the method-pointer writes
  // can never tear against a concurrent open/close; the tracker idles
  // through the single-connection sections and matters for the stress.
  SrvT.Srv.OnOpen := Tracker.HandleOpen;
  SrvT.Srv.OnClientClose := Tracker.HandleClose;
  Port := SrvT.Srv.Port;
  Url := Format('ws://127.0.0.1:%d/', [Port]);
  SrvT.Srv.Start;
  SrvT.Start;
  WriteLn('server on ', Port);
  Flush(Output);
  LastTick := GetTickCount64;

  // The watchdog covers the whole battery, not just the storm: every
  // section before it also blocks in unbounded Connect/ReadMessage calls
  // that a wedged accept path would hang forever. Same overall bound —
  // it simply starts counting at the first connect instead of the last
  // section, and the phase marker says where the process got stuck.
  StressDone := False;
  StressPhase := 'single-connection sections';
  Watchdog := TStressWatchdog.Create(True);
  Watchdog.Done := @StressDone;
  Watchdog.Srv := SrvT;
  Watchdog.Phase := @StressPhase;
  Watchdog.Start;

  RunClientServerSection;
  RunHostnameSection;
  RunBoundedReadSection;
  RunDeflateSection;
  RunViolationSection;
  RunClientDeliverySection(Url, StressPhase);
  RunClientRobustnessSection(Url, StressPhase);
  RunClientUrlSection(StressPhase);
  RunEgressSection(Port, StressPhase);
  RunPlainRequestSection;
  RunUpgradeHookSection;
  RunHandshakeSizeSection;
  RunLimitsSection(StressPhase);
  RunCloseHandlerSection(StressPhase);
  RunHandlerFaultSection(StressPhase);
  RunStartSection(StressPhase);
  RunServerPushSection(StressPhase);
  RunTransportLifetimeSection(StressPhase);
  RunDrainSection(StressPhase);
  RunServerApiSection(StressPhase);
  RunClientApiSection(StressPhase);
  RunIdleBufferTrimCase(False);
  RunIdleBufferTrimCase(True);
  RunEagerDeflateDefaultCase;
  RunChurnRssSection;
  RunServerTlsSection;
  RunStressSection;
  for I := 0 to High(Linger) do
    if Linger[I] <> nil then Linger[I].Free;
  Tracker.Free;
  Echo.Free;

  WriteLn;
  if Failures = 0 then
    WriteLn('interop: ALL CHECKS PASSED')
  else
    WriteLn('interop: ', Failures, ' FAILURE(S)');
  Halt(Ord(Failures > 0));
end.
