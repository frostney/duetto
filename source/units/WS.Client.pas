unit WS.Client;

// Blocking RFC 6455 client. ws:// is raw TCP; wss:// rides lwpt's
// TransportSecurity (OpenSSL on Linux, SecureTransport on macOS, Schannel
// on Windows — same backend the lwpt HTTP client trusts).
//
// All protocol behaviour lives in TWSProtocol; this unit is the socket,
// the TLS shim, the opening handshake, and a pump loop. ReadMessage blocks
// until a complete message arrives (pings are answered invisibly along the
// way) or the connection ends; a bounded overload caps the wait instead.
// An optional OnMessage or OnFragment handler takes delivery inside the
// read, for applications that must answer a message before anything
// later in the same read is acted on.
//
// Failure contract: a dead peer, a reset, a failed send or a TLS error
// never raises out of a send, a read or Close. It ends the connection
// (Open goes False), and the next ReadMessage reports it (False /
// wrrClosed, PeerCloseCode 1006 unless a Close arrived). Connect raises
// on a failure to connect, always EWSClient, TLS failures included.
// Otherwise only misuse raises (EWSClient: a send on a connection that
// has already ended, a read from inside a handler), plus whatever a
// delivery handler raises, which propagates out of the call that was
// reading.
//
// EINTR (a signal landing in a blocking call) is retried on plaintext
// sockets and on Unix wss:// waits inside lwpt's TransportSecurity.
//
// SIGPIPE: plaintext sends carry MSG_NOSIGNAL on Linux, and Darwin
// sockets set SO_NOSIGPIPE, which also covers lwpt's SecureTransport
// writes. On Linux, wss:// calls through OpenSSL's socket BIO run inside
// a per-thread SIGPIPE shield (block + sigtimedwait drain) so a write or
// close_notify into a reset peer fails cleanly instead of killing a
// host process that leaves SIGPIPE at SIG_DFL (#79).

{$I WS.Shared.inc}

interface

uses
  Classes, SysUtils,
  {$ifdef UNIX}
  BaseUnix, Sockets,
  {$endif}
  {$ifdef WINDOWS}
  WinSock2,
  {$endif}
  TransportSecurity,
  WS.Client.Connect, WS.Clock, WS.Handshake, WS.Protocol;

type
  EWSClient = class(Exception);

  TWSPlatformSocket = WS.Client.Connect.TWSPlatformSocket;

const
  WSSocketInvalid = WS.Client.Connect.WSSocketInvalid;

  // TWSClient's timeout defaults, in milliseconds. See the properties.
  WSDefaultConnectTimeoutMs = 10000;
  WSDefaultHandshakeTimeoutMs = 10000;
  WSDefaultCloseTimeoutMs = 5000;

type
  // Outcome of the bounded ReadMessage overload.
  TWSReadResult = (wrrMessage, wrrTimeout, wrrClosed);

  // Client TLS trust policy (#40). Default (wtmSystemAndAnchors) keeps
  // platform trust verification on and merges any TrustAnchorsPem/CaFile.
  // wtmAnchorsOnly trusts only the configured anchors (useful for private
  // CAs without modifying the OS trust store).
  TWSClientTrustMode = (wtmSystemAndAnchors, wtmAnchorsOnly);

  // Outbound client TLS options (#40), mapped onto lwpt's
  // TTransportSecurityClientOptions. A zero-valued record (WSClientDefaultTls)
  // takes the exact option-less default verification path.
  TWSClientTls = record
    TrustAnchorsPem: TBytes;
    CaFile: string;
    TrustMode: TWSClientTrustMode;
    ClientPkcs12: TBytes;
    ClientPkcs12Path: string;
    ClientPkcs12Passphrase: string;
    InsecureSkipVerify: Boolean;
  end;

  // A pointer-to-bytes view wide enough that an open-array parameter
  // sees the caller's length, never its own: lwpt's TransportSecurityRead
  // clamps to Length(ABuffer), and a dereferenced PByte is an open array
  // of exactly one element.
  TWSByteSpan = array[0..MaxInt - 1] of Byte;
  PWSByteSpan = ^TWSByteSpan;

  TWSClient = class;

  // P/Len are valid only for the duration of the callback: they may point
  // into the client's read buffer, overwritten by the next read. Copy the
  // bytes to keep them.
  TWSClientMessage = procedure(AClient: TWSClient; AText: Boolean;
    P: PByte; Len: NativeInt) of object;
  TWSClientFragment = procedure(AClient: TWSClient;
    AText, AFirst, AFinal: Boolean; P: PByte; Len: NativeInt) of object;

  TWSClient = class
  private
    FSock: TWSPlatformSocket;
    FTls: TTransportSecurityConnection;
    FUseTls: Boolean;
    FProto: TWSProtocol;
    FOpen: Boolean;
    FDeflate: TWSDeflateParams;
    FLazyDeflate: Boolean;
    FOnMessage: TWSClientMessage;
    FOnFragment: TWSClientFragment;
    FDelivering: Boolean; // inside a callback from FProto.Ingest
    FConnectTimeoutMs: Integer;
    FHandshakeTimeoutMs: Integer;
    FCloseTimeoutMs: Integer;
    FBufferTrimIdleMs: Integer;
    FLastActivityMs: QWord;
    FTlsError: string; // the last TLS failure, for Connect's message
    FTlsTimedOut: Boolean; // True when the last TLS failure was a timeout
    FOrigin: string;
    FExtraHeaders: string;
    FProtocols: string;
    FSelectedProtocol: string;
    FTlsOptions: TWSClientTls;

    // pending complete messages (several can arrive in one TCP read)
    FQueue: array of record Text: Boolean; Data: TBytes; end;
    FQHead, FQTail: Integer;

    FRecvBuf: TBytes;

    procedure SetOrigin(const AValue: string);
    procedure SetOnMessage(AHandler: TWSClientMessage);
    procedure SetOnFragment(AHandler: TWSClientFragment);
    procedure ProtoMessage(AText: Boolean; P: PByte; ALen: NativeInt);
    procedure Deliver(AText, AFirst, AFinal: Boolean; P: PByte; ALen: NativeInt);
    function TlsRead(P: PByte; ALen: Integer): Integer;
    function TlsReadBounded(P: PByte; ALen, ATimeoutMs: Integer;
      out ATimedOut: Boolean): Integer;
    function TlsWrite(P: PByte; ALen: Integer): Integer;
    procedure FlushOut;
    procedure NoteOversizeActivity; inline;
    procedure MaybeTrimIdleBuffers;
    procedure Ingest(P: PByte; ALen: NativeInt);
    procedure PumpOnce;
    function PumpOnceBounded(ATimeoutMs: Integer): Boolean;
    function WaitReadable(ATimeoutMs: Integer): Boolean;
    procedure PopMessage(out AText: Boolean; out AData: TBytes); inline;
    procedure RefuseReadInHandler; inline;
    procedure ReleaseTransport;
    procedure ResetConnection;
    function BuildTlsOptions: TTransportSecurityClientOptions;
    procedure StartTls(const AHost, APeer: string;
      const AOpts: TTransportSecurityClientOptions; ADeadline: QWord);
    function ReadUpgradeResponse(ADeadline: QWord; out AHeaderEnd: Integer;
      const APeer: string): RawByteString;
    procedure AwaitCloseEcho;
  protected
    function RawRead(P: PByte; ALen: Integer): Integer; virtual;
    function RawWrite(P: PByte; ALen: Integer): Integer; virtual;
    procedure FinishUpgrade(const AKey: string; AOfferDeflate: Boolean;
      AMaxMessage: NativeInt; ADeadline: QWord; const APeer: string);
  public
    constructor Create;
    destructor Destroy; override;

    // Custom handshake headers (#38) and subprotocol offer (#37), applied
    // by the next Connect. Names and values are validated against CR/LF
    // injection; AddHeader rejects reserved negotiation headers (Host,
    // Upgrade, Connection, Origin, Sec-WebSocket-*) — use Origin,
    // SetProtocols, and Connect's AOfferDeflate parameter instead.
    procedure AddHeader(const AName, AValue: string);
    procedure ClearHeaders;
    procedure SetProtocols(const AProtocols: array of string);

    // url: ws[s]://[userinfo@]host[:port][/path][?query], host a name, an
    // IPv4 address or a bracketed IPv6 literal ('ws://[::1]:9001/').
    // WS.Url documents the accepted forms and the Host header; a URL it
    // refuses raises EWSClient before any socket exists. The name
    // resolves through getaddrinfo, IPv4 and IPv6 alike (see
    // ConnectTimeoutMs).
    //
    // Raises EWSClient on any failure — a refused URL, resolution,
    // connect, TLS, a timeout or a rejected upgrade — and leaves no
    // socket or TLS session behind. A client is reusable: Connect after
    // Close, after a failed Connect or after a connection ended by itself
    // (a dead peer, a raising receive handler) first releases everything the
    // previous connection held, its undrained ReadMessage queue
    // included. Until then that queue stays readable, so messages that
    // arrived before a close are not lost to it. Connect on an open
    // client raises.
    procedure Connect(const AUrl: string; AOfferDeflate: Boolean = False;
      AMaxMessage: NativeInt = WS_DEFAULT_MAX_MESSAGE);

    // Whole-message sends. Raise EWSClient if not connected, if a fragmented
    // BeginMessage stream is currently open, or if ALen < 0.
    procedure SendText(const S: RawByteString);
    procedure SendBinary(P: PByte; ALen: NativeInt);
    // Fragmented / streamed send (#42). Control frames (Ping/Close) may
    // interleave between fragments; SendText/SendBinary raise EWSClient
    // until EndMessage or SendFragment(..., AFinal=True) finishes the stream.
    function BeginMessage(AText: Boolean): Boolean;
    function SendFragment(P: PByte; ALen: NativeInt;
      AFinal: Boolean = False): Boolean;
    function EndMessage(P: PByte = nil; ALen: NativeInt = 0): Boolean;
    // Application-initiated Ping (RFC 6455 §5.5). Raises EWSClient if not
    // connected or if Length(S) > 125.
    procedure Ping(const S: RawByteString = '');

    // Blocks until a message arrives. False = connection closed (see
    // CloseCode/CloseReason) or failed.
    function ReadMessage(out AText: Boolean; out AData: TBytes): Boolean;
      overload;

    // Bounded variant. Waits at most ATimeoutMs milliseconds for a
    // complete message. A message already queued returns immediately,
    // without a clock read or a poll. ATimeoutMs <= 0 means a single
    // non-blocking round: take whatever the transport already holds,
    // never block. wrrClosed covers clean close and failure alike —
    // inspect CloseCode afterwards, exactly like the unbounded form's
    // False.
    //
    // What the bound is worth:
    //
    // Over ws:// every blocking step is a readiness poll sized by the
    // remainder, so a peer trickling a partial frame cannot stretch the
    // wait.
    //
    // Over wss:// each read step runs through lwpt's
    // TransportSecurityReadBounded, which drains already-buffered TLS
    // plaintext and complete buffered TLS records before waiting on the
    // socket, bounds partial TLS records without losing session state
    // when a read times out, and restores blocking socket mode before
    // returning so subsequent reads, sends and control replies are
    // unaffected.
    //
    // The deadline comes from WSMonotonicMs, so a wall-clock step
    // during the wait neither shortens nor extends it.
    //
    // Control replies owed to the peer (a pong for a ping that arrived
    // mid-wait) are flushed on a blocking socket, so peer backpressure
    // can push the call briefly past the bound.
    function ReadMessage(out AText: Boolean; out AData: TBytes;
      ATimeoutMs: Integer): TWSReadResult; overload;

    // Initiate the closing handshake, wait at most CloseTimeoutMs for the
    // echo, then drop TCP regardless. AReason must be valid UTF-8 (trimmed
    // to a complete UTF-8 prefix within 123 bytes on the wire); invalid
    // UTF-8 raises EWSClient before touching the connection or transport,
    // leaving it open and usable. Never raises on a dead connection; an
    // exception from OnMessage or OnFragment during the wait propagates,
    // after the socket and TLS session have been released.
    procedure Close(ACode: Word = 1000; const AReason: string = '');

    // Optional synchronous delivery, the client's counterpart of the
    // server's OnMessage. When assigned, each complete message goes to
    // the handler from inside the read that completed it, instead of to
    // the ReadMessage queue, and the rest of that read waits until the
    // handler returns. A send made here therefore leaves ahead of
    // anything later in the same read provokes: when a valid message
    // and a frame that fails the connection arrive together, the reply
    // goes out before the failure's close frame. Assign it before
    // Connect so messages pipelined behind the 101 take this path too.
    //
    // SendText, SendBinary and Ping work from inside the handler. Close
    // there only sends the close frame; the echo is awaited by the reads
    // that follow, or by a later Close, which waits for it (bounded) as
    // usual. Either ReadMessage raises EWSClient there (the read in
    // progress cannot be re-entered). An exception escaping the handler
    // propagates out of the call that was reading (ReadMessage, Connect
    // or Close) and ends the connection: the rest of that read is lost.
    //
    // With a handler assigned, ReadMessage is the pump that drives it:
    // the unbounded form returns False once the connection has ended;
    // the bounded form returns wrrTimeout or wrrClosed. Messages queued
    // before the handler was assigned are still returned by ReadMessage.
    property OnMessage: TWSClientMessage read FOnMessage write SetOnMessage;

    // Choose OnFragment before Connect, with OnMessage unset. This uses
    // the same synchronous pump and handler rules, including for data
    // pipelined behind the 101. Each call borrows P for Len bytes. Copy
    // any bytes you retain. AFirst starts a message and AFinal commits it,
    // possibly with Len = 0. A text character may span callbacks. Discard
    // an unfinished message on failure. Compressed messages arrive in
    // one validated call. Changing this mode while open raises EWSClient.
    property OnFragment: TWSClientFragment read FOnFragment write SetOnFragment;

    // Timeouts, in milliseconds, read by the next Connect or Close. Every
    // bound runs on WSMonotonicMs, so a wall-clock step cannot move it.
    //
    // ConnectTimeoutMs (default 10 s) bounds the TCP connect, shared across
    // every address a name resolves to. Addresses are interleaved by family
    // (IPv6/IPv4) and raced with RFC 8305 Happy Eyeballs v2 (250 ms stagger,
    // shortened when the remaining budget is tighter); the first connected
    // socket wins and the rest are closed. Name resolution itself is not
    // bounded. <= 0 waits as long as the OS keeps trying (minutes on Linux
    // against a host that drops SYNs).
    //
    // HandshakeTimeoutMs (default 10 s) starts once TCP is connected and
    // bounds the opening handshake: over ws:// the wait for the 101 (the
    // plaintext upgrade send is blocking), and over wss:// TLS negotiation,
    // the encrypted upgrade send and the 101 wait under one shared
    // monotonic budget via lwpt's StartBoundedTransportSecurity (including
    // silent peers and incomplete TLS records). Once the 101 is parsed,
    // TransportSecurityClearDeadline disarms the deadline and restores
    // blocking mode so established connections outlive the handshake
    // budget. <= 0 waits indefinitely (unbounded opt-out). Platform trust
    // evaluation (including network fetches of missing intermediates under
    // wtmSystemAndAnchors) is not interrupted by a socket deadline.
    //
    // CloseTimeoutMs (default 5 s) bounds Close's wait for the peer's
    // close echo; TCP is dropped when it runs out. <= 0 skips the wait:
    // the close frame is sent and the connection dropped at once. Over
    // wss:// the wait uses TransportSecurityReadBounded, so buffered
    // TLS records drain immediately and partial records still respect
    // the budget; a close frame queued behind a peer that has stopped
    // reading is still sent on a blocking socket.
    property ConnectTimeoutMs: Integer read FConnectTimeoutMs
      write FConnectTimeoutMs;
    property HandshakeTimeoutMs: Integer read FHandshakeTimeoutMs
      write FHandshakeTimeoutMs;
    property CloseTimeoutMs: Integer read FCloseTimeoutMs
      write FCloseTimeoutMs;
    // Quiet window, in milliseconds, before ReadMessage(..., ATimeoutMs)
    // releases oversized (>512 KiB) idle protocol buffers on timeout.
    // Default 5000 ms (matches TWSServer.BufferTrimIdleMs); <= 0 disables
    // idle trimming. Polling with ATimeoutMs <= 0 keeps buffers warm
    // between messages until this window has elapsed without send or
    // receive activity.
    property BufferTrimIdleMs: Integer read FBufferTrimIdleMs
      write FBufferTrimIdleMs;

    property Open: Boolean read FOpen;
    property Proto: TWSProtocol read FProto;
    property Deflate: TWSDeflateParams read FDeflate;
    // Set before Connect to allocate each negotiated codec on first use.
    property LazyDeflate: Boolean read FLazyDeflate write FLazyDeflate;
    property Origin: string read FOrigin write SetOrigin;
    property SelectedProtocol: string read FSelectedProtocol;
    property TlsOptions: TWSClientTls read FTlsOptions write FTlsOptions;
    // DER-encoded peer leaf certificate for an active wss:// session, or
    // empty on ws:// or when not connected (#40).
    function PeerCertificate: TBytes;
    // The local decision (also when the peer replies differently), the
    // peer's status when it closed first, or 1006 on unexplained loss.
    function CloseCode: Word;
    function CloseReason: string;
    // Retained through Close until the next Connect. No received Close
    // gives 1006, an empty Close gives 1005. Neither is a wire code.
    function CloseReceived: Boolean;
    function PeerCloseCode: Word;
    function PeerCloseReason: string;
  end;

function WSClientDefaultTls: TWSClientTls;

implementation

uses
  WS.Url;

function WSClientDefaultTls: TWSClientTls;
begin
  Result := Default(TWSClientTls);
end;

function ReadFileBytes(const APath: string): TBytes;
var
  FS: TFileStream;
  Len: Int64;
begin
  try
    FS := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
    try
      Len := FS.Size;
      SetLength(Result, Len);
      if Len > 0 then FS.ReadBuffer(Result[0], Len);
    finally
      FS.Free;
    end;
  except
    on E: Exception do
      raise EWSClient.CreateFmt('cannot read TLS file %s: %s',
        [APath, E.Message]);
  end;
end;

const
  {$ifdef LINUX}
  // A send into a reset connection fails with EPIPE instead of raising
  // SIGPIPE, which would kill the host process.
  WSSendFlags = MSG_NOSIGNAL;
  {$else}
  WSSendFlags = 0;
  {$endif}

{$ifdef LINUX}
type
  TSigPipeGuard = record
    OldSet: TSigSet;
    WasBlocked: Boolean;
  end;

function C_sigtimedwait(ASet: PSigSet; AInfo: Pointer;
  ATimeout: PTimeSpec): cint; cdecl; external 'c' name 'sigtimedwait';

// Per-thread SIGPIPE shield around OpenSSL socket BIO calls (SSL_connect,
// SSL_read alert/renegotiation writes, SSL_write, and SSL_shutdown) on
// Linux (#79): lwpt's client OpenSSL BIO writes without MSG_NOSIGNAL, so a
// host with default SIGPIPE disposition would die on a reset wss:// peer.
// Blocking SIGPIPE for the call and draining any pending thread-directed
// SIGPIPE keeps the process alive without mutating global signal handlers.
procedure EnterSigPipeGuard(out AGuard: TSigPipeGuard);
var
  PipeSet: TSigSet;
begin
  FpSigEmptySet(PipeSet);
  FpSigAddSet(PipeSet, SIGPIPE);
  FpSigEmptySet(AGuard.OldSet);
  FpSigProcMask(SIG_BLOCK, @PipeSet, @AGuard.OldSet);
  AGuard.WasBlocked := FpSigIsMember(AGuard.OldSet, SIGPIPE) <> 0;
end;

procedure LeaveSigPipeGuard(const AGuard: TSigPipeGuard);
var
  PipeSet: TSigSet;
  ZeroTs: TTimeSpec;
begin
  if AGuard.WasBlocked then Exit;
  FpSigEmptySet(PipeSet);
  FpSigAddSet(PipeSet, SIGPIPE);
  ZeroTs.tv_sec := 0;
  ZeroTs.tv_nsec := 0;
  C_sigtimedwait(@PipeSet, nil, @ZeroTs);
  FpSigProcMask(SIG_SETMASK, @AGuard.OldSet, nil);
end;
{$endif}

{ TWSClient }

constructor TWSClient.Create;
begin
  inherited;
  FSock := WSSocketInvalid;
  FConnectTimeoutMs := WSDefaultConnectTimeoutMs;
  FHandshakeTimeoutMs := WSDefaultHandshakeTimeoutMs;
  FCloseTimeoutMs := WSDefaultCloseTimeoutMs;
  FBufferTrimIdleMs := 5000;
  SetLength(FRecvBuf, 64 * 1024);
end;

destructor TWSClient.Destroy;
begin
  ReleaseTransport;
  FProto.Free;
  inherited;
end;

procedure TWSClient.SetOrigin(const AValue: string);
begin
  if (AValue <> '') and (not HandshakeValidHeaderValue(AValue)) then
    raise EWSClient.Create('invalid Origin header value');
  FOrigin := AValue;
end;

procedure TWSClient.AddHeader(const AName, AValue: string);
begin
  if not HandshakeValidHeaderName(AName) then
    raise EWSClient.CreateFmt('invalid request header name ''%s''', [AName]);
  if HandshakeIsReservedClientHeader(AName) then
    raise EWSClient.CreateFmt('reserved handshake header ''%s''; use the ' +
      'typed client options instead', [AName]);
  if HandshakeHasHeaderName(FExtraHeaders, AName) then
    raise EWSClient.CreateFmt('duplicate request header ''%s''', [AName]);
  if not HandshakeValidHeaderValue(AValue) then
    raise EWSClient.CreateFmt('invalid request header value for ''%s''', [AName]);
  FExtraHeaders := FExtraHeaders + AName + ': ' + AValue + #13#10;
end;

procedure TWSClient.ClearHeaders;
begin
  FExtraHeaders := '';
end;

procedure TWSClient.SetProtocols(const AProtocols: array of string);
var
  Joined, Err: string;
begin
  if not HandshakeJoinProtocols(AProtocols, Joined, Err) then
    raise EWSClient.Create(Err);
  FProtocols := Joined;
end;

function TWSClient.PeerCertificate: TBytes;
begin
  if FUseTls and FTls.Active then
    Result := TransportSecurityPeerCertificate(FTls)
  else
    Result := nil;
end;

// Close the TLS session and the socket, whatever state they are in. Safe
// to repeat; the protocol object and the queue are left alone, so
// CloseCode and undrained messages stay readable.
procedure TWSClient.ReleaseTransport;
{$ifdef LINUX}
var
  SigGuard: TSigPipeGuard;
{$endif}
begin
  if FTls.Active then
  begin
    {$ifdef LINUX}
    EnterSigPipeGuard(SigGuard);
    {$endif}
    try
      try
        CloseTransportSecurity(FTls);
      except
        // A session that already failed may fail its close_notify too; the
        // socket below goes regardless.
        on ETransportSecurityError do;
      end;
    finally
      {$ifdef LINUX}
      LeaveSigPipeGuard(SigGuard);
      {$endif}
    end;
  end;
  if FSock <> WSSocketInvalid then
  begin
    CloseSocketHandle(FSock);
    FSock := WSSocketInvalid;
  end;
end;

// Everything the previous connection left behind, before a new one.
procedure TWSClient.ResetConnection;
begin
  ReleaseTransport;
  FreeAndNil(FProto);
  FQueue := nil;
  FQHead := 0;
  FQTail := 0;
  FDeflate := Default(TWSDeflateParams);
  FSelectedProtocol := '';
  FTlsError := '';
  FTlsTimedOut := False;
  FLastActivityMs := 0;
  FOpen := False;
end;

// lwpt raises ETransportSecurityError for a failed TLS read or write (a
// bad record, a reset, an EOF without close_notify). Inside a session
// that is a dead connection like any other: report it as one (-1), so
// the callers' FOpen := False path handles it and nothing escapes a send,
// a read or Close.
function TWSClient.TlsRead(P: PByte; ALen: Integer): Integer;
{$ifdef LINUX}
var
  SigGuard: TSigPipeGuard;
{$endif}
begin
  FTlsError := '';
  FTlsTimedOut := False;
  {$ifdef LINUX}
  EnterSigPipeGuard(SigGuard);
  {$endif}
  try
    try
      Result := TransportSecurityRead(FTls, PWSByteSpan(P)^, ALen);
    except
      on E: ETransportSecurityTimeout do
      begin
        FTlsTimedOut := True;
        FTlsError := E.Message;
        Result := -1;
      end;
      on E: ETransportSecurityError do
      begin
        FTlsError := E.Message;
        Result := -1;
      end;
    end;
  finally
    {$ifdef LINUX}
    LeaveSigPipeGuard(SigGuard);
    {$endif}
  end;
end;

function TWSClient.TlsReadBounded(P: PByte; ALen, ATimeoutMs: Integer;
  out ATimedOut: Boolean): Integer;
{$ifdef LINUX}
var
  SigGuard: TSigPipeGuard;
{$endif}
begin
  FTlsError := '';
  FTlsTimedOut := False;
  ATimedOut := False;
  {$ifdef LINUX}
  EnterSigPipeGuard(SigGuard);
  {$endif}
  try
    try
      Result := TransportSecurityReadBounded(FTls, PWSByteSpan(P)^, ALen,
        ATimeoutMs, ATimedOut);
      FTlsTimedOut := ATimedOut;
    except
      on E: ETransportSecurityError do
      begin
        FTlsError := E.Message;
        ATimedOut := False;
        Result := -1;
      end;
    end;
  finally
    {$ifdef LINUX}
    LeaveSigPipeGuard(SigGuard);
    {$endif}
  end;
end;

function TWSClient.TlsWrite(P: PByte; ALen: Integer): Integer;
{$ifdef LINUX}
var
  SigGuard: TSigPipeGuard;
{$endif}
begin
  FTlsError := '';
  FTlsTimedOut := False;
  {$ifdef LINUX}
  EnterSigPipeGuard(SigGuard);
  {$endif}
  try
    try
      Result := TransportSecurityWrite(FTls, P, ALen);
    except
      on E: ETransportSecurityTimeout do
      begin
        FTlsTimedOut := True;
        FTlsError := E.Message;
        Result := -1;
      end;
      on E: ETransportSecurityError do
      begin
        FTlsError := E.Message;
        Result := -1;
      end;
    end;
  finally
    {$ifdef LINUX}
    LeaveSigPipeGuard(SigGuard);
    {$endif}
  end;
end;

// On a plaintext socket a signal landing while the call blocks (EINTR)
// is retried: it says nothing about the connection. TLS calls leave it
// to lwpt (see the unit header).
function TWSClient.RawRead(P: PByte; ALen: Integer): Integer;
begin
  if FUseTls then Exit(TlsRead(P, ALen));
  {$ifdef UNIX}
  repeat
    Result := fpRecv(FSock, P, ALen, 0);
  until (Result >= 0) or (fpGetErrno <> ESysEINTR);
  {$else}
  Result := WinSock2.recv(FSock, P^, ALen, 0);
  {$endif}
end;

function TWSClient.RawWrite(P: PByte; ALen: Integer): Integer;
begin
  if FUseTls then Exit(TlsWrite(P, ALen));
  {$ifdef UNIX}
  repeat
    Result := fpSend(FSock, P, ALen, WSSendFlags);
  until (Result >= 0) or (fpGetErrno <> ESysEINTR);
  {$else}
  Result := WinSock2.send(FSock, P^, ALen, 0);
  {$endif}
end;

procedure TWSClient.FlushOut;
var
  N, W: Integer;
begin
  while FProto.OutPending > 0 do
  begin
    N := FProto.OutPending;
    W := RawWrite(FProto.OutPtr, N);
    if W <= 0 then
    begin
      FOpen := False;
      Exit;
    end;
    FProto.OutConsume(W);
    NoteOversizeActivity;
  end;
end;

procedure TWSClient.NoteOversizeActivity;
begin
  if (FProto <> nil) and (FBufferTrimIdleMs > 0) and
     FProto.HasOversizeBuffers then
    FLastActivityMs := WSMonotonicMs;
end;

procedure TWSClient.MaybeTrimIdleBuffers;
var
  Now_: QWord;
begin
  if (FProto = nil) or (FBufferTrimIdleMs <= 0) or
     (not FProto.HasOversizeBuffers) then
    Exit;
  Now_ := WSMonotonicMs;
  if FLastActivityMs = 0 then
  begin
    FLastActivityMs := Now_;
    Exit;
  end;
  if (Now_ - FLastActivityMs) >= QWord(FBufferTrimIdleMs) then
  begin
    FProto.TrimBuffers;
    if not FProto.HasOversizeBuffers then
      FLastActivityMs := 0;
  end;
end;

procedure TWSClient.SetOnMessage(AHandler: TWSClientMessage);
begin
  if Assigned(AHandler) and Assigned(FOnFragment) then
    raise EWSClient.Create('choose either OnMessage or OnFragment');
  FOnMessage := AHandler;
end;

procedure TWSClient.SetOnFragment(AHandler: TWSClientFragment);
begin
  if FOpen or FDelivering then
    raise EWSClient.Create('set OnFragment before Connect');
  if Assigned(AHandler) and Assigned(FOnMessage) then
    raise EWSClient.Create('choose either OnMessage or OnFragment');
  FOnFragment := AHandler;
end;

procedure TWSClient.Deliver(AText, AFirst, AFinal: Boolean; P: PByte;
  ALen: NativeInt);
var
  Returned: Boolean;
begin
  // A send inside an earlier callback in this same read may have failed.
  if not FOpen then Exit;
  FDelivering := True;
  Returned := False;
  try
    if Assigned(FOnFragment) then
      FOnFragment(Self, AText, AFirst, AFinal, P, ALen)
    else
      FOnMessage(Self, AText, P, ALen);
    Returned := True;
  finally
    FDelivering := False;
    // An exception unwinding Ingest loses the rest of the read.
    if not Returned then FOpen := False;
  end;
end;

procedure TWSClient.ProtoMessage(AText: Boolean; P: PByte; ALen: NativeInt);
var
  N: Integer;
begin
  if Assigned(FOnMessage) then
  begin
    Deliver(AText, True, True, P, ALen);
    Exit;
  end;
  N := Length(FQueue);
  if FQTail = N then
  begin
    if N = 0 then N := 4;
    SetLength(FQueue, N * 2);
  end;
  FQueue[FQTail].Text := AText;
  SetLength(FQueue[FQTail].Data, ALen);
  if ALen > 0 then Move(P^, FQueue[FQTail].Data[0], ALen);
  Inc(FQTail);
end;

function TWSClient.BuildTlsOptions: TTransportSecurityClientOptions;
begin
  if (FTlsOptions.CaFile <> '') and (Length(FTlsOptions.TrustAnchorsPem) > 0) then
    raise EWSClient.Create(
      'invalid TLS options: set either CaFile or TrustAnchorsPem, not both');
  if (FTlsOptions.ClientPkcs12Path <> '') and
     (Length(FTlsOptions.ClientPkcs12) > 0) then
    raise EWSClient.Create(
      'invalid TLS options: set either ClientPkcs12Path or ClientPkcs12, not both');
  Result := DefaultTransportSecurityClientOptions;
  if FTlsOptions.CaFile <> '' then
    Result.TrustAnchors := ReadFileBytes(FTlsOptions.CaFile)
  else
    Result.TrustAnchors := FTlsOptions.TrustAnchorsPem;
  if FTlsOptions.TrustMode = wtmAnchorsOnly then
    Result.TrustMode := tstmAnchorsOnly
  else
    Result.TrustMode := tstmSystemAndAnchors;
  if FTlsOptions.ClientPkcs12Path <> '' then
    Result.ClientPkcs12 := ReadFileBytes(FTlsOptions.ClientPkcs12Path)
  else
    Result.ClientPkcs12 := FTlsOptions.ClientPkcs12;
  Result.ClientPkcs12Passphrase :=
    UnicodeString(FTlsOptions.ClientPkcs12Passphrase);
  Result.InsecureSkipVerify := FTlsOptions.InsecureSkipVerify;
end;

// Over wss:// with a positive HandshakeTimeoutMs, one monotonic deadline
// covers TLS negotiation and the encrypted HTTP 101 upgrade; Connect
// disarms it via TransportSecurityClearDeadline before ordinary traffic
// starts so long-lived connections outlive the handshake budget. When
// ADeadline = WSNoDeadline (HandshakeTimeoutMs <= 0), the unbounded
// StartTransportSecurity overloads preserve the caller's socket mode.
procedure TWSClient.StartTls(const AHost, APeer: string;
  const AOpts: TTransportSecurityClientOptions; ADeadline: QWord);
var
  Remaining: Integer;
  {$ifdef LINUX}
  SigGuard: TSigPipeGuard;
  {$endif}
begin
  {$ifdef LINUX}
  EnterSigPipeGuard(SigGuard);
  {$endif}
  try
    try
      if ADeadline <> WSNoDeadline then
      begin
        Remaining := RemainingMs(ADeadline);
        if Remaining <= 0 then
          raise EWSClient.CreateFmt('handshake with %s timed out after %d ms',
            [APeer, FHandshakeTimeoutMs]);
        StartBoundedTransportSecurity(FTls, FSock, AHost, AOpts, Remaining);
      end
      else if TransportSecurityClientOptionsAreDefault(AOpts) then
        StartTransportSecurity(FTls, FSock, AHost)
      else
        StartTransportSecurity(FTls, FSock, AHost, AOpts);
    except
      on E: ETransportSecurityTimeout do
        raise EWSClient.CreateFmt('handshake with %s timed out after %d ms',
          [APeer, FHandshakeTimeoutMs]);
      on E: ETransportSecurityError do
        raise EWSClient.Create('TLS handshake failed: ' + E.Message);
    end;
  finally
    {$ifdef LINUX}
    LeaveSigPipeGuard(SigGuard);
    {$endif}
  end;
  if not FTls.Active then
    raise EWSClient.Create('TLS handshake failed');
end;

// Read the upgrade response up to its header terminator; bytes after it
// (AHeaderEnd onwards) are frame data the server pipelined behind the
// 101. Plaintext waits on a readiness poll sized by what is left of
// ADeadline; bounded TLS relies on StartBoundedTransportSecurity's
// socket deadline across partial records and buffered plaintext.
function TWSClient.ReadUpgradeResponse(ADeadline: QWord;
  out AHeaderEnd: Integer; const APeer: string): RawByteString;
var
  Buf: array[0..8191] of Byte;
  Got, Ready, Scanned: Integer;
begin
  Result := '';
  AHeaderEnd := 0;
  repeat
    if (ADeadline <> WSNoDeadline) and not FUseTls then
    begin
      Ready := RemainingMs(ADeadline);
      if Ready > 0 then Ready := WaitSocket(FSock, False, Ready);
      if Ready < 0 then
        raise EWSClient.Create('connection lost in handshake');
      if Ready = 0 then
      begin
        // The time ran out, or a signal cut the wait short.
        if RemainingMs(ADeadline) = 0 then
          raise EWSClient.CreateFmt('handshake with %s timed out after %d ms',
            [APeer, FHandshakeTimeoutMs]);
        Continue;
      end;
    end;
    Got := RawRead(@Buf[0], SizeOf(Buf));
    if Got <= 0 then
    begin
      if FTlsTimedOut then
        raise EWSClient.CreateFmt('handshake with %s timed out after %d ms',
          [APeer, FHandshakeTimeoutMs]);
      if FTlsError <> '' then
        raise EWSClient.Create('connection lost in handshake: ' + FTlsError);
      raise EWSClient.Create('connection lost in handshake');
    end;
    Scanned := Length(Result);
    SetLength(Result, Scanned + Got);
    Move(Buf[0], Result[Scanned + 1], Got);
    AHeaderEnd := HandshakeFindEnd(@Result[1], Length(Result), Scanned);
    if (AHeaderEnd > 64 * 1024) or
       ((AHeaderEnd = 0) and (Length(Result) >= 64 * 1024)) then
      raise EWSClient.Create('handshake response too large');
  until AHeaderEnd > 0;
end;

procedure TWSClient.FinishUpgrade(const AKey: string; AOfferDeflate: Boolean;
  AMaxMessage: NativeInt; ADeadline: QWord; const APeer: string);
var
  Raw: RawByteString;
  HdrEnd: Integer;
  Err: string;
begin
  Raw := ReadUpgradeResponse(ADeadline, HdrEnd, APeer);
  if not ClientParseResponse(Copy(Raw, 1, HdrEnd), AKey, AOfferDeflate,
      FProtocols, FDeflate, FSelectedProtocol, Err) then
    raise EWSClient.Create('handshake rejected: ' + Err);
  if FUseTls and (ADeadline <> WSNoDeadline) then
    try
      TransportSecurityClearDeadline(FTls);
    except
      on E: ETransportSecurityError do
        raise EWSClient.Create('TLS handshake failed: ' + E.Message);
    end;

  FProto := TWSProtocol.Create(wsrClient, FDeflate, AMaxMessage, FLazyDeflate);
  if Assigned(FOnFragment) then FProto.OnFragment := Deliver
  else FProto.OnMessage := ProtoMessage;
  FOpen := True;

  // Anything the server pipelined behind its 101 goes straight in.
  if HdrEnd < Length(Raw) then
    Ingest(@Raw[HdrEnd + 1], Length(Raw) - HdrEnd);
end;

procedure TWSClient.Connect(const AUrl: string; AOfferDeflate: Boolean;
  AMaxMessage: NativeInt);
var
  Url: TWSUrl;
  Key, Req, Err: string;
  Sent, Written: Integer;
  Deadline: QWord;
  TlsOpts: TTransportSecurityClientOptions;
begin
  // Inside a handler the previous connection's read is still running on
  // the protocol object a reconnect would free.
  if FDelivering then
    raise EWSClient.Create('cannot connect from inside a delivery handler');
  if FOpen then raise EWSClient.Create('already connected');
  ResetConnection;
  // Refused before any socket exists, a URL carrying CR/LF included.
  if not WSParseUrl(AUrl, Url, Err) then raise EWSClient.Create(Err);
  FUseTls := Url.Secure;
  TlsOpts := DefaultTransportSecurityClientOptions;
  if FUseTls then
  begin
    TlsOpts := BuildTlsOptions;
    if not TransportSecurityClientOptionsAreDefault(TlsOpts) then
      try
        ValidateTransportSecurityClientOptions(TlsOpts);
      except
        on E: ETransportSecurityError do
          raise EWSClient.Create('invalid TLS options: ' + E.Message);
      end;
  end;

  try
    try
      FSock := WSClientResolveAndConnect(Url, FConnectTimeoutMs);
    except
      on E: EWSClientConnect do
        raise EWSClient.Create(E.Message);
    end;
    Deadline := DeadlineAfter(FHandshakeTimeoutMs);
    if FUseTls then StartTls(Url.Host, Url.Authority, TlsOpts, Deadline);

    Key := ClientGenerateKey;
    Req := ClientBuildRequest(Url.HostHeader, Url.Resource, Key,
      AOfferDeflate, FOrigin, FProtocols, FExtraHeaders);
    Sent := 0;
    while Sent < Length(Req) do
    begin
      Written := RawWrite(@Req[Sent + 1], Length(Req) - Sent);
      if Written <= 0 then
      begin
        if FTlsTimedOut then
          raise EWSClient.CreateFmt('handshake with %s timed out after %d ms',
            [Url.Authority, FHandshakeTimeoutMs]);
        if FTlsError <> '' then
          raise EWSClient.Create('handshake send failed: ' + FTlsError);
        raise EWSClient.Create('handshake send failed');
      end;
      Inc(Sent, Written);
    end;

    FinishUpgrade(Key, AOfferDeflate, AMaxMessage, Deadline, Url.Authority);
  except
    // Nothing half-open survives a failed Connect (a raising OnMessage
    // or OnFragment on pipelined data included). The protocol object stays for
    // CloseCode until the next Connect or Free.
    FOpen := False;
    ReleaseTransport;
    raise;
  end;
end;

procedure TWSClient.Ingest(P: PByte; ALen: NativeInt);
var
  Accepted: Boolean;
begin
  Accepted := FProto.Ingest(P, ALen);
  NoteOversizeActivity;
  FlushOut; // a Close echo must leave before retiring this connection
  if not Accepted or FProto.CloseDone then FOpen := False;
end;

procedure TWSClient.PumpOnce;
var
  Got: Integer;
begin
  Got := RawRead(@FRecvBuf[0], Length(FRecvBuf));
  if Got <= 0 then FOpen := False
  else Ingest(@FRecvBuf[0], Got);
end;

// Bounded wss:// pump step: returns False only when the read timed out
// without closing the connection, preserving any partial TLS record.
// Clean EOF and TLS errors clear FOpen and return True so the caller
// exits with wrrClosed.
function TWSClient.PumpOnceBounded(ATimeoutMs: Integer): Boolean;
var
  Got: Integer;
  TimedOut: Boolean;
begin
  if ATimeoutMs < 0 then ATimeoutMs := 0;
  Got := TlsReadBounded(@FRecvBuf[0], Length(FRecvBuf), ATimeoutMs, TimedOut);
  if TimedOut then Exit(False);
  if Got <= 0 then
  begin
    FOpen := False;
    Exit(True);
  end;
  Ingest(@FRecvBuf[0], Got);
  Result := True;
end;

// Plaintext (ws://) readiness wait: True when the socket has bytes to
// read within ATimeoutMs milliseconds (0 = one non-blocking check). An
// unrecoverable readiness failure is recorded the way every other death
// here is — FOpen goes False — so the caller ends the connection instead
// of spinning on a permanent error; a signal only cuts the wait short,
// and the caller re-derives the rest. wss:// uses PumpOnceBounded.
function TWSClient.WaitReadable(ATimeoutMs: Integer): Boolean;
var
  Ready: Integer;
begin
  Ready := WaitSocket(FSock, False, ATimeoutMs);
  if Ready < 0 then FOpen := False;
  Result := Ready > 0;
end;

procedure TWSClient.PopMessage(out AText: Boolean; out AData: TBytes);
begin
  AText := FQueue[FQHead].Text;
  AData := FQueue[FQHead].Data;
  FQueue[FQHead].Data := nil;
  Inc(FQHead);
  if FQHead = FQTail then
  begin
    FQHead := 0;
    FQTail := 0;
  end;
end;

procedure TWSClient.RefuseReadInHandler;
begin
  // Ingest is not re-entrant, and FRecvBuf is what the running handler
  // may be looking at.
  if FDelivering then
    raise EWSClient.Create('cannot read from inside a delivery handler');
end;

function TWSClient.ReadMessage(out AText: Boolean; out AData: TBytes): Boolean;
begin
  RefuseReadInHandler;
  while FQHead = FQTail do
  begin
    if not FOpen then Exit(False);
    PumpOnce;
  end;
  PopMessage(AText, AData);
  Result := True;
end;

function TWSClient.ReadMessage(out AText: Boolean; out AData: TBytes;
  ATimeoutMs: Integer): TWSReadResult;
var
  Deadline: QWord;
  Remaining: Int64;
begin
  RefuseReadInHandler;
  // Already queued: no clock, no poll, no syscall.
  if FQHead <> FQTail then
  begin
    PopMessage(AText, AData);
    Exit(wrrMessage);
  end;
  if not FOpen then Exit(wrrClosed);

  if ATimeoutMs <= 0 then
  begin
    // Exactly one non-blocking round. A peer that keeps the socket
    // readable must not be able to hold this call for another pass.
    if FUseTls then PumpOnceBounded(0)
    else if WaitReadable(0) then PumpOnce;
    if FQHead <> FQTail then
    begin
      PopMessage(AText, AData);
      Exit(wrrMessage);
    end;
    if not FOpen then Exit(wrrClosed);
    MaybeTrimIdleBuffers;
    Exit(wrrTimeout);
  end;

  Deadline := WSMonotonicMs + QWord(ATimeoutMs);
  Remaining := ATimeoutMs;
  // Remaining is re-derived at the foot of the loop, so a wait cut short
  // (EINTR, a partial frame, a control frame) resumes with what is left
  // and a wait that ran its full length falls straight out instead of
  // polling again.
  while Remaining > 0 do
  begin
    if FUseTls then
    begin
      if not PumpOnceBounded(Integer(Remaining)) then Break;
    end
    else if WaitReadable(Integer(Remaining)) then
      PumpOnce; // a partial frame is fine; the loop re-derives the rest
    if FQHead <> FQTail then
    begin
      PopMessage(AText, AData);
      Exit(wrrMessage);
    end;
    if not FOpen then Exit(wrrClosed);
    Remaining := Int64(Deadline) - Int64(WSMonotonicMs);
  end;
  MaybeTrimIdleBuffers;
  Result := wrrTimeout;
end;

procedure TWSClient.SendText(const S: RawByteString);
begin
  if not FOpen then raise EWSClient.Create('not connected');
  try
    FProto.SendText(S);
  except
    on E: EWSProtocol do raise EWSClient.Create(E.Message);
  end;
  FlushOut;
end;

procedure TWSClient.SendBinary(P: PByte; ALen: NativeInt);
begin
  if not FOpen then raise EWSClient.Create('not connected');
  try
    FProto.SendBinary(P, ALen);
  except
    on E: EWSProtocol do raise EWSClient.Create(E.Message);
  end;
  FlushOut;
end;

function TWSClient.BeginMessage(AText: Boolean): Boolean;
begin
  if not FOpen then raise EWSClient.Create('not connected');
  Result := FProto.BeginMessage(AText);
end;

function TWSClient.SendFragment(P: PByte; ALen: NativeInt;
  AFinal: Boolean): Boolean;
begin
  if not FOpen then raise EWSClient.Create('not connected');
  Result := FProto.SendFragment(P, ALen, AFinal);
  if Result then FlushOut;
end;

function TWSClient.EndMessage(P: PByte; ALen: NativeInt): Boolean;
begin
  Result := SendFragment(P, ALen, True);
end;

procedure TWSClient.Ping(const S: RawByteString);
begin
  if not FOpen then raise EWSClient.Create('not connected');
  try
    if S <> '' then
      FProto.SendPing(@S[1], Length(S))
    else
      FProto.SendPing(nil, 0);
  except
    on E: EWSProtocol do raise EWSClient.Create(E.Message);
  end;
  FlushOut;
end;

// Pump until the peer's close echo arrives or CloseTimeoutMs runs out.
// Messages arriving meanwhile still queue (or reach OnMessage / OnFragment).
procedure TWSClient.AwaitCloseEcho;
var
  Deadline: QWord;
  Remaining: Integer;
begin
  Deadline := DeadlineAfter(FCloseTimeoutMs);
  if Deadline = WSNoDeadline then Exit;
  Remaining := RemainingMs(Deadline);
  while FOpen and not FProto.CloseDone and (Remaining > 0) do
  begin
    if FUseTls then
    begin
      if not PumpOnceBounded(Remaining) then Break;
    end
    else if WaitReadable(Remaining) then
      PumpOnce;
    Remaining := RemainingMs(Deadline);
  end;
end;

procedure TWSClient.Close(ACode: Word; const AReason: string);
begin
  if FProto = nil then
  begin
    ReleaseTransport;
    Exit;
  end;
  if FDelivering then
  begin
    // Inside OnMessage or OnFragment the read below us is still running and cannot be
    // re-entered to wait for the echo: send the close frame and leave the
    // echo to the reads that follow, or to a later Close.
    if FOpen then
    begin
      try
        FProto.SendClose(ACode, AReason);
      except
        on E: EWSProtocol do raise EWSClient.Create(E.Message);
      end;
      FlushOut;
    end;
    Exit;
  end;
  // CloseDone, not CloseSent: a close sent from inside OnMessage or OnFragment still
  // gets its bounded wait for the echo here.
  // A rejected caller-supplied reason leaves the connection usable.
  if FOpen and not FProto.CloseDone then
    try
      FProto.SendClose(ACode, AReason);
    except
      on E: EWSProtocol do raise EWSClient.Create(E.Message);
    end;
  try
    if FOpen and not FProto.CloseDone then
    begin
      FlushOut;
      AwaitCloseEcho; // a receive-handler raise unwinds through here
    end;
  finally
    FOpen := False;
    ReleaseTransport;
  end;
end;

function TWSClient.CloseCode: Word;
begin
  if (FProto = nil) or (not FOpen and not FProto.CloseSent and
     not FProto.CloseReceived) then Exit(1006);
  Result := FProto.CloseCode;
end;

function TWSClient.CloseReason: string;
begin
  if FProto <> nil then Result := FProto.CloseReason else Result := '';
end;

function TWSClient.CloseReceived: Boolean;
begin
  Result := (FProto <> nil) and FProto.CloseReceived;
end;

function TWSClient.PeerCloseCode: Word;
begin
  if FProto <> nil then Result := FProto.PeerCloseCode else Result := 1006;
end;

function TWSClient.PeerCloseReason: string;
begin
  if FProto <> nil then Result := FProto.PeerCloseReason else Result := '';
end;

end.
