// Real-peer bounded ReadMessage and CloseTimeoutMs battery over wss://.
// Runs against TransportSecurity's memory-BIO server on every platform
// (OpenSSL on Linux, SecureTransport on macOS, SChannel on Windows) so
// buffered TLS records, partial ciphertext stalls, non-blocking polls,
// fragmented frames, control replies under observed backpressure, close
// echoes from buffered TLS state, clean EOF, TLS errors and deadline
// clearing are all exercised end to end.

{$ifdef WINDOWS}
function InteropIoctlSocket(ASock: Tsocket; ACmd: LongInt;
  var AArg: LongWord): LongInt; stdcall; external 'ws2_32.dll' name 'ioctlsocket';
{$endif}

type
  TTlsBoundedMode = (
    tbmBufferedBurst,
    tbmPartialRecover,
    tbmFragmentAndPing,
    tbmPingBackpressure,
    tbmCallbacks,
    tbmPeerClose,
    tbmBufferedCloseEcho,
    tbmPartialCloseEcho,
    tbmCleanTlsEof,
    tbmTruncatedTlsEof,
    tbmCorruptTlsRecord
  );

  TTlsBackpressureClient = class(TWSClient)
  private
    FLock: TRTLCriticalSection;
    FActiveWrite: Boolean;
    FWriteStartMs: QWord;
    FWriteCalls: Integer;
    FMaxWriteMs: Integer;
  protected
    function RawWrite(P: PByte; ALen: Integer): Integer; override;
  public
    constructor Create;
    destructor Destroy; override;
    procedure ResetWriteStats;
    function IsBlockedInWriteFor(AMinMs: QWord): Boolean;
    procedure GetWriteStats(out ACalls, AMaxWriteMs: Integer);
  end;

  TTlsBoundedPeer = class(TThread)
  private
    FCtx: TTransportSecurityServerContext;
    FConn: TTransportSecurityConnection;
    FFd: Tsocket;
    FClientPlain: RawByteString;
    function DrainCiphertext(AFd: Tsocket): Boolean;
    function EncryptToString(const APlain: RawByteString): RawByteString;
    function SendEncrypted(const APlain: RawByteString): Boolean;
    function DrainServerPlaintext: Boolean;
    function TryPopClientFrame(out AOpcode: Byte;
      out APayload: RawByteString; out AError: Boolean): Boolean;
    function ReadPlainUntil(ATargetLen: Integer; ATimeoutMs: Integer): Boolean;
    function ReadClientFrame(out AOpcode: Byte; out APayload: RawByteString;
      ATimeoutMs: Integer): Boolean;
    function AcceptCancellable(ATimeoutMs: Integer): Tsocket;
    function DoHandshakeAndUpgrade(out AParsed: TWSServerHandshake): Boolean;
  public
    Listener: Tsocket;
    Mode: TTlsBoundedMode;
    BpClient: TTlsBackpressureClient;
    StepEvent: TEvent;
    StepEvent2: TEvent;
    DoneEvent: TEvent;
    PeerOk: Boolean;
    PeerCount: Integer;
    BackpressureObserved: Boolean;
    PeerNote: string;
    constructor Create(ACtx: TTransportSecurityServerContext;
      AListener: Tsocket; AMode: TTlsBoundedMode);
    destructor Destroy; override;
    procedure Execute; override;
  end;

  TTlsBoundedCallbackHost = class
  public
    FragCount: Integer;
    MsgCount: Integer;
    SawFirst: Boolean;
    SawFinal: Boolean;
    Combined: RawByteString;
    LastMsg: RawByteString;
    SendInHandler: Boolean;
    procedure HandleFragment(AClient: TWSClient;
      AText, AFirst, AFinal: Boolean; P: PByte; Len: NativeInt);
    procedure HandleMessage(AClient: TWSClient; AText: Boolean;
      P: PByte; Len: NativeInt);
  end;

function SetTlsPeerNonBlocking(AFd: Tsocket; AOn: Boolean): Boolean;
{$ifdef UNIX}
var
  Flags: LongInt;
begin
  Flags := fpFcntl(AFd, F_GETFL, 0);
  if Flags < 0 then Exit(False);
  if AOn then Flags := Flags or O_NONBLOCK
  else Flags := Flags and not O_NONBLOCK;
  Result := fpFcntl(AFd, F_SETFL, Flags) = 0;
end;
{$else}
const
  INTEROP_FIONBIO = LongInt($8004667E);
var
  ModeVal: LongWord;
begin
  if AOn then ModeVal := 1 else ModeVal := 0;
  Result := InteropIoctlSocket(AFd, INTEROP_FIONBIO, ModeVal) = 0;
end;
{$endif}

function IsTlsPeerInterrupted: Boolean;
var
  Err: LongInt;
begin
  Err := SocketError;
  {$ifdef UNIX}
  Result := Err = ESysEINTR;
  {$else}
  Result := Err = 10004; // WSAEINTR
  {$endif}
end;

function IsTlsPeerWouldBlock: Boolean;
var
  Err: LongInt;
begin
  Err := SocketError;
  {$ifdef UNIX}
  Result := (Err = ESockEWOULDBLOCK) or (Err = ESysEAGAIN);
  {$else}
  Result := Err = 10035; // WSAEWOULDBLOCK
  {$endif}
end;

constructor TTlsBackpressureClient.Create;
begin
  inherited Create;
  InitCriticalSection(FLock);
  FActiveWrite := False;
  FWriteStartMs := 0;
  FWriteCalls := 0;
  FMaxWriteMs := 0;
end;

destructor TTlsBackpressureClient.Destroy;
begin
  try
    inherited Destroy;
  finally
    DoneCriticalSection(FLock);
  end;
end;

procedure TTlsBackpressureClient.ResetWriteStats;
begin
  EnterCriticalSection(FLock);
  try
    FActiveWrite := False;
    FWriteStartMs := 0;
    FWriteCalls := 0;
    FMaxWriteMs := 0;
  finally
    LeaveCriticalSection(FLock);
  end;
end;

function TTlsBackpressureClient.IsBlockedInWriteFor(AMinMs: QWord): Boolean;
var
  NowMs: QWord;
begin
  EnterCriticalSection(FLock);
  try
    NowMs := WSMonotonicMs;
    Result := FActiveWrite and (FWriteCalls > 0) and
      (NowMs >= FWriteStartMs) and ((NowMs - FWriteStartMs) >= AMinMs);
  finally
    LeaveCriticalSection(FLock);
  end;
end;

procedure TTlsBackpressureClient.GetWriteStats(out ACalls, AMaxWriteMs: Integer);
begin
  EnterCriticalSection(FLock);
  try
    ACalls := FWriteCalls;
    AMaxWriteMs := FMaxWriteMs;
  finally
    LeaveCriticalSection(FLock);
  end;
end;

function TTlsBackpressureClient.RawWrite(P: PByte; ALen: Integer): Integer;
var
  T0, NowMs, Dur: QWord;
begin
  T0 := WSMonotonicMs;
  EnterCriticalSection(FLock);
  try
    Inc(FWriteCalls);
    FActiveWrite := True;
    FWriteStartMs := T0;
  finally
    LeaveCriticalSection(FLock);
  end;
  try
    Result := inherited RawWrite(P, ALen);
  finally
    NowMs := WSMonotonicMs;
    if NowMs >= T0 then Dur := NowMs - T0 else Dur := 0;
    EnterCriticalSection(FLock);
    try
      FActiveWrite := False;
      if Dur > QWord(FMaxWriteMs) then FMaxWriteMs := Integer(Dur);
    finally
      LeaveCriticalSection(FLock);
    end;
  end;
end;

function MakeTlsServerFrame(AFin: Boolean; AOpcode: Byte;
  const APayload: RawByteString): RawByteString;
var
  Hdr: array[0..13] of Byte;
  HdrLen: Integer;
begin
  HdrLen := WriteFrameHeader(@Hdr[0], AFin, False, AOpcode, False, 0,
    UInt64(Length(APayload)));
  SetLength(Result, HdrLen + Length(APayload));
  Move(Hdr[0], Result[1], HdrLen);
  if Length(APayload) > 0 then
    Move(APayload[1], Result[HdrLen + 1], Length(APayload));
end;

procedure TTlsBoundedCallbackHost.HandleFragment(AClient: TWSClient;
  AText, AFirst, AFinal: Boolean; P: PByte; Len: NativeInt);
var
  Chunk: RawByteString;
begin
  Inc(FragCount);
  if AFirst then SawFirst := True;
  if AFinal then SawFinal := True;
  if Len > 0 then
  begin
    SetString(Chunk, PAnsiChar(P), Len);
    Combined := Combined + Chunk;
  end;
end;

procedure TTlsBoundedCallbackHost.HandleMessage(AClient: TWSClient;
  AText: Boolean; P: PByte; Len: NativeInt);
begin
  Inc(MsgCount);
  SetString(LastMsg, PAnsiChar(P), Len);
  if SendInHandler then
  begin
    SendInHandler := False;
    AClient.SendText('reply-from-handler');
  end;
end;

constructor TTlsBoundedPeer.Create(ACtx: TTransportSecurityServerContext;
  AListener: Tsocket; AMode: TTlsBoundedMode);
begin
  inherited Create(True);
  FCtx := ACtx;
  Listener := AListener;
  Mode := AMode;
  BpClient := nil;
  FFd := -1;
  StepEvent := TEvent.Create(nil, True, False, '');
  StepEvent2 := TEvent.Create(nil, True, False, '');
  DoneEvent := TEvent.Create(nil, True, False, '');
  PeerOk := False;
  PeerCount := 0;
  BackpressureObserved := False;
  PeerNote := '';
end;

destructor TTlsBoundedPeer.Destroy;
begin
  StepEvent.Free;
  StepEvent2.Free;
  DoneEvent.Free;
  inherited;
end;

function TTlsBoundedPeer.AcceptCancellable(ATimeoutMs: Integer): Tsocket;
var
  StopAt: QWord;
  WaitLeft, Ready: Integer;
begin
  Result := -1;
  StopAt := WSMonotonicMs + QWord(ATimeoutMs);
  while not Terminated do
  begin
    WaitLeft := RemainingMs(StopAt);
    if WaitLeft <= 0 then Exit;
    if WaitLeft > 50 then WaitLeft := 50;
    Ready := WaitSocket(Listener, False, WaitLeft);
    if Ready < 0 then Exit;
    if Ready = 0 then Continue;
    Result := fpAccept(Listener, nil, nil);
    Exit;
  end;
end;

function TTlsBoundedPeer.DrainCiphertext(AFd: Tsocket): Boolean;
var
  P: Pointer;
  Pending: Integer;
begin
  while TransportSecurityPendingCiphertext(FConn) > 0 do
  begin
    Pending := TransportSecurityGetCiphertext(FConn, P);
    if Pending <= 0 then Break;
    if not SendAllRaw(AFd, P, Pending) then Exit(False);
    TransportSecurityConsumeCiphertext(FConn, Pending);
  end;
  Result := True;
end;

function TTlsBoundedPeer.EncryptToString(const APlain: RawByteString): RawByteString;
var
  R: TTransportSecurityIOResult;
  P: Pointer;
  Pending, OldLen: Integer;
  Started: Boolean;
begin
  Result := '';
  if Length(APlain) = 0 then Exit;
  Started := False;
  repeat
    if not Started then
    begin
      R := TransportSecurityServerWrite(FConn, @APlain[1], Length(APlain));
      Started := True;
    end
    else
      R := TransportSecurityServerWrite(FConn, nil, 0);
    while TransportSecurityPendingCiphertext(FConn) > 0 do
    begin
      Pending := TransportSecurityGetCiphertext(FConn, P);
      if Pending <= 0 then Break;
      OldLen := Length(Result);
      SetLength(Result, OldLen + Pending);
      Move(P^, Result[OldLen + 1], Pending);
      TransportSecurityConsumeCiphertext(FConn, Pending);
    end;
  until R.State <> tssWantWrite;
end;

function TTlsBoundedPeer.SendEncrypted(const APlain: RawByteString): Boolean;
var
  Wire: RawByteString;
begin
  Wire := EncryptToString(APlain);
  if Length(Wire) = 0 then Exit(True);
  Result := SendAllRaw(FFd, @Wire[1], Length(Wire));
end;

function TTlsBoundedPeer.DrainServerPlaintext: Boolean;
var
  Buf: array[0..4095] of Byte;
  R: TTransportSecurityIOResult;
  Chunk: RawByteString;
begin
  repeat
    R := TransportSecurityServerRead(FConn, Buf, SizeOf(Buf));
    if R.BytesProcessed > 0 then
    begin
      SetString(Chunk, PAnsiChar(@Buf[0]), R.BytesProcessed);
      FClientPlain := FClientPlain + Chunk;
      Continue;
    end;
    if (R.State = tssPeerClosed) or (R.State = tssError) then Exit(False);
    Break;
  until False;
  Result := True;
end;

function TTlsBoundedPeer.TryPopClientFrame(out AOpcode: Byte;
  out APayload: RawByteString; out AError: Boolean): Boolean;
var
  Hdr: TWSFrameHeader;
  ParseRes: TWSParseResult;
  TotalLen, I: Integer;
  MaskBytes: array[0..3] of Byte;
begin
  AOpcode := 0;
  APayload := '';
  AError := False;
  if Length(FClientPlain) = 0 then Exit(False);
  ParseRes := ParseFrameHeader(PByte(@FClientPlain[1]),
    Length(FClientPlain), Hdr);
  if ParseRes = wprProtocolError then
  begin
    AError := True;
    Exit(False);
  end;
  if ParseRes <> wprOK then Exit(False);
  TotalLen := Hdr.HeaderLen + Integer(Hdr.PayloadLen);
  if Length(FClientPlain) < TotalLen then Exit(False);
  AOpcode := Hdr.Opcode;
  SetLength(APayload, Integer(Hdr.PayloadLen));
  if Hdr.PayloadLen > 0 then
  begin
    Move(FClientPlain[Hdr.HeaderLen + 1], APayload[1],
      Integer(Hdr.PayloadLen));
    if Hdr.Masked then
    begin
      MaskBytes[0] := Byte(Hdr.MaskKey and $FF);
      MaskBytes[1] := Byte((Hdr.MaskKey shr 8) and $FF);
      MaskBytes[2] := Byte((Hdr.MaskKey shr 16) and $FF);
      MaskBytes[3] := Byte((Hdr.MaskKey shr 24) and $FF);
      for I := 0 to Integer(Hdr.PayloadLen) - 1 do
        APayload[I + 1] := AnsiChar(Byte(APayload[I + 1]) xor
          MaskBytes[I and 3]);
    end;
  end;
  Delete(FClientPlain, 1, TotalLen);
  Result := True;
end;

function TTlsBoundedPeer.ReadPlainUntil(ATargetLen: Integer;
  ATimeoutMs: Integer): Boolean;
var
  Buf: array[0..4095] of Byte;
  R: TTransportSecurityIOResult;
  Chunk: RawByteString;
  StopAt: QWord;
  WaitLeft, Ready, Got, Off, Accepted: Integer;
begin
  StopAt := WSMonotonicMs + QWord(ATimeoutMs);
  while (not Terminated) and (Length(FClientPlain) < ATargetLen) do
  begin
    if not DrainCiphertext(FFd) then Exit(False);
    R := TransportSecurityServerRead(FConn, Buf, SizeOf(Buf));
    if R.BytesProcessed > 0 then
    begin
      SetString(Chunk, PAnsiChar(@Buf[0]), R.BytesProcessed);
      FClientPlain := FClientPlain + Chunk;
      Continue;
    end;
    if (R.State = tssPeerClosed) or (R.State = tssError) then Exit(False);
    if R.State = tssWantRead then
    begin
      WaitLeft := RemainingMs(StopAt);
      if WaitLeft <= 0 then Exit(False);
      if WaitLeft > 50 then WaitLeft := 50;
      Ready := WaitSocket(FFd, False, WaitLeft);
      if Ready < 0 then Exit(False);
      if Ready = 0 then Continue;
      Got := fpRecv(FFd, @Buf[0], SizeOf(Buf), 0);
      if Got <= 0 then Exit(False);
      Off := 0;
      while Off < Got do
      begin
        Accepted := TransportSecurityFeedCiphertext(FConn, @Buf[Off], Got - Off);
        if Accepted <= 0 then Exit(False);
        Inc(Off, Accepted);
      end;
    end;
  end;
  Result := Length(FClientPlain) >= ATargetLen;
end;

function TTlsBoundedPeer.ReadClientFrame(out AOpcode: Byte;
  out APayload: RawByteString; ATimeoutMs: Integer): Boolean;
var
  StopAt: QWord;
  WaitLeft: Integer;
  FrameErr: Boolean;
begin
  AOpcode := 0;
  APayload := '';
  StopAt := WSMonotonicMs + QWord(ATimeoutMs);
  repeat
    if TryPopClientFrame(AOpcode, APayload, FrameErr) then Exit(True);
    if FrameErr then Exit(False);
    WaitLeft := RemainingMs(StopAt);
    if (WaitLeft <= 0) or not ReadPlainUntil(Length(FClientPlain) + 1, WaitLeft) then
      Exit(False);
  until False;
end;

function TTlsBoundedPeer.DoHandshakeAndUpgrade(
  out AParsed: TWSServerHandshake): Boolean;
var
  Buf: array[0..4095] of Byte;
  State: TTransportSecurityState;
  StopAt: QWord;
  WaitLeft, Ready, Got, Off, Accepted, HdrEnd: Integer;
begin
  Result := False;
  StopAt := WSMonotonicMs + 5000;
  repeat
    if not DrainCiphertext(FFd) then Exit;
    State := TransportSecurityServerHandshake(FConn);
    if (State = tssDone) and (TransportSecurityPendingCiphertext(FConn) = 0) then
      Break;
    if (State = tssPeerClosed) or (State = tssError) then Exit;
    if State = tssWantRead then
    begin
      WaitLeft := RemainingMs(StopAt);
      if WaitLeft <= 0 then Exit;
      if WaitLeft > 50 then WaitLeft := 50;
      Ready := WaitSocket(FFd, False, WaitLeft);
      if Ready < 0 then Exit;
      if Ready = 0 then Continue;
      Got := fpRecv(FFd, @Buf[0], SizeOf(Buf), 0);
      if Got <= 0 then Exit;
      Off := 0;
      while Off < Got do
      begin
        Accepted := TransportSecurityFeedCiphertext(FConn, @Buf[Off], Got - Off);
        if Accepted <= 0 then Exit;
        Inc(Off, Accepted);
      end;
    end;
  until Terminated;

  while not Terminated do
  begin
    HdrEnd := 0;
    if Length(FClientPlain) > 0 then
      HdrEnd := HandshakeFindEnd(@FClientPlain[1], Length(FClientPlain), 0);
    if HdrEnd > 0 then Break;
    WaitLeft := RemainingMs(StopAt);
    if (WaitLeft <= 0) or not ReadPlainUntil(Length(FClientPlain) + 1, WaitLeft) then
      Exit;
  end;
  if not ServerParseRequest(Copy(FClientPlain, 1, HdrEnd), False, AParsed) then
    Exit;
  Delete(FClientPlain, 1, HdrEnd);
  Result := True;
end;

procedure TTlsBoundedPeer.Execute;
var
  Parsed: TWSServerHandshake;
  Resp, Frame1, Frame2, Frame3, Wire1, Wire2, Wire, PendingWire, Payload, Junk: RawByteString;
  Opcode: Byte;
  I, Sent, Got, Off, Accepted, PingsSent, Ready: Integer;
  SndBuf: LongInt;
  Buf: array[0..8191] of Byte;
  StopAt: QWord;
  FrameErr, TlsStarted: Boolean;
  CloseSt: TTransportSecurityState;
begin
  FFd := AcceptCancellable(5000);
  if FFd < 0 then Exit;
  TlsStarted := False;
  try
    try
      BeginTransportSecurityServer(FConn, FCtx);
      TlsStarted := True;
      if not DoHandshakeAndUpgrade(Parsed) then Exit;
      Resp := ServerBuildResponse(Parsed);

      case Mode of
        tbmBufferedBurst:
        begin
          // Record 1 holds 101 + Frame1 (exact 8192 bytes) + Frame2, so
          // ReadUpgradeResponse leaves Frame2 in decrypted TLS plaintext.
          // Record 2 is a separate TLS record concatenated into the SAME
          // TCP send, landing in SChannel EncryptedInput / TLS BIO ahead
          // of an empty kernel socket.
          Frame1 := MakeTlsServerFrame(True, WS_OP_BINARY,
            StringOfChar('a', 8192 - Length(Resp) - 4));
          Frame2 := MakeTlsServerFrame(True, WS_OP_TEXT, 'buffered-in-tls');
          Frame3 := MakeTlsServerFrame(True, WS_OP_TEXT, 'second-record-buffered');
          Wire1 := EncryptToString(Resp + Frame1 + Frame2);
          Wire2 := EncryptToString(Frame3);
          Wire := Wire1 + Wire2;
          PeerOk := SendAllRaw(FFd, @Wire[1], Length(Wire));
          DoneEvent.WaitFor(5000);
        end;

        tbmPartialRecover:
        begin
          if not SendEncrypted(Resp) then Exit;
          Wire := EncryptToString(MakeTlsServerFrame(True, WS_OP_TEXT,
            'recovered-after-partial'));
          if Length(Wire) < 10 then Exit;
          // Send only 2 ciphertext bytes of the TLS record, then hold.
          if not SendAllRaw(FFd, @Wire[1], 2) then Exit;
          if StepEvent.WaitFor(5000) <> wrSignaled then Exit;
          // Release remaining ciphertext bytes of the same record.
          if not SendAllRaw(FFd, @Wire[3], Length(Wire) - 2) then Exit;
          // Wait until client finishes its short 200 ms bounded read and
          // signals StepEvent2 right before entering unbounded ReadMessage.
          if StepEvent2.WaitFor(5000) <> wrSignaled then Exit;
          // Delay 450 ms (> 2x the immediately preceding 200 ms bounded read)
          // so any leaked per-read deadline fails the unbounded read.
          Sleep(450);
          if not SendEncrypted(MakeTlsServerFrame(True, WS_OP_TEXT,
            'after-unbounded-wait')) then Exit;
          // Confirm bidirectional session state still works after recovery.
          if ReadClientFrame(Opcode, Payload, 3000) and
             (Opcode = WS_OP_TEXT) and (Payload = 'post-recovery-send') then
          begin
            PeerOk := SendEncrypted(MakeTlsServerFrame(True, WS_OP_TEXT,
              'echo:' + Payload));
            DoneEvent.WaitFor(5000);
          end;
        end;

        tbmFragmentAndPing:
        begin
          if not SendEncrypted(Resp) then Exit;
          if not SendEncrypted(MakeTlsServerFrame(False, WS_OP_TEXT,
            'frag-one-')) then Exit;
          if StepEvent.WaitFor(5000) <> wrSignaled then Exit;
          if not SendEncrypted(MakeTlsServerFrame(True, WS_OP_PING,
            'ping-mid')) then Exit;
          if not ReadClientFrame(Opcode, Payload, 3000) then Exit;
          if (Opcode <> WS_OP_PONG) or (Payload <> 'ping-mid') then Exit;
          PeerOk := SendEncrypted(MakeTlsServerFrame(True, WS_OP_CONT,
            'frag-two'));
          DoneEvent.WaitFor(5000);
        end;

        tbmPingBackpressure:
        begin
          if not SendEncrypted(Resp) then Exit;
          // Wait until client has finished Connect, reset its write stats,
          // and is about to enter bounded ReadMessage.
          if StepEvent.WaitFor(5000) <> wrSignaled then Exit;
          if BpClient = nil then Exit;
          // Shrink our send buffer (SO_RCVBUF was already shrunk to 4096 on
          // the listener) and send 128-Ping (~16 KiB) batches without reading
          // Pongs until the client is observed actively blocked inside its
          // Pong RawWrite for >= 400 ms (2x the 200 ms ReadMessage budget)
          // with unread Pongs already queued on FFd.
          SndBuf := 8192;
          fpSetSockOpt(FFd, SOL_SOCKET, SO_SNDBUF, @SndBuf, SizeOf(SndBuf));
          if not SetTlsPeerNonBlocking(FFd, True) then Exit;
          Wire := '';
          for I := 1 to 128 do
            Wire := Wire + MakeTlsServerFrame(True, WS_OP_PING,
              StringOfChar(AnsiChar(Ord('0') + (I mod 10)), 125));
          PingsSent := 0;
          PendingWire := '';
          BackpressureObserved := False;
          StopAt := WSMonotonicMs + 6000;
          while (not Terminated) and (DoneEvent.WaitFor(0) <> wrSignaled) and
                (WSMonotonicMs < StopAt) do
          begin
            if BpClient.IsBlockedInWriteFor(400) and
               (WaitSocket(FFd, False, 0) > 0) then
            begin
              BackpressureObserved := True;
              Break;
            end;
            if (Length(PendingWire) = 0) and (PingsSent < 65536) then
            begin
              PendingWire := EncryptToString(Wire);
              Inc(PingsSent, 128);
            end;
            if Length(PendingWire) > 0 then
            begin
              Ready := WaitSocket(FFd, True, 10);
              if Ready < 0 then Exit;
              if Ready > 0 then
              begin
                Sent := fpSend(FFd, @PendingWire[1], Length(PendingWire), 0);
                if Sent > 0 then
                  Delete(PendingWire, 1, Sent)
                else if IsTlsPeerInterrupted or IsTlsPeerWouldBlock then
                  // Retry EINTR without counting it as pressure, and keep
                  // waiting on peer EWOULDBLOCK until client-side Pong write
                  // blockage is actually observed.
                else
                  Exit;
              end;
            end
            else
              Sleep(10);
          end;
          if not BackpressureObserved then Exit;
          PeerCount := 0;
          StopAt := WSMonotonicMs + 10000;
          while (not Terminated) and (DoneEvent.WaitFor(0) <> wrSignaled) and
                (WSMonotonicMs < StopAt) and
                ((Length(PendingWire) > 0) or (PeerCount < PingsSent)) do
          begin
            if (Length(PendingWire) > 0) and (WaitSocket(FFd, True, 0) > 0) then
            begin
              Sent := fpSend(FFd, @PendingWire[1], Length(PendingWire), 0);
              if Sent > 0 then
                Delete(PendingWire, 1, Sent)
              else if not (IsTlsPeerWouldBlock or IsTlsPeerInterrupted) then
                Exit;
            end;
            if WaitSocket(FFd, False, 10) > 0 then
            begin
              Got := fpRecv(FFd, @Buf[0], SizeOf(Buf), 0);
              if Got = 0 then Exit;
              if Got < 0 then
              begin
                if not (IsTlsPeerWouldBlock or IsTlsPeerInterrupted) then Exit;
              end
              else
              begin
                Off := 0;
                while (Off < Got) and (not Terminated) and
                      (WSMonotonicMs < StopAt) do
                begin
                  Accepted := TransportSecurityFeedCiphertext(FConn, @Buf[Off], Got - Off);
                  if Accepted > 0 then Inc(Off, Accepted);
                  if not DrainServerPlaintext then Exit;
                  if Accepted <= 0 then
                  begin
                    if not DrainServerPlaintext then Exit;
                    Sleep(1);
                  end;
                end;
              end;
            end;
            while TryPopClientFrame(Opcode, Payload, FrameErr) do
            begin
              if (Opcode <> WS_OP_PONG) or (Length(Payload) <> 125) then Exit;
              Inc(PeerCount);
            end;
            if FrameErr then Exit;
          end;
          if not SetTlsPeerNonBlocking(FFd, False) then Exit;
          PeerOk := BackpressureObserved and (Length(PendingWire) = 0) and
            (PeerCount = PingsSent) and (PingsSent > 0) and
            SendEncrypted(MakeTlsServerFrame(True, WS_OP_TEXT, 'after-bp-pings'));
          DoneEvent.WaitFor(5000);
        end;

        tbmCallbacks:
        begin
          if not SendEncrypted(Resp) then Exit;
          if not SendEncrypted(MakeTlsServerFrame(False, WS_OP_TEXT,
            'cb-part1-')) then Exit;
          if StepEvent.WaitFor(5000) <> wrSignaled then Exit;
          if not SendEncrypted(MakeTlsServerFrame(True, WS_OP_CONT,
            'cb-part2')) then Exit;
          if ReadClientFrame(Opcode, Payload, 3000) and
             (Opcode = WS_OP_TEXT) and (Payload = 'reply-from-handler') then
            PeerOk := True
          else
            PeerOk := False;
          DoneEvent.WaitFor(5000);
        end;

        tbmPeerClose:
        begin
          if not SendEncrypted(Resp) then Exit;
          if not SendEncrypted(MakeTlsServerFrame(True, WS_OP_CLOSE,
            #$03#$E8'graceful-tls')) then Exit;
          if ReadClientFrame(Opcode, Payload, 3000) and
             (Opcode = WS_OP_CLOSE) and (Length(Payload) >= 2) and
             (Byte(Payload[1]) = $03) and (Byte(Payload[2]) = $E8) then
            PeerOk := True;
          DoneEvent.WaitFor(2000);
        end;

        tbmBufferedCloseEcho:
        begin
          // Pipeline 101 + Frame1 (exact 8192 bytes) + Close(1000, 'echo-ok')
          // in ONE TLS record and send nothing else afterward. Connect's
          // 8192-byte ReadUpgradeResponse consumes 101 + Frame1 and leaves
          // the Close frame buffered inside TLS with an EMPTY kernel socket,
          // so Client.Close's AwaitCloseEcho must drain TLS state directly.
          Frame1 := MakeTlsServerFrame(True, WS_OP_BINARY,
            StringOfChar('c', 8192 - Length(Resp) - 4));
          Frame2 := MakeTlsServerFrame(True, WS_OP_CLOSE, #$03#$E8'echo-ok');
          if not SendEncrypted(Resp + Frame1 + Frame2) then Exit;
          // Confirm the client still sent its own Close frame cleanly.
          if ReadClientFrame(Opcode, Payload, 3000) and
             (Opcode = WS_OP_CLOSE) then
            PeerOk := True;
          DoneEvent.WaitFor(2000);
        end;

        tbmPartialCloseEcho:
        begin
          if not SendEncrypted(Resp) then Exit;
          if not ReadClientFrame(Opcode, Payload, 3000) then Exit;
          if Opcode <> WS_OP_CLOSE then Exit;
          Wire := EncryptToString(MakeTlsServerFrame(True, WS_OP_CLOSE,
            #$03#$E8'never-finished'));
          if Length(Wire) < 10 then Exit;
          // Only 2 ciphertext bytes of the Close echo: client CloseTimeoutMs
          // must bound the wait instead of blocking forever.
          PeerOk := SendAllRaw(FFd, @Wire[1], 2);
          DoneEvent.WaitFor(5000);
        end;

        tbmCleanTlsEof:
        begin
          if not SendEncrypted(Resp) then Exit;
          Sleep(30);
          CloseSt := CloseTransportSecurityServerGracefully(FConn);
          if CloseSt <> tssError then
            PeerOk := DrainCiphertext(FFd);
          // Closing FFd in finally delivers TCP FIN after close_notify.
        end;

        tbmTruncatedTlsEof:
        begin
          if not SendEncrypted(Resp) then Exit;
          Wire := EncryptToString(MakeTlsServerFrame(True, WS_OP_TEXT,
            'truncated-payload'));
          if Length(Wire) < 10 then Exit;
          // 4 ciphertext bytes followed immediately by raw TCP FIN (no close_notify).
          PeerOk := SendAllRaw(FFd, @Wire[1], 4);
        end;

        tbmCorruptTlsRecord:
        begin
          if not SendEncrypted(Resp) then Exit;
          Sleep(30);
          Junk := #$17#$03#$03#$00#$20 + StringOfChar(#$AA, 32);
          Sent := Length(Junk);
          PeerOk := SendAllRaw(FFd, @Junk[1], Sent);
          DoneEvent.WaitFor(2000);
        end;
      end;
    except
      on E: Exception do
      begin
        PeerOk := False;
        PeerNote := E.ClassName + ': ' + E.Message;
      end;
    end;
  finally
    if TlsStarted then
      AbortTransportSecurityServer(FConn);
    CloseSocket(FFd);
  end;
end;

procedure StopTlsBoundedPeer(var APeer: TTlsBoundedPeer;
  var AListener: Tsocket);
begin
  if APeer <> nil then
  begin
    APeer.StepEvent.SetEvent;
    APeer.StepEvent2.SetEvent;
    APeer.DoneEvent.SetEvent;
    APeer.Terminate;
  end;
  if APeer <> nil then
  begin
    APeer.WaitFor;
    FreeAndNil(APeer);
  end;
  if AListener >= 0 then
  begin
    CloseSocket(AListener);
    AListener := -1;
  end;
end;

procedure FinishTlsBoundedPeer(var APeer: TTlsBoundedPeer;
  var AListener: Tsocket; out APeerOk: Boolean; out APeerCount: Integer;
  out APeerBp: Boolean); overload;
begin
  APeerOk := False;
  APeerCount := 0;
  APeerBp := False;
  if APeer <> nil then
  begin
    APeer.DoneEvent.SetEvent;
    APeer.WaitFor;
    APeerOk := APeer.PeerOk;
    APeerCount := APeer.PeerCount;
    APeerBp := APeer.BackpressureObserved;
    FreeAndNil(APeer);
  end;
  if AListener >= 0 then
  begin
    CloseSocket(AListener);
    AListener := -1;
  end;
end;

procedure FinishTlsBoundedPeer(var APeer: TTlsBoundedPeer;
  var AListener: Tsocket; out APeerOk: Boolean; out APeerCount: Integer); overload;
var
  IgnoredBp: Boolean;
begin
  FinishTlsBoundedPeer(APeer, AListener, APeerOk, APeerCount, IgnoredBp);
end;

function LoadTlsBoundedBytes(const APath: string): TBytes;
var
  FS: TFileStream;
begin
  Result := nil;
  FS := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, FS.Size);
    if Length(Result) > 0 then FS.ReadBuffer(Result[0], Length(Result));
  finally
    FS.Free;
  end;
end;

procedure RunTlsBoundedReadCases(const ATls: TWSTransportTls;
  const ACaFile: string);
var
  Ctx: TTransportSecurityServerContext;
  CliTls: TWSClientTls;
  Listener: Tsocket;
  PeerPort: Word;
  Peer: TTlsBoundedPeer;
  Cli: TWSClient;
  BpCli: TTlsBackpressureClient;
  Host: TTlsBoundedCallbackHost;
  SrvT: TServerThread;
  IsText, IsText1, Ok, PeerOk, ObservedBp, SrvStarted: Boolean;
  PeerCount, BpWriteCalls, BpMaxWriteMs: Integer;
  Data: TBytes;
  Raw1: RawByteString;
  Res, Res2, Res3, Res4: TWSReadResult;
  T0, BpStopAt: QWord;
  Elapsed, Elapsed2, Elapsed3, Elapsed4: Integer;
  Escaped: string;
begin
  StressPhase := 'tls section: bounded wss ReadMessage';
  CliTls := WSClientDefaultTls;
  CliTls.CaFile := ACaFile;
  CliTls.TrustMode := wtmAnchorsOnly;
  Ctx := TTransportSecurityServerContext.Create(
    LoadTlsBoundedBytes(ATls.Pkcs12Path), UnicodeString(ATls.Pkcs12Passphrase));
  try
    // 1. Buffered TLS plaintext + second buffered TLS record (empty kernel socket)
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmBufferedBurst);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.CloseTimeoutMs := 0;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      Sleep(50);
      Res := Cli.ReadMessage(IsText, Data, 2000);
      Ok := (Res = wrrMessage) and (not IsText) and (Length(Data) > 7000);
      T0 := WSMonotonicMs;
      Res2 := Cli.ReadMessage(IsText, Data, 300);
      Elapsed2 := Integer(WSMonotonicMs - T0);
      Ok := Ok and (Res2 = wrrMessage) and IsText and
        (AsRaw(Data) = 'buffered-in-tls') and (Elapsed2 < 150);
      T0 := WSMonotonicMs;
      Res3 := Cli.ReadMessage(IsText, Data, 0);
      Elapsed3 := Integer(WSMonotonicMs - T0);
      Ok := Ok and (Res3 = wrrMessage) and IsText and
        (AsRaw(Data) = 'second-record-buffered') and (Elapsed3 < 150);
      T0 := WSMonotonicMs;
      Res4 := Cli.ReadMessage(IsText, Data, 0);
      Elapsed4 := Integer(WSMonotonicMs - T0);
      Ok := Ok and (Res4 = wrrTimeout) and (Elapsed4 < 150) and Cli.Open and
        (Cli.ReadMessage(IsText, Data, -1) = wrrTimeout) and Cli.Open;
      Cli.Close(1000, '');
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check(Ok and PeerOk,
        Format('tls bounded read: buffered plaintext (%d ms) and second TLS record (%d ms) drain via timed read and 0 ms poll',
          [Elapsed2, Elapsed3]));
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 2. Partial TLS record stall -> successive timeouts & polls -> exact recovery
    //    -> short 200 ms bounded read -> synchronized 450 ms unbounded ReadMessage
    //    -> bidirectional send/echo
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmPartialRecover);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.CloseTimeoutMs := 0;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      T0 := WSMonotonicMs;
      Res := Cli.ReadMessage(IsText, Data, 200);
      Elapsed := Integer(WSMonotonicMs - T0);
      T0 := WSMonotonicMs;
      Res2 := Cli.ReadMessage(IsText, Data, 0);
      Elapsed2 := Integer(WSMonotonicMs - T0);
      Res3 := Cli.ReadMessage(IsText, Data, -1);
      T0 := WSMonotonicMs;
      Res4 := Cli.ReadMessage(IsText, Data, 200);
      Elapsed4 := Integer(WSMonotonicMs - T0);
      Ok := (Res = wrrTimeout) and WithinTimeout(Elapsed, 200) and
        (Res2 = wrrTimeout) and (Elapsed2 < 150) and
        (Res3 = wrrTimeout) and
        (Res4 = wrrTimeout) and WithinTimeout(Elapsed4, 200) and
        Cli.Open;
      Check(Ok,
        Format('tls bounded read: partial TLS record times out cleanly (%d ms, poll %d ms, retry %d ms) without closing',
          [Elapsed, Elapsed2, Elapsed4]));

      Peer.StepEvent.SetEvent;
      Res := Cli.ReadMessage(IsText, Data, 2000);
      Ok := (Res = wrrMessage) and IsText and
        (AsRaw(Data) = 'recovered-after-partial');
      Check(Ok,
        'tls bounded read: retry after partial-record timeouts recovers exact message with intact TLS state');

      // Arm a short 200 ms bounded read immediately before the unbounded read,
      // then synchronize a 450 ms peer delay (> 2x the 200 ms budget) so any
      // leaked deadline would time out the unbounded ReadMessage.
      Res3 := Cli.ReadMessage(IsText, Data, 200);
      T0 := WSMonotonicMs;
      Peer.StepEvent2.SetEvent;
      Ok := (Res3 = wrrTimeout) and Cli.ReadMessage(IsText, Data) and IsText and
        (AsRaw(Data) = 'after-unbounded-wait');
      Elapsed := Integer(WSMonotonicMs - T0);
      Cli.SendText('post-recovery-send');
      Res2 := Cli.ReadMessage(IsText, Data, 2000);
      Ok := Ok and (Elapsed >= 400) and (Res2 = wrrMessage) and IsText and
        (AsRaw(Data) = 'echo:post-recovery-send');
      Cli.Close(1000, '');
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check(Ok and PeerOk,
        Format('tls bounded read: 200 ms read deadline clears for unbounded ReadMessage (%d ms) and bidirectional send/echo',
          [Elapsed]));
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 3a. Fragmented WS frames across TLS timeout + interleaved Ping/Pong
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmFragmentAndPing);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.CloseTimeoutMs := 0;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      T0 := WSMonotonicMs;
      Res := Cli.ReadMessage(IsText, Data, 180);
      Elapsed := Integer(WSMonotonicMs - T0);
      Peer.StepEvent.SetEvent;
      Res2 := Cli.ReadMessage(IsText, Data, 2500);
      Cli.Close(1000, '');
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check((Res = wrrTimeout) and WithinTimeout(Elapsed, 180) and
        (Res2 = wrrMessage) and IsText and (AsRaw(Data) = 'frag-one-frag-two') and
        PeerOk,
        Format('tls bounded read: fragmented frames across timeout (%d ms) and interleaved Ping/Pong reassemble intact',
          [Elapsed]));
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 3b. Interleaved Ping/Pong replies under observed client send backpressure
    Listener := OpenLoopbackListener(PeerPort, 4096);
    BpCli := TTlsBackpressureClient.Create;
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmPingBackpressure);
    Peer.BpClient := BpCli;
    Peer.Start;
    try
      BpCli.TlsOptions := CliTls;
      BpCli.CloseTimeoutMs := 0;
      BpCli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      BpCli.ResetWriteStats;
      Peer.StepEvent.SetEvent;
      BpStopAt := WSMonotonicMs + 12000;
      Res := wrrTimeout;
      while (Res = wrrTimeout) and (WSMonotonicMs < BpStopAt) do
        Res := BpCli.ReadMessage(IsText, Data, 200);
      BpCli.GetWriteStats(BpWriteCalls, BpMaxWriteMs);
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount, ObservedBp);
      BpCli.Close(1000, '');
      Check((Res = wrrMessage) and IsText and
        (AsRaw(Data) = 'after-bp-pings') and ObservedBp and PeerOk and
        (PeerCount > 0) and (BpWriteCalls > 0) and (BpMaxWriteMs >= 400),
        Format('tls bounded read: %d interleaved Ping/Pong replies survive observed client send backpressure (%d ms max write)',
          [PeerCount, BpMaxWriteMs]));
    finally
      StopTlsBoundedPeer(Peer, Listener);
      FreeAndNil(BpCli);
    end;

    // 3c. OnFragment across timeout + OnMessage sending inside bounded wss read
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmCallbacks);
    Peer.Start;
    Host := TTlsBoundedCallbackHost.Create;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.CloseTimeoutMs := 0;
      Cli.OnFragment := Host.HandleFragment;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      Res := Cli.ReadMessage(IsText, Data, 150);
      Peer.StepEvent.SetEvent;
      Res2 := Cli.ReadMessage(IsText, Data, 150);
      // Verify blocking SendText works cleanly after bounded OnFragment timeout.
      Cli.SendText('reply-from-handler');
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Cli.Close(1000, '');
      Check((Res = wrrTimeout) and (Res2 = wrrTimeout) and
        Host.SawFirst and Host.SawFinal and (Host.FragCount >= 2) and
        (Host.Combined = 'cb-part1-cb-part2') and PeerOk,
        'tls bounded read: OnFragment streams across timeout and leaves socket blocking for SendText');
    finally
      FreeAndNil(Cli);
      Host.Free;
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // Also verify OnMessage sending from inside a bounded wss:// read.
    SrvT := TServerThread.Create(True);
    SrvStarted := False;
    Host := TTlsBoundedCallbackHost.Create;
    Cli := TWSClient.Create;
    try
      SrvT.Srv := TWSServer.Create(0, ATls, True);
      SrvT.Srv.OnMessage := Echo.OnMsg;
      SrvT.Srv.Start;
      SrvT.Start;
      SrvStarted := True;
      Host.SendInHandler := True;
      Cli.TlsOptions := CliTls;
      Cli.OnMessage := Host.HandleMessage;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [SrvT.Srv.Port]));
      Cli.SendText('trigger-onmsg');
      Res := Cli.ReadMessage(IsText, Data, 250);
      if Host.MsgCount < 2 then
        Res := Cli.ReadMessage(IsText, Data, 500);
      Cli.Close(1000, '');
      Check((Res = wrrTimeout) and (Host.MsgCount = 2) and
        (Host.LastMsg = 'reply-from-handler'),
        'tls bounded read: OnMessage sends on restored blocking socket during bounded wss:// read');
    finally
      FreeAndNil(Cli);
      Host.Free;
      if SrvStarted then
        StopServerThread(SrvT)
      else if SrvT <> nil then
      begin
        FreeAndNil(SrvT.Srv);
        FreeAndNil(SrvT);
      end;
    end;

    // 4a. Clean peer Close during timed wss:// read
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmPeerClose);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      Res := Cli.ReadMessage(IsText, Data, 2000);
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check((Res = wrrClosed) and (not Cli.Open) and Cli.CloseReceived and
        (Cli.PeerCloseCode = 1000) and (Cli.PeerCloseReason = 'graceful-tls') and
        PeerOk,
        'tls bounded read: peer Close returns wrrClosed with 1000 and flushes Close echo');
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 4b. Close echo buffered inside TLS (empty kernel socket) drained by Close
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmBufferedCloseEcho);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.CloseTimeoutMs := 500;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      Sleep(50);
      // Connect read 8192 bytes (101 + Frame1); Close sits buffered inside TLS
      // with an empty kernel socket, so Cli.Open is still True before Close.
      Ok := Cli.Open and (not Cli.CloseReceived);
      T0 := WSMonotonicMs;
      Cli.Close(1000, 'bye');
      Elapsed := Integer(WSMonotonicMs - T0);
      Res := Cli.ReadMessage(IsText1, Data, 0);
      Raw1 := AsRaw(Data);
      Res2 := Cli.ReadMessage(IsText, Data, 0);
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check(Ok and (not Cli.Open) and Cli.CloseReceived and
        (Cli.PeerCloseCode = 1000) and (Cli.PeerCloseReason = 'echo-ok') and
        (Elapsed < 200) and (Res = wrrMessage) and (not IsText1) and
        (Length(Raw1) > 7000) and (Res2 = wrrClosed) and PeerOk,
        Format('tls bounded read: Close drains TLS-buffered Close echo without extra socket input (%d ms)',
          [Elapsed]));
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 4c. Partial TLS record stall during CloseTimeoutMs over wss://
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmPartialCloseEcho);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.CloseTimeoutMs := 300;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      T0 := WSMonotonicMs;
      Cli.Close(1000, 'bye');
      Elapsed := Integer(WSMonotonicMs - T0);
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check((not Cli.Open) and (not Cli.CloseReceived) and
        (Cli.PeerCloseCode = 1006) and WithinTimeout(Elapsed, 300) and PeerOk,
        Format('tls bounded read: CloseTimeoutMs bounds partial TLS record stall during Close (%d ms)',
          [Elapsed]));
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 5a. Clean TLS close_notify EOF without WS Close -> wrrClosed, 1006
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmCleanTlsEof);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      T0 := WSMonotonicMs;
      Escaped := '';
      Res := wrrTimeout;
      try
        Res := Cli.ReadMessage(IsText, Data, 2000);
      except
        on E: Exception do Escaped := E.ClassName + ': ' + E.Message;
      end;
      Elapsed := Integer(WSMonotonicMs - T0);
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check((Escaped = '') and (Res = wrrClosed) and (not Cli.Open) and
        (not Cli.CloseReceived) and (Cli.PeerCloseCode = 1006) and
        (Elapsed < 1000) and PeerOk,
        Format('tls bounded read: clean TLS close_notify EOF returns wrrClosed / 1006 (%d ms)',
          [Elapsed]));
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 5b. Negative control: truncated partial TLS record + raw TCP EOF -> wrrClosed, no raise
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmTruncatedTlsEof);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      T0 := WSMonotonicMs;
      Escaped := '';
      Res := wrrTimeout;
      try
        Res := Cli.ReadMessage(IsText, Data, 2000);
      except
        on E: Exception do Escaped := E.ClassName + ': ' + E.Message;
      end;
      Elapsed := Integer(WSMonotonicMs - T0);
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check((Escaped = '') and (Res = wrrClosed) and (not Cli.Open) and
        (Cli.PeerCloseCode = 1006) and (Elapsed < 1000) and PeerOk,
        Format('tls bounded read: truncated TLS record + EOF returns wrrClosed without raising (%d ms)',
          [Elapsed]));
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 5c. Negative control: corrupt TLS ciphertext record -> wrrClosed, no raise
    Listener := OpenLoopbackListener(PeerPort);
    Peer := TTlsBoundedPeer.Create(Ctx, Listener, tbmCorruptTlsRecord);
    Peer.Start;
    Cli := TWSClient.Create;
    try
      Cli.TlsOptions := CliTls;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [PeerPort]));
      T0 := WSMonotonicMs;
      Escaped := '';
      Res := wrrTimeout;
      try
        Res := Cli.ReadMessage(IsText, Data, 2000);
      except
        on E: Exception do Escaped := E.ClassName + ': ' + E.Message;
      end;
      Elapsed := Integer(WSMonotonicMs - T0);
      FinishTlsBoundedPeer(Peer, Listener, PeerOk, PeerCount);
      Check((Escaped = '') and (Res = wrrClosed) and (not Cli.Open) and
        (Cli.PeerCloseCode = 1006) and (Elapsed < 1000) and PeerOk,
        Format('tls bounded read: corrupt TLS ciphertext returns wrrClosed without raising (%d ms)',
          [Elapsed]));
    finally
      FreeAndNil(Cli);
      StopTlsBoundedPeer(Peer, Listener);
    end;

    // 6. HandshakeTimeoutMs <= 0 opt-out still supports timed ReadMessage & polls
    SrvT := TServerThread.Create(True);
    SrvStarted := False;
    Cli := TWSClient.Create;
    try
      SrvT.Srv := TWSServer.Create(0, ATls, True);
      SrvT.Srv.OnMessage := Echo.OnMsg;
      SrvT.Srv.Start;
      SrvT.Start;
      SrvStarted := True;
      Cli.TlsOptions := CliTls;
      Cli.HandshakeTimeoutMs := 0;
      Cli.Connect(Format('wss://127.0.0.1:%d/', [SrvT.Srv.Port]));
      T0 := WSMonotonicMs;
      Res := Cli.ReadMessage(IsText, Data, 150);
      Elapsed := Integer(WSMonotonicMs - T0);
      Res2 := Cli.ReadMessage(IsText, Data, 0);
      Cli.SendText('optout-bounded-read');
      Res3 := Cli.ReadMessage(IsText, Data, 2000);
      Cli.Close(1000, '');
      Check((Res = wrrTimeout) and WithinTimeout(Elapsed, 150) and
        (Res2 = wrrTimeout) and (Res3 = wrrMessage) and IsText and
        (AsRaw(Data) = 'optout-bounded-read'),
        Format('tls bounded read: HandshakeTimeoutMs <= 0 opt-out supports timed read (%d ms), 0 ms poll and echo',
          [Elapsed]));
    finally
      FreeAndNil(Cli);
      if SrvStarted then
        StopServerThread(SrvT)
      else if SrvT <> nil then
      begin
        FreeAndNil(SrvT.Srv);
        FreeAndNil(SrvT);
      end;
    end;
  finally
    CloseTransportSecurityServerContext(Ctx);
  end;
end;
