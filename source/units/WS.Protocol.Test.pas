{ WS.Protocol.Test — the state machine under fire. Two protocols piped
  in-process for echo/close/deflate round trips (the sans-I/O design is
  what makes this possible without a socket); hand-crafted frames for the
  hostile cases: fragmentation rule violations, RSV abuse, masking
  direction, fail-fast UTF-8 (a bad byte in fragment one must kill the
  connection before FIN arrives), close-code policing on the wire, the
  message-size guillotine, and byte-by-byte ingest to exercise every
  carry-buffer path. The delivery suite pins both payload paths: a whole
  frame is handed over from the ingested buffer itself, a frame split
  across reads is assembled, and either way the bytes are the payload.
  The direct-send suite pins the gather-write contract: when a header
  may be built at all, and that whatever part of header + payload the
  transport did not take lands in the out queue byte for byte.
  Wire close codes are asserted by parsing the actual queued close frame,
  not by trusting the property. }

program WS.Protocol.Test;

{$I WS.Shared.inc}

uses
  SysUtils,

  TestingPascalLibrary,
  WS.Deflate,
  WS.Frame,
  WS.Handshake,
  WS.Protocol;

type
  TSink = class
  public
    MsgCount: Integer;
    LastText: Boolean;
    LastMsg: TBytes;
    LastPtr: PByte;             // where the protocol pointed, for in-place checks
    History: array of TBytes;   // every message, in delivery order
    Pings, Pongs: Integer;
    LastPing: TBytes;
    CloseFired: Boolean;
    CloseCode: Word;
    CloseReason: string;
    procedure OnMsg(AText: Boolean; P: PByte; ALen: NativeInt);
    procedure OnPing(P: PByte; ALen: NativeInt);
    procedure OnPong(P: PByte; ALen: NativeInt);
    procedure OnClose(ACode: Word; const AReason: string);
  end;

  // Answers every message from inside OnMessage, the way the server's
  // and the client's synchronous handlers do.
  TReplySink = class
  public
    Proto: TWSProtocol;
    procedure OnMsg(AText: Boolean; P: PByte; ALen: NativeInt);
  end;

  TFaultReplySink = class
  public
    Proto: TWSProtocol;
    Delivered: Integer;
    AfterFaultSeen: Integer;
    procedure OnMsg(AText: Boolean; P: PByte; ALen: NativeInt);
  end;

  TProtoEcho = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestTextRoundTrip;
    procedure TestBinaryRoundTrip;
    procedure TestEmptyText;
    procedure TestPingPong;
    procedure TestByteByByte;
  end;

  TProtoFraming = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestFragmentedAssembly;
    procedure TestControlInterleave;
    procedure TestContWithoutStart;
    procedure TestNewOpcodeMidMessage;
    procedure TestRsv2Fatal;
    procedure TestRsv1WithoutDeflate;
    procedure TestUnmaskedToServer;
    procedure TestMaskedToClient;
  end;

  TProtoUtf8 = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestFailFastMidMessage;
    procedure TestTruncatedAtFin;
    procedure TestSplitCodePointAcrossFragments;
  end;

  TProtoClose = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestCleanClose;
    procedure TestPeerCloseAtEveryCut;
    procedure TestOutboundReason;
    procedure TestPingAfterLocalClose;
    procedure TestCloseCodeMatrix;
    procedure TestOneByteClosePayload;
    procedure TestBadUtf8CloseReason;
    procedure TestDataAfterCloseIgnored;
    procedure TestOversizeMessage;
    procedure TestSendCloseWireCodes;
    procedure TestOversizeHeaderBeyond32Bits;
    procedure TestNegativeCapRejects;
  end;

  TProtoDelivery = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestWholeFrameInPlace;
    procedure TestPipelinedFrames;
    procedure TestSplitAtEveryCut;
    procedure TestSplitTextAtEveryCut;
    procedure TestBadUtf8WholeFrame;
    procedure TestFragmentsAssembled;
    procedure TestClientWholeFrameInPlace;
    procedure TestEmptyFirstFragment;
    procedure TestReplyBeforeFailClose;
    procedure TestPipelinedFaultUnwindsIngest;
  end;

  TProtoDirect = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestHeaderOnlyWhenEligible;
    procedure TestHeaderMatchesQueuedFrame;
    procedure TestRemainderForEveryTakenCount;
  end;

  TFragSink = class
  public
    Calls: Integer;
    FirstFlags: array of Boolean;
    FinalFlags: array of Boolean;
    Collected: RawByteString;
    LastText: Boolean;
    procedure OnFrag(AText, AFirst, AFinal: Boolean; P: PByte; ALen: NativeInt);
  end;

  TProtoStreaming = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestFragmentedSendWithPingInterleave;
    procedure TestOnFragmentStreamingReceive;
    procedure TestOnFragmentOversizeRejected;
    procedure TestNoSilentSendDrops;
    procedure TestBufferShrinkHysteresis;
    procedure TestTrimBuffersIdleRelease;
  end;

  TProtoDeflate = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestNegotiatedRoundTrip;
    procedure TestCompressedBitOnWire;
    procedure TestLargeCompressible;
    procedure TestByteByByteCompressed;
    procedure TestFinalBlock;
    procedure TestFinalBlockBoundaries;
    procedure TestCompressedExactCap;
    procedure TestCompressedContinuationOverCapWire;
    procedure TestTrimCompressed;
    procedure TestLazyDirections;
  end;

  TTrimSink = class
  public
    Proto: TWSProtocol;
    Payload: TBytes;
    Calls: Integer;
    Intact: Boolean;
    procedure OnMsg(AText: Boolean; P: PByte; ALen: NativeInt);
    procedure OnFrag(AText, AFirst, AFinal: Boolean; P: PByte; ALen: NativeInt);
  end;

const
  CRLF = #13#10;

var
  NoDeflate: TWSDeflateParams;

{ ───────── sink ───────── }

procedure TSink.OnMsg(AText: Boolean; P: PByte; ALen: NativeInt);
begin
  Inc(MsgCount);
  LastText := AText;
  LastPtr := P;
  SetLength(LastMsg, ALen);
  if ALen > 0 then Move(P^, LastMsg[0], ALen);
  SetLength(History, Length(History) + 1);
  History[High(History)] := System.Copy(LastMsg, 0, ALen);
end;

procedure TReplySink.OnMsg(AText: Boolean; P: PByte; ALen: NativeInt);
begin
  if AText then
    Proto.SendText(P, ALen)
  else
    Proto.SendBinary(P, ALen);
end;

procedure TSink.OnPing(P: PByte; ALen: NativeInt);
begin
  Inc(Pings);
  SetLength(LastPing, ALen);
  if ALen > 0 then Move(P^, LastPing[0], ALen);
end;

procedure TSink.OnPong(P: PByte; ALen: NativeInt);
begin
  Inc(Pongs);
end;

procedure TSink.OnClose(ACode: Word; const AReason: string);
begin
  CloseFired := True;
  CloseCode := ACode;
  CloseReason := AReason;
end;

{ ───────── helpers ───────── }

procedure Wire(ASrc, ADst: TWSProtocol);
var
  Buf: TBytes;
  N: NativeInt;
begin
  N := ASrc.OutPending;
  if N = 0 then Exit;
  SetLength(Buf, N);
  Move(ASrc.OutPtr^, Buf[0], N);
  ASrc.OutConsume(N);
  ADst.Ingest(@Buf[0], N);
end;

procedure Pump(A, B: TWSProtocol);
begin
  while (A.OutPending > 0) or (B.OutPending > 0) do
  begin
    Wire(A, B);
    Wire(B, A);
  end;
end;

function Hook(P: TWSProtocol; S: TSink): TWSProtocol;
begin
  P.OnMessage := S.OnMsg;
  P.OnPing := S.OnPing;
  P.OnPong := S.OnPong;
  P.OnClose := S.OnClose;
  Result := P;
end;

// Craft one frame as a peer would put it on the wire.
function BuildFrame(AOpcode: Byte; AFin, ARsv1, ARsv2, AMasked: Boolean;
  const APayload: TBytes; AKey: UInt32): TBytes;
var
  HLen: Integer;
  N: NativeInt;
begin
  SetLength(Result, WS_MAX_HEADER + Length(APayload));
  HLen := WriteFrameHeader(@Result[0], AFin, ARsv1, AOpcode, AMasked, AKey,
    Length(APayload));
  if ARsv2 then Result[0] := Result[0] or $20;
  N := Length(APayload);
  if N > 0 then
  begin
    Move(APayload[0], Result[HLen], N);
    if AMasked then ApplyMask(@Result[HLen], N, AKey, 0);
  end;
  SetLength(Result, HLen + N);
end;

function Bytes(const S: RawByteString): TBytes;
begin
  SetLength(Result, Length(S));
  if S <> '' then Move(S[1], Result[0], Length(S));
end;

function SameBytes(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and
    ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

// Parse the close frame a protocol queued and return its wire status code.
// 0 = no close frame found / malformed.
function WireCloseCode(P: TWSProtocol): Word;
var
  Buf: TBytes;
  N, Off: NativeInt;
  H: TWSFrameHeader;
begin
  Result := 0;
  N := P.OutPending;
  if N = 0 then Exit;
  SetLength(Buf, N);
  Move(P.OutPtr^, Buf[0], N);
  Off := 0;
  while Off < N do
  begin
    if ParseFrameHeader(@Buf[Off], N - Off, H) <> wprOK then Exit;
    if Off + H.HeaderLen + NativeInt(H.PayloadLen) > N then Exit;
    if H.Opcode = WS_OP_CLOSE then
    begin
      if H.PayloadLen < 2 then Exit(1005);
      if H.Masked then
        ApplyMask(@Buf[Off + H.HeaderLen], H.PayloadLen, H.MaskKey, 0);
      Result := (UInt32(Buf[Off + H.HeaderLen]) shl 8) or
                Buf[Off + H.HeaderLen + 1];
      Exit;
    end;
    Inc(Off, H.HeaderLen + NativeInt(H.PayloadLen));
  end;
end;

// Fresh server-role protocol with a sink, no deflate.
function NewServer(S: TSink; AMax: NativeInt = 16 * 1024 * 1024): TWSProtocol;
begin
  Result := Hook(TWSProtocol.Create(wsrServer, NoDeflate, AMax), S);
end;

function IngestAll(P: TWSProtocol; const AFrames: array of TBytes): Boolean;
var
  I: Integer;
  Copy_: TBytes;
begin
  Result := True;
  for I := 0 to High(AFrames) do
  begin
    Copy_ := System.Copy(AFrames[I], 0, Length(AFrames[I]));
    if Length(Copy_) > 0 then
      Result := P.Ingest(@Copy_[0], Length(Copy_));
    if not Result then Exit;
  end;
end;

{ ───────── echo ───────── }

procedure TProtoEcho.TestTextRoundTrip;
var
  C, S: TWSProtocol;
  CS, SS: TSink;
begin
  CS := TSink.Create; SS := TSink.Create;
  C := Hook(TWSProtocol.Create(wsrClient, NoDeflate), CS);
  S := Hook(TWSProtocol.Create(wsrServer, NoDeflate), SS);
  try
    C.SendText('grüße aus Bromley');
    Pump(C, S);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SS.LastText).ToBe(True);
    Expect<Boolean>(SameBytes(SS.LastMsg, Bytes('grüße aus Bromley'))).ToBe(True);
    // and echo it back the other way
    S.SendText(PByte(@SS.LastMsg[0]), Length(SS.LastMsg));
    Pump(S, C);
    Expect<Integer>(CS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(CS.LastMsg, SS.LastMsg)).ToBe(True);
  finally
    C.Free; S.Free; CS.Free; SS.Free;
  end;
end;

procedure TProtoEcho.TestBinaryRoundTrip;
var
  C, S: TWSProtocol;
  SS: TSink;
  Data: TBytes;
  I: Integer;
begin
  SS := TSink.Create;
  C := TWSProtocol.Create(wsrClient, NoDeflate);
  S := Hook(TWSProtocol.Create(wsrServer, NoDeflate), SS);
  try
    SetLength(Data, 70000); // forces the 64-bit length encoding
    for I := 0 to High(Data) do Data[I] := Byte(I * 31);
    C.SendBinary(@Data[0], Length(Data));
    Pump(C, S);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SS.LastText).ToBe(False);
    Expect<Boolean>(SameBytes(SS.LastMsg, Data)).ToBe(True);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

procedure TProtoEcho.TestEmptyText;
var
  C, S: TWSProtocol;
  SS: TSink;
begin
  SS := TSink.Create;
  C := TWSProtocol.Create(wsrClient, NoDeflate);
  S := Hook(TWSProtocol.Create(wsrServer, NoDeflate), SS);
  try
    C.SendText('');
    Pump(C, S);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Integer>(Length(SS.LastMsg)).ToBe(0);
    Expect<Boolean>(SS.LastText).ToBe(True);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

procedure TProtoEcho.TestPingPong;
var
  C, S: TWSProtocol;
  CS, SS: TSink;
  Payload: TBytes;
begin
  CS := TSink.Create; SS := TSink.Create;
  C := Hook(TWSProtocol.Create(wsrClient, NoDeflate), CS);
  S := Hook(TWSProtocol.Create(wsrServer, NoDeflate), SS);
  try
    Payload := Bytes('marco');
    C.SendPing(@Payload[0], Length(Payload));
    Pump(C, S);
    // server saw the ping and auto-ponged; client saw the pong
    Expect<Integer>(SS.Pings).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastPing, Payload)).ToBe(True);
    Expect<Integer>(CS.Pongs).ToBe(1);
  finally
    C.Free; S.Free; CS.Free; SS.Free;
  end;
end;

procedure TProtoEcho.TestByteByByte;
var
  C, S: TWSProtocol;
  SS: TSink;
  Buf: TBytes;
  N, I: NativeInt;
begin
  SS := TSink.Create;
  C := TWSProtocol.Create(wsrClient, NoDeflate);
  S := Hook(TWSProtocol.Create(wsrServer, NoDeflate), SS);
  try
    C.SendText('drip-fed över the wire');
    C.SendBinary(nil, 0);
    N := C.OutPending;
    SetLength(Buf, N);
    Move(C.OutPtr^, Buf[0], N);
    C.OutConsume(N);
    for I := 0 to N - 1 do
      Expect<Boolean>(S.Ingest(@Buf[I], 1)).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(2);
    Expect<Boolean>(SameBytes(SS.LastMsg, nil)).ToBe(True);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

{ ───────── framing rules ───────── }

procedure TProtoFraming.TestFragmentedAssembly;
var
  S: TWSProtocol;
  SS: TSink;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, False, False, False, True, Bytes('Hel'), $11223344),
      BuildFrame(WS_OP_CONT, False, False, False, True, Bytes('l'),   $55667788),
      BuildFrame(WS_OP_CONT, True,  False, False, True, Bytes('o'),   $99AABBCC)
    ])).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastMsg, Bytes('Hello'))).ToBe(True);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoFraming.TestControlInterleave;
var
  S: TWSProtocol;
  SS: TSink;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    // §5.4: control frames MAY be injected mid-fragmented-message.
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, False, False, False, True, Bytes('Hel'), $01020304),
      BuildFrame(WS_OP_PING, True,  False, False, True, Bytes('yo'),  $05060708),
      BuildFrame(WS_OP_CONT, True,  False, False, True, Bytes('lo'),  $090A0B0C)
    ])).ToBe(True);
    Expect<Integer>(SS.Pings).ToBe(1);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastMsg, Bytes('Hello'))).ToBe(True);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(0); // no close queued
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoFraming.TestContWithoutStart;
var
  S: TWSProtocol;
  SS: TSink;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_CONT, True, False, False, True, Bytes('x'), $01020304)
    ])).ToBe(False);
    Expect<Boolean>(S.Failed).ToBe(True);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1002);
    Expect<Integer>(Integer(SS.CloseCode)).ToBe(1002);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoFraming.TestNewOpcodeMidMessage;
var
  S: TWSProtocol;
  SS: TSink;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, False, False, False, True, Bytes('a'), $01020304),
      BuildFrame(WS_OP_TEXT, True,  False, False, True, Bytes('b'), $05060708)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1002);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoFraming.TestRsv2Fatal;
var
  S: TWSProtocol;
  SS: TSink;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, True, False, True, True, Bytes('x'), $01020304)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1002);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoFraming.TestRsv1WithoutDeflate;
var
  S: TWSProtocol;
  SS: TSink;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, True, True, False, True, Bytes('x'), $01020304)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1002);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoFraming.TestUnmaskedToServer;
var
  S: TWSProtocol;
  SS: TSink;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, True, False, False, False, Bytes('x'), 0)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1002);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoFraming.TestMaskedToClient;
var
  C: TWSProtocol;
  CS: TSink;
begin
  CS := TSink.Create;
  C := Hook(TWSProtocol.Create(wsrClient, NoDeflate), CS);
  try
    Expect<Boolean>(IngestAll(C, [
      BuildFrame(WS_OP_TEXT, True, False, False, True, Bytes('x'), $01020304)
    ])).ToBe(False);
    Expect<Boolean>(C.Failed).ToBe(True);
  finally
    C.Free; CS.Free;
  end;
end;

{ ───────── utf-8 policing ───────── }

procedure TProtoUtf8.TestFailFastMidMessage;
var
  S: TWSProtocol;
  SS: TSink;
  Bad: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    // Invalid byte inside a NON-final fragment: a lazy implementation
    // that validates only at FIN would sit on this. We must fail now.
    SetLength(Bad, 2);
    Bad[0] := $C3; Bad[1] := $28; // bad continuation
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, False, False, False, True, Bad, $01020304)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1007);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoUtf8.TestTruncatedAtFin;
var
  S: TWSProtocol;
  SS: TSink;
  Trunc_: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    SetLength(Trunc_, 1);
    Trunc_[0] := $C3; // lead byte, missing continuation, FIN set
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, True, False, False, True, Trunc_, $01020304)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1007);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoUtf8.TestSplitCodePointAcrossFragments;
var
  S: TWSProtocol;
  SS: TSink;
  A, B: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    // 'é' = C3 A9 split across the fragment boundary: legal.
    SetLength(A, 2); A[0] := Ord('x'); A[1] := $C3;
    SetLength(B, 1); B[0] := $A9;
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, False, False, False, True, A, $01020304),
      BuildFrame(WS_OP_CONT, True,  False, False, True, B, $05060708)
    ])).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Integer>(Length(SS.LastMsg)).ToBe(3);
  finally
    S.Free; SS.Free;
  end;
end;

{ ───────── close handshake ───────── }

procedure TProtoClose.TestOutboundReason;
var
  Role: TWSRole;
  P, Peer: TWSProtocol;
  Sink: TSink;
  Cut, Width: Integer;
  Prefix, Reason, CodePoint: string;
  Refused: Boolean;
begin
  for Role := Low(TWSRole) to High(TWSRole) do
    for Width := 2 to 4 do
      for Cut := 1 to Width do
      begin
        case Width of
          2: CodePoint := #$C3#$A9;
          3: CodePoint := #$E2#$82#$AC;
          4: CodePoint := #$F0#$9F#$8C#$80;
        end;
        Prefix := StringOfChar('x', 123 - Cut);
        Reason := Prefix + CodePoint + 'end';
        P := TWSProtocol.Create(Role, NoDeflate);
        Sink := TSink.Create;
        if Role = wsrClient then Peer := NewServer(Sink)
        else Peer := Hook(TWSProtocol.Create(wsrClient, NoDeflate), Sink);
        try
          Refused := False;
          try
            P.SendClose(1001, Reason + #$C0);
          except
            on EWSProtocol do Refused := True;
          end;
          Expect<Boolean>(Refused).ToBe(True);
          Expect<Boolean>(P.CloseSent).ToBe(False);
          Expect<Integer>(P.CloseCode).ToBe(1005);
          Expect<Integer>(P.OutPending).ToBe(0);
          P.SendClose(1000, Reason);
          Expect<string>(P.CloseReason).ToBe(Reason);
          Refused := False;
          try
            P.SendClose(1001, #$C0);
          except
            on EWSProtocol do Refused := True;
          end;
          Expect<Boolean>(Refused).ToBe(True);
          Wire(P, Peer);
          Expect<Integer>(Sink.CloseCode).ToBe(1000);
          if Cut = Width then Prefix := Prefix + CodePoint;
          Expect<string>(Sink.CloseReason).ToBe(Prefix);
        finally
          Peer.Free;
          Sink.Free;
          P.Free;
        end;
      end;
end;

procedure TProtoClose.TestPingAfterLocalClose;
var
  Role: TWSRole;
  P: TWSProtocol;
  Payload: TBytes;
  H: TWSFrameHeader;
begin
  Payload := Bytes('hi');
  for Role := Low(TWSRole) to High(TWSRole) do
  begin
    P := TWSProtocol.Create(Role, NoDeflate);
    try
      P.SendClose(1000);
      P.OutConsume(P.OutPending);
      P.SendPong(@Payload[0], Length(Payload));
      Expect<Integer>(P.OutPending).ToBe(0);
      Expect<Boolean>(IngestAll(P, [BuildFrame(WS_OP_PING, True, False,
        False, Role = wsrServer, Payload, $01020304)])).ToBe(True);
      Expect<Boolean>(ParseFrameHeader(P.OutPtr, P.OutPending, H) = wprOK).ToBe(True);
      Expect<Integer>(H.Opcode).ToBe(WS_OP_PONG);
      Expect<Boolean>(H.Masked).ToBe(Role = wsrClient);
      Expect<Integer>(H.PayloadLen).ToBe(2);
      if H.Masked then ApplyMask(P.OutPtr + H.HeaderLen, 2, H.MaskKey, 0);
      Expect<Boolean>(CompareMem(P.OutPtr + H.HeaderLen, @Payload[0], 2)).ToBe(True);
      P.OutConsume(P.OutPending);
      IngestAll(P, [BuildFrame(WS_OP_CLOSE, True, False, False,
        Role = wsrServer, nil, $01020304), BuildFrame(WS_OP_PING, True,
        False, False, Role = wsrServer, Payload, $05060708)]);
      Expect<Boolean>(P.CloseReceived).ToBe(True);
      Expect<Integer>(P.OutPending).ToBe(0);
    finally
      P.Free;
    end;
  end;
end;

procedure TProtoClose.TestCleanClose;
var
  C, S: TWSProtocol;
  CS, SS: TSink;
begin
  CS := TSink.Create; SS := TSink.Create;
  C := Hook(TWSProtocol.Create(wsrClient, NoDeflate), CS);
  S := Hook(TWSProtocol.Create(wsrServer, NoDeflate), SS);
  try
    C.SendClose(1000, 'bye');
    Expect<Boolean>(C.CloseReceived).ToBe(False);
    Expect<Integer>(C.PeerCloseCode).ToBe(1006);
    Pump(C, S);
    Expect<Boolean>(SS.CloseFired).ToBe(True);
    Expect<Integer>(Integer(SS.CloseCode)).ToBe(1000);
    Expect<string>(SS.CloseReason).ToBe('bye');
    Expect<Boolean>(S.CloseDone).ToBe(True);
    Expect<Boolean>(C.CloseDone).ToBe(True);
    Expect<Boolean>(C.CloseReceived and S.CloseReceived).ToBe(True);
    Expect<Integer>(C.PeerCloseCode).ToBe(1000);
    Expect<string>(C.CloseReason).ToBe('bye');
    Expect<string>(C.PeerCloseReason).ToBe('');
    Expect<string>(S.PeerCloseReason).ToBe('bye');
    Expect<Boolean>(C.Failed or S.Failed).ToBe(False);
  finally
    C.Free; S.Free; CS.Free; SS.Free;
  end;
end;

procedure TProtoClose.TestPeerCloseAtEveryCut;
var
  C: TWSProtocol;
  Sink: TSink;
  Wire: TBytes;
  Cut: Integer;
begin
  Wire := Concat(
    BuildFrame(WS_OP_TEXT, True, False, False, False, Bytes('OK'), 0),
    BuildFrame(WS_OP_CLOSE, True, False, False, False, Bytes(#$03#$E8'bye'), 0));
  for Cut := 0 to Length(Wire) do
  begin
    Sink := TSink.Create;
    C := Hook(TWSProtocol.Create(wsrClient, NoDeflate), Sink);
    try
      if Cut > 0 then Expect<Boolean>(C.Ingest(@Wire[0], Cut)).ToBe(True);
      if Cut < Length(Wire) then
      begin
        Expect<Boolean>(C.CloseReceived).ToBe(False);
        Expect<Boolean>(C.Ingest(@Wire[Cut], Length(Wire) - Cut)).ToBe(True);
      end;
      Expect<Integer>(Sink.MsgCount).ToBe(1);
      Expect<Boolean>(SameBytes(Sink.LastMsg, Bytes('OK'))).ToBe(True);
      Expect<Boolean>(C.CloseReceived and C.CloseDone).ToBe(True);
      Expect<Integer>(C.PeerCloseCode).ToBe(1000);
      Expect<string>(C.PeerCloseReason).ToBe('bye');
      Expect<Integer>(WireCloseCode(C)).ToBe(1000);
    finally
      C.Free;
      Sink.Free;
    end;
  end;
end;

procedure TProtoClose.TestCloseCodeMatrix;
const
  // code, expected-ok
  Cases: array[0..8] of record Code: Word; Ok: Boolean end = (
    (Code: 1000; Ok: True),  (Code: 1003; Ok: True),
    (Code: 1007; Ok: True),  (Code: 1012; Ok: True),
    (Code: 3000; Ok: True),  (Code: 4999; Ok: True),
    (Code: 999;  Ok: False), (Code: 1006; Ok: False),
    (Code: 1015; Ok: False)
  );
var
  S: TWSProtocol;
  SS: TSink;
  I: Integer;
  P: TBytes;
  R: Boolean;
begin
  for I := 0 to High(Cases) do
  begin
    SS := TSink.Create;
    S := NewServer(SS);
    try
      SetLength(P, 2);
      P[0] := Cases[I].Code shr 8;
      P[1] := Cases[I].Code and $FF;
      R := IngestAll(S, [
        BuildFrame(WS_OP_CLOSE, True, False, False, True, P, $01020304)]);
      Expect<Boolean>(R).ToBe(Cases[I].Ok);
      if Cases[I].Ok then
      begin
        Expect<Integer>(Integer(SS.CloseCode)).ToBe(Integer(Cases[I].Code));
        Expect<Integer>(Integer(WireCloseCode(S))).ToBe(Integer(Cases[I].Code));
      end
      else
        Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1002);
    finally
      S.Free; SS.Free;
    end;
  end;
end;

procedure TProtoClose.TestOneByteClosePayload;
var
  S: TWSProtocol;
  SS: TSink;
  P: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    SetLength(P, 1); P[0] := $03;
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_CLOSE, True, False, False, True, P, $01020304)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1002);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoClose.TestBadUtf8CloseReason;
var
  S: TWSProtocol;
  SS: TSink;
  P: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    SetLength(P, 4);
    P[0] := $03; P[1] := $E8;        // 1000
    P[2] := $C3; P[3] := $28;        // invalid UTF-8 reason
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_CLOSE, True, False, False, True, P, $01020304)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1007);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoClose.TestDataAfterCloseIgnored;
var
  S: TWSProtocol;
  SS: TSink;
  P: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    SetLength(P, 2); P[0] := $03; P[1] := $E8; // 1000
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_CLOSE, True, False, False, True, P, $01020304),
      BuildFrame(WS_OP_TEXT,  True, False, False, True, Bytes('late'), $05060708)
    ])).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(0); // the late frame evaporated
    Expect<Boolean>(S.CloseDone).ToBe(True);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoClose.TestOversizeMessage;
var
  S: TWSProtocol;
  SS: TSink;
  Big: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS, 64); // 64-byte message cap
  try
    SetLength(Big, 65);
    FillChar(Big[0], 65, Ord('a'));
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_BINARY, True, False, False, True, Big, $01020304)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1009);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoClose.TestSendCloseWireCodes;
const
  // code, what the wire carries (1005 = no-status form)
  Cases: array[0..9] of record Code, Wire: Word end = (
    (Code: 1000; Wire: 1000), (Code: 1001; Wire: 1001),
    (Code: 3000; Wire: 3000), (Code: 4999; Wire: 4999),
    (Code: 1004; Wire: 1005), (Code: 1005; Wire: 1005),
    (Code: 1006; Wire: 1005), (Code: 1015; Wire: 1005),
    (Code: 999;  Wire: 1005), (Code: 5000; Wire: 1005)
  );
var
  C, S: TWSProtocol;
  CS, SS: TSink;
  I: Integer;
begin
  // Whatever the application asks for is what it reads back locally;
  // the wire only ever carries a code the peer may legally receive —
  // §7.4.1 forbids 1005/1006/1015 in a close frame, and a conformant
  // peer answers any other reserved or out-of-range code with 1002.
  for I := 0 to High(Cases) do
  begin
    CS := TSink.Create; SS := TSink.Create;
    C := Hook(TWSProtocol.Create(wsrClient, NoDeflate), CS);
    S := Hook(TWSProtocol.Create(wsrServer, NoDeflate), SS);
    try
      C.SendClose(Cases[I].Code, 'x');
      Expect<Integer>(Integer(C.CloseCode)).ToBe(Integer(Cases[I].Code));
      Expect<Integer>(Integer(WireCloseCode(C))).ToBe(Integer(Cases[I].Wire));
      Pump(C, S);
      Expect<Boolean>(SS.CloseFired).ToBe(True);
      Expect<Integer>(Integer(SS.CloseCode)).ToBe(Integer(Cases[I].Wire));
      Expect<Boolean>(S.Failed).ToBe(False);
      Expect<Boolean>(C.CloseDone and S.CloseDone).ToBe(True);
    finally
      C.Free; S.Free; CS.Free; SS.Free;
    end;
  end;
end;

procedure TProtoClose.TestOversizeHeaderBeyond32Bits;
var
  S: TWSProtocol;
  SS: TSink;
  Hdr: TBytes;
begin
  // A masked binary frame announcing 2^32 + 1 payload bytes, header
  // only. The cap check must compare in the header's 64-bit width: a
  // 32-bit build that narrowed first would see length 1, admit the
  // frame, and start buffering whatever the peer then sends.
  SS := TSink.Create;
  S := NewServer(SS, 64);
  try
    SetLength(Hdr, 14);
    Hdr[0] := $80 or WS_OP_BINARY;             // FIN, binary
    Hdr[1] := $80 or 127;                      // masked, 64-bit length
    FillChar(Hdr[2], 8, 0);
    Hdr[5] := 1;                               // 0x0000000100000001
    Hdr[9] := 1;
    Hdr[10] := 1; Hdr[11] := 2; Hdr[12] := 3; Hdr[13] := 4; // mask key
    Expect<Boolean>(S.Ingest(@Hdr[0], Length(Hdr))).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1009);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoClose.TestNegativeCapRejects;
var
  S: TWSProtocol;
  SS: TSink;
  One: TBytes;
begin
  // The caps compare unsigned: a negative cap must not wrap to 2^64 - 1
  // and admit every message.
  SS := TSink.Create;
  S := NewServer(SS, -1);
  try
    SetLength(One, 1);
    One[0] := Ord('a');
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_BINARY, True, False, False, True, One, $01020304)
    ])).ToBe(False);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1009);
  finally
    S.Free; SS.Free;
  end;
end;

{ ───────── permessage-deflate end to end ───────── }

// Run the REAL handshake to get both sides' negotiated params, then build
// the two protocols from them — no hand-assembled TWSDeflateParams.
procedure NegotiatedPair(out C, S: TWSProtocol;
  AServerMax: NativeInt = 16 * 1024 * 1024; ALazy: Boolean = False);
var
  Key, Req, Resp, Err: string;
  HS: TWSServerHandshake;
  CD: TWSDeflateParams;
begin
  Key := ClientGenerateKey;
  Req := ClientBuildRequest('localhost', '/', Key, True);
  if not ServerParseRequest(Req, True, HS) then
    raise Exception.Create('handshake parse failed');
  Resp := ServerBuildResponse(HS);
  if not ClientParseResponse(Resp, Key, True, CD, Err) then
    raise Exception.Create('client parse failed: ' + Err);
  C := TWSProtocol.Create(wsrClient, CD, WS_DEFAULT_MAX_MESSAGE, ALazy);
  S := TWSProtocol.Create(wsrServer, HS.Deflate, AServerMax, ALazy);
end;

procedure TProtoDeflate.TestNegotiatedRoundTrip;
var
  C, S: TWSProtocol;
  CS, SS: TSink;
begin
  NegotiatedPair(C, S);
  CS := TSink.Create; SS := TSink.Create;
  Hook(C, CS); Hook(S, SS);
  try
    C.SendText('Komprimierte Grüße — compressed greetings — 圧縮された挨拶');
    Pump(C, S);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SS.LastText).ToBe(True);
    S.SendText(PByte(@SS.LastMsg[0]), Length(SS.LastMsg));
    Pump(S, C);
    Expect<Integer>(CS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(CS.LastMsg, SS.LastMsg)).ToBe(True);
  finally
    C.Free; S.Free; CS.Free; SS.Free;
  end;
end;

procedure TProtoDeflate.TestCompressedBitOnWire;
var
  C, S: TWSProtocol;
  H: TWSFrameHeader;
begin
  NegotiatedPair(C, S);
  try
    C.SendText('whatever');
    Expect<Boolean>(ParseFrameHeader(C.OutPtr, C.OutPending, H) = wprOK).ToBe(True);
    Expect<Boolean>(H.Rsv1).ToBe(True);   // RSV1 actually set on the wire
    Expect<Boolean>(H.Masked).ToBe(True); // and the client masked it
  finally
    C.Free; S.Free;
  end;
end;

procedure TProtoDeflate.TestLargeCompressible;
var
  C, S: TWSProtocol;
  SS: TSink;
  Big: TBytes;
  I: Integer;
  CompressedSize: NativeInt;
begin
  NegotiatedPair(C, S);
  SS := TSink.Create;
  Hook(S, SS);
  try
    SetLength(Big, 512 * 1024);
    for I := 0 to High(Big) do Big[I] := Byte(Ord('A') + (I mod 7));
    C.SendBinary(@Big[0], Length(Big));
    CompressedSize := C.OutPending;
    Expect<Boolean>(CompressedSize < Length(Big) div 10).ToBe(True);
    Pump(C, S);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastMsg, Big)).ToBe(True);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

const
  // RFC 7692 §7.2.3.4. A stored-block header follows the padded end.
  FinalHello: RawByteString = #$F3#$48#$CD#$C9#$C9#$07#$00;
  // The length/distance pair refers back to the preceding Hello.
  WithHistory: RawByteString = #$F2#$00#$11#$00#$00;

procedure TProtoDeflate.TestFinalBlock;
var
  Role: TWSRole;
  Params: TWSDeflateParams;
  P: TWSProtocol;
  Sink: TSink;
  NoContext, Split: Boolean;
  Frame: TBytes;
  I: Integer;
begin
  for Role := Low(TWSRole) to High(TWSRole) do
    for NoContext := False to True do
      for Split := False to True do
      begin
        Params.Reset;
        Params.Enabled := True;
        Params.ServerNoTakeover := NoContext;
        Params.ClientNoTakeover := NoContext;
        Sink := TSink.Create;
        P := Hook(TWSProtocol.Create(Role, Params), Sink);
        try
          Frame := BuildFrame(WS_OP_TEXT, True, True, False, Role = wsrServer,
            Bytes(FinalHello + #0), $01020304);
          if Split then
          begin
            for I := 0 to High(Frame) do
              Expect<Boolean>(P.Ingest(@Frame[I], 1)).ToBe(True);
          end
          else
            Expect<Boolean>(P.Ingest(@Frame[0], Length(Frame))).ToBe(True);
          Expect<Boolean>(SameBytes(Sink.LastMsg, Bytes('Hello'))).ToBe(True);
          if NoContext then Frame := Bytes(FinalHello + #0)
          else Frame := Bytes(WithHistory);
          Expect<Boolean>(IngestAll(P, [BuildFrame(WS_OP_TEXT, True, True, False,
            Role = wsrServer, Frame, $05060708)])).ToBe(True);
          Expect<Integer>(Sink.MsgCount).ToBe(2);
          Expect<Boolean>(SameBytes(Sink.LastMsg, Bytes('Hello'))).ToBe(True);
        finally
          P.Free;
          Sink.Free;
        end;
      end;
end;

procedure TProtoDeflate.TestFinalBlockBoundaries;
var
  Role: TWSRole;
  Params: TWSDeflateParams;
  P: TWSProtocol;
  Sink: TSink;
  Cap, N: Integer;
  OK: Boolean;
begin
  Params.Reset;
  Params.Enabled := True;
  for Role := Low(TWSRole) to High(TWSRole) do
  begin
    for Cap := 9 to 11 do
    begin
      Sink := TSink.Create;
      P := Hook(TWSProtocol.Create(Role, Params, Cap), Sink);
      try
        OK := IngestAll(P, [BuildFrame(WS_OP_TEXT, False, True, False,
          Role = wsrServer, Bytes(FinalHello), $01020304),
          BuildFrame(WS_OP_CONT, True, False, False, Role = wsrServer,
          Bytes(WithHistory), $05060708)]);
        Expect<Boolean>(OK).ToBe(Cap >= 10);
        if OK then
          Expect<Boolean>(SameBytes(Sink.LastMsg, Bytes('HelloHello'))).ToBe(True)
        else
        begin
          Expect<Integer>(Sink.MsgCount).ToBe(0);
          Expect<Integer>(WireCloseCode(P)).ToBe(1009);
        end;
      finally
        P.Free;
        Sink.Free;
      end;
    end;
    for N := 1 to Length(FinalHello) do
    begin
      P := TWSProtocol.Create(Role, Params);
      try
        Expect<Boolean>(IngestAll(P, [BuildFrame(WS_OP_TEXT, True, True,
          False, Role = wsrServer, Bytes(Copy(FinalHello, 1, N)), $01020304)])).ToBe(False);
        Expect<Integer>(WireCloseCode(P)).ToBe(1007);
      finally
        P.Free;
      end;
    end;
  end;
end;

procedure TProtoDeflate.TestByteByByteCompressed;
var
  C, S: TWSProtocol;
  SS: TSink;
  Buf: TBytes;
  N, I: NativeInt;
begin
  NegotiatedPair(C, S);
  SS := TSink.Create;
  Hook(S, SS);
  try
    C.SendText('drip the deflate stream one byte at a time');
    N := C.OutPending;
    SetLength(Buf, N);
    Move(C.OutPtr^, Buf[0], N);
    C.OutConsume(N);
    for I := 0 to N - 1 do
      Expect<Boolean>(S.Ingest(@Buf[I], 1)).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastMsg,
      Bytes('drip the deflate stream one byte at a time'))).ToBe(True);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

{ ───────── registration ───────── }

procedure TProtoEcho.SetupTests;
begin
  Test('text round trips both directions',     TestTextRoundTrip);
  Test('binary 70 KB (64-bit length) echoes',  TestBinaryRoundTrip);
  Test('empty text message',                   TestEmptyText);
  Test('ping is auto-ponged with payload',     TestPingPong);
  Test('byte-by-byte ingest still assembles',  TestByteByByte);
end;

procedure TProtoFraming.SetupTests;
begin
  Test('three-fragment message assembles',     TestFragmentedAssembly);
  Test('ping interleaved mid-message is fine', TestControlInterleave);
  Test('CONT without a message -> 1002',       TestContWithoutStart);
  Test('new opcode mid-message -> 1002',       TestNewOpcodeMidMessage);
  Test('RSV2 -> 1002',                         TestRsv2Fatal);
  Test('RSV1 without deflate -> 1002',         TestRsv1WithoutDeflate);
  Test('unmasked client frame -> 1002',        TestUnmaskedToServer);
  Test('masked server frame fails the client', TestMaskedToClient);
end;

procedure TProtoUtf8.SetupTests;
begin
  Test('bad byte in non-final fragment fails NOW -> 1007',
                                               TestFailFastMidMessage);
  Test('truncated code point at FIN -> 1007',  TestTruncatedAtFin);
  Test('code point split across fragments ok', TestSplitCodePointAcrossFragments);
end;

procedure TProtoClose.SetupTests;
begin
  Test('valid UTF-8 close prefix and rejected invalid input', TestOutboundReason);
  Test('automatic Pong until peer Close', TestPingAfterLocalClose);
  Test('clean close handshake completes',      TestCleanClose);
  Test('a final message and peer Close survive every cut', TestPeerCloseAtEveryCut);
  Test('close-code wire matrix',               TestCloseCodeMatrix);
  Test('one-byte close payload -> 1002',       TestOneByteClosePayload);
  Test('bad UTF-8 close reason -> 1007',       TestBadUtf8CloseReason);
  Test('data after close is discarded',        TestDataAfterCloseIgnored);
  Test('SendClose puts only legal codes on the wire', TestSendCloseWireCodes);
  Test('2^32+1 header fails 1009 before any payload', TestOversizeHeaderBeyond32Bits);
  Test('message over cap -> 1009',             TestOversizeMessage);
  Test('negative cap rejects, never unbounds', TestNegativeCapRejects);
end;

{ ───────── payload delivery paths ───────── }

function Pattern(ALen: Integer; ASeed: Byte): TBytes;
var
  I: Integer;
begin
  SetLength(Result, ALen);
  for I := 0 to ALen - 1 do Result[I] := Byte(I * 31 + ASeed);
end;

// Ingest AFrame whole and count what is off: not exactly one message,
// wrong bytes, or a pointer outside the ingested buffer (i.e. handed over
// from a protocol copy rather than in place).
function InPlaceFailures(P: TWSProtocol; ASink: TSink;
  const AFrame, APayload: TBytes): Integer;
var
  Wire_: TBytes;
begin
  Result := 0;
  Wire_ := System.Copy(AFrame, 0, Length(AFrame));
  if not P.Ingest(@Wire_[0], Length(Wire_)) then Inc(Result);
  if ASink.MsgCount <> 1 then Inc(Result);
  if not SameBytes(ASink.LastMsg, APayload) then Inc(Result);
  if (ASink.LastPtr < PByte(@Wire_[0])) or
     (ASink.LastPtr >= PByte(@Wire_[0]) + Length(Wire_)) then
    Inc(Result);
end;

procedure TProtoDelivery.TestWholeFrameInPlace;
var
  S: TWSProtocol;
  SS: TSink;
  Payload: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Payload := Pattern(1000, 7);
    Expect<Integer>(InPlaceFailures(S, SS,
      BuildFrame(WS_OP_BINARY, True, False, False, True, Payload, $A1B2C3D4),
      Payload)).ToBe(0);
  finally
    S.Free; SS.Free;
  end;
end;

procedure TProtoDelivery.TestPipelinedFrames;
var
  S: TWSProtocol;
  SS: TSink;
  A, B, C, Wire_: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    A := Bytes('first');
    B := Pattern(70000, 3);   // 64-bit length encoding
    C := Bytes('third, and last');
    Wire_ := Concat(
      BuildFrame(WS_OP_TEXT, True, False, False, True, A, $11223344),
      BuildFrame(WS_OP_BINARY, True, False, False, True, B, $55667788),
      BuildFrame(WS_OP_TEXT, True, False, False, True, C, $99AABBCC));
    Expect<Boolean>(S.Ingest(@Wire_[0], Length(Wire_))).ToBe(True);
    Expect<Integer>(Length(SS.History)).ToBe(3);
    Expect<Boolean>(SameBytes(SS.History[0], A)).ToBe(True);
    Expect<Boolean>(SameBytes(SS.History[1], B)).ToBe(True);
    Expect<Boolean>(SameBytes(SS.History[2], C)).ToBe(True);
  finally
    S.Free; SS.Free;
  end;
end;

// Cut AFrame into two reads at every offset, header included, feeding a
// fresh server each time; count the cuts where the delivered message is
// not exactly APayload (with the right text flag).
function SplitSweepFailures(const AFrame, APayload: TBytes;
  AText: Boolean): Integer;
var
  S: TWSProtocol;
  SS: TSink;
  Part1, Part2: TBytes;
  Cut: Integer;
begin
  Result := 0;
  for Cut := 1 to Length(AFrame) - 1 do
  begin
    SS := TSink.Create;
    S := NewServer(SS);
    try
      Part1 := System.Copy(AFrame, 0, Cut);
      Part2 := System.Copy(AFrame, Cut, Length(AFrame) - Cut);
      if not S.Ingest(@Part1[0], Length(Part1)) then Inc(Result);
      if not S.Ingest(@Part2[0], Length(Part2)) then Inc(Result);
      if (SS.MsgCount <> 1) or (SS.LastText <> AText) or
         (not SameBytes(SS.LastMsg, APayload)) then
        Inc(Result);
    finally
      S.Free; SS.Free;
    end;
  end;
end;

procedure TProtoDelivery.TestSplitAtEveryCut;
var
  Payload: TBytes;
begin
  Payload := Pattern(300, 11);
  Expect<Integer>(SplitSweepFailures(
    BuildFrame(WS_OP_BINARY, True, False, False, True, Payload, $0F1E2D3C),
    Payload, False)).ToBe(0);
end;

// Multibyte code points, so every cut also splits UTF-8 validation at a
// different byte.
procedure TProtoDelivery.TestSplitTextAtEveryCut;
var
  Payload: TBytes;
begin
  Payload := Bytes('Größe · 大きさ · размер · ' + 'ε' + ' 🎈 done');
  Expect<Integer>(SplitSweepFailures(
    BuildFrame(WS_OP_TEXT, True, False, False, True, Payload, $C0FFEE11),
    Payload, True)).ToBe(0);
end;

procedure TProtoDelivery.TestBadUtf8WholeFrame;
var
  S: TWSProtocol;
  SS: TSink;
  Bad: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Bad := Bytes('ok so far ');
    SetLength(Bad, Length(Bad) + 2);
    Bad[High(Bad) - 1] := $E2; Bad[High(Bad)] := $28; // broken sequence
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_TEXT, True, False, False, True, Bad, $01020304)
    ])).ToBe(False);
    Expect<Integer>(SS.MsgCount).ToBe(0);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1007);
  finally
    S.Free; SS.Free;
  end;
end;

// A fragmented message never takes the in-place path: each fragment is
// complete in the buffer, but the message is not.
procedure TProtoDelivery.TestFragmentsAssembled;
var
  S: TWSProtocol;
  SS: TSink;
  P1, P2, Whole, Wire_: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    P1 := Pattern(500, 1);
    P2 := Pattern(700, 2);
    Whole := Concat(P1, P2);
    Wire_ := Concat(
      BuildFrame(WS_OP_BINARY, False, False, False, True, P1, $0A0B0C0D),
      BuildFrame(WS_OP_CONT, True, False, False, True, P2, $1A2B3C4D));
    Expect<Boolean>(S.Ingest(@Wire_[0], Length(Wire_))).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastMsg, Whole)).ToBe(True);
  finally
    S.Free; SS.Free;
  end;
end;

// Client role: server frames are unmasked, and a whole one is handed over
// from the ingested buffer just the same.
procedure TProtoDelivery.TestClientWholeFrameInPlace;
var
  C: TWSProtocol;
  CS: TSink;
  Payload: TBytes;
begin
  CS := TSink.Create;
  C := Hook(TWSProtocol.Create(wsrClient, NoDeflate), CS);
  try
    Payload := Pattern(2000, 4);
    Expect<Integer>(InPlaceFailures(C, CS,
      BuildFrame(WS_OP_BINARY, True, False, False, False, Payload, 0),
      Payload)).ToBe(0);
  finally
    C.Free; CS.Free;
  end;
end;

// An empty non-final fragment assembles nothing, so its final
// continuation is the whole message and may be delivered in place.
procedure TProtoDelivery.TestEmptyFirstFragment;
var
  S: TWSProtocol;
  SS: TSink;
  Tail, Wire_: TBytes;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  try
    Tail := Bytes('all of it is in the continuation');
    Wire_ := Concat(
      BuildFrame(WS_OP_TEXT, False, False, False, True, nil, $01020304),
      BuildFrame(WS_OP_CONT, True, False, False, True, Tail, $05060708));
    Expect<Boolean>(S.Ingest(@Wire_[0], Length(Wire_))).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SS.LastText).ToBe(True);
    Expect<Boolean>(SameBytes(SS.LastMsg, Tail)).ToBe(True);
  finally
    S.Free; SS.Free;
  end;
end;

// Autobahn 3.2 in the client role: a valid message, an RSV2 frame and a
// ping in one read. A reply made from inside OnMessage is queued ahead of
// the 1002 close the violation provokes, and nothing follows the close.
// This pins the ordering TWSClient.OnMessage relies on (duetto#72); the
// client-level regression check is wsinterop's client-delivery section.
procedure TProtoDelivery.TestReplyBeforeFailClose;
var
  C: TWSProtocol;
  RS: TReplySink;
  Hello, Wire_, Out_: TBytes;
  H: TWSFrameHeader;
  N, Off: NativeInt;
begin
  RS := TReplySink.Create;
  C := TWSProtocol.Create(wsrClient, NoDeflate);
  RS.Proto := C;
  C.OnMessage := RS.OnMsg;
  try
    Hello := Bytes('Hello, world!');
    Wire_ := Concat(
      BuildFrame(WS_OP_TEXT, True, False, False, False, Hello, 0),
      BuildFrame(WS_OP_TEXT, True, False, True, False, Hello, 0),
      BuildFrame(WS_OP_PING, True, False, False, False, Hello, 0));
    Expect<Boolean>(C.Ingest(@Wire_[0], Length(Wire_))).ToBe(False);
    N := C.OutPending;
    SetLength(Out_, N);
    Move(C.OutPtr^, Out_[0], N);

    // First on the wire: the echo, masked, byte for byte.
    Expect<Boolean>(ParseFrameHeader(@Out_[0], N, H) = wprOK).ToBe(True);
    Expect<Integer>(Integer(H.Opcode)).ToBe(WS_OP_TEXT);
    Expect<Boolean>(H.Masked).ToBe(True);
    Expect<Integer>(Integer(H.PayloadLen)).ToBe(Length(Hello));
    ApplyMask(@Out_[H.HeaderLen], H.PayloadLen, H.MaskKey, 0);
    Expect<Boolean>(CompareMem(@Out_[H.HeaderLen], @Hello[0],
      Length(Hello))).ToBe(True);

    // Then the close, and it ends the queue: no pong for the ping.
    Off := H.HeaderLen + NativeInt(H.PayloadLen);
    Expect<Boolean>(ParseFrameHeader(@Out_[Off], N - Off, H) = wprOK).ToBe(True);
    Expect<Integer>(Integer(H.Opcode)).ToBe(WS_OP_CLOSE);
    Expect<Integer>(Integer(Off + H.HeaderLen + NativeInt(H.PayloadLen)))
      .ToBe(Integer(N));
    Expect<Integer>(Integer(WireCloseCode(C))).ToBe(1002);
  finally
    C.Free; RS.Free;
  end;
end;

procedure TFaultReplySink.OnMsg(AText: Boolean; P: PByte; ALen: NativeInt);
var
  S: RawByteString;
begin
  Inc(Delivered);
  SetLength(S, ALen);
  if ALen > 0 then Move(P^, S[1], ALen);
  if S = 'fault' then
    raise Exception.Create('pipelined fault');
  if S = 'after-fault' then
    Inc(AfterFaultSeen);
  if AText then
    Proto.SendText(P, ALen)
  else
    Proto.SendBinary(P, ALen);
end;

// Three masked frames supplied in a single Ingest call: frame 1 echoes,
// frame 2 raises from OnMessage, frame 3 must never be dispatched (#102).
procedure TProtoDelivery.TestPipelinedFaultUnwindsIngest;
var
  S: TWSProtocol;
  FS: TFaultReplySink;
  Before, FaultMsg, AfterMsg, Wire_, Out_: TBytes;
  H: TWSFrameHeader;
  N, Off: NativeInt;
  Raised: Boolean;
begin
  FS := TFaultReplySink.Create;
  S := TWSProtocol.Create(wsrServer, NoDeflate);
  FS.Proto := S;
  S.OnMessage := FS.OnMsg;
  try
    Before := Bytes('before-fault');
    FaultMsg := Bytes('fault');
    AfterMsg := Bytes('after-fault');
    Wire_ := Concat(
      BuildFrame(WS_OP_TEXT, True, False, False, True, Before, $01020304),
      BuildFrame(WS_OP_TEXT, True, False, False, True, FaultMsg, $05060708),
      BuildFrame(WS_OP_TEXT, True, False, False, True, AfterMsg, $090A0B0C));
    Raised := False;
    try
      S.Ingest(@Wire_[0], Length(Wire_));
    except
      on E: Exception do
      begin
        Raised := True;
        S.SendClose(1011, '');
      end;
    end;
    Expect<Boolean>(Raised).ToBe(True);
    Expect<Integer>(FS.Delivered).ToBe(2);
    Expect<Integer>(FS.AfterFaultSeen).ToBe(0);

    N := S.OutPending;
    SetLength(Out_, N);
    if N > 0 then Move(S.OutPtr^, Out_[0], N);
    Expect<Boolean>(ParseFrameHeader(@Out_[0], N, H) = wprOK).ToBe(True);
    Expect<Integer>(Integer(H.Opcode)).ToBe(WS_OP_TEXT);
    Expect<Integer>(Integer(H.PayloadLen)).ToBe(Length(Before));
    Expect<Boolean>(CompareMem(@Out_[H.HeaderLen], @Before[0], Length(Before))).ToBe(True);

    Off := H.HeaderLen + NativeInt(H.PayloadLen);
    Expect<Boolean>(ParseFrameHeader(@Out_[Off], N - Off, H) = wprOK).ToBe(True);
    Expect<Integer>(Integer(H.Opcode)).ToBe(WS_OP_CLOSE);
    Expect<Integer>(Integer(Off + H.HeaderLen + NativeInt(H.PayloadLen))).ToBe(Integer(N));
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1011);
  finally
    S.Free; FS.Free;
  end;
end;

procedure TProtoDelivery.SetupTests;
begin
  Test('whole frame delivered from the ingested buffer', TestWholeFrameInPlace);
  Test('pipelined frames in one read, in order',   TestPipelinedFrames);
  Test('binary frame split at every cut',          TestSplitAtEveryCut);
  Test('multibyte text frame split at every cut',  TestSplitTextAtEveryCut);
  Test('bad UTF-8 in a whole frame closes 1007',   TestBadUtf8WholeFrame);
  Test('fragmented message is assembled',          TestFragmentsAssembled);
  Test('client role: whole frame delivered in place', TestClientWholeFrameInPlace);
  Test('empty first fragment, final continuation',  TestEmptyFirstFragment);
  Test('client role: reply from OnMessage precedes the fail close',
                                                   TestReplyBeforeFailClose);
  Test('pipelined handler fault unwinds Ingest before frame 3',
                                                   TestPipelinedFaultUnwindsIngest);
end;

procedure TProtoDeflate.SetupTests;
begin
  Test('BFINAL, byte splits and context takeover', TestFinalBlock);
  Test('BFINAL between fragments, cap and truncation', TestFinalBlockBoundaries);
  Test('negotiated round trip both ways',      TestNegotiatedRoundTrip);
  Test('RSV1 + mask verified on the wire',     TestCompressedBitOnWire);
  Test('512 KB compressible shrinks and echoes', TestLargeCompressible);
  Test('byte-by-byte compressed ingest',       TestByteByByteCompressed);
  Test('inflated size exactly at cap ok, +1 -> 1009', TestCompressedExactCap);
  Test('compressed CONT frame longer than the cap still inflates', TestCompressedContinuationOverCapWire);
  Test('idle trim keeps borrowed and incomplete inflate output intact', TestTrimCompressed);
  Test('lazy codecs honor RSV1, masking, gather exclusion and the message cap', TestLazyDirections);
end;

// AIncompressible: xorshift bytes, which deflate cannot shrink, so the
// compressed frame on the wire is longer than the message it carries.
function CapPayload(ALen: Integer; AIncompressible: Boolean): TBytes;
var
  I: Integer;
  X: UInt32;
begin
  SetLength(Result, ALen);
  X := $9E3779B9;
  for I := 0 to ALen - 1 do
    if AIncompressible then
    begin
      X := X xor (X shl 13);
      X := X xor (X shr 17);
      X := X xor (X shl 5);
      Result[I] := Byte(X);
    end
    else
      Result[I] := Byte(Ord('A') + (I mod 7));
end;

procedure TTrimSink.OnMsg(AText: Boolean; P: PByte; ALen: NativeInt);
begin
  Inc(Calls);
  Proto.TrimBuffers;
  Intact := Proto.HasOversizeBuffers and (not AText) and
    (ALen = Length(Payload)) and CompareMem(P, @Payload[0], ALen);
end;

procedure TTrimSink.OnFrag(AText, AFirst, AFinal: Boolean; P: PByte; ALen: NativeInt);
begin
  OnMsg(AText, P, ALen);
  Intact := Intact and AFirst and AFinal;
end;

procedure TProtoDeflate.TestTrimCompressed;
const
  Size = 600 * 1024;
var
  C, S: TWSProtocol;
  Sink: TTrimSink;
  Buf: TBytes;
  Fragments: Boolean;
  N: NativeInt;
begin
  for Fragments := False to True do
  begin
    NegotiatedPair(C, S, Size, True);
    Sink := TTrimSink.Create;
    Sink.Proto := S;
    Sink.Payload := CapPayload(Size, False);
    try
      if Fragments then S.OnFragment := Sink.OnFrag else S.OnMessage := Sink.OnMsg;
      C.SendBinary(@Sink.Payload[0], Size);
      N := C.OutPending;
      SetLength(Buf, N);
      Move(C.OutPtr^, Buf[0], N);
      C.OutConsume(N);
      // Only the two codecs are large. The compressed wire is tiny.
      Expect<Boolean>((N < 8192) and C.HasOversizeBuffers).ToBe(True);
      C.TrimBuffers;
      Expect<Boolean>(C.HasOversizeBuffers).ToBe(False);
      Expect<Boolean>(S.Ingest(@Buf[0], N - 1)).ToBe(True);
      S.TrimBuffers;
      Expect<Boolean>(S.HasOversizeBuffers).ToBe(True);
      Expect<Boolean>(S.Ingest(@Buf[N - 1], 1)).ToBe(True);
      Expect<Boolean>(Sink.Intact and (Sink.Calls = 1)).ToBe(True);
      S.TrimBuffers;
      Expect<Boolean>(S.HasOversizeBuffers).ToBe(False);
      // A takeover reference after both peers trim still resolves.
      C.SendBinary(@Sink.Payload[0], Size);
      Wire(C, S);
      Expect<Boolean>(Sink.Intact and (Sink.Calls = 2)).ToBe(True);
    finally
      C.Free;
      S.Free;
      Sink.Free;
    end;
  end;
end;

procedure TProtoDeflate.TestLazyDirections;
var
  C, S: TWSProtocol;
  CS, SS: TSink;
  Hdr: TWSFrameHeaderBuf;
  Msg: TBytes;
begin
  // Eager mode remains the default: both directions allocate on Create.
  NegotiatedPair(C, S, 256);
  try
    Expect<Boolean>(C.HasDeflater and C.HasInflater).ToBe(True);
    Expect<Boolean>(S.HasDeflater and S.HasInflater).ToBe(True);
  finally
    C.Free;
    S.Free;
  end;

  NegotiatedPair(C, S, 256, True);
  CS := TSink.Create;
  SS := TSink.Create;
  try
    Hook(C, CS);
    Hook(S, SS);
    // Lazy mode starts with neither codec allocated on either peer.
    Expect<Boolean>(C.HasDeflater or C.HasInflater).ToBe(False);
    Expect<Boolean>(S.HasDeflater or S.HasInflater).ToBe(False);
    Expect<Integer>(S.DirectHeader(False, 2048, Hdr)).ToBe(0);
    Msg := CapPayload(2048, False);
    // Server send allocates only the server deflater.
    S.SendBinary(@Msg[0], Length(Msg));
    Expect<Boolean>(S.HasDeflater).ToBe(True);
    Expect<Boolean>(S.HasInflater).ToBe(False);
    Expect<Boolean>(C.HasDeflater or C.HasInflater).ToBe(False);
    Expect<Boolean>((S.OutPtr^ and $40) <> 0).ToBe(True);
    // Client receive allocates only the client inflater.
    Wire(S, C);
    Expect<Boolean>(C.HasInflater).ToBe(True);
    Expect<Boolean>(C.HasDeflater).ToBe(False);
    Expect<Boolean>(S.HasInflater).ToBe(False);
    Expect<Boolean>(SameBytes(CS.LastMsg, Msg)).ToBe(True);
    // Client send allocates only the client deflater.
    C.SendBinary(@Msg[0], 256);
    Expect<Boolean>(C.HasDeflater).ToBe(True);
    Expect<Boolean>(S.HasInflater).ToBe(False);
    Expect<Boolean>(((C.OutPtr^ and $40) <> 0) and
      ((C.OutPtr[1] and $80) <> 0)).ToBe(True);
    // Server receive allocates the server inflater.
    Wire(C, S);
    Expect<Boolean>(S.HasInflater).ToBe(True);
    Expect<Boolean>((Length(SS.LastMsg) = 256) and
      CompareMem(@SS.LastMsg[0], @Msg[0], 256)).ToBe(True);
    C.SendBinary(@Msg[0], 257);
    Wire(C, S);
    Expect<Boolean>(S.Failed and (SS.MsgCount = 1)).ToBe(True);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1009);
  finally
    CS.Free;
    SS.Free;
    C.Free;
    S.Free;
  end;
end;

procedure TProtoDeflate.TestCompressedExactCap;
const
  // 64 KiB lands on a doubling step of the inflater's buffer, 50000 on
  // its clamp.
  Caps: array[0..1] of NativeInt = (64 * 1024, 50000);
var
  C, S: TWSProtocol;
  SS: TSink;
  Msg: TBytes;
  I: Integer;
  Incompressible: Boolean;
  WireLen: NativeInt;
begin
  // The cap means "at most" on both paths: an uncompressed message of
  // exactly the cap is accepted, so a compressed one must be too —
  // including one whose compressed frame is longer than the cap — and
  // one inflated byte more fails 1009 just like the plain path.
  for Incompressible := False to True do
    for I := 0 to High(Caps) do
    begin
      Msg := CapPayload(Caps[I], Incompressible);
      NegotiatedPair(C, S, Caps[I]);
      SS := TSink.Create;
      Hook(S, SS);
      try
        C.SendBinary(@Msg[0], Length(Msg));
        WireLen := C.OutPending;
        if Incompressible then
          Expect<Boolean>(WireLen > Caps[I]).ToBe(True);
        Wire(C, S);
        Expect<Boolean>(S.Failed).ToBe(False);
        Expect<Integer>(SS.MsgCount).ToBe(1);
        Expect<Boolean>(SameBytes(SS.LastMsg, Msg)).ToBe(True);
      finally
        C.Free; S.Free; SS.Free;
      end;

      Msg := CapPayload(Caps[I] + 1, Incompressible);
      NegotiatedPair(C, S, Caps[I]);
      SS := TSink.Create;
      Hook(S, SS);
      try
        C.SendBinary(@Msg[0], Length(Msg));
        Wire(C, S);
        Expect<Boolean>(S.Failed).ToBe(True);
        Expect<Integer>(SS.MsgCount).ToBe(0);
        Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1009);
      finally
        C.Free; S.Free; SS.Free;
      end;
    end;
end;

procedure TProtoDeflate.TestCompressedContinuationOverCapWire;
const
  Cap = 64 * 1024;
var
  C, S: TWSProtocol;
  SS: TSink;
  D: TWSDeflater;
  Msg, Z, Head, Tail: TBytes;
begin
  // RSV1 sits on the first frame only, so the compressed-message
  // exemption from the per-frame wire cap must follow the message into
  // its continuations: a CONT frame longer than the cap still inflates
  // to at most the cap.
  Msg := CapPayload(Cap, True);
  D := TWSDeflater.Create(15, False);
  try
    Expect<Boolean>(D.CompressMessage(@Msg[0], Length(Msg), Z)).ToBe(True);
  finally
    D.Free;
  end;
  Head := System.Copy(Z, 0, 1);
  Tail := System.Copy(Z, 1, Length(Z) - 1);
  Expect<Boolean>(Length(Tail) > Cap).ToBe(True);

  NegotiatedPair(C, S, Cap);
  SS := TSink.Create;
  Hook(S, SS);
  try
    Expect<Boolean>(IngestAll(S, [
      BuildFrame(WS_OP_BINARY, False, True, False, True, Head, $01020304),
      BuildFrame(WS_OP_CONT,   True,  False, False, True, Tail, $05060708)
    ])).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastMsg, Msg)).ToBe(True);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

{ ───────── direct (gather-write) send ───────── }

function QueuedBytes(P: TWSProtocol): TBytes;
begin
  SetLength(Result, P.OutPending);
  if Length(Result) > 0 then Move(P.OutPtr^, Result[0], Length(Result));
end;

procedure TProtoDirect.TestHeaderOnlyWhenEligible;
var
  S, C, SD, CD: TWSProtocol;
  SS: TSink;
  Hdr: TWSFrameHeaderBuf;
begin
  SS := TSink.Create;
  S := NewServer(SS);
  C := TWSProtocol.Create(wsrClient, NoDeflate);
  NegotiatedPair(CD, SD);
  try
    // Server, nothing queued, no deflate: eligible.
    Expect<Integer>(S.DirectHeader(False, 100, Hdr)).ToBe(2);
    Expect<Integer>(S.DirectHeader(True, 70000, Hdr)).ToBe(10);
    // Client frames are masked into our own copy: never direct.
    Expect<Integer>(C.DirectHeader(False, 100, Hdr)).ToBe(0);
    // Deflate rewrites the payload: never direct.
    Expect<Integer>(SD.DirectHeader(False, 100, Hdr)).ToBe(0);
    // Something already queued: a direct write would overtake it.
    S.SendPing(nil, 0);
    Expect<Integer>(S.DirectHeader(False, 100, Hdr)).ToBe(0);
    S.OutConsume(S.OutPending);
    Expect<Integer>(S.DirectHeader(False, 100, Hdr)).ToBe(2);
    // Close sent: data must be dropped, as SendBinary would.
    S.SendClose(1000, '');
    S.OutConsume(S.OutPending);
    Expect<Integer>(S.DirectHeader(False, 100, Hdr)).ToBe(0);
  finally
    S.Free; C.Free; SD.Free; CD.Free; SS.Free;
  end;
end;

// Header + payload sent directly must be byte-identical to the frame
// SendBinary / SendText would have queued.
procedure TProtoDirect.TestHeaderMatchesQueuedFrame;
var
  S: TWSProtocol;
  SS: TSink;
  Hdr: TWSFrameHeaderBuf;
  Payload, Queued, Direct: TBytes;
  HLen, I, Bad: Integer;
  Sizes: array[0..4] of Integer = (0, 125, 126, 65535, 65536);
begin
  Bad := 0;
  SS := TSink.Create;
  S := NewServer(SS);
  try
    for I := 0 to High(Sizes) do
    begin
      Payload := Pattern(Sizes[I], 9);
      S.SendBinary(PByte(Payload), Length(Payload));
      Queued := QueuedBytes(S);
      S.OutConsume(S.OutPending);
      HLen := S.DirectHeader(False, Length(Payload), Hdr);
      SetLength(Direct, HLen);
      Move(Hdr[0], Direct[0], HLen);
      Direct := Concat(Direct, Payload);
      if not SameBytes(Direct, Queued) then Inc(Bad);
    end;
    S.SendText('text opcode');
    Queued := QueuedBytes(S);
    S.OutConsume(S.OutPending);
    HLen := S.DirectHeader(True, 11, Hdr);
    if (HLen <> 2) or (Hdr[0] <> Queued[0]) or (Hdr[1] <> Queued[1]) then
      Inc(Bad);
  finally
    S.Free; SS.Free;
  end;
  Expect<Integer>(Bad).ToBe(0);
end;

// For every possible "bytes taken" 0..HLen+Len, the out queue must hold
// exactly the untaken tail of header + payload.
procedure TProtoDirect.TestRemainderForEveryTakenCount;
var
  S: TWSProtocol;
  SS: TSink;
  Hdr: TWSFrameHeaderBuf;
  Payload, Whole, Tail: TBytes;
  HLen, Taken, Bad: Integer;
begin
  Bad := 0;
  Payload := Pattern(300, 5);
  SS := TSink.Create;
  S := NewServer(SS);
  try
    HLen := S.DirectHeader(False, Length(Payload), Hdr);
    SetLength(Whole, HLen);
    Move(Hdr[0], Whole[0], HLen);
    Whole := Concat(Whole, Payload);
    for Taken := 0 to Length(Whole) do
    begin
      S.DirectSent(Hdr, HLen, PByte(Payload), Length(Payload), Taken);
      Tail := System.Copy(Whole, Taken, Length(Whole) - Taken);
      if not SameBytes(QueuedBytes(S), Tail) then Inc(Bad);
      S.OutConsume(S.OutPending);
    end;
  finally
    S.Free; SS.Free;
  end;
  Expect<Integer>(Bad).ToBe(0);
end;

procedure TProtoDirect.SetupTests;
begin
  Test('header only for server, no deflate, empty queue, open',
                                                   TestHeaderOnlyWhenEligible);
  Test('header + payload = the frame SendBinary queues',
                                                   TestHeaderMatchesQueuedFrame);
  Test('untaken tail queued for every taken count', TestRemainderForEveryTakenCount);
end;

procedure TFragSink.OnFrag(AText, AFirst, AFinal: Boolean; P: PByte;
  ALen: NativeInt);
var
  S: RawByteString;
begin
  LastText := AText;
  SetLength(FirstFlags, Calls + 1);
  SetLength(FinalFlags, Calls + 1);
  FirstFlags[Calls] := AFirst;
  FinalFlags[Calls] := AFinal;
  Inc(Calls);
  if ALen > 0 then
  begin
    SetLength(S, ALen);
    Move(P^, S[1], ALen);
    Collected := Collected + S;
  end;
end;

procedure TProtoStreaming.TestFragmentedSendWithPingInterleave;
var
  C, S: TWSProtocol;
  SS: TSink;
  P1, P2, PingB: TBytes;
begin
  SS := TSink.Create;
  C := TWSProtocol.Create(wsrClient, NoDeflate);
  S := NewServer(SS);
  try
    P1 := Bytes('hello ');
    P2 := Bytes('world');
    PingB := Bytes('hb');
    Expect<Boolean>(C.BeginMessage(True)).ToBe(True);
    // Double BeginMessage rejected.
    Expect<Boolean>(C.BeginMessage(True)).ToBe(False);
    Expect<Boolean>(C.SendFragment(@P1[0], Length(P1), False)).ToBe(True);
    // Control frame interleaved mid-message (§5.4).
    C.SendPing(@PingB[0], Length(PingB));
    Expect<Boolean>(C.EndMessage(@P2[0], Length(P2))).ToBe(True);
    Wire(C, S);
    Expect<Boolean>(S.Failed).ToBe(False);
    Expect<Integer>(SS.Pings).ToBe(1);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SS.LastText).ToBe(True);
    Expect<Boolean>(SameBytes(SS.LastMsg, Bytes('hello world'))).ToBe(True);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

procedure TProtoStreaming.TestOnFragmentStreamingReceive;
var
  S: TWSProtocol;
  FS: TFragSink;
  Wire_: TBytes;
  Euro1, Euro2: TBytes;
begin
  FS := TFragSink.Create;
  S := TWSProtocol.Create(wsrServer, NoDeflate);
  S.OnFragment := FS.OnFrag;
  try
    // Split UTF-8 euro sign ($E2 $82 $AC) across two masked fragments.
    SetLength(Euro1, 2); Euro1[0] := $E2; Euro1[1] := $82;
    SetLength(Euro2, 1); Euro2[0] := $AC;
    Wire_ := Concat(
      BuildFrame(WS_OP_TEXT, False, False, False, True, Euro1, $11223344),
      BuildFrame(WS_OP_CONT, True, False, False, True, Euro2, $55667788));
    Expect<Boolean>(S.Ingest(@Wire_[0], Length(Wire_))).ToBe(True);
    Expect<Boolean>(S.Failed).ToBe(False);
    Expect<Boolean>(FS.LastText).ToBe(True);
    Expect<Boolean>(FS.Calls >= 2).ToBe(True);
    Expect<Boolean>(FS.FirstFlags[0]).ToBe(True);
    Expect<Boolean>(FS.FinalFlags[FS.Calls - 1]).ToBe(True);
    Expect<Integer>(Length(FS.Collected)).ToBe(3);
    Expect<Integer>(Ord(FS.Collected[1])).ToBe($E2);
    Expect<Integer>(Ord(FS.Collected[2])).ToBe($82);
    Expect<Integer>(Ord(FS.Collected[3])).ToBe($AC);
  finally
    S.Free; FS.Free;
  end;
end;

procedure TProtoStreaming.TestOnFragmentOversizeRejected;
var
  S: TWSProtocol;
  FS: TFragSink;
  P1, P2, Wire_: TBytes;
begin
  FS := TFragSink.Create;
  S := TWSProtocol.Create(wsrServer, NoDeflate, 10);
  S.OnFragment := FS.OnFrag;
  try
    P1 := Bytes('123456');
    P2 := Bytes('78901'); // total 11 > cap 10
    Wire_ := Concat(
      BuildFrame(WS_OP_BINARY, False, False, False, True, P1, $01020304),
      BuildFrame(WS_OP_CONT, True, False, False, True, P2, $05060708));
    Expect<Boolean>(S.Ingest(@Wire_[0], Length(Wire_))).ToBe(False);
    Expect<Boolean>(S.Failed).ToBe(True);
    Expect<Integer>(Integer(WireCloseCode(S))).ToBe(1009);
  finally
    S.Free; FS.Free;
  end;
end;

procedure TProtoStreaming.TestNoSilentSendDrops;
var
  C, S: TWSProtocol;
  CS, SS: TSink;
  P1, P2, MaxCtrl, Oversize: TBytes;
  RaisedText, RaisedBin, RaisedPing, RaisedPong: Boolean;
begin
  CS := TSink.Create;
  SS := TSink.Create;
  C := Hook(TWSProtocol.Create(wsrClient, NoDeflate), CS);
  S := NewServer(SS);
  try
    P1 := Bytes('a');
    P2 := Bytes('b');
    SetLength(MaxCtrl, WS_MAX_CONTROL_PAYLOAD);
    FillChar(MaxCtrl[0], Length(MaxCtrl), $50);
    SetLength(Oversize, WS_MAX_CONTROL_PAYLOAD + 1);
    FillChar(Oversize[0], Length(Oversize), $58);

    Expect<Boolean>(C.BeginMessage(True)).ToBe(True);
    Expect<Boolean>(C.SendFragment(@P1[0], Length(P1), False)).ToBe(True);

    // Whole data sends while a fragmented stream is open must fail loudly,
    // not silently drop while leaving the caller believing they succeeded.
    RaisedText := False;
    try
      C.SendText('x');
    except
      on EWSProtocol do RaisedText := True;
    end;
    Expect<Boolean>(RaisedText).ToBe(True);

    RaisedBin := False;
    try
      C.SendBinary(@P1[0], Length(P1));
    except
      on EWSProtocol do RaisedBin := True;
    end;
    Expect<Boolean>(RaisedBin).ToBe(True);

    // The open fragmented stream itself remains usable after the rejected calls.
    Expect<Boolean>(C.EndMessage(@P2[0], Length(P2))).ToBe(True);
    Wire(C, S);
    Expect<Boolean>(S.Failed).ToBe(False);
    Expect<Integer>(SS.MsgCount).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastMsg, Bytes('ab'))).ToBe(True);

    // Exactly 125-byte control frames sit on RFC 6455's inclusive boundary:
    // both explicit SendPing/SendPong and the server's auto-pong must accept them.
    C.SendPing(@MaxCtrl[0], Length(MaxCtrl));
    Pump(C, S);
    Expect<Boolean>(S.Failed).ToBe(False);
    Expect<Boolean>(C.Failed).ToBe(False);
    Expect<Integer>(SS.Pings).ToBe(1);
    Expect<Boolean>(SameBytes(SS.LastPing, MaxCtrl)).ToBe(True);
    Expect<Integer>(CS.Pongs).ToBe(1);
    C.SendPong(@MaxCtrl[0], Length(MaxCtrl));
    Pump(C, S);
    Expect<Boolean>(S.Failed).ToBe(False);
    Expect<Integer>(SS.Pongs).ToBe(1);

    // Control frames over RFC 6455's 125-byte cap must fail loudly too.
    RaisedPing := False;
    try
      C.SendPing(@Oversize[0], Length(Oversize));
    except
      on EWSProtocol do RaisedPing := True;
    end;
    Expect<Boolean>(RaisedPing).ToBe(True);

    RaisedPong := False;
    try
      C.SendPong(@Oversize[0], Length(Oversize));
    except
      on EWSProtocol do RaisedPong := True;
    end;
    Expect<Boolean>(RaisedPong).ToBe(True);

    // Negative lengths must also raise EWSProtocol rather than wrapping to UInt64.
    RaisedText := False;
    try
      C.SendText(nil, -1);
    except
      on EWSProtocol do RaisedText := True;
    end;
    Expect<Boolean>(RaisedText).ToBe(True);

    RaisedBin := False;
    try
      C.SendBinary(@P1[0], -1);
    except
      on EWSProtocol do RaisedBin := True;
    end;
    Expect<Boolean>(RaisedBin).ToBe(True);

    RaisedPing := False;
    try
      C.SendPing(nil, -1);
    except
      on EWSProtocol do RaisedPing := True;
    end;
    Expect<Boolean>(RaisedPing).ToBe(True);

    RaisedPong := False;
    try
      C.SendPong(nil, -1);
    except
      on EWSProtocol do RaisedPong := True;
    end;
    Expect<Boolean>(RaisedPong).ToBe(True);
  finally
    C.Free; S.Free; CS.Free; SS.Free;
  end;
end;

procedure IngestChunked(S: TWSProtocol; const AWire: TBytes;
  AChunkSize: NativeInt);
var
  Off, Take: NativeInt;
begin
  Off := 0;
  while Off < Length(AWire) do
  begin
    Take := Length(AWire) - Off;
    if Take > AChunkSize then Take := AChunkSize;
    Expect<Boolean>(S.Ingest(@AWire[Off], Take)).ToBe(True);
    Inc(Off, Take);
  end;
end;

procedure TProtoStreaming.TestBufferShrinkHysteresis;
const
  BigSize = 600 * 1024;
  ChunkSize = 256 * 1024;
var
  C, S: TWSProtocol;
  SS: TSink;
  Big, Small, WireBig, WireSmall: TBytes;
  I: NativeInt;
begin
  SS := TSink.Create;
  C := TWSProtocol.Create(wsrClient, NoDeflate);
  S := NewServer(SS);
  try
    Big := Pattern(BigSize, 11);
    Small := Bytes('small');

    // Sustained >512 KiB traffic must keep FOut, FMsg, and FCarry warm
    // instead of freeing and reallocating on every message.
    for I := 1 to 3 do
    begin
      C.SendBinary(@Big[0], Length(Big));
      WireBig := QueuedBytes(C);
      C.OutConsume(C.OutPending);
      Expect<Boolean>(C.OutCapacity > 512 * 1024).ToBe(True);

      // Feed in 256 KiB chunks so S assembles into FMsg.
      IngestChunked(S, WireBig, ChunkSize);
      Expect<Boolean>(S.MsgCapacity > 512 * 1024).ToBe(True);
    end;
    Expect<Integer>(SS.MsgCount).ToBe(3);

    // Split a 2-byte header prefix then feed a >512 KiB remainder so FCarry
    // grows past the floor and stays warm immediately after the large frame.
    C.SendBinary(@Big[0], Length(Big));
    WireBig := QueuedBytes(C);
    C.OutConsume(C.OutPending);
    Expect<Boolean>(S.Ingest(@WireBig[0], 2)).ToBe(True);
    Expect<Boolean>(S.Ingest(@WireBig[2], Length(WireBig) - 2)).ToBe(True);
    Expect<Boolean>(S.CarryCapacity > 512 * 1024).ToBe(True);

    // After 7 small cycles (still within the 8-cycle hysteresis window),
    // all three spike buffers must remain warm above the 512 KiB floor.
    for I := 1 to 7 do
    begin
      C.SendBinary(@Small[0], Length(Small));
      WireSmall := QueuedBytes(C);
      C.OutConsume(C.OutPending);
      Expect<Boolean>(S.Ingest(@WireSmall[0], Length(WireSmall))).ToBe(True);
    end;
    Expect<Boolean>(C.OutCapacity > 512 * 1024).ToBe(True);
    Expect<Boolean>(S.MsgCapacity > 512 * 1024).ToBe(True);
    Expect<Boolean>(S.CarryCapacity > 512 * 1024).ToBe(True);

    // The 8th consecutive below-floor cycle must release all three buffers.
    C.SendBinary(@Small[0], Length(Small));
    WireSmall := QueuedBytes(C);
    C.OutConsume(C.OutPending);
    Expect<Boolean>(S.Ingest(@WireSmall[0], Length(WireSmall))).ToBe(True);
    Expect<Integer>(Integer(C.OutCapacity)).ToBe(0);
    Expect<Integer>(Integer(S.MsgCapacity)).ToBe(0);
    Expect<Integer>(Integer(S.CarryCapacity)).ToBe(0);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

procedure TProtoStreaming.TestTrimBuffersIdleRelease;
const
  BigSize = 600 * 1024;
  ChunkSize = 256 * 1024;
  InFlightChunk = 400 * 1024;
var
  C, S: TWSProtocol;
  SS: TSink;
  Big, Small, WireBig, WireSmall, Combined: TBytes;
begin
  SS := TSink.Create;
  C := TWSProtocol.Create(wsrClient, NoDeflate);
  S := NewServer(SS);
  try
    Big := Pattern(BigSize, 13);
    Small := Bytes('after-carry');

    // Spike FOut, FMsg, and FCarry above the 512 KiB floor, then go silent.
    C.SendBinary(@Big[0], Length(Big));
    WireBig := QueuedBytes(C);
    C.OutConsume(C.OutPending);
    IngestChunked(S, WireBig, ChunkSize);
    Expect<Boolean>(S.Ingest(@WireBig[0], 2)).ToBe(True);
    Expect<Boolean>(S.Ingest(@WireBig[2], Length(WireBig) - 2)).ToBe(True);
    Expect<Boolean>(C.HasOversizeBuffers).ToBe(True);
    Expect<Boolean>(S.HasOversizeBuffers).ToBe(True);
    Expect<Boolean>(C.OutCapacity > 512 * 1024).ToBe(True);
    Expect<Boolean>(S.MsgCapacity > 512 * 1024).ToBe(True);
    Expect<Boolean>(S.CarryCapacity > 512 * 1024).ToBe(True);

    // TrimBuffers releases idle spike buffers without needing 8 small cycles.
    C.TrimBuffers;
    S.TrimBuffers;
    Expect<Boolean>(C.HasOversizeBuffers).ToBe(False);
    Expect<Boolean>(S.HasOversizeBuffers).ToBe(False);
    Expect<Integer>(Integer(C.OutCapacity)).ToBe(0);
    Expect<Integer>(Integer(S.MsgCapacity)).ToBe(0);
    Expect<Integer>(Integer(S.CarryCapacity)).ToBe(0);

    // TrimBuffers must never drop in-flight queued FOut, mid-message FMsg
    // (exceeding 512 KiB capacity so the guard itself is exercised), or
    // stashed FCarry bytes (exceeding 512 KiB capacity with 1 byte stashed).
    C.SendBinary(@Big[0], Length(Big));
    C.TrimBuffers;
    Expect<Boolean>(C.OutPending > 512 * 1024).ToBe(True);
    WireBig := QueuedBytes(C);
    C.OutConsume(C.OutPending);

    // 400 KiB chunk pushes FMsg capacity to ~600 KiB (> 512 KiB floor) mid-frame.
    Expect<Boolean>(S.Ingest(@WireBig[0], InFlightChunk)).ToBe(True);
    Expect<Boolean>(S.MsgCapacity > 512 * 1024).ToBe(True);
    S.TrimBuffers;
    Expect<Boolean>(S.MsgCapacity > 512 * 1024).ToBe(True);
    Expect<Boolean>(S.Ingest(@WireBig[InFlightChunk], Length(WireBig) - InFlightChunk)).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(3);
    Expect<Boolean>(SameBytes(SS.LastMsg, Big)).ToBe(True);

    // Feed 2-byte prefix of WireBig, then the rest of WireBig PLUS the first
    // byte of WireSmall so FCarry > 512 KiB and FCarryLen = 1 on return.
    C.SendBinary(@Small[0], Length(Small));
    WireSmall := QueuedBytes(C);
    C.OutConsume(C.OutPending);
    SetLength(Combined, Length(WireBig) - 2 + 1);
    Move(WireBig[2], Combined[0], Length(WireBig) - 2);
    Combined[High(Combined)] := WireSmall[0];
    Expect<Boolean>(S.Ingest(@WireBig[0], 2)).ToBe(True);
    Expect<Boolean>(S.Ingest(@Combined[0], Length(Combined))).ToBe(True);
    Expect<Boolean>(S.CarryCapacity > 512 * 1024).ToBe(True);
    S.TrimBuffers;
    Expect<Boolean>(S.CarryCapacity > 512 * 1024).ToBe(True);
    Expect<Boolean>(S.Ingest(@WireSmall[1], Length(WireSmall) - 1)).ToBe(True);
    Expect<Integer>(SS.MsgCount).ToBe(5);
    Expect<Boolean>(SameBytes(SS.LastMsg, Small)).ToBe(True);
  finally
    C.Free; S.Free; SS.Free;
  end;
end;

procedure TProtoStreaming.SetupTests;
begin
  Test('fragmented send with interleaved ping', TestFragmentedSendWithPingInterleave);
  Test('OnFragment streams fragments and split UTF-8', TestOnFragmentStreamingReceive);
  Test('OnFragment still enforces cumulative MaxMessage -> 1009', TestOnFragmentOversizeRejected);
  Test('mid-fragment data sends and >125 B ping/pong fail loudly', TestNoSilentSendDrops);
  Test('buffer shrink hysteresis keeps >512 KiB streams warm and frees spikes', TestBufferShrinkHysteresis);
  Test('TrimBuffers releases idle >512 KiB spikes without harming in-flight data', TestTrimBuffersIdleRelease);
end;

begin
  NoDeflate.Reset;
  TestRunnerProgram.AddSuite(TProtoEcho.Create('Protocol: echo'));
  TestRunnerProgram.AddSuite(TProtoFraming.Create('Protocol: framing rules'));
  TestRunnerProgram.AddSuite(TProtoUtf8.Create('Protocol: UTF-8 policing'));
  TestRunnerProgram.AddSuite(TProtoClose.Create('Protocol: close handshake'));
  TestRunnerProgram.AddSuite(TProtoDelivery.Create('Protocol: payload delivery'));
  TestRunnerProgram.AddSuite(TProtoDirect.Create('Protocol: direct send'));
  TestRunnerProgram.AddSuite(TProtoStreaming.Create('Protocol: streaming fragments'));
  TestRunnerProgram.AddSuite(TProtoDeflate.Create('Protocol: permessage-deflate'));
  TestRunnerProgram.Run;
  ExitCode := TestResultToExitCode;
end.
