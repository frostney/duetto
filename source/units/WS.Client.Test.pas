program WS.Client.Test;

{$I WS.Shared.inc}

uses
  SysUtils,
  TestingPascalLibrary,
  WS.Client, WS.Client.Connect, WS.Frame, WS.Handshake, WS.Protocol;

type
  TScriptedClient = class(TWSClient)
  private
    FChunks: array of RawByteString;
    FChunkIdx: Integer;
    FChunkOff: Integer;
    FWritten: RawByteString;
    FReadBytes: Integer;
  protected
    function RawRead(P: PByte; ALen: Integer): Integer; override;
    function RawWrite(P: PByte; ALen: Integer): Integer; override;
  public
    procedure SetChunks(const AChunks: array of RawByteString);
    procedure RunUpgrade(const AKey: string);
    property Written: RawByteString read FWritten;
    property ReadBytes: Integer read FReadBytes;
  end;

  TClientUpgradeTests = class(TTestSuite)
  private
    procedure ExpectMaskedCloseReply(const AWritten: RawByteString;
      AExpectedCode: Word);
    procedure VerifyCloseSplit(const AKey: string;
      const AChunks: array of RawByteString);
  public
    procedure SetupTests; override;
    procedure TestHeaderCapAllowsPipelinedBody;
    procedure TestHeaderCapRejectsOversizeAndUnterminated;
    procedure TestPipelinedCloseEndsOpenDuringUpgrade;
    procedure TestPipelinedCloseAtEveryByteBoundary;
  end;

function MakeServerFrame(AOpcode: Byte;
  const APayload: RawByteString): RawByteString;
var
  Hdr: array[0..13] of Byte;
  HdrLen: Integer;
begin
  HdrLen := WriteFrameHeader(@Hdr[0], True, False, AOpcode, False, 0,
    UInt64(Length(APayload)));
  SetLength(Result, HdrLen + Length(APayload));
  Move(Hdr[0], Result[1], HdrLen);
  if Length(APayload) > 0 then
    Move(APayload[1], Result[HdrLen + 1], Length(APayload));
end;

function Make101OfSize(const AKey: string; ATargetHeaderSize: Integer): RawByteString;
const
  PadPrefix = 'X-Pad: ';
var
  HS: TWSServerHandshake;
  PadLen: Integer;
begin
  HS := Default(TWSServerHandshake);
  HS.Key := AKey;
  Result := ServerBuildResponse(HS);
  if ATargetHeaderSize > 0 then
  begin
    PadLen := ATargetHeaderSize - Length(Result) - Length(PadPrefix) - 2;
    Insert(PadPrefix + StringOfChar('x', PadLen) + #13#10,
      Result, Length(Result) - 1);
  end;
end;

function TScriptedClient.RawRead(P: PByte; ALen: Integer): Integer;
var
  Avail: Integer;
begin
  if FChunkIdx >= Length(FChunks) then Exit(0);
  Avail := Length(FChunks[FChunkIdx]) - FChunkOff;
  if Avail > ALen then Avail := ALen;
  if Avail > 0 then
    Move(FChunks[FChunkIdx][FChunkOff + 1], P^, Avail);
  Inc(FChunkOff, Avail);
  if FChunkOff >= Length(FChunks[FChunkIdx]) then
  begin
    Inc(FChunkIdx);
    FChunkOff := 0;
  end;
  Inc(FReadBytes, Avail);
  Result := Avail;
end;

function TScriptedClient.RawWrite(P: PByte; ALen: Integer): Integer;
var
  OldLen: Integer;
begin
  if ALen <= 0 then Exit(0);
  OldLen := Length(FWritten);
  SetLength(FWritten, OldLen + ALen);
  Move(P^, FWritten[OldLen + 1], ALen);
  Result := ALen;
end;

procedure TScriptedClient.SetChunks(const AChunks: array of RawByteString);
var
  I: Integer;
begin
  SetLength(FChunks, Length(AChunks));
  for I := 0 to High(AChunks) do FChunks[I] := AChunks[I];
  FChunkIdx := 0;
  FChunkOff := 0;
  FWritten := '';
  FReadBytes := 0;
end;

procedure TScriptedClient.RunUpgrade(const AKey: string);
begin
  FinishUpgrade(AKey, False, WS_DEFAULT_MAX_MESSAGE, WSNoDeadline, 'scripted');
end;

procedure TClientUpgradeTests.TestHeaderCapAllowsPipelinedBody;
const
  Key = 'dGhlIHNhbXBsZSBub25jZQ==';
  ReadBufSize = 8192;
  HeaderCap = 65536;
  GreetingSize = 4096;
var
  Cli: TScriptedClient;
  Hdr, Greeting, Wire: RawByteString;
  Chunks: array[0..8] of RawByteString;
  I: Integer;
  IsText: Boolean;
  Data: TBytes;
  Got: RawByteString;
begin
  Hdr := Make101OfSize(Key, HeaderCap);
  Expect<Integer>(Length(Hdr)).ToBe(HeaderCap);
  Greeting := StringOfChar('b', GreetingSize);
  Wire := Hdr + MakeServerFrame(WS_OP_BINARY, Greeting);
  // First 7 full 8192-byte reads plus 8188 bytes leave the final CRLFCRLF
  // in chunk 8, joined with the 4096-byte greeting so ReadUpgradeResponse
  // accumulates > 65536 bytes on the completing read while header <= 65536.
  for I := 0 to 6 do
    Chunks[I] := Copy(Wire, I * ReadBufSize + 1, ReadBufSize);
  Chunks[7] := Copy(Wire, 7 * ReadBufSize + 1, ReadBufSize - 4);
  Chunks[8] := Copy(Wire, HeaderCap - 3, Length(Wire) - (HeaderCap - 4));
  Expect<Integer>(Length(Chunks[8])).ToBe(4 + 4 + GreetingSize);

  Cli := TScriptedClient.Create;
  try
    Cli.SetChunks(Chunks);
    Cli.RunUpgrade(Key);
    Expect<Boolean>(Cli.ReadBytes > HeaderCap).ToBe(True);
    Expect<Boolean>(Cli.Open).ToBe(True);
    Expect<Boolean>(Cli.ReadMessage(IsText, Data, 0) = wrrMessage).ToBe(True);
    Expect<Boolean>(IsText).ToBe(False);
    SetLength(Got, Length(Data));
    if Length(Data) > 0 then Move(Data[0], Got[1], Length(Data));
    Expect<Boolean>(Got = Greeting).ToBe(True);
  finally
    Cli.Free;
  end;
end;

procedure TClientUpgradeTests.TestHeaderCapRejectsOversizeAndUnterminated;
const
  Key = 'dGhlIHNhbXBsZSBub25jZQ==';
var
  Cli: TScriptedClient;
  Rejected: Boolean;
begin
  Cli := TScriptedClient.Create;
  try
    Cli.SetChunks([Make101OfSize(Key, 65537)]);
    Rejected := False;
    try
      Cli.RunUpgrade(Key);
    except
      on E: EWSClient do
        Rejected := Pos('handshake response too large', E.Message) > 0;
    end;
    Expect<Boolean>(Rejected).ToBe(True);
    Expect<Boolean>(Cli.Open).ToBe(False);
  finally
    Cli.Free;
  end;

  Cli := TScriptedClient.Create;
  try
    Cli.SetChunks([StringOfChar('X', 65536)]);
    Rejected := False;
    try
      Cli.RunUpgrade(Key);
    except
      on E: EWSClient do
        Rejected := Pos('handshake response too large', E.Message) > 0;
    end;
    Expect<Boolean>(Rejected).ToBe(True);
    Expect<Boolean>(Cli.Open).ToBe(False);
  finally
    Cli.Free;
  end;
end;

procedure TClientUpgradeTests.ExpectMaskedCloseReply(
  const AWritten: RawByteString; AExpectedCode: Word);
var
  Hdr: TWSFrameHeader;
  Code: Word;
begin
  Expect<Boolean>(Length(AWritten) >= 8).ToBe(True);
  Expect<Boolean>(ParseFrameHeader(PByte(@AWritten[1]),
    Length(AWritten), Hdr) = wprOK).ToBe(True);
  Expect<Boolean>(Hdr.Fin).ToBe(True);
  Expect<Integer>(Hdr.Opcode).ToBe(WS_OP_CLOSE);
  Expect<Boolean>(Hdr.Masked).ToBe(True);
  Expect<Integer>(Hdr.PayloadLen).ToBe(2);
  Expect<Integer>(Length(AWritten)).ToBe(Hdr.HeaderLen + Hdr.PayloadLen);
  Code := (Word(Byte(AWritten[Hdr.HeaderLen + 1]) xor Byte(Hdr.MaskKey and $FF)) shl 8) or
    Word(Byte(AWritten[Hdr.HeaderLen + 2]) xor Byte((Hdr.MaskKey shr 8) and $FF));
  Expect<Integer>(Code).ToBe(AExpectedCode);
end;

procedure TClientUpgradeTests.VerifyCloseSplit(const AKey: string;
  const AChunks: array of RawByteString);
var
  Cli: TScriptedClient;
  IsText, Rejected: Boolean;
  Data: TBytes;
  Got: RawByteString;
begin
  Cli := TScriptedClient.Create;
  try
    Cli.SetChunks(AChunks);
    Cli.RunUpgrade(AKey);

    Expect<Boolean>(Cli.ReadMessage(IsText, Data)).ToBe(True);
    Expect<Boolean>(IsText).ToBe(True);
    SetLength(Got, Length(Data));
    if Length(Data) > 0 then Move(Data[0], Got[1], Length(Data));
    Expect<Boolean>(Got = 'OK').ToBe(True);
    Expect<Boolean>(Cli.ReadMessage(IsText, Data)).ToBe(False);

    Expect<Boolean>(Cli.Open).ToBe(False);
    Expect<Boolean>(Cli.CloseReceived).ToBe(True);
    Expect<Integer>(Cli.PeerCloseCode).ToBe(1000);
    Expect<Boolean>(Cli.PeerCloseReason = 'bye').ToBe(True);
    Expect<Integer>(Cli.CloseCode).ToBe(1000);
    Expect<Boolean>(Cli.CloseReason = 'bye').ToBe(True);
    ExpectMaskedCloseReply(Cli.Written, 1000);

    Rejected := False;
    try
      Cli.SendText('late');
    except
      on E: EWSClient do
        Rejected := Pos('not connected', E.Message) > 0;
    end;
    Expect<Boolean>(Rejected).ToBe(True);
  finally
    Cli.Free;
  end;
end;

procedure TClientUpgradeTests.TestPipelinedCloseEndsOpenDuringUpgrade;
const
  Key = 'dGhlIHNhbXBsZSBub25jZQ==';
var
  Cli: TScriptedClient;
  Wire: RawByteString;
  IsText: Boolean;
  Data: TBytes;
  Got: RawByteString;
begin
  Wire := Make101OfSize(Key, 0) +
    MakeServerFrame(WS_OP_TEXT, 'OK') +
    MakeServerFrame(WS_OP_CLOSE, #$03#$E8'bye');
  Cli := TScriptedClient.Create;
  try
    Cli.SetChunks([Wire]);
    Cli.RunUpgrade(Key);
    // Immediately after upgrade, before any ReadMessage pump, Open must
    // already be False and the Close echo must already have been written.
    Expect<Boolean>(Cli.Open).ToBe(False);
    Expect<Boolean>(Cli.CloseReceived).ToBe(True);
    Expect<Integer>(Cli.PeerCloseCode).ToBe(1000);
    Expect<Boolean>(Cli.PeerCloseReason = 'bye').ToBe(True);
    ExpectMaskedCloseReply(Cli.Written, 1000);

    // The greeting queued ahead of Close remains readable, then wrrClosed.
    Expect<Boolean>(Cli.ReadMessage(IsText, Data, 0) = wrrMessage).ToBe(True);
    Expect<Boolean>(IsText).ToBe(True);
    SetLength(Got, Length(Data));
    if Length(Data) > 0 then Move(Data[0], Got[1], Length(Data));
    Expect<Boolean>(Got = 'OK').ToBe(True);
    Expect<Boolean>(Cli.ReadMessage(IsText, Data, 0) = wrrClosed).ToBe(True);
  finally
    Cli.Free;
  end;
end;

procedure TClientUpgradeTests.TestPipelinedCloseAtEveryByteBoundary;
const
  Key = 'dGhlIHNhbXBsZSBub25jZQ==';
var
  Wire: RawByteString;
  Cut, I: Integer;
  SingleBytes: array of RawByteString;
begin
  Wire := Make101OfSize(Key, 0) +
    MakeServerFrame(WS_OP_TEXT, 'OK') +
    MakeServerFrame(WS_OP_CLOSE, #$03#$E8'bye');
  for Cut := 1 to Length(Wire) - 1 do
    VerifyCloseSplit(Key,
      [Copy(Wire, 1, Cut), Copy(Wire, Cut + 1, Length(Wire) - Cut)]);

  SetLength(SingleBytes, Length(Wire));
  for I := 1 to Length(Wire) do
    SingleBytes[I - 1] := Wire[I];
  VerifyCloseSplit(Key, SingleBytes);
end;

procedure TClientUpgradeTests.SetupTests;
begin
  Test('65536-byte header allows pipelined body past 65536 total bytes',
    TestHeaderCapAllowsPipelinedBody);
  Test('65537-byte header and 65536 unterminated bytes fail cap',
    TestHeaderCapRejectsOversizeAndUnterminated);
  Test('pipelined greeting + Close clears Open and flushes echo in upgrade',
    TestPipelinedCloseEndsOpenDuringUpgrade);
  Test('101 + greeting + Close yields identical state at every byte split',
    TestPipelinedCloseAtEveryByteBoundary);
end;

begin
  TestRunnerProgram.AddSuite(TClientUpgradeTests.Create('client upgrade boundaries'));
  TestRunnerProgram.Run;
  ExitCode := TestResultToExitCode;
end.
