// An opt-in producer must be able to sleep until output drains, even
// when its last write was accepted in full and the peer sends no data.
type
  TDrainHost = class
  public
    Armed, RearmArmed, RefillArmed: TEvent;
    Bursts, RearmBursts, RefillBursts: Integer;
    Resumes, RearmFirst, RearmSecond, RefillResumes, Unexpected: Integer;
    LowWater: NativeInt;
    InHandler, Invalid, SawShort, SawRearmShort, SawRefillShort, RejectedNegative: Boolean;
    {$ifdef WINDOWS}
    CrossedOnPrefix: Boolean;
    {$endif}
    procedure OnMsg(AConn: TWSConnection; AText: Boolean; P: PByte; ALen: NativeInt);
    procedure Resumed(AConn: TWSConnection);
    procedure RearmOnce(AConn: TWSConnection);
    procedure Rearmed(AConn: TWSConnection);
    procedure RefillQueued(AConn: TWSConnection);
    procedure RefillDrained(AConn: TWSConnection);
    procedure Cancelled(AConn: TWSConnection);
    procedure RaiseOnDrain(AConn: TWSConnection);
  end;

const
  DrainChunk = 256 * 1024;
  // A four-byte frame header brings this offer to exactly one full
  // TLS output buffer. Record overhead can strand the final bytes.
  DrainTlsCapacity = 64 * 1024;
  DrainTlsPayload = DrainTlsCapacity - 4;

procedure TDrainHost.Cancelled(AConn: TWSConnection);
begin
  Inc(Unexpected);
end;

procedure TDrainHost.RaiseOnDrain(AConn: TWSConnection);
begin
  raise Exception.Create('drain handler failed');
end;

procedure TDrainHost.Resumed(AConn: TWSConnection);
var
  Ack: RawByteString;
begin
  Inc(Resumes);
  {$ifdef WINDOWS}
  // A single wire byte of the three-byte frame finished. The two-byte
  // tail is still in flight when the crossing reaches the producer.
  if LowWater = 2 then CrossedOnPrefix := AConn.PendingOutput = 2;
  {$endif}
  // Do not call NotifyWhenDrained here: leaving the registration untouched
  // lets the next independent write prove that delivery disarmed it.
  if InHandler or (AConn.PendingOutput > LowWater) then Invalid := True;
  Ack := 'resumed';
  AConn.SendText(@Ack[1], Length(Ack));
end;

procedure TDrainHost.RearmOnce(AConn: TWSConnection);
var
  Chunk: RawByteString;
begin
  Inc(RearmFirst);
  if InHandler or (AConn.PendingOutput > 0) then Invalid := True;
  Chunk := StringOfChar('r', DrainChunk);
  repeat
    if not AConn.SendBinary(@Chunk[1], Length(Chunk)) then
    begin
      Invalid := True;
      RearmArmed.SetEvent;
      Exit;
    end;
    Inc(RearmBursts);
  until (AConn.Proto.OutPending >= DrainChunk) or (RearmBursts = 128);
  SawRearmShort := AConn.Proto.OutPending >= DrainChunk;
  if not AConn.NotifyWhenDrained(DrainChunk div 2, Rearmed) then Invalid := True;
  RearmArmed.SetEvent;
end;

procedure TDrainHost.Rearmed(AConn: TWSConnection);
var
  Ack: RawByteString;
begin
  Inc(RearmSecond);
  if InHandler or (AConn.PendingOutput > DrainChunk div 2) then Invalid := True;
  Ack := 'rearmed';
  AConn.SendText(@Ack[1], Length(Ack));
end;

procedure TDrainHost.RefillQueued(AConn: TWSConnection);
var
  Chunk: RawByteString;
begin
  if InHandler then Invalid := True;
  Chunk := StringOfChar('f', DrainChunk);
  repeat
    if not AConn.SendBinary(@Chunk[1], Length(Chunk)) then
    begin
      Invalid := True;
      RefillArmed.SetEvent;
      Exit;
    end;
    Inc(RefillBursts);
  until (AConn.Proto.OutPending >= DrainChunk) or (RefillBursts = 128);
  SawRefillShort := AConn.Proto.OutPending >= DrainChunk;
  RefillArmed.SetEvent;
end;

procedure TDrainHost.RefillDrained(AConn: TWSConnection);
var
  Ack: RawByteString;
begin
  Inc(RefillResumes);
  if InHandler or (AConn.PendingOutput > 0) then Invalid := True;
  Ack := 'refilled';
  AConn.SendText(@Ack[1], Length(Ack));
end;

procedure TDrainHost.OnMsg(AConn: TWSConnection; AText: Boolean;
  P: PByte; ALen: NativeInt);
var
  Chunk: RawByteString;
  Command: Char;
begin
  if ALen <> 1 then Exit;
  Command := Char(P^);
  InHandler := True;
  try
    // Independent drain without touching registration: proves one-shot disarm.
    if (Command = 'N') or (Command = 'S') then
    begin
      AConn.SendText(P, ALen);
      Exit;
    end;
    if Command = 'B' then
    begin
      // The reader waits for Armed. Saturate the local kernel as well
      // as transports with bounded slots. The first short write must
      // leave a protocol tail. No more client traffic can help flush it.
      Chunk := StringOfChar('x', DrainChunk);
      repeat
        if not AConn.SendBinary(@Chunk[1], Length(Chunk)) then Exit;
        Inc(Bursts);
      until (AConn.Proto.OutPending >= DrainChunk) or (Bursts = 128);
      SawShort := AConn.Proto.OutPending >= DrainChunk;
    end
    else if Command = 'T' then
    begin
      Chunk := StringOfChar('t', DrainTlsPayload);
      if not AConn.SendBinary(@Chunk[1], Length(Chunk)) then Exit;
    end
    else if not AConn.SendText(P, ALen) then Exit; // one corked write

    if AConn.NotifyWhenDrained(AConn.PendingOutput, Cancelled) then Invalid := True;
    if not AConn.NotifyWhenDrained(0, Cancelled) then Invalid := True;
    LowWater := 0;
    if Command = 'B' then LowWater := DrainChunk div 2;
    if Command = 'P' then LowWater := 2;
    case Command of
      'C':
        if AConn.NotifyWhenDrained(0, nil) then Invalid := True;
      'X':
        AConn.Close;
      'E':
        if not AConn.NotifyWhenDrained(0, RaiseOnDrain) then Invalid := True;
      'R':
        if not AConn.NotifyWhenDrained(0, RearmOnce) then Invalid := True;
      'F':
        begin
          if not AConn.NotifyWhenDrained(0, RefillDrained) then Invalid := True;
          AConn.Post(RefillQueued);
        end;
      else
      begin
        if not AConn.NotifyWhenDrained(LowWater, Resumed) then Invalid := True;
        try
          AConn.NotifyWhenDrained(-1, Cancelled);
        except
          on EArgumentOutOfRangeException do RejectedNegative := True;
        end;
      end;
    end;
  finally
    InHandler := False;
    if Command = 'B' then Armed.SetEvent;
  end;
end;

procedure RunTlsDrainCase(const ATls: TWSTransportTls; const ACaFile: string);
var
  Host: TDrainHost;
  Runner: TServerThread;
  ServerTls: TWSTransportTls;
  ClientTls: TWSClientTls;
  Client: TWSClient;
  Data: TBytes;
  TextFrame: Boolean;
begin
  ServerTls := ATls;
  ServerTls.OutputCapacity := DrainTlsCapacity;
  Host := TDrainHost.Create;
  Runner := TServerThread.Create(True);
  Runner.Srv := TWSServer.Create(0, ServerTls, False, WS_DEFAULT_MAX_MESSAGE, '127.0.0.1');
  Runner.Srv.IdleTimeoutMs := 5000;
  Runner.Srv.OnMessage := Host.OnMsg;
  Runner.Srv.Start;
  Runner.Start;
  Client := TWSClient.Create;
  try
    ClientTls := WSClientDefaultTls;
    ClientTls.CaFile := ACaFile;
    ClientTls.TrustMode := wtmAnchorsOnly;
    Client.TlsOptions := ClientTls;
    Client.Connect(Format('wss://127.0.0.1:%d/', [Runner.Srv.Port]));
    Client.SendText('T');
    // Unbounded ReadMessage over wss:// drains TLS records already buffered
    // inside the client TLS layer (e.g. SChannel EncryptedInput), while the
    // server's 5 s IdleTimeoutMs still unblocks the read if the wake stalls.
    Check(Client.ReadMessage(TextFrame, Data) and
      not TextFrame and (AsRaw(Data) = StringOfChar('t', DrainTlsPayload)),
      'output drain: TLS write at capacity delivers every byte once');
    Check(Client.ReadMessage(TextFrame, Data) and
      TextFrame and (AsRaw(Data) = 'resumed'),
      'output drain: TLS retry reaches zero without more client input');
    Client.Close;
  finally
    Client.Free;
    StopServerThread(Runner);
    Check((Host.Resumes = 1) and (Host.Unexpected = 0) and not Host.Invalid,
      'output drain: one TLS wake after the retained write finishes');
    Host.Free;
  end;
end;

procedure RunDrainSection(var AStressPhase: ShortString);
var
  Host: TDrainHost;
  SrvT: TServerThread;
  Cli: TWSClient;
  I, ExpectedResumes: Integer;
  Data: TBytes;
  TextFrame, Ok: Boolean;

  function ReadText(const AExpected: RawByteString): Boolean;
  begin
    Result := (Cli.ReadMessage(TextFrame, Data, 5000) = wrrMessage) and
      TextFrame and (AsRaw(Data) = AExpected);
  end;

begin
  AStressPhase := 'output drain';
  Host := TDrainHost.Create;
  Host.Armed := TEvent.Create(nil, True, False, '');
  Host.RearmArmed := TEvent.Create(nil, True, False, '');
  Host.RefillArmed := TEvent.Create(nil, True, False, '');
  SrvT := TServerThread.Create(True);
  SrvT.Srv := TWSServer.Create(0, False, 16 * 1024 * 1024, '127.0.0.1');
  SrvT.Srv.OnMessage := Host.OnMsg;
  ExpectedResumes := 2;
  {$ifdef WINDOWS}
  SrvT.Srv.TestTransport.SplitDrainSend := True;
  Inc(ExpectedResumes);
  {$endif}
  SrvT.Srv.Start;
  SrvT.Start;
  Cli := TWSClient.Create;
  try
    Cli.Connect(Format('ws://127.0.0.1:%d/', [SrvT.Srv.Port]));
    {$ifdef WINDOWS}
    Cli.SendText('P');
    Check(ReadText('P') and ReadText('resumed'),
      'output drain: the rearmed tail precedes output from the callback');
    {$endif}
    Cli.SendText('A');
    Check(ReadText('A') and ReadText('resumed'),
      'output drain: a single full write wakes one paused producer');
    Cli.SendText('N');
    Check(ReadText('N'), 'output drain: second independent write delivers cleanly');
    Cli.SendText('S');
    Check(ReadText('S'), 'output drain: one-shot registration stays disarmed on later drains');
    Cli.SendText('C');
    Check(ReadText('C'), 'output drain: cancelling keeps the queued bytes');
    Cli.SendText('R');
    Ok := ReadText('R') and (Host.RearmArmed.WaitFor(5000) = wrSignaled) and
      Host.SawRearmShort;
    if Ok then
      for I := 1 to Host.RearmBursts do
        if (Cli.ReadMessage(TextFrame, Data, 5000) <> wrrMessage) or
          TextFrame or (Length(Data) <> DrainChunk) then
        begin
          Ok := False;
          Break;
        end;
    Check(Ok and ReadText('rearmed'),
      'output drain: explicit rearm inside drain callback fires once after refill drains');
    Cli.SendText('F');
    Ok := (Host.RefillArmed.WaitFor(5000) = wrSignaled) and
      Host.SawRefillShort and ReadText('F');
    if Ok then
      for I := 1 to Host.RefillBursts do
        if (Cli.ReadMessage(TextFrame, Data, 5000) <> wrrMessage) or
          TextFrame or (Length(Data) <> DrainChunk) then
        begin
          Ok := False;
          Break;
        end;
    Check(Ok and ReadText('refilled'),
      'output drain: refilling before a queued callback defers wake until the refill drains');
    Cli.SendText('B');
    Ok := (Host.Armed.WaitFor(5000) = wrSignaled);
    if Ok then
    begin
      Ok := Host.SawShort;
      for I := 1 to Host.Bursts do
        if (Cli.ReadMessage(TextFrame, Data, 5000) <> wrrMessage) or
          TextFrame or (Length(Data) <> DrainChunk) then
        begin
          Ok := False;
          Break;
        end;
    end;
    Check(Ok and ReadText('resumed'),
      'output drain: short write wakes on drain without another incoming message');
    Cli.SendText('X');
    Check(ReadText('X') and (Cli.ReadMessage(TextFrame, Data, 5000) = wrrClosed),
      'output drain: closing while armed still delivers the final message');
    Cli.Connect(Format('ws://127.0.0.1:%d/', [SrvT.Srv.Port]));
    Cli.SendText('E');
    Check(ReadText('E') and (Cli.ReadMessage(TextFrame, Data, 5000) = wrrClosed)
      and (Cli.CloseCode = 1011),
      'output drain: a raising callback closes its connection with 1011');
  finally
    Cli.Free;
    StopServerThread(SrvT);
    {$ifdef WINDOWS}
    Check(Host.CrossedOnPrefix,
      'output drain: a successful short IOCP completion wakes before its tail');
    {$endif}
    Check((Host.Resumes = ExpectedResumes) and (Host.RearmFirst = 1) and
      (Host.RearmSecond = 1) and (Host.RefillResumes = 1) and
      (Host.Unexpected = 0) and Host.RejectedNegative and (not Host.Invalid),
      'output drain: serialized, one-shot, replaceable, rearmable, refill-safe and cancelled on close');
    Host.RefillArmed.Free;
    Host.RearmArmed.Free;
    Host.Armed.Free;
    Host.Free;
  end;
end;
