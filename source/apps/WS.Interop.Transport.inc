// Run against real listeners. Only wsinterop gets the per-listener
// barriers and failure controls, via its entry in lwpt.toml.

type
  TRunOnce = class(TThread)
  public
    Server: TWSServer;
    Error: string;
    procedure Execute; override;
  end;

procedure TRunOnce.Execute;
begin
  try
    Server.Run(-1);
  except
    on E: EWSTransport do Error := E.Message;
  end;
end;

procedure RunIdLimitCase;
var
  Runner: TRunOnce;
  Host: TPushHost;
  Client: TWSClient;
  Data: TBytes;
  IsText, Sticky: Boolean;
  Fd: Tsocket;
begin
  Runner := TRunOnce.Create(True);
  Host := TPushHost.Create;
  Client := TWSClient.Create;
  Runner.Server := TWSServer.Create(0, False, 65536, '127.0.0.1');
  Runner.Server.TestTransport.LastIdForTest := High(NativeUInt) - 1;
  Runner.Server.OnOpen := Host.HandleOpen;
  Runner.Server.Start;
  Runner.Start;
  try
    Client.Connect(Format('ws://127.0.0.1:%d/', [Runner.Server.Port]));
    Runner.Server.Post(High(NativeUInt), Host.SendTagged);
    Check((Client.ReadMessage(IsText, Data, 2000) = wrrMessage) and
      (AsText(Data) = 'id-post') and (Host.LastId = High(NativeUInt)),
      'id limit: the last nonzero ID still routes to its owner');
    Fd := RawConnect(Runner.Server.Port);
    try
      Check(WaitFinished(Runner, 3000), 'id limit: next accept ends Run');
    finally
      CloseSocket(Fd);
    end;
    if not Runner.Finished then Exit;
    Runner.WaitFor;
    Sticky := False;
    try
      Runner.Server.Run(0);
    except
      on E: EWSTransport do Sticky := E.Message = Runner.Error;
    end;
    Check(Sticky and Runner.Server.Stopped and (Runner.FatalException = nil)
      and (Pos('ID space exhausted', Runner.Error) > 0) and
      (Host.LastId = High(NativeUInt)) and (Host.TaggedCalls = 1),
      'id limit: no wrap, an explicit sticky error and no duplicate callback');
  finally
    Client.Free;
    Runner.Server.Stop;
    if not Runner.Finished then Runner.WaitFor;
    Runner.Server.Free;
    Runner.Free;
    Host.Free;
  end;
end;

type
  TRunBarrier = class
  public
    Entered, Resume, Due: TEvent;
    constructor Create;
    destructor Destroy; override;
    procedure Block;
    procedure MarkDue;
  end;

constructor TRunBarrier.Create;
begin
  inherited;
  Entered := TEvent.Create(nil, True, False, '');
  Resume := TEvent.Create(nil, True, False, '');
  Due := TEvent.Create(nil, True, False, '');
end;

destructor TRunBarrier.Destroy;
begin
  Due.Free;
  Resume.Free;
  Entered.Free;
  inherited;
end;

procedure TRunBarrier.Block;
begin
  Entered.SetEvent;
  Resume.WaitFor(5000);
end;

procedure TRunBarrier.MarkDue;
begin
  Due.SetEvent;
end;

{$ifdef DARWIN}
type
  TFreeServer = class(TThread)
  public
    Server: TWSServer;
    procedure Execute; override;
  end;

procedure TFreeServer.Execute;
begin
  Server.Free;
end;

procedure RunPublicationCase;
var
  Gate: TRunBarrier;
  Server: TWSServer;
  Closer: TFreeServer;
  Fd: Tsocket;
  Eof, Reached, Bounded: Boolean;
  Start: QWord;
begin
  Gate := TRunBarrier.Create;
  Server := TWSServer.Create(0, False, 65536, '127.0.0.1');
  try
    Server.HandshakeTimeoutMs := 1000;
    Server.TestTransport.BeforePublish := Gate.Block;
    Server.TestTransport.UnpublishedClock := Gate.MarkDue;
    Server.Start;
    Fd := RawConnect(Server.Port);
    try
      Reached := (Gate.Entered.WaitFor(2000) = wrSignaled) and
        (Gate.Due.WaitFor(3000) = wrSignaled);
      Start := WSMonotonicMs;
      Gate.Resume.SetEvent;
      RawReadToEof(Fd, Eof);
      Check(Reached and Eof and (WSMonotonicMs - Start < 900),
        'clock: a check due before publication runs with its original deadline');
    finally
      CloseSocket(Fd);
    end;
    Closer := TFreeServer.Create(True);
    Closer.Server := Server;
    Server := nil;
    Closer.Start;
    Bounded := WaitFinished(Closer, 3000);
    Check(Bounded and (Closer.FatalException = nil),
      'clock: cancellation at live publication still allows bounded shutdown');
    if Bounded then Closer.Free;
  finally
    Gate.Resume.SetEvent;
    Server.Free;
    Gate.Free;
  end;
end;
{$endif}

procedure RunStopBarrierCase;
var
  Gate: TRunBarrier;
  Runner: TRunOnce;
  Entered, Finished: Boolean;
begin
  Gate := TRunBarrier.Create;
  Runner := TRunOnce.Create(True);
  Runner.Server := TWSServer.Create(0, False, 65536, '127.0.0.1');
  Runner.Server.TestTransport.AfterRunCheck := Gate.Block;
  Runner.Start;
  try
    Entered := Gate.Entered.WaitFor(2000) = wrSignaled;
    Runner.Server.Stop;
    Gate.Resume.SetEvent;
    Finished := WaitFinished(Runner, 2000);
    Check(Entered and Finished and Runner.Server.Stopped and
      (Runner.Error = '') and (Runner.FatalException = nil),
      'stop: a single Stop between the run-loop check and wait is sticky');
  finally
    Gate.Resume.SetEvent;
    if not Runner.Finished then Runner.Server.Stop;
    Runner.WaitFor;
    Runner.Server.Free;
    Runner.Free;
    Gate.Free;
  end;
end;

{$ifdef WINDOWS}
type
  TDropCount = class
  public
    Visits, Drops, Sentinels: Integer;
    procedure Count(AConn: TWSTransportConn; AData: Pointer);
  end;

procedure TDropCount.Count(AConn: TWSTransportConn; AData: Pointer);
begin
  if AData = Self then
  begin
    if AConn = nil then Inc(Drops)
    else
    begin
      Inc(Visits);
      AConn.PollInbound;
    end;
  end
  else if (AConn = nil) and (AData = @Sentinels) then Inc(Sentinels);
end;

procedure RunBrokenWaitCase(AWaitNumber, ATimeout: Integer);
var
  Transport: TWSIocpTransport;
  Count: TDropCount;
  Failed, Sticky: Boolean;
  Fd: TSocket;
begin
  // Leave AcceptEx and WSARecv outstanding. The third dequeue is the
  // posted callback's PollInbound, with a sentinel still on the chain.
  Count := TDropCount.Create;
  Transport := TWSIocpTransport.Create(0, WSTransportNoTls, '127.0.0.1');
  Fd := -1;
  try
    Transport.Open;
    Fd := RawConnect(Transport.Port);
    Transport.Run(2000);
    Check((Transport.LiveForTest = 1) and Transport.AcceptPendingForTest,
      'IOCP: a live peer and another accept precede the failed wait');
    Transport.OnPost := Count.Count;
    Transport.FailWaitNumber := AWaitNumber;
    Transport.SubmitPost(1, Count);
    Transport.SubmitPost(1, @Count.Sentinels);
    Failed := False;
    try
      Transport.Run(ATimeout);
    except
      on E: EWSTransport do Failed := Pos('completion port', E.Message) > 0;
    end;
    Sticky := False;
    try
      Transport.Run(0);
    except
      on E: EWSTransport do Sticky := Pos('completion port', E.Message) > 0;
    end;
    Check(Failed and Sticky and Transport.IsStopped and
      (Transport.FailWaitNumber = 0),
      Format('IOCP: wait %d failure reported from Run(%d) and again on re-entry',
      [AWaitNumber, ATimeout]));
    Transport.Shutdown;
    Check((Transport.LiveForTest = 0) and not Transport.AcceptPendingForTest,
      'IOCP: cancellation completions release the live peer and pending accept');
  finally
    if Fd <> -1 then CloseSocket(Fd);
    WSIocpLastAcceptOpFreed := False;
    Transport.Free;
    Check(WSIocpLastAcceptOpFreed,
      'IOCP: accept storage freed once Shutdown confirms cancellation');
    Check((Count.Visits = Ord(AWaitNumber = 3)) and
      (Count.Drops + Count.Visits = 1) and (Count.Sentinels = 1),
      'IOCP: each pending post reclaimed once after the failed wait');
    Count.Free;
  end;
end;

procedure RunBrokenShutdownWaitCase;
var
  Transport: TWSIocpTransport;
  Count: TDropCount;
  Failed: Boolean;
  Fd: TSocket;
begin
  Count := TDropCount.Create;
  Transport := TWSIocpTransport.Create(0, WSTransportNoTls, '127.0.0.1');
  Fd := -1;
  try
    Transport.Open;
    Fd := RawConnect(Transport.Port);
    Transport.Run(2000);
    Check((Transport.LiveForTest = 1) and Transport.AcceptPendingForTest,
      'IOCP: shutdown fallback test starts with live peer and pending accept');
    Transport.OnPost := Count.Count;
    Transport.FailWaitNumber := 1;
    Transport.SubmitPost(1, Count);
    Failed := False;
    try
      Transport.Run(100);
    except
      on E: EWSTransport do Failed := Pos('completion port', E.Message) > 0;
    end;
    Check(Failed and Transport.IsStopped and (Transport.FailWaitNumber = 0),
      'IOCP: initial wait failed before testing shutdown fallback failure');
    Transport.FailWaitNumber := 1;
    Transport.Shutdown;
    Check(Transport.AcceptPendingForTest and (Transport.LiveForTest = 1) and
      (Transport.FailWaitNumber = 0),
      'IOCP: persistent shutdown fallback failure exits without spinning');
  finally
    if Fd <> -1 then CloseSocket(Fd);
    WSIocpLastAcceptOpFreed := True;
    Transport.Free;
    Check(not WSIocpLastAcceptOpFreed,
      'IOCP: pending accept storage retained when shutdown fallback fails');
    Check((Count.Visits = 0) and (Count.Drops = 1),
      'IOCP: pending post reclaimed once when shutdown fallback fails');
    Count.Free;
  end;
end;

procedure RunShortSendCase;
var
  Runner: TServerThread;
  Host: TCloseHost;
  Fd: Tsocket;
  Eof: Boolean;
  Reply: RawByteString;
  UntilMs: QWord;
begin
  Host := TCloseHost.Create;
  Runner := TServerThread.Create(True);
  Runner.Srv := TWSServer.Create(0, False, 65536, '127.0.0.1');
  Runner.Srv.MaxConnections := 1;
  Runner.Srv.OnOpen := Host.HandleOpen;
  Runner.Srv.OnClientClose := Host.HandleClose;
  Runner.Srv.TestTransport.FailShortSend := True;
  Runner.Srv.Start;
  Runner.Start;
  try
    Fd := RawConnect(Runner.Srv.Port);
    try
      Reply := RawUpgrade(Fd, '', Eof);
    finally
      CloseSocket(Fd);
    end;
    UntilMs := WSMonotonicMs + 2000;
    while (InterLockedExchangeAdd(Host.Closes, 0) = 0) and
      (WSMonotonicMs < UntilMs) do Sleep(1);
    Check((Length(Reply) <= 1) and not Runner.Srv.TestTransport.FailShortSend
      and (Host.Opens = 1) and (Host.Closes = 1),
      'IOCP: a failed short-send resume retires the session before destruction');
    Fd := RawUpgraded(Runner.Srv.Port);
    Check(Fd <> -1, 'IOCP: replacement admitted at MaxConnections=1');
    if Fd <> -1 then CloseSocket(Fd);
  finally
    StopServerThread(Runner);
    Check((Host.Opens = 2) and (Host.Closes = 2),
      'IOCP: exactly one close callback per open');
    Host.Free;
  end;
end;
{$endif}

procedure RunTransportLifetimeSection(var AStressPhase: ShortString);
begin
  AStressPhase := 'transport lifetime';
  RunIdLimitCase;
  {$ifdef DARWIN}
  RunPublicationCase;
  {$endif}
  RunStopBarrierCase;
  {$ifdef WINDOWS}
  RunShortSendCase;
  RunBrokenWaitCase(1, 100);
  RunBrokenWaitCase(1, -1);
  RunBrokenWaitCase(2, 100);
  RunBrokenWaitCase(2, -1);
  RunBrokenWaitCase(3, 100);
  RunBrokenWaitCase(3, -1);
  RunBrokenShutdownWaitCase;
  {$endif}
end;
