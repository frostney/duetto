unit WS.Client.Connect;

// Client TCP resolution and RFC 8305 Happy Eyeballs v2 connection racer.
// Resolves through getaddrinfo (AF_UNSPEC), interleaves address families
// (IPv6/IPv4), starts each subsequent attempt after 250 ms while earlier
// attempts are still pending, keeps the first socket to connect, and
// closes the rest within a single ConnectTimeoutMs budget (#103).

{$I WS.Shared.inc}

interface

uses
  SysUtils,
  {$ifdef UNIX}
  BaseUnix, Sockets,
  {$endif}
  {$ifdef WINDOWS}
  WinSock2,
  {$endif}
  WS.Clock,
  WS.Url;

type
  EWSClientConnect = class(Exception);
  TWSPlatformSocket = Tsocket;

const
  {$ifdef WINDOWS}
  WSSocketInvalid = INVALID_SOCKET;
  {$else}
  WSSocketInvalid = TWSPlatformSocket(-1);
  {$endif}
  WSNoDeadline = 0;

function DeadlineAfter(ATimeoutMs: Integer): QWord;
function RemainingMs(ADeadline: QWord): Integer;
procedure CloseSocketHandle(ASock: TWSPlatformSocket);
function WaitSocket(ASock: TWSPlatformSocket; AWrite: Boolean;
  ATimeoutMs: Integer): Integer;

// Resolve AUrl.Host and race connects across resolved addresses using
// RFC 8305 Happy Eyeballs v2 (250 ms stagger). Returns a blocking,
// configured socket or raises EWSClientConnect.
function WSClientResolveAndConnect(const AUrl: TWSUrl;
  ATimeoutMs: Integer): TWSPlatformSocket;

// Supported low-level endpoint racer (also used by wsinterop to exercise
// RFC 8305 Happy Eyeballs v2 deterministically without DNS): races an
// explicit ordered list of (Host, Port) endpoints and returns a blocking,
// configured socket for the first winner or raises EWSClientConnect.
function WSClientConnectEndpoints(const AHosts: array of string;
  const APorts: array of Word; ATimeoutMs: Integer): TWSPlatformSocket;

implementation

const
  {$ifdef DARWIN}
  // <sys/socket.h>. Darwin has no MSG_NOSIGNAL; set on the socket, it
  // covers every send through it, lwpt's SecureTransport writes included.
  WSSoNoSigPipe = $1022;
  {$endif}
  WSAiNumericHost = $0004;
  HappyEyeballsDelayMs = 250;
  // RFC 8305 §5 minimum Connection Attempt Delay (10 ms).
  HappyEyeballsMinDelayMs = 10;
  // Matches Windows FD_SETSIZE (64) so large DNS answer sets do not stall
  // a 9th address behind 8 pending slots.
  MaxRaceSlots = 64;

type
  PWSAddrInfo = ^TWSAddrInfo;
  {$push}
  {$packrecords c}
  TWSAddrInfo = record
    ai_flags: LongInt;
    ai_family: LongInt;
    ai_socktype: LongInt;
    ai_protocol: LongInt;
    {$ifdef WINDOWS}
    ai_addrlen: PtrUInt;
    {$else}
    ai_addrlen: TSockLen;
    {$endif}
    {$if defined(LINUX) and not defined(ANDROID)}
    ai_addr: PSockAddr;
    ai_canonname: PAnsiChar;
    {$else}
    ai_canonname: PAnsiChar;
    ai_addr: PSockAddr;
    {$endif}
    ai_next: PWSAddrInfo;
  end;
  {$pop}

  TWSAddrArray = array of PWSAddrInfo;

  TRaceSlot = record
    Sock: TWSPlatformSocket;
  end;

{$ifdef WINDOWS}
function C_getaddrinfo(ANodeName, AServiceName: PAnsiChar;
  AHints: PWSAddrInfo; out AResult: PWSAddrInfo): LongInt; stdcall;
  external WINSOCK2_DLL name 'getaddrinfo';
procedure C_freeaddrinfo(AInfo: PWSAddrInfo); stdcall;
  external WINSOCK2_DLL name 'freeaddrinfo';

var
  WinSockInitialized: Boolean = False;

procedure EnsureWinSockInitialized;
var
  Data: TWSAData;
begin
  if WinSockInitialized then Exit;
  if WSAStartup($0202, Data) <> 0 then
    raise EWSClientConnect.Create('WSAStartup failed');
  WinSockInitialized := True;
end;

function ResolveErrorText(ACode: LongInt): string;
begin
  Result := Format('%s (%d)', [SysErrorMessage(ACode), ACode]);
end;
{$else}
function C_getaddrinfo(ANodeName, AServiceName: PAnsiChar;
  AHints: PWSAddrInfo; out AResult: PWSAddrInfo): cint; cdecl;
  external 'c' name 'getaddrinfo';
procedure C_freeaddrinfo(AInfo: PWSAddrInfo); cdecl;
  external 'c' name 'freeaddrinfo';
function C_gai_strerror(ACode: cint): PAnsiChar; cdecl;
  external 'c' name 'gai_strerror';

function ResolveErrorText(ACode: LongInt): string;
begin
  Result := Format('%s (%d)', [string(C_gai_strerror(ACode)), ACode]);
end;
{$endif}

function DeadlineAfter(ATimeoutMs: Integer): QWord;
begin
  if ATimeoutMs <= 0 then Exit(WSNoDeadline);
  Result := WSMonotonicMs + QWord(ATimeoutMs);
end;

function RemainingMs(ADeadline: QWord): Integer;
var
  Left: Int64;
begin
  if ADeadline = WSNoDeadline then Exit(-1);
  Left := Int64(ADeadline) - Int64(WSMonotonicMs);
  if Left <= 0 then Exit(0);
  if Left > High(Integer) then Exit(High(Integer));
  Result := Integer(Left);
end;

procedure CloseSocketHandle(ASock: TWSPlatformSocket);
begin
  {$ifdef UNIX}
  CloseSocket(ASock);
  {$else}
  WinSock2.closesocket(ASock);
  {$endif}
end;

function WaitSocket(ASock: TWSPlatformSocket; AWrite: Boolean;
  ATimeoutMs: Integer): Integer;
var
  {$ifdef UNIX}
  PFD: TPollFd;
  {$else}
  Ready, Failed: TFDSet;
  TV: TTimeVal;
  PTV: PTimeVal;
  {$endif}
begin
  {$ifdef UNIX}
  PFD.fd := ASock;
  if AWrite then PFD.events := POLLOUT else PFD.events := POLLIN;
  PFD.revents := 0;
  Result := FpPoll(@PFD, 1, ATimeoutMs);
  if Result < 0 then
  begin
    if fpGetErrno = ESysEINTR then Result := 0;
    Exit;
  end;
  if (Result > 0) and ((PFD.revents and
      (PFD.events or POLLERR or POLLHUP or POLLNVAL)) = 0) then
    Result := 0;
  {$else}
  Ready.fd_count := 1;
  Ready.fd_array[0] := ASock;
  Failed.fd_count := 1;
  Failed.fd_array[0] := ASock;
  PTV := nil;
  if ATimeoutMs >= 0 then
  begin
    TV.tv_sec := ATimeoutMs div 1000;
    TV.tv_usec := (ATimeoutMs mod 1000) * 1000;
    PTV := @TV;
  end;
  if AWrite then
    Result := WinSock2.select(0, nil, @Ready, @Failed, PTV)
  else
    Result := WinSock2.select(0, @Ready, nil, nil, PTV);
  if Result = SOCKET_ERROR then Result := -1;
  {$endif}
end;

function SetNonBlocking(ASock: TWSPlatformSocket; AOn: Boolean): Boolean;
var
  {$ifdef UNIX}
  Flags: cint;
  {$else}
  Mode: u_long;
  {$endif}
begin
  {$ifdef UNIX}
  Flags := FpFcntl(ASock, F_GETFL);
  if Flags < 0 then Exit(False);
  if AOn then
    Flags := Flags or O_NONBLOCK
  else
    Flags := Flags and not O_NONBLOCK;
  Result := FpFcntl(ASock, F_SETFL, Flags) = 0;
  {$else}
  Mode := Ord(AOn);
  Result := WinSock2.ioctlsocket(ASock, LongInt(FIONBIO), Mode) = 0;
  {$endif}
end;

function PendingConnectError(ASock: TWSPlatformSocket): Integer;
var
  {$ifdef UNIX}
  Len: TSockLen;
  {$else}
  Len: LongInt;
  {$endif}
begin
  Result := 0;
  Len := SizeOf(Result);
  {$ifdef UNIX}
  if fpGetSockOpt(ASock, SOL_SOCKET, SO_ERROR, @Result, @Len) <> 0 then
    Result := fpGetErrno;
  {$else}
  if WinSock2.getsockopt(ASock, SOL_SOCKET, SO_ERROR, PChar(@Result),
      Len) <> 0 then
    Result := WSAGetLastError;
  {$endif}
end;

procedure ConfigureClientSocket(ASock: TWSPlatformSocket);
var
  One: Integer;
begin
  One := 1;
  {$ifdef DARWIN}
  fpSetSockOpt(ASock, SOL_SOCKET, WSSoNoSigPipe, @One, SizeOf(One));
  {$endif}
  {$ifdef UNIX}
  fpSetSockOpt(ASock, IPPROTO_TCP, TCP_NODELAY, @One, SizeOf(One));
  {$else}
  WinSock2.setsockopt(ASock, IPPROTO_TCP, TCP_NODELAY, @One, SizeOf(One));
  {$endif}
end;

// RFC 8305 §4 interleaving: alternate between the first address's family
// and the other family so a dead IPv6 prefix does not force multiple IPv6
// attempts ahead of the first IPv4 address.
function InterleaveAddresses(AInfo: PWSAddrInfo): TWSAddrArray;
var
  Primary, Secondary: TWSAddrArray;
  PCount, SCount, FirstFam, PI, SI, OutIdx: Integer;
  Cur: PWSAddrInfo;
begin
  Result := nil;
  if AInfo = nil then Exit;
  FirstFam := AInfo^.ai_family;
  PCount := 0;
  SCount := 0;
  Cur := AInfo;
  while Cur <> nil do
  begin
    if Cur^.ai_family = FirstFam then
    begin
      SetLength(Primary, PCount + 1);
      Primary[PCount] := Cur;
      Inc(PCount);
    end
    else
    begin
      SetLength(Secondary, SCount + 1);
      Secondary[SCount] := Cur;
      Inc(SCount);
    end;
    Cur := Cur^.ai_next;
  end;
  SetLength(Result, PCount + SCount);
  PI := 0;
  SI := 0;
  OutIdx := 0;
  while (PI < PCount) or (SI < SCount) do
  begin
    if PI < PCount then
    begin
      Result[OutIdx] := Primary[PI];
      Inc(OutIdx);
      Inc(PI);
    end;
    if SI < SCount then
    begin
      Result[OutIdx] := Secondary[SI];
      Inc(OutIdx);
      Inc(SI);
    end;
  end;
end;

procedure AppendErr(var AFailed: string; const AErr: string);
begin
  if AErr = '' then Exit;
  if AFailed = '' then
    AFailed := AErr
  else
    AFailed := AFailed + '; ' + AErr;
end;

// Start one non-blocking connect. Returns:
//   1 = connected immediately (ASock is connected and ready)
//   0 = pending in background (ASock added to active race set)
//  -1 = failed immediately (ASock = WSSocketInvalid, AErr set)
function StartAttempt(AAddr: PWSAddrInfo; out ASock: TWSPlatformSocket;
  out AErr: string): Integer;
var
  Code: Integer;
  Pending: Boolean;
begin
  Result := -1;
  ASock := WSSocketInvalid;
  AErr := '';
  {$ifdef UNIX}
  ASock := fpSocket(AAddr^.ai_family, SOCK_STREAM, 0);
  if ASock < 0 then
  {$else}
  ASock := WinSock2.socket(AAddr^.ai_family, SOCK_STREAM, IPPROTO_TCP);
  if ASock = WSSocketInvalid then
  {$endif}
  begin
    ASock := WSSocketInvalid;
    AErr := 'socket() failed';
    Exit;
  end;
  if not SetNonBlocking(ASock, True) then
  begin
    CloseSocketHandle(ASock);
    ASock := WSSocketInvalid;
    AErr := 'cannot make the socket non-blocking';
    Exit;
  end;
  {$ifdef UNIX}
  Pending := fpConnect(ASock, AAddr^.ai_addr, Integer(AAddr^.ai_addrlen)) <> 0;
  if Pending then Code := fpGetErrno else Code := 0;
  if Pending and (Code <> ESysEINPROGRESS) and (Code <> ESysEINTR) then
  {$else}
  Pending := WinSock2.connect(ASock, AAddr^.ai_addr,
    Integer(AAddr^.ai_addrlen)) = SOCKET_ERROR;
  if Pending then Code := WSAGetLastError else Code := 0;
  if Pending and (Code <> WSAEWOULDBLOCK) then
  {$endif}
  begin
    CloseSocketHandle(ASock);
    ASock := WSSocketInvalid;
    AErr := Format('%s (%d)', [SysErrorMessage(Code), Code]);
    Exit;
  end;
  if Pending then Result := 0 else Result := 1;
end;

// Wait for any active connect slot to become writable/failed. Returns
// ready mask in AReady[0..ACount-1], and AErrCode = 0 on success/EINTR
// or the OS error code on failure.
function WaitConnectSlots(const ASlots: array of TRaceSlot; ACount: Integer;
  ATimeoutMs: Integer; out AReady: array of Boolean;
  out AErrCode: Integer): Boolean;
var
  I, R: Integer;
  {$ifdef UNIX}
  PFDs: array[0..MaxRaceSlots - 1] of TPollFd;
  {$else}
  WriteSet, ExceptSet: TFDSet;
  TV: TTimeVal;
  PTV: PTimeVal;
  {$endif}
begin
  Result := True;
  AErrCode := 0;
  for I := 0 to ACount - 1 do AReady[I] := False;
  {$ifdef UNIX}
  for I := 0 to ACount - 1 do
  begin
    PFDs[I].fd := ASlots[I].Sock;
    PFDs[I].events := POLLOUT;
    PFDs[I].revents := 0;
  end;
  R := FpPoll(@PFDs[0], ACount, ATimeoutMs);
  if R < 0 then
  begin
    AErrCode := fpGetErrno;
    if AErrCode = ESysEINTR then
    begin
      AErrCode := 0;
      Exit(True);
    end;
    Exit(False);
  end;
  if R > 0 then
    for I := 0 to ACount - 1 do
      AReady[I] := (PFDs[I].revents and
        (POLLOUT or POLLERR or POLLHUP or POLLNVAL)) <> 0;
  {$else}
  WriteSet.fd_count := DWORD(ACount);
  ExceptSet.fd_count := DWORD(ACount);
  for I := 0 to ACount - 1 do
  begin
    WriteSet.fd_array[I] := ASlots[I].Sock;
    ExceptSet.fd_array[I] := ASlots[I].Sock;
  end;
  PTV := nil;
  if ATimeoutMs >= 0 then
  begin
    TV.tv_sec := ATimeoutMs div 1000;
    TV.tv_usec := (ATimeoutMs mod 1000) * 1000;
    PTV := @TV;
  end;
  R := WinSock2.select(0, nil, @WriteSet, @ExceptSet, PTV);
  if R = SOCKET_ERROR then
  begin
    AErrCode := WSAGetLastError;
    Exit(False);
  end;
  if R > 0 then
    for I := 0 to ACount - 1 do
      AReady[I] := WinSock2.FD_ISSET(ASlots[I].Sock, WriteSet) or
        WinSock2.FD_ISSET(ASlots[I].Sock, ExceptSet);
  {$endif}
end;

function IsTransientWaitError(AErrCode: Integer): Boolean;
begin
  {$ifdef UNIX}
  Result := (AErrCode = ESysENOMEM) or (AErrCode = ESysEAGAIN);
  {$else}
  Result := AErrCode = WSAENOBUFS;
  {$endif}
end;

// Single-clock-read wait calculation so the wait cannot overshoot ADeadline
// by the gap between two monotonic clock reads.
function ComputeRaceWaitMs(ADeadline, ANextStartAt: QWord;
  AHasMore: Boolean): Integer;
var
  Now, Left, UntilNext: Int64;
  Rem: Integer;
begin
  Now := Int64(WSMonotonicMs);
  if ADeadline = WSNoDeadline then
    Rem := -1
  else
  begin
    Left := Int64(ADeadline) - Now;
    if Left <= 0 then Rem := 0
    else if Left > High(Integer) then Rem := High(Integer)
    else Rem := Integer(Left);
  end;
  if not AHasMore then Exit(Rem);
  if ANextStartAt = 0 then Exit(0);
  UntilNext := Int64(ANextStartAt) - Now;
  if UntilNext < 0 then UntilNext := 0;
  if UntilNext > High(Integer) then UntilNext := High(Integer);
  if (Rem < 0) or (UntilNext < Rem) then
    Result := Integer(UntilNext)
  else
    Result := Rem;
end;

// Default 250 ms RFC 8305 stagger, shortened to an equal-share slice when
// the remaining ConnectTimeoutMs budget would otherwise prevent untried
// fallback addresses from launching before the deadline.
function StaggerForBudget(ANow, ADeadline: QWord;
  ARemainingAddrs: Integer): QWord;
var
  Left, Share: Int64;
begin
  Result := HappyEyeballsDelayMs;
  if (ADeadline = WSNoDeadline) or (ARemainingAddrs <= 0) then Exit;
  Left := Int64(ADeadline) - Int64(ANow);
  if Left <= 0 then Exit(0);
  Share := Left div Int64(ARemainingAddrs + 1);
  if Share < HappyEyeballsDelayMs then
  begin
    if Share < 1 then Share := 1;
    Result := QWord(Share);
  end;
end;

// Advance NextStartAt after a failed attempt while still respecting the
// RFC 8305 §5 minimum launch spacing (10 ms) from the last launch.
function MinNextLaunch(ALastLaunchAt, ACurrentNext: QWord): QWord;
var
  MinAt: QWord;
begin
  if ALastLaunchAt = 0 then Exit(0);
  MinAt := ALastLaunchAt + HappyEyeballsMinDelayMs;
  if (ACurrentNext = 0) or (MinAt < ACurrentNext) then
    Result := MinAt
  else
    Result := ACurrentNext;
end;

function RaceAddresses(const AAddrs: TWSAddrArray; ADeadline: QWord;
  out AFailed: string): TWSPlatformSocket;
var
  Slots: array[0..MaxRaceSlots - 1] of TRaceSlot;
  Ready: array[0..MaxRaceSlots - 1] of Boolean;
  Active, NextIdx, St, WaitMs, I, Code, WaitErr: Integer;
  Now, LastLaunchAt, NextStartAt: QWord;
  Sock: TWSPlatformSocket;
  Err: string;
  CanStart: Boolean;
begin
  Result := WSSocketInvalid;
  AFailed := '';
  Active := 0;
  NextIdx := 0;
  LastLaunchAt := 0;
  NextStartAt := 0;
  try
    while (NextIdx < Length(AAddrs)) or (Active > 0) do
    begin
      if (ADeadline <> WSNoDeadline) and (RemainingMs(ADeadline) = 0) then
      begin
        AppendErr(AFailed, 'timed out');
        Break;
      end;

      // Launch the first attempt immediately, and subsequent attempts once
      // NextStartAt has elapsed (250 ms stagger normally, shortened when
      // budget is tight or a previous attempt failed, with >= 10 ms spacing
      // from LastLaunchAt per RFC 8305 §5).
      while (NextIdx < Length(AAddrs)) and (Active < MaxRaceSlots) and
            ((ADeadline = WSNoDeadline) or (RemainingMs(ADeadline) > 0)) and
            ((LastLaunchAt = 0) or (WSMonotonicMs >= NextStartAt)) do
      begin
        St := StartAttempt(AAddrs[NextIdx], Sock, Err);
        Inc(NextIdx);
        Now := WSMonotonicMs;
        if St = 1 then
        begin
          Result := Sock;
          Exit;
        end
        else if St = 0 then
        begin
          Slots[Active].Sock := Sock;
          Inc(Active);
          LastLaunchAt := Now;
          NextStartAt := Now + StaggerForBudget(Now, ADeadline,
            Length(AAddrs) - NextIdx);
        end
        else
        begin
          AppendErr(AFailed, Err);
          if LastLaunchAt <> 0 then
            NextStartAt := MinNextLaunch(LastLaunchAt, NextStartAt);
        end;
      end;

      if Active = 0 then
      begin
        if NextIdx >= Length(AAddrs) then Break;
        WaitMs := ComputeRaceWaitMs(ADeadline, NextStartAt, True);
        if WaitMs > 0 then Sleep(WaitMs);
        Continue;
      end;

      CanStart := (NextIdx < Length(AAddrs)) and (Active < MaxRaceSlots);
      WaitMs := ComputeRaceWaitMs(ADeadline, NextStartAt, CanStart);
      if not WaitConnectSlots(Slots, Active, WaitMs, Ready, WaitErr) then
      begin
        if IsTransientWaitError(WaitErr) then
        begin
          WaitMs := RemainingMs(ADeadline);
          if WaitMs = 0 then
          begin
            AppendErr(AFailed, 'timed out');
            Break;
          end;
          if (WaitMs < 0) or (WaitMs > HappyEyeballsMinDelayMs) then
            WaitMs := HappyEyeballsMinDelayMs;
          Sleep(WaitMs);
          Continue;
        end;
        AppendErr(AFailed, Format('readiness wait failed (%d)', [WaitErr]));
        Break;
      end;

      I := 0;
      while I < Active do
      begin
        if not Ready[I] then
        begin
          Inc(I);
          Continue;
        end;
        Code := PendingConnectError(Slots[I].Sock);
        if Code = 0 then
        begin
          Result := Slots[I].Sock;
          Slots[I].Sock := WSSocketInvalid;
          Exit;
        end;
        AppendErr(AFailed, Format('%s (%d)', [SysErrorMessage(Code), Code]));
        CloseSocketHandle(Slots[I].Sock);
        Dec(Active);
        if I < Active then
        begin
          Slots[I] := Slots[Active];
          Ready[I] := Ready[Active];
        end;
        // Shorten the stagger to the RFC 8305 §5 minimum spacing even if
        // another socket is still pending so untried fallbacks start soon.
        NextStartAt := MinNextLaunch(LastLaunchAt, NextStartAt);
      end;
    end;
  finally
    for I := 0 to Active - 1 do
      if Slots[I].Sock <> WSSocketInvalid then
        CloseSocketHandle(Slots[I].Sock);
  end;
end;

function FinalizeWinner(ASock: TWSPlatformSocket; const ALabel,
  AFailed: string): TWSPlatformSocket;
var
  Why: string;
begin
  if ASock <> WSSocketInvalid then
  begin
    if not SetNonBlocking(ASock, False) then
    begin
      CloseSocketHandle(ASock);
      raise EWSClientConnect.Create('cannot make the socket blocking again');
    end;
    ConfigureClientSocket(ASock);
    Exit(ASock);
  end;
  Why := AFailed;
  if Why = '' then Why := 'no address';
  raise EWSClientConnect.CreateFmt('connect to %s failed: %s', [ALabel, Why]);
end;

function WSClientResolveAndConnect(const AUrl: TWSUrl;
  ATimeoutMs: Integer): TWSPlatformSocket;
var
  Hints: TWSAddrInfo;
  Info: PWSAddrInfo;
  Addrs: TWSAddrArray;
  Host, Service: AnsiString;
  Failed: string;
  Code: LongInt;
begin
  {$ifdef WINDOWS}
  EnsureWinSockInitialized;
  {$endif}
  FillChar(Hints, SizeOf(Hints), 0);
  Hints.ai_family := AF_UNSPEC;
  Hints.ai_socktype := SOCK_STREAM;
  Hints.ai_protocol := IPPROTO_TCP;
  if AUrl.IPv6Literal then Hints.ai_flags := WSAiNumericHost;
  Host := AnsiString(AUrl.Host);
  Service := AnsiString(IntToStr(AUrl.Port));
  Info := nil;
  Code := C_getaddrinfo(PAnsiChar(Host), PAnsiChar(Service), @Hints, Info);
  if (Code <> 0) and AUrl.IPv6Literal then
    raise EWSClientConnect.CreateFmt('bad IPv6 literal [%s]: %s',
      [AUrl.Host, ResolveErrorText(Code)]);
  if Code <> 0 then
    raise EWSClientConnect.CreateFmt('cannot resolve %s: %s',
      [AUrl.Host, ResolveErrorText(Code)]);

  Result := WSSocketInvalid;
  Failed := '';
  try
    Addrs := InterleaveAddresses(Info);
    if Length(Addrs) > 0 then
      Result := RaceAddresses(Addrs, DeadlineAfter(ATimeoutMs), Failed);
  finally
    C_freeaddrinfo(Info);
  end;
  Result := FinalizeWinner(Result, AUrl.Authority, Failed);
end;

function WSClientConnectEndpoints(const AHosts: array of string;
  const APorts: array of Word; ATimeoutMs: Integer): TWSPlatformSocket;
var
  Hints: TWSAddrInfo;
  Infos: array of PWSAddrInfo;
  Addrs: TWSAddrArray;
  Host, Service: AnsiString;
  Failed: string;
  I, Count, AddrCount: Integer;
  Cur: PWSAddrInfo;
begin
  {$ifdef WINDOWS}
  EnsureWinSockInitialized;
  {$endif}
  Count := Length(AHosts);
  if Count <> Length(APorts) then
    raise EWSClientConnect.Create('mismatched host/port endpoint counts');
  FillChar(Hints, SizeOf(Hints), 0);
  Hints.ai_family := AF_UNSPEC;
  Hints.ai_socktype := SOCK_STREAM;
  Hints.ai_protocol := IPPROTO_TCP;
  SetLength(Infos, Count);
  for I := 0 to Count - 1 do Infos[I] := nil;
  Addrs := nil;
  AddrCount := 0;
  Result := WSSocketInvalid;
  Failed := '';
  try
    for I := 0 to Count - 1 do
    begin
      Host := AnsiString(AHosts[I]);
      Service := AnsiString(IntToStr(APorts[I]));
      if C_getaddrinfo(PAnsiChar(Host), PAnsiChar(Service), @Hints,
          Infos[I]) = 0 then
      begin
        Cur := Infos[I];
        while Cur <> nil do
        begin
          SetLength(Addrs, AddrCount + 1);
          Addrs[AddrCount] := Cur;
          Inc(AddrCount);
          Cur := Cur^.ai_next;
        end;
      end;
    end;
    if AddrCount > 0 then
      Result := RaceAddresses(Addrs, DeadlineAfter(ATimeoutMs), Failed);
  finally
    for I := 0 to Count - 1 do
      if Infos[I] <> nil then C_freeaddrinfo(Infos[I]);
  end;
  Result := FinalizeWinner(Result, 'endpoints', Failed);
end;

end.
