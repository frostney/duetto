unit WS.Transport.Iocp.Native;

// Low-level Win32/Win64 WinSock2 and IOCP bindings plus socket-bind
// and batched completion-dequeue helpers shared by WS.Transport.Iocp.

{$I WS.Shared.inc}

interface

{$ifdef WINDOWS}

uses
  SysUtils,
  Windows,

  WinSock2,
  WS.Transport;

const
  WSA_FLAG_OVERLAPPED = $00000001;
  SO_UPDATE_ACCEPT_CONTEXT = $700B;
  WinErrorIoPending = 997;
  WinWaitTimeout = 258;
  SdSend = 1; // shutdown(): SD_SEND
  SO_EXCLUSIVEADDRUSE = Integer(not DWORD(SO_REUSEADDR));
  InfiniteWait = DWORD($FFFFFFFF);
  IocpBatchSize = 64;
  AcceptAddressLength = SizeOf(TSockAddrIn6) + 16;

type
  PWSIocpBuffer = ^TWSIocpBuffer;
  TWSIocpBuffer = record
    Len: DWORD;
    Buf: PAnsiChar;
  end;

  POverlappedEntry = ^TOverlappedEntry;
  TOverlappedEntry = record
    lpCompletionKey: PtrUInt;
    lpOverlapped: POverlapped;
    Internal: PtrUInt;
    dwNumberOfBytesTransferred: DWORD;
  end;

  TWSIocpEntryArray = array[0..IocpBatchSize - 1] of TOverlappedEntry;

  // Heap-allocated AcceptEx overlapped and address storage so Destroy can
  // retain it if a persistent dequeue failure leaves cancellation unconfirmed.
  PWSIocpAcceptOp = ^TWSIocpAcceptOp;
  TWSIocpAcceptOp = record
    Overlapped: TOverlapped;
    Buffer: array[0..(2 * AcceptAddressLength) - 1] of Byte;
  end;

// FPC 3.2.2's Windows headers are incomplete across Win32/Win64. Keep
// the small overlapped surface local and bind every export explicitly.
function C_WSASocketW(AFamily, ASocketType, AProtocol: Integer;
  AProtocolInfo: Pointer; AGroup, AFlags: DWORD): TSocket; stdcall;
  external WINSOCK2_DLL name 'WSASocketW';
// AcceptEx is a static export of mswsock.dll; direct import works
// identically on Win32 and Win64 without SIO_GET_EXTENSION_FUNCTION_POINTER.
function C_AcceptEx(AListenSocket, AAcceptSocket: TSocket;
  AOutputBuffer: Pointer; AReceiveDataLength, ALocalAddressLength,
  ARemoteAddressLength: DWORD; ABytesReceived: PDWORD;
  AOverlapped: POverlapped): BOOL; stdcall;
  external 'mswsock.dll' name 'AcceptEx';
function C_WSARecv(ASocket: TSocket; ABuffers: PWSIocpBuffer;
  ABufferCount: DWORD; ABytesReceived, AFlags: PDWORD;
  AOverlapped: POverlapped; ACompletionRoutine: Pointer): Integer; stdcall;
  external WINSOCK2_DLL name 'WSARecv';
function C_WSASend(ASocket: TSocket; ABuffers: PWSIocpBuffer;
  ABufferCount: DWORD; ABytesSent: PDWORD; AFlags: DWORD;
  AOverlapped: POverlapped; ACompletionRoutine: Pointer): Integer; stdcall;
  external WINSOCK2_DLL name 'WSASend';
function C_shutdown(ASocket: TSocket; AHow: Integer): Integer; stdcall;
  external WINSOCK2_DLL name 'shutdown';
function C_CancelIoEx(AFile: THandle; AOverlapped: POverlapped): BOOL;
  stdcall; external 'kernel32.dll' name 'CancelIoEx';
function C_CreateIoCompletionPort(AFileHandle, AExistingPort: THandle;
  ACompletionKey: PtrUInt; AConcurrentThreads: DWORD): THandle; stdcall;
  external 'kernel32.dll' name 'CreateIoCompletionPort';
function C_GetQueuedCompletionStatus(ACompletionPort: THandle;
  var ABytesTransferred: DWORD; var ACompletionKey: PtrUInt;
  out AOverlapped: POverlapped; ATimeout: DWORD): BOOL; stdcall;
  external 'kernel32.dll' name 'GetQueuedCompletionStatus';
function C_PostQueuedCompletionStatus(ACompletionPort: THandle;
  ABytesTransferred: DWORD; ACompletionKey: PtrUInt;
  AOverlapped: POverlapped): BOOL; stdcall;
  external 'kernel32.dll' name 'PostQueuedCompletionStatus';

// Create, configure (SO_EXCLUSIVEADDRUSE), bind, and listen on the
// listener socket for ABind/APort. Resolves port 0 via getsockname.
function WSIocpCreateListenSocket(APort: Word; const ABind: TWSBindAddress;
  out AFamily: Integer; out AResolvedPort: Word): TSocket;

// Dequeue up to IocpBatchSize completion entries using
// GetQueuedCompletionStatusEx (falling back to GetQueuedCompletionStatus).
// Sets APortBroken on a non-timeout error with no dequeued completion.
// After such an error shutdown can still drain cancellations one by one.
function WSIocpDequeueBatch(ACompletionPort: THandle; ATimeout: DWORD;
  out AEntries: TWSIocpEntryArray; out ASingleSucceeded: Boolean;
  out AUsedBatchApi: Boolean; out APortBroken: Boolean;
  AAllowBatch: Boolean = True): ULONG;

// Post a completion packet with one retry on transient quota exhaustion.
function WSIocpPostRetry(ACompletionPort: THandle; AKey: PtrUInt;
  AOverlapped: POverlapped): Boolean;

// Wake ACompletionPort when AWasEmpty or a prior wake failed both retries.
procedure WSIocpWakeIfNeeded(ACompletionPort: THandle; AKey: PtrUInt;
  AWasEmpty: Boolean; var ARetryNeeded: LongInt);

// Force-reset a socket (SO_LINGER 0 + CancelIoEx) so stalled peer sends
// do not outlive the close-drain budget.
procedure WSIocpAbortSocket(ASocket: TSocket);

// Arm an overlapped AcceptEx on AListenSocket; retries transient backlog
// resets (WSAECONNRESET/WSAECONNABORTED). Returns True when armed.
function WSIocpArmAccept(AListenSocket: TSocket; AFamily: Integer;
  ABuffer: Pointer; AOverlapped: POverlapped;
  out AAcceptSocket: TSocket): Boolean;

// Finalize an AcceptEx socket (SO_UPDATE_ACCEPT_CONTEXT, TCP_NODELAY)
// and read its peer IP literal and port. Returns False if
// SO_UPDATE_ACCEPT_CONTEXT failed.
function WSIocpFinishAccept(AAcceptedSocket, AListenSocket: TSocket;
  out AAddr: string; out APort: Word): Boolean;

// Shorten ATimeout while a post wake, accept backoff, or deadline is live.
function WSIocpBoundWait(ATimeout: DWORD; AHadPostWake,
  AHasAcceptBackoff: Boolean; ATimedCount: Integer;
  AAcceptBackoffMs, ADeadlinePollMs: DWORD): DWORD;

// Interpret per-entry completion status for both batch GQCSEx and single GQCS.
function WSIocpEntrySucceeded(AUsedBatch, ASingleSucceeded: Boolean;
  ACompletionKey, APostKey, ASendReadyKey: PtrUInt;
  AOverlapped: POverlapped): Boolean;

// Allocate independent AcceptEx storage and release it only once no accept
// remains pending on the completion port.
function WSIocpAllocAcceptOp: PWSIocpAcceptOp;
procedure WSIocpReleaseAcceptOp(var AOp: PWSIocpAcceptOp; APending: Boolean);

{$ifdef DUETTO_TRANSPORT_TEST}
var
  WSIocpLastAcceptOpFreed: Boolean;
{$endif}

{$endif}

implementation

{$ifdef WINDOWS}

type
  TGetQueuedCompletionStatusExFn = function(ACompletionPort: THandle;
    AEntries: POverlappedEntry; ACount: ULONG; var ANumEntriesRemoved: ULONG;
    ATimeout: DWORD; AAlertable: BOOL): BOOL; stdcall;

var
  C_GetQueuedCompletionStatusEx: TGetQueuedCompletionStatusExFn;
  GQCSExResolved: Boolean;

procedure EnsureGQCSEx;
var
  Kernel32: HMODULE;
  Proc: Pointer;
begin
  if GQCSExResolved then Exit;
  GQCSExResolved := True;
  Kernel32 := GetModuleHandle('kernel32.dll');
  if Kernel32 <> 0 then
  begin
    Proc := GetProcAddress(Kernel32, 'GetQueuedCompletionStatusEx');
    C_GetQueuedCompletionStatusEx := TGetQueuedCompletionStatusExFn(Proc);
  end;
end;

function WSIocpPostRetry(ACompletionPort: THandle; AKey: PtrUInt;
  AOverlapped: POverlapped): Boolean;
begin
  Result := False;
  if ACompletionPort = 0 then Exit;
  if C_PostQueuedCompletionStatus(ACompletionPort, 0, AKey, AOverlapped) then
    Exit(True);
  Result := C_PostQueuedCompletionStatus(ACompletionPort, 0, AKey, AOverlapped);
end;

procedure WSIocpWakeIfNeeded(ACompletionPort: THandle; AKey: PtrUInt;
  AWasEmpty: Boolean; var ARetryNeeded: LongInt);
begin
  if AWasEmpty or (InterLockedExchange(ARetryNeeded, 0) <> 0) then
    if not WSIocpPostRetry(ACompletionPort, AKey, nil) then
      InterLockedExchange(ARetryNeeded, 1);
end;

function WSIocpCreateListenSocket(APort: Word; const ABind: TWSBindAddress;
  out AFamily: Integer; out AResolvedPort: Word): TSocket;
var
  Address: TSockAddrIn;
  Address6: TSockAddrIn6;
  AddressLength: Integer;
  One: Integer;
  Bound: Boolean;
begin
  if ABind.Family = wbfInet6 then AFamily := AF_INET6 else AFamily := AF_INET;
  Result := C_WSASocketW(AFamily, SOCK_STREAM, IPPROTO_TCP,
    nil, 0, WSA_FLAG_OVERLAPPED);
  if Result = INVALID_SOCKET then
    raise Exception.CreateFmt('WSASocketW() failed (%d)', [WSAGetLastError]);
  try
    // Windows SO_REUSEADDR permits hostile duplicate binds (unlike its
    // POSIX use); exclusive binding is the hardened server default.
    One := 1;
    WinSock2.setsockopt(Result, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
      @One, SizeOf(One));

    if ABind.Family = wbfInet6 then
    begin
      FillChar(Address6, SizeOf(Address6), 0);
      Address6.sin6_family := AF_INET6;
      Address6.sin6_port := htons(APort);
      Move(ABind.Bytes[0], Address6.sin6_addr, 16);
      Bound := WinSock2.bind(Result, @Address6, SizeOf(Address6)) = 0;
    end
    else
    begin
      FillChar(Address, SizeOf(Address), 0);
      Address.sin_family := AF_INET;
      Address.sin_port := htons(APort);
      Move(ABind.Bytes[0], Address.sin_addr, 4); // all zero = INADDR_ANY
      Bound := WinSock2.bind(Result, @Address, SizeOf(Address)) = 0;
    end;
    if not Bound then
    begin
      if ABind.Family = wbfAny then
        raise Exception.CreateFmt('bind to port %d failed (%d)',
          [APort, WSAGetLastError]);
      raise Exception.CreateFmt('bind to %s port %d failed (%d)',
        [ABind.Text, APort, WSAGetLastError]);
    end;
    if WinSock2.listen(Result, 511) <> 0 then
      raise Exception.CreateFmt('listen() failed (%d)', [WSAGetLastError]);

    if ABind.Family = wbfInet6 then
    begin
      AddressLength := SizeOf(Address6);
      if WinSock2.getsockname(Result, PSockAddr(@Address6)^,
          AddressLength) <> 0 then
        raise Exception.CreateFmt('getsockname() failed (%d)', [WSAGetLastError]);
      AResolvedPort := ntohs(Address6.sin6_port);
    end
    else
    begin
      AddressLength := SizeOf(Address);
      if WinSock2.getsockname(Result, Address, AddressLength) <> 0 then
        raise Exception.CreateFmt('getsockname() failed (%d)', [WSAGetLastError]);
      AResolvedPort := ntohs(Address.sin_port);
    end;
  except
    WinSock2.closesocket(Result);
    raise;
  end;
end;

function WSIocpDequeueBatch(ACompletionPort: THandle; ATimeout: DWORD;
  out AEntries: TWSIocpEntryArray; out ASingleSucceeded: Boolean;
  out AUsedBatchApi: Boolean; out APortBroken: Boolean;
  AAllowBatch: Boolean): ULONG;
var
  Bytes: DWORD;
  Key: PtrUInt;
  Ovl: POverlapped;
begin
  EnsureGQCSEx;
  Result := 0;
  ASingleSucceeded := True;
  APortBroken := False;
  if AAllowBatch and Assigned(C_GetQueuedCompletionStatusEx) then
  begin
    AUsedBatchApi := True;
    if not C_GetQueuedCompletionStatusEx(ACompletionPort, @AEntries[0],
        IocpBatchSize, Result, ATimeout, False) then
    begin
      if GetLastError <> WinWaitTimeout then APortBroken := True;
      Result := 0;
    end;
    Exit;
  end;
  AUsedBatchApi := False;
  Bytes := 0;
  Key := 0;
  Ovl := nil;
  ASingleSucceeded := C_GetQueuedCompletionStatus(ACompletionPort, Bytes,
    Key, Ovl, ATimeout);
  if (not ASingleSucceeded) and (Ovl = nil) then
  begin
    if GetLastError <> WinWaitTimeout then APortBroken := True;
    Exit;
  end;
  AEntries[0].lpCompletionKey := Key;
  AEntries[0].lpOverlapped := Ovl;
  AEntries[0].Internal := 0;
  AEntries[0].dwNumberOfBytesTransferred := Bytes;
  Result := 1;
end;

procedure WSIocpAbortSocket(ASocket: TSocket);
var
  Linger: TLinger;
begin
  if ASocket = INVALID_SOCKET then Exit;
  Linger.l_onoff := 1;
  Linger.l_linger := 0;
  WinSock2.setsockopt(ASocket, SOL_SOCKET, SO_LINGER, @Linger, SizeOf(Linger));
  C_CancelIoEx(THandle(ASocket), nil);
end;

function WSIocpArmAccept(AListenSocket: TSocket; AFamily: Integer;
  ABuffer: Pointer; AOverlapped: POverlapped;
  out AAcceptSocket: TSocket): Boolean;
var
  Bytes: DWORD;
  Err: Integer;
begin
  Result := False;
  AAcceptSocket := INVALID_SOCKET;
  repeat
    AAcceptSocket := C_WSASocketW(AFamily, SOCK_STREAM, IPPROTO_TCP,
      nil, 0, WSA_FLAG_OVERLAPPED);
    if AAcceptSocket = INVALID_SOCKET then Exit;
    FillChar(AOverlapped^, SizeOf(TOverlapped), 0);
    FillChar(ABuffer^, 2 * AcceptAddressLength, 0);
    Bytes := 0;
    if C_AcceptEx(AListenSocket, AAcceptSocket, ABuffer, 0,
        AcceptAddressLength, AcceptAddressLength, @Bytes, AOverlapped) then
      Exit(True);
    Err := WSAGetLastError;
    if Err = WinErrorIoPending then Exit(True);
    WinSock2.closesocket(AAcceptSocket);
    AAcceptSocket := INVALID_SOCKET;
    if (Err <> WSAECONNRESET) and (Err <> WSAECONNABORTED) then Exit;
  until False;
end;

function WSIocpFinishAccept(AAcceptedSocket, AListenSocket: TSocket;
  out AAddr: string; out APort: Word): Boolean;
var
  Buf: array[0..127] of Byte;
  Len, One: Integer;
  SA: PSockAddrIn;
  SA6: PSockAddrIn6;
  B4: PByte;
  B6: array[0..15] of Byte;
begin
  AAddr := '';
  APort := 0;
  if WinSock2.setsockopt(AAcceptedSocket, SOL_SOCKET,
      SO_UPDATE_ACCEPT_CONTEXT, @AListenSocket,
      SizeOf(AListenSocket)) <> 0 then
    Exit(False);
  One := 1;
  WinSock2.setsockopt(AAcceptedSocket, IPPROTO_TCP, TCP_NODELAY,
    @One, SizeOf(One));
  Result := True;
  Len := SizeOf(Buf);
  if WinSock2.getpeername(AAcceptedSocket, PSockAddr(@Buf[0])^, Len) <> 0 then Exit;
  if Len < SizeOf(Word) then Exit;
  SA := @Buf[0];
  if (SA^.sin_family = AF_INET) and (Len >= SizeOf(TSockAddrIn)) then
  begin
    B4 := @SA^.sin_addr;
    AAddr := WSFormatIPv4(B4[0], B4[1], B4[2], B4[3]);
    APort := ntohs(SA^.sin_port);
  end
  else if (SA^.sin_family = AF_INET6) and (Len >= SizeOf(TSockAddrIn6)) then
  begin
    SA6 := @Buf[0];
    Move(SA6^.sin6_addr, B6[0], 16);
    AAddr := WSFormatIPv6(B6);
    APort := ntohs(SA6^.sin6_port);
  end;
end;

function WSIocpBoundWait(ATimeout: DWORD; AHadPostWake,
  AHasAcceptBackoff: Boolean; ATimedCount: Integer;
  AAcceptBackoffMs, ADeadlinePollMs: DWORD): DWORD;
begin
  if AHadPostWake then Exit(0);
  Result := ATimeout;
  if AHasAcceptBackoff then
    if (Result = InfiniteWait) or (Result > AAcceptBackoffMs) then
      Result := AAcceptBackoffMs;
  if ATimedCount <= 0 then Exit;
  if (Result = InfiniteWait) or (Result > ADeadlinePollMs) then
    Result := ADeadlinePollMs;
end;

function WSIocpEntrySucceeded(AUsedBatch, ASingleSucceeded: Boolean;
  ACompletionKey, APostKey, ASendReadyKey: PtrUInt;
  AOverlapped: POverlapped): Boolean;
begin
  if not AUsedBatch then Exit(ASingleSucceeded);
  if (ACompletionKey = APostKey) or (ACompletionKey = ASendReadyKey) or
     (AOverlapped = nil) then
    Exit(True);
  Result := (AOverlapped^.Internal and $80000000) = 0;
end;

function WSIocpAllocAcceptOp: PWSIocpAcceptOp;
begin
  New(Result);
  FillChar(Result^, SizeOf(Result^), 0);
end;

procedure WSIocpReleaseAcceptOp(var AOp: PWSIocpAcceptOp; APending: Boolean);
begin
  if AOp = nil then Exit;
  if not APending then
    Dispose(AOp);
  {$ifdef DUETTO_TRANSPORT_TEST}
  WSIocpLastAcceptOpFreed := not APending;
  {$endif}
  AOp := nil;
end;

{$endif}

end.
