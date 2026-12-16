unit WS.Transport.NetworkFramework;

// macOS transport: Network.framework via its C API (ADR-0002),
// implementing the WS.Transport completion contract natively —
// nw_listener/nw_connection are completion-shaped, so submits map
// straight onto sends/receives with completion blocks.
//
// Concurrency (ADR-0003): one serial dispatch queue per connection;
// listener events on their own serial queue. Per-connection completions
// are serialized by the queue; different connections run concurrently.
//
// FPC 3.2.2 has no C-blocks support, so this unit hand-rolls the stable
// blocks ABI (clang BlockImplementation.txt): a block literal is
// {isa, flags, reserved, invoke, descriptor, captures...}; the runtime
// may Block_copy it (byte copy — we set no copy/dispose helpers and
// capture only plain pointers whose lifetime we control).
//
// Lifecycle: nw callbacks can still be queued when the session lets go
// of a connection, so SubmitClose defers the actual free to the
// nw_connection cancelled state — the final event on the connection's
// queue, after which no callback can fire. Server TLS arrives natively:
// sec_protocol_options + a SecIdentity imported from PKCS#12.

{$I WS.Shared.inc}

interface

{$ifdef DARWIN}

uses
  syncobjs,
  SysUtils,

  WS.Transport,
  WS.Transport.ConnMap,
  WS.Transport.TlsServer;

type
  // Hand-rolled C-blocks ABI (see the unit comment). Interface-visible
  // only so connection/transport objects can embed block storage.
  PWSBlockDescriptor = ^TWSBlockDescriptor;
  TWSBlockDescriptor = record
    Reserved: NativeUInt;
    Size: NativeUInt;
  end;

  PWSBlock = ^TWSBlock;
  TWSBlock = record
    Isa: Pointer;
    Flags: Int32;
    Reserved: Int32;
    Invoke: CodePointer;
    Descriptor: PWSBlockDescriptor;
    Ctx: Pointer;              // single plain-pointer capture
  end;

  TWSNetworkFrameworkTransport = class;
  TWSNwConn = class;

  PWSNwSendSlot = ^TWSNwSendSlot;
  TWSNwSendSlot = record
    Conn: TWSNwConn;
    Bytes: NativeInt;
    SlotIndex: Byte;
    Block: TWSBlock;
  end;

  TWSNwConn = class(TWSTransportConn)
  private
    FTransport: TWSNetworkFrameworkTransport;
    FNw: Pointer;              // nw_connection_t (+1)
    FQueue: Pointer;           // serial dispatch queue (+1)
    FDrainTimer: Pointer;      // cancellable dispatch_source_t timer (nil when idle)
    FStateBlock: TWSBlock;
    FRecvBlock: TWSBlock;
    FDrainTimerBlock: TWSBlock;
    FSendSlots: array[0..7] of TWSNwSendSlot;
    FSendUsedMask: Byte;       // bitmask of in-flight send slots (0..7)
    FInFlightCount: Integer;   // count of outstanding nw_connection_send calls
    FInFlightBytes: NativeInt; // total bytes currently handed to nw_connection_send
    FSendBlocked: Boolean;     // last send hit slot/byte cap; owe OnSendReady
    FLiveIndex: Integer;       // own slot in FTransport.FLive (-1 if untracked)
    // Atomic 0/1 flags: written by Shutdown from the calling thread and
    // read/written by callbacks on this connection's serial dispatch queue.
    FDead: LongInt;            // SubmitClose/Shutdown called; drop everything
    FClosedNotified: LongInt;  // OnClosed fired (or suppressed by Shutdown)
    function IsDead: Boolean; inline;
    procedure MarkDead; inline;
    function IsClosedNotified: Boolean; inline;
    function ClaimCloseNotify: Boolean; inline;
    function AllocSendSlot(ALen: NativeInt): Integer;
    procedure SendOnSlot(ASlotIdx: Integer; AData: Pointer; ALen: NativeInt);
    procedure ArmReceive;
    procedure ArmDrainDeadline;
    procedure CancelDrainTimer;
    procedure RemoteClosed;
  public
    function SubmitSend(P: PByte; ALen: NativeInt): NativeInt; override;
    function SupportsGather: Boolean; override;
    function SubmitSendV(AFirst: PByte; AFirstLen: NativeInt; ASecond: PByte;
      ASecondLen: NativeInt): NativeInt; override;
    function PendingBytes: NativeInt; override;
    procedure SubmitClose; override;
  end;

  TWSNetworkFrameworkTransport = class(TWSTransport)
  private
    FListener: Pointer;        // nw_listener_t
    FParams: Pointer;          // nw_parameters_t
    FListenerQueue: Pointer;
    FStopSem: Pointer;
    FReadySem: Pointer;
    FDrainSem: Pointer;
    FListenerDoneSem: Pointer;
    FTlsIdentity: Pointer;     // sec_identity_t
    FTlsEnabled: Boolean;
    FBind: TWSBindAddress;
    FDrainDeadlineMs: Integer; // close-drain budget (see the default)
    FTempKeychain: Pointer;    // private import keychain (see LoadIdentity)
    FListenerState: Integer;
    FListenerWasReady: Boolean;
    FListenerFailed: LongInt;  // atomic 0/1; published before FStopping
    FReloading: Boolean;
    FActive: LongInt;          // live nw connections (finalize pending)
    FPostsPending: LongInt;    // SubmitPost deliveries not yet completed
    FOpen: Boolean;            // accepts refused until the session wires up
    FShutdownDone: Boolean;
    FLive: array of TWSNwConn; // for Shutdown's cancel sweep
    FLiveCount: Integer;
    FById: TWSConnMap;         // O(1) id -> conn lookup under FLiveLock
    FLiveLock: TCriticalSection;
    FReloadLock: TCriticalSection;
    FListenerStateBlock: TWSBlock;
    FNewConnBlock: TWSBlock;
    FTlsBlock: TWSBlock;
    FTcpBlock: TWSBlock;
    procedure LoadIdentity(const APath, APassphrase: string;
      out AIdentity, AKeychain: Pointer);
    procedure StartListener(APort: Word);
    procedure CancelListener;
    function FindLiveById(AConnId: NativeUInt): TWSNwConn;
    procedure StartAndTrack(AConn: TWSNwConn);
    procedure LiveUntrack(AConn: TWSNwConn);
    procedure ConnFinalized(AConn: TWSNwConn);
    procedure PostDone;
  public
    // ABindAddress: '' = every interface; an IPv4 or IPv6 literal binds
    // that address as the listener's local endpoint (see
    // WSParseBindAddress, which raises on anything else — nw_endpoint
    // would happily resolve a hostname, so it is never handed one).
    constructor Create(APort: Word; const ATls: TWSTransportTls;
      const ABindAddress: string = '');
    destructor Destroy; override;
    procedure Run(ATimeoutMs: Integer = -1); override;
    procedure Stop; override;
    function PostTargetReady(AConnId: NativeUInt): Boolean; override;
    procedure Open; override;
    procedure Shutdown; override;
    procedure ReloadTls(const APkcs12Path, APassphrase: string); override;
    procedure SubmitPost(AConnId: NativeUInt; AData: Pointer); override;
  end;

{$endif}

implementation

{$ifdef DARWIN}

uses
  BaseUnix,
  Classes;

{$linkframework Network}
{$linkframework Security}
{$linkframework CoreFoundation}

// ---------------------------------------------------------------------------
// C bindings: libdispatch, Network.framework, Security, CoreFoundation
// ---------------------------------------------------------------------------

type
  PNatUInt = ^NativeUInt;

const
  DISPATCH_TIME_FOREVER = UInt64($FFFFFFFFFFFFFFFF);
  NsPerMs = Int64(1000000);
  // Default for how long a close may wait behind an in-flight send
  // before the connection is cancelled regardless. The deferral exists
  // so the final bytes (a close frame) reach a peer that is reading; a
  // peer that is not reading never completes that send, and without a
  // bound it would pin the connection — and everything the session
  // queued behind the send — for as long as it likes. Configured
  // through TWSTransportTls.HandshakeDeadlineMs, the field the
  // fd-owning transports already reuse as their close-drain budget, so
  // the one knob means the same thing on all three; the default matches
  // theirs.
  DefaultCloseDrainDeadlineMs = 10000;
  NsPerSecond = Int64(1000000000);
  ListenerReadyTimeoutSeconds = 10;
  DrainPollMs = 100;
  LiveTableGrowth = 64;
  NwSendSlots = 8;
  NwMaxInFlightBytes = 256 * 1024;
  NwMaxReceiveLen = 256 * 1024;
  CF_STRING_ENCODING_UTF8 = $08000100;

  NW_LISTENER_STATE_READY = 2;
  NW_LISTENER_STATE_FAILED = 3;
  NW_LISTENER_STATE_CANCELLED = 4;

  NW_CONNECTION_STATE_READY = 3;
  NW_CONNECTION_STATE_FAILED = 4;
  NW_CONNECTION_STATE_CANCELLED = 5;

// C `bool` (and CoreFoundation `Boolean`) crosses this boundary as
// Pascal `Boolean`: one byte, True = 1. Never `ByteBool` — FPC passes
// ByteBool(True) as $FF, which the C ABI leaves undefined; on x86_64
// macOS nw_tcp_options_set_no_delay($FF) made the kernel hold every
// queued send until a 5-60 s TCP timer fired (issue #11).
function Dispatch_queue_create(ALabel: PAnsiChar; AAttr: Pointer): Pointer; cdecl; external name 'dispatch_queue_create';
procedure Dispatch_async(AQueue, ABlock: Pointer); cdecl; external name 'dispatch_async';
procedure Dispatch_release(AObj: Pointer); cdecl; external name 'dispatch_release';
procedure Dispatch_retain(AObj: Pointer); cdecl; external name 'dispatch_retain';
function Dispatch_semaphore_create(AValue: NativeInt): Pointer; cdecl; external name 'dispatch_semaphore_create';
function Dispatch_semaphore_wait(ASem: Pointer; ATimeout: UInt64): NativeInt; cdecl; external name 'dispatch_semaphore_wait';
function Dispatch_semaphore_signal(ASem: Pointer): NativeInt; cdecl; external name 'dispatch_semaphore_signal';
function Dispatch_time(AWhen: UInt64; ADeltaNs: Int64): UInt64; cdecl; external name 'dispatch_time';
function Dispatch_source_create(AType: Pointer; AHandle, AMask: NativeUInt;
  AQueue: Pointer): Pointer; cdecl; external name 'dispatch_source_create';
procedure Dispatch_source_set_timer(ASource: Pointer; AStart, AInterval,
  ALeeway: UInt64); cdecl; external name 'dispatch_source_set_timer';
procedure Dispatch_source_set_event_handler(ASource,
  ABlock: Pointer); cdecl; external name 'dispatch_source_set_event_handler';
procedure Dispatch_source_cancel(ASource: Pointer); cdecl; external name 'dispatch_source_cancel';
procedure Dispatch_resume(AObj: Pointer); cdecl; external name 'dispatch_resume';
function Dispatch_data_create(ABuffer: Pointer; ASize: NativeUInt;
  AQueue: Pointer; ADestructor: Pointer): Pointer; cdecl; external name 'dispatch_data_create';
function Dispatch_data_create_map(AData: Pointer; ABuffer: PPointer;
  ASize: PNatUInt): Pointer; cdecl; external name 'dispatch_data_create_map';
function Dispatch_data_get_size(AData: Pointer): NativeUInt; cdecl; external name 'dispatch_data_get_size';
function C_malloc(ASize: NativeUInt): Pointer; cdecl; external name 'malloc';
procedure C_free(APtr: Pointer); cdecl; external name 'free';
procedure C_arc4random_buf(ABuf: Pointer; ANBytes: NativeUInt); cdecl; external name 'arc4random_buf';

procedure Nw_retain(AObj: Pointer); cdecl; external name 'nw_retain';
procedure Nw_release(AObj: Pointer); cdecl; external name 'nw_release';

function Nw_parameters_create_secure_tcp(ATls, ATcp: Pointer): Pointer; cdecl; external name 'nw_parameters_create_secure_tcp';
procedure Nw_parameters_set_reuse_local_address(AParams: Pointer;
  AReuse: Boolean); cdecl; external name 'nw_parameters_set_reuse_local_address';
function Nw_tls_copy_sec_protocol_options(AOptions: Pointer): Pointer; cdecl; external name 'nw_tls_copy_sec_protocol_options';
procedure Sec_protocol_options_set_local_identity(AOptions: Pointer;
  AIdentity: Pointer); cdecl; external name 'sec_protocol_options_set_local_identity';
procedure Nw_tcp_options_set_no_delay(AOptions: Pointer;
  ANoDelay: Boolean); cdecl; external name 'nw_tcp_options_set_no_delay';

function Nw_listener_create_with_port(APort: PAnsiChar;
  AParams: Pointer): Pointer; cdecl; external name 'nw_listener_create_with_port';
function Nw_listener_create(AParams: Pointer): Pointer; cdecl; external name 'nw_listener_create';
function Nw_endpoint_create_host(AHostname, APort: PAnsiChar): Pointer; cdecl; external name 'nw_endpoint_create_host';
function Nw_connection_copy_endpoint(AConn: Pointer): Pointer; cdecl; external name 'nw_connection_copy_endpoint';
function Nw_endpoint_copy_address_string(AEndpoint: Pointer): PAnsiChar; cdecl; external name 'nw_endpoint_copy_address_string';
function Nw_endpoint_get_port(AEndpoint: Pointer): Word; cdecl; external name 'nw_endpoint_get_port';
procedure Nw_parameters_set_local_endpoint(AParams,
  AEndpoint: Pointer); cdecl; external name 'nw_parameters_set_local_endpoint';
procedure Nw_listener_set_queue(AListener, AQueue: Pointer); cdecl; external name 'nw_listener_set_queue';
procedure Nw_listener_set_state_changed_handler(AListener,
  ABlock: Pointer); cdecl; external name 'nw_listener_set_state_changed_handler';
procedure Nw_listener_set_new_connection_handler(AListener,
  ABlock: Pointer); cdecl; external name 'nw_listener_set_new_connection_handler';
procedure Nw_listener_start(AListener: Pointer); cdecl; external name 'nw_listener_start';
procedure Nw_listener_cancel(AListener: Pointer); cdecl; external name 'nw_listener_cancel';
function Nw_listener_get_port(AListener: Pointer): Word; cdecl; external name 'nw_listener_get_port';

procedure Nw_connection_set_queue(AConn, AQueue: Pointer); cdecl; external name 'nw_connection_set_queue';
procedure Nw_connection_set_state_changed_handler(AConn,
  ABlock: Pointer); cdecl; external name 'nw_connection_set_state_changed_handler';
procedure Nw_connection_start(AConn: Pointer); cdecl; external name 'nw_connection_start';
procedure Nw_connection_cancel(AConn: Pointer); cdecl; external name 'nw_connection_cancel';
procedure Nw_connection_force_cancel(AConn: Pointer); cdecl; external name 'nw_connection_force_cancel';
procedure Nw_connection_receive(AConn: Pointer; AMin, AMax: UInt32;
  ABlock: Pointer); cdecl; external name 'nw_connection_receive';
procedure Nw_connection_send(AConn, AData, AContext: Pointer;
  AComplete: Boolean; ABlock: Pointer); cdecl; external name 'nw_connection_send';

// Data symbols (extern variables) resolved at runtime via dlsym — FPC
// 3.2.2's Delphi mode has no external-variable syntax. dlsym takes the
// C-level name (dyld strips the assembler underscore itself).
function Dlsym(AHandle: Pointer; AName: PAnsiChar): Pointer; cdecl; external name 'dlsym';

const
  RTLD_DEFAULT = Pointer(-2);

var
  CtxDefaultMessage: Pointer;    // nw content context: default message
  CtxDefaultStream: Pointer;     // nw content context: default stream
  CfgDisableProtocol: Pointer;   // configure block: disable protocol
  BlockIsaStack: Pointer;        // &_NSConcreteStackBlock
  DispatchSourceTypeTimer: Pointer; // &_dispatch_source_type_timer
  DispatchDataDestructorFree: Pointer; // _dispatch_data_destructor_free
  KeyImportPassphrase: Pointer;  // kSecImportExportPassphrase
  KeyImportItemIdentity: Pointer; // kSecImportItemIdentity
  KeyImportKeychain: Pointer;    // kSecImportExportKeychain
  DictKeyCallbacks: Pointer;     // &kCFTypeDictionaryKeyCallBacks
  DictValueCallbacks: Pointer;   // &kCFTypeDictionaryValueCallBacks

function CFDataCreate(AAlloc, ABytes: Pointer;
  ALen: NativeInt): Pointer; cdecl; external name 'CFDataCreate';
function CFStringCreateWithCString(AAlloc: Pointer; AStr: PAnsiChar;
  AEncoding: UInt32): Pointer; cdecl; external name 'CFStringCreateWithCString';
function CFDictionaryCreate(AAlloc: Pointer; AKeys, AValues: PPointer;
  ANum: NativeInt; AKeyCB, AValueCB: Pointer): Pointer; cdecl; external name 'CFDictionaryCreate';
function CFArrayGetCount(AArray: Pointer): NativeInt; cdecl; external name 'CFArrayGetCount';
function CFArrayGetValueAtIndex(AArray: Pointer;
  AIndex: NativeInt): Pointer; cdecl; external name 'CFArrayGetValueAtIndex';
function CFDictionaryGetValue(ADict, AKey: Pointer): Pointer; cdecl; external name 'CFDictionaryGetValue';
function CFRetain(AObj: Pointer): Pointer; cdecl; external name 'CFRetain';
procedure CFRelease(AObj: Pointer); cdecl; external name 'CFRelease';
function SecPKCS12Import(AData, AOptions: Pointer;
  AItems: PPointer): Int32; cdecl; external name 'SecPKCS12Import';
function Sec_identity_create(AIdentity: Pointer): Pointer; cdecl; external name 'sec_identity_create';
function SecKeychainCreate(APath: PAnsiChar; APassLen: UInt32;
  APass: Pointer; APromptUser: Boolean; AInitialAccess: Pointer;
  out AKeychain: Pointer): Int32; cdecl; external name 'SecKeychainCreate';
function SecKeychainDelete(AKeychain: Pointer): Int32; cdecl; external name 'SecKeychainDelete';

procedure ResolveDataSymbols;
begin
  CtxDefaultMessage :=
    PPointer(Dlsym(RTLD_DEFAULT, '_nw_content_context_default_message'))^;
  CtxDefaultStream :=
    PPointer(Dlsym(RTLD_DEFAULT, '_nw_content_context_default_stream'))^;
  CfgDisableProtocol := PPointer(Dlsym(RTLD_DEFAULT,
    '_nw_parameters_configure_protocol_disable'))^;
  BlockIsaStack := Dlsym(RTLD_DEFAULT, '_NSConcreteStackBlock');
  DispatchSourceTypeTimer := Dlsym(RTLD_DEFAULT, '_dispatch_source_type_timer');
  DispatchDataDestructorFree :=
    PPointer(Dlsym(RTLD_DEFAULT, '_dispatch_data_destructor_free'))^;
  KeyImportPassphrase :=
    PPointer(Dlsym(RTLD_DEFAULT, 'kSecImportExportPassphrase'))^;
  KeyImportItemIdentity :=
    PPointer(Dlsym(RTLD_DEFAULT, 'kSecImportItemIdentity'))^;
  KeyImportKeychain :=
    PPointer(Dlsym(RTLD_DEFAULT, 'kSecImportExportKeychain'))^;
  DictKeyCallbacks := Dlsym(RTLD_DEFAULT, 'kCFTypeDictionaryKeyCallBacks');
  DictValueCallbacks := Dlsym(RTLD_DEFAULT, 'kCFTypeDictionaryValueCallBacks');
end;

// FPC RTL adoption for GCD threads. Dispatch callbacks arrive on
// threads FPC did not create: threadvars are allocated lazily (zeroed)
// by cthreads, but the std Text files and the ansistring
// codepage-conversion state are never initialized, so WriteLn and
// string conversions in Pascal callbacks would fail. Every trampoline
// adopts its thread on first entry. (ErrOutput binds to stdout on
// adopted threads — the ''-assign idiom has no stderr variant.)
threadvar
  GcdThreadInited: Boolean;

procedure EnsureThreadInit;
begin
  if GcdThreadInited then Exit;
  GcdThreadInited := True;
  Assign(Output, ''); Rewrite(Output);
  Assign(ErrOutput, ''); Rewrite(ErrOutput);
  Assign(Input, ''); Reset(Input);
end;

// ---------------------------------------------------------------------------
// Blocks ABI
// ---------------------------------------------------------------------------

const
  BlockDescriptor: TWSBlockDescriptor =
    (Reserved: 0; Size: SizeOf(TWSBlock));

// Lays a block literal out in caller-owned storage and returns it as
// the block pointer (the runtime copies it when it retains handlers).
function MakeBlock(var ABlock: TWSBlock; AInvoke: CodePointer;
  ACtx: Pointer): Pointer;
var
  B: PWSBlock;
begin
  B := @ABlock;
  B^.Isa := BlockIsaStack;
  B^.Flags := 0;
  B^.Reserved := 0;
  B^.Invoke := AInvoke;
  B^.Descriptor := @BlockDescriptor;
  B^.Ctx := ACtx;
  Result := B;
end;

// ---------------------------------------------------------------------------
// Block invoke trampolines (cdecl; first argument is the block itself)
//
// No exception may leave a trampoline: unwinding into libdispatch
// terminates the process. The session already contains every user
// handler's exception (TWSServer.OnError); what still reaches a
// trampoline from a session callback is contained here, defensively,
// and costs only the connection it escaped on — torn down as a remote
// close would be (RemoteClosed, which itself never raises).
// ---------------------------------------------------------------------------

type
  // One SubmitPost in flight, heap-owned for the CONTEXT's sake, not
  // the literal's: dispatch_async Block_copies the literal synchronously
  // before it returns, so the literal itself need not outlive the call —
  // but the plain Ctx pointer that copy captured must stay valid until
  // PostInvoke runs, and that pointer is this record. Freed by
  // PostInvoke. (Block storage still lives here so the copy source is
  // one allocation with the context it names.)
  PWSNwPost = ^TWSNwPost;
  TWSNwPost = record
    Transport: TWSNetworkFrameworkTransport;
    ConnId: NativeUInt;
    Data: Pointer;
    Block: TWSBlock;
  end;

// The close-drain timer runs on the connection's serial queue and is
// cancelled in SendInvoke (when all in-flight sends drain) and in
// ConnFinalized (before AConn.Free), so Self is always live here.
procedure DrainTimerInvoke(ABlock: PWSBlock); cdecl;
var
  C: TWSNwConn;
begin
  EnsureThreadInit;
  C := TWSNwConn(ABlock^.Ctx);
  if C.FDrainTimer = nil then Exit;
  C.CancelDrainTimer;
  // Force: the deadline means the peer is not reading, and a graceful
  // cancel would still try to flush (and, over TLS, write close_notify)
  // into the stalled send.
  Nw_connection_force_cancel(C.FNw);
end;

procedure TlsConfigInvoke(ABlock: PWSBlock; AOptions: Pointer); cdecl;
var
  T: TWSNetworkFrameworkTransport;
  SecOpts: Pointer;
begin
  EnsureThreadInit;
  T := TWSNetworkFrameworkTransport(ABlock^.Ctx);
  SecOpts := Nw_tls_copy_sec_protocol_options(AOptions);
  Sec_protocol_options_set_local_identity(SecOpts, T.FTlsIdentity);
  Nw_release(SecOpts);
end;

procedure TcpConfigInvoke(ABlock: PWSBlock; AOptions: Pointer); cdecl;
begin
  Nw_tcp_options_set_no_delay(AOptions, True);
end;

procedure ListenerStateInvoke(ABlock: PWSBlock; AState: Int32;
  AError: Pointer); cdecl;
var
  T: TWSNetworkFrameworkTransport;
begin
  EnsureThreadInit;
  T := TWSNetworkFrameworkTransport(ABlock^.Ctx);
  T.FListenerState := AState;
  case AState of
    NW_LISTENER_STATE_READY:
      begin
        T.FListenerWasReady := True;
        T.SetPort(Nw_listener_get_port(T.FListener));
        Dispatch_semaphore_signal(T.FReadySem);
      end;
    NW_LISTENER_STATE_FAILED:
      begin
        Dispatch_semaphore_signal(T.FReadySem);
        if T.FListenerWasReady and (not T.FReloading) then
        begin
          InterLockedExchange(T.FListenerFailed, 1);
          InterLockedExchange(T.FStopping, 1);
          Dispatch_semaphore_signal(T.FStopSem);
        end;
      end;
    NW_LISTENER_STATE_CANCELLED:
      Dispatch_semaphore_signal(T.FListenerDoneSem);
  end;
end;

procedure ConnStateInvoke(ABlock: PWSBlock; AState: Int32;
  AError: Pointer); cdecl;
var
  C: TWSNwConn;
begin
  EnsureThreadInit;
  C := TWSNwConn(ABlock^.Ctx);
  case AState of
    NW_CONNECTION_STATE_READY:
      C.ArmReceive;
    NW_CONNECTION_STATE_FAILED:
      C.RemoteClosed;
    NW_CONNECTION_STATE_CANCELLED:
      C.FTransport.ConnFinalized(C);
  end;
end;

procedure RecvInvoke(ABlock: PWSBlock; AContent, AContext: Pointer;
  AComplete: Boolean; AError: Pointer); cdecl;
var
  C: TWSNwConn;
  Map, Buf: Pointer;
  Size: NativeUInt;
  T: TWSNetworkFrameworkTransport;
  Faulted: Boolean;
begin
  EnsureThreadInit;
  C := TWSNwConn(ABlock^.Ctx);
  if C.IsDead then Exit;
  T := C.FTransport;
  if AContent <> nil then
  begin
    Map := Dispatch_data_create_map(AContent, @Buf, @Size);
    Faulted := False;
    try
      if (Size > 0) and Assigned(T.OnData) then
        T.OnData(C, Buf, Size);
    except
      Faulted := True; // contained (see the trampolines' header)
    end;
    Dispatch_release(Map);
    if Faulted then
    begin
      C.RemoteClosed;
      Exit;
    end;
    if C.IsDead then Exit; // the session tore it down inside OnData
  end;
  if (AError <> nil) or AComplete then
    C.RemoteClosed
  else
    C.ArmReceive;
end;

procedure SendInvoke(ABlock: PWSBlock; AError: Pointer); cdecl;
var
  Slot: PWSNwSendSlot;
  C: TWSNwConn;
begin
  EnsureThreadInit;
  Slot := PWSNwSendSlot(ABlock^.Ctx);
  C := Slot^.Conn;
  C.FSendUsedMask := C.FSendUsedMask and (not (Byte(1) shl Slot^.SlotIndex));
  Dec(C.FInFlightCount);
  Dec(C.FInFlightBytes, Slot^.Bytes);
  Slot^.Bytes := 0;
  if C.IsDead then
  begin
    // Deferred SubmitClose: cancel the drain timer and connection as soon
    // as the final queued send lands (or aborts), so nothing retains FNw
    // for the 10 s close-drain budget (#108).
    if C.FInFlightCount = 0 then
    begin
      C.CancelDrainTimer;
      Nw_connection_cancel(C.FNw);
    end;
    Exit;
  end;
  if AError <> nil then
    C.RemoteClosed
  else if (C.FSendBlocked or C.ObserveDrain) and
    ((C.FInFlightCount = 0) or
     ((C.FInFlightCount < NwSendSlots) and
      (C.FInFlightBytes < NwMaxInFlightBytes))) then
  begin
    C.FSendBlocked := False;
    if Assigned(C.FTransport.OnSendReady) then
      try
        C.FTransport.OnSendReady(C);
      except
        C.RemoteClosed; // contained (see the trampolines' header)
      end;
  end;
end;

procedure PostInvoke(ABlock: PWSBlock); cdecl;
var
  P: PWSNwPost;
  T: TWSNetworkFrameworkTransport;
  C: TWSNwConn;
begin
  EnsureThreadInit;
  P := PWSNwPost(ABlock^.Ctx);
  T := P^.Transport;
  // Revalidate on the connection's own serial queue: if the conn is
  // still in the live table it cannot finalize while this block runs —
  // ConnFinalized fires from the cancelled state on this same queue.
  // FDead means SubmitClose/RemoteClosed already ran and the cancelled
  // state is queued behind us: the session has let go, so drop.
  T.FLiveLock.Acquire;
  try
    C := T.FindLiveById(P^.ConnId);
  finally
    T.FLiveLock.Release;
  end;
  // PostDone must run on every path: a missed decrement would leave
  // FPostsPending nonzero and spin Shutdown's drain loop forever. The
  // except keeps any exception out of GCD (see the trampolines'
  // header); C, when live, cannot finalize while this block runs.
  try
    try
      if Assigned(T.OnPost) then T.OnPost(C, P^.Data);
    except
      if C <> nil then C.RemoteClosed;
    end;
  finally
    Dispose(P);
    T.PostDone;
  end;
end;

procedure NewConnInvoke(ABlock: PWSBlock; ANwConn: Pointer); cdecl;
var
  T: TWSNetworkFrameworkTransport;
  C: TWSNwConn;
  Ep: Pointer;
  AddrCStr: PAnsiChar;
  AddrStr: string;
  Id: NativeUInt;
begin
  EnsureThreadInit;
  T := TWSNetworkFrameworkTransport(ABlock^.Ctx);
  // Refuse connections while stopping — or before Open, when no session
  // events are wired and an accepted connection could never progress.
  if (InterLockedExchangeAdd(T.FStopping, 0) <> 0) or (not T.FOpen) then
  begin
    Nw_connection_cancel(ANwConn);
    Exit;
  end;
  // FOpen seen True: the handler writes published before it (see Open)
  // are visible to everything this connection runs.
  ReadBarrier;
  Id := T.AllocateId;
  if Id = 0 then
  begin
    Nw_connection_cancel(ANwConn);
    Exit;
  end;
  Nw_retain(ANwConn);
  C := TWSNwConn.Create;
  C.FLiveIndex := -1;
  C.FTransport := T;
  C.FNw := ANwConn;
  C.FQueue := Dispatch_queue_create('org.duetto.conn', nil);
  Ep := Nw_connection_copy_endpoint(ANwConn);
  if Ep <> nil then
  begin
    AddrCStr := Nw_endpoint_copy_address_string(Ep);
    if AddrCStr <> nil then
    begin
      AddrStr := string(AddrCStr);
      C_free(AddrCStr);
      if Copy(LowerCase(AddrStr), 1, 7) = '::ffff:' then
        AddrStr := Copy(AddrStr, 8, MaxInt);
      C.PeerAddress := AddrStr;
    end;
    C.PeerPort := Nw_endpoint_get_port(Ep);
    Nw_release(Ep);
  end;
  C.Id := Id;
  InterLockedIncrement(T.FActive);
  // Contained (see the trampolines' header): an accept the session
  // could not take is refused like one over the connection cap. Only
  // out of memory reaches here, and a session object it had already
  // allocated is not reclaimed — the process is in trouble anyway.
  try
    if Assigned(T.OnAccept) then T.OnAccept(C);
  except
    C.SubmitClose;
  end;
  if C.IsDead then
  begin
    // Refused inside OnAccept (the session's connection cap). The
    // cancel SubmitClose issued landed before set_queue/start, and a
    // never-started connection delivers no cancelled state, so nothing
    // downstream would ever finalize it: do it here, unpublished.
    T.ConnFinalized(C);
    Exit;
  end;
  Nw_connection_set_queue(ANwConn, C.FQueue);
  Nw_connection_set_state_changed_handler(ANwConn,
    MakeBlock(C.FStateBlock, @ConnStateInvoke, C));
  // Publishing to the live table is what makes the connection reachable
  // from SubmitPost, so it happens LAST — after OnAccept has returned
  // and after set_queue has landed. The order matters:
  //   - OnAccept runs here, on the LISTENER queue. A post that found
  //     the connection while OnAccept was still running would dispatch
  //     onto FQueue and execute beside it, breaking the per-connection
  //     serialization ADR-0003 promises.
  //   - Before set_queue, FQueue is not yet the connection's execution
  //     context at all — dispatching there would serialize against
  //     nothing.
  //   - A clock post can cancel immediately. Install the cancellation
  //     handler first and keep the table locked through start. Without
  //     the cancelled state, Shutdown cannot retire this connection.
  // Posts issued before this point are therefore silently dropped. The
  // SubmitPost contract permits that ("connection already gone"), and
  // no session-API caller can reach the window: user code first sees a
  // connection reference in OnOpen, which runs from OnData on this
  // connection's own queue, strictly after everything here.
  //
  {$ifdef DUETTO_TRANSPORT_TEST}
  if Assigned(T.BeforePublish) then T.BeforePublish;
  {$endif}
  T.StartAndTrack(C);
end;

// ---------------------------------------------------------------------------
// TWSNwConn
// ---------------------------------------------------------------------------

function TWSNwConn.IsDead: Boolean;
begin
  Result := InterLockedExchangeAdd(FDead, 0) <> 0;
end;

procedure TWSNwConn.MarkDead;
begin
  InterLockedExchange(FDead, 1);
end;

function TWSNwConn.IsClosedNotified: Boolean;
begin
  Result := InterLockedExchangeAdd(FClosedNotified, 0) <> 0;
end;

function TWSNwConn.ClaimCloseNotify: Boolean;
begin
  Result := InterLockedExchange(FClosedNotified, 1) = 0;
end;

procedure TWSNwConn.ArmReceive;
begin
  Nw_connection_receive(FNw, 1, NwMaxReceiveLen,
    MakeBlock(FRecvBlock, @RecvInvoke, Self));
end;

// A close is waiting behind in-flight send(s): bound the wait with a
// cancellable dispatch timer on this connection's queue so a normal
// close cancels it immediately in SendInvoke instead of retaining FNw
// and FQueue for the full drain deadline (#108).
procedure TWSNwConn.ArmDrainDeadline;
var
  Timer: Pointer;
begin
  if FDrainTimer <> nil then Exit;
  Timer := Dispatch_source_create(DispatchSourceTypeTimer, 0, 0, FQueue);
  if Timer = nil then
  begin
    Nw_connection_force_cancel(FNw);
    Exit;
  end;
  FDrainTimer := Timer;
  Dispatch_source_set_timer(Timer,
    Dispatch_time(0, FTransport.FDrainDeadlineMs * NsPerMs),
    DISPATCH_TIME_FOREVER, 10 * NsPerMs);
  Dispatch_source_set_event_handler(Timer,
    MakeBlock(FDrainTimerBlock, @DrainTimerInvoke, Self));
  Dispatch_resume(Timer);
end;

procedure TWSNwConn.CancelDrainTimer;
var
  Timer: Pointer;
begin
  Timer := FDrainTimer;
  if Timer = nil then Exit;
  FDrainTimer := nil;
  Dispatch_source_cancel(Timer);
  Dispatch_release(Timer);
end;

procedure TWSNwConn.RemoteClosed;
begin
  if IsDead or (not ClaimCloseNotify) then Exit;
  // The nw side is torn down even if OnClosed raises: without the
  // cancel, the cancelled state (which frees this object) never comes.
  // The exception itself is contained, so RemoteClosed never raises —
  // the trampolines rely on that (see their header).
  try
    if Assigned(FTransport.OnClosed) then FTransport.OnClosed(Self);
  except
  end;
  // The session has dropped its references; tear the nw side down.
  // The cancelled state is the final callback and frees this object.
  // A send still in flight performs the cancel from its completion
  // instead (no need to abort the final bytes; cancel is idempotent)
  // — within the drain budget.
  MarkDead;
  if FInFlightCount > 0 then
    ArmDrainDeadline
  else
    Nw_connection_cancel(FNw);
end;

function TWSNwConn.PendingBytes: NativeInt;
begin
  Result := FInFlightBytes;
end;

function TWSNwConn.AllocSendSlot(ALen: NativeInt): Integer;
var
  I: Integer;
begin
  // Always admit at least one send of any size when idle so a large
  // message never deadlocks; otherwise pipeline up to NwSendSlots sends
  // within NwMaxInFlightBytes.
  if (FInFlightCount > 0) and
     ((FInFlightCount >= NwSendSlots) or
      (FInFlightBytes + ALen > NwMaxInFlightBytes)) then
  begin
    FSendBlocked := True;
    Exit(-1);
  end;
  for I := 0 to NwSendSlots - 1 do
    if (FSendUsedMask and (Byte(1) shl I)) = 0 then
      Exit(I);
  FSendBlocked := True;
  Result := -1;
end;

procedure TWSNwConn.SendOnSlot(ASlotIdx: Integer; AData: Pointer;
  ALen: NativeInt);
begin
  FSendUsedMask := FSendUsedMask or (Byte(1) shl ASlotIdx);
  Inc(FInFlightCount);
  Inc(FInFlightBytes, ALen);
  FSendSlots[ASlotIdx].Conn := Self;
  FSendSlots[ASlotIdx].Bytes := ALen;
  FSendSlots[ASlotIdx].SlotIndex := Byte(ASlotIdx);
  Nw_connection_send(FNw, AData, CtxDefaultStream, False,
    MakeBlock(FSendSlots[ASlotIdx].Block, @SendInvoke, @FSendSlots[ASlotIdx]));
end;

function TWSNwConn.SubmitSend(P: PByte; ALen: NativeInt): NativeInt;
var
  SlotIdx: Integer;
  Data: Pointer;
begin
  if IsDead or IsClosedNotified then Exit(-1);
  if ALen <= 0 then Exit(0);
  SlotIdx := AllocSendSlot(ALen);
  if SlotIdx < 0 then Exit(0); // backpressure: OnSendReady re-offers
  Data := Dispatch_data_create(P, ALen, nil, nil);
  SendOnSlot(SlotIdx, Data, ALen);
  Dispatch_release(Data);
  Result := ALen;
end;

function TWSNwConn.SupportsGather: Boolean;
begin
  Result := True;
end;

function TWSNwConn.SubmitSendV(AFirst: PByte; AFirstLen: NativeInt;
  ASecond: PByte; ASecondLen: NativeInt): NativeInt;
var
  Total: NativeInt;
  SlotIdx: Integer;
  Buf: PByte;
  Data: Pointer;
begin
  if IsDead or IsClosedNotified then Exit(-1);
  Total := AFirstLen + ASecondLen;
  if Total <= 0 then Exit(0);
  SlotIdx := AllocSendSlot(Total);
  if SlotIdx < 0 then Exit(0);
  // Single allocation and single copy: libdispatch owns Buf via free().
  Buf := C_malloc(NativeUInt(Total));
  if Buf = nil then
  begin
    // Only defer via FSendBlocked when an in-flight completion will fire
    // OnSendReady; with nothing in flight, returning 0 would wedge forever.
    if FInFlightCount > 0 then
    begin
      FSendBlocked := True;
      Exit(0);
    end;
    Exit(-1);
  end;
  if AFirstLen > 0 then Move(AFirst^, Buf^, AFirstLen);
  if ASecondLen > 0 then Move(ASecond^, (Buf + AFirstLen)^, ASecondLen);
  Data := Dispatch_data_create(Buf, NativeUInt(Total), nil,
    DispatchDataDestructorFree);
  SendOnSlot(SlotIdx, Data, Total);
  Dispatch_release(Data);
  Result := Total;
end;

procedure TWSNwConn.SubmitClose;
begin
  if IsDead then Exit;
  MarkDead;
  // A send still in flight carries the final bytes (typically the close
  // frame) — the send completion performs the deferred cancel, unless
  // the peer stops reading first and the drain deadline does it.
  if FInFlightCount > 0 then
  begin
    ArmDrainDeadline;
    Exit;
  end;
  Nw_connection_cancel(FNw);
  // Freed in ConnFinalized once the cancelled state lands — callbacks
  // may still be queued behind us on this connection's queue.
end;

// ---------------------------------------------------------------------------
// TWSNetworkFrameworkTransport
// ---------------------------------------------------------------------------

procedure TWSNetworkFrameworkTransport.StartListener(APort: Word);
var
  TlsBlock, Endpoint: Pointer;
  PortStr, HostStr: AnsiString;
begin
  if FTlsEnabled then
    TlsBlock := MakeBlock(FTlsBlock, @TlsConfigInvoke, Self)
  else
    TlsBlock := CfgDisableProtocol;

  FParams := Nw_parameters_create_secure_tcp(TlsBlock,
    MakeBlock(FTcpBlock, @TcpConfigInvoke, Self));
  Nw_parameters_set_reuse_local_address(FParams, True);

  PortStr := AnsiString(IntToStr(APort));
  if FBind.Family = wbfAny then
    FListener := Nw_listener_create_with_port(PAnsiChar(PortStr), FParams)
  else
  begin
    // A specific interface: pin the listener's local endpoint. The
    // literal was validated in Create, so nw_endpoint_create_host gets an
    // address it can use without resolution. The parameters retain the
    // endpoint; our reference goes straight back.
    HostStr := AnsiString(FBind.Text);
    Endpoint := Nw_endpoint_create_host(PAnsiChar(HostStr), PAnsiChar(PortStr));
    if Endpoint = nil then
      raise Exception.CreateFmt('nw_endpoint_create_host failed for %s',
        [FBind.Text]);
    Nw_parameters_set_local_endpoint(FParams, Endpoint);
    Nw_release(Endpoint);
    FListener := Nw_listener_create(FParams);
  end;
  if FListener = nil then
    raise Exception.Create('nw_listener_create failed');
  FListenerState := 0;
  Nw_listener_set_queue(FListener, FListenerQueue);
  Nw_listener_set_state_changed_handler(FListener,
    MakeBlock(FListenerStateBlock, @ListenerStateInvoke, Self));
  Nw_listener_set_new_connection_handler(FListener,
    MakeBlock(FNewConnBlock, @NewConnInvoke, Self));
  Nw_listener_start(FListener);

  Dispatch_semaphore_wait(FReadySem,
    Dispatch_time(0, ListenerReadyTimeoutSeconds * NsPerSecond));
  if FListenerState <> NW_LISTENER_STATE_READY then
  begin
    if FBind.Family = wbfAny then
      raise Exception.CreateFmt('listener failed to bind port %d', [APort]);
    raise Exception.CreateFmt('listener failed to bind %s port %d',
      [FBind.Text, APort]);
  end;
end;

procedure TWSNetworkFrameworkTransport.CancelListener;
begin
  if FListener = nil then Exit;
  Nw_listener_cancel(FListener);
  // Wait until the cancelled state has actually landed: returning
  // early would let a late listener callback touch freed state.
  // nw guarantees delivery of the cancelled state after cancel.
  while FListenerState <> NW_LISTENER_STATE_CANCELLED do
    Dispatch_semaphore_wait(FListenerDoneSem,
      Dispatch_time(0, DrainPollMs * NsPerMs));
  Nw_release(FListener);
  FListener := nil;
  if FParams <> nil then
  begin
    Nw_release(FParams);
    FParams := nil;
  end;
end;

constructor TWSNetworkFrameworkTransport.Create(APort: Word;
  const ATls: TWSTransportTls; const ABindAddress: string);
begin
  inherited Create;
  // GCD callbacks allocate on their own threads; the heap must already
  // be in thread-safe mode before the first one can fire.
  IsMultiThread := True;
  FDrainDeadlineMs := ATls.HandshakeDeadlineMs;
  if FDrainDeadlineMs <= 0 then FDrainDeadlineMs := DefaultCloseDrainDeadlineMs;
  FStopSem := Dispatch_semaphore_create(0);
  FReadySem := Dispatch_semaphore_create(0);
  FDrainSem := Dispatch_semaphore_create(0);
  FListenerDoneSem := Dispatch_semaphore_create(0);
  FLiveLock := TCriticalSection.Create;
  FReloadLock := TCriticalSection.Create;
  FListenerQueue := Dispatch_queue_create('org.duetto.listener', nil);

  // Validated before any nw object exists (but after the semaphores and
  // the lock, which the destructor releases unconditionally): a bad
  // literal fails the constructor with nothing else to unwind.
  FBind := WSParseBindAddress(ABindAddress);
  FTlsEnabled := ATls.Enabled;

  if FTlsEnabled then
    LoadIdentity(ATls.Pkcs12Path, ATls.Pkcs12Passphrase,
      FTlsIdentity, FTempKeychain);

  StartListener(APort);
end;

destructor TWSNetworkFrameworkTransport.Destroy;
begin
  Shutdown;
  if FListener <> nil then Nw_release(FListener);
  if FParams <> nil then Nw_release(FParams);
  if FTlsIdentity <> nil then Nw_release(FTlsIdentity);
  if FTempKeychain <> nil then
  begin
    SecKeychainDelete(FTempKeychain);
    CFRelease(FTempKeychain);
  end;
  if FListenerQueue <> nil then Dispatch_release(FListenerQueue);
  Dispatch_release(FStopSem);
  Dispatch_release(FReadySem);
  Dispatch_release(FDrainSem);
  Dispatch_release(FListenerDoneSem);
  FReloadLock.Free;
  FLiveLock.Free;
  inherited;
end;

// Quiesce (idempotent): stop accepting, hard-cancel every live
// connection — aborting in-flight sends, which is what makes the drain
// bounded — then wait until every cancelled state has landed. After
// this returns no completion can ever fire again, so the session may
// free its per-connection state (nw connection objects are freed by
// their own cancelled handlers during the drain).
procedure TWSNetworkFrameworkTransport.Shutdown;
var
  I: Integer;
begin
  FReloadLock.Acquire;
  try
    if FShutdownDone then Exit;
    FShutdownDone := True;
    InterLockedExchange(FStopping, 1);
    CancelListener;
  finally
    FReloadLock.Release;
  end;
  // Cancel under the live lock: a connection whose peer hangs up at
  // this very moment runs ConnFinalized on its own queue, and that
  // frees the object — a snapshot read outside the lock would
  // dereference it. Cancelling is thread-safe, idempotent and
  // asynchronous, so holding the lock across it blocks nothing but the
  // finalizers' own LiveUntrack, briefly. Force-cancel, as the other
  // transports' Shutdown force-closes: a graceful cancel would keep
  // flushing a send a stalled peer never takes, and the drain below
  // waits on every cancelled state.
  FLiveLock.Acquire;
  try
    for I := 0 to FLiveCount - 1 do
    begin
      // Mark doomed atomically before force-cancel so Shutdown stays silent
      // across all three transports (#47); TWSServer.Destroy fires OnClientClose.
      FLive[I].MarkDead;
      FLive[I].ClaimCloseNotify;
      Nw_connection_force_cancel(FLive[I].FNw);
    end;
  finally
    FLiveLock.Release;
  end;
  // Drain live connections AND in-flight posts: a posted block queued
  // behind a cancelled state still touches this object when it runs,
  // so Shutdown may not return (and Destroy may not free the locks)
  // until every SubmitPost has delivered.
  while (InterLockedExchangeAdd(FActive, 0) > 0) or
      (InterLockedExchangeAdd(FPostsPending, 0) > 0) do
    Dispatch_semaphore_wait(FDrainSem,
      Dispatch_time(0, DrainPollMs * NsPerMs));
end;

procedure TWSNetworkFrameworkTransport.PostDone;
var
  Sem: Pointer;
begin
  // Same discipline as ConnFinalized: the decrement releases Shutdown.
  Sem := FDrainSem;
  Dispatch_retain(Sem);
  InterLockedDecrement(FPostsPending);
  Dispatch_semaphore_signal(Sem);
  Dispatch_release(Sem);
end;

function TWSNetworkFrameworkTransport.PostTargetReady(AConnId: NativeUInt): Boolean;
begin
  FLiveLock.Acquire;
  try
    Result := FindLiveById(AConnId) <> nil;
    {$ifdef DUETTO_TRANSPORT_TEST}
    if not Result and Assigned(UnpublishedClock) then UnpublishedClock;
    {$endif}
  finally
    FLiveLock.Release;
  end;
end;

procedure TWSNetworkFrameworkTransport.SubmitPost(AConnId: NativeUInt;
  AData: Pointer);
var
  P: PWSNwPost;
  C: TWSNwConn;
begin
  // Count before the stopping check so Shutdown's drain cannot miss a
  // post that already passed it; PostDone runs on every path.
  InterLockedIncrement(FPostsPending);
  C := nil;
  if InterLockedExchangeAdd(FStopping, 0) = 0 then
  begin
    FLiveLock.Acquire;
    try
      C := FindLiveById(AConnId);
      if C <> nil then
      begin
        New(P);
        P^.Transport := Self;
        P^.ConnId := AConnId;
        P^.Data := AData;
        // dispatch_async copies the block and retains the queue before
        // returning; holding FLiveLock here keeps ConnFinalized from
        // releasing that queue underneath the enqueue. GCD's serial
        // queue gives per-caller FIFO and serialization with the
        // connection's other completions for free.
        Dispatch_async(C.FQueue, MakeBlock(P^.Block, @PostInvoke, P));
      end;
    finally
      FLiveLock.Release;
    end;
  end;
  if C = nil then
  begin
    // Gone or stopping: dropped on the calling thread.
    if Assigned(OnPost) then OnPost(nil, AData);
    PostDone;
  end;
end;

procedure TWSNetworkFrameworkTransport.ConnFinalized(AConn: TWSNwConn);
var
  Sem: Pointer;
begin
  AConn.CancelDrainTimer;
  Nw_connection_set_state_changed_handler(AConn.FNw, nil);
  LiveUntrack(AConn);
  Nw_release(AConn.FNw);
  Dispatch_release(AConn.FQueue);
  AConn.Free;
  // The decrement is what lets Shutdown return and Destroy release
  // FDrainSem; nothing on Self may be touched after it. Hold our own
  // reference on the semaphore for the signal.
  Sem := FDrainSem;
  Dispatch_retain(Sem);
  InterLockedDecrement(FActive);
  Dispatch_semaphore_signal(Sem);
  Dispatch_release(Sem);
end;

// Live-table lookup by transport-neutral connection id. THE CALLER MUST
// HOLD FLiveLock — SubmitPost needs the registry pinned across the
// dispatch_async that follows, so the lookup deliberately does not take
// the lock itself. Returns nil when the connection is gone, and also
// when it is FDead: SubmitClose or RemoteClosed has already run, the
// session has let go of it, and the cancelled state that frees it is
// queued — a post landing there must drop.
function TWSNetworkFrameworkTransport.FindLiveById(
  AConnId: NativeUInt): TWSNwConn;
var
  C: TWSNwConn;
begin
  C := TWSNwConn(FById.Find(AConnId));
  if (C <> nil) and (not C.IsDead) then
    Result := C
  else
    Result := nil;
end;

procedure TWSNetworkFrameworkTransport.StartAndTrack(AConn: TWSNwConn);
begin
  FLiveLock.Acquire;
  try
    if FLiveCount = Length(FLive) then
      SetLength(FLive, FLiveCount + LiveTableGrowth);
    FLive[FLiveCount] := AConn;
    AConn.FLiveIndex := FLiveCount;
    Inc(FLiveCount);
    FById.Put(AConn.Id, AConn);
    Nw_connection_start(AConn.FNw);
  finally
    FLiveLock.Release;
  end;
end;

procedure TWSNetworkFrameworkTransport.LiveUntrack(AConn: TWSNwConn);
var
  I: Integer;
begin
  FLiveLock.Acquire;
  try
    FById.Remove(AConn.Id);
    I := AConn.FLiveIndex;
    if (I >= 0) and (I < FLiveCount) and (FLive[I] = AConn) then
    begin
      FLive[I] := FLive[FLiveCount - 1];
      FLive[FLiveCount - 1] := nil;
      if FLive[I] <> nil then
        FLive[I].FLiveIndex := I;
      Dec(FLiveCount);
      AConn.FLiveIndex := -1;
    end;
  finally
    FLiveLock.Release;
  end;
end;

procedure SweepStaleKeychains;
var
  Dir, Name, PidPart: string;
  SR: TSearchRec;
  DashPos, Pid: Integer;
begin
  Dir := IncludeTrailingPathDelimiter(GetTempDir);
  if FindFirst(Dir + 'duetto-tls-*', faAnyFile, SR) = 0 then
  try
    repeat
      if (SR.Attr and faDirectory) <> 0 then Continue;
      // Filename format: duetto-tls-<pid>-<rand>.keychain
      Name := Copy(SR.Name, Length('duetto-tls-') + 1, MaxInt);
      DashPos := Pos('-', Name);
      if DashPos <= 1 then Continue;
      PidPart := Copy(Name, 1, DashPos - 1);
      if not TryStrToInt(PidPart, Pid) then Continue;
      if (Pid > 0) and (FpKill(Pid, 0) <> 0) and (fpgeterrno = ESysESRCH) then
        DeleteFile(Dir + SR.Name);
    until FindNext(SR) <> 0;
  finally
    FindClose(SR);
  end;
end;

procedure TWSNetworkFrameworkTransport.ReloadTls(const APkcs12Path,
  APassphrase: string);
var
  NewIdentity, NewKeychain, OldIdentity, OldKeychain: Pointer;
begin
  FReloadLock.Acquire;
  try
    if not FTlsEnabled then
      raise EWSTlsServer.Create('ReloadTls called on a listener without TLS');
    if FShutdownDone or (InterLockedExchangeAdd(FStopping, 0) <> 0) then
      raise EWSTlsServer.Create('ReloadTls called after Shutdown');
    if APkcs12Path = '' then
      raise EWSTlsServer.Create('ReloadTls needs a PKCS#12 identity path');

    // Load and validate the new identity first: any error leaves the
    // existing listener and identity untouched.
    LoadIdentity(APkcs12Path, APassphrase, NewIdentity, NewKeychain);
    OldIdentity := FTlsIdentity;
    OldKeychain := FTempKeychain;

    FReloading := True;
    try
      // Accepted connections live on their own dispatch queues and keep
      // serving across listener rotation; only new handshakes pick up the
      // rotated identity.
      CancelListener;
      FTlsIdentity := NewIdentity;
      FTempKeychain := NewKeychain;
      try
        StartListener(Port);
      except
        on E: Exception do
        begin
          CancelListener;
          FTlsIdentity := OldIdentity;
          FTempKeychain := OldKeychain;
          if NewIdentity <> nil then Nw_release(NewIdentity);
          if NewKeychain <> nil then
          begin
            SecKeychainDelete(NewKeychain);
            CFRelease(NewKeychain);
          end;
          try
            StartListener(Port);
          except
            on RollbackErr: Exception do
            begin
              InterLockedExchange(FListenerFailed, 1);
              InterLockedExchange(FStopping, 1);
              Dispatch_semaphore_signal(FStopSem);
              raise EWSTlsServer.CreateFmt(
                'server TLS reload %s: %s (rollback failed: %s; listener stopped)',
                [APkcs12Path, E.Message, RollbackErr.Message]);
            end;
          end;
          raise EWSTlsServer.CreateFmt('server TLS reload %s: %s',
            [APkcs12Path, E.Message]);
        end;
      end;
    finally
      FReloading := False;
    end;

    if OldIdentity <> nil then Nw_release(OldIdentity);
    if OldKeychain <> nil then
    begin
      SecKeychainDelete(OldKeychain);
      CFRelease(OldKeychain);
    end;
  finally
    FReloadLock.Release;
  end;
end;

procedure TWSNetworkFrameworkTransport.LoadIdentity(const APath,
  APassphrase: string; out AIdentity, AKeychain: Pointer);
var
  FS: TFileStream;
  Bytes: TBytes;
  CfData, CfPass, CfOpts, Items, Item0, IdentRef: Pointer;
  Keys, Values: array[0..1] of Pointer;
  Status: Int32;
  KcPath: AnsiString;
  KcPass: AnsiString;
  RandBuf: array[0..15] of Byte;
  I: Integer;
const
  HexDigits: array[0..15] of AnsiChar = '0123456789abcdef';
begin
  AIdentity := nil;
  AKeychain := nil;
  try
    FS := TFileStream.Create(APath, fmOpenRead);
    try
      SetLength(Bytes, FS.Size);
      if FS.Size > 0 then FS.ReadBuffer(Bytes[0], FS.Size);
    finally
      FS.Free;
    end;
  except
    on E: Exception do
      raise EWSTlsServer.CreateFmt('server TLS identity %s: %s',
        [APath, E.Message]);
  end;

  SweepStaleKeychains;

  // Import into a private throwaway keychain owned by this transport.
  // SecPKCS12Import otherwise lands the key in the login keychain with
  // an ACL bound to the importing binary: the next build of the same
  // server would block forever inside the TLS handshake waiting for an
  // authorization prompt no headless process can answer. The keychain
  // file is deleted in Destroy / ReloadTls (and stale files from crashed
  // PIDs are swept on startup).
  C_arc4random_buf(@RandBuf[0], SizeOf(RandBuf));
  SetLength(KcPass, SizeOf(RandBuf) * 2);
  for I := 0 to High(RandBuf) do
  begin
    KcPass[I * 2 + 1] := HexDigits[RandBuf[I] shr 4];
    KcPass[I * 2 + 2] := HexDigits[RandBuf[I] and $0F];
  end;
  KcPath := AnsiString(IncludeTrailingPathDelimiter(GetTempDir) +
    'duetto-tls-' + IntToStr(FpGetPid) + '-' + Copy(string(KcPass), 1, 8) +
    '.keychain');
  Status := SecKeychainCreate(PAnsiChar(KcPath), Length(KcPass),
    PAnsiChar(KcPass), False, nil, AKeychain);
  if Status <> 0 then
    raise EWSTlsServer.CreateFmt('temporary keychain creation failed (%d)',
      [Status]);

  try
    CfData := CFDataCreate(nil, @Bytes[0], Length(Bytes));
    CfPass := CFStringCreateWithCString(nil,
      PAnsiChar(AnsiString(APassphrase)), CF_STRING_ENCODING_UTF8);
    Keys[0] := KeyImportPassphrase;
    Values[0] := CfPass;
    Keys[1] := KeyImportKeychain;
    Values[1] := AKeychain;
    CfOpts := CFDictionaryCreate(nil, @Keys[0], @Values[0], 2,
      DictKeyCallbacks, DictValueCallbacks);
    Items := nil;
    Status := SecPKCS12Import(CfData, CfOpts, @Items);
    CFRelease(CfOpts);
    CFRelease(CfPass);
    CFRelease(CfData);

    if (Status <> 0) or (Items = nil) or (CFArrayGetCount(Items) = 0) then
    begin
      if Items <> nil then CFRelease(Items);
      raise EWSTlsServer.CreateFmt('PKCS#12 import failed for %s (status %d)',
        [APath, Status]);
    end;
    Item0 := CFArrayGetValueAtIndex(Items, 0);
    IdentRef := CFDictionaryGetValue(Item0, KeyImportItemIdentity);
    if IdentRef = nil then
    begin
      CFRelease(Items);
      raise EWSTlsServer.CreateFmt('no identity in %s', [APath]);
    end;
    CFRetain(IdentRef);
    CFRelease(Items);
    AIdentity := Sec_identity_create(IdentRef);
    CFRelease(IdentRef);
    if AIdentity = nil then
      raise EWSTlsServer.Create('sec_identity_create failed');
  except
    if AKeychain <> nil then
    begin
      SecKeychainDelete(AKeychain);
      CFRelease(AKeychain);
      AKeychain := nil;
    end;
    raise;
  end;
end;

procedure TWSNetworkFrameworkTransport.Open;
begin
  // Publish the session's handler writes (made on the opening thread)
  // before the flag GCD's listener queue reads; pairs with the
  // ReadBarrier in NewConnInvoke.
  WriteBarrier;
  FOpen := True;
end;

procedure TWSNetworkFrameworkTransport.Run(ATimeoutMs: Integer);
begin
  // Check FStopping before FListenerFailed: fatal listener callbacks publish
  // FListenerFailed before FStopping, so observing FStopping guarantees
  // FListenerFailed is visible and never returns silently on a fatal stop.
  if RunAllowed then
  begin
    if ATimeoutMs < 0 then
      Dispatch_semaphore_wait(FStopSem, DISPATCH_TIME_FOREVER)
    else
      Dispatch_semaphore_wait(FStopSem,
        Dispatch_time(0, Int64(ATimeoutMs) * NsPerMs));
  end;
  CheckIdLimit;
  if InterLockedExchangeAdd(FListenerFailed, 0) <> 0 then
    raise EWSTransport.Create('Network.framework listener failed');
end;

procedure TWSNetworkFrameworkTransport.Stop;
begin
  InterLockedExchange(FStopping, 1);
  Dispatch_semaphore_signal(FStopSem);
end;

initialization
  ResolveDataSymbols;
{$endif}

end.
