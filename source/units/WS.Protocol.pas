unit WS.Protocol;

// Sans-I/O RFC 6455 connection state machine — the heart of duetto.
//
// One TWSProtocol per connection, either role. The owner feeds raw socket
// bytes into Ingest and writes whatever OutPtr/OutPending holds back to the
// socket; the protocol never touches a file descriptor. That makes the
// whole RFC 6455 surface — fragmentation, masking, control interleave,
// fail-fast UTF-8, close-code policing, permessage-deflate — testable
// in-process with no network, and lets the same machine sit behind a
// blocking client, an epoll server, or a bench harness unchanged.
//
// Failure model: Ingest returns False exactly once, after queueing a close
// frame with the appropriate status code (1002 protocol error, 1007 bad
// payload, 1009 too big). The owner flushes the out buffer, then drops TCP.
//
// Ingest MUTATES the buffer it is given (in-place unmask), and may hand
// OnMessage a pointer into it: the caller must neither reuse nor free
// that buffer while Ingest runs (a transport's read buffer — shared by
// every connection on epoll — is refilled only after OnData returns).
// Ingest is not re-entrant: do not call it from inside its own
// callbacks.

{$I WS.Shared.inc}

interface

uses
  SysUtils,

  WS.Deflate,
  WS.Frame,
  WS.Handshake,
  WS.Utf8;

const
  // Default cap on one reassembled (and inflated) message, in bytes; a
  // peer that exceeds it is failed with 1009. TWSProtocol, TWSClient and
  // TWSServer all default to it.
  WS_DEFAULT_MAX_MESSAGE = 16 * 1024 * 1024;
  // RFC 6455 §5.5 maximum payload length of any control frame (ping/pong/close).
  WS_MAX_CONTROL_PAYLOAD = 125;

type
  EWSProtocol = class(Exception);
  TWSRole = (wsrServer, wsrClient);

  // Room for any frame header (DirectHeader), so callers need not know
  // the wire's maximum header size.
  TWSFrameHeaderBuf = array[0..WS_MAX_HEADER - 1] of Byte;

  // P/Len point into protocol-owned buffers or into the buffer handed to
  // Ingest, valid only for the duration of the callback. Copy if you need
  // to keep the bytes.
  TWSMessageEvent  = procedure(AText: Boolean; P: PByte; Len: NativeInt) of object;
  TWSFragmentEvent = procedure(AText, AFirst, AFinal: Boolean; P: PByte;
    Len: NativeInt) of object;
  TWSControlEvent  = procedure(P: PByte; Len: NativeInt) of object;
  TWSCloseEvent    = procedure(ACode: Word; const AReason: string) of object;

  TWSProtocol = class
  private
    FRole: TWSRole;
    FMaxMessage: NativeInt;

    // inbound reassembly
    FCarry: TBytes;            // partial header / control frame from prior Ingest
    FCarryLen: NativeInt;
    FCarryPeak: NativeInt;
    FCarrySmallClears: Integer;
    FMsg: TBytes;              // assembled uncompressed message
    FMsgLen: NativeInt;
    FMsgSmallMsgs: Integer;
    FInMessage: Boolean;
    FMsgText: Boolean;
    FMsgCompressed: Boolean;
    FMsgFragFirst: Boolean;
    FUtf8: UInt32;

    // data-frame payload being streamed (header already consumed). A
    // whole final frame is unmasked where it lies and delivered from
    // there; any other chunk is unmasked while being copied into the
    // assembly buffer, or unmasked in place and fed to the inflater.
    FStreamRemaining: UInt64;
    FStreamFin: Boolean;
    FStreamMasked: Boolean;
    FStreamKey: UInt32;
    FStreamOff: PtrUInt;       // mask phase within the frame payload (mod 4)

    // outbound queue
    FOut: TBytes;
    FOutOff, FOutLen: NativeInt;
    FOutPeak: NativeInt;
    FOutSmallDrains: Integer;
    FOutInFragment: Boolean;
    FOutFragText: Boolean;
    FOutFragStarted: Boolean;

    // close / failure state
    FCloseSent, FCloseReceived, FFailed, FDrain: Boolean;
    FCloseCode: Word;
    FCloseReason: string;
    FPeerCloseCode: Word;
    FPeerCloseReason: string;

    // Negotiation determines wire behavior. In lazy mode either codec
    // can still be nil when the extension is active.
    FDeflate: TWSDeflateParams;
    FDeflater: TWSDeflater;
    FInflater: TWSInflater;

    // client mask-key PRNG (xorshift128, urandom-seeded)
    FRng: array[0..3] of UInt32;

    FOnMessage: TWSMessageEvent;
    FOnFragment: TWSFragmentEvent;
    FOnPing, FOnPong: TWSControlEvent;
    FOnClose: TWSCloseEvent;

    procedure CreateDeflater;
    procedure CreateInflater;
    function NextMaskKey: UInt32;
    function OutReserve(ALen: NativeInt): PByte;
    procedure OutAppend(P: PByte; ALen: NativeInt);
    procedure SendFrameEx(AOpcode: Byte; AFin, ARsv1: Boolean; P: PByte;
      ALen: NativeInt);
    procedure SendFrame(AOpcode: Byte; ARsv1: Boolean; P: PByte; ALen: NativeInt);
    procedure SendDataMessage(AOpcode: Byte; P: PByte; ALen: NativeInt);
    function Fail(ACode: Word; const AReason: string): Boolean;
    procedure QueueClose(ACode: Word; const AReason: string);
    function HandleControl(const H: TWSFrameHeader; P: PByte): Boolean;
    function BeginDataFrame(const H: TWSFrameHeader): Boolean;
    function DataChunk(P: PByte; ALen: NativeInt): Boolean;
    function MsgReserve(ALen: NativeInt): PByte;
    function AssembleMaskedChunk(P: PByte; ALen: NativeInt): Boolean;
    function FinishMessage: Boolean;
    function FinishInPlace(P: PByte; ALen: NativeInt): Boolean;
    function DeliverFragment(AFinal: Boolean; P: PByte; ALen: NativeInt): Boolean;
    function DeliverMessage(P: PByte; ALen: NativeInt): Boolean;
    procedure ClearCarry; inline;
  public
    constructor Create(ARole: TWSRole; const ADeflate: TWSDeflateParams;
      AMaxMessage: NativeInt = WS_DEFAULT_MAX_MESSAGE; ALazyDeflate: Boolean = False);
    destructor Destroy; override;

    // Feed bytes read from the socket. Mutates the buffer (see the unit
    // header). Not re-entrant. False means the connection has failed:
    // flush the out queue, then close TCP.
    function Ingest(P: PByte; ALen: NativeInt): Boolean;

    // Whole-message sends. Raise EWSProtocol if a fragmented BeginMessage
    // stream is open (use SendFragment/EndMessage to finish it) or ALen < 0.
    // Valid calls are no-ops after a close is queued; misuse raises regardless.
    procedure SendText(const S: RawByteString); overload;
    procedure SendText(P: PByte; ALen: NativeInt); overload;
    procedure SendBinary(P: PByte; ALen: NativeInt);
    // Fragmented / streamed send (RFC 6455 §5.4, #42). Control frames
    // (SendPing/SendPong/SendClose) may interleave between fragments;
    // calling SendText/SendBinary while a stream is open raises EWSProtocol.
    function BeginMessage(AText: Boolean): Boolean;
    function SendFragment(P: PByte; ALen: NativeInt;
      AFinal: Boolean = False): Boolean;
    function EndMessage(P: PByte = nil; ALen: NativeInt = 0): Boolean;
    // Control frames (RFC 6455 §5.5). Raise EWSProtocol if ALen < 0 or
    // ALen > WS_MAX_CONTROL_PAYLOAD; valid calls are no-ops after a close
    // is queued, while misuse raises regardless.
    procedure SendPing(P: PByte; ALen: NativeInt);
    procedure SendPong(P: PByte; ALen: NativeInt);
    // ACode is reported locally as CloseCode as given; on the wire only
    // codes a peer may legally receive are sent (WSValidCloseCode) — a
    // reserved or out-of-range code such as 1005/1006/1015 goes out as
    // a close frame with no status, the §7.4.1 "no status" form.
    // Invalid UTF-8 raises EWSProtocol before changing state. The full
    // reason stays local, with at most 123 complete UTF-8 bytes sent.
    procedure SendClose(ACode: Word = 1000; const AReason: string = '');

    // Enqueue raw pre-framed bytes (e.g. the server's 101 response) so they
    // share the out queue's backpressure path. Bytes go out before any
    // frame queued afterwards.
    procedure QueueRaw(P: PByte; ALen: NativeInt);

    // Outbound bytes awaiting the socket. Write from OutPtr^, then
    // OutConsume(however many the socket took).
    function OutPtr: PByte; inline;
    function OutPending: NativeInt; inline;
    // Current backing-array capacities (in bytes) of the three reusable
    // buffers; primarily for diagnostics and memory-hysteresis tests.
    function OutCapacity: NativeInt; inline;
    function MsgCapacity: NativeInt; inline;
    function CarryCapacity: NativeInt; inline;

    // Release idle protocol and compression scratch buffers currently above
    // the 512 KiB shrink floor. Safe to call between Ingest/send calls on
    // idle connections so a one-off large spike is freed even if no further
    // small messages arrive; in-use buffers are left untouched.
    procedure TrimBuffers;
    // True when any reusable buffer, including codec scratch, exceeds
    // the 512 KiB shrink floor, so the server only arms its idle trim timer
    // for connections that actually hold a spike.
    function HasOversizeBuffers: Boolean; inline;
    // True once the corresponding permessage-deflate codec has been allocated.
    // Eager connections allocate both on Create; lazy ones allocate each
    // direction independently on first compressed send or receive.
    function HasDeflater: Boolean; inline;
    function HasInflater: Boolean; inline;

    // Direct send (gather write). When nothing is queued and a data
    // message needs no transformation — server role (unmasked), no
    // deflate, close not yet sent — writes the frame header into AHdr
    // (WS_MAX_HEADER bytes) and returns its length; the caller may then
    // hand header + its own payload to the wire in one gather write and
    // report the bytes taken to DirectSent, which queues the rest.
    // Returns 0 when the message must go through SendText/SendBinary.
    // Keep its eligibility rules in step with SendDataMessage: any
    // transformation added there must refuse the direct path here.
    function DirectHeader(AText: Boolean; ALen: NativeInt;
      out AHdr: TWSFrameHeaderBuf): Integer;
    procedure DirectSent(const AHdr: TWSFrameHeaderBuf; AHLen: Integer; P: PByte;
      ALen, ATaken: NativeInt);
    procedure OutConsume(N: NativeInt);

    // Both close frames exchanged (or we failed): time to drop TCP.
    function CloseDone: Boolean; inline;

    property Role: TWSRole read FRole;
    property Failed: Boolean read FFailed;
    property CloseSent: Boolean read FCloseSent;
    property CloseReceived: Boolean read FCloseReceived;
    // Only a valid Close received on the wire sets these. A local
    // decision or protocol error can also set CloseCode and CloseReason.
    property PeerCloseCode: Word read FPeerCloseCode;
    property PeerCloseReason: string read FPeerCloseReason;
    property CloseCode: Word read FCloseCode;
    property CloseReason: string read FCloseReason;

    property OnMessage: TWSMessageEvent read FOnMessage write FOnMessage;
    // Opt-in streaming receive callback (#42). When assigned, uncompressed
    // fragments are delivered as they arrive without copying into FMsg,
    // while MaxMessage and streaming UTF-8 validation remain enforced.
    property OnFragment: TWSFragmentEvent read FOnFragment write FOnFragment;
    property OnPing: TWSControlEvent read FOnPing write FOnPing;
    property OnPong: TWSControlEvent read FOnPong write FOnPong;
    property OnClose: TWSCloseEvent read FOnClose write FOnClose;
  end;

// §7.4: is this status code permitted in a close frame on the wire?
// 1004/1005/1006/1015 are reserved for local reporting only; 1012-1014
// were registered post-RFC (load balancer signals) and are accepted.
function WSValidCloseCode(ACode: Word): Boolean;
// Validate outbound payload lengths against RFC 6455 rules; raise
// EWSProtocol on violation so neither WS.Protocol nor WS.Server duplicates
// the checks or error text.
procedure WSValidateDataLength(ALen: NativeInt);
procedure WSValidateControlLength(ALen: NativeInt);

implementation

const
  // Release FOut / FMsg / FCarry back to nil once drained past this
  // floor after BufferShrinkHysteresis consecutive below-floor cycles so
  // a one-off multi-megabyte spike does not pin megabytes forever while a
  // sustained >512 KiB stream keeps its backing arrays warm without
  // reallocating and page-faulting on every message.
  BufferShrinkFloor = 512 * 1024;
  BufferShrinkHysteresis = 8;

function ShouldShrinkBuffer(ACap, AUsed: NativeInt;
  var ASmallCount: Integer): Boolean; inline;
begin
  Result := False;
  if (ACap <= BufferShrinkFloor) or (AUsed > BufferShrinkFloor) then
  begin
    ASmallCount := 0;
    Exit;
  end;
  Inc(ASmallCount);
  if ASmallCount >= BufferShrinkHysteresis then
  begin
    ASmallCount := 0;
    Result := True;
  end;
end;

function WSValidCloseCode(ACode: Word): Boolean;
begin
  case ACode of
    1000..1003, 1007..1014: Result := True;
    3000..4999:             Result := True;
  else
    Result := False;
  end;
end;

procedure WSValidateDataLength(ALen: NativeInt);
begin
  if ALen < 0 then
    raise EWSProtocol.Create('data message length cannot be negative');
end;

procedure WSValidateControlLength(ALen: NativeInt);
begin
  if (ALen < 0) or (ALen > WS_MAX_CONTROL_PAYLOAD) then
    raise EWSProtocol.Create('control frame payload length must be 0..125 bytes');
end;

{ TWSProtocol }

constructor TWSProtocol.Create(ARole: TWSRole;
  const ADeflate: TWSDeflateParams; AMaxMessage: NativeInt; ALazyDeflate: Boolean);
begin
  inherited Create;
  FRole := ARole;
  // The caps compare unsigned (64-bit lengths); a negative cap would
  // become 2^64 - 1 there and admit anything. Treat it as zero.
  if AMaxMessage < 0 then AMaxMessage := 0;
  FMaxMessage := AMaxMessage;
  FCloseCode := 1005; // "no status received" until told otherwise
  FPeerCloseCode := 1006; // no Close frame received (RFC 6455 §7.1.5)

  FDeflate := ADeflate;
  if FDeflate.Enabled and (not ALazyDeflate) then
  begin
    CreateDeflater;
    CreateInflater;
  end;

  if ARole = wsrClient then
  begin
    repeat
      WSRandomBytes(@FRng[0], SizeOf(FRng));
    until (FRng[0] or FRng[1] or FRng[2] or FRng[3]) <> 0;
  end;
end;

procedure TWSProtocol.CreateDeflater;
begin
  if FRole = wsrServer then
    FDeflater := TWSDeflater.Create(FDeflate.ServerMaxBits, FDeflate.ServerNoTakeover)
  else
    FDeflater := TWSDeflater.Create(FDeflate.ClientMaxBits, FDeflate.ClientNoTakeover);
end;

procedure TWSProtocol.CreateInflater;
begin
  if FRole = wsrServer then
    FInflater := TWSInflater.Create(FDeflate.ClientMaxBits,
      FDeflate.ClientNoTakeover, FMaxMessage)
  else
    FInflater := TWSInflater.Create(FDeflate.ServerMaxBits,
      FDeflate.ServerNoTakeover, FMaxMessage);
end;

destructor TWSProtocol.Destroy;
begin
  FDeflater.Free;
  FInflater.Free;
  inherited;
end;

function TWSProtocol.NextMaskKey: UInt32;
var
  T: UInt32;
begin
  // xorshift128 (Marsaglia) — mask keys need unpredictability across a
  // connection, not cryptographic strength; the seed is urandom.
  T := FRng[3];
  T := T xor (T shl 11);
  T := T xor (T shr 8);
  FRng[3] := FRng[2]; FRng[2] := FRng[1]; FRng[1] := FRng[0];
  Result := T xor FRng[0] xor (FRng[0] shr 19);
  FRng[0] := Result;
end;

function TWSProtocol.OutPtr: PByte;
begin
  if FOutLen > FOutOff then
    Result := @FOut[FOutOff]
  else
    Result := nil;
end;

function TWSProtocol.OutPending: NativeInt;
begin
  Result := FOutLen - FOutOff;
end;

function TWSProtocol.OutCapacity: NativeInt;
begin
  Result := Length(FOut);
end;

function TWSProtocol.MsgCapacity: NativeInt;
begin
  Result := Length(FMsg);
end;

function TWSProtocol.CarryCapacity: NativeInt;
begin
  Result := Length(FCarry);
end;

procedure TWSProtocol.TrimBuffers;
begin
  if FDeflater <> nil then FDeflater.TrimScratch;
  if (FInflater <> nil) and (not FInMessage) then FInflater.TrimScratch;
  if (FOutLen = FOutOff) and (Length(FOut) > BufferShrinkFloor) then
  begin
    FOut := nil;
    FOutOff := 0;
    FOutLen := 0;
    FOutPeak := 0;
    FOutSmallDrains := 0;
  end;
  if (not FInMessage) and (FMsgLen = 0) and (Length(FMsg) > BufferShrinkFloor) then
  begin
    FMsg := nil;
    FMsgSmallMsgs := 0;
  end;
  if (FCarryLen = 0) and (Length(FCarry) > BufferShrinkFloor) then
  begin
    FCarry := nil;
    FCarryPeak := 0;
    FCarrySmallClears := 0;
  end;
end;

function TWSProtocol.HasOversizeBuffers: Boolean;
begin
  Result := (Length(FOut) > BufferShrinkFloor) or
    (Length(FMsg) > BufferShrinkFloor) or
    (Length(FCarry) > BufferShrinkFloor) or
    ((FDeflater <> nil) and FDeflater.HasOversizeScratch) or
    ((FInflater <> nil) and FInflater.HasOversizeScratch);
end;

function TWSProtocol.HasDeflater: Boolean;
begin
  Result := FDeflater <> nil;
end;

function TWSProtocol.HasInflater: Boolean;
begin
  Result := FInflater <> nil;
end;

function TWSProtocol.DirectHeader(AText: Boolean; ALen: NativeInt;
  out AHdr: TWSFrameHeaderBuf): Integer;
const
  Opcodes: array[Boolean] of Byte = (WS_OP_BINARY, WS_OP_TEXT);
begin
  if (FRole <> wsrServer) or FDeflate.Enabled or FCloseSent or
     FOutInFragment or (FOutLen > FOutOff) then
    Exit(0);
  Result := WriteFrameHeader(@AHdr[0], True, False, Opcodes[AText], False, 0,
    ALen);
end;

procedure TWSProtocol.DirectSent(const AHdr: TWSFrameHeaderBuf; AHLen: Integer;
  P: PByte; ALen, ATaken: NativeInt);
begin
  // Called straight after the gather write DirectHeader enabled, with
  // nothing queued in between and ATaken what the transport took of it.
  Assert((ATaken >= 0) and (ATaken <= AHLen + ALen) and (FOutLen = FOutOff),
    'DirectSent outside its DirectHeader/gather-write pairing');
  if ATaken < AHLen then
  begin
    OutAppend(@AHdr[ATaken], AHLen - ATaken);
    OutAppend(P, ALen);
  end
  else
    OutAppend(P + (ATaken - AHLen), ALen - (ATaken - AHLen));
end;

procedure TWSProtocol.OutConsume(N: NativeInt);
begin
  Inc(FOutOff, N);
  if FOutOff >= FOutLen then
  begin
    FOutOff := 0;
    FOutLen := 0;
    if ShouldShrinkBuffer(Length(FOut), FOutPeak, FOutSmallDrains) then
      FOut := nil;
    FOutPeak := 0;
  end;
end;

procedure TWSProtocol.QueueRaw(P: PByte; ALen: NativeInt);
begin
  OutAppend(P, ALen);
end;

// Claims ALen bytes at the tail of the out queue and returns where they
// start; the caller fills them. Nothing to claim: nil, queue untouched.
function TWSProtocol.OutReserve(ALen: NativeInt): PByte;
var
  Need: NativeInt;
begin
  if ALen <= 0 then Exit(nil);
  // Compact first if the dead prefix dominates the buffer.
  if (FOutOff > 0) and (FOutOff * 2 > FOutLen) then
  begin
    Move(FOut[FOutOff], FOut[0], FOutLen - FOutOff);
    Dec(FOutLen, FOutOff);
    FOutOff := 0;
  end;
  Need := FOutLen + ALen;
  if Need > Length(FOut) then
    SetLength(FOut, Need + Need shr 1 + 256);
  if Need > FOutPeak then FOutPeak := Need;
  Result := @FOut[FOutLen];
  FOutLen := Need;
end;

procedure TWSProtocol.OutAppend(P: PByte; ALen: NativeInt);
begin
  if ALen <= 0 then Exit;
  MovePayload(P, OutReserve(ALen), ALen);
end;

procedure TWSProtocol.SendFrameEx(AOpcode: Byte; AFin, ARsv1: Boolean;
  P: PByte; ALen: NativeInt);
var
  Hdr: array[0..WS_MAX_HEADER - 1] of Byte;
  HLen: Integer;
  Key: UInt32;
begin
  if FRole = wsrClient then
  begin
    Key := NextMaskKey;
    HLen := WriteFrameHeader(@Hdr[0], AFin, ARsv1, AOpcode, True, Key, ALen);
    OutAppend(@Hdr[0], HLen);
    // Mask while copying into our out buffer — never the caller's.
    if ALen > 0 then
      ApplyMaskCopy(P, OutReserve(ALen), ALen, Key, 0);
  end
  else
  begin
    HLen := WriteFrameHeader(@Hdr[0], AFin, ARsv1, AOpcode, False, 0, ALen);
    OutAppend(@Hdr[0], HLen);
    OutAppend(P, ALen);
  end;
end;

procedure TWSProtocol.SendFrame(AOpcode: Byte; ARsv1: Boolean;
  P: PByte; ALen: NativeInt);
begin
  SendFrameEx(AOpcode, True, ARsv1, P, ALen);
end;

// Any payload transformation added here must also make DirectHeader
// refuse, or the direct (gather-write) path would skip it.
procedure TWSProtocol.SendDataMessage(AOpcode: Byte; P: PByte; ALen: NativeInt);
var
  ZP: PByte;
  ZLen: NativeInt;
begin
  WSValidateDataLength(ALen);
  if FOutInFragment then
    raise EWSProtocol.Create(
      'cannot send whole data message while a fragmented message is open');
  if FCloseSent then Exit;
  if FDeflate.Enabled then
  begin
    if FDeflater = nil then CreateDeflater;
    if not FDeflater.CompressTo(P, ALen, ZP, ZLen) then Exit; // deflater dead
    SendFrame(AOpcode, True, ZP, ZLen);
  end
  else
    SendFrame(AOpcode, False, P, ALen);
end;

function TWSProtocol.BeginMessage(AText: Boolean): Boolean;
begin
  if FFailed or FCloseSent or FOutInFragment then Exit(False);
  FOutInFragment := True;
  FOutFragText := AText;
  FOutFragStarted := False;
  Result := True;
end;

function TWSProtocol.SendFragment(P: PByte; ALen: NativeInt;
  AFinal: Boolean): Boolean;
var
  Op: Byte;
begin
  if (not FOutInFragment) or FFailed or FCloseSent or (ALen < 0) then
    Exit(False);
  if not FOutFragStarted then
  begin
    if FOutFragText then Op := WS_OP_TEXT else Op := WS_OP_BINARY;
    FOutFragStarted := True;
  end
  else
    Op := WS_OP_CONT;
  SendFrameEx(Op, AFinal, False, P, ALen);
  if AFinal then FOutInFragment := False;
  Result := True;
end;

function TWSProtocol.EndMessage(P: PByte; ALen: NativeInt): Boolean;
begin
  Result := SendFragment(P, ALen, True);
end;

procedure TWSProtocol.SendText(const S: RawByteString);
begin
  if S <> '' then
    SendDataMessage(WS_OP_TEXT, PByte(@S[1]), Length(S))
  else
    SendDataMessage(WS_OP_TEXT, nil, 0);
end;

procedure TWSProtocol.SendText(P: PByte; ALen: NativeInt);
begin
  SendDataMessage(WS_OP_TEXT, P, ALen);
end;

procedure TWSProtocol.SendBinary(P: PByte; ALen: NativeInt);
begin
  SendDataMessage(WS_OP_BINARY, P, ALen);
end;

procedure TWSProtocol.SendPing(P: PByte; ALen: NativeInt);
begin
  WSValidateControlLength(ALen);
  if not FCloseSent then
    SendFrame(WS_OP_PING, False, P, ALen);
end;

procedure TWSProtocol.SendPong(P: PByte; ALen: NativeInt);
begin
  WSValidateControlLength(ALen);
  if not FCloseSent then
    SendFrame(WS_OP_PONG, False, P, ALen);
end;

procedure TWSProtocol.QueueClose(ACode: Word; const AReason: string);
var
  Buf: array[0..WS_MAX_CONTROL_PAYLOAD - 1] of Byte;
  N: NativeInt;
begin
  if FCloseSent then Exit;
  FCloseSent := True;
  // 1005 echoes "no status" as an empty payload; every other code the
  // RFC reserves for local reporting (1004, 1006, 1015) or leaves
  // undefined would draw a 1002 from a conformant peer, so it travels
  // the same way.
  if not WSValidCloseCode(ACode) then
    SendFrame(WS_OP_CLOSE, False, nil, 0)
  else
  begin
    Buf[0] := ACode shr 8;
    Buf[1] := ACode and $FF;
    N := Length(AReason);
    if N > WS_MAX_CONTROL_PAYLOAD - 2 then
    begin
      N := WS_MAX_CONTROL_PAYLOAD - 2;
      // The first omitted byte must start a new UTF-8 character.
      while (N > 0) and ((Ord(AReason[N + 1]) and $C0) = $80) do Dec(N);
    end;
    if N > 0 then Move(AReason[1], Buf[2], N);
    SendFrame(WS_OP_CLOSE, False, @Buf[0], N + 2);
  end;
end;

procedure TWSProtocol.SendClose(ACode: Word; const AReason: string);
begin
  if (AReason <> '') and not Utf8Valid(@AReason[1], Length(AReason)) then
    raise EWSProtocol.Create('close reason is not UTF-8');
  if not FCloseSent then
  begin
    FCloseCode := ACode;
    FCloseReason := AReason;
    QueueClose(ACode, AReason);
  end;
end;

function TWSProtocol.Fail(ACode: Word; const AReason: string): Boolean;
begin
  FFailed := True;
  FDrain := True;
  FCloseCode := ACode;
  FCloseReason := AReason;
  QueueClose(ACode, AReason);
  if Assigned(FOnClose) then FOnClose(ACode, AReason);
  Result := False;
end;

function TWSProtocol.CloseDone: Boolean;
begin
  Result := FFailed or (FCloseSent and FCloseReceived);
end;

function TWSProtocol.HandleControl(const H: TWSFrameHeader; P: PByte): Boolean;
var
  Code: Word;
  Reason: string;
  N: NativeInt;
  U: UInt32;
begin
  Result := True;
  case H.Opcode of
    WS_OP_PING:
      begin
        // RFC 6455 §5.5.2 exempts only a received Close. A locally
        // initiated Close still permits the mandatory automatic Pong.
        if not FCloseReceived then SendFrame(WS_OP_PONG, False, P, H.PayloadLen);
        if Assigned(FOnPing) then FOnPing(P, H.PayloadLen);
      end;
    WS_OP_PONG:
      if Assigned(FOnPong) then FOnPong(P, H.PayloadLen);
    WS_OP_CLOSE:
      begin
        case H.PayloadLen of
          0: begin Code := 1005; Reason := ''; end;
          1: Exit(Fail(1002, 'close payload of one byte'));
        else
          Code := (UInt32(P[0]) shl 8) or P[1];
          if not WSValidCloseCode(Code) then
            Exit(Fail(1002, 'invalid close code'));
          N := H.PayloadLen - 2;
          U := UTF8_ACCEPT;
          if (not Utf8Advance(U, P + 2, N)) or (U <> UTF8_ACCEPT) then
            Exit(Fail(1007, 'close reason is not UTF-8'));
          SetLength(Reason, N);
          if N > 0 then Move(P[2], Reason[1], N);
        end;
        FCloseReceived := True;
        FPeerCloseCode := Code;
        FPeerCloseReason := Reason;
        FDrain := True;
        if not FCloseSent then
        begin
          FCloseCode := Code;
          FCloseReason := Reason;
          QueueClose(Code, '');
        end;
        if Assigned(FOnClose) then FOnClose(Code, Reason);
      end;
  end;
end;

function TWSProtocol.DeliverFragment(AFinal: Boolean; P: PByte;
  ALen: NativeInt): Boolean;
var
  First: Boolean;
begin
  Result := True;
  if AFinal then
  begin
    if FMsgText and (FUtf8 <> UTF8_ACCEPT) then
      Exit(Fail(1007, 'truncated UTF-8 at message end'));
    FMsgLen := 0;
  end;
  First := FMsgFragFirst;
  FMsgFragFirst := False;
  if Assigned(FOnFragment) then
    FOnFragment(FMsgText, First, AFinal, P, ALen);
  // A final compressed fragment borrows the inflater's output until
  // the handler returns. Keep it busy across a callback-side TrimBuffers.
  if AFinal then FInMessage := False;
end;

// The one place a complete message leaves the machine.
function TWSProtocol.DeliverMessage(P: PByte; ALen: NativeInt): Boolean;
begin
  Result := True;
  FMsgLen := 0;
  // Both assembly and inflate output can be borrowed by this handler.
  if Assigned(FOnMessage) then FOnMessage(FMsgText, P, ALen);
  FInMessage := False;
  // Release a spike assembly buffer after consecutive small messages
  // (P may point into FMsg during FOnMessage above). FCarry hysteresis is
  // owned by ClearCarry at the end of Ingest.
  if (FMsgLen = 0) and ShouldShrinkBuffer(Length(FMsg), ALen, FMsgSmallMsgs) then
    FMsg := nil;
end;

// An uncompressed message whose whole payload is one final frame sitting
// in the Ingest buffer (already unmasked and UTF-8 checked as a whole):
// deliver it from there.
function TWSProtocol.FinishInPlace(P: PByte; ALen: NativeInt): Boolean;
begin
  if FMsgText and (FUtf8 <> UTF8_ACCEPT) then
    Exit(Fail(1007, 'truncated UTF-8 at message end'));
  if Assigned(FOnFragment) then
    Exit(DeliverFragment(True, P, ALen));
  Result := DeliverMessage(P, ALen);
end;

function TWSProtocol.FinishMessage: Boolean;
var
  P: PByte;
  N, Prev: NativeInt;
begin
  Result := True;
  if FMsgCompressed then
  begin
    Prev := FInflater.OutSize;
    if not FInflater.Finish then
    begin
      if FInflater.OutSize > FMaxMessage then
        Exit(Fail(1009, 'message too big'))
      else
        Exit(Fail(1007, 'invalid deflate stream'));
    end;
    N := FInflater.OutSize;
    if N > 0 then P := @FInflater.OutData[0] else P := nil;
    if FMsgText then
    begin
      if (N > Prev) and
         (not Utf8Advance(FUtf8, P + Prev, N - Prev)) then
        Exit(Fail(1007, 'invalid UTF-8'));
      if FUtf8 <> UTF8_ACCEPT then
        Exit(Fail(1007, 'truncated UTF-8 at message end'));
    end;
    if Assigned(FOnFragment) then
      Exit(DeliverFragment(True, P, N));
  end
  else
  begin
    if FMsgText and (FUtf8 <> UTF8_ACCEPT) then
      Exit(Fail(1007, 'truncated UTF-8 at message end'));
    if Assigned(FOnFragment) then
      Exit(DeliverFragment(True, nil, 0));
    N := FMsgLen;
    if N > 0 then P := @FMsg[0] else P := nil;
  end;
  Result := DeliverMessage(P, N);
end;

function TWSProtocol.BeginDataFrame(const H: TWSFrameHeader): Boolean;
begin
  Result := True;

  if H.Opcode = WS_OP_CONT then
  begin
    if not FInMessage then
      Exit(Fail(1002, 'continuation without a message'));
  end
  else
  begin
    if FInMessage then
      Exit(Fail(1002, 'new data opcode inside a fragmented message'));
    FInMessage := True;
    FMsgText := H.Opcode = WS_OP_TEXT;
    FMsgCompressed := H.Rsv1;
    FMsgFragFirst := True;
    FUtf8 := UTF8_ACCEPT;
    FMsgLen := 0;
    if FMsgCompressed then
    begin
      if FInflater = nil then CreateInflater;
      FInflater.BeginMessage;
    end;
  end;

  // Cumulative uncompressed cap, checked at header time so an oversize
  // message dies before a payload byte is buffered. Compressed messages
  // are governed by the inflater's output cap instead.
  // Compare in the header's own width: narrowing a 64-bit length to
  // NativeInt first would let a 32-bit build wrap 2^32 + k down to k.
  if not FMsgCompressed then
    if UInt64(FMsgLen) + H.PayloadLen > UInt64(FMaxMessage) then
      Exit(Fail(1009, 'message too big'));
end;

function TWSProtocol.DataChunk(P: PByte; ALen: NativeInt): Boolean;
var
  Prev: NativeInt;
begin
  Result := True;
  if ALen = 0 then Exit;

  if FMsgCompressed then
  begin
    Prev := FInflater.OutSize;
    if not FInflater.Feed(P, ALen) then
    begin
      if FInflater.OutSize > FMaxMessage then
        Exit(Fail(1009, 'message too big'))
      else
        Exit(Fail(1007, 'invalid deflate stream'));
    end;
    // Fail-fast UTF-8 over whatever the inflater just produced.
    if FMsgText and (FInflater.OutSize > Prev) then
      if not Utf8Advance(FUtf8, @FInflater.OutData[Prev],
                         FInflater.OutSize - Prev) then
        Exit(Fail(1007, 'invalid UTF-8'));
  end
  else
  begin
    if FMsgText then
      if not Utf8Advance(FUtf8, P, ALen) then
        Exit(Fail(1007, 'invalid UTF-8'));
    if Assigned(FOnFragment) then
    begin
      Inc(FMsgLen, ALen);
      Exit(DeliverFragment(False, P, ALen));
    end;
    MovePayload(P, MsgReserve(ALen), ALen);
    Inc(FMsgLen, ALen);
  end;
end;

// Room for ALen more assembled bytes (ALen > 0); returns where they go.
// The caller advances FMsgLen once the chunk is accepted.
function TWSProtocol.MsgReserve(ALen: NativeInt): PByte;
var
  Need: NativeInt;
begin
  Need := FMsgLen + ALen;
  if Need > Length(FMsg) then
    SetLength(FMsg, Need + Need shr 1 + 64);
  Result := @FMsg[FMsgLen];
end;

// Assembly of a masked, uncompressed payload chunk: unmask straight
// into the assembly buffer (one pass instead of unmask-then-copy), then
// validate UTF-8 over the unmasked bytes. When OnFragment is assigned,
// unmask in place and deliver directly without copying into FMsg.
function TWSProtocol.AssembleMaskedChunk(P: PByte; ALen: NativeInt): Boolean;
var
  Dst: PByte;
begin
  Result := True;
  if ALen = 0 then Exit;
  if Assigned(FOnFragment) then
  begin
    ApplyMask(P, ALen, FStreamKey, FStreamOff);
    if FMsgText then
      if not Utf8Advance(FUtf8, P, ALen) then
        Exit(Fail(1007, 'invalid UTF-8'));
    Inc(FMsgLen, ALen);
    Exit(DeliverFragment(False, P, ALen));
  end;
  Dst := MsgReserve(ALen);
  ApplyMaskCopy(P, Dst, ALen, FStreamKey, FStreamOff);
  if FMsgText then
    if not Utf8Advance(FUtf8, Dst, ALen) then
      Exit(Fail(1007, 'invalid UTF-8'));
  Inc(FMsgLen, ALen);
end;

procedure TWSProtocol.ClearCarry;
begin
  FCarryLen := 0;
  if ShouldShrinkBuffer(Length(FCarry), FCarryPeak, FCarrySmallClears) then
    FCarry := nil;
  FCarryPeak := 0;
end;

function TWSProtocol.Ingest(P: PByte; ALen: NativeInt): Boolean;
var
  Work: PByte;
  WLen, Off, FrameEnd, Take: NativeInt;
  H: TWSFrameHeader;
  R: TWSParseResult;
  FromCarry: Boolean;

  procedure Stash(ASrc: PByte; N: NativeInt);
  begin
    if N > Length(FCarry) then
      SetLength(FCarry, N + N shr 1 + WS_MAX_HEADER);
    if (N > 0) and (ASrc <> @FCarry[0]) then
      Move(ASrc^, FCarry[0], N);
    FCarryLen := N;
    if N > FCarryPeak then FCarryPeak := N;
  end;

begin
  Result := True;
  if FFailed then Exit(False);
  if ALen <= 0 then Exit;

  if FDrain then Exit; // close already received: peer bytes are noise now

  if FCarryLen > 0 then
  begin
    // Splice: the leftover (at most a partial header or a split control
    // frame, header + 125) plus the whole new read, so the carry can be
    // as large as one read — and a data frame completed inside it is
    // delivered from here in place.
    if FCarryLen + ALen > Length(FCarry) then
      SetLength(FCarry, FCarryLen + ALen);
    MovePayload(P, @FCarry[FCarryLen], ALen);
    Inc(FCarryLen, ALen);
    if FCarryLen > FCarryPeak then FCarryPeak := FCarryLen;
    Work := @FCarry[0];
    WLen := FCarryLen;
    FromCarry := True;
  end
  else
  begin
    Work := P;
    WLen := ALen;
    FromCarry := False;
  end;

  Off := 0;
  while True do
  begin
    // A data frame mid-payload: stream chunks straight through with the
    // mask phase carried across Ingest calls — no copy into the carry, no
    // header reparse.
    if FStreamRemaining > 0 then
    begin
      Take := WLen - Off;
      if Take <= 0 then Break;
      if UInt64(Take) > FStreamRemaining then
        Take := NativeInt(FStreamRemaining);
      // Whole final frame of an uncompressed message with nothing
      // assembled before it: unmask in place, validate and deliver from
      // the buffer it already sits in instead of copying it into FMsg.
      if FStreamFin and (not FMsgCompressed) and (FMsgLen = 0) and
         (UInt64(Take) = FStreamRemaining) then
      begin
        if FStreamMasked then
          ApplyMask(Work + Off, Take, FStreamKey, FStreamOff);
        FStreamRemaining := 0;
        if FMsgText and (not Utf8Advance(FUtf8, Work + Off, Take)) then
          Exit(Fail(1007, 'invalid UTF-8'));
        Inc(Off, Take);
        if not FinishInPlace(Work + Off - Take, Take) then Exit(False);
        Continue;
      end;
      if FStreamMasked and (not FMsgCompressed) then
      begin
        if not AssembleMaskedChunk(Work + Off, Take) then Exit(False);
      end
      else
      begin
        // The inflater reads the chunk where it lies: unmask in place.
        if FStreamMasked then
          ApplyMask(Work + Off, Take, FStreamKey, FStreamOff);
        if not DataChunk(Work + Off, Take) then Exit(False);
      end;
      // Only the phase matters to the mask, and a compressed frame's
      // length is not capped: keep it mod 4 so it can never overflow.
      FStreamOff := (FStreamOff + PtrUInt(Take)) and 3;
      Dec(FStreamRemaining, Take);
      Inc(Off, Take);
      if (FStreamRemaining = 0) and FStreamFin then
        if not FinishMessage then Exit(False);
      Continue;
    end;

    if Off >= WLen then Break;

    R := ParseFrameHeader(Work + Off, WLen - Off, H);
    case R of
      wprProtocolError:
        Exit(Fail(1002, 'malformed frame header'));
      wprNeedMore:
        Break;
    end;

    // Police RSV before anything else (§5.2).
    if H.Rsv2 or H.Rsv3 then
      Exit(Fail(1002, 'reserved bits set'));
    if H.Rsv1 then
      if (not FDeflate.Enabled) or H.IsControl or (H.Opcode = WS_OP_CONT) then
        Exit(Fail(1002, 'unexpected RSV1'));

    // Masking direction (§5.1).
    if FRole = wsrServer then
    begin
      if not H.Masked then
        Exit(Fail(1002, 'client frame not masked'));
    end
    else if H.Masked then
      Exit(Fail(1002, 'server frame masked'));

    // Oversize uncompressed data frames die before we touch a byte of
    // them. A compressed frame's wire length does not bound what it
    // inflates to (incompressible data grows slightly under deflate), so
    // compressed messages — RSV1 on the first frame, carried by their
    // continuations — are governed by the inflater's output cap instead.
    if not H.IsControl then
      if not (H.Rsv1 or ((H.Opcode = WS_OP_CONT) and FInMessage and
              FMsgCompressed)) then
        if H.PayloadLen > UInt64(FMaxMessage) then
          Exit(Fail(1009, 'frame exceeds message cap'));

    if H.IsControl then
    begin
      // Control frames are tiny (<= 125) and processed whole.
      FrameEnd := Off + H.HeaderLen + NativeInt(H.PayloadLen);
      if FrameEnd > WLen then Break; // wait for the rest
      if H.Masked and (H.PayloadLen > 0) then
        ApplyMask(Work + Off + H.HeaderLen, H.PayloadLen, H.MaskKey, 0);
      if not HandleControl(H, Work + Off + H.HeaderLen) then Exit(False);
      if FDrain then
      begin
        FCarryLen := 0; // close consumed; anything after it is discarded
        Exit(True);
      end;
      Off := FrameEnd;
    end
    else
    begin
      if not BeginDataFrame(H) then Exit(False);
      FStreamRemaining := H.PayloadLen;
      FStreamFin := H.Fin;
      FStreamMasked := H.Masked;
      FStreamKey := H.MaskKey;
      FStreamOff := 0;
      Inc(Off, H.HeaderLen);
      if (FStreamRemaining = 0) and FStreamFin then
        if not FinishMessage then Exit(False);
      // loop re-enters the streaming branch for the payload (if any)
    end;
  end;

  // Keep whatever is left for the next read: at most a partial header or
  // a split control frame.
  if Off < WLen then
  begin
    if FromCarry and (Off > 0) then
      Move(FCarry[Off], FCarry[0], WLen - Off);
    if not FromCarry then
      Stash(Work + Off, WLen - Off)
    else
      FCarryLen := WLen - Off;
  end
  else
    ClearCarry;
end;

end.
