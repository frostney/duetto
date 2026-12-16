unit WS.Deflate;

// RFC 7692 permessage-deflate over paszlib (FPC's pure-Pascal zlib —
// no external libz, in keeping with lwpt's dependency-light stance).
// Raw deflate streams (negative windowBits), Z_SYNC_FLUSH framing, the
// 0x00 0x00 0xFF 0xFF tail stripped on send and re-appended on receive
// (§7.2.1), context takeover honored per negotiated flags.
//
// The inflater is streaming: the protocol layer feeds it fragment chunks
// as they arrive off the wire, output accumulates in an internal buffer
// with a hard cap — that cap is the compression-bomb guard.

{$I WS.Shared.inc}

interface

uses
  SysUtils,

  zbase;

type
  TWSDeflater = class
  private
    FStrm: z_stream;
    FNoTakeover: Boolean;
    FLive: Boolean;
    FBuf: TBytes;
  public
    constructor Create(AWindowBits: Integer; ANoTakeover: Boolean;
      ALevel: Integer = 6);
    destructor Destroy; override;
    // Compress one whole message into a fresh TBytes. Output has the
    // 4-byte tail already stripped and is never empty (an empty message
    // becomes #$00, §7.2.3.6).
    function CompressMessage(P: PByte; ALen: NativeInt;
      out AOut: TBytes): Boolean;
    // Compress into the deflater's reusable scratch buffer (zero
    // steady-state heap allocation on the hot send path). AOutPtr is
    // valid until the next compression, TrimScratch or Destroy call.
    function CompressTo(P: PByte; ALen: NativeInt; out AOutPtr: PByte;
      out AOutLen: NativeInt): Boolean;
    function HasOversizeScratch: Boolean; inline;
    procedure TrimScratch;
  end;

  TWSInflater = class
  private
    FStrm: z_stream;
    FNoTakeover: Boolean;
    FLive: Boolean;
    FOut: TBytes;
    FOutSize: NativeInt;
    FMaxOut: NativeInt;
    FOutLimit: NativeInt;
    FPreviousLarge: Boolean;
    FWindowStart: Cardinal;
    function RestartBlocks: Boolean;
    function Pump(P: PByte; ALen: NativeInt): Boolean;
    procedure ClearWindow;
  public
    constructor Create(AWindowBits: Integer; ANoTakeover: Boolean;
      AMaxOut: NativeInt);
    destructor Destroy; override;
    procedure BeginMessage;
    // Feed one (already unmasked) fragment chunk. False = corrupt stream
    // or output cap exceeded.
    function Feed(P: PByte; ALen: NativeInt): Boolean;
    // Message complete: append the 0x00 0x00 0xFF 0xFF tail and flush.
    function Finish: Boolean;
    // Call TrimScratch only between messages, after releasing OutData.
    function HasOversizeScratch: Boolean; inline;
    procedure TrimScratch;
    property OutData: TBytes read FOut;
    property OutSize: NativeInt read FOutSize;
  end;

implementation

uses
  zdeflate,
  zinflate;

const
  DeflateTail: array[0..3] of Byte = ($00, $00, $FF, $FF);
  DeflateShrinkFloor = 512 * 1024;
  InflaterInitialCap = 4096;

{ TWSDeflater }

constructor TWSDeflater.Create(AWindowBits: Integer; ANoTakeover: Boolean;
  ALevel: Integer);
begin
  inherited Create;
  FNoTakeover := ANoTakeover;
  FillChar(FStrm, SizeOf(FStrm), 0);
  FLive := deflateInit2(FStrm, ALevel, Z_DEFLATED, -AWindowBits, 8, 0) = Z_OK;
end;

destructor TWSDeflater.Destroy;
begin
  if FLive then deflateEnd(FStrm);
  inherited;
end;

function TWSDeflater.HasOversizeScratch: Boolean;
begin
  Result := Length(FBuf) > DeflateShrinkFloor;
end;

procedure TWSDeflater.TrimScratch;
begin
  if HasOversizeScratch then FBuf := nil;
end;

function TWSDeflater.CompressTo(P: PByte; ALen: NativeInt; out AOutPtr: PByte;
  out AOutLen: NativeInt): Boolean;
var
  Cap, Have: NativeInt;
  R: Integer;
begin
  Result := False;
  AOutPtr := nil;
  AOutLen := 0;
  if not FLive then Exit;

  // §7.2.3.6: emit the canonical single 0x00 (empty stored block header,
  // BFINAL=0) for an empty payload. paszlib would emit a two-byte empty
  // fixed-Huffman block (02 00) here; both are wire-valid, but 0x00 is
  // shorter and what the ecosystem (uWebSockets, Autobahn) produces.
  // Zero input cannot alter the deflate window, so stream state — and
  // therefore context takeover — is unaffected by skipping zlib.
  if ALen = 0 then
  begin
    TrimScratch;
    if Length(FBuf) = 0 then SetLength(FBuf, 64);
    FBuf[0] := $00;
    AOutPtr := @FBuf[0];
    AOutLen := 1;
    Exit(True);
  end;

  // deflateBound-ish: worst case for incompressible data plus flush tail.
  Cap := ALen + (ALen shr 8) + 64;
  if Cap <= DeflateShrinkFloor then TrimScratch;
  if Cap > Length(FBuf) then
    SetLength(FBuf, Cap)
  else
    Cap := Length(FBuf);
  Have := 0;

  FStrm.next_in := P;
  FStrm.avail_in := ALen;
  repeat
    FStrm.next_out := @FBuf[Have];
    FStrm.avail_out := Cap - Have;
    R := deflate(FStrm, Z_SYNC_FLUSH);
    if (R <> Z_OK) and (R <> Z_BUF_ERROR) then Exit;
    Have := Cap - FStrm.avail_out;
    if (FStrm.avail_in = 0) and (FStrm.avail_out > 0) then Break;
    if FStrm.avail_out = 0 then
    begin
      Cap := Cap * 2;
      SetLength(FBuf, Cap);
    end;
  until False;

  // §7.2.1: a sync flush always terminates with an empty stored block —
  // 0x00 0x00 0xFF 0xFF — which the wire format strips.
  if (Have < 4) or not CompareMem(@FBuf[Have - 4], @DeflateTail, 4) then
    Exit;
  Dec(Have, 4);

  if Have = 0 then
  begin
    // §7.2.3.6: an empty deflate block so the receiver's inflate has input.
    FBuf[0] := $00;
    Have := 1;
  end;

  if FNoTakeover then
    if deflateReset(FStrm) <> Z_OK then Exit;

  AOutPtr := @FBuf[0];
  AOutLen := Have;
  Result := True;
end;

function TWSDeflater.CompressMessage(P: PByte; ALen: NativeInt;
  out AOut: TBytes): Boolean;
var
  OutPtr: PByte;
  OutLen: NativeInt;
begin
  AOut := nil;
  Result := CompressTo(P, ALen, OutPtr, OutLen);
  if not Result then Exit;
  SetLength(AOut, OutLen);
  if OutLen > 0 then Move(OutPtr^, AOut[0], OutLen);
end;

{ TWSInflater }

constructor TWSInflater.Create(AWindowBits: Integer; ANoTakeover: Boolean;
  AMaxOut: NativeInt);
begin
  inherited Create;
  FNoTakeover := ANoTakeover;
  FMaxOut := AMaxOut;
  // One byte of slack past the cap: a message that inflates to exactly
  // FMaxOut leaves room in the buffer, so the pump ends on exhausted
  // input instead of tripping the bomb guard, and any further byte
  // still lands in the slack and fails FOutSize > FMaxOut.
  if AMaxOut < High(NativeInt) then
    FOutLimit := AMaxOut + 1
  else
    FOutLimit := AMaxOut;
  FillChar(FStrm, SizeOf(FStrm), 0);
  // Always inflate with the full 32 KB window. The negotiated
  // *_max_window_bits (8..15) bounds the peer's compressor, not what a
  // hostile stream may encode: deflate distances reach 32768 regardless,
  // and paszlib wraps a distance beyond a smaller window to memory before
  // the allocation. With 32 KB no distance can leave the window.
  // AWindowBits stays in the signature for the negotiated value.
  FLive := inflateInit2(FStrm, -15) = Z_OK;
  ClearWindow;
  SetLength(FOut, InflaterInitialCap);
end;

// paszlib is zlib 1.1-era inflate: its sliding window is GetMem'd, never
// cleared, and a back-reference reaching before the start of the
// produced output is copied from it rather than rejected (zlib 1.2 added
// the "invalid distance too far back" check). Until the inflater
// enforces that itself, keep the window free of anything a peer did not
// send: zeros after init, zeros again after every context reset.
procedure TWSInflater.ClearWindow;
var
  B: pInflate_blocks_state;
begin
  FWindowStart := 0;
  if (not FLive) or (FStrm.state = nil) then Exit;
  B := FStrm.state^.blocks;
  if (B = nil) or (B^.window = nil) then Exit;
  FillChar(B^.window^, B^.zend - B^.window, 0);
end;

// RFC 7692 §7.2.1 permits another byte-aligned block after BFINAL.
// FPC 3.2.2 zinflate drains the window, returns any unused input, and
// rewinds both window pointers on Z_STREAM_END. The bytes remain in
// the ring. Restart at the drained cursor so later back-references can
// still reach them, including earlier messages with context takeover.
function TWSInflater.RestartBlocks: Boolean;
var
  B: pInflate_blocks_state;
  Size: Cardinal;
begin
  B := FStrm.state^.blocks;
  Size := B^.zend - B^.window;
  FWindowStart := (FWindowStart + FStrm.total_out mod Size) mod Size;
  Result := inflateReset(FStrm) = Z_OK;
  if not Result then Exit;
  B^.write := B^.window + FWindowStart;
  B^.read := B^.write;
end;

destructor TWSInflater.Destroy;
begin
  if FLive then inflateEnd(FStrm);
  inherited;
end;

function TWSInflater.HasOversizeScratch: Boolean;
begin
  Result := Length(FOut) > DeflateShrinkFloor;
end;

procedure TWSInflater.TrimScratch;
begin
  FPreviousLarge := False;
  if not HasOversizeScratch then Exit;
  FOutSize := 0;
  FOut := nil;
  SetLength(FOut, InflaterInitialCap);
end;

procedure TWSInflater.BeginMessage;
var
  Large: Boolean;
begin
  // Drop a one-off spike at the next message. Two consecutive large
  // outputs establish a run worth keeping warm until small traffic or idle.
  Large := FOutSize > DeflateShrinkFloor;
  if not (Large and FPreviousLarge) then TrimScratch;
  FPreviousLarge := Large;
  FOutSize := 0;
end;

function TWSInflater.Pump(P: PByte; ALen: NativeInt): Boolean;
var
  R: Integer;
begin
  Result := False;
  FStrm.next_in := P;
  FStrm.avail_in := ALen;
  repeat
    if FOutSize = Length(FOut) then
    begin
      if NativeInt(Length(FOut)) >= FOutLimit then Exit; // bomb guard
      if NativeInt(Length(FOut)) * 2 > FOutLimit then
        SetLength(FOut, FOutLimit)
      else
        SetLength(FOut, Length(FOut) * 2);
    end;
    FStrm.next_out := @FOut[FOutSize];
    FStrm.avail_out := Length(FOut) - FOutSize;
    R := inflate(FStrm, Z_SYNC_FLUSH);
    if (R <> Z_OK) and (R <> Z_BUF_ERROR) and (R <> Z_STREAM_END) then Exit;
    FOutSize := Length(FOut) - FStrm.avail_out;
    if FOutSize > FMaxOut then Exit;
    if (R = Z_STREAM_END) and not RestartBlocks then Exit;
    // Drive the loop on output space, never on input alone: inflate can
    // swallow every input byte into its 32 KB window while decoded bytes
    // are still queued behind a full output buffer. A full buffer means
    // "pump again"; room left over means inflate emitted all it had.
    if FStrm.avail_out = 0 then Continue;
    if FStrm.avail_in = 0 then Break;
    if R = Z_BUF_ERROR then Exit; // input and room left, yet no progress
  until False;
  Result := True;
end;

function TWSInflater.Feed(P: PByte; ALen: NativeInt): Boolean;
begin
  if not FLive then Exit(False);
  if ALen = 0 then Exit(True);
  Result := Pump(P, ALen);
end;

function TWSInflater.Finish: Boolean;
var
  Tail: array[0..3] of Byte;
begin
  // The peer supplies the header of an empty stored block. Only its
  // four length bytes may be missing. Never use the synthetic tail to
  // finish a truncated Huffman stream or an incomplete final block.
  if not FLive or (inflateSyncPoint(FStrm) <> 1) or
     (FStrm.state^.blocks^.bitk <> 0) then Exit(False);
  Move(DeflateTail, Tail, 4);
  Result := Pump(@Tail[0], 4);
  if Result and FNoTakeover then
  begin
    Result := inflateReset(FStrm) = Z_OK;
    ClearWindow;
  end;
end;

end.
