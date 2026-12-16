unit WS.Handshake;

// RFC 6455 §4 opening handshake, both roles, plus RFC 7692
// permessage-deflate offer/response negotiation. Pure string work —
// transports feed it raw header blocks.

{$I WS.Shared.inc}

interface

const
  WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
  // Cap on an inbound request's header block; WS.Server answers 431
  // Request Header Fields Too Large past it.
  WS_MAX_HANDSHAKE = 16 * 1024;

type
  TWSDeflateParams = record
    Enabled: Boolean;
    ServerNoTakeover: Boolean;  // our compressor resets per message (server role)
    ClientNoTakeover: Boolean;  // peer compressor resets per message
    ServerMaxBits: Integer;     // server compressor, 8..15 on receipt
    ClientMaxBits: Integer;     // client compressor, 8..15 on receipt
    ServerMaxBitsPresent: Boolean;
    procedure Reset;
  end;

  // Classification of a complete request header block, computed as a
  // by-product of ServerParseRequest for the session layer's single-port
  // fallback (TWSServer.OnPlainRequest). A parseable request line
  // (method, target, version) is the precondition for anything but
  // wrkOther — noise that never yields those three is wrkOther even
  // when it carries an Upgrade header.
  //
  // wrkUpgrade: a WebSocket upgrade attempt — the request line parsed
  // and the Upgrade header lists "websocket" — whether or not the rest
  // of the handshake validates.
  // wrkPlain: a well-formed body-less non-upgrade request eligible for
  // the fallback — GET or HEAD, HTTP/1.1 or HTTP/1.0, with neither a
  // Content-Length nor a Transfer-Encoding header present (by name,
  // whatever the value) and no obs-fold continuation lines.
  // wrkOther: everything else (malformed, unknown HTTP version, or a
  // non-upgrade request that carries or advertises a body); always
  // refused.
  TWSRequestKind = (wrkOther, wrkUpgrade, wrkPlain);

  TWSServerHandshake = record
    Method: string;             // request-line method as received
    Path: string;               // request-target as received
    Host: string;
    Key: string;
    Version: Integer;
    UnsupportedVersion: Boolean;
    Protocols: string;          // raw Sec-WebSocket-Protocol value (app decides)
    SelectedProtocol: string;   // chosen subprotocol echoed in 101 ('' = none)
    ExtraHeaders: string;       // validated 'Name: Value'#13#10 lines appended to 101
    Origin: string;             // raw Origin value ('' when absent; app decides)
    Deflate: TWSDeflateParams;  // negotiated result (Enabled=False if none)
    Kind: TWSRequestKind;       // classification (valid even when parse fails)
    Failure: string;            // set when parse returns False
  end;

// Returns the offset just past the terminating CRLFCRLF, or 0 if not yet
// complete.
function HandshakeFindEnd(ABuf: PByte; ALen: Integer): Integer; overload;
function HandshakeFindEnd(const S: RawByteString): Integer; overload;
// Incremental form for an accumulator that grows one read at a time:
// the first AScanned bytes were already searched without a match, so the
// search resumes 3 bytes before them (where a CRLFCRLF straddling the
// old end starts at the earliest) instead of rescanning the whole
// buffer. Same result as the two-argument form.
function HandshakeFindEnd(ABuf: PByte; ALen, AScanned: Integer): Integer; overload;

function ComputeAccept(const AKey: string): string;

// Collect every value of header AName (case-insensitive) from a raw
// header block, joined with ', ' — RFC 7230 list semantics. Exported so
// OnPlainRequest / OnUpgradeRequest consumers can query arbitrary
// headers of the raw request block without a second HTTP parser — the
// same walk the server's own parse uses. Scanning stops at the
// first empty line: whatever follows the header block is a body or a
// pipelined request, never a header of this message.
function HeaderValue(const ARaw, AName: string): string;

// Header / subprotocol helpers for RFC 6455 §4.1 / §4.2.2 validation.
function HandshakeValidHeaderName(const S: string): Boolean;
function HandshakeValidHeaderValue(const S: string): Boolean;
// True when AName is managed by TWSClient's typed handshake options or
// WebSocket/HTTP framing (Host, Upgrade, Connection, Origin,
// Content-Length, Transfer-Encoding, Sec-WebSocket-*).
function HandshakeIsReservedClientHeader(const AName: string): Boolean;
// True when AName is managed by the server's 101 response framing
// (Upgrade, Connection, Sec-WebSocket-Accept/Extensions/Protocol,
// Content-Length, Transfer-Encoding).
function HandshakeIsReservedServerHeader(const AName: string): Boolean;
// True when CRLF-delimited AHeaders already contains a header matching
// AName (case-insensitive).
function HandshakeHasHeaderName(const AHeaders, AName: string): Boolean;
// Validate and join a client subprotocol offer list per RFC 6455 §4.1:
// rejects empty/invalid tokens and duplicates while preserving order.
function HandshakeJoinProtocols(const AProtocols: array of string;
  out AJoined, AErr: string): Boolean;
// Case-sensitive exact token match against a comma-separated
// Sec-WebSocket-Protocol offer list (RFC 6455 §4.1).
function HandshakeHasProtocol(const AOffered, ASelected: string): Boolean;
// Pick the first offered subprotocol present in AAllowed ('' if none).
function HandshakeMatchProtocol(const AOffered: string;
  const AAllowed: array of string): string;

// --- server role ---------------------------------------------------------
function ServerParseRequest(const ARaw: RawByteString; AAllowDeflate: Boolean;
  out AHS: TWSServerHandshake): Boolean;
function ServerBuildResponse(const AHS: TWSServerHandshake): RawByteString;
function ServerBuildReject(ACode: Integer; const AReason: string;
  AAdvertiseVersion: Boolean = False): RawByteString;

// --- client role ---------------------------------------------------------
// Crypto-quality random bytes (/dev/urandom on Unix, Randomize fallback).
// Exported for WS.Protocol's client-side mask-key generation.
procedure WSRandomBytes(P: PByte; N: Integer);
function ClientGenerateKey: string;
function ClientBuildRequest(const AHost, APath, AKey: string;
  AOfferDeflate: Boolean): string; overload;
function ClientBuildRequest(const AHost, APath, AKey: string;
  AOfferDeflate: Boolean; const AOrigin, AProtocols,
  AExtraHeaders: string): string; overload;
// AOfferedDeflate must mirror what ClientBuildRequest was called with:
// a server selecting an extension the client never offered is a §4.1
// connection failure.
function ClientParseResponse(const ARaw, AKey: string;
  AOfferedDeflate: Boolean;
  out ADeflate: TWSDeflateParams; out AErr: string): Boolean; overload;
function ClientParseResponse(const ARaw, AKey: string;
  AOfferedDeflate: Boolean; const AOfferedProtocols: string;
  out ADeflate: TWSDeflateParams; out ASelectedProtocol: string;
  out AErr: string): Boolean; overload;

implementation

uses
  SysUtils,

  sha1;

// Plain table base64 — the FCL's EncodeStringBase64 routes through two
// stream objects per call, which is two heap allocations too many for a
// 20-byte digest on the connection-setup path.
const
  B64: array[0..63] of AnsiChar =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function Base64Encode(P: PByte; ALen: Integer): string;
var
  I, O: Integer;
  B: UInt32;
begin
  SetLength(Result, ((ALen + 2) div 3) * 4);
  I := 0;
  O := 1;
  while I + 3 <= ALen do
  begin
    B := (UInt32(P[I]) shl 16) or (UInt32(P[I + 1]) shl 8) or P[I + 2];
    Result[O] := B64[(B shr 18) and 63];
    Result[O + 1] := B64[(B shr 12) and 63];
    Result[O + 2] := B64[(B shr 6) and 63];
    Result[O + 3] := B64[B and 63];
    Inc(I, 3);
    Inc(O, 4);
  end;
  case ALen - I of
    1:
    begin
      B := UInt32(P[I]) shl 16;
      Result[O] := B64[(B shr 18) and 63];
      Result[O + 1] := B64[(B shr 12) and 63];
      Result[O + 2] := '=';
      Result[O + 3] := '=';
    end;
    2:
    begin
      B := (UInt32(P[I]) shl 16) or (UInt32(P[I + 1]) shl 8);
      Result[O] := B64[(B shr 18) and 63];
      Result[O + 1] := B64[(B shr 12) and 63];
      Result[O + 2] := B64[(B shr 6) and 63];
      Result[O + 3] := '=';
    end;
  end;
end;

// Append-into-stack-buffer builder for the request/response constructors.
// FPC routes `LocalStr := Func(...)` through a nil hidden temporary, so a
// function built from repeated `Result := Result + ...` reallocates per
// append AND per call when assigned to a procedure-local — measured at 9x
// the cost of the same call assigned to a global. Building into a fixed
// buffer and materialising the string once makes the cost identical
// regardless of the caller's destination.
//
// The stack buffer is only the fast path. Our own fixed text is < 300
// bytes, but the caller supplies the path, host and reject reason, with
// no bound (a JWT in the query string is the everyday long case). Content
// that outgrows the buffer moves to a heap string that doubles, so the
// output is always exactly what was appended: a clamp would drop the
// terminating blank line or leave Content-Length longer than the body.
const
  BuilderStackBytes = 2048;

type
  TWSStrBuilder = record
    Buf: array[0..BuilderStackBytes - 1] of AnsiChar;
    Heap: string;  // '' until the content outgrows Buf, then holds it all
    Cap: Integer;  // bytes the current storage holds
    Len: Integer;
    procedure Init; inline;
    procedure App(const S: string); inline;
    procedure Grow(ANeed: SizeInt);
    function Done: string;
  end;

procedure TWSStrBuilder.Init;
begin
  // Done hands Heap out shared; a reused builder must not write into it.
  Heap := '';
  Len := 0;
  Cap := BuilderStackBytes;
end;

procedure TWSStrBuilder.App(const S: string);
var
  N: SizeInt;
begin
  N := Length(S);
  if N = 0 then Exit;
  if N > Cap - Len then Grow(Len + N);
  if Pointer(Heap) = nil then
    Move(S[1], Buf[Len], N)
  else
    Move(S[1], PAnsiChar(Pointer(Heap))[Len], N);
  Inc(Len, N);
end;

// Out of line: only content past BuilderStackBytes reaches it.
procedure TWSStrBuilder.Grow(ANeed: SizeInt);
var
  NewCap: Integer;
begin
  // Len and Cap are Integer: content past 2 GiB cannot be represented.
  if ANeed > MaxInt then Error(reOutOfMemory);
  NewCap := Cap;
  while NewCap < ANeed do
    if NewCap > MaxInt div 2 then
      NewCap := ANeed
    else
      NewCap := NewCap * 2;
  if Pointer(Heap) = nil then
  begin
    SetLength(Heap, NewCap);
    Move(Buf[0], Heap[1], Len);
  end
  else
    SetLength(Heap, NewCap); // sole owner: SetLength keeps the bytes
  Cap := NewCap;
end;

function TWSStrBuilder.Done: string;
begin
  if Pointer(Heap) = nil then
    SetString(Result, PAnsiChar(@Buf[0]), Len)
  else
  begin
    SetLength(Heap, Len);
    Result := Heap;
  end;
end;


procedure TWSDeflateParams.Reset;
begin
  Enabled := False;
  ServerNoTakeover := False;
  ClientNoTakeover := False;
  ServerMaxBits := 15;
  ClientMaxBits := 15;
  ServerMaxBitsPresent := False;
end;

function HandshakeFindEnd(ABuf: PByte; ALen: Integer): Integer; overload;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to ALen - 4 do
    if (ABuf[I] = 13) and (ABuf[I + 1] = 10) and
       (ABuf[I + 2] = 13) and (ABuf[I + 3] = 10) then
      Exit(I + 4);
end;

function HandshakeFindEnd(const S: RawByteString): Integer; overload;
begin
  if S = '' then Exit(0);
  Result := HandshakeFindEnd(PByte(@S[1]), Length(S));
end;

function HandshakeFindEnd(ABuf: PByte; ALen, AScanned: Integer): Integer; overload;
var
  Start: Integer;
begin
  Start := AScanned - 3;
  if Start < 0 then Start := 0;
  if Start >= ALen then Exit(0);
  Result := HandshakeFindEnd(@ABuf[Start], ALen - Start);
  if Result > 0 then Inc(Result, Start);
end;

function ComputeAccept(const AKey: string): string;
var
  Digest: TSHA1Digest;
begin
  Digest := SHA1String(AKey + WS_GUID);
  Result := Base64Encode(@Digest, 20);
end;

// --- small header helpers -------------------------------------------------

function SameTextTrim(const A, B: string): Boolean;
begin
  Result := SameText(Trim(A), B);
end;

// Comma-separated token list contains AToken (case-insensitive)?
function TokenListHas(const AValue, AToken: string): Boolean;
var
  Rest, Item: string;
  P: Integer;
begin
  Result := False;
  Rest := AValue;
  while Rest <> '' do
  begin
    P := Pos(',', Rest);
    if P = 0 then
    begin
      Item := Rest;
      Rest := '';
    end
    else
    begin
      Item := Copy(Rest, 1, P - 1);
      Rest := Copy(Rest, P + 1, MaxInt);
    end;
    if SameTextTrim(Item, AToken) then Exit(True);
  end;
end;

function HandshakeValidHeaderName(const S: string): Boolean;
var
  I: Integer;
  C: AnsiChar;
begin
  if S = '' then Exit(False);
  for I := 1 to Length(S) do
  begin
    C := S[I];
    // RFC 7230 tchar subset: printable ASCII minus separators/delimiters.
    if (Ord(C) <= 32) or (Ord(C) >= 127) or
       (C in ['(', ')', '<', '>', '@', ',', ';', ':', '\', '"',
              '/', '[', ']', '?', '=', '{', '}']) then
      Exit(False);
  end;
  Result := True;
end;

function HandshakeValidHeaderValue(const S: string): Boolean;
var
  I: Integer;
  B: Byte;
begin
  // RFC 9110 §5.5: field values permit VCHAR (0x21..0x7E), SP (0x20),
  // HTAB (0x09), and obs-text (0x80..0xFF); reject all other CTLs
  // (0x00..0x08, 0x0A..0x1F, 0x7F).
  for I := 1 to Length(S) do
  begin
    B := Ord(S[I]);
    if ((B < 32) and (B <> 9)) or (B = 127) then Exit(False);
  end;
  Result := True;
end;

// Client handshake response header checks and protocol joining live below
// HandshakeHasProtocol because HandshakeJoinProtocols checks duplicates
// through it.
function HandshakeIsReservedClientHeader(const AName: string): Boolean;
begin
  Result := SameText(AName, 'Host') or
    SameText(AName, 'Upgrade') or
    SameText(AName, 'Connection') or
    SameText(AName, 'Origin') or
    SameText(AName, 'Content-Length') or
    SameText(AName, 'Transfer-Encoding') or
    SameText(AName, 'Sec-WebSocket-Key') or
    SameText(AName, 'Sec-WebSocket-Accept') or
    SameText(AName, 'Sec-WebSocket-Version') or
    SameText(AName, 'Sec-WebSocket-Extensions') or
    SameText(AName, 'Sec-WebSocket-Protocol');
end;

function HandshakeIsReservedServerHeader(const AName: string): Boolean;
begin
  Result := SameText(AName, 'Upgrade') or
    SameText(AName, 'Connection') or
    SameText(AName, 'Content-Length') or
    SameText(AName, 'Transfer-Encoding') or
    SameText(AName, 'Sec-WebSocket-Accept') or
    SameText(AName, 'Sec-WebSocket-Extensions') or
    SameText(AName, 'Sec-WebSocket-Protocol');
end;

function HandshakeHasHeaderName(const AHeaders, AName: string): Boolean;
var
  I, LineStart, Colon: Integer;
  Line, Existing: string;
begin
  Result := False;
  if (AHeaders = '') or (AName = '') then Exit;
  LineStart := 1;
  I := 1;
  while I <= Length(AHeaders) do
  begin
    if (AHeaders[I] = #13) and (I < Length(AHeaders)) and
       (AHeaders[I + 1] = #10) then
    begin
      Line := Copy(AHeaders, LineStart, I - LineStart);
      Colon := Pos(':', Line);
      if Colon > 1 then
      begin
        Existing := Copy(Line, 1, Colon - 1);
        if SameText(Existing, AName) then Exit(True);
      end;
      Inc(I, 2);
      LineStart := I;
    end
    else
      Inc(I);
  end;
end;

function HandshakeHasProtocol(const AOffered, ASelected: string): Boolean;
var
  Rest, Item: string;
  P: Integer;
begin
  Result := False;
  if (AOffered = '') or (ASelected = '') then Exit;
  Rest := AOffered;
  while Rest <> '' do
  begin
    P := Pos(',', Rest);
    if P = 0 then
    begin
      Item := Trim(Rest);
      Rest := '';
    end
    else
    begin
      Item := Trim(Copy(Rest, 1, P - 1));
      Rest := Copy(Rest, P + 1, MaxInt);
    end;
    if Item = ASelected then Exit(True);
  end;
end;

function HandshakeJoinProtocols(const AProtocols: array of string;
  out AJoined, AErr: string): Boolean;
var
  I: Integer;
  Tok: string;
begin
  AJoined := '';
  AErr := '';
  for I := 0 to High(AProtocols) do
  begin
    Tok := Trim(AProtocols[I]);
    if (Tok = '') or (not HandshakeValidHeaderName(Tok)) then
    begin
      AErr := Format('invalid subprotocol token ''%s''', [AProtocols[I]]);
      Exit(False);
    end;
    if HandshakeHasProtocol(AJoined, Tok) then
    begin
      AErr := Format('duplicate subprotocol token ''%s''', [Tok]);
      Exit(False);
    end;
    if AJoined <> '' then AJoined := AJoined + ', ';
    AJoined := AJoined + Tok;
  end;
  Result := True;
end;

function HandshakeMatchProtocol(const AOffered: string;
  const AAllowed: array of string): string;
var
  Rest, Item: string;
  P, I: Integer;
begin
  Result := '';
  if (AOffered = '') or (Length(AAllowed) = 0) then Exit;
  Rest := AOffered;
  while Rest <> '' do
  begin
    P := Pos(',', Rest);
    if P = 0 then
    begin
      Item := Trim(Rest);
      Rest := '';
    end
    else
    begin
      Item := Trim(Copy(Rest, 1, P - 1));
      Rest := Copy(Rest, P + 1, MaxInt);
    end;
    if Item = '' then Continue;
    for I := 0 to High(AAllowed) do
      if Item = AAllowed[I] then Exit(Item);
  end;
end;

// Collect every value of header AName (case-insensitive) from a raw header
// block, joined with ', ' — RFC 7230 list semantics — and report how many
// matching header lines appeared (so callers can distinguish an absent
// header from a present empty one, or reject duplicate single-value fields).
procedure HeaderCountAndValue(const ARaw, AName: string;
  out ACount: Integer; out AVal: string);
var
  LineStart, I, Colon: Integer;
  Line, N, V: string;
begin
  ACount := 0;
  AVal := '';
  LineStart := 1;
  for I := 1 to Length(ARaw) do
    if ARaw[I] = #10 then
    begin
      Line := Copy(ARaw, LineStart, I - LineStart);
      if (Line <> '') and (Line[Length(Line)] = #13) then
        SetLength(Line, Length(Line) - 1);
      LineStart := I + 1;
      // The blank line terminates the header block. Bytes past it are a
      // body or a pipelined request; folding them in would let a second
      // message contribute headers to this one.
      if Line = '' then Exit;
      Colon := Pos(':', Line);
      if Colon > 0 then
      begin
        N := Trim(Copy(Line, 1, Colon - 1));
        if SameText(N, AName) then
        begin
          Inc(ACount);
          V := Trim(Copy(Line, Colon + 1, MaxInt));
          if AVal <> '' then AVal := AVal + ', ';
          AVal := AVal + V;
        end;
      end;
    end;
end;

function HeaderValue(const ARaw, AName: string): string;
var
  UnusedCount: Integer;
begin
  HeaderCountAndValue(ARaw, AName, UnusedCount, Result);
end;

function StripQuotes(const S: string): string;
begin
  Result := Trim(S);
  if (Length(Result) >= 2) and (Result[1] = '"') and
     (Result[Length(Result)] = '"') then
    Result := Copy(Result, 2, Length(Result) - 2);
end;

// Parse one permessage-deflate offer/response (the part after the extension
// name). Returns False on an unknown or malformed parameter — for offers the
// caller then skips to the next offer; for responses it is fatal.
// AIsResponse tightens rules: client_max_window_bits in a response must
// carry a value.
function ParseDeflateParams(const AParams: string; AIsResponse: Boolean;
  var D: TWSDeflateParams): Boolean;
var
  Rest, Item, Name, Value: string;
  P, EQ, Bits: Integer;
  SeenServerNT, SeenClientNT, SeenServerMB, SeenClientMB: Boolean;
begin
  Result := False;
  SeenServerNT := False; SeenClientNT := False;
  SeenServerMB := False; SeenClientMB := False;
  Rest := AParams;
  while Rest <> '' do
  begin
    P := Pos(';', Rest);
    if P = 0 then
    begin
      Item := Trim(Rest);
      Rest := '';
    end
    else
    begin
      Item := Trim(Copy(Rest, 1, P - 1));
      Rest := Copy(Rest, P + 1, MaxInt);
    end;
    if Item = '' then Continue;

    EQ := Pos('=', Item);
    if EQ = 0 then
    begin
      Name := LowerCase(Item);
      Value := '';
    end
    else
    begin
      Name := LowerCase(Trim(Copy(Item, 1, EQ - 1)));
      Value := StripQuotes(Copy(Item, EQ + 1, MaxInt));
    end;

    if Name = 'server_no_context_takeover' then
    begin
      if (EQ <> 0) or SeenServerNT then Exit;
      SeenServerNT := True;
      D.ServerNoTakeover := True;
    end
    else if Name = 'client_no_context_takeover' then
    begin
      if (EQ <> 0) or SeenClientNT then Exit;
      SeenClientNT := True;
      D.ClientNoTakeover := True;
    end
    else if Name = 'server_max_window_bits' then
    begin
      // The receiver can inflate every RFC window. Only our own
      // compressor needs at least 9 bits.
      if SeenServerMB then Exit;
      SeenServerMB := True;
      if not TryStrToInt(Value, Bits) or (IntToStr(Bits) <> Value) then Exit;
      if (Bits < 8) or (Bits > 15) or ((Bits = 8) and not AIsResponse) then Exit;
      D.ServerMaxBitsPresent := True;
      D.ServerMaxBits := Bits;
    end
    else if Name = 'client_max_window_bits' then
    begin
      if SeenClientMB then Exit;
      SeenClientMB := True;
      if Value = '' then
      begin
        // Valid only in an offer: "I could limit my window if you ask."
        if AIsResponse or (EQ <> 0) then Exit;
      end
      else
      begin
        if not TryStrToInt(Value, Bits) or (IntToStr(Bits) <> Value) then Exit;
        if (Bits < 8) or (Bits > 15) or ((Bits = 8) and AIsResponse) then Exit;
        D.ClientMaxBits := Bits;
      end;
    end
    else
      Exit; // unknown parameter: offer unacceptable / response fatal
  end;
  Result := True;
end;

// Walk a Sec-WebSocket-Extensions value, take the first acceptable
// permessage-deflate offer. Comma splitting at top level is safe here:
// quoted values in this extension are integers, never contain commas.
function NegotiateDeflate(const AExtensions: string;
  var D: TWSDeflateParams): Boolean;
var
  Rest, Offer, Name, Params: string;
  P, SC: Integer;
  Trial: TWSDeflateParams;
begin
  Result := False;
  Rest := AExtensions;
  while Rest <> '' do
  begin
    P := Pos(',', Rest);
    if P = 0 then
    begin
      Offer := Trim(Rest);
      Rest := '';
    end
    else
    begin
      Offer := Trim(Copy(Rest, 1, P - 1));
      Rest := Copy(Rest, P + 1, MaxInt);
    end;
    if Offer = '' then Continue;

    SC := Pos(';', Offer);
    if SC = 0 then
    begin
      Name := LowerCase(Trim(Offer));
      Params := '';
    end
    else
    begin
      Name := LowerCase(Trim(Copy(Offer, 1, SC - 1)));
      Params := Copy(Offer, SC + 1, MaxInt);
    end;

    if Name <> 'permessage-deflate' then Continue;

    Trial.Reset;
    if ParseDeflateParams(Params, False, Trial) then
    begin
      Trial.Enabled := True;
      D := Trial;
      Exit(True);
    end;
    // unacceptable offer: try the next one
  end;
end;

// --- server role ----------------------------------------------------------


// One walk over the header block, filling slots for the names the server
// cares about. Repeated headers comma-join, mirroring HeaderValue (RFC
// 7230 list folding). Replaces seven full-request rescans on the
// connection-setup path.
//
// Slot indices — SrvHdrCount sizes both the name table and the collected
// array, so the two can never drift apart.
const
  ShiUpgrade = 0;
  ShiConnection = 1;
  ShiVersion = 2;
  ShiKey = 3;
  ShiHost = 4;
  ShiProtocol = 5;
  ShiExtensions = 6;
  ShiContentLength = 7;
  ShiTransferEncoding = 8;
  ShiOrigin = 9;
  SrvHdrCount = 10;

  SRV_HDR_NAMES: array[0..SrvHdrCount - 1] of string = (
    'Upgrade', 'Connection', 'Sec-WebSocket-Version', 'Sec-WebSocket-Key',
    'Host', 'Sec-WebSocket-Protocol', 'Sec-WebSocket-Extensions',
    'Content-Length', 'Transfer-Encoding', 'Origin');

type
  // Seen records that the header NAME appeared, independently of Value:
  // an empty-valued 'Content-Length:' is still a Content-Length, and the
  // body-less gate must key off presence, not off a non-empty value.
  TSrvHeader = record
    Value: string;
    Seen: Boolean;
  end;

  TSrvHeaders = array[0..SrvHdrCount - 1] of TSrvHeader;

function NameIsCI(P: PAnsiChar; L: Integer; const N: string): Boolean;
var
  I: Integer;
  A, B: AnsiChar;
begin
  if L <> Length(N) then Exit(False);
  for I := 0 to L - 1 do
  begin
    A := P[I];
    B := N[I + 1];
    if A in ['A'..'Z'] then Inc(A, 32);
    if B in ['A'..'Z'] then Inc(B, 32);
    if A <> B then Exit(False);
  end;
  Result := True;
end;

// AObsFold reports that at least one header line began with SP or HTAB,
// i.e. an RFC 7230 §3.2.4 obs-fold continuation of the previous header.
// Continuation lines are not parsed as headers (their leading whitespace
// makes the name comparison fail anyway); the flag lets the classifier
// fail closed on a construct that is deprecated and ambiguous to split.
procedure CollectServerHeaders(const ARaw: RawByteString; out H: TSrvHeaders;
  out AObsFold: Boolean);
var
  P, PEnd, LineStart, LineEnd, Colon, NEnd, VStart, VEnd: PAnsiChar;
  K: Integer;
  V: string;
begin
  for K := 0 to High(H) do
  begin
    H[K].Value := '';
    H[K].Seen := False;
  end;
  AObsFold := False;
  P := PAnsiChar(ARaw);
  PEnd := P + Length(ARaw);
  // skip the request line
  while (P < PEnd) and (P^ <> #10) do Inc(P);
  if P < PEnd then Inc(P);
  while P < PEnd do
  begin
    LineStart := P;
    while (P < PEnd) and (P^ <> #10) do Inc(P);
    LineEnd := P;
    if P < PEnd then Inc(P); // past the LF
    if (LineEnd > LineStart) and ((LineEnd - 1)^ = #13) then Dec(LineEnd);
    // The blank line ends this message's headers. Stop rather than skip:
    // a pipelined follow-up request sits right behind it and its headers
    // are not ours to collect, whatever the caller handed us.
    if LineEnd = LineStart then Break;
    if LineStart^ in [' ', #9] then
    begin
      AObsFold := True;
      Continue;
    end;
    Colon := LineStart;
    while (Colon < LineEnd) and (Colon^ <> ':') do Inc(Colon);
    if Colon = LineEnd then Continue;
    // trim the name
    NEnd := Colon;
    while (NEnd > LineStart) and ((NEnd - 1)^ in [' ', #9]) do Dec(NEnd);
    for K := 0 to High(SRV_HDR_NAMES) do
      if NameIsCI(LineStart, NEnd - LineStart, SRV_HDR_NAMES[K]) then
      begin
        VStart := Colon + 1;
        while (VStart < LineEnd) and (VStart^ in [' ', #9]) do Inc(VStart);
        VEnd := LineEnd;
        while (VEnd > VStart) and ((VEnd - 1)^ in [' ', #9]) do Dec(VEnd);
        SetString(V, VStart, VEnd - VStart);
        // Join on the accumulated value (not on Seen) so an empty first
        // occurrence cannot prepend a stray ', ' — Seen stays purely
        // additive and leaves every existing value identical.
        if H[K].Value = '' then
          H[K].Value := V
        else
          H[K].Value := H[K].Value + ', ' + V;
        H[K].Seen := True;
        Break;
      end;
  end;
end;

function ServerParseRequest(const ARaw: RawByteString; AAllowDeflate: Boolean;
  out AHS: TWSServerHandshake): Boolean;
var
  EOL, SP1, SP2: Integer;
  RequestLine, Method, HttpVersion: RawByteString;
  H: TSrvHeaders;
  IsUpgrade, ObsFold: Boolean;
begin
  Result := False;
  AHS := Default(TWSServerHandshake);
  AHS.Deflate.Reset;
  CollectServerHeaders(ARaw, H, ObsFold);

  EOL := Pos(#13#10, ARaw);
  if EOL = 0 then begin AHS.Failure := 'malformed request line'; Exit; end;
  RequestLine := Copy(ARaw, 1, EOL - 1);

  SP1 := Pos(' ', RequestLine);
  SP2 := 0;
  if SP1 > 0 then SP2 := Pos(' ', RequestLine, SP1 + 1);
  if (SP1 = 0) or (SP2 = 0) then
  begin
    AHS.Failure := 'malformed request line';
    Exit;
  end;
  Method := Copy(RequestLine, 1, SP1 - 1);
  HttpVersion := Copy(RequestLine, SP2 + 1, MaxInt);
  AHS.Method := Method;
  AHS.Path := Copy(RequestLine, SP1 + 1, SP2 - SP1 - 1);
  AHS.Host := H[ShiHost].Value;

  // Classify before validating: the session layer's single-port
  // fallback needs to know, even when the checks below fail, whether
  // this was an upgrade attempt, a body-less plain request, or noise.
  // (Default() above already left Kind = wrkOther — which is also where
  // an unparseable request line stops, above, before we get here.)
  //
  // The plain gate is deliberately fail-closed: the fallback answers
  // exactly one request and then closes, so anything that could carry
  // or imply a body must not reach it.
  //   * Content-Length / Transfer-Encoding disqualify on NAME presence,
  //     whatever the value — 'Content-Length: 0' and an empty-valued
  //     'Content-Length:' are both out. Zero is a documented part of
  //     the contract, not an oversight: the scope is body-less by
  //     header shape, not by byte count.
  //   * obs-fold (RFC 7230 §3.2.4) anywhere in the block disqualifies:
  //     it is deprecated, and a folded Content-Length is exactly the
  //     smuggling shape the gate exists to keep out.
  //   * The HTTP version must be one we know. The upgrade path stays
  //     lenient about it (and about method case — SameText below is a
  //     deliberate deviation from RFC 7230's case-sensitive methods,
  //     kept for symmetry with the upgrade path rather than tightened
  //     here); the fallback does not extend that leniency.
  IsUpgrade := TokenListHas(H[ShiUpgrade].Value, 'websocket');
  if IsUpgrade then
    AHS.Kind := wrkUpgrade
  else if (SameText(Method, 'GET') or SameText(Method, 'HEAD')) and
    ((HttpVersion = 'HTTP/1.1') or (HttpVersion = 'HTTP/1.0')) and
    (not ObsFold) and (not H[ShiContentLength].Seen) and
    (not H[ShiTransferEncoding].Seen) then
    AHS.Kind := wrkPlain;

  if not SameText(Method, 'GET') then
  begin
    AHS.Failure := 'method must be GET';
    Exit;
  end;

  if not IsUpgrade then
  begin
    AHS.Failure := 'missing Upgrade: websocket';
    Exit;
  end;
  if not TokenListHas(H[ShiConnection].Value, 'Upgrade') then
  begin
    AHS.Failure := 'missing Connection: Upgrade';
    Exit;
  end;

  if H[ShiVersion].Value = '13' then
    AHS.Version := 13
  else
  begin
    AHS.Version := StrToIntDef(H[ShiVersion].Value, -1);
    AHS.UnsupportedVersion := H[ShiVersion].Value <> '';
    AHS.Failure := 'unsupported version';
    Exit;
  end;

  AHS.Key := H[ShiKey].Value;
  // 16 random bytes, base64: exactly 24 chars ending in '=='.
  if (Length(AHS.Key) <> 24) then
  begin
    AHS.Failure := 'bad Sec-WebSocket-Key';
    Exit;
  end;

  AHS.Protocols := H[ShiProtocol].Value;
  AHS.Origin := H[ShiOrigin].Value;

  if AAllowDeflate then
    NegotiateDeflate(H[ShiExtensions].Value, AHS.Deflate);

  Result := True;
end;

function ServerBuildResponse(const AHS: TWSServerHandshake): RawByteString;
var
  B: TWSStrBuilder;
begin
  B.Init;
  B.App('HTTP/1.1 101 Switching Protocols'#13#10 +
    'Upgrade: websocket'#13#10 +
    'Connection: Upgrade'#13#10 +
    'Sec-WebSocket-Accept: ');
  B.App(ComputeAccept(AHS.Key));
  B.App(#13#10);
  if (AHS.SelectedProtocol <> '') and
     HandshakeValidHeaderValue(AHS.SelectedProtocol) then
  begin
    B.App('Sec-WebSocket-Protocol: ');
    B.App(AHS.SelectedProtocol);
    B.App(#13#10);
  end;
  if AHS.Deflate.Enabled then
  begin
    B.App('Sec-WebSocket-Extensions: permessage-deflate');
    if AHS.Deflate.ServerNoTakeover then
      B.App('; server_no_context_takeover');
    if AHS.Deflate.ClientNoTakeover then
      B.App('; client_no_context_takeover');
    // An explicitly offered 15 still requires an answer (§7.1.2.1).
    if AHS.Deflate.ServerMaxBitsPresent or (AHS.Deflate.ServerMaxBits < 15) then
    begin
      B.App('; server_max_window_bits=');
      B.App(IntToStr(AHS.Deflate.ServerMaxBits));
    end;
    B.App(#13#10);
  end;
  if AHS.ExtraHeaders <> '' then
    B.App(AHS.ExtraHeaders);
  B.App(#13#10);
  Result := B.Done;
end;

function ServerBuildReject(ACode: Integer; const AReason: string;
  AAdvertiseVersion: Boolean): RawByteString;
var
  StatusText: string;
  B: TWSStrBuilder;
begin
  case ACode of
    400: StatusText := 'Bad Request';
    403: StatusText := 'Forbidden';
    426: StatusText := 'Upgrade Required';
    431: StatusText := 'Request Header Fields Too Large'; // RFC 6585 §5
  else
    StatusText := 'Error';
  end;
  B.Init;
  B.App('HTTP/1.1 ');
  B.App(IntToStr(ACode));
  B.App(' ');
  B.App(StatusText);
  B.App(#13#10'Connection: close'#13#10);
  if (ACode = 426) or AAdvertiseVersion then
    B.App('Sec-WebSocket-Version: 13'#13#10);
  B.App('Content-Length: ');
  B.App(IntToStr(Length(AReason)));
  B.App(#13#10'Content-Type: text/plain'#13#10#13#10);
  B.App(AReason);
  Result := B.Done;
end;

// --- client role ----------------------------------------------------------

var
  GRandInit: Boolean = False;

procedure WSRandomBytes(P: PByte; N: Integer);
var
  F: file of Byte;
  Got: Integer;
begin
  {$ifdef UNIX}
  AssignFile(F, '/dev/urandom');
  {$I-} System.Reset(F); {$I+}
  if IOResult = 0 then
  begin
    BlockRead(F, P^, N, Got);
    CloseFile(F);
    if Got = N then Exit;
  end;
  {$endif}
  if not GRandInit then
  begin
    Randomize;
    GRandInit := True;
  end;
  while N > 0 do
  begin
    P^ := Byte(Random(256));
    Inc(P);
    Dec(N);
  end;
end;

function ClientGenerateKey: string;
var
  Raw: array[0..15] of Byte;
begin
  WSRandomBytes(@Raw[0], 16);
  Result := Base64Encode(@Raw[0], 16);
end;

function ClientBuildRequest(const AHost, APath, AKey: string;
  AOfferDeflate: Boolean): string;
begin
  Result := ClientBuildRequest(AHost, APath, AKey, AOfferDeflate, '', '', '');
end;

function ClientBuildRequest(const AHost, APath, AKey: string;
  AOfferDeflate: Boolean; const AOrigin, AProtocols,
  AExtraHeaders: string): string;
var
  B: TWSStrBuilder;
begin
  B.Init;
  B.App('GET ');
  B.App(APath);
  B.App(' HTTP/1.1'#13#10'Host: ');
  B.App(AHost);
  B.App(#13#10'Upgrade: websocket'#13#10 +
    'Connection: Upgrade'#13#10 +
    'Sec-WebSocket-Key: ');
  B.App(AKey);
  B.App(#13#10'Sec-WebSocket-Version: 13'#13#10);
  if AOrigin <> '' then
  begin
    B.App('Origin: ');
    B.App(AOrigin);
    B.App(#13#10);
  end;
  if AProtocols <> '' then
  begin
    B.App('Sec-WebSocket-Protocol: ');
    B.App(AProtocols);
    B.App(#13#10);
  end;
  if AOfferDeflate then
    B.App('Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits'#13#10);
  if AExtraHeaders <> '' then
    B.App(AExtraHeaders);
  B.App(#13#10);
  Result := B.Done;
end;

function ClientParseResponse(const ARaw, AKey: string;
  AOfferedDeflate: Boolean;
  out ADeflate: TWSDeflateParams; out AErr: string): Boolean;
var
  UnusedProto: string;
begin
  Result := ClientParseResponse(ARaw, AKey, AOfferedDeflate, '',
    ADeflate, UnusedProto, AErr);
end;

function ClientParseResponse(const ARaw, AKey: string;
  AOfferedDeflate: Boolean; const AOfferedProtocols: string;
  out ADeflate: TWSDeflateParams; out ASelectedProtocol: string;
  out AErr: string): Boolean;
var
  EOL, SC, ProtoCount: Integer;
  StatusLine, Ext, Name, Params, Proto: string;
begin
  Result := False;
  ADeflate.Reset;
  ASelectedProtocol := '';
  AErr := '';

  EOL := Pos(#13#10, ARaw);
  if EOL = 0 then begin AErr := 'malformed status line'; Exit; end;
  StatusLine := Copy(ARaw, 1, EOL - 1);
  if Pos(' 101 ', StatusLine) = 0 then
  begin
    AErr := 'expected 101, got: ' + StatusLine;
    Exit;
  end;

  if not TokenListHas(HeaderValue(ARaw, 'Upgrade'), 'websocket') then
  begin
    AErr := 'missing Upgrade: websocket';
    Exit;
  end;
  if not TokenListHas(HeaderValue(ARaw, 'Connection'), 'Upgrade') then
  begin
    AErr := 'missing Connection: Upgrade';
    Exit;
  end;
  if Trim(HeaderValue(ARaw, 'Sec-WebSocket-Accept')) <> ComputeAccept(AKey) then
  begin
    AErr := 'Sec-WebSocket-Accept mismatch';
    Exit;
  end;

  HeaderCountAndValue(ARaw, 'Sec-WebSocket-Protocol', ProtoCount, Proto);
  if ProtoCount > 1 then
  begin
    AErr := 'server sent multiple Sec-WebSocket-Protocol headers';
    Exit;
  end;
  if ProtoCount = 1 then
  begin
    Proto := Trim(Proto);
    if Proto = '' then
    begin
      AErr := 'server sent empty Sec-WebSocket-Protocol';
      Exit;
    end;
    if AOfferedProtocols = '' then
    begin
      AErr := 'server selected unoffered subprotocol: ' + Proto;
      Exit;
    end;
    if Pos(',', Proto) > 0 then
    begin
      AErr := 'server selected multiple subprotocols: ' + Proto;
      Exit;
    end;
    if not HandshakeHasProtocol(AOfferedProtocols, Proto) then
    begin
      AErr := 'server selected unoffered subprotocol: ' + Proto;
      Exit;
    end;
    ASelectedProtocol := Proto;
  end;

  Ext := Trim(HeaderValue(ARaw, 'Sec-WebSocket-Extensions'));
  if Ext <> '' then
  begin
    if not AOfferedDeflate then
    begin
      AErr := 'server selected unoffered extension: ' + Ext;
      Exit;
    end;
    SC := Pos(';', Ext);
    if SC = 0 then
    begin
      Name := LowerCase(Trim(Ext));
      Params := '';
    end
    else
    begin
      Name := LowerCase(Trim(Copy(Ext, 1, SC - 1)));
      Params := Copy(Ext, SC + 1, MaxInt);
    end;
    if Name <> 'permessage-deflate' then
    begin
      AErr := 'server selected unoffered extension: ' + Name;
      Exit;
    end;
    if not ParseDeflateParams(Params, True, ADeflate) then
    begin
      AErr := 'bad permessage-deflate response params';
      Exit;
    end;
    ADeflate.Enabled := True;
  end;

  Result := True;
end;

end.
