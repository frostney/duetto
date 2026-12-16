unit WS.Server.Upgrade;

// Response headers offered by the server's HTTP upgrade hook.
// The raw field and AddHeader share the same rules before the 101.

{$I WS.Shared.inc}

interface

uses
  SysUtils,

  WS.Handshake;

type
  // What OnUpgradeRequest sees and may fill in for one upgrade. A record
  // so later fields extend it without breaking existing handlers.
  // Request is the request as parsed by WS.Handshake — Path, Host,
  // Origin, Protocols and the negotiated Deflate are filled. It is
  // read-only by contract: the 101 is built from the server's own copy,
  // so writing to it changes nothing. RawRequest is exactly this
  // request's header block (request line through the terminating blank
  // line) and nothing pipelined behind it, so any other header can be
  // read with WS.Handshake.HeaderValue. Reason is the 403 body on
  // refusal ('forbidden' when left empty). UserData starts nil; on
  // accept it is copied to TWSConnection.UserData before OnOpen fires,
  // so state computed here (an authentication result, say) lands on
  // its own connection. On refusal it is discarded, and so it is when
  // the peer is gone before the 101 goes out — neither OnOpen nor
  // OnClientClose fires then, so nothing hands it back to the host.
  TWSUpgradeContext = record
    Request: TWSServerHandshake;
    RawRequest: RawByteString;
    Reason: string;
    UserData: Pointer;
    PeerAddress: string;
    PeerPort: Word;
    SelectedProtocol: string;
    ResponseHeaders: string;
    // Append a validated 'Name: Value'#13#10 header line to the 101
    // response. Raises on invalid header name or CR/LF injection.
    procedure AddHeader(const AName, AValue: string);
  end;

function ValidateResponseHeaders(const ARaw: string): Boolean;

implementation

procedure TWSUpgradeContext.AddHeader(const AName, AValue: string);
begin
  if not HandshakeValidHeaderName(AName) then
    raise Exception.CreateFmt('invalid HTTP response header name ''%s''', [AName]);
  if HandshakeIsReservedServerHeader(AName) then
    raise Exception.CreateFmt('reserved HTTP response header ''%s''', [AName]);
  // RFC 9110 §5.3 / RFC 6265 §3: multiple Set-Cookie headers cannot be folded
  // into a single comma-separated value and are explicitly allowed.
  if (not SameText(AName, 'Set-Cookie')) and
     HandshakeHasHeaderName(ResponseHeaders, AName) then
    raise Exception.CreateFmt('duplicate HTTP response header ''%s''', [AName]);
  if not HandshakeValidHeaderValue(AValue) then
    raise Exception.CreateFmt('invalid HTTP response header value for ''%s''', [AName]);
  ResponseHeaders := ResponseHeaders + AName + ': ' + AValue + #13#10;
end;

function ValidateResponseHeaders(const ARaw: string): Boolean;
var
  I, LineStart, Colon: Integer;
  Line, HeaderName, HeaderValue, Seen: string;
begin
  if ARaw = '' then Exit(True);
  Seen := '';
  LineStart := 1;
  I := 1;
  while I <= Length(ARaw) do
  begin
    if (ARaw[I] = #13) and (I < Length(ARaw)) and (ARaw[I + 1] = #10) then
    begin
      Line := Copy(ARaw, LineStart, I - LineStart);
      if Line = '' then Exit(False);
      Colon := Pos(':', Line);
      if Colon <= 1 then Exit(False);
      HeaderName := Copy(Line, 1, Colon - 1);
      HeaderValue := Copy(Line, Colon + 1, MaxInt);
      if (not HandshakeValidHeaderName(HeaderName)) or
         HandshakeIsReservedServerHeader(HeaderName) or
         ((not SameText(HeaderName, 'Set-Cookie')) and HandshakeHasHeaderName(Seen, HeaderName)) or
         (not HandshakeValidHeaderValue(HeaderValue)) then
        Exit(False);
      Seen := Seen + HeaderName + ': '#13#10;
      Inc(I, 2);
      LineStart := I;
    end
    else if ARaw[I] in [#0, #10, #13] then
      Exit(False)
    else
      Inc(I);
  end;
  // Must terminate with CRLF so every line is well-formed.
  Result := LineStart > Length(ARaw);
end;

end.
