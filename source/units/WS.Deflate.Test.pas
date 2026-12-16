{ WS.Deflate.Test — RFC 7692 round trips (empty message, text, 100 KB
  random, 1 MB zeros, incompressible stored blocks delivered in one Feed),
  the §7.2.3.6 empty-message-becomes-#$00 rule,
  context takeover semantics observable from the wire (a repeated message
  compresses smaller when the window is shared, and does not when
  no_context_takeover resets it), the decompression-bomb output cap, and
  corrupt-stream rejection. }

program WS.Deflate.Test;

{$I WS.Shared.inc}

uses
  SysUtils,

  TestingPascalLibrary,
  WS.Deflate;

type
  TDeflateRoundTrip = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestEmptyMessage;
    procedure TestText;
    procedure TestRandom100K;
    procedure TestZeros1M;
    procedure TestChunkedFeed;
    procedure TestIncompressibleSingleFeed;
    procedure TestCompressToReuse;
    procedure TestInflaterShrinksAfterLargeMessage;
    procedure TestBusyThenIdle;
  end;

  TDeflateTakeover = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestSharedWindowShrinksRepeats;
    procedure TestNoTakeoverDoesNot;
    procedure TestFinalBlockAcrossWindow;
  end;

  TDeflateDefence = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestBombCap;
    procedure TestExactCapBoundary;
    procedure TestCorruptStream;
    procedure TestTooFarBackReadsZeros;
    procedure TestSmallWindowFarDistanceStaysInside;
  end;

function RoundTrip(C: TWSDeflater; D: TWSInflater;
  const AIn: TBytes; out AOut: TBytes): Boolean;
var
  Z: TBytes;
  P: PByte;
begin
  Result := False;
  if Length(AIn) > 0 then P := @AIn[0] else P := nil;
  if not C.CompressMessage(P, Length(AIn), Z) then Exit;
  D.BeginMessage;
  if not D.Feed(@Z[0], Length(Z)) then Exit;
  if not D.Finish then Exit;
  SetLength(AOut, D.OutSize);
  if D.OutSize > 0 then
    Move(D.OutData[0], AOut[0], D.OutSize);
  Result := True;
end;

function SameBytes(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and
    ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

{ ───────── round trips ───────── }

procedure TDeflateRoundTrip.TestEmptyMessage;
var
  C: TWSDeflater;
  D: TWSInflater;
  Z, OutB: TBytes;
begin
  C := TWSDeflater.Create(15, False);
  D := TWSInflater.Create(15, False, 1 shl 20);
  try
    Expect<Boolean>(C.CompressMessage(nil, 0, Z)).ToBe(True);
    // §7.2.3.6: an empty uncompressed payload becomes the single byte 00.
    Expect<Integer>(Length(Z)).ToBe(1);
    Expect<Integer>(Z[0]).ToBe($00);
    D.BeginMessage;
    Expect<Boolean>(D.Feed(@Z[0], 1)).ToBe(True);
    Expect<Boolean>(D.Finish).ToBe(True);
    Expect<Integer>(Integer(D.OutSize)).ToBe(0);
    SetLength(OutB, 0);
  finally
    C.Free;
    D.Free;
  end;
end;

procedure TDeflateRoundTrip.TestText;
var
  C: TWSDeflater;
  D: TWSInflater;
  InB, OutB: TBytes;
  S: AnsiString;
begin
  S := 'Hello, RFC 7692! Hello, RFC 7692! Hello, RFC 7692!';
  SetLength(InB, Length(S));
  Move(S[1], InB[0], Length(S));
  C := TWSDeflater.Create(15, False);
  D := TWSInflater.Create(15, False, 1 shl 20);
  try
    Expect<Boolean>(RoundTrip(C, D, InB, OutB)).ToBe(True);
    Expect<Boolean>(SameBytes(InB, OutB)).ToBe(True);
  finally
    C.Free;
    D.Free;
  end;
end;

procedure TDeflateRoundTrip.TestRandom100K;
var
  C: TWSDeflater;
  D: TWSInflater;
  InB, OutB: TBytes;
  I: Integer;
begin
  RandSeed := 7692;
  SetLength(InB, 100 * 1024);
  for I := 0 to High(InB) do InB[I] := Byte(Random(256));
  C := TWSDeflater.Create(15, False);
  D := TWSInflater.Create(15, False, 4 shl 20);
  try
    Expect<Boolean>(RoundTrip(C, D, InB, OutB)).ToBe(True);
    Expect<Boolean>(SameBytes(InB, OutB)).ToBe(True);
  finally
    C.Free;
    D.Free;
  end;
end;

procedure TDeflateRoundTrip.TestZeros1M;
var
  C: TWSDeflater;
  D: TWSInflater;
  InB, OutB, Z: TBytes;
begin
  SetLength(InB, 1 shl 20);
  FillChar(InB[0], Length(InB), 0);
  C := TWSDeflater.Create(15, False);
  D := TWSInflater.Create(15, False, 2 shl 20);
  try
    Expect<Boolean>(C.CompressMessage(@InB[0], Length(InB), Z)).ToBe(True);
    // 1 MB of zeros must compress to a few KB — sanity-check the ratio.
    Expect<Boolean>(Length(Z) < 8192).ToBe(True);
    D.BeginMessage;
    Expect<Boolean>(D.Feed(@Z[0], Length(Z))).ToBe(True);
    Expect<Boolean>(D.Finish).ToBe(True);
    SetLength(OutB, D.OutSize);
    Move(D.OutData[0], OutB[0], D.OutSize);
    Expect<Boolean>(SameBytes(InB, OutB)).ToBe(True);
  finally
    C.Free;
    D.Free;
  end;
end;

procedure TDeflateRoundTrip.TestChunkedFeed;
var
  C: TWSDeflater;
  D: TWSInflater;
  InB, Z, OutB: TBytes;
  I, Cut: Integer;
  S: AnsiString;
begin
  // A compressed message arriving as several fragments: Feed is called per
  // chunk, Finish once. Every split position of the compressed bytes.
  S := 'fragmented compressed payload, fragmented compressed payload';
  SetLength(InB, Length(S));
  Move(S[1], InB[0], Length(S));
  C := TWSDeflater.Create(15, False);
  try
    Expect<Boolean>(C.CompressMessage(@InB[0], Length(InB), Z)).ToBe(True);
    for Cut := 0 to Length(Z) do
    begin
      D := TWSInflater.Create(15, False, 1 shl 20);
      try
        D.BeginMessage;
        Expect<Boolean>(D.Feed(@Z[0], Cut)).ToBe(True);
        Expect<Boolean>(D.Feed(PByte(@Z[0]) + Cut, Length(Z) - Cut)).ToBe(True);
        Expect<Boolean>(D.Finish).ToBe(True);
        SetLength(OutB, D.OutSize);
        if D.OutSize > 0 then Move(D.OutData[0], OutB[0], D.OutSize);
        Expect<Boolean>(SameBytes(InB, OutB)).ToBe(True);
      finally
        D.Free;
      end;
    end;
  finally
    C.Free;
  end;
  I := 0; // silence unused in case the loop folds
  if I <> 0 then;
end;

procedure TDeflateRoundTrip.TestIncompressibleSingleFeed;
var
  C: TWSDeflater;
  D: TWSInflater;
  InB, Z, OutB: TBytes;
  I, Size: Integer;
const
  // Sizes that fit inside inflate's 32 KB window in one Feed, straddle it,
  // and exceed it: the regression was a message whose entire compressed
  // input was swallowed into the window while decoded bytes still queued
  // behind a full output buffer — the pump stopped on avail_in = 0 and
  // silently delivered a truncated message (20000 → 8192 bytes).
  Sizes: array[0..5] of Integer = (4097, 8193, 20000, 32768, 32769, 65536);
begin
  RandSeed := 20000;
  for Size in Sizes do
  begin
    SetLength(InB, Size);
    for I := 0 to High(InB) do InB[I] := Byte(Random(256));
    C := TWSDeflater.Create(15, False);
    D := TWSInflater.Create(15, False, 1 shl 20);
    try
      Expect<Boolean>(C.CompressMessage(@InB[0], Length(InB), Z)).ToBe(True);
      // Random bytes do not compress: deflate emits stored blocks, so the
      // compressed stream is at least as long as the input.
      Expect<Boolean>(Length(Z) >= Length(InB)).ToBe(True);
      D.BeginMessage;
      Expect<Boolean>(D.Feed(@Z[0], Length(Z))).ToBe(True);
      Expect<Boolean>(D.Finish).ToBe(True);
      Expect<Integer>(Integer(D.OutSize)).ToBe(Size);
      SetLength(OutB, D.OutSize);
      Move(D.OutData[0], OutB[0], D.OutSize);
      Expect<Boolean>(SameBytes(InB, OutB)).ToBe(True);
    finally
      C.Free;
      D.Free;
    end;
  end;
end;

{ ───────── context takeover ───────── }

procedure TDeflateTakeover.TestSharedWindowShrinksRepeats;
var
  C: TWSDeflater;
  InB, Z1, Z2: TBytes;
  I: Integer;
begin
  RandSeed := 42;
  SetLength(InB, 4096);
  for I := 0 to High(InB) do InB[I] := Byte(Random(256));
  C := TWSDeflater.Create(15, False); // takeover: window survives messages
  try
    Expect<Boolean>(C.CompressMessage(@InB[0], Length(InB), Z1)).ToBe(True);
    Expect<Boolean>(C.CompressMessage(@InB[0], Length(InB), Z2)).ToBe(True);
    // Second identical message references the window: dramatically smaller.
    Expect<Boolean>(Length(Z2) * 4 < Length(Z1)).ToBe(True);
  finally
    C.Free;
  end;
end;

procedure TDeflateTakeover.TestNoTakeoverDoesNot;
var
  C: TWSDeflater;
  D: TWSInflater;
  InB, Z1, Z2, OutB: TBytes;
  I: Integer;
begin
  RandSeed := 42;
  SetLength(InB, 4096);
  for I := 0 to High(InB) do InB[I] := Byte(Random(256));
  C := TWSDeflater.Create(15, True); // no_context_takeover
  D := TWSInflater.Create(15, True, 1 shl 20);
  try
    Expect<Boolean>(C.CompressMessage(@InB[0], Length(InB), Z1)).ToBe(True);
    Expect<Boolean>(C.CompressMessage(@InB[0], Length(InB), Z2)).ToBe(True);
    // Window reset between messages: no cross-message references, so the
    // repeat cannot collapse (random data: compressed size stays ~input).
    Expect<Boolean>(Length(Z2) > Length(InB) div 2).ToBe(True);
    // And each message must decode independently on a resetting inflater.
    Expect<Boolean>(RoundTrip(C, D, InB, OutB)).ToBe(True);
    Expect<Boolean>(SameBytes(InB, OutB)).ToBe(True);
    Expect<Boolean>(RoundTrip(C, D, InB, OutB)).ToBe(True);
    Expect<Boolean>(SameBytes(InB, OutB)).ToBe(True);
  finally
    C.Free;
    D.Free;
  end;
end;

{ ───────── defence ───────── }

procedure TDeflateDefence.TestBombCap;
var
  C: TWSDeflater;
  D: TWSInflater;
  InB, Z: TBytes;
  OK: Boolean;
begin
  // 16 MB of zeros compresses to ~16 KB; cap output at 64 KB and the
  // inflater must refuse rather than balloon.
  SetLength(InB, 16 shl 20);
  FillChar(InB[0], Length(InB), 0);
  C := TWSDeflater.Create(15, False);
  D := TWSInflater.Create(15, False, 64 * 1024);
  try
    Expect<Boolean>(C.CompressMessage(@InB[0], Length(InB), Z)).ToBe(True);
    Expect<Boolean>(Length(Z) < 64 * 1024).ToBe(True); // the bomb is small
    D.BeginMessage;
    OK := D.Feed(@Z[0], Length(Z)) and D.Finish;
    Expect<Boolean>(OK).ToBe(False);
  finally
    C.Free;
    D.Free;
  end;
end;

procedure TDeflateDefence.TestExactCapBoundary;
const
  // 64 KB lands on a doubling step of the output buffer; 50000 lands on
  // the clamp. Both must accept exactly the cap and refuse one byte more.
  Caps: array[0..1] of NativeInt = (64 * 1024, 50000);
var
  C: TWSDeflater;
  D: TWSInflater;
  InB, OutB: TBytes;
  I, J: Integer;
begin
  for I := 0 to High(Caps) do
  begin
    C := TWSDeflater.Create(15, True);
    D := TWSInflater.Create(15, True, Caps[I]);
    try
      SetLength(InB, Caps[I]);
      for J := 0 to High(InB) do InB[J] := Byte(Ord('A') + (J mod 7));
      Expect<Boolean>(RoundTrip(C, D, InB, OutB)).ToBe(True);
      Expect<Boolean>(SameBytes(OutB, InB)).ToBe(True);

      SetLength(InB, Caps[I] + 1);
      InB[Caps[I]] := Ord('A');
      Expect<Boolean>(RoundTrip(C, D, InB, OutB)).ToBe(False);
      Expect<Boolean>(D.OutSize > Caps[I]).ToBe(True);
    finally
      C.Free;
      D.Free;
    end;
  end;
end;

procedure TDeflateTakeover.TestFinalBlockAcrossWindow;
const
  // A final stored block with LEN = 32769, NLEN = 32766. Its last
  // five bytes cross the ring boundary. The next block refers to them.
  Header: RawByteString = #1#$01#$80#$FE#$7F;
  RepeatHello: RawByteString = #$F2#$00#$11#$00#$00;
var
  Payload, Encoded, Expected: RawByteString;
  D: TWSInflater;
  I: Integer;
begin
  Payload := StringOfChar('x', 32764) + 'Hello';
  Encoded := Header + Payload + RepeatHello;
  Expected := Payload + 'Hello';
  D := TWSInflater.Create(15, False, Length(Expected));
  try
    // Repeat on one inflater so the second restart also accounts for
    // the non-zero cursor and the back-reference in the first message.
    for I := 1 to 2 do
    begin
      D.BeginMessage;
      Expect<Boolean>(D.Feed(@Encoded[1], Length(Encoded))).ToBe(True);
      Expect<Boolean>(D.Finish).ToBe(True);
      Expect<Integer>(Integer(D.OutSize)).ToBe(Length(Expected));
      Expect<Boolean>(CompareMem(D.OutData, @Expected[1], Length(Expected))).ToBe(True);
    end;
  finally
    D.Free;
  end;
end;

procedure TDeflateDefence.TestCorruptStream;
const
  // Empty stored-block header followed by one partial LEN byte: leaves
  // bits buffered in the block decoder so Finish must reject it rather
  // than completing LEN/NLEN with the synthetic 00 00 FF FF tail.
  PartialStored: array[0..1] of Byte = ($00, $00);
var
  D: TWSInflater;
  Junk: array[0..15] of Byte;
  I: Integer;
  OK: Boolean;
begin
  for I := 0 to High(Junk) do Junk[I] := $A5;
  D := TWSInflater.Create(15, False, 1 shl 20);
  try
    D.BeginMessage;
    OK := D.Feed(@Junk[0], Length(Junk)) and D.Finish;
    Expect<Boolean>(OK).ToBe(False);
  finally
    D.Free;
  end;
  D := TWSInflater.Create(15, False, 1 shl 20);
  try
    D.BeginMessage;
    OK := D.Feed(@PartialStored[0], Length(PartialStored)) and D.Finish;
    Expect<Boolean>(OK).ToBe(False);
  finally
    D.Free;
  end;
end;

procedure TDeflateDefence.TestTooFarBackReadsZeros;
const
  // One fixed-Huffman block: literal 'a', then <length 3, distance 4> —
  // a back-reference reaching three bytes before the start of the
  // output. zlib 1.2 rejects this ("invalid distance too far back");
  // paszlib copies from its sliding window. The window must therefore
  // never hold anything the peer did not send: zeros on a fresh
  // inflater, and zeros again after a no-context-takeover reset.
  Stream: array[0..4] of Byte = ($4A, $04, $62, $00, $00);
var
  D: TWSInflater;
  C: TWSDeflater;
  Round, I: Integer;
  Primer: array[0..7] of Pointer;
  Big, Got: TBytes;
begin
  // A fresh process gets never-touched pages from the allocator, which
  // would make an uncleared window read as zeros by luck. Real servers
  // allocate a connection's window after other connections freed
  // theirs, so recycle window-sized blocks full of a marker first.
  for I := 0 to High(Primer) do
  begin
    GetMem(Primer[I], 32768);
    FillChar(Primer[I]^, 32768, $A5);
  end;
  for I := High(Primer) downto 0 do FreeMem(Primer[I]);
  D := TWSInflater.Create(15, True, 1 shl 20);
  C := TWSDeflater.Create(15, True);
  try
    for Round := 1 to 2 do
    begin
      // Before the second round, fill the whole window with real output
      // so only the no-context-takeover reset can make it read zeros.
      if Round = 2 then
      begin
        SetLength(Big, 40000);
        for I := 0 to High(Big) do Big[I] := Byte(I * 7 + 1);
        Expect<Boolean>(RoundTrip(C, D, Big, Got)).ToBe(True);
      end;
      D.BeginMessage;
      Expect<Boolean>(D.Feed(@Stream[0], Length(Stream))).ToBe(True);
      Expect<Boolean>(D.Finish).ToBe(True);
      Expect<Integer>(Integer(D.OutSize)).ToBe(4);
      Expect<Integer>(D.OutData[0]).ToBe(Ord('a'));
      Expect<Integer>(D.OutData[1]).ToBe(0);
      Expect<Integer>(D.OutData[2]).ToBe(0);
      Expect<Integer>(D.OutData[3]).ToBe(0);
    end;
  finally
    C.Free;
    D.Free;
  end;
end;

procedure TDeflateDefence.TestSmallWindowFarDistanceStaysInside;
const
  // Fixed-Huffman block: literal 'a', then <length 3, distance 32768>.
  // A peer may negotiate client_max_window_bits=9 and still send this:
  // the distance code is legal deflate. A 512-byte inflate window would
  // resolve it to memory ~32 KB before the allocation.
  Stream: array[0..5] of Byte = ($4A, $04, $DE, $FF, $0F, $00);
var
  D: TWSInflater;
begin
  D := TWSInflater.Create(9, True, 1 shl 20);
  try
    D.BeginMessage;
    Expect<Boolean>(D.Feed(@Stream[0], Length(Stream))).ToBe(True);
    Expect<Boolean>(D.Finish).ToBe(True);
    Expect<Integer>(Integer(D.OutSize)).ToBe(4);
    Expect<Integer>(D.OutData[0]).ToBe(Ord('a'));
    Expect<Integer>(D.OutData[1]).ToBe(0);
    Expect<Integer>(D.OutData[2]).ToBe(0);
    Expect<Integer>(D.OutData[3]).ToBe(0);
  finally
    D.Free;
  end;
end;

procedure TDeflateRoundTrip.TestCompressToReuse;
var
  C: TWSDeflater;
  D: TWSInflater;
  S: AnsiString;
  OutPtr: PByte;
  OutLen: NativeInt;
  I: Integer;
begin
  S := 'reusable scratch buffer payload repeated repeated repeated';
  C := TWSDeflater.Create(15, False);
  D := TWSInflater.Create(15, False, 1 shl 20);
  try
    for I := 1 to 3 do
    begin
      Expect<Boolean>(C.CompressTo(@S[1], Length(S), OutPtr, OutLen)).ToBe(True);
      Expect<Boolean>(OutLen > 0).ToBe(True);
      D.BeginMessage;
      Expect<Boolean>(D.Feed(OutPtr, OutLen)).ToBe(True);
      Expect<Boolean>(D.Finish).ToBe(True);
      Expect<Integer>(Integer(D.OutSize)).ToBe(Length(S));
      Expect<Boolean>(CompareMem(@S[1], @D.OutData[0], Length(S))).ToBe(True);
    end;
    Expect<Boolean>(C.CompressTo(nil, 0, OutPtr, OutLen)).ToBe(True);
    Expect<Integer>(Integer(OutLen)).ToBe(1);
    Expect<Integer>(OutPtr^).ToBe($00);
  finally
    C.Free;
    D.Free;
  end;
end;

procedure TDeflateRoundTrip.TestInflaterShrinksAfterLargeMessage;
var
  C: TWSDeflater;
  D: TWSInflater;
  Large, Small, Z: TBytes;
  PeakCap: NativeInt;
begin
  SetLength(Large, 1024 * 1024);
  FillChar(Large[0], Length(Large), $41);
  SetLength(Small, 16);
  FillChar(Small[0], Length(Small), $42);
  C := TWSDeflater.Create(15, False);
  D := TWSInflater.Create(15, False, 2 * 1024 * 1024);
  try
    Expect<Boolean>(C.CompressMessage(@Large[0], Length(Large), Z)).ToBe(True);
    D.BeginMessage;
    Expect<Boolean>(D.Feed(@Z[0], Length(Z))).ToBe(True);
    Expect<Boolean>(D.Finish).ToBe(True);
    Expect<Integer>(Integer(D.OutSize)).ToBe(Length(Large));
    PeakCap := Length(D.OutData);
    Expect<Boolean>(PeakCap >= Length(Large)).ToBe(True);

    // Next BeginMessage must release the oversized spike buffer.
    D.BeginMessage;
    Expect<Boolean>(Length(D.OutData) < PeakCap).ToBe(True);

    Expect<Boolean>(C.CompressMessage(@Small[0], Length(Small), Z)).ToBe(True);
    Expect<Boolean>(D.Feed(@Z[0], Length(Z))).ToBe(True);
    Expect<Boolean>(D.Finish).ToBe(True);
    Expect<Integer>(Integer(D.OutSize)).ToBe(Length(Small));
    Expect<Boolean>(CompareMem(@Small[0], @D.OutData[0], Length(Small))).ToBe(True);
  finally
    C.Free;
    D.Free;
  end;
end;

procedure TDeflateRoundTrip.TestBusyThenIdle;
var
  C: TWSDeflater;
  D: TWSInflater;
  Msg, OutB, Z: TBytes;
  Capacity: NativeInt;
  P: PByte;
  Reset: Boolean;
begin
  SetLength(Msg, 600 * 1024);
  FillChar(Msg[0], Length(Msg), $61);
  for Reset := False to True do
  begin
    C := TWSDeflater.Create(15, Reset);
    D := TWSInflater.Create(15, Reset, Length(Msg));
    try
      Expect<Boolean>(RoundTrip(C, D, Msg, OutB)).ToBe(True);
      Expect<Boolean>(RoundTrip(C, D, Msg, OutB)).ToBe(True);
      Capacity := Length(D.OutData);
      P := @D.OutData[0];
      D.BeginMessage;
      Expect<Boolean>((Length(D.OutData) = Capacity) and
        (@D.OutData[0] = P) and D.HasOversizeScratch).ToBe(True);
      Expect<Boolean>(C.CompressMessage(@Msg[0], Length(Msg), Z)).ToBe(True);
      Expect<Boolean>(D.Feed(@Z[0], Length(Z)) and D.Finish).ToBe(True);
      Expect<Boolean>((D.OutSize = Length(Msg)) and
        CompareMem(@Msg[0], @D.OutData[0], Length(Msg))).ToBe(True);
      Expect<Boolean>(C.HasOversizeScratch).ToBe(True);
      C.TrimScratch;
      D.TrimScratch;
      Expect<Boolean>(D.HasOversizeScratch or C.HasOversizeScratch).ToBe(False);
      Expect<Boolean>(RoundTrip(C, D, Msg, OutB)).ToBe(True);
      Expect<Boolean>(SameBytes(Msg, OutB)).ToBe(True);
      D.BeginMessage;
      Expect<Boolean>(D.HasOversizeScratch).ToBe(False);
    finally
      D.Free;
      C.Free;
    end;
  end;
end;

procedure TDeflateRoundTrip.SetupTests;
begin
  Test('empty message is #$00 and round-trips',  TestEmptyMessage);
  Test('text round trip',                        TestText);
  Test('100 KB random round trip',               TestRandom100K);
  Test('1 MB zeros round trip + ratio sanity',   TestZeros1M);
  Test('chunked Feed at every split',            TestChunkedFeed);
  Test('incompressible message in one Feed',     TestIncompressibleSingleFeed);
  Test('CompressTo reuses buffer across calls',  TestCompressToReuse);
  Test('inflater shrinks buffer after large message', TestInflaterShrinksAfterLargeMessage);
  Test('a sustained run retains capacity until idle trim', TestBusyThenIdle);
end;

procedure TDeflateTakeover.SetupTests;
begin
  Test('shared window shrinks repeats',          TestSharedWindowShrinksRepeats);
  Test('no_context_takeover resets window',      TestNoTakeoverDoesNot);
  Test('BFINAL retains history across a window wrap', TestFinalBlockAcrossWindow);
end;

procedure TDeflateDefence.SetupTests;
begin
  Test('decompression bomb hits output cap',     TestBombCap);
  Test('exactly the cap inflates, cap + 1 fails', TestExactCapBoundary);
  Test('corrupt stream rejected',                TestCorruptStream);
  Test('too-far back-reference reads zeros',    TestTooFarBackReadsZeros);
  Test('9-bit window, 32 KB distance stays inside', TestSmallWindowFarDistanceStaysInside);
end;

begin
  TestRunnerProgram.AddSuite(TDeflateRoundTrip.Create('Deflate: round trips'));
  TestRunnerProgram.AddSuite(TDeflateTakeover.Create('Deflate: context takeover'));
  TestRunnerProgram.AddSuite(TDeflateDefence.Create('Deflate: defence'));
  TestRunnerProgram.Run;
  ExitCode := TestResultToExitCode;
end.
