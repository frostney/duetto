unit WS.Transport.ConnMap;

// Compact open-addressed hash table mapping nonzero connection IDs
// (NativeUInt) to opaque Pointer values. Uses linear probing with
// backward-shift deletion (no tombstones), so lookup, insert and remove
// stay O(1) amortized under unbounded connect/close churn without table
// degradation. Shared by all three transports and WS.Server to replace
// O(N) connection scans on the Post / SendReady / Untrack paths.

{$I WS.Shared.inc}

interface

type
  TWSConnMapSlot = record
    Key: NativeUInt;
    Value: Pointer;
  end;

  TWSConnMap = record
  private
    FSlots: array of TWSConnMapSlot;
    FCount: Integer;
    FMask: PtrUInt;
    procedure Grow;
    class function HashKey(AKey: NativeUInt): PtrUInt; static; inline;
  public
    procedure Clear;
    procedure Put(AKey: NativeUInt; AValue: Pointer);
    procedure Remove(AKey: NativeUInt);
    function Find(AKey: NativeUInt): Pointer;
    property Count: Integer read FCount;
  end;

implementation

const
  InitialCapacity = 64; // power of two

class function TWSConnMap.HashKey(AKey: NativeUInt): PtrUInt;
var
  H: PtrUInt;
begin
  // Mix monotonic sequential IDs across buckets (splitmix step; modular
  // wraparound is intentional, so overflow checking stays off here).
  {$push}{$Q-}
  H := PtrUInt(AKey);
  {$ifdef CPU64}
  H := (H xor (H shr 30)) * PtrUInt($BF58476D1CE4E5B9);
  H := H xor (H shr 27);
  {$else}
  H := (H xor (H shr 16)) * PtrUInt($45D9F3B);
  H := H xor (H shr 16);
  {$endif}
  {$pop}
  Result := H;
end;

procedure TWSConnMap.Clear;
begin
  FSlots := nil;
  FCount := 0;
  FMask := 0;
end;

procedure TWSConnMap.Grow;
var
  Old: array of TWSConnMapSlot;
  NewCap, I: Integer;
  Idx: PtrUInt;
begin
  Old := FSlots;
  if Length(Old) = 0 then
    NewCap := InitialCapacity
  else
    NewCap := Length(Old) * 2;
  FSlots := nil;
  SetLength(FSlots, NewCap);
  FMask := PtrUInt(NewCap - 1);
  FCount := 0;
  for I := 0 to High(Old) do
    if Old[I].Key <> 0 then
    begin
      Idx := HashKey(Old[I].Key) and FMask;
      while FSlots[Idx].Key <> 0 do
        Idx := (Idx + 1) and FMask;
      FSlots[Idx] := Old[I];
      Inc(FCount);
    end;
end;

procedure TWSConnMap.Put(AKey: NativeUInt; AValue: Pointer);
var
  Idx: PtrUInt;
begin
  if AKey = 0 then Exit;
  // Keep load factor <= 0.5 for short probe chains.
  if (Length(FSlots) = 0) or ((FCount + 1) * 2 > Length(FSlots)) then
    Grow;
  Idx := HashKey(AKey) and FMask;
  while FSlots[Idx].Key <> 0 do
  begin
    if FSlots[Idx].Key = AKey then
    begin
      FSlots[Idx].Value := AValue;
      Exit;
    end;
    Idx := (Idx + 1) and FMask;
  end;
  FSlots[Idx].Key := AKey;
  FSlots[Idx].Value := AValue;
  Inc(FCount);
end;

procedure TWSConnMap.Remove(AKey: NativeUInt);
var
  Idx, Hole, NextIdx, Home: PtrUInt;
begin
  if (AKey = 0) or (FCount = 0) then Exit;
  Idx := HashKey(AKey) and FMask;
  while FSlots[Idx].Key <> 0 do
  begin
    if FSlots[Idx].Key = AKey then
    begin
      // Backward-shift deletion preserves probe chains without tombstones.
      Hole := Idx;
      NextIdx := (Hole + 1) and FMask;
      while FSlots[NextIdx].Key <> 0 do
      begin
        Home := HashKey(FSlots[NextIdx].Key) and FMask;
        // Shift if Hole lies cyclically between Home (inclusive) and NextIdx.
        if ((NextIdx > Hole) and ((Home <= Hole) or (Home > NextIdx))) or
          ((NextIdx < Hole) and (Home <= Hole) and (Home > NextIdx)) then
        begin
          FSlots[Hole] := FSlots[NextIdx];
          Hole := NextIdx;
        end;
        NextIdx := (NextIdx + 1) and FMask;
      end;
      FSlots[Hole].Key := 0;
      FSlots[Hole].Value := nil;
      Dec(FCount);
      Exit;
    end;
    Idx := (Idx + 1) and FMask;
  end;
end;

function TWSConnMap.Find(AKey: NativeUInt): Pointer;
var
  Idx: PtrUInt;
begin
  Result := nil;
  if (AKey = 0) or (FCount = 0) then Exit;
  Idx := HashKey(AKey) and FMask;
  while FSlots[Idx].Key <> 0 do
  begin
    if FSlots[Idx].Key = AKey then Exit(FSlots[Idx].Value);
    Idx := (Idx + 1) and FMask;
  end;
end;

end.
