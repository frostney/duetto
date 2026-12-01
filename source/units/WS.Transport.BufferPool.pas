unit WS.Transport.BufferPool;

// Single-threaded slab pool for fixed-size transport I/O buffers.
// Avoids embedding large per-connection send buffers inside idle
// connection objects while preventing heap churn when sends complete
// and restart on hot connections.

{$I WS.Shared.inc}

interface

type
  TWSBufferPool = class
  private
    FSlabSize: NativeInt;
    FMaxPooled: Integer;
    FSlabs: array of PByte;
    FCount: Integer;
  public
    constructor Create(ASlabSize: NativeInt; AMaxPooled: Integer = 64);
    destructor Destroy; override;
    function Acquire: PByte;
    procedure Release(APtr: PByte);
    property SlabSize: NativeInt read FSlabSize;
    property PooledCount: Integer read FCount;
  end;

implementation

uses
  SysUtils;

constructor TWSBufferPool.Create(ASlabSize: NativeInt; AMaxPooled: Integer);
begin
  inherited Create;
  if ASlabSize <= 0 then
    raise Exception.Create('TWSBufferPool slab size must be positive');
  if AMaxPooled < 0 then AMaxPooled := 0;
  FSlabSize := ASlabSize;
  FMaxPooled := AMaxPooled;
  SetLength(FSlabs, FMaxPooled);
  FCount := 0;
end;

destructor TWSBufferPool.Destroy;
var
  I: Integer;
begin
  for I := 0 to FCount - 1 do
    FreeMem(FSlabs[I]);
  FCount := 0;
  inherited;
end;

function TWSBufferPool.Acquire: PByte;
begin
  if FCount > 0 then
  begin
    Dec(FCount);
    Result := FSlabs[FCount];
    FSlabs[FCount] := nil;
    Exit;
  end;
  GetMem(Result, FSlabSize);
end;

procedure TWSBufferPool.Release(APtr: PByte);
begin
  if APtr = nil then Exit;
  if FCount < FMaxPooled then
  begin
    FSlabs[FCount] := APtr;
    Inc(FCount);
  end
  else
    FreeMem(APtr);
end;

end.
