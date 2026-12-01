{ WS.Transport.BufferPool.Test — slab pool acquire/release reuse,
  capacity cap, nil release safety, and zero-cap direct free. }

program WS.Transport.BufferPool.Test;

{$I WS.Shared.inc}

uses
  SysUtils,

  TestingPascalLibrary,
  WS.Transport.BufferPool;

type
  TBufferPoolTests = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestReuseLIFO;
    procedure TestCapacityCap;
    procedure TestNilReleaseIgnored;
    procedure TestZeroCapAlwaysFrees;
  end;

procedure TBufferPoolTests.TestReuseLIFO;
var
  Pool: TWSBufferPool;
  A, B, C, D: PByte;
begin
  Pool := TWSBufferPool.Create(4096, 4);
  try
    Expect<Integer>(Pool.PooledCount).ToBe(0);
    A := Pool.Acquire;
    B := Pool.Acquire;
    Expect<Boolean>(A <> nil).ToBe(True);
    Expect<Boolean>(B <> nil).ToBe(True);
    Expect<Boolean>(A <> B).ToBe(True);
    A^ := $AA;
    B^ := $BB;
    Pool.Release(A);
    Pool.Release(B);
    Expect<Integer>(Pool.PooledCount).ToBe(2);
    C := Pool.Acquire;
    D := Pool.Acquire;
    Expect<Boolean>(C = B).ToBe(True);
    Expect<Boolean>(D = A).ToBe(True);
    Expect<Integer>(Pool.PooledCount).ToBe(0);
    Pool.Release(C);
    Pool.Release(D);
  finally
    Pool.Free;
  end;
end;

procedure TBufferPoolTests.TestCapacityCap;
var
  Pool: TWSBufferPool;
  P1, P2, P3: PByte;
begin
  Pool := TWSBufferPool.Create(1024, 2);
  try
    P1 := Pool.Acquire;
    P2 := Pool.Acquire;
    P3 := Pool.Acquire;
    Pool.Release(P1);
    Pool.Release(P2);
    Pool.Release(P3);
    Expect<Integer>(Pool.PooledCount).ToBe(2);
  finally
    Pool.Free;
  end;
end;

procedure TBufferPoolTests.TestNilReleaseIgnored;
var
  Pool: TWSBufferPool;
begin
  Pool := TWSBufferPool.Create(256, 2);
  try
    Pool.Release(nil);
    Expect<Integer>(Pool.PooledCount).ToBe(0);
  finally
    Pool.Free;
  end;
end;

procedure TBufferPoolTests.TestZeroCapAlwaysFrees;
var
  Pool: TWSBufferPool;
  P: PByte;
begin
  Pool := TWSBufferPool.Create(512, 0);
  try
    P := Pool.Acquire;
    Expect<Boolean>(P <> nil).ToBe(True);
    Pool.Release(P);
    Expect<Integer>(Pool.PooledCount).ToBe(0);
  finally
    Pool.Free;
  end;
end;

procedure TBufferPoolTests.SetupTests;
begin
  Test('LIFO slab reuse',                 TestReuseLIFO);
  Test('pooled count stays within cap',   TestCapacityCap);
  Test('nil release is ignored',          TestNilReleaseIgnored);
  Test('zero cap frees immediately',      TestZeroCapAlwaysFrees);
end;

begin
  TestRunnerProgram.AddSuite(TBufferPoolTests.Create('Transport: buffer pool'));
  TestRunnerProgram.Run;
  ExitCode := TestResultToExitCode;
end.
