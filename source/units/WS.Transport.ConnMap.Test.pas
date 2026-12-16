{ WS.Transport.ConnMap.Test — verifies O(1) insert/find/update/remove,
  growth across resizes, and backward-shift deletion integrity under
  heavy churn and probe-chain wrap-around. }

program WS.Transport.ConnMap.Test;

{$I WS.Shared.inc}

uses
  SysUtils,

  TestingPascalLibrary,
  WS.Transport.ConnMap;

type
  TConnMapTests = class(TTestSuite)
  public
    procedure SetupTests; override;
    procedure TestBasicCrud;
    procedure TestGrowAndOverwrite;
    procedure TestHeavyChurnNoLostKeys;
  end;

procedure TConnMapTests.TestBasicCrud;
var
  M: TWSConnMap;
begin
  M := Default(TWSConnMap);
  Expect<Boolean>(M.Find(1) = nil).ToBe(True);
  Expect<Integer>(M.Count).ToBe(0);

  M.Put(1, Pointer(PtrUInt(101)));
  M.Put(2, Pointer(PtrUInt(202)));
  Expect<Integer>(M.Count).ToBe(2);
  Expect<Boolean>(M.Find(1) = Pointer(PtrUInt(101))).ToBe(True);
  Expect<Boolean>(M.Find(2) = Pointer(PtrUInt(202))).ToBe(True);
  Expect<Boolean>(M.Find(3) = nil).ToBe(True);

  // Zero key is ignored by contract.
  M.Put(0, Pointer(PtrUInt(999)));
  Expect<Integer>(M.Count).ToBe(2);
  Expect<Boolean>(M.Find(0) = nil).ToBe(True);

  M.Remove(1);
  Expect<Integer>(M.Count).ToBe(1);
  Expect<Boolean>(M.Find(1) = nil).ToBe(True);
  Expect<Boolean>(M.Find(2) = Pointer(PtrUInt(202))).ToBe(True);

  // Removing a missing key is a no-op.
  M.Remove(1);
  M.Remove(999);
  Expect<Integer>(M.Count).ToBe(1);

  M.Clear;
  Expect<Integer>(M.Count).ToBe(0);
  Expect<Boolean>(M.Find(2) = nil).ToBe(True);
end;

procedure TConnMapTests.TestGrowAndOverwrite;
var
  M: TWSConnMap;
  I: Integer;
  Ok: Boolean;
begin
  M := Default(TWSConnMap);
  for I := 1 to 1000 do
    M.Put(NativeUInt(I), Pointer(PtrUInt(I * 10)));
  Expect<Integer>(M.Count).ToBe(1000);
  // Overwrite every odd key.
  for I := 1 to 1000 do
    if (I and 1) = 1 then
      M.Put(NativeUInt(I), Pointer(PtrUInt(I * 20)));
  Expect<Integer>(M.Count).ToBe(1000);
  Ok := True;
  for I := 1 to 1000 do
    if (I and 1) = 1 then
      Ok := Ok and (M.Find(NativeUInt(I)) = Pointer(PtrUInt(I * 20)))
    else
      Ok := Ok and (M.Find(NativeUInt(I)) = Pointer(PtrUInt(I * 10)));
  Expect<Boolean>(Ok).ToBe(True);
end;

procedure TConnMapTests.TestHeavyChurnNoLostKeys;
const
  LiveCount = 200;
  TotalOps = 5000;
var
  M: TWSConnMap;
  I, J: Integer;
  Ok: Boolean;
begin
  M := Default(TWSConnMap);
  // Sliding window of LiveCount active keys through TotalOps churn cycles.
  for I := 1 to TotalOps do
  begin
    M.Put(NativeUInt(I), Pointer(PtrUInt(I + 7)));
    if I > LiveCount then
      M.Remove(NativeUInt(I - LiveCount));
  end;
  Expect<Integer>(M.Count).ToBe(LiveCount);
  Ok := True;
  for J := 1 to TotalOps - LiveCount do
    if M.Find(NativeUInt(J)) <> nil then Ok := False;
  for J := TotalOps - LiveCount + 1 to TotalOps do
    if M.Find(NativeUInt(J)) <> Pointer(PtrUInt(J + 7)) then Ok := False;
  Expect<Boolean>(Ok).ToBe(True);
end;

procedure TConnMapTests.SetupTests;
begin
  Test('basic put/find/remove/clear',          TestBasicCrud);
  Test('grow across resizes and overwrite',    TestGrowAndOverwrite);
  Test('heavy sliding-window churn preserves chains', TestHeavyChurnNoLostKeys);
end;

begin
  TestRunnerProgram.AddSuite(TConnMapTests.Create('ConnMap'));
  TestRunnerProgram.Run;
  ExitCode := TestResultToExitCode;
end.
