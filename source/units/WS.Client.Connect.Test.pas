program WS.Client.Connect.Test;

{$I WS.Shared.inc}

uses
  TestingPascalLibrary,
  WS.Client.Connect;

type
  TConnectScheduleTests = class(TTestSuite)
  private
    FPlan: TWSConnectSchedule;
  public
    procedure SetupTests; override;
    procedure StandardAndShortBudgets;
    procedure ImmediateAndLateFailures;
    procedure FloorOrDeadline;
    procedure NoFreeSlots;
  end;

procedure TConnectScheduleTests.StandardAndShortBudgets;
begin
  FPlan.Init(1200);
  Expect<Integer>(FPlan.WaitMs(0, True)).ToBe(0);
  FPlan.Launched(0, 1);
  Expect<Integer>(FPlan.WaitMs(0, True)).ToBe(250);
  Expect<Integer>(FPlan.WaitMs(249, True)).ToBe(1);
  Expect<Integer>(FPlan.WaitMs(250, True)).ToBe(0);
  FPlan.Init(1180);
  FPlan.Launched(1000, 1);
  Expect<Integer>(FPlan.WaitMs(1000, True)).ToBe(90);
end;

procedure TConnectScheduleTests.ImmediateAndLateFailures;
begin
  FPlan.Init(WSNoDeadline);
  FPlan.Launched(0, 4);
  FPlan.Failed;
  Expect<Integer>(FPlan.WaitMs(0, True)).ToBe(10);
  FPlan.Launched(10, 3);
  FPlan.Failed;
  Expect<Integer>(FPlan.WaitMs(10, True)).ToBe(10);
  FPlan.Launched(20, 2);
  // An earlier socket fails at t=22 with the newest attempt still pending.
  FPlan.Failed;
  Expect<Integer>(FPlan.WaitMs(22, True)).ToBe(8);
  Expect<Integer>(FPlan.WaitMs(35, True)).ToBe(0);
end;

procedure TConnectScheduleTests.FloorOrDeadline;
begin
  FPlan.Init(112);
  FPlan.Launched(100, 1);
  Expect<Integer>(FPlan.WaitMs(100, True)).ToBe(10);
  FPlan.Failed;
  Expect<Integer>(FPlan.WaitMs(106, True)).ToBe(4);
  Expect<Boolean>(FPlan.Expired(110)).ToBe(False);
  FPlan.Launched(110, 0);
  Expect<Integer>(FPlan.WaitMs(110, False)).ToBe(2);
  Expect<Boolean>(FPlan.Expired(112)).ToBe(True);
  FPlan.Init(109);
  FPlan.Launched(100, 9);
  Expect<Integer>(FPlan.WaitMs(100, True)).ToBe(9);
  Expect<Boolean>(FPlan.Expired(109)).ToBe(True);
end;

procedure TConnectScheduleTests.NoFreeSlots;
begin
  FPlan.Init(WSNoDeadline);
  FPlan.Launched(55, 3);
  Expect<Integer>(FPlan.WaitMs(500, False)).ToBe(-1);
  FPlan.Init(800);
  FPlan.Launched(55, 3);
  Expect<Integer>(FPlan.WaitMs(500, False)).ToBe(300);
  Expect<Integer>(FPlan.WaitMs(500, True)).ToBe(0);
end;

procedure TConnectScheduleTests.SetupTests;
begin
  Test('250 ms stagger and shortened share', StandardAndShortBudgets);
  Test('failures advance only to the last launch plus 10 ms', ImmediateAndLateFailures);
  Test('a short budget never launches early or past expiry', FloorOrDeadline);
  Test('full races wait for a slot or the deadline', NoFreeSlots);
end;

begin
  TestRunnerProgram.AddSuite(TConnectScheduleTests.Create('Happy Eyeballs launch times'));
  TestRunnerProgram.Run;
  ExitCode := TestResultToExitCode;
end.
