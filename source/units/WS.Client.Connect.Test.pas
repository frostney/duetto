program WS.Client.Connect.Test;

{$I WS.Shared.inc}

uses
  TestingPascalLibrary,
  WS.Client.Connect;

type
  TConnectScheduleTests = class(TTestSuite)
  private
    Plan: TWSConnectSchedule;
  public
    procedure SetupTests; override;
    procedure StandardAndShortBudgets;
    procedure ImmediateAndLateFailures;
    procedure FloorOrDeadline;
    procedure NoFreeSlots;
  end;

procedure TConnectScheduleTests.StandardAndShortBudgets;
begin
  Plan.Init(1200);
  Expect<Integer>(Plan.WaitMs(0, True)).ToBe(0);
  Plan.Launched(0, 1);
  Expect<Integer>(Plan.WaitMs(0, True)).ToBe(250);
  Expect<Integer>(Plan.WaitMs(249, True)).ToBe(1);
  Expect<Integer>(Plan.WaitMs(250, True)).ToBe(0);
  Plan.Init(1180);
  Plan.Launched(1000, 1);
  Expect<Integer>(Plan.WaitMs(1000, True)).ToBe(90);
end;

procedure TConnectScheduleTests.ImmediateAndLateFailures;
begin
  Plan.Init(WSNoDeadline);
  Plan.Launched(0, 4);
  Plan.Failed;
  Expect<Integer>(Plan.WaitMs(0, True)).ToBe(10);
  Plan.Launched(10, 3);
  Plan.Failed;
  Expect<Integer>(Plan.WaitMs(10, True)).ToBe(10);
  Plan.Launched(20, 2);
  // An earlier socket fails at t=22 with the newest attempt still pending.
  Plan.Failed;
  Expect<Integer>(Plan.WaitMs(22, True)).ToBe(8);
  Expect<Integer>(Plan.WaitMs(35, True)).ToBe(0);
end;

procedure TConnectScheduleTests.FloorOrDeadline;
begin
  Plan.Init(112);
  Plan.Launched(100, 1);
  Expect<Integer>(Plan.WaitMs(100, True)).ToBe(10);
  Plan.Failed;
  Expect<Integer>(Plan.WaitMs(106, True)).ToBe(4);
  Expect<Boolean>(Plan.Expired(110)).ToBe(False);
  Plan.Launched(110, 0);
  Expect<Integer>(Plan.WaitMs(110, False)).ToBe(2);
  Expect<Boolean>(Plan.Expired(112)).ToBe(True);
  Plan.Init(109);
  Plan.Launched(100, 9);
  Expect<Integer>(Plan.WaitMs(100, True)).ToBe(9);
  Expect<Boolean>(Plan.Expired(109)).ToBe(True);
end;

procedure TConnectScheduleTests.NoFreeSlots;
begin
  Plan.Init(WSNoDeadline);
  Plan.Launched(55, 3);
  Expect<Integer>(Plan.WaitMs(500, False)).ToBe(-1);
  Plan.Init(800);
  Plan.Launched(55, 3);
  Expect<Integer>(Plan.WaitMs(500, False)).ToBe(300);
  Expect<Integer>(Plan.WaitMs(500, True)).ToBe(0);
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
