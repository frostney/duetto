unit WS.Clock;

// The monotonic millisecond clock behind every deadline in the library:
// session clocks, close drains, handshake budgets, accept backoff and the
// client's bounded read.
//
// FPC 3.2.2's SysUtils.GetTickCount64 is monotonic on Linux
// (clock_gettime(CLOCK_MONOTONIC)), while on macOS rtl/unix/sysutils.pp
// falls back to gettimeofday and on Windows GetTickCount64 advances in
// ~15.6 ms timer ticks. Darwin therefore reads CLOCK_UPTIME_RAW
// (mach_absolute_time, which like Linux's CLOCK_MONOTONIC does not
// advance in sleep) and Windows reads QueryPerformanceCounter so short
// monotonic deadlines (such as RFC 8305's 10 ms Happy Eyeballs floor)
// have millisecond precision on every platform.

{$I WS.Shared.inc}

interface

// Milliseconds from an arbitrary fixed origin; never goes backwards.
function WSMonotonicMs: UInt64;

implementation

uses
  {$ifdef WINDOWS}
  Windows,
  {$endif}
  SysUtils;

{$if defined(DARWIN)}
const
  // CLOCK_UPTIME_RAW from <time.h>.
  ClockUptimeRaw = 8;
  NanosecondsPerMillisecond = 1000000;

function Clock_gettime_nsec_np(AClockId: Integer): UInt64; cdecl; external 'c' name 'clock_gettime_nsec_np';

function WSMonotonicMs: UInt64;
begin
  Result := Clock_gettime_nsec_np(ClockUptimeRaw) div NanosecondsPerMillisecond;
end;
{$elseif defined(WINDOWS)}
var
  GPerfFreq: Int64 = 0;

function WSMonotonicMs: UInt64;
var
  Counter: Int64;
  C, F: UInt64;
begin
  if (GPerfFreq > 0) and QueryPerformanceCounter(Counter) and (Counter >= 0) then
  begin
    C := UInt64(Counter);
    F := UInt64(GPerfFreq);
    Exit((C div F) * 1000 + ((C mod F) * 1000) div F);
  end;
  Result := GetTickCount64;
end;
{$else}

function WSMonotonicMs: UInt64;
begin
  Result := GetTickCount64;
end;
{$endif}

{$ifdef WINDOWS}
initialization
  if not QueryPerformanceFrequency(GPerfFreq) then
    GPerfFreq := 0;
{$endif}

end.
