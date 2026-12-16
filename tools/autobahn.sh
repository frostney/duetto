#!/usr/bin/env bash
# Run the Autobahn testsuite (crossbario/autobahn-testsuite via Docker)
# against duetto and judge the result with tools/autobahn-check.py.
#
#   tools/autobahn.sh client   # fuzzingserver in Docker tests build/wsautobahn
#   tools/autobahn.sh server   # fuzzingclient in Docker tests build/wsecho
#                              # (Linux only in this script — the container
#                              #  reaches the host's listener via
#                              #  --network=host; Docker Desktop 4.34+ can
#                              #  enable that too, untested here)
#   tools/autobahn.sh server-macos  # native wstest from the CI toolchain
#
# Reports land under tests/autobahn/reports/ (gitignored). Binaries are
# expected in build/ — run `lwpt build` first.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG_DIR="$ROOT/tests/autobahn"
REPORT_DIR="$CONFIG_DIR/reports"
# Tag + digest: the suite's verdicts are only comparable run to run if
# the judge does not change underneath them. Bump both together.
IMAGE="crossbario/autobahn-testsuite:25.10.1@sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074"
MODE="${1:-}"
SPLIT_PARTS=(12.1 12.2 12.3 12.4 12.5 13.1 13.2 13.3 13.4 13.5 13.6 13.7)

write_autobahn_spec() {
  local base_spec="$1" part="$2" out_spec="$3"
  python3 - "$base_spec" "$part" >"$out_spec" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as handle:
    spec = json.load(handle)
part = sys.argv[2]
if part == "base":
    spec["exclude-cases"] = ["12.*", "13.*"]
elif part != "full":
    spec["cases"] = [part + ".*"]
print(json.dumps(spec))
PYTHON
}

wait_for_port() {
  local port="$1" tries=60
  while ! nc -z 127.0.0.1 "$port" 2>/dev/null; do
    tries=$((tries - 1))
    if [ "$tries" -le 0 ]; then
      echo "error: nothing listening on port $port" >&2
      return 1
    fi
    sleep 1
  done
}

run_client_part() {
  local part="$1" dir="$REPORT_DIR/$1" rc=0
  mkdir "$dir"
  write_autobahn_spec "$CONFIG_DIR/fuzzingserver.json" "$part" "$dir/spec.json"
  CNAME="duetto-autobahn-client-$$-${part//./-}"
  echo "=== autobahn fuzzingserver part $part vs build/wsautobahn ==="
  docker run -d --name "$CNAME" -e PYTHONUNBUFFERED=1 \
    -v "$dir:/reports" \
    -p 9001:9001 "$IMAGE" \
    wstest -m fuzzingserver -s /reports/spec.json >/dev/null
  wait_for_port 9001 || rc=$?

  if [ "$rc" -eq 0 ]; then
    "$ROOT/build/wsautobahn" --agent=duetto || rc=$?
  fi
  if [ "$rc" -eq 0 ]; then
    "$ROOT/build/wsautobahn" --agent=duetto-deflate --deflate || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    echo "=== autobahn fuzzingserver part $part failed (rc=$rc, duetto#98 diagnostics) ===" >&2
    docker inspect "$CNAME" --format 'ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} FinishedAt={{.State.FinishedAt}}' >&2 || true
    docker logs --tail 30 "$CNAME" >&2 || true
    docker rm -f "$CNAME" >/dev/null 2>&1 || true
    CNAME=""
    exit "$rc"
  fi

  docker stop "$CNAME" >/dev/null
  docker rm -f "$CNAME" >/dev/null
  CNAME=""
  INDEXES+=("$dir/client/index.json")
}

run_client_suite() {
  # Direction 1: the suite is the server, our client (wsautobahn) is the
  # peer under test. Runs everywhere Docker runs.
  [ -x "$ROOT/build/wsautobahn" ] || { echo "error: build/wsautobahn missing (run lwpt build)" >&2; exit 1; }
  mkdir -p "$REPORT_DIR"
  REPORT_DIR=$(mktemp -d "$REPORT_DIR/run.XXXXXXXX")
  echo "Reports: $REPORT_DIR"

  CNAME=""
  trap 'if [ -n "$CNAME" ]; then docker rm -f "$CNAME" >/dev/null 2>&1 || true; fi' EXIT
  INDEXES=()
  if [ "${AUTOBAHN_SPLIT:-1}" = 1 ]; then
    run_client_part base
    for part in "${SPLIT_PARTS[@]}"; do
      run_client_part "$part"
    done
  else
    run_client_part full
  fi
  trap - EXIT
  python3 "$ROOT/tools/autobahn-check.py" --direction=client "${INDEXES[@]}"
}

wait_for_echo() {
  local pid="$1" port="$2" log="$3" tries=100
  while kill -0 "$pid" 2>/dev/null && [ "$tries" -gt 0 ]; do
    if grep -qx "listening on $port" "$log"; then return 0; fi
    tries=$((tries - 1))
    sleep 0.1
  done
  echo "error: wsecho did not start on $port" >&2
  cat "$log" >&2
  return 1
}

run_server_suite() {
  # Direction 2: the suite is the client, our server (wsecho) is the peer
  # under test. wsecho runs on every platform, but the container reaches
  # the host's listeners via --network=host, which this script only relies
  # on under Linux (Docker Desktop 4.34+ can enable it, untested here).
  if [ "$MODE" = server ] && [ "$(uname -s)" != "Linux" ]; then
    echo "error: the server direction is Linux-only in this script (needs --network=host)" >&2
    exit 1
  fi
  [ -x "$ROOT/build/wsecho" ] || { echo "error: build/wsecho missing (run lwpt build)" >&2; exit 1; }
  mkdir -p "$REPORT_DIR"
  REPORT_DIR=$(mktemp -d "$REPORT_DIR/run.XXXXXXXX")
  echo "Reports: $REPORT_DIR"

  echo "=== autobahn fuzzingclient vs build/wsecho ==="
  "$ROOT/build/wsecho" --port=9002 --quiet >"$REPORT_DIR/deflate.log" 2>&1 &
  ECHO_PID=$!
  "$ROOT/build/wsecho" --port=9003 --quiet --no-deflate >"$REPORT_DIR/plain.log" 2>&1 &
  ECHO_NODEFLATE_PID=$!
  CNAME=""
  SAMPLER=""
  trap 'stop_sampler; if [ -n "$CNAME" ]; then docker rm -f "$CNAME" >/dev/null 2>&1 || true; fi; kill "$ECHO_PID" "$ECHO_NODEFLATE_PID" 2>/dev/null || true' EXIT
  wait_for_echo "$ECHO_PID" 9002 "$REPORT_DIR/deflate.log"
  wait_for_echo "$ECHO_NODEFLATE_PID" 9003 "$REPORT_DIR/plain.log"

  # Use separate directories even for reruns. A failed run must never
  # inherit an earlier index. Judge only after every process exits cleanly.
  INDEXES=()
  if [ "$MODE" = server-macos ]; then
    run_macos
  elif [ "${AUTOBAHN_SPLIT:-1}" = 1 ]; then
    run_part base
    for part in "${SPLIT_PARTS[@]}"; do
      run_part "$part"
    done
  else
    run_part full
  fi
  kill -0 "$ECHO_PID"
  kill -0 "$ECHO_NODEFLATE_PID"
  python3 "$ROOT/tools/autobahn-check.py" --direction="$MODE" "${INDEXES[@]}"
}

run_macos() {
  python3 - "$CONFIG_DIR/fuzzingclient.json" "$REPORT_DIR" >"$REPORT_DIR/spec.json" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as handle:
    spec = json.load(handle)
spec["outdir"] = sys.argv[2] + "/server"
for server in spec["servers"]:
    server["agent"] = server["agent"].replace("duetto", "duetto-macos")
print(json.dumps(spec))
PYTHON
  "${WSTEST:-wstest}" -m fuzzingclient -s "$REPORT_DIR/spec.json"
  INDEXES+=("$REPORT_DIR/server/index.json")
}

stop_sampler() {
  if [ -n "$SAMPLER" ]; then
    kill "$SAMPLER" 2>/dev/null || true
    if ! wait "$SAMPLER"; then
      echo "warning: incomplete memory telemetry for this suite process" >&2
      TELEMETRY_FAILED=1
    fi
    SAMPLER=""
  fi
}

run_part() {
  local part="$1" dir="$REPORT_DIR/$1" rc=0
  mkdir "$dir"
  write_autobahn_spec "$CONFIG_DIR/fuzzingclient.json" "$part" "$dir/spec.json"
  CNAME="duetto-autobahn-server-$$-${part//./-}"
  : >"$dir/wstest.log"
  TELEMETRY_FAILED=0
  python3 "$ROOT/tools/autobahn-memory.py" "$CNAME" "$dir/wstest.log" \
    "$dir/memory.csv" "$ECHO_NODEFLATE_PID" "$ECHO_PID" &
  SAMPLER=$!
  docker run --name "$CNAME" --network=host -e PYTHONUNBUFFERED=1 \
    -v "$dir:/reports" "$IMAGE" wstest -m fuzzingclient -s /reports/spec.json \
    2>&1 | tee "$dir/wstest.log" || rc=$?
  stop_sampler
  if [ "$rc" -ne 0 ]; then
    echo "=== autobahn fuzzingclient exited $rc (duetto#98 diagnostics) ===" >&2
    docker inspect "$CNAME" --format 'ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} FinishedAt={{.State.FinishedAt}}' >&2 || true
    tail -5 "$dir/memory.csv" >&2 || true
    ps -p "$ECHO_PID","$ECHO_NODEFLATE_PID" -o pid,rss,vsz,stat,args >&2 || true
    exit "$rc"
  fi
  docker rm -f "$CNAME" >/dev/null
  CNAME=""
  INDEXES+=("$dir/server/index.json")
  if [ "${AUTOBAHN_REQUIRE_MEMORY:-0}" = 1 ] && [ "$TELEMETRY_FAILED" = 1 ]; then
    echo "error: cannot compare peaks without complete memory samples" >&2
    return 1
  fi
}

case "$MODE" in
  client) run_client_suite ;;
  server|server-macos) run_server_suite ;;
  *)
    echo "usage: tools/autobahn.sh {client|server|server-macos}" >&2
    exit 2
    ;;
esac
