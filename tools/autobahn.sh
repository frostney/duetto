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

run_client_suite() {
  # Direction 1: the suite is the server, our client (wsautobahn) is the
  # peer under test. Runs everywhere Docker runs.
  [ -x "$ROOT/build/wsautobahn" ] || { echo "error: build/wsautobahn missing (run lwpt build)" >&2; exit 1; }
  mkdir -p "$REPORT_DIR"

  echo "=== autobahn fuzzingserver vs build/wsautobahn ==="
  CONTAINER=$(docker run -d --rm -e PYTHONUNBUFFERED=1 \
    -v "$CONFIG_DIR:/config:ro" -v "$REPORT_DIR:/reports" \
    -p 9001:9001 "$IMAGE" \
    wstest -m fuzzingserver -s /config/fuzzingserver.json)
  trap 'docker stop "$CONTAINER" >/dev/null 2>&1 || true' EXIT
  wait_for_port 9001

  "$ROOT/build/wsautobahn" --agent=duetto
  "$ROOT/build/wsautobahn" --agent=duetto-deflate --deflate

  docker stop "$CONTAINER" >/dev/null
  trap - EXIT
  python3 "$ROOT/tools/autobahn-check.py" --direction=client \
    "$REPORT_DIR/client/index.json"
}

run_server_suite() {
  # Direction 2: the suite is the client, our server (wsecho) is the peer
  # under test. wsecho runs on every platform, but the container reaches
  # the host's listeners via --network=host, which this script only relies
  # on under Linux (Docker Desktop 4.34+ can enable it, untested here).
  if [ "$(uname -s)" != "Linux" ]; then
    echo "error: the server direction is Linux-only in this script (needs --network=host)" >&2
    exit 1
  fi
  [ -x "$ROOT/build/wsecho" ] || { echo "error: build/wsecho missing (run lwpt build)" >&2; exit 1; }
  mkdir -p "$REPORT_DIR"

  echo "=== autobahn fuzzingclient vs build/wsecho ==="
  "$ROOT/build/wsecho" --port=9002 --quiet &
  ECHO_PID=$!
  "$ROOT/build/wsecho" --port=9003 --quiet --no-deflate &
  ECHO_NODEFLATE_PID=$!
  CNAME=""
  trap 'if [ -n "$CNAME" ]; then docker rm -f "$CNAME" >/dev/null 2>&1 || true; fi; kill "$ECHO_PID" "$ECHO_NODEFLATE_PID" 2>/dev/null || true' EXIT
  wait_for_port 9002
  wait_for_port 9003

  # Unbuffered stdout + container inspection on non-zero exit so a SIGKILL /
  # OOMKill (duetto#98) reports the exact failing case and container status
  # instead of truncating behind Python's block-buffered stdout.
  CNAME="duetto-autobahn-server-$$"
  RC=0
  docker run --name "$CNAME" --network=host -e PYTHONUNBUFFERED=1 \
    -v "$CONFIG_DIR:/config:ro" -v "$REPORT_DIR:/reports" \
    "$IMAGE" wstest -m fuzzingclient -s /config/fuzzingclient.json || RC=$?
  if [ "$RC" -ne 0 ]; then
    echo "=== autobahn fuzzingclient exited $RC (duetto#98 diagnostics) ===" >&2
    docker inspect "$CNAME" --format 'ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} FinishedAt={{.State.FinishedAt}}' >&2 || true
    ps -p "$ECHO_PID","$ECHO_NODEFLATE_PID" -o pid,rss,vsz,stat,args >&2 || true
  fi
  docker rm -f "$CNAME" >/dev/null 2>&1 || true
  CNAME=""
  if [ "$RC" -ne 0 ]; then
    exit "$RC"
  fi

  kill "$ECHO_PID" "$ECHO_NODEFLATE_PID" 2>/dev/null || true
  trap - EXIT
  python3 "$ROOT/tools/autobahn-check.py" --direction=server \
    "$REPORT_DIR/server/index.json"
}

case "$MODE" in
  client) run_client_suite ;;
  server) run_server_suite ;;
  *)
    echo "usage: tools/autobahn.sh {client|server}" >&2
    exit 2
    ;;
esac
