#!/usr/bin/env bash
# Start the vuln-scanner portal without reinstalling anything.
#
# Usage: ./run.sh [options]
#   --scope VALUE   SCOPE for the server: "any", or e.g. "127.0.0.0/8,192.168.1.0/24"
#                   (default: $SCOPE if set, otherwise the server default = loopback only)
#   --rebuild       force `cargo build --release` even if the binary looks up to date
#   --bg            run in the background (log: ./vs-server.log, pid: ./vs-server.pid)
#   --stop          stop the background server started with --bg
#   -h, --help      show this help
#
# Builds only when the release binary is missing or older than the sources. Env vars such as
# BIND, DATABASE_URL, SCANNERS, PORTS, PLUGIN_DIR are passed through to the server.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"
BIN="target/release/vs-server"
PIDFILE="$DIR/vs-server.pid"
LOGFILE="$DIR/vs-server.log"
REBUILD=0
BG=0
STOP=0

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --scope) [ $# -ge 2 ] || die "--scope needs a value"; export SCOPE="$2"; shift ;;
    --rebuild) REBUILD=1 ;;
    --bg) BG=1 ;;
    --stop) STOP=1 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

if [ "$STOP" -eq 1 ]; then
  [ -f "$PIDFILE" ] || die "no $PIDFILE (server not started with --bg?)"
  pid="$(cat "$PIDFILE")"
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" && echo "sent SIGTERM to $pid (graceful shutdown)"
  else
    echo "process $pid is not running"
  fi
  rm -f "$PIDFILE"
  exit 0
fi

# Rust lives in ~/.cargo when installed through rustup.
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

needs_build() {
  [ "$REBUILD" -eq 1 ] && return 0
  [ -x "$BIN" ] || return 0
  # Any source/manifest/migration newer than the binary?
  [ -n "$(find crates migrations Cargo.toml Cargo.lock -type f \( -name '*.rs' -o -name '*.html' -o -name '*.sql' -o -name '*.toml' -o -name Cargo.lock \) -newer "$BIN" -print -quit 2>/dev/null)" ]
}

if needs_build; then
  command -v cargo >/dev/null 2>&1 || die "cargo not found; run ./install.sh once first"
  echo "==> building (release)"
  cargo build --release -p vs-server
fi

if [ -z "${SCOPE:-}" ]; then
  echo "! scope: loopback only (server default). Other targets: ./run.sh --scope any" >&2
elif [ "$SCOPE" = "any" ]; then
  echo "! scope=any: the portal accepts ANY target. Only scan systems you are authorised to test." >&2
fi
echo "==> portal: http://${BIND:-127.0.0.1:8080}"

if [ "$BG" -eq 1 ]; then
  if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    die "already running (pid $(cat "$PIDFILE")); use ./run.sh --stop first"
  fi
  nohup setsid "$BIN" >>"$LOGFILE" 2>&1 < /dev/null &
  echo $! > "$PIDFILE"
  echo "==> running in background, pid $(cat "$PIDFILE"), log $LOGFILE (stop: ./run.sh --stop)"
else
  echo "    (Ctrl+C to stop)"
  exec "$BIN"
fi
