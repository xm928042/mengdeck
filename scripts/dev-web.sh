#!/usr/bin/env bash
# 启动 MengDeck 前端预览服务（Vite HMR @ http://127.0.0.1:5273）。
# 若目标端口已被本项目 Vite 占用则自动关闭旧服务后重启；若被外部进程占用则报错退出。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FRONTEND_DIR="$ROOT_DIR/frontend"
VITE_BIN="$FRONTEND_DIR/node_modules/.bin/vite"
# 默认 5273，与 simmock-server 的 5173 错开，两个开发环境可同时启动。
PORT="${DESKTOP_PORT:-5273}"

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      echo "Usage: ./scripts/dev-web.sh [vite args...]"
      echo "Starts the Vite HMR frontend preview server at http://127.0.0.1:$PORT (browser demo adapter)."
      echo "DESKTOP_PORT overrides the port (default 5273; simmock-server dev uses 5173)."
      exit 0
      ;;
  esac
done

if [[ ! -d "$FRONTEND_DIR/node_modules" || ! -x "$VITE_BIN" ]]; then
  echo "[dev-web] Installing frontend dependencies..."
  (cd "$FRONTEND_DIR" && npm install)
fi

PROTECTED_PIDS=" "
collect_ancestor_pids() {
  local cur="$$"
  local next
  local depth=0
  PROTECTED_PIDS=" "
  while [ -n "$cur" ] && [ "$cur" -gt 1 ] 2>/dev/null && [ "$depth" -lt 64 ]; do
    PROTECTED_PIDS="${PROTECTED_PIDS}${cur} "
    next="$(ps -o ppid= -p "$cur" 2>/dev/null | tr -d '[:space:]' || true)"
    if [ -z "$next" ] || [ "$next" = "$cur" ]; then
      break
    fi
    cur="$next"
    depth=$((depth + 1))
  done
}

is_protected_pid() {
  case "$PROTECTED_PIDS" in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
  esac
}

pid_alive() {
  local stat
  stat="$(ps -o stat= -p "$1" 2>/dev/null | tr -d '[:space:]' || true)"
  [ -n "$stat" ] && [ "${stat#Z}" = "$stat" ]
}

pid_cwd() {
  lsof -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' | head -n 1 || true
}

is_pid_in_root() {
  local cwd
  cwd="$(pid_cwd "$1")"
  [ -n "$cwd" ] && { [ "$cwd" = "$ROOT_DIR" ] || [ "${cwd#"$ROOT_DIR"/}" != "$cwd" ]; }
}

is_own_vite_cmd() {
  local pid="$1" cmd="$2"
  case "$cmd" in
    *"$FRONTEND_DIR/node_modules/.bin/vite"*|*"$FRONTEND_DIR/"*"vite"*) return 0 ;;
    *"$ROOT_DIR/"*"vite"*) return 0 ;;
    *"vite"*) is_pid_in_root "$pid" && return 0 ;;
  esac
  return 1
}

stop_pids() {
  local label="$1"
  shift
  local targets=""
  local pid cmd i any
  for pid in "$@"; do
    [ -n "$pid" ] || continue
    is_protected_pid "$pid" && continue
    pid_alive "$pid" || continue
    case " $targets " in
      *" $pid "*) continue ;;
    esac
    targets="${targets:+$targets }$pid"
    cmd="$(ps -o command= -p "$pid" 2>/dev/null || true)"
    echo "[dev-web] Stopping existing $label (PID $pid): $cmd"
  done
  [ -n "$targets" ] || return 0
  for pid in $targets; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  i=0
  while [ "$i" -lt 25 ]; do
    any=0
    for pid in $targets; do
      if pid_alive "$pid"; then
        any=1
      fi
    done
    [ "$any" = 0 ] && return 0
    sleep 0.2
    i=$((i + 1))
  done
  for pid in $targets; do
    if pid_alive "$pid"; then
      echo "[dev-web] Force killing $label (PID $pid)"
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  sleep 0.2
}

stop_existing_web_service() {
  collect_ancestor_pids

  local port_pids pid cmd own_pids=""
  port_pids="$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -t 2>/dev/null || true)"
  for pid in $port_pids; do
    [ -n "$pid" ] || continue
    is_protected_pid "$pid" && continue
    cmd="$(ps -o command= -p "$pid" 2>/dev/null || true)"
    if is_own_vite_cmd "$pid" "$cmd"; then
      own_pids="${own_pids:+$own_pids }$pid"
    else
      echo "[dev-web] Port $PORT is occupied by another process (PID $pid):" >&2
      echo "  $cmd" >&2
      echo "[dev-web] Tip: pick another port with DESKTOP_PORT=<port> ./scripts/dev-web.sh" >&2
      exit 1
    fi
  done

  if [ -n "$own_pids" ]; then
    # shellcheck disable=SC2086
    stop_pids "MengDeck Vite" $own_pids
  fi

  local wait_i=0
  while lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; do
    if [ "$wait_i" -ge 25 ]; then
      echo "[dev-web] Port $PORT is still in use after stopping existing service:" >&2
      lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >&2 || true
      exit 1
    fi
    sleep 0.2
    wait_i=$((wait_i + 1))
  done
}

stop_existing_web_service

echo "[dev-web] Starting Vite HMR preview server at http://127.0.0.1:$PORT (Ctrl+C to stop)"
cd "$FRONTEND_DIR"
exec "$VITE_BIN" --host 127.0.0.1 --port "$PORT" --strictPort "$@"
