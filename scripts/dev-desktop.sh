#!/usr/bin/env bash
# 启动 MengDeck 桌面端（Tauri + Vue，Vite HMR @ http://127.0.0.1:5273）。
# 端口默认 5273（可用 DESKTOP_PORT 覆盖），与 simmock-server 的 5173 错开，
# 两个开发环境可同时启动、互不冲突。
# 脚本自行托管 Vite（工作目录固定为 frontend/），启动前会自动关闭本项目已运行的
# dev-desktop.sh / tauri dev / MengDeck 开发实例与占用端口的本项目 Vite 后再重启；
# 若端口被外部无关进程占用则报错退出、绝不误杀。
# 通过 --config 屏蔽 tauri.conf.json 中依赖 cwd 的 beforeDevCommand，避免 "npm run dev"
# 在无 package.json 的目录失败，同时把 devUrl 指向实际端口；
# 退出（含 Ctrl+C / 关闭窗口）时整组回收 Vite，不留孤儿占用端口。
set -euo pipefail
set -m

export PATH="$HOME/.cargo/bin:$PATH"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FRONTEND_DIR="$ROOT_DIR/frontend"
TAURI_BIN="$FRONTEND_DIR/node_modules/.bin/tauri"
PORT="${DESKTOP_PORT:-5273}"
VITE_PID=""

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      echo "Usage: ./scripts/dev-desktop.sh [tauri dev args...]"
      echo "Starts Vite (http://127.0.0.1:$PORT) and the native Rust/Tauri desktop shell."
      echo "DESKTOP_PORT overrides the port (default 5273; simmock-server dev uses 5173)."
      exit 0
      ;;
  esac
done

command -v cargo >/dev/null 2>&1 || { echo "[dev-desktop] cargo not found (install Rust via rustup)." >&2; exit 1; }

if [[ ! -d "$FRONTEND_DIR/node_modules" || ! -x "$TAURI_BIN" ]]; then
  echo "[dev-desktop] Installing frontend dependencies..."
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

is_own_desktop_cmd() {
  local pid="$1" cmd="$2"
  case "$cmd" in
    *"$ROOT_DIR/frontend/node_modules/.bin/tauri"*" dev"*) return 0 ;;
    *"$ROOT_DIR/src-tauri/target/debug/MengDeck"|*"$ROOT_DIR/src-tauri/target/debug/MengDeck "*) return 0 ;;
    *"$ROOT_DIR/src-tauri/target/release/MengDeck"|*"$ROOT_DIR/src-tauri/target/release/MengDeck "*) return 0 ;;
    *"target/debug/MengDeck"|*"target/debug/MengDeck "*|*"target/release/MengDeck"|*"target/release/MengDeck "*)
      is_pid_in_root "$pid" && return 0
      ;;
  esac
  return 1
}

is_own_desktop_script() {
  local pid="$1" cmd="$2"
  case "$cmd" in
    *"$ROOT_DIR/scripts/dev-desktop.sh"|*"$ROOT_DIR/scripts/dev-desktop.sh "*) return 0 ;;
    *"/dev-desktop.sh"|*"/dev-desktop.sh "*|"dev-desktop.sh"|"dev-desktop.sh "*)
      is_pid_in_root "$pid" && return 0
      ;;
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
    echo "[dev-desktop] Stopping existing $label (PID $pid): $cmd"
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
      echo "[dev-desktop] Force killing $label (PID $pid)"
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done
  sleep 0.2
}

stop_existing_desktop_services() {
  collect_ancestor_pids

  local port_pids pid cmd
  port_pids="$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -t 2>/dev/null || true)"
  for pid in $port_pids; do
    [ -n "$pid" ] || continue
    is_protected_pid "$pid" && continue
    cmd="$(ps -o command= -p "$pid" 2>/dev/null || true)"
    if ! is_own_vite_cmd "$pid" "$cmd"; then
      echo "[dev-desktop] Port $PORT is occupied by another process (PID $pid):" >&2
      echo "  $cmd" >&2
      echo "[dev-desktop] Tip: pick another port with DESKTOP_PORT=<port> ./scripts/dev-desktop.sh" >&2
      exit 1
    fi
  done

  local script_pids=""
  local desktop_pids=""
  local line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    pid="$(printf '%s\n' "$line" | awk '{print $1}')"
    cmd="$(printf '%s\n' "$line" | sed 's/^[[:space:]]*[0-9][0-9]*[[:space:]]*//')"
    [ -n "$pid" ] || continue
    is_protected_pid "$pid" && continue
    if is_own_desktop_script "$pid" "$cmd"; then
      script_pids="${script_pids:+$script_pids }$pid"
    elif is_own_desktop_cmd "$pid" "$cmd"; then
      desktop_pids="${desktop_pids:+$desktop_pids }$pid"
    fi
  done <<EOF
$(ps -eo pid=,command= 2>/dev/null || true)
EOF

  if [ -n "$script_pids" ]; then
    # shellcheck disable=SC2086
    stop_pids "dev-desktop.sh" $script_pids
  fi

  # Re-scan after stopping old wrapper so surviving orphans are also caught.
  desktop_pids=""
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    pid="$(printf '%s\n' "$line" | awk '{print $1}')"
    cmd="$(printf '%s\n' "$line" | sed 's/^[[:space:]]*[0-9][0-9]*[[:space:]]*//')"
    [ -n "$pid" ] || continue
    is_protected_pid "$pid" && continue
    if is_own_desktop_cmd "$pid" "$cmd"; then
      desktop_pids="${desktop_pids:+$desktop_pids }$pid"
    fi
  done <<EOF
$(ps -eo pid=,command= 2>/dev/null || true)
EOF

  if [ -n "$desktop_pids" ]; then
    # shellcheck disable=SC2086
    stop_pids "MengDeck" $desktop_pids
  fi

  port_pids="$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -t 2>/dev/null || true)"
  if [ -n "$port_pids" ]; then
    local vite_pids=""
    for pid in $port_pids; do
      [ -n "$pid" ] || continue
      is_protected_pid "$pid" && continue
      cmd="$(ps -o command= -p "$pid" 2>/dev/null || true)"
      if is_own_vite_cmd "$pid" "$cmd"; then
        vite_pids="${vite_pids:+$vite_pids }$pid"
      else
        echo "[dev-desktop] Port $PORT is occupied by another process (PID $pid):" >&2
        echo "  $cmd" >&2
        exit 1
      fi
    done
    if [ -n "$vite_pids" ]; then
      # shellcheck disable=SC2086
      stop_pids "MengDeck Vite" $vite_pids
    fi
  fi

  local wait_i=0
  while lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; do
    if [ "$wait_i" -ge 25 ]; then
      echo "[dev-desktop] Port $PORT is still in use after stopping existing services:" >&2
      lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >&2 || true
      exit 1
    fi
    sleep 0.2
    wait_i=$((wait_i + 1))
  done
}

stop_existing_desktop_services

cleanup() {
  trap - EXIT INT TERM
  if [[ -n "$VITE_PID" ]]; then
    kill -TERM -- "-$VITE_PID" 2>/dev/null || kill -TERM "$VITE_PID" 2>/dev/null || true
    sleep 1
    kill -KILL -- "-$VITE_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

echo "[dev-desktop] Starting Vite on http://127.0.0.1:$PORT ..."
(cd "$FRONTEND_DIR" && exec ./node_modules/.bin/vite --host 127.0.0.1 --port "$PORT" --strictPort) &
VITE_PID=$!

for _ in $(seq 1 60); do
  curl -sf --max-time 2 -o /dev/null "http://127.0.0.1:$PORT/" && break
  kill -0 "$VITE_PID" 2>/dev/null || { echo "[dev-desktop] Vite exited unexpectedly." >&2; exit 1; }
  sleep 1
done
curl -sf --max-time 2 -o /dev/null "http://127.0.0.1:$PORT/" || { echo "[dev-desktop] Vite not ready in 60s." >&2; exit 1; }

echo "[dev-desktop] Launching native Tauri desktop workbench (first Rust build may take minutes)..."
cd "$ROOT_DIR"
"$TAURI_BIN" dev --config "{\"build\":{\"beforeDevCommand\":\"\",\"devUrl\":\"http://127.0.0.1:$PORT\"}}" "$@"
