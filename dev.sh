#!/usr/bin/env bash
# 启动 AdShield 的 dev 测试模式：nsh dev（本机原生宿主，热重载）
# 再次执行会先结束上一实例（进程组及其子进程），再启动新的。
# ./dev.sh stop 只结束，不启动。其余参数原样传给 nsh dev。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
hash="$(printf '%s' "$ROOT" | cksum | awk '{print $1}')"
PIDFILE="${TMPDIR:-/tmp}/adshield-dev.${hash}.pid"

# 交互式终端里，前台的 ./dev.sh 自己就是进程组组长。
# 从非交互环境启动时不一定是；先自成一组，之后 kill -TERM -$pid 才能带走 nsh。
self_pgid="$(ps -o pgid= -p $$ | tr -d '[:space:]' || true)"
if [[ "$self_pgid" != "$$" ]]; then
  exec perl -e 'use POSIX qw(setsid); setsid(); exec @ARGV or die $!' -- "$0" "$@"
fi

is_ours() {
  local pid="$1" cmd
  cmd="$(ps -p "$pid" -o command= 2>/dev/null || true)"
  case "$cmd" in
    *dev.sh*|*nsh*) return 0 ;;
  esac
  return 1
}

# 先子后父，避免父进程先退出后子进程被 init 收养。
kill_tree() {
  local pid="$1" sig="$2" child
  while IFS= read -r child; do
    [[ -n "$child" ]] || continue
    kill_tree "$child" "$sig"
  done < <(pgrep -P "$pid" 2>/dev/null || true)
  kill -"$sig" "$pid" 2>/dev/null || true
}

stop_previous() {
  [[ -f "$PIDFILE" ]] || return 0
  local old
  old="$(tr -dc '0-9' < "$PIDFILE" || true)"
  if [[ -z "$old" || "$old" -le 1 ]]; then
    rm -f "$PIDFILE"
    return 0
  fi
  if [[ "$old" == "$$" ]]; then
    return 0
  fi
  if ! kill -0 "$old" 2>/dev/null; then
    rm -f "$PIDFILE"
    return 0
  fi
  if ! is_ours "$old"; then
    echo "dev.sh: ${PIDFILE} 指向其他进程 ${old}，已忽略" >&2
    rm -f "$PIDFILE"
    return 0
  fi
  echo "dev.sh: 结束上一实例 ${old}"
  # 脚本是进程组组长时，组信号能带走 nsh 拉起的子进程。
  kill -TERM -"$old" 2>/dev/null || true
  kill_tree "$old" TERM
  local i
  for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    kill -0 "$old" 2>/dev/null || break
    sleep 0.2
  done
  if kill -0 "$old" 2>/dev/null; then
    echo "dev.sh: 上一实例未退出，发送 KILL"
    kill -KILL -"$old" 2>/dev/null || true
    kill_tree "$old" KILL
    sleep 0.2
  fi
  if [[ -f "$PIDFILE" ]] && [[ "$(tr -dc '0-9' < "$PIDFILE")" == "$old" ]]; then
    rm -f "$PIDFILE"
  fi
}

cleanup() {
  if [[ -f "$PIDFILE" ]] && [[ "$(tr -dc '0-9' < "$PIDFILE" || true)" == "$$" ]]; then
    rm -f "$PIDFILE"
  fi
}

stop_previous

if [[ "${1:-}" == "stop" ]]; then
  echo "dev.sh: 已停止"
  exit 0
fi

if ! command -v nsh >/dev/null 2>&1; then
  echo "dev.sh: 找不到 nsh" >&2
  exit 127
fi

echo $$ > "$PIDFILE"
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

cd "$ROOT"
echo "dev.sh: 启动 dev 测试模式 (nsh dev)"
nsh dev "$@"
