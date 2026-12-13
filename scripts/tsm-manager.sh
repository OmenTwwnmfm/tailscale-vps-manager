#!/usr/bin/env bash
set -Eeuo pipefail

_tsm_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
_tsm_test_mode_ok() {
  [[ ${TSM_TEST_MODE:-0} == 1 ]] || return 1
  command -v realpath >/dev/null 2>&1 || return 1
  local state=${TSM_STATE:-/var/lib/tailscale-vps-manager}
  [[ $state == /* ]] || return 1
  local state_canon root root_canon
  state_canon=$(realpath -m -- "$state" 2>/dev/null) || return 1
  for root in /tmp /var/tmp; do
    root_canon=$(realpath -m -- "$root" 2>/dev/null) || continue
    [[ $state_canon == "$root_canon"/* ]] && return 0
  done
  return 1
}
if ! _tsm_test_mode_ok; then
  for _file in "$_tsm_dir/tsm-manager.sh" "$_tsm_dir/tvm-manager.sh"; do
    _path=$_file
    [[ -f $_path && ! -L $_path ]] || {
      printf '错误：%s 不存在或是符号链接，拒绝运行。\n' "$_file" >&2
      exit 1
    }
    while :; do
      [[ ! -L $_path ]] || exit 1
      _owner=$(stat -c '%u' -- "$_path" 2>/dev/null) || exit 1
      _mode=$(stat -c '%a' -- "$_path" 2>/dev/null) || exit 1
      if [[ $_owner != 0 || ! $_mode =~ ^[0-7]{3,4}$ ]] || (( (8#$_mode & 8#022) != 0 )); then
        printf '错误：%s 未通过受信任加载检查。\n' "$_path" >&2
        exit 1
      fi
      [[ $_path != / ]] || break
      _path=${_path%/*}
      [[ -n $_path ]] || _path=/
    done
  done
fi
exec bash "$_tsm_dir/tvm-manager.sh" "$@"
