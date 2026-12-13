#!/usr/bin/env bash
# tailscale-vps-manager 主入口：菜单式 CLI + 非交互子命令。
# 目标：VPS 对公网零入站端口；管理面只走 Tailscale；公开应用走
# Cloudflare Tunnel。安全红线：真实改防火墙必须显式确认 + 可回滚，
# 绝不把维护者锁在门外。
set -Eeuo pipefail

_tsm_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# 入口自校验（先验后载）：直接 bash scripts/tsm-manager.sh 也 fail-closed。
# 测试模式判定与 tsm-common.sh 一致：状态目录规范化后须在 /tmp 或
# /var/tmp 之下，TMPDIR 不参与判定。无 realpath 时按生产模式处理。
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
  for _f in "$_tsm_dir/tsm-manager.sh" "$_tsm_dir/tsm-common.sh" "$_tsm_dir/lib/trust.sh"; do
    _p=$_f
    [[ -f $_p && ! -L $_p ]] || { echo "错误：$_f 不存在或是符号链接，拒绝运行。" >&2; exit 1; }
    while :; do
      [[ ! -L $_p ]] || { echo "错误：$_p 是符号链接，拒绝运行。" >&2; exit 1; }
      _owner=$(stat -c '%u' -- "$_p" 2>/dev/null) || exit 1
      _mode=$(stat -c '%a' -- "$_p" 2>/dev/null) || exit 1
      if [[ $_owner != 0 ]] || (( (8#$_mode & 8#022) != 0 )); then
        echo "错误：$_p 不是 root 所有或可被他人写入；请将仓库放到 /opt 下（root 所有、755）。" >&2
        exit 1
      fi
      [[ $_p != / ]] || break
      _p=${_p%/*}
      [[ -n $_p ]] || _p=/
    done
  done
  unset _f _p _owner _mode
fi
unset -f _tsm_test_mode_ok
# shellcheck source=tsm-common.sh
source "$_tsm_dir/tsm-common.sh"

tsm_usage() {
  cat <<EOF
tailscale-vps-manager v$TSM_VERSION —— VPS 零公网端口管理器

用法：tsm [子命令]
  （无参数）        进入菜单
  status            综合状态体检（Tailscale/隧道/WebDAV/vhm）
  tailscale         Tailscale 状态
  audit             公网监听审计（有暴露退出码 2）
  lock [--dry-run] [--yes-i-have-rescue-console]
                    锁网：仅 tailnet 入站 + 默认 DROP（确认+超时回滚）
  confirm           确认锁网生效（须 root 经 tailnet 实连；sudo 时用 --preserve-env=SSH_CONNECTION）
  unlock [--dry-run] 解锁并恢复锁网前快照
  tunnel            Cloudflare Tunnel 状态与配置校验
  webdav [plan|check] WebDAV 状态 / 部署计划 / 数据目录内容检查
  vhm               vhm 联动只读校验（SSH/面板绑定）
  update            签名自更新状态
  version           显示版本
  help              本帮助
EOF
}

# help/version 不依赖配置与模块，坏配置也挡不住（低危修复）；
# 多余参数仍报错，不静默忽略。
case ${1:-} in
  help|--help|-h)
    if (($# > 1)); then printf '错误：help 不接受参数：%s\n' "$2" >&2; exit 64; fi
    tsm_usage; exit 0 ;;
  version|--version)
    if (($# > 1)); then printf '错误：version 不接受参数：%s\n' "$2" >&2; exit 64; fi
    printf 'tailscale-vps-manager %s\n' "$TSM_VERSION"; exit 0 ;;
esac

# guard 恢复路径（bootcheck/rollback/unlock）不依赖配置校验：配置
# 写错时自动回滚与 unlock 不能被砖掉（审计 H3）。恢复命令在环境/
# 配置校验失败时降级继续，backend/deadline 以状态文件为准，
# 配置值重置为默认值，测试注入钩子在生产模式下中和掉。
_tsm_cmd=${1:-menu}
_tsm_recovery=0
case $_tsm_cmd in
  _guard-bootcheck|_guard-rollback|unlock) _tsm_recovery=1 ;;
esac
if ((_tsm_recovery)); then
  # 恢复降级不中和路径变量曾让 TSM_LOCK=/etc/... 仍被截断（M10）：
  # 路径变量先逐个校验（白名单 + 路径信任检查，第八轮 2：
  # /home/user 下的用户文件/符号链接同样拒绝），坏值重置为
  # 默认值再继续恢复。
  tsm_recovery_sanitize_paths
  if ! tsm_validate_environment || ! tsm_conf_load; then
    printf '警告：环境/配置校验失败，guard 恢复路径降级继续（backend/deadline 以状态文件为准）。请尽快修复配置文件。\n' >&2
    TSM_FW_BACKEND=auto
    TSM_GUARD_TIMEOUT=180
    TSM_WEBDAV_PORT=8081
    TSM_WEBDAV_DIR=/srv/tsm-webdav
    TSM_CLOUDFLARED_CONF=/etc/cloudflared/config.yml
    TSM_VW_PORTS=""
    TSM_UPDATE_REQUIRE_SIGNED=1
    if ! tsm_test_mode; then
      unset TSM_FW_EXEC TSM_GUARD_TIMER_CMD
    fi
  fi
else
  tsm_validate_environment
  tsm_conf_load
fi
unset _tsm_cmd _tsm_recovery
for _mod in status audit firewall guard vhm-link tunnel webdav update; do
  tsm_load_lib "$_mod"
done
unset _mod

# 退出码约定：0 正常，1 注意/未部署/无法判定，2 暴露/不合规。取最大值。
tsm_status_all() {
  local rc=0 part
  tsm_tailscale_report || { part=$?; ((part > rc)) && rc=$part; }
  echo
  tsm_audit_report || { part=$?; ((part > rc)) && rc=$part; }
  echo
  tsm_tunnel_report || { part=$?; ((part > rc)) && rc=$part; }
  echo
  tsm_webdav_status || { part=$?; ((part > rc)) && rc=$part; }
  echo
  tsm_vhm_report || { part=$?; ((part > rc)) && rc=$part; }
  return $rc
}

tsm_menu() {
  local choice last_rc=0 part=0
  while :; do
    cat <<EOF

== tailscale-vps-manager v$TSM_VERSION ==
[1] 综合状态体检
[2] 公网监听审计
[3] 锁网（仅 tailnet 入站，带回滚确认）
[4] 确认锁网生效
[5] 解锁（恢复快照）
[6] Tailscale 状态
[7] Cloudflare Tunnel 状态
[8] WebDAV 状态 / 部署计划
[9] vhm 联动校验（只读）
[10] 签名自更新状态
[0] 退出
EOF
    printf '选择：'
    read -r choice || return $last_rc
    # 菜单动作失败退出码不吞：退出菜单时返回最后一个动作的 rc
    case $choice in
      1) last_rc=0; tsm_status_all || last_rc=$? ;;
      2) last_rc=0; tsm_audit_report || last_rc=$? ;;
      3) last_rc=0; tsm_lock || last_rc=$? ;;
      4) last_rc=0; tsm_confirm || last_rc=$? ;;
      5) last_rc=0; tsm_unlock || last_rc=$? ;;
      6) last_rc=0; tsm_tailscale_report || last_rc=$? ;;
      7) last_rc=0; tsm_tunnel_report || last_rc=$? ;;
      # [8] 是 status+plan 两个动作：退出码取最大值聚合
      # （第十九轮低危），plan 的较低退出码（如 status
      # 暴露 rc=2、plan 拒绝 rc=1）不得覆写降级结论。
      8) last_rc=0; part=0; tsm_webdav_status || part=$?
         ((part > last_rc)) && last_rc=$part
         part=0; tsm_webdav_plan || part=$?
         ((part > last_rc)) && last_rc=$part ;;
      9) last_rc=0; tsm_vhm_report || last_rc=$? ;;
      10) last_rc=0; tsm_update_status || last_rc=$? ;;
      0|'') return $last_rc ;;
      *) last_rc=64; printf '无效选择：%s\n' "$(tsm_strip_ctrl "$choice")" ;;
    esac
    # 每轮迭代后确保单实例锁已释放：菜单进程不永久持锁，
    # 新连接 confirm 不被菜单挡住（审计 H2）。
    while ((TSM_LOCK_DEPTH > 0)); do tsm_lock_release; done
  done
}

main() {
  local cmd=${1:-menu}
  # 无参子命令多余参数一律报错，不静默忽略（低危修复）。
  case $cmd in
    menu|status|tailscale|audit|confirm|tunnel|vhm|update)
      if (($# > 1)); then
        printf '错误：子命令 %s 不接受参数：%s\n' "$cmd" "$2" >&2
        return 64
      fi
      ;;
  esac
  case $cmd in
    menu) tsm_menu ;;
    status) tsm_status_all ;;
    tailscale) tsm_tailscale_report ;;
    audit) tsm_audit_report ;;
    lock) shift; tsm_lock "$@" ;;
    confirm) tsm_confirm ;;
    unlock) shift; tsm_unlock "$@" ;;
    tunnel) tsm_tunnel_report ;;
    webdav)
      case ${2:-} in
        plan) (($# == 2)) || { printf '错误：webdav plan 不接受额外参数。\n' >&2; return 64; }; tsm_webdav_plan ;;
        check) (($# == 2)) || { printf '错误：webdav check 不接受额外参数。\n' >&2; return 64; }; tsm_webdav_check ;;
        "") tsm_webdav_status ;;
        *) printf '错误：webdav 未知参数：%s（可用：plan|check）\n' "$2" >&2; return 64 ;;
      esac ;;
    vhm) tsm_vhm_report ;;
    update) tsm_update_status ;;
    version|--version) printf 'tailscale-vps-manager %s\n' "$TSM_VERSION" ;;
    help|--help|-h) tsm_usage ;;
    _guard-rollback)
      if (($# != 3)); then
        printf '错误：_guard-rollback 需要后端与超时两个参数，不接受多余参数。\n' >&2
        return 64
      fi
      tsm_guard_rollback_worker "$2" "$3" ;;
    _guard-bootcheck)
      if (($# != 1)); then
        printf '错误：_guard-bootcheck 不接受参数：%s\n' "$2" >&2
        return 64
      fi
      tsm_guard_bootcheck ;;
    *)
      printf '未知子命令：%s\n\n' "$cmd" >&2
      tsm_usage >&2
      return 64
      ;;
  esac
}

main "$@"
