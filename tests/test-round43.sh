#!/usr/bin/env bash
# 第四十三轮回归：管理台按 OT 指定结构重组。
# 01 查看[01]-[07] / 02 完整配置向导[08]-[13] /
# 03 锁网流程[14]-[16] / 04 维护[17]-[18]、[00] 退出。
# 单项入口独立进对应步骤；状态行下一步同步新编号；
# 子命令接口不变。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE
export TSM_CONF=$TSM_STATE/none.conf
export TSM_GUARD_STATE=$TSM_STATE/guard.state
export TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot
export TSM_LOG=$TSM_STATE/manager.log
export TSM_LOCK=$TSM_STATE/manager.lock
fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
has() { case $2 in *"$3"*) check "$1" 1 1 ;; *) check "$1" 1 0 ;; esac; }
hasnt() { case $2 in *"$3"*) check "$1" 1 0 ;; *) check "$1" 1 1 ;; esac; }
menu() { printf '%b' "$1" | bash scripts/tvm-manager.sh 2>&1; }

# 未锁：四分区 + 编号 + 下一步指向 [08] 一键完整配置
rm -f "$TSM_GUARD_STATE"
out=$(menu '00\n')
has "菜单43 查看分区" "$out" "01 · 查看（只读）"
has "菜单43 配置向导分区" "$out" "02 · 完整配置向导"
has "菜单43 锁网流程分区" "$out" "03 · 锁网流程"
has "菜单43 维护分区" "$out" "04 · 维护"
has "菜单43 08一键" "$out" "[08] 一键完整配置"
has "菜单43 09tailscale" "$out" "[09] Tailscale 安装/登录/配置"
has "菜单43 10ssh绑定" "$out" "[10] SSH 绑定 tailnet"
has "菜单43 11panel绑定" "$out" "[11] 1Panel 绑定 tailnet"
has "菜单43 12tunnel" "$out" "[12] Cloudflare Tunnel 安装/配置"
has "菜单43 13公开应用" "$out" "[13] 公开应用接入（ingress）"
has "菜单43 14锁网" "$out" "[14] 锁网"
has "菜单43 15确认" "$out" "[15] 确认锁网生效"
has "菜单43 16解锁" "$out" "[16] 解锁"
has "菜单43 17修复" "$out" "[17] 修复开机 unit"
has "菜单43 18卸载" "$out" "[18] 卸载"
has "菜单43 下一步08" "$out" "[08] 一键完整配置"
case $out in *"[08] 一键完整配置"*"← 下一步"*)
  check "菜单43 下一步标记在08" 1 1 ;;
  *) check "菜单43 下一步标记在08" 1 0 ;; esac
hasnt "菜单43 无旧14向导" "$out" "[14] 零入站全套配置向导"

# pending：下一步指向 [15] 确认，状态行文案同步
printf 'status=pending\nbackend=iptables\ndeadline_epoch=%s\n' \
  $(( $(date +%s) + 600 )) >"$TSM_GUARD_STATE"
out=$(menu '00\n')
has "菜单43 pending状态行15" "$out" "选 [15] 确认"
has "菜单43 pending下一步15" "$out" "[15] 确认锁网生效（须 tailnet 新连接）  ← 下一步"

# rollback-failed：指向 [02] 审计后 [16] 解锁
printf 'status=rollback-failed\nbackend=iptables\n' >"$TSM_GUARD_STATE"
out=$(menu '00\n')
has "菜单43 回滚失败指向16" "$out" "[16] 解锁"

# 单项入口分发：[09] 进 Tailscale 子菜单，0 返回再 0 退出
rm -f "$TSM_GUARD_STATE"
out=$(menu '09\n0\n00\n')
has "菜单43 09进tailscale子菜单" "$out" "== Tailscale 安装与配置 =="
# [12] 进 Tunnel 子菜单
out=$(menu '12\n0\n00\n')
has "菜单43 12进tunnel子菜单" "$out" "== Cloudflare Tunnel 配置 =="
# [10] SSH 绑定：无 tailnet 地址时报错并指向 [09]，回主菜单
out=$(menu '10\n00\n')
has "菜单43 10ssh绑定指向09" "$out" "菜单 [09]"
# [13] 公开应用接入：先问域名（空输入取消不崩）
out=$(menu '13\n\n\n00\n')
has "菜单43 13问域名" "$out" "公开应用域名"
# 无效选择提示范围 01-18
rc=0; out=$(menu '19\n00\n') || rc=$?
check "菜单43 无效19rc64" 64 "$rc"
has "菜单43 无效提示范围" "$out" "01-18"

# README 预览与新结构同步
preview=$(cat docs/menu-preview.svg)
has "菜单43 README引用生成预览" "$(cat README.md)" "docs/menu-preview.svg"
has "菜单43 README预览08" "$preview" "一键完整配置"
has "菜单43 README预览18" "$preview" "卸载（先"
has "菜单43 READMEen新分区" "$(cat README.en.md)" "02 · Full setup wizard"

# CHANGELOG 披露旧编号落点
has "菜单43 CHANGELOG旧08披露" "$(cat CHANGELOG.md)" \
  "旧 [08] 锁网→新 [08] 一键完整配置"
has "菜单43 CHANGELOG旧10披露" "$(cat CHANGELOG.md)" \
  "旧 [10] 解锁→新 [10] SSH 绑定"

exit $fail
