#!/usr/bin/env bash
# 第四十三轮回归：管理台按 OT 指定结构重组。
# 01 查看[01]-[06] / 02 完整配置向导[08]-[13] /
# 03 锁网流程[14]-[16] / 04 维护[07]/[17]-[18]、[00] 退出。
# 单项入口独立进对应步骤；状态行给出正确的恢复入口；
# 子命令接口不变。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d) || exit 1
trap 'rm -rf -- "$TSM_STATE"' EXIT
export TSM_STATE
export TSM_CONF=$TSM_STATE/none.conf
export TSM_TRUST_FILE=$TSM_STATE/no-allowed-signers
mkdir -p "$TSM_STATE/bin"
printf '#!/usr/bin/env bash\nexit 1\n' >"$TSM_STATE/bin/tailscale"
chmod +x "$TSM_STATE/bin/tailscale"
export TSM_TAILSCALE_CMD=$TSM_STATE/bin/tailscale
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

# 未锁：四分区 + 编号
rm -f "$TSM_GUARD_STATE"
out=$(menu '00\n')
has "菜单43 查看分区" "$out" "01 · 查看（只读）"
has "菜单43 配置向导分区" "$out" "02 · 完整配置向导"
has "菜单43 锁网流程分区" "$out" "03 · 锁网流程"
has "菜单43 维护分区" "$out" "04 · 维护"
has "菜单43 08一键" "$out" "[08] 一键完整配置"
has "菜单43 09tailscale" "$out" "[09] Tailscale 安装/登录/配置"
has "菜单43 10ssh绑定" "$out" "[10] SSH 绑定 tailnet"
hasnt "菜单43 无面板绑定入口" "$out" "1Panel 绑定 tailnet"
has "菜单43 11出口" "$out" "[11] Tailscale 出口节点"
has "菜单43 12tunnel" "$out" "[12] Cloudflare Tunnel 安装/配置"
has "菜单43 12公开应用" "$out" "[13] 公开应用接入（ingress）"
has "菜单43 13锁网" "$out" "[14] 锁网"
has "菜单43 14确认" "$out" "[15] 确认锁网生效"
has "菜单43 15解锁" "$out" "[16] 解锁"
has "菜单43 16修复" "$out" "[17] 修复开机 unit"
has "菜单43 17卸载" "$out" "[18] 卸载"
has "菜单43 状态行未锁" "$out" "状态：未锁网"
has "菜单43 预发布标识完整" "$out" "experimental（预发布，未真机验证） · 零公网入站"
hasnt "菜单43 无默认下一步箭头" "$out" "← 下一步"
hasnt "菜单43 无旧14向导" "$out" "[15] 零入站全套配置向导"

# pending：超过一天仍按时分秒显示
printf 'status=pending\nbackend=iptables\ndeadline_epoch=%s\n' \
  $(( $(date +%s) + 90061 )) >"$TSM_GUARD_STATE"
out=$(menu '00\n')
has "菜单43 pending状态行14" "$out" "选 [15] 确认"
hasnt "菜单43 pending无下一步箭头" "$out" "← 下一步"

countdown_ok=0
[[ $out =~ 剩余[[:space:]]25:0[01]:[0-5][0-9] ]] && countdown_ok=1
check "菜单43 跨天倒计时" 1 "$countdown_ok"
printf 'status=pending\nbackend=iptables\ndeadline_epoch=1000000000\n' >"$TSM_GUARD_STATE"
has "菜单43 过期待回滚" "$(menu '00\n')" "确认窗口已过期，等待回滚"
printf 'status=confirmed\nbackend=nftables\n' >"$TSM_GUARD_STATE"
has "菜单43 已锁后端" "$(menu '00\n')" "状态：已锁定（confirmed）· 后端 nftables"
printf 'status=garbage\n' >"$TSM_GUARD_STATE"
out=$(menu '00\n')
has "菜单43 损坏状态指向审计" "$out" "请选 [02] 审计"
hasnt "菜单43 损坏不假报未锁" "$out" "状态：未锁网"

# rollback-failed：指向 [02] 审计后 [16] 解锁
printf 'status=rollback-failed\nbackend=iptables\n' >"$TSM_GUARD_STATE"
out=$(menu '00\n')
has "菜单43 回滚失败指向15" "$out" "[16] 解锁"

# 单项入口分发：[09] 进 Tailscale 子菜单，0 返回再 0 退出
rm -f "$TSM_GUARD_STATE"
for choice in 7 07; do
  out=$(menu "$choice\n00\n")
  has "菜单43 $choice 检查更新入口" "$out" "[更新] 正在检查签名发布版本"
  has "菜单43 $choice 缺信任时报告状态" "$out" "== 签名程序更新 =="
done
out=$(menu '09\n0\n00\n')
has "菜单43 09进tailscale子菜单" "$out" "== Tailscale 安装与配置 =="
# [12] 进 Tunnel 子菜单
out=$(menu '12\n0\n00\n')
has "菜单43 11进tunnel子菜单" "$out" "== Cloudflare Tunnel 配置 =="
# [10] SSH 绑定：无 tailnet 地址时报错并指向 [09]，回主菜单
out=$(menu '10\n00\n')
has "菜单43 10ssh绑定指向09" "$out" "菜单 [09]"
# [13] 公开应用接入：先问域名（空输入取消不崩）
out=$(menu '13\n\n\n00\n')
has "菜单43 12问域名" "$out" "公开应用域名"
# 无效选择提示范围 01-18
rc=0; out=$(menu '19\n00\n') || rc=$?
check "菜单43 无效19rc64" 64 "$rc"
has "菜单43 无效选择前缀" "$out" "[警告] 无效选择"
has "菜单43 无效提示范围" "$out" "01-18"

# README 预览与新结构同步
preview=$(cat docs/menu-preview.svg)
has "菜单43 README引用生成预览" "$(cat README.md)" "docs/menu-preview.svg"
has "菜单43 README预览08" "$preview" "一键完整配置"
has "菜单43 README预览17" "$preview" "卸载（先"
has "菜单43 READMEen新分区" "$(cat README.en.md)" "02 · Full setup wizard"

# CHANGELOG 披露旧编号落点
has "菜单43 CHANGELOG旧08披露" "$(cat CHANGELOG.md)" \
  "旧 [08] 锁网→新 [08] 一键完整配置"
has "菜单43 CHANGELOG旧10披露" "$(cat CHANGELOG.md)" \
  "旧 [10] 解锁→新 [10] SSH 绑定"

exit $fail
