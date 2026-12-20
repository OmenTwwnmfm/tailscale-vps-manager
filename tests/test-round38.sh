#!/usr/bin/env bash
# 第三十八轮回归：按 vbm/vhm 项目风格对齐管理台。
# 框线分区菜单、状态行三形态、下一步标记、两位数
# 编号（一位/两位数等价）、只读与变更分离、提示
# 前缀 [错误]/[警告]。子命令接口不变；旧编号 [3]
# 锁网->[03] 只读、旧 [5] 解锁->[05] 只读，安全方向。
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
menu() { printf '%s\n' "$1" | bash scripts/tvm-manager.sh 2>&1; }

# 未锁形态 + 分区/编号/下一步
rm -f "$TSM_GUARD_STATE"
out=$(menu 00); rc=$?
check "风格 未锁菜单退出码" 0 "$rc"
has "风格 框线标题" "$out" "Tailscale VPS Manager"
has "风格 状态行未锁" "$out" "状态：未锁网"
has "风格 查看分区" "$out" "01 · 查看（只读）"
has "风格 锁网流程分区" "$out" "03 · 锁网流程（变更防火墙）"
has "风格 维护分区" "$out" "04 · 维护"
has "风格 两位数锁网编号" "$out" "[14] 锁网"
has "风格 下一步标记锁网" "$out" "← 下一步"
has "风格 退出编号" "$out" "[00] 退出"
has "风格 Powered by" "$out" "Powered by OmenTwwnmfm"

# pending 形态：倒计时 + 下一步确认
printf 'status=pending\nbackend=iptables\ndeadline_epoch=%s\n' \
  $(( $(date +%s) + 600 )) >"$TSM_GUARD_STATE"
out=$(menu 00)
has "风格 状态行pending" "$out" "状态：锁网待确认"
has "风格 pending倒计时" "$out" "自动回滚"
has "风格 pending下一步确认" "$out" "[15] 确认锁网生效（须 tailnet 新连接）  ← 下一步"

# pending 过期形态
printf 'status=pending\nbackend=iptables\ndeadline_epoch=1000000000\n' \
  >"$TSM_GUARD_STATE"
out=$(menu 00)
has "风格 pending过期明说" "$out" "确认窗口已过期，等待回滚"

# confirmed 形态：后端显示、无下一步
printf 'status=confirmed\nbackend=nftables\n' >"$TSM_GUARD_STATE"
out=$(menu 00)
has "风格 状态行confirmed" "$out" "状态：已锁定（confirmed）· 后端 nftables"
case $out in *"← 下一步"*) check "风格 confirmed无下一步" 1 0 ;; *) check "风格 confirmed无下一步" 1 1 ;; esac

# 损坏状态：无法判定，不猜未锁
printf 'status=garbage\n' >"$TSM_GUARD_STATE"
out=$(menu 00)
has "风格 损坏状态无法判定" "$out" "状态：无法判定"
case $out in *"状态：未锁网"*) check "风格 损坏不假报未锁" 1 0 ;; *) check "风格 损坏不假报未锁" 1 1 ;; esac

# 编号映射：[07]/7 更新状态只读动作可达，一位两位数等价
rm -f "$TSM_GUARD_STATE"
out=$(printf '07\n00\n' | bash scripts/tvm-manager.sh 2>&1)
has "风格 菜单07更新状态" "$out" "签名自更新"
out=$(printf '7\n0\n' | bash scripts/tvm-manager.sh 2>&1)
has "风格 菜单7等价07" "$out" "签名自更新"

# 无效选择：[警告] 前缀 + rc64
rc=0; out=$(printf 'x\n00\n' | bash scripts/tvm-manager.sh 2>&1) || rc=$?
check "风格 无效选择rc64" 64 "$rc"
has "风格 无效选择警告前缀" "$out" "[警告] 无效选择"

# 入口报错前缀
rc=0; out=$(bash scripts/tvm-manager.sh help extra 2>&1) || rc=$?
check "风格 help多余参数rc64" 64 "$rc"
has "风格 help错误前缀" "$out" "[错误] help 不接受参数"

exit $fail
