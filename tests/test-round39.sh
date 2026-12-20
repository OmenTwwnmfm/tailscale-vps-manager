#!/usr/bin/env bash
# 第三十九轮回归：修第三十八轮复审 4 项低危。
# 长行不截断、CHANGELOG 编号披露补全、倒计时
# 时:分:秒、log_ok 有真实调用点。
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
menu() { printf '%s\n' "$1" | bash scripts/tvm-manager.sh 2>&1; }

# 1. 版本行完整不截断，README 预览与渲染一致
rm -f "$TSM_GUARD_STATE"
out=$(menu 00)
has "低危39 版本行完整" "$out" \
  "experimental（预发布，未真机验证） · 零公网入站"
hasnt "低危39 版本行无截断尾" "$out" "管理面只走 ta"
preview=$(cat docs/menu-preview.svg)
has "低危39 README引用生成预览" "$(cat README.md)" "docs/menu-preview.svg"
has "低危39 README预览版本行" "$preview" \
  "v$(cat VERSION) experimental"
has "低危39 README预览预发布标签" "$preview" "（预发布，未真机验证）"

# 1+3. pending 长窗口：时:分:秒且状态行尾部完整
printf 'status=pending\nbackend=iptables\ndeadline_epoch=%s\n' \
  $(( $(date +%s) + 90061 )) >"$TSM_GUARD_STATE"
out=$(menu 00)
case $out in *"剩余 25:0"[01]":"*) check "低危39 倒计时时分秒" 1 1 ;;
  *) check "低危39 倒计时时分秒" 1 0 ;; esac
has "低危39 pending状态行尾完整" "$out" "选 [15] 确认"
hasnt "低危39 pending无旧分钟格式" "$out" "1500:"

# 1. 无法判定状态行尾部完整
printf 'status=garbage\n' >"$TSM_GUARD_STATE"
out=$(menu 00)
has "低危39 无法判定尾完整" "$out" "请选 [02] 审计"

# 2. CHANGELOG 披露旧[8]只读→新[08]锁网
has "低危39 CHANGELOG旧8披露" "$(cat CHANGELOG.md)" \
  "旧 [8] WebDAV（只读）→新 [08] 锁网"

# 4. log_ok 有真实调用点（不止定义）
calls=$(grep -rc 'log_ok ' scripts/lib/ scripts/tvm-manager.sh \
  2>/dev/null | awk -F: '{s+=$2} END {print s+0}')
case $calls in ''|0) check "低危39 log_ok有调用点" 1 0 ;;
  *) check "低危39 log_ok有调用点" 1 1 ;; esac

exit $fail
