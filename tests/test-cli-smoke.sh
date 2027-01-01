#!/usr/bin/env bash
# CLI 冒烟：子命令存在、help/version 正常、未知命令报错、dry-run 可跑。
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export TSM_TEST_MODE=1
test_root=$(mktemp -d)
trap 'rm -rf -- "$test_root"' EXIT
TSM_STATE=$test_root/state
mkdir -m 700 "$TSM_STATE"
export TSM_STATE
export TSM_CONF=$TSM_STATE/none.conf
export TSM_TRUST_FILE=$TSM_STATE/no-allowed-signers
export TSM_GUARD_STATE=$TSM_STATE/guard.state
export TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot
export TSM_LOG=$TSM_STATE/manager.log
export TSM_FW_BACKEND=iptables

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}

out=$(bash scripts/tvm-manager.sh version)
check "version 首行与 VERSION 单一数据源一致" \
  "tailscale-vps-manager $(cat VERSION)" "$(printf '%s\n' "$out" | head -n 1)"
case $out in
  *experimental*) echo "ok - version experimental 标注" ;;
  *) echo "FAIL - version experimental 标注"; fail=1 ;;
esac

out=$(bash scripts/tvm-manager.sh help)
case $out in
  *"用法：tvm [子命令]"*) echo "ok - help 使用 tvm 快捷命令" ;;
  *) echo "FAIL - help 使用 tvm 快捷命令"; fail=1 ;;
esac

rc=0; bash scripts/tvm-manager.sh bogus-cmd >/dev/null 2>&1 || rc=$?
check "未知命令退出码" 64 "$rc"

for args in 'exit-node bogus' 'exit-node status extra' 'exit-node on extra' 'exit-node off extra'; do
  rc=0
  # 固定样本有意拆为参数，确认入口在执行变更前拒绝额外参数。
  # shellcheck disable=SC2086
  bash scripts/tvm-manager.sh tailscale $args >/dev/null 2>&1 || rc=$?
  check "出口通告非法参数拒绝 $args" 64 "$rc"
done

out=$(bash scripts/tvm-manager.sh lock --dry-run 2>&1 || true)
case $out in
  *"INPUT DROP"*) echo "ok - lock dry-run" ;;
  *) echo "FAIL - lock dry-run"; fail=1 ;;
esac

# 第二十八轮：dry-run 口径对齐正式 unlock，另一后端
# 无法判定环境下退出码非零属预期，只验输出形态。
out=$(bash scripts/tvm-manager.sh unlock --dry-run 2>&1 || true)
case $out in
  *dry-run*) echo "ok - unlock dry-run" ;;
  *) echo "FAIL - unlock dry-run"; fail=1 ;;
esac

# 子命令输出与退出码语义：0 正常 / 1 注意·未部署·无法判定 / 2 暴露，
# 不许崩溃（64/127 等）也不许无输出。
for sub in tailscale tunnel update webdav vhm; do
  rc=0
  out=$(bash scripts/tvm-manager.sh "$sub" 2>&1) || rc=$?
  if [[ -n $out ]] && ((rc <= 2)); then
    echo "ok - $sub 子命令输出与退出码 (rc=$rc)"
  else
    echo "FAIL - $sub 子命令 rc=$rc out=[$out]"; fail=1
  fi
done
out=$(bash scripts/tvm-manager.sh update 2>&1 || true)
case $out in
  *未启用*) echo "ok - update 明说未启用" ;;
  *) echo "FAIL - update 明说未启用"; fail=1 ;;
esac
out=$(bash scripts/tvm-manager.sh lock --dry-run 2>&1 || true)
case $out in
  *"TSM-LOCK -j DROP"*"DOCKER-USER"*) echo "ok - lock dry-run 含终结 DROP 与转发锁定" ;;
  *) echo "FAIL - lock dry-run 含终结 DROP 与转发锁定"; fail=1 ;;
esac

# --- H3 配置写错不砖恢复路径：bootcheck 降级回滚，非恢复命令仍严格 ---
cat >"$TSM_STATE/fake-exec" <<EOF
#!/usr/bin/env bash
echo "\$1" >>"$TSM_STATE/exec.log"
EOF
chmod +x "$TSM_STATE/fake-exec"
cat >"$TSM_FW_SNAPSHOT" <<'EOF'
# tsm firewall snapshot v4 backend=iptables time=2026-12-12T00:00:00+08:00
# state=pre-lock
# backend=iptables
# input_policy_v4=ACCEPT
# docker_user_existed_v4=1
# docker_user_jump_existed_v4=1
# input_lock_jump_positions_v4=
# forward_docker_user_jump_positions_v4=1
# docker_user_fwd_jump_positions_v4=
# input_policy_v6=ACCEPT
# docker_user_existed_v6=1
# docker_user_jump_existed_v6=1
# input_lock_jump_positions_v6=
# forward_docker_user_jump_positions_v6=1
# docker_user_fwd_jump_positions_v6=
# --- iptables -w 5 -S ---
-P INPUT ACCEPT
# --- iptables -w 5 -t nat -S ---
-P PREROUTING ACCEPT
# --- iptables-save ---
*filter
COMMIT
# --- ip6tables -w 5 -S ---
-P INPUT ACCEPT
# --- ip6tables -w 5 -t nat -S ---
-P PREROUTING ACCEPT
# --- ip6tables-save ---
*filter
COMMIT
# tsm-snapshot-complete=1
EOF
printf 'backend=iptables\ndeadline_epoch=1\ntimer_pid=0\ntimer_kind=\nstatus=pending\n' >"$TSM_GUARD_STATE"
printf 'TSM_GUARD_TIMEOUT=abc\n' >"$TSM_CONF"
rc=0
out=$(TSM_FW_EXEC="$TSM_STATE/fake-exec" bash scripts/tvm-manager.sh _guard-bootcheck 2>&1) || rc=$?
# legacy 无证据 pending：回滚照常，但证据失败
# 携带终局 2（第三十三轮 A3）。
check "H3 配置非法 bootcheck 仍回滚 rc" 2 "$rc"
check "H3 配置非法 bootcheck 后 rolled-back" "rolled-back" "$(awk -F= '$1=="status"{print $2}' "$TSM_GUARD_STATE")"
case $out in
  *降级*) echo "ok - H3 降级警告明说" ;;
  *) echo "FAIL - H3 降级警告明说: $out"; fail=1 ;;
esac
rc=0; bash scripts/tvm-manager.sh unlock --bogus >/dev/null 2>&1 || rc=$?
check "H3 配置非法 unlock 参数校验仍生效" 64 "$rc"
rc=0; bash scripts/tvm-manager.sh tailscale >/dev/null 2>&1 || rc=$?
check "H3 配置非法非恢复命令严格拒绝" 1 "$rc"
rc=0; bash scripts/tvm-manager.sh version >/dev/null 2>&1 || rc=$?
check "低危 配置非法 version 仍可用" 0 "$rc"
rc=0; bash scripts/tvm-manager.sh help >/dev/null 2>&1 || rc=$?
check "低危 配置非法 help 仍可用" 0 "$rc"
rm -f "$TSM_CONF"


# --- 第五轮 M2：tailscaled 未运行明确报错，不被 set -e 静默杀死 ---
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
# daemon 未运行：status --json 失败
exit 1
EOF
chmod +x "$TSM_STATE/bin/tailscale"
rc=0
out=$(PATH="$TSM_STATE/bin:$PATH" bash scripts/tvm-manager.sh tailscale 2>&1) || rc=$?
check "M2 daemon 未运行 tailscale rc" 1 "$rc"
case $out in
  *tailscaled\ 未运行*) echo "ok - M2 daemon 未运行明确报错" ;;
  *) echo "FAIL - M2 daemon 未运行明确报错: $out"; fail=1 ;;
esac
rc=0
out=$(PATH="$TSM_STATE/bin:$PATH" bash scripts/tvm-manager.sh webdav plan 2>&1) || rc=$?
check "M2 daemon 未运行 webdav plan rc" 1 "$rc"
case $out in
  *未取得\ tailnet\ 地址*) echo "ok - M2 webdav plan 明确报错" ;;
  *) echo "FAIL - M2 webdav plan 明确报错: $out"; fail=1 ;;
esac
rm -f "$TSM_STATE/bin/tailscale"

# --- 低危：多余参数报错 ---
for args in "status extra" "confirm extra" "tailscale extra" "webdav bogus" "webdav plan extra"; do
  rc=0; bash scripts/tvm-manager.sh $args >/dev/null 2>&1 || rc=$?
  check "低危 多余参数报错 [$args]" 64 "$rc"
done

# --- 低危：系统关键路径拒绝 ---
rc=0
(
  source scripts/tvm-common.sh
  tsm_path_system_critical /etc && tsm_path_system_critical /etc/passwd &&
    tsm_path_system_critical / && ! tsm_path_system_critical /var/lib/tailscale-vps-manager &&
    ! tsm_path_system_critical /srv/tsm-webdav
) || rc=$?
check "低危 系统关键路径判定" 0 "$rc"

# 菜单立即退出
if printf '0\n' | bash scripts/tvm-manager.sh >/dev/null; then echo "ok - 菜单退出"; else echo "FAIL - 菜单退出"; fail=1; fi

# --- 第六轮低危：help/version 多余参数、菜单动作退出码、配置为目录 ---
rc=0; help_error=$(bash scripts/tvm-manager.sh help extra 2>&1) || rc=$?
if [[ $help_error != *"[错误] help 不接受参数"* ]]; then
  echo "FAIL - help 错误提示: $help_error"; fail=1
fi
check "低危 help 多余参数报错" 64 "$rc"
rc=0; bash scripts/tvm-manager.sh version extra >/dev/null 2>&1 || rc=$?
check "低危 version 多余参数报错" 64 "$rc"
rc=0; printf 'x\n0\n' | bash scripts/tvm-manager.sh >/dev/null 2>&1 || rc=$?
check "低危 菜单无效选择退出码" 64 "$rc"
rc=0; TSM_CONF="$TSM_STATE" bash scripts/tvm-manager.sh status >/dev/null 2>&1 || rc=$?
check "低危 配置为目录报错" 1 "$rc"
out_confdir=$(TSM_CONF="$TSM_STATE" bash scripts/tvm-manager.sh status 2>&1 || true)
case $out_confdir in *"不是普通文件"*) check "低危 配置为目录明说" 1 1 ;; *) check "低危 配置为目录明说" 1 0 ;; esac



# --- 第十四轮 11：数据目录增长不砖无关命令，plan/check 才扫内容 ---
# 数据目录须在状态目录之外（状态目录子树词法层即拒绝）
grown14=$test_root/webdav-grown
mkdir -p "$grown14/a/b/c/d/e/f/g"
: >"$grown14/backup.zip"
printf 'TSM_WEBDAV_DIR=%s\n' "$grown14" >"$TSM_CONF"
for sub in status audit tunnel vhm; do
  rc=0; out14=$(bash scripts/tvm-manager.sh "$sub" 2>&1) || rc=$?
  if ((rc <= 2)); then echo "ok - 第十四轮11 $sub 不被数据目录增长砖 (rc=$rc)"; else echo "FAIL - 第十四轮11 $sub rc=$rc"; fail=1; fi
  case $out14 in *"TSM_WEBDAV_DIR"*"无效"*) echo "FAIL - 第十四轮11 $sub 误报配置无效"; fail=1 ;; *) echo "ok - 第十四轮11 $sub 不误报配置无效" ;; esac
done
rc=0; out14=$(bash scripts/tvm-manager.sh confirm 2>&1) || rc=$?
check "第十四轮11 confirm 不被数据目录增长砖 rc" 1 "$rc"
case $out14 in *"没有待确认的锁网"*) echo "ok - 第十四轮11 confirm 正常判定无待确认" ;; *) echo "FAIL - 第十四轮11 confirm: $out14"; fail=1 ;; esac
rc=0; out14=$(bash scripts/tvm-manager.sh webdav check 2>&1) || rc=$?
check "第十四轮11 webdav check 内容拒绝 rc" 1 "$rc"
case $out14 in *"内容扫描未通过"*) echo "ok - 第十四轮11 webdav check 明说内容扫描" ;; *) echo "FAIL - 第十四轮11 webdav check: $out14"; fail=1 ;; esac
rc=0; out14=$(bash scripts/tvm-manager.sh webdav plan 2>&1) || rc=$?
check "第十四轮11 webdav plan 内容拒绝 rc" 1 "$rc"
case $out14 in *"拒绝生成计划"*"内容扫描"*) echo "ok - 第十四轮11 webdav plan 明说内容扫描" ;; *) echo "FAIL - 第十四轮11 webdav plan: $out14"; fail=1 ;; esac
clean14=$test_root/webdav-clean
mkdir -p "$clean14/docs"
printf 'TSM_WEBDAV_DIR=%s/\n' "$clean14" >"$TSM_CONF"
rc=0; out14=$(bash scripts/tvm-manager.sh webdav check 2>&1) || rc=$?
check "第十四轮11/低危 干净目录尾斜杠 check 通过 rc" 0 "$rc"
rc=0; bash scripts/tvm-manager.sh webdav check extra >/dev/null 2>&1 || rc=$?
check "第十四轮11 webdav check 多余参数报错" 64 "$rc"
rm -f "$TSM_CONF"

exit $fail
