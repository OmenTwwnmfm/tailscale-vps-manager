#!/usr/bin/env bash
# 第二十五轮回归：transient 序列化形态、specifier 语义、
# repair/uninstall、poison 肇事、br 收窄、tailnet 归属、
# dry-run 预检退出码、版本单一数据源。
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d /tmp/tvm-round25.XXXXXXXX)
trap 'rm -rf -- "$TSM_STATE"' EXIT
export TSM_STATE
export TSM_CONF=$TSM_STATE/none.conf
export TSM_GUARD_STATE=$TSM_STATE/guard.state
export TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot
export TSM_LOG=$TSM_STATE/manager.log
export TSM_LOCK=$TSM_STATE/manager.lock
export TSM_DOCKER_BRIDGES="br-0123456789ab br-evil br-0123"
# shellcheck source=../scripts/tvm-common.sh
source scripts/tvm-common.sh
tsm_test_mode || exit 1
for m in status audit firewall guard vhm-link tunnel webdav update; do
  tsm_load_lib "$m"
done

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
check_contains() {
  if [[ $3 == *"$2"* ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 未包含[$2]"; fail=1; fi
}
check_not_contains() {
  if [[ $3 != *"$2"* ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 不应包含[$2]"; fail=1; fi
}

# --- 版本单一数据源 ---
check "版本读 VERSION 文件" "$(cat VERSION)" "$TSM_VERSION"
# 格式断言防两边同错（第二十六轮低危假绿修复）
if [[ $TSM_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "ok - 版本格式合法"
else
  echo "FAIL - 版本格式合法: $TSM_VERSION"; fail=1
fi

# --- br 网桥收窄 ---
check "网桥枚举只认 hex12" "br-0123456789ab" "$(tsm_docker_bridges)"
plan_ipt=$(tsm_fw_plan iptables)
check_contains "计划含枚举网桥 RETURN" \
  "-i br-0123456789ab -j RETURN" "$plan_ipt"
check_not_contains "计划无 br-+ 通配" "br-+" "$plan_ipt"
plan_nft=$(tsm_fw_plan nftables)
check_contains "nft 计划含枚举网桥" \
  'iifname "br-0123456789ab" return' "$plan_nft"
check_not_contains "nft 计划无 br-* 通配" 'br-*' "$plan_nft"
rc=0; _tsm_ipt_fwd_rule_ok "-i br-0123456789ab -j RETURN" || rc=$?
check "审计认 hex12 网桥 RETURN" 0 "$rc"
rc=0; _tsm_ipt_fwd_rule_ok "-i br-+ -j RETURN" || rc=$?
check "审计拒 br-+ 通配 RETURN" 1 "$rc"
rc=0; _tsm_ipt_fwd_rule_ok "-i br-evil -j RETURN" || rc=$?
check "审计拒 br-evil RETURN" 1 "$rc"
rc=0; _tsm_nft_forward_rule_ok 'iifname "br-0123456789ab" return' || rc=$?
check "nft 审计认 hex12 网桥" 0 "$rc"
rc=0; _tsm_nft_forward_rule_ok 'iifname "br-*" return' || rc=$?
check "nft 审计拒 br-* 通配" 1 "$rc"

# --- specifier 语义 ---
check "%u 未知=root" "root" \
  "$(_tsm_guard_specifier_expand '%u' foo.service x)"
check "%g 未知=root" "root" \
  "$(_tsm_guard_specifier_expand '%g' foo.service x)"
check "%h 未知=/root" "/root" \
  "$(_tsm_guard_specifier_expand '%h' foo.service x)"
check "%H 中性带上下文" "axb" \
  "$(_tsm_guard_specifier_expand 'a%Hb' foo.service x)"
check "%s 中性带上下文" "axb" \
  "$(_tsm_guard_specifier_expand 'a%sb' foo.service x)"
check_contains "%q 保留候选" "_guard-bootcheck" \
  "$(_tsm_guard_specifier_expand '%q' foo.service x)"
printf '[Service]\nExecStart=/usr/bin/foo %%u %%H %%s %%h\n' \
  >"$TSM_STATE/r25-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r25-spec.service" \
  service || rc=$?
check "普通 unit %u/%H/%s/%h 不误报" 1 "$rc"

# --- transient 序列化形态 ---
r25_transient=$TSM_STATE/r25/run/systemd/transient
mkdir -p "$r25_transient"
r25_window=tsm-guard-rollback-window-1234567890-4242
# systemd 源码/公开样本形态：空重置行 + @argv0 + 逐 arg 引号。
# 真机原文待抓（见报告未验清单），此处按序列化语义构造。
# 赋值清单硬编码期望值（第二十六轮低危：此前由被测
# 函数自产 fixture，赋值集写错 fixture 跟着错照样绿）
r25_args=""
for kv in \
  "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  "HOME=/root" \
  "TSM_STATE=$TSM_STATE" \
  "TSM_CONF=$TSM_CONF" \
  "TSM_LOG=$TSM_LOG" \
  "TSM_LOCK=$TSM_LOCK" \
  "TSM_GUARD_STATE=$TSM_GUARD_STATE" \
  "TSM_FW_SNAPSHOT=$TSM_FW_SNAPSHOT" \
  "TSM_TRUST_FILE=$TSM_TRUST_FILE" \
  "TSM_TEST_MODE=1"; do
  r25_args+=" \"$kv\""
done
printf '[Unit]\nDescription=transient\n[Service]\nExecStart=\nExecStart=@/usr/bin/env "/usr/bin/env" "-i"%s "bash" "%s/scripts/tvm-manager.sh" "_guard-bootcheck"\nSlice=system.slice\nWorkingDirectory=/root\n' \
  "$r25_args" "$PWD" >"$r25_transient/$r25_window.service"
rc=0; _tsm_guard_own_transient_window "$r25_transient" \
  "$r25_window.service" || rc=$?
check "序列化形态 transient 豁免" 0 "$rc"
# 篡改赋值值仍不豁免（值钉死不放宽）
sed 's|HOME=/root|HOME=/tmp/evil|' \
  "$r25_transient/$r25_window.service" >"$r25_transient/tamper.service"
cp "$r25_transient/tamper.service" "$r25_transient/$r25_window.service"
rc=0; _tsm_guard_own_transient_window "$r25_transient" \
  "$r25_window.service" || rc=$?
check "序列化形态篡改 HOME 不豁免" 1 "$rc"
# 只有空重置行不豁免
printf '[Service]\nExecStart=\n' >"$r25_transient/$r25_window.service"
rc=0; _tsm_guard_own_transient_window "$r25_transient" \
  "$r25_window.service" || rc=$?
check "仅空 ExecStart 不豁免" 1 "$rc"
# 白名单外 Slice 值不豁免
printf '[Unit]\nDescription=transient\n[Service]\nExecStart=\nExecStart=@/usr/bin/env "/usr/bin/env" "-i"%s "bash" "%s/scripts/tvm-manager.sh" "_guard-bootcheck"\nSlice=evil.slice\n' \
  "$r25_args" "$PWD" >"$r25_transient/$r25_window.service"
rc=0; _tsm_guard_own_transient_window "$r25_transient" \
  "$r25_window.service" || rc=$?
check "自定义 Slice 不豁免" 1 "$rc"
rm -rf "$TSM_STATE/r25"

# --- poison 肇事定位 ---
mkdir -p "$TSM_STATE/poison"
printf '[Service]\nNice=19\n' >"$TSM_STATE/poison/global.conf"
_TSM_GUARD_POISON_REASON=""
rc=0; _tsm_guard_dropin_dangerous "$TSM_STATE/poison/global.conf" \
  type || rc=$?
check "Nice=19 判 poison" 0 "$rc"
check_contains "poison 肇事含文件与键" "global.conf" \
  "$_TSM_GUARD_POISON_REASON"
check_contains "poison 肇事含键值" "Nice=19" \
  "$_TSM_GUARD_POISON_REASON"
printf '[Service]\nNice=-5\nCPUWeight=200\nStandardOutput=journal\n' \
  >"$TSM_STATE/poison/global.conf"
rc=0; _tsm_guard_dropin_dangerous "$TSM_STATE/poison/global.conf" \
  type || rc=$?
check "无害全局键不判 poison" 1 "$rc"
printf '[Unit]\nRefuseManualStart=yes\n[Manager]\nDefaultStandardOutput=null\n' \
  >"$TSM_STATE/poison/global.conf"
rc=0; _tsm_guard_dropin_dangerous "$TSM_STATE/poison/global.conf" \
  type || rc=$?
check "RefuseManualStart/DefaultStandardOutput=null 放宽" 1 "$rc"

# --- tailnet 归属校验 ---
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
printf 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
printf 'tcp LISTEN 0 4096 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=100,fd=4))\n'
printf 'tcp LISTEN 0 4096 100.64.1.5:8080 0.0.0.0:* users:(("evil",pid=101,fd=4))\n'
EOF
chmod +x "$TSM_STATE/bin/ss"
export TSM_TAILSCALE0_ADDRS="100.101.102.103"
collected=$(PATH="$TSM_STATE/bin:$PATH" tsm_audit_collect 2>/dev/null)
check_contains "归属 tailnet 监听保留 tailnet" \
  "100.101.102.103	22	tailnet" "$collected"
check_contains "非归属 100.64 监听降 public" \
  "100.64.1.5	8080	public" "$collected"
unset TSM_TAILSCALE0_ADDRS

# --- dry-run 预检退出码 ---
export TSM_FW_BACKEND=iptables
_tsm_lock_preflight_extra() { return 0; }
# 显式构造管理通道前置失败；测试机可能已登录 Tailscale 且
# SSH 绑定合规，不能把宿主缺失 Tailscale 当成此样本的前提。
rc=0; out_text=$(
  _tsm_lock_status_gate() { printf 'none'; }
  _tsm_lock_other_backend_gate() { return 0; }
  _tsm_guard_exec_precheck() { return 0; }
  tsm_tailscale_lock_preconditions() { return 1; }
  tsm_lock --dry-run 2>&1
) || rc=$?
check "dry-run 前置未过退出码 1" 1 "$rc"
check_contains "dry-run 明说预检未过" "预检未过" "$out_text"
check_not_contains "dry-run 前置失败不报全部通过" "预检全部通过" "$out_text"
# 全 mock 通过时退出码 0
(
  _tsm_lock_status_gate() { printf 'none'; }
  _tsm_lock_other_backend_gate() { return 0; }
  _tsm_lock_preflight_extra() { return 0; }
  _tsm_guard_exec_precheck() { return 0; }
  tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
  rc=0; out_text=$(tsm_lock --dry-run 2>&1) || rc=$?
  [[ $rc == 0 && $out_text == *"预检全部通过"* ]] || exit 1
) && echo "ok - dry-run 预检全过退出码 0" || {
  echo "FAIL - dry-run 预检全过退出码 0"; fail=1; }

# --- repair：confirmed + boot unit 缺失补装 ---
# repair 证据门夹具（第二十七轮中危 2）：合法快照+基线
cat >"$TSM_FW_SNAPSHOT" <<'SNAP'
# tsm firewall snapshot v4 backend=iptables time=2026-01-01T00:00:00+00:00
# state=pre-lock
# backend=iptables
# input_policy_v4=ACCEPT
# docker_user_existed_v4=0
# docker_user_jump_existed_v4=0
# input_lock_jump_positions_v4=
# forward_docker_user_jump_positions_v4=
# docker_user_fwd_jump_positions_v4=
# input_policy_v6=absent
# docker_user_existed_v6=0
# docker_user_jump_existed_v6=0
# input_lock_jump_positions_v6=
# forward_docker_user_jump_positions_v6=
# docker_user_fwd_jump_positions_v6=
# --- iptables -w 5 -S ---
-P INPUT ACCEPT
# --- iptables -w 5 -t nat -S ---
# --- iptables-save ---
# tsm-snapshot-complete=1
SNAP
: >"$TSM_GUARD_STATE.baseline"
chmod 600 "$TSM_FW_SNAPSHOT" "$TSM_GUARD_STATE.baseline"

# 另一后端残留判定 seam（矩阵在 test-round26 覆盖）
tsm_fw_residual_present() { return 1; }
tsm_guard_write_state iptables 0 0 confirmed ""
rm -rf "$TSM_STATE/systemd"
tsm_guard_lock_intact() { return 0; }
rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
check "repair confirmed 补装成功" 0 "$rc"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "repair 后 boot unit 就位" 0 "$rc"
# pending repair 不代替 confirm
sleep 30 &
r25_timer_pid=$!
tsm_guard_write_state iptables $(( $(date +%s) + 600 )) "$r25_timer_pid" pending test "$(date +%s)"
rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
kill "$r25_timer_pid" 2>/dev/null || true
check "repair pending 成功" 0 "$rc"
check_contains "repair pending 明说不代替确认" "不代替确认" "$out_text"
check "repair 后仍 pending" "pending" "$(tsm_guard_status)"
# 未锁定 repair 拒绝
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; tsm_repair >/dev/null 2>&1 || rc=$?
check "repair 未锁定拒绝" 1 "$rc"

# --- uninstall：锁定中拒绝、解锁后清单清理 ---
source tests/uninstall-fixture.sh
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0; out_text=$(tsm_uninstall --yes 2>&1) || rc=$?
check "uninstall 锁定中拒绝" 1 "$rc"
check_contains "uninstall 拒绝指引先 unlock" "先运行 tvm unlock" "$out_text"
tsm_guard_write_state iptables 0 0 unlocked ""
printf 'snapshot\n' >"$TSM_FW_SNAPSHOT"
# 残留判定 seam（H1 矩阵在 test-round26 覆盖）
tsm_fw_residual_present() { return 1; }
printf "#!/usr/bin/env bash\nexec bash '%s/scripts/tvm-manager.sh' \"\$@\"\n" \
  "$PWD" >"$TSM_STATE/tvm-bin"
export TSM_BIN_LINK=$TSM_STATE/tvm-bin
rc=0; out_text=$(tsm_uninstall --yes 2>&1) || rc=$?
check "uninstall 解锁后成功" 0 "$rc"
check_contains "uninstall 清单明说不删程序目录" "不会删除" "$out_text"
check "uninstall 删状态文件" "absent" \
  "$([[ -e $TSM_GUARD_STATE ]] && echo present || echo absent)"
check "uninstall 删快照" "absent" \
  "$([[ -e $TSM_FW_SNAPSHOT ]] && echo present || echo absent)"
check "uninstall 删指向本仓库的入口" "absent" \
  "$([[ -e $TSM_STATE/tvm-bin ]] && echo present || echo absent)"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "uninstall 后 boot unit 不就位" 1 "$rc"
check_contains "uninstall systemctl 仅走夹具" \
  "stop tsm-guard-rollback-window*.timer tsm-guard-rollback-window*.service tsm-guard-rollback.timer" \
  "$(cat "$TSM_STATE/uninstall-systemctl.log")"
check "uninstall 无意外 systemctl 调用" absent \
  "$([[ -e $TSM_STATE/uninstall-systemctl-unexpected.log ]] && echo present || echo absent)"

exit $fail
