#!/usr/bin/env bash
# 第二十六轮回归：H1 uninstall 残留门、H2 dry-run 只读、
# transient @/空 ExecStart、poison 归属、repair 状态
# 矩阵、网桥集比对、dry-run 同口径预检、tailnet
# fallback 状态门、specifier 已知 User 语义。
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d /tmp/tvm-round26.XXXXXXXX)
trap 'rm -rf -- "$TSM_STATE"' EXIT
export TSM_STATE
export TSM_CONF=$TSM_STATE/none.conf
export TSM_GUARD_STATE=$TSM_STATE/guard.state
export TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot
export TSM_LOG=$TSM_STATE/manager.log
export TSM_LOCK=$TSM_STATE/manager.lock
export TSM_DOCKER_BRIDGES="br-0123456789ab"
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

# --- transient @ 与空 ExecStart 顺序（中危 1）---
r26_transient=$TSM_STATE/r26/run/systemd/transient
mkdir -p "$r26_transient"
r26_window=tsm-guard-rollback-window-1234567890-4242
r26_args=""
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
  r26_args+=" \"$kv\""
done
r26_exact="ExecStart=@/usr/bin/env \"/usr/bin/env\" \"-i\"$r26_args \"bash\" \"$PWD/scripts/tvm-manager.sh\" \"_guard-bootcheck\""
printf '[Service]\nExecStart=\n%s\n' "$r26_exact" \
  >"$r26_transient/$r26_window.service"
rc=0; _tsm_guard_own_transient_window "$r26_transient" \
  "$r26_window.service" || rc=$?
check "空行在前+精确行豁免" 0 "$rc"
# @ 无重复 argv0：-i 被吞作 argv0，env 不清空环境
printf '[Service]\nExecStart=@/usr/bin/env "-i"%s "bash" "%s/scripts/tvm-manager.sh" "_guard-bootcheck"\n' \
  "$r26_args" "$PWD" >"$r26_transient/$r26_window.service"
rc=0; _tsm_guard_own_transient_window "$r26_transient" \
  "$r26_window.service" || rc=$?
check "@ 无重复 argv0 不豁免" 1 "$rc"
# @ 重复 argv0 不逐字相等
printf '[Service]\nExecStart=@/usr/bin/env "/bin/env" "-i"%s "bash" "%s/scripts/tvm-manager.sh" "_guard-bootcheck"\n' \
  "$r26_args" "$PWD" >"$r26_transient/$r26_window.service"
rc=0; _tsm_guard_own_transient_window "$r26_transient" \
  "$r26_window.service" || rc=$?
check "@ argv0 不相等不豁免" 1 "$rc"
# 精确行之后空 ExecStart= 清空命令列表
printf '[Service]\n%s\nExecStart=\n' "$r26_exact" \
  >"$r26_transient/$r26_window.service"
rc=0; _tsm_guard_own_transient_window "$r26_transient" \
  "$r26_window.service" || rc=$?
check "精确行后空 ExecStart 不豁免" 1 "$rc"
rm -rf "$TSM_STATE/r26"

# --- poison 肇事归属（中危 2）---
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nNice=19\n' \
  >"$TSM_STATE/systemd/service.d/10-bad.conf"
printf '[Service]\nCPUWeight=200\n' \
  >"$TSM_STATE/systemd/service.d/20-good.conf"
rc=0; _tsm_guard_dropin_scope_dangerous type service.d \
  "$TSM_STATE/systemd" || rc=$?
check "scope 合并判 poison" 0 "$rc"
check_contains "肇事定位指 10-bad" "10-bad.conf" \
  "$_TSM_GUARD_POISON_REASON"
check_not_contains "肇事定位不指 20-good" "20-good.conf" \
  "$_TSM_GUARD_POISON_REASON"
# 标量后值覆盖洗白：20 把 Nice 改回安全值
printf '[Service]\nNice=-5\n' \
  >"$TSM_STATE/systemd/service.d/20-good.conf"
rc=0; _tsm_guard_dropin_scope_dangerous type service.d \
  "$TSM_STATE/systemd" || rc=$?
check "标量覆盖洗白后安全" 1 "$rc"
check "洗白后旧肇事定位清除" "" "$_TSM_GUARD_POISON_REASON"
# 覆盖为另一危险值：肇事归覆盖文件
printf '[Service]\nNice=18\n' \
  >"$TSM_STATE/systemd/service.d/20-good.conf"
rc=0; _tsm_guard_dropin_scope_dangerous type service.d \
  "$TSM_STATE/systemd" || rc=$?
check "覆盖危险值判 poison" 0 "$rc"
check_contains "肇事归覆盖文件 20-good" "20-good.conf" \
  "$_TSM_GUARD_POISON_REASON"
# 跨扫描残留：修掉毒文件后安全扫描不挂旧定位
printf '[Service]\nNice=-5\n' \
  >"$TSM_STATE/systemd/service.d/10-bad.conf"
printf '[Service]\nCPUWeight=200\n' \
  >"$TSM_STATE/systemd/service.d/20-good.conf"
rc=0; _tsm_guard_dropin_scope_dangerous type service.d \
  "$TSM_STATE/systemd" || rc=$?
check "毒文件修复后安全" 1 "$rc"
check "跨扫描旧肇事不残留" "" "$_TSM_GUARD_POISON_REASON"
# scope 格式异常带定位
printf 'not-a-key-line\n' \
  >"$TSM_STATE/systemd/service.d/10-bad.conf"
rc=0; _tsm_guard_dropin_scope_dangerous type service.d \
  "$TSM_STATE/systemd" || rc=$?
check "scope 格式异常判 poison" 0 "$rc"
check_contains "scope 格式异常定位含文件" "10-bad.conf" \
  "$_TSM_GUARD_POISON_REASON"
rm -rf "$TSM_STATE/systemd"

# --- specifier 已知 User 语义（低危）---
# 依赖键在 User= 之前：延后展开仍命中
printf '[Unit]\nWants=%%u.service\n[Service]\nUser=tsm-guard-rollback\nExecStart=/usr/bin/true\n' \
  >"$TSM_STATE/r26-dep.service"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$TSM_STATE/r26-dep.service" service || rc=$?
check "第二十八轮 Wants %%u恒root不误报" 1 "$rc"
printf '[Service]\nUser=tsm-guard-rollback\nExecStart=/usr/bin/true\n[Unit]\nWants=%%u.service\n' \
  >"$TSM_STATE/r26-dep.service"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$TSM_STATE/r26-dep.service" service || rc=$?
check "第二十八轮 Wants %%u后于User仍root" 1 "$rc"
# User=0 归一 root：%u 不误报
printf '[Unit]\nWants=%%u.service\n[Service]\nUser=0\nExecStart=/usr/bin/true\n' \
  >"$TSM_STATE/r26-dep.service"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$TSM_STATE/r26-dep.service" service || rc=$?
check "User=0 归一 root 不误报" 1 "$rc"
# %g 已知 User 未知 Group：候选含用户名
_TSM_GUARD_CTX_USER=_guard-bootcheck
_TSM_GUARD_CTX_GROUP=""
check "%g 恒root与User无关" "root" \
  "$(_tsm_guard_specifier_expand '%g' foo.service x)"
_TSM_GUARD_CTX_USER=root
check "%h root 特例" "/root" \
  "$(_tsm_guard_specifier_expand '%h' foo.service x)"
_TSM_GUARD_CTX_USER=alice
check "%h 恒/root与User无关" "/root" \
  "$(_tsm_guard_specifier_expand '%h' foo.service x)"
_TSM_GUARD_CTX_USER=""
_TSM_GUARD_CTX_GROUP=""

# --- tailnet fallback 状态门（中危 7）---
# ip 取不到 tailscale0 时回退 facts；Stopped/离线不判
(
  tsm_have() { [[ $1 != ip ]]; }
  tsm_tailscale_facts() {
    printf 'backend_state\tStopped\nonline\t0\ntailnet_ips\t100.101.102.103\n'
  }
  addrs_out=$(tsm_tailscale0_addrs)
  [[ -z $addrs_out ]] || exit 1
) && echo "ok - fallback Stopped 不判 tailnet" || {
  echo "FAIL - fallback Stopped 不判 tailnet"; fail=1; }
(
  tsm_have() { [[ $1 != ip ]]; }
  tsm_tailscale_facts() {
    printf 'backend_state\tRunning\nonline\t0\ntailnet_ips\t100.101.102.103\n'
  }
  addrs_out=$(tsm_tailscale0_addrs)
  [[ -z $addrs_out ]] || exit 1
) && echo "ok - fallback Running 离线不判 tailnet" || {
  echo "FAIL - fallback Running 离线不判 tailnet"; fail=1; }
(
  tsm_have() { [[ $1 != ip ]]; }
  tsm_tailscale_facts() {
    printf 'backend_state\tNeedsLogin\nonline\t1\ntailnet_ips\t100.101.102.103\n'
  }
  addrs_out=$(tsm_tailscale0_addrs)
  [[ -z $addrs_out ]] || exit 1
) && echo "ok - fallback NeedsLogin 不判 tailnet" || {
  echo "FAIL - fallback NeedsLogin 不判 tailnet"; fail=1; }
(
  tsm_have() { [[ $1 != ip ]]; }
  tsm_tailscale_facts() {
    printf 'backend_state\tRunning\nonline\t1\ntailnet_ips\t100.101.102.103\n'
  }
  addrs_out=$(tsm_tailscale0_addrs)
  [[ $addrs_out == 100.101.102.103 ]] || exit 1
) && echo "ok - fallback Running 在线判 tailnet" || {
  echo "FAIL - fallback Running 在线判 tailnet"; fail=1; }

# --- 网桥集精确比对（中危 4）---
locked='-P INPUT DROP
-P FORWARD DROP
-N TSM-LOCK
-N TSM-FWD
-N DOCKER-USER
-A INPUT -j TSM-LOCK
-A FORWARD -j DOCKER-USER
-A TSM-LOCK -i lo -j ACCEPT
-A TSM-LOCK -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-LOCK -i tailscale0 -j ACCEPT
-A TSM-LOCK -p udp --sport 67 --dport 68 -j ACCEPT
-A TSM-LOCK -j DROP
-A DOCKER-USER -j TSM-FWD
-A TSM-FWD -i lo -j ACCEPT
-A TSM-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-FWD -i tailscale0 -j ACCEPT
-A TSM-FWD -i docker0 -j RETURN
-A TSM-FWD -i br-0123456789ab -j RETURN
-A TSM-FWD -j DROP'
rc=0; printf '%s\n' "$locked" | \
  tsm_audit_fw_rules_check "br-0123456789ab" >/dev/null || rc=$?
check "网桥集相等完整" 0 "$rc"
rc=0; out_text=$(printf '%s\n' "$locked" | \
  tsm_audit_fw_rules_check "br-0123456789ab br-abcdef012345") || rc=$?
check "锁后新网桥未纳入判不完整" 2 "$rc"
check_contains "新网桥指引 repair" "repair" "$out_text"
rc=0; out_text=$(printf '%s\n' "$locked" | \
  tsm_audit_fw_rules_check "") || rc=$?
check "消失网桥 RETURN 残留判不完整" 2 "$rc"
check_contains "残留网桥明说复用绕过" "复用" "$out_text"
dup_bridge=$(printf '%s\n' "$locked" | \
  sed 's/-A TSM-FWD -j DROP/-A TSM-FWD -i br-0123456789ab -j RETURN\n-A TSM-FWD -j DROP/')
rc=0; printf '%s\n' "$dup_bridge" | \
  tsm_audit_fw_rules_check "br-0123456789ab" >/dev/null || rc=$?
check "重复网桥 RETURN 判不完整" 2 "$rc"
# nft 同口径
nft_locked='table inet tsm {
\tchain input {
\t\ttype filter hook input priority -10; policy drop;
\t\tiifname "lo" accept
\t\tct state established,related accept
\t\tiifname "tailscale0" accept
\t\tudp sport 67 udp dport 68 accept
\t\tudp sport 547 udp dport 546 accept
\t\tmeta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
\t\tip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
\t}
\tchain forward {
\t\ttype filter hook forward priority -10; policy accept;
\t\tiifname "lo" return
\t\tct state established,related return
\t\tiifname "tailscale0" accept
\t\tiifname "docker0" return
\t\tiifname "br-0123456789ab" return
\t\tdrop
\t}
}'
rc=0; printf '%b\n' "$nft_locked" | \
  tsm_audit_nft_rules_check "br-0123456789ab" >/dev/null || rc=$?
check "nft 网桥集相等完整" 0 "$rc"
rc=0; printf '%b\n' "$nft_locked" | \
  tsm_audit_nft_rules_check "" >/dev/null || rc=$?
check "nft 消失网桥残留判不完整" 2 "$rc"
rc=0; printf '%b\n' "$nft_locked" | \
  tsm_audit_nft_rules_check "br-abcdef012345" >/dev/null || rc=$?
check "nft 新网桥未纳入判不完整" 2 "$rc"

# --- H2 dry-run 只读：pending 过期不触发回滚 ---
export TSM_FW_BACKEND=iptables
tsm_guard_write_state iptables 1 0 pending systemd
printf 'snapshot\n' >"$TSM_FW_SNAPSHOT"
state_before=$(cat "$TSM_GUARD_STATE")
(
  tsm_guard_bootcheck() { touch "$TSM_STATE/bootcheck-called"; }
  _tsm_lock_other_backend_gate() { return 0; }
  _tsm_lock_preflight_extra() { return 0; }
  _tsm_guard_exec_precheck() { return 0; }
  tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
  rc=0; out_text=$(tsm_lock --dry-run 2>&1) || rc=$?
  [[ $rc == 1 ]] || exit 1
  [[ $out_text == *"只读预检未做任何变更"* ]] || exit 1
  [[ ! -e $TSM_STATE/bootcheck-called ]] || exit 1
) && echo "ok - dry-run 过期 pending 不触发回滚" || {
  echo "FAIL - dry-run 过期 pending 不触发回滚"; fail=1; }
check "dry-run 后状态文件不变" "$state_before" \
  "$(cat "$TSM_GUARD_STATE")"
check "dry-run 后快照不变" "snapshot" \
  "$(cat "$TSM_FW_SNAPSHOT")"

# --- dry-run 预检同口径（中危 5）---
tsm_guard_write_state iptables 0 0 unlocked ""
# 本后端残留
(
  tsm_fw_residual_present() { return 0; }
  _tsm_fw_snapshot_generate() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_boot_dropins_present() { return 1; }
  _tsm_guard_boot_shadow_present() { return 1; }
  rc=0; _tsm_lock_preflight_extra iptables >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
) && echo "ok - 预检本后端残留失败" || {
  echo "FAIL - 预检本后端残留失败"; fail=1; }
# IPv6 无 ip6tables
(
  tsm_ipv6_enabled() { return 0; }
  tsm_have() { [[ $1 != ip6tables ]]; }
  tsm_fw_residual_present() { return 1; }
  _tsm_fw_snapshot_generate() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_boot_dropins_present() { return 1; }
  _tsm_guard_boot_shadow_present() { return 1; }
  rc=0; out_text=$(_tsm_lock_preflight_extra iptables 2>&1) || rc=$?
  [[ $rc == 1 && $out_text == *"ip6tables"* ]] || exit 1
) && echo "ok - 预检 IPv6 无 ip6tables 失败" || {
  echo "FAIL - 预检 IPv6 无 ip6tables 失败"; fail=1; }
# 后端工具缺失
(
  tsm_have() { return 1; }
  rc=0; _tsm_lock_preflight_extra iptables >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
) && echo "ok - 预检后端工具缺失失败" || {
  echo "FAIL - 预检后端工具缺失失败"; fail=1; }
# 基线符号链接
ln -s /tmp "$TSM_GUARD_STATE.baseline"
(
  tsm_fw_residual_present() { return 1; }
  _tsm_fw_snapshot_generate() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_boot_dropins_present() { return 1; }
  _tsm_guard_boot_shadow_present() { return 1; }
  rc=0; _tsm_lock_preflight_extra iptables >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
) && echo "ok - 预检基线符号链接失败" || {
  echo "FAIL - 预检基线符号链接失败"; fail=1; }
rm -f "$TSM_GUARD_STATE.baseline"
# 锁忙
exec 9>"$TSM_LOCK"
flock -n 9
(
  tsm_fw_residual_present() { return 1; }
  _tsm_fw_snapshot_generate() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_boot_dropins_present() { return 1; }
  _tsm_guard_boot_shadow_present() { return 1; }
  rc=0; out_text=$(_tsm_lock_preflight_extra iptables 2>&1) || rc=$?
  [[ $rc == 1 && $out_text == *"持锁"* ]] || exit 1
) && echo "ok - 预检锁忙失败" || {
  echo "FAIL - 预检锁忙失败"; fail=1; }
flock -u 9
exec 9>&-
# poison 降级 rc=2，dry-run 不报全部通过
(
  tsm_fw_residual_present() { return 1; }
  _tsm_fw_snapshot_generate() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_boot_dropins_present() { return 0; }
  _tsm_guard_boot_shadow_present() { return 1; }
  rc=0; _tsm_lock_preflight_extra iptables >/dev/null 2>&1 || rc=$?
  [[ $rc == 2 ]] || exit 1
) && echo "ok - 预检 poison 降级 rc2" || {
  echo "FAIL - 预检 poison 降级 rc2"; fail=1; }
(
  _tsm_lock_status_gate() { printf 'none'; }
  _tsm_lock_other_backend_gate() { return 0; }
  _tsm_lock_preflight_extra() { return 2; }
  _tsm_guard_exec_precheck() { return 0; }
  tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
  rc=0; out_text=$(tsm_lock --dry-run 2>&1) || rc=$?
  [[ $rc == 1 ]] || exit 1
  [[ $out_text != *"预检全部通过"* ]] || exit 1
) && echo "ok - dry-run 降级不报全部通过" || {
  echo "FAIL - dry-run 降级不报全部通过"; fail=1; }

# --- repair 状态矩阵（中危 3）---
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

tsm_fw_residual_present() { return 1; }
for st in rollback-failed pendingX confirmedX bogus none unlocked rolled-back; do
  tsm_guard_write_state iptables 0 0 "$st" ""
  rc=0; tsm_repair >/dev/null 2>&1 || rc=$?
  check "repair 状态 $st 拒绝" 1 "$rc"
done
# pending 过期不假成功
tsm_guard_write_state iptables 1 0 pending test
rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
check "repair pending 过期拒绝" 1 "$rc"
check_contains "repair 过期指引 unlock" "unlock" "$out_text"
# pending timer 死 + 规则漂移：走 pending_reapply
# （第三十四轮：legacy pending 拒绝重应用，本夹具
# 改证据完好形态——快照代次+三证据齐全。）
sed -i 's/^# backend=iptables$/# backend=iptables\n# generation=gen-26-p/' \
  "$TSM_FW_SNAPSHOT"
tsm_guard_write_state iptables $(( $(date +%s) + 600 )) 999999 pending test "$(date +%s)" 0 0 gen-26-p \
  "$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")" \
  "$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")"
(
  tsm_guard_lock_intact() { return 1; }
  _tsm_guard_timer_alive() { return 1; }
  _tsm_guard_pending_reapply() {
    touch "$TSM_STATE/reapply-called"; return 0; }
  # repair 后复检 timer 存活
  _tsm_guard_timer_alive() {
    [[ -e $TSM_STATE/reapply-called ]]; }
  tsm_systemd_available() { return 0; }
  rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
  [[ $rc == 0 && -e $TSM_STATE/reapply-called ]] || exit 1
  [[ $out_text == *"不代替确认"* ]] || exit 1
) && echo "ok - repair pending 漂移重应用" || {
  echo "FAIL - repair pending 漂移重应用"; fail=1; }
rm -f "$TSM_STATE/reapply-called"
# pending systemd timer 但 systemd 不可用
tsm_guard_write_state iptables $(( $(date +%s) + 600 )) 0 pending systemd
(
  tsm_systemd_available() { return 1; }
  rc=0; tsm_repair >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
) && echo "ok - repair pending systemd 不可用拒绝" || {
  echo "FAIL - repair pending systemd 不可用拒绝"; fail=1; }
# confirmed：补装失败不放弃重应用（顺序对齐 bootcheck）
tsm_guard_write_state iptables 0 0 confirmed ""
(
  tsm_guard_lock_intact() { return 1; }
  tsm_guard_reapply_lock() {
    touch "$TSM_STATE/reapply-called"; return 0; }
  _tsm_guard_ensure_boot_units() { return 1; }
  tsm_systemd_available() { return 0; }
  rc=0; tsm_repair >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 && -e $TSM_STATE/reapply-called ]] || exit 1
) && echo "ok - repair confirmed 补装失败仍重应用" || {
  echo "FAIL - repair confirmed 补装失败仍重应用"; fail=1; }
rm -f "$TSM_STATE/reapply-called"
# confirmed 无 systemd 降级退出 1
(
  tsm_guard_lock_intact() { return 0; }
  tsm_systemd_available() { return 1; }
  rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
  [[ $rc == 1 && $out_text == *"不跨重启"* ]] || exit 1
) && echo "ok - repair confirmed 无 systemd 降级" || {
  echo "FAIL - repair confirmed 无 systemd 降级"; fail=1; }
# repair/uninstall 入恢复降级名单
check_contains "manager 恢复名单含 repair/uninstall" \
  "repair|uninstall" "$(grep -m1 '_tsm_recovery=1' \
  scripts/tvm-manager.sh)"

# --- H1 uninstall 双后端残留门 ---
source tests/uninstall-fixture.sh
tsm_guard_write_state iptables 0 0 unlocked ""
printf 'snapshot\n' >"$TSM_FW_SNAPSHOT"
printf "#!/usr/bin/env bash\nexec bash '%s/scripts/tvm-manager.sh' \"\$@\"\n" \
  "$PWD" >"$TSM_STATE/tvm-bin"
export TSM_BIN_LINK=$TSM_STATE/tvm-bin
for resid_rc in 0 3 2; do
  (
    tsm_fw_residual_present() { return $resid_rc; }
    rc=0; out_text=$(tsm_uninstall --yes 2>&1) || rc=$?
    [[ $rc == 1 ]] || exit 1
    [[ $out_text == *"unlock"* ]] || exit 1
  ) && echo "ok - uninstall 残留 rc$resid_rc 拒绝" || {
    echo "FAIL - uninstall 残留 rc$resid_rc 拒绝"; fail=1; }
  check "uninstall 拒绝保留状态 rc$resid_rc" "present" \
    "$([[ -e $TSM_GUARD_STATE ]] && echo present || echo absent)"
  check "uninstall 拒绝保留快照 rc$resid_rc" "present" \
    "$([[ -e $TSM_FW_SNAPSHOT ]] && echo present || echo absent)"
  check "uninstall 拒绝保留入口 rc$resid_rc" "present" \
    "$([[ -e $TSM_STATE/tvm-bin ]] && echo present || echo absent)"
done
# 仅另一后端残留同样拒绝
(
  tsm_fw_residual_present() {
    [[ $1 == nftables ]] && return 0; return 1; }
  rc=0; tsm_uninstall --yes >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
) && echo "ok - uninstall 另一后端残留拒绝" || {
  echo "FAIL - uninstall 另一后端残留拒绝"; fail=1; }
check "uninstall 残留拒绝不调用 systemctl" "" \
  "$(cat "$TSM_STATE/uninstall-systemctl.log")"
# 入口精确性：注释提及路径的他人脚本保留
tsm_fw_residual_present() { return 1; }
printf '#!/usr/bin/env bash\n# see %s/scripts/tvm-manager.sh\necho mine\n' \
  "$PWD" >"$TSM_STATE/tvm-bin"
rc=0; out_text=$(tsm_uninstall --yes 2>&1) || rc=$?
check "uninstall 他人入口保留 rc1" 1 "$rc"
check "uninstall 他人入口未删" "present" \
  "$([[ -e $TSM_STATE/tvm-bin ]] && echo present || echo absent)"
check_contains "uninstall 他人入口警告" "保留不删" "$out_text"
# 入口多一行保留（状态/快照已被上一轮删，重建）
tsm_guard_write_state iptables 0 0 unlocked ""
printf 'snapshot\n' >"$TSM_FW_SNAPSHOT"
printf "#!/usr/bin/env bash\nexec bash '%s/scripts/tvm-manager.sh' \"\$@\"\necho extra\n" \
  "$PWD" >"$TSM_STATE/tvm-bin"
rc=0; tsm_uninstall --yes >/dev/null 2>&1 || rc=$?
check "uninstall 入口多一行保留 rc1" 1 "$rc"
check "uninstall 入口多一行未删" "present" \
  "$([[ -e $TSM_STATE/tvm-bin ]] && echo present || echo absent)"
# 入口符号链接保留
tsm_guard_write_state iptables 0 0 unlocked ""
printf 'snapshot\n' >"$TSM_FW_SNAPSHOT"
rm -f "$TSM_STATE/tvm-bin"
ln -s "$PWD/scripts/tvm-manager.sh" "$TSM_STATE/tvm-bin"
rc=0; tsm_uninstall --yes >/dev/null 2>&1 || rc=$?
check "uninstall 入口符号链接保留 rc1" 1 "$rc"
check "uninstall 入口符号链接未删" "present" \
  "$([[ -L $TSM_STATE/tvm-bin ]] && echo present || echo absent)"
# 清单对齐：精确入口+取证删，配置/日志/锁保留
tsm_guard_write_state iptables 0 0 unlocked ""
printf 'snapshot\n' >"$TSM_FW_SNAPSHOT"
printf 'evidence\n' >"$TSM_STATE/firewall.before-restore.1"
printf 'log\n' >"$TSM_LOG"
printf 'conf\n' >"$TSM_STATE/keep.conf"
rm -f "$TSM_STATE/tvm-bin"
printf "#!/usr/bin/env bash\nexec bash '%s/scripts/tvm-manager.sh' \"\$@\"\n" \
  "$PWD" >"$TSM_STATE/tvm-bin"
rc=0; out_text=$(tsm_uninstall --yes 2>&1) || rc=$?
check "uninstall 清单清理成功" 0 "$rc"
check "uninstall 删取证文件" "absent" \
  "$([[ -e $TSM_STATE/firewall.before-restore.1 ]] && echo present || echo absent)"
check "uninstall 保留日志" "present" \
  "$([[ -e $TSM_LOG ]] && echo present || echo absent)"
check "uninstall 保留锁文件" "present" \
  "$([[ -e $TSM_LOCK ]] && echo present || echo absent)"
check_contains "uninstall 清单明说不删配置" "配置文件" "$out_text"
check_contains "uninstall systemctl 仅走夹具" \
  "stop tsm-guard-rollback-window*.timer tsm-guard-rollback-window*.service tsm-guard-rollback.timer" \
  "$(cat "$TSM_STATE/uninstall-systemctl.log")"
check "uninstall 无意外 systemctl 调用" absent \
  "$([[ -e $TSM_STATE/uninstall-systemctl-unexpected.log ]] && echo present || echo absent)"

exit $fail
