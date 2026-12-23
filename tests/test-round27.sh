#!/usr/bin/env bash
# 第二十七轮回归（第一段：安全门+网络中危 1-10）：
# specifier 跨文件合并、repair 快照/基线、timer NEXT
# 比对、lock 复检残留、网桥集复验/docker0/自定义名、
# hold 网桥集、tailnet 双来源、转发警告与异类防火墙、
# cloudflared 高危 socket。
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE
export TSM_CONF=$TSM_STATE/none.conf
export TSM_GUARD_STATE=$TSM_STATE/guard.state
export TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot
export TSM_LOG=$TSM_STATE/manager.log
export TSM_LOCK=$TSM_STATE/manager.lock
export TSM_DOCKER_BRIDGES="br-0123456789ab"
# shellcheck source=../scripts/tvm-common.sh
source scripts/tvm-common.sh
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
    echo "FAIL - $1: 未包含[$2] 实际[$3]"; fail=1; fi
}
check_not_contains() {
  if [[ $3 != *"$2"* ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 不应包含[$2]"; fail=1; fi
}

# --- 中危 1：specifier %u/%g 跨文件组合 ---
r27_unit=$TSM_STATE/systemd
mkdir -p "$r27_unit/evil.service.d"
# 本体 Exec %u + drop-in User 克隆身份
printf '[Service]\nExecStart=/opt/evil.sh %%u\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r27_unit/evil.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "本体%u+dropin User克隆命中（28轮语义修正不误报）" 1 "$rc"
# 本体 Exec %g + drop-in Group 克隆身份
printf '[Service]\nExecStart=/opt/evil.sh %%g\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nGroup=_guard-rollback\n' \
  >"$r27_unit/evil.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "本体%g+dropin Group克隆命中（28轮语义修正不误报）" 1 "$rc"
# 依赖键 Wants=%g.service + drop-in Group=tsm-guard-rollback
printf '[Unit]\nWants=%%g.service\n[Service]\nExecStart=/usr/bin/true\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nGroup=tsm-guard-rollback\n' \
  >"$r27_unit/evil.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "Wants%g+dropin Group克隆命中（28轮语义修正不误报）" 1 "$rc"
# drop-in Exec %u + 本体 User 克隆身份
printf '[Service]\nUser=_guard-bootcheck\nExecStart=/usr/bin/true\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nExecStart=/opt/evil.sh %%u\n' \
  >"$r27_unit/evil.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service.d/10-user.conf" service || rc=$?
check "dropin Exec%u+本体User克隆命中（28轮语义修正不误报）" 1 "$rc"
# 类型层 service.d User 克隆 + 本体 Exec %u
rm -rf "$r27_unit/evil.service.d"
mkdir -p "$r27_unit/service.d"
printf '[Service]\nExecStart=/opt/evil.sh %%u\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r27_unit/service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "类型层User克隆+本体%u命中（28轮语义修正不误报）" 1 "$rc"
rm -rf "$r27_unit/service.d"
# 前缀 drop-in User 克隆 + 本体 Exec %u
mkdir -p "$r27_unit/evil-.service.d"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r27_unit/evil-.service.d/10-user.conf"
printf '[Service]\nExecStart=/opt/evil.sh %%u\n' \
  >"$r27_unit/evil-foo.service"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil-foo.service" service || rc=$?
check "前缀dropin User克隆+本体%u命中（28轮语义修正不误报）" 1 "$rc"
rm -rf "$r27_unit/evil-.service.d" "$r27_unit/evil-foo.service"
# 模板本体 Exec %u + 实例 drop-in User 克隆
mkdir -p "$r27_unit/foo@bar.service.d"
printf '[Service]\nExecStart=/opt/evil.sh %%u\n' \
  >"$r27_unit/foo@.service"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r27_unit/foo@bar.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/foo@.service" service || rc=$?
check "模板%u+实例dropin User克隆命中（28轮语义修正不误报）" 1 "$rc"
rm -rf "$r27_unit/foo@bar.service.d" "$r27_unit/foo@.service"
# Environment CMD=%u 本体 + drop-in User 克隆 + Exec $CMD
mkdir -p "$r27_unit/evil.service.d"
printf '[Service]\nEnvironment=CMD=%%u\nExecStart=/opt/evil.sh $CMD\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r27_unit/evil.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "Environment%%u+dropin User克隆命中（28轮语义修正不误报）" 1 "$rc"
# 依赖键 Wants=%u.service 本体 + drop-in User 克隆
printf '[Unit]\nWants=%%u.service\n[Service]\nExecStart=/usr/bin/true\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nUser=tsm-guard-rollback\n' \
  >"$r27_unit/evil.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "Wants%%u+dropin User克隆命中（28轮语义修正不误报）" 1 "$rc"
# $USER 本体 Exec + drop-in User 克隆
printf '[Service]\nExecStart=/opt/evil.sh $USER\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r27_unit/evil.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "本体\$USER+dropin User克隆命中" 0 "$rc"
# 负例：drop-in 普通用户不误报
printf '[Service]\nExecStart=/usr/bin/foo %%u %%g $USER\n' \
  >"$r27_unit/evil.service"
printf '[Service]\nUser=www-data\nGroup=www-data\n' \
  >"$r27_unit/evil.service.d/10-user.conf"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "dropin普通用户%u/%g不误报" 1 "$rc"
# 负例：无 User 的普通 unit %u 不误报
rm -rf "$r27_unit/evil.service.d"
printf '[Service]\nExecStart=/usr/bin/foo %%u %%g\n' \
  >"$r27_unit/evil.service"
_tsm_guard_env_precollect "$r27_unit"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r27_unit/evil.service" service || rc=$?
check "无User普通unit %u不误报" 1 "$rc"
rm -rf "$r27_unit"


# 同文件改写后旧克隆身份不残留误报
printf '[Service]\nUser=_guard-bootcheck\nExecStart=/opt/evil.sh %%u\n' \
  >"$TSM_STATE/r27-rewrite.service"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$TSM_STATE/r27-rewrite.service" service || rc=$?
check "改写前克隆身份命中（28轮语义修正不误报）" 1 "$rc"
printf '[Service]\nUser=root\nExecStart=/usr/bin/foo %%u %%h\n' \
  >"$TSM_STATE/r27-rewrite.service"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$TSM_STATE/r27-rewrite.service" service || rc=$?
check "同文件改写root后不残留误报" 1 "$rc"
rm -f "$TSM_STATE/r27-rewrite.service"

# --- 中危 2：repair 快照/基线完整性 ---
tsm_fw_residual_present() { return 1; }
# confirmed 快照缺失：明确失败且不重应用
rm -f "$TSM_FW_SNAPSHOT" "$TSM_GUARD_STATE.baseline"
tsm_guard_write_state iptables 0 0 confirmed ""
(
  tsm_guard_lock_intact() { return 1; }
  tsm_guard_reapply_lock() {
    touch "$TSM_STATE/repair-reapply-called"; return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_ensure_boot_units() { return 0; }
  rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
  [[ $rc == 1 && ! -e $TSM_STATE/repair-reapply-called ]] ||
    exit 1
  [[ $out_text == *"快照缺失或损坏"* ]] || exit 1
) && echo "ok - repair confirmed 快照缺失拒绝" || {
  echo "FAIL - repair confirmed 快照缺失拒绝"; fail=1; }
# confirmed 快照损坏（截断无完整标记）
printf '# tsm firewall snapshot v4 backend=iptables\n# state=pre-lock\n' \
  >"$TSM_FW_SNAPSHOT"
(
  tsm_guard_lock_intact() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_ensure_boot_units() { return 0; }
  rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
  [[ $rc == 1 && $out_text == *"快照"* ]] || exit 1
) && echo "ok - repair confirmed 快照损坏拒绝" || {
  echo "FAIL - repair confirmed 快照损坏拒绝"; fail=1; }
# 合法快照落盘后 pending 基线缺失/损坏拒绝、齐全成功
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
chmod 600 "$TSM_FW_SNAPSHOT"
tsm_guard_write_state iptables $(( $(date +%s) + 600 )) 0 pending test "$(date +%s)"
rm -f "$TSM_GUARD_STATE.baseline"
(
  tsm_guard_lock_intact() { return 0; }
  _tsm_guard_timer_alive() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_ensure_boot_units() { return 0; }
  rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
  [[ $rc == 1 && $out_text == *"基线缺失或损坏"* ]] || exit 1
) && echo "ok - repair pending 基线缺失拒绝" || {
  echo "FAIL - repair pending 基线缺失拒绝"; fail=1; }
printf 'bogus line\n' >"$TSM_GUARD_STATE.baseline"
chmod 600 "$TSM_GUARD_STATE.baseline"
(
  tsm_guard_lock_intact() { return 0; }
  _tsm_guard_timer_alive() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_ensure_boot_units() { return 0; }
  rc=0; tsm_repair >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
) && echo "ok - repair pending 基线损坏拒绝" || {
  echo "FAIL - repair pending 基线损坏拒绝"; fail=1; }
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
chmod 600 "$TSM_GUARD_STATE.baseline"
(
  tsm_guard_lock_intact() { return 0; }
  _tsm_guard_timer_alive() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_ensure_boot_units() { return 0; }
  rc=0; out_text=$(tsm_repair 2>&1) || rc=$?
  [[ $rc == 0 && $out_text == *"不代替确认"* ]] || exit 1
) && echo "ok - repair pending 证据齐全成功" || {
  echo "FAIL - repair pending 证据齐全成功"; fail=1; }
# confirmed 证据齐全（基线已清除不要求）成功
rm -f "$TSM_GUARD_STATE.baseline"
tsm_guard_write_state iptables 0 0 confirmed ""
(
  tsm_guard_lock_intact() { return 0; }
  tsm_systemd_available() { return 0; }
  _tsm_guard_ensure_boot_units() { return 0; }
  rc=0; tsm_repair >/dev/null 2>&1 || rc=$?
  [[ $rc == 0 ]] || exit 1
) && echo "ok - repair confirmed 快照齐全成功" || {
  echo "FAIL - repair confirmed 快照齐全成功"; fail=1; }

# --- 中危 3：timer NEXT 与 deadline 比对 + 重武装停旧 ---
mkdir -p "$TSM_STATE/bin"
r27_deadline=$(( $(date +%s) + 600 ))
r27_next() { date -u -d "@$1" '+%a %Y-%m-%d %H:%M:%S UTC'; }
r27_timer_case() { # NEXT文本 unit名 -> rc
  cat >"$TSM_STATE/bin/systemctl" <<EOF2
#!/usr/bin/env bash
case " \$* " in
  *" list-timers "*)
    [[ \${TZ:-} == UTC ]] || exit 1
    printf '%s 9min left - - %s %s\n' "$1" "$2" \
      "${2%.timer}.service"
    ;;
esac
exit 0
EOF2
  chmod +x "$TSM_STATE/bin/systemctl"
  tsm_guard_write_state iptables "$r27_deadline" 0 \
    pending systemd
  local rc=0
  ( PATH="$TSM_STATE/bin:$PATH"
    tsm_systemd_available() { return 0; }
    _tsm_guard_timer_alive ) || rc=$?
  printf '%s' "$rc"
}
check "timer NEXT与deadline一致存活" 0 \
  "$(r27_timer_case "$(r27_next "$r27_deadline")" \
    tsm-guard-rollback-window-111-222.timer)"
check "timer NEXT容差内偏差存活" 0 \
  "$(r27_timer_case "$(r27_next $((r27_deadline + 120)))" \
    tsm-guard-rollback-window-111-222.timer)"
check "旧timer NEXT已过期不存活" 1 \
  "$(r27_timer_case "$(r27_next $(( $(date +%s) - 3600 )))" \
    tsm-guard-rollback-window-111-222.timer)"
check "旧timer NEXT远未来不匹配不存活" 1 \
  "$(r27_timer_case "$(r27_next $((r27_deadline + 86400)))" \
    tsm-guard-rollback-window-111-222.timer)"
check "timer NEXT=n/a不存活" 1 \
  "$(r27_timer_case "n/a n/a n/a n/a" \
    tsm-guard-rollback-window-111-222.timer)"
check "异名timer NEXT一致也不存活" 1 \
  "$(r27_timer_case "$(r27_next "$r27_deadline")" \
    tsm-guard-rollback-window-evil.timer)"
# 重武装停旧：poison 降级 nohup 路径也停旧 systemd timer
cat >"$TSM_STATE/bin/systemctl" <<EOF2
#!/usr/bin/env bash
echo "\$*" >>"$TSM_STATE/systemctl-r27.log"
exit 0
EOF2
chmod +x "$TSM_STATE/bin/systemctl"
: >"$TSM_STATE/systemctl-r27.log"
tsm_guard_write_state iptables "$r27_deadline" 0 \
  pending systemd
(
  PATH="$TSM_STATE/bin:$PATH"
  unset TSM_GUARD_TIMER_CMD
  tsm_systemd_available() { return 0; }
  _tsm_guard_exec_precheck() { return 0; }
  _tsm_guard_ensure_boot_units() { return 1; }
  _tsm_guard_boot_dropins_present() { return 0; }
  _tsm_guard_boot_shadow_present() { return 1; }
  _tsm_guard_start_nohup_timer() { printf 'nohup 4242\n'; }
  out_text=$(tsm_guard_start_timer iptables 600 2>/dev/null)
  [[ $out_text == "nohup 4242" ]] || exit 1
) && echo "ok - poison降级重武装走nohup" || {
  echo "FAIL - poison降级重武装走nohup"; fail=1; }
check_contains "重武装停旧window timer" \
  "stop tsm-guard-rollback-window*.timer" \
  "$(cat "$TSM_STATE/systemctl-r27.log")"

# --- 中危 4：正式 lock 预检后复检本后端残留 ---
printf 'old-snapshot\n' >"$TSM_FW_SNAPSHOT"
tsm_guard_write_state iptables 0 0 unlocked ""
r27_lock_case() { # 残留 rc
  (
    export TSM_FW_BACKEND=iptables
    export R27_RESID_RC=$1
    unset TSM_GUARD_TIMER_CMD
    _tsm_guard_exec_precheck() { return 0; }
    _tsm_lock_status_gate() { printf 'unlocked'; }
    _tsm_lock_other_backend_gate() { return 0; }
    _tsm_lock_preflight_extra() { return 0; }
    tsm_tailscale_lock_preconditions() {
      printf '100.101.102.103'; }
    tsm_fw_residual_present() { return "$R27_RESID_RC"; }
    tsm_fw_snapshot() {
      touch "$TSM_STATE/snapshot-called"; return 1; }
    rc=0; out_text=$(tsm_lock \
      --yes-i-have-rescue-console 2>&1) || rc=$?
    printf '%s|%s' "$rc" "$out_text"
  )
}
rm -f "$TSM_STATE/snapshot-called"
r27_out=$(r27_lock_case 0)
check "lock复检本后端残留拒绝" 1 "${r27_out%%|*}"
check_contains "lock复检残留明说未覆盖旧快照" \
  "未覆盖旧快照" "$r27_out"
check "lock复检残留未写快照" "absent" \
  "$([[ -e $TSM_STATE/snapshot-called ]] && echo present || echo absent)"
check "lock复检残留旧快照保留" "old-snapshot" \
  "$(cat "$TSM_FW_SNAPSHOT")"
r27_out=$(r27_lock_case 2)
check "lock复检无法判定拒绝" 1 "${r27_out%%|*}"
check "lock复检无法判定未写快照" "absent" \
  "$([[ -e $TSM_STATE/snapshot-called ]] && echo present || echo absent)"
r27_out=$(r27_lock_case 1)
check "lock复检干净放行到快照" "present" \
  "$([[ -e $TSM_STATE/snapshot-called ]] && echo present || echo absent)"
rm -f "$TSM_STATE/snapshot-called"

# --- 中危 5：初次 lock 应用后复验 + confirm 指引 repair ---
r27_full_lock() { # lock_intact rc
  (
    export TSM_FW_BACKEND=iptables
    export R27_INTACT_RC=$1
    unset TSM_GUARD_TIMER_CMD
    _tsm_guard_exec_precheck() { return 0; }
    _tsm_lock_status_gate() { printf 'unlocked'; }
    _tsm_lock_other_backend_gate() { return 0; }
    _tsm_lock_preflight_extra() { return 0; }
    tsm_tailscale_lock_preconditions() {
      printf '100.101.102.103'; }
    tsm_fw_residual_present() { return 1; }
    tsm_fw_snapshot() { return 0; }
    tsm_guard_start_timer() { printf 'test 4242\n'; }
    tsm_guard_stop_timer() {
      touch "$TSM_STATE/stop-timer-called"; }
    tsm_fw_exec_plan() { return 0; }
    tsm_guard_lock_intact() { return "$R27_INTACT_RC"; }
    tsm_fw_restore() {
      touch "$TSM_STATE/restore-called"; return 0; }
    _tsm_guard_baseline_capture() { printf 'baseline\n' >"$TSM_GUARD_STATE.baseline"; }
    rc=0; out_text=$(tsm_lock \
      --yes-i-have-rescue-console 2>&1) || rc=$?
    printf '%s|%s|%s' "$rc" "$(tsm_guard_status)" "$out_text"
  )
}
tsm_guard_write_state iptables 0 0 unlocked ""
rm -f "$TSM_STATE/restore-called" "$TSM_STATE/stop-timer-called"
r27_out=$(r27_full_lock 1)
check "lock应用后复验不过拒绝" 1 "${r27_out%%|*}"
r27_rest=${r27_out#*|}
check "lock复验不过已回滚状态" "rolled-back" \
  "${r27_rest%%|*}"
check "lock复验不过执行恢复" "present" \
  "$([[ -e $TSM_STATE/restore-called ]] && echo present || echo absent)"
check_contains "lock复验不过明说网桥集" "网桥集" "$r27_out"
tsm_guard_write_state iptables 0 0 unlocked ""
rm -f "$TSM_STATE/restore-called"
r27_out=$(r27_full_lock 0)
check "lock应用后复验通过成功" 0 "${r27_out%%|*}"
r27_rest=${r27_out#*|}
check "lock复验通过pending" "pending" "${r27_rest%%|*}"
# confirm 规则不完整拒绝文案指引 repair
tsm_guard_write_state iptables $(( $(date +%s) + 600 )) \
  0 pending test
(
  tsm_confirm_verify_channel() { printf 'tailnet'; }
  tsm_guard_lock_intact() { return 1; }
  rc=0; out_text=$(tsm_confirm 2>&1) || rc=$?
  [[ $rc == 1 ]] || exit 1
  [[ $out_text == *"tvm repair"* ]] || exit 1
  [[ $out_text == *"不代替确认"* ]] || exit 1
) && echo "ok - confirm拒绝指引repair" || {
  echo "FAIL - confirm拒绝指引repair"; fail=1; }

# --- 中危 6：docker0 纳入网桥集 + 自定义网桥名出路 ---
r27_locked='-P INPUT DROP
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
rc=0; printf '%s\n' "$r27_locked" | \
  tsm_audit_fw_rules_check "br-0123456789ab" >/dev/null || rc=$?
check "docker0+网桥集相等完整" 0 "$rc"
r27_nodocker=$(printf '%s\n' "$r27_locked" | \
  grep -v 'docker0')
rc=0; out_text=$(printf '%s\n' "$r27_nodocker" | \
  tsm_audit_fw_rules_check "br-0123456789ab") || rc=$?
check "docker0 RETURN缺失判不完整" 2 "$rc"
check_contains "docker0缺失指引repair" "repair" "$out_text"
r27_dupdocker=$(printf '%s\n' "$r27_locked" | \
  sed 's/-A TSM-FWD -j DROP/-A TSM-FWD -i docker0 -j RETURN\n-A TSM-FWD -j DROP/')
rc=0; printf '%s\n' "$r27_dupdocker" | \
  tsm_audit_fw_rules_check "br-0123456789ab" >/dev/null || rc=$?
check "docker0 RETURN重复判不完整" 2 "$rc"
r27_nft='table inet tsm {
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
rc=0; printf '%b\n' "$r27_nft" | \
  tsm_audit_nft_rules_check "br-0123456789ab" >/dev/null || rc=$?
check "nft docker0+网桥集相等完整" 0 "$rc"
rc=0; printf '%b\n' "$r27_nft" | grep -v docker0 | \
  tsm_audit_nft_rules_check "br-0123456789ab" >/dev/null || rc=$?
check "nft docker0 return缺失判不完整" 2 "$rc"
# 自定义网桥名警告给出路
out_text=$(TSM_CUSTOM_BRIDGES="mybr0" \
  _tsm_lock_forwarding_warn 2>&1)
check_contains "自定义网桥警告含接口名" "mybr0" "$out_text"
check_contains "自定义网桥警告给出路repair" \
  "tvm repair" "$out_text"
check_contains "自定义网桥警告明说不自动放行" \
  "不自动放行" "$out_text"
out_text=$(TSM_CUSTOM_BRIDGES="" \
  _tsm_lock_forwarding_warn 2>&1)
check_not_contains "无自定义网桥不警告" \
  "未识别的网桥" "$out_text"

# --- 中危 7：hold 复用网桥集比对 ---
r27_hold_nft='table inet tsmhold {
\tchain forward {
\t\ttype filter hook forward priority -20; policy drop;
\t\tiifname "lo" accept
\t\tct state established,related accept
\t\tiifname "tailscale0" accept
\t\tiifname "docker0" accept
\t\tiifname "br-0123456789ab" accept
\t}
\tchain input {
\t\ttype filter hook input priority -20; policy drop;
\t\tiifname "lo" accept
\t\tct state established,related accept
\t\tiifname "tailscale0" accept
\t\tudp sport 67 udp dport 68 accept
\t\tudp sport 547 udp dport 546 accept
\t\tmeta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
\t\tip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
\t}
}'
rc=0; printf '%b\n' "$r27_hold_nft" | tsm_nft_hold_valid || rc=$?
check "nft hold网桥集相等可复用" 0 "$rc"
rc=0; printf '%b\n' "$r27_hold_nft" | grep -v br-0123456789ab | \
  tsm_nft_hold_valid || rc=$?
check "nft hold缺新网桥拒绝复用" 1 "$rc"
rc=0; printf '%b\n' "${r27_hold_nft/br-0123456789ab/br-abcdef012345}" | \
  tsm_nft_hold_valid || rc=$?
check "nft hold旧网桥残留拒绝复用" 1 "$rc"
rc=0; printf '%b\n' "$r27_hold_nft" | \
  tsm_nft_hold_valid "docker0" || rc=$?
check "nft hold期望集不含现存网桥拒绝" 1 "$rc"
# iptables hold 计划行含网桥集条件且语法合法
r27_plan=$(tsm_fw_reapply_plan iptables)
printf '%s\n' "$r27_plan" >"$TSM_STATE/plan27.sh"
rc=0; bash -n "$TSM_STATE/plan27.sh" || rc=$?
check "iptables重应用计划语法合法" 0 "$rc"
check_contains "hold计划含网桥集比对" \
  "br-0123456789ab docker0" "$r27_plan"
r27_plan_nft=$(tsm_fw_reapply_plan nftables)
printf '%s\n' "$r27_plan_nft" >"$TSM_STATE/plan27n.sh"
rc=0; bash -n "$TSM_STATE/plan27n.sh" || rc=$?
check "nft重应用计划语法合法" 0 "$rc"
check_contains "nft hold计划含期望集" \
  "expected='docker0 br-0123456789ab'" "$r27_plan_nft"
# iptables hold 复用/重建实跑：假 iptables 供 -S、记变更
mkdir -p "$TSM_STATE/holdbin"
cat >"$TSM_STATE/holdbin/iptables" <<'EOF2'
#!/usr/bin/env bash
echo "$*" >>"$TSM_STATE/hold-ipt.log"
case "$*" in
  *"-S FORWARD")
    printf -- '-P FORWARD DROP\n-A FORWARD -j TSM-HOLD-FWD\n' ;;
  *"-S TSM-HOLD-FWD")
    cat "$TSM_STATE/hold-fwd.rules" ;;
esac
exit 0
EOF2
chmod +x "$TSM_STATE/holdbin/iptables"
r27_hold_line=$(_tsm_fw_hold_line iptables FORWARD \
  TSM-HOLD-FWD "-i br-0123456789ab -j ACCEPT|-i docker0 -j ACCEPT")
r27_run_hold() {
  : >"$TSM_STATE/hold-ipt.log"
  ( PATH="$TSM_STATE/holdbin:$PATH"
    _r27_hold() { eval "$r27_hold_line"; }
    _r27_hold ) >/dev/null 2>&1
  grep -c -- '-F TSM-HOLD-FWD' "$TSM_STATE/hold-ipt.log" || true
}
printf '%s\n' '-N TSM-HOLD-FWD' \
  '-A TSM-HOLD-FWD -i lo -j ACCEPT' \
  '-A TSM-HOLD-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT' \
  '-A TSM-HOLD-FWD -i tailscale0 -j ACCEPT' \
  '-A TSM-HOLD-FWD -i docker0 -j ACCEPT' \
  '-A TSM-HOLD-FWD -i br-0123456789ab -j ACCEPT' \
  '-A TSM-HOLD-FWD -j DROP' >"$TSM_STATE/hold-fwd.rules"
check "iptables hold网桥集相等复用不重建" 0 "$(r27_run_hold)"
printf '%s\n' '-N TSM-HOLD-FWD' \
  '-A TSM-HOLD-FWD -i lo -j ACCEPT' \
  '-A TSM-HOLD-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT' \
  '-A TSM-HOLD-FWD -i tailscale0 -j ACCEPT' \
  '-A TSM-HOLD-FWD -i docker0 -j ACCEPT' \
  '-A TSM-HOLD-FWD -i br-abcdef012345 -j ACCEPT' \
  '-A TSM-HOLD-FWD -j DROP' >"$TSM_STATE/hold-fwd.rules"
check "iptables hold旧网桥残留重建" 1 "$(r27_run_hold)"
printf '%s\n' '-N TSM-HOLD-FWD' \
  '-A TSM-HOLD-FWD -i lo -j ACCEPT' \
  '-A TSM-HOLD-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT' \
  '-A TSM-HOLD-FWD -i tailscale0 -j ACCEPT' \
  '-A TSM-HOLD-FWD -i docker0 -j ACCEPT' \
  '-A TSM-HOLD-FWD -j DROP' >"$TSM_STATE/hold-fwd.rules"
check "iptables hold缺新网桥重建" 1 "$(r27_run_hold)"

# --- 中危 8：tailnet 双来源交叉 ---
mkdir -p "$TSM_STATE/ipbin"
cat >"$TSM_STATE/ipbin/ip" <<'EOF2'
#!/usr/bin/env bash
printf '%s\n' "$R27_IP_OUT"
exit "${R27_IP_RC:-0}"
EOF2
chmod +x "$TSM_STATE/ipbin/ip"
r27_cross() { # ip输出 ip_rc facts输出
  (
    PATH="$TSM_STATE/ipbin:$PATH"
    export R27_IP_OUT=$1 R27_IP_RC=$2
    unset TSM_TAILSCALE0_ADDRS
    tsm_tailscale_facts() { printf '%s\n' "$R27_FACTS"; }
    export R27_FACTS=$3
    tsm_tailscale0_addrs 2>"$TSM_STATE/cross.err"
  )
}
r27_iface='3: tailscale0    inet 100.101.102.104/32 scope global tailscale0'
r27_facts_ok=$(printf 'backend_state\tRunning\nonline\t1\ntailnet_ips\t100.101.102.104')
check "双来源一致认tailnet" "100.101.102.104" \
  "$(r27_cross "$r27_iface" 0 "$r27_facts_ok")"
r27_facts_other=$(printf 'backend_state\tRunning\nonline\t1\ntailnet_ips\t100.101.102.199')
check "双来源不一致fail-closed空集" "" \
  "$(r27_cross "$r27_iface" 0 "$r27_facts_other")"
check_contains "双来源不一致明说" "不一致" \
  "$(cat "$TSM_STATE/cross.err")"
r27_facts_stopped=$(printf 'backend_state\tStopped\nonline\t0\ntailnet_ips\t100.101.102.104')
check "接口有地址daemon未Running空集" "" \
  "$(r27_cross "$r27_iface" 0 "$r27_facts_stopped")"
check "接口无地址daemon自报空集" "" \
  "$(r27_cross "" 0 "$r27_facts_ok")"
check "ip查询失败单来源降级" "100.101.102.104" \
  "$(r27_cross "" 1 "$r27_facts_ok")"
check_contains "单来源降级明说" "单来源降级" \
  "$(cat "$TSM_STATE/cross.err")"
# 部分不一致只认交集
r27_iface2=$(printf '3: tailscale0    inet 100.101.102.104/32 scope global tailscale0\n3: tailscale0    inet6 fd7a:115c:a1e0::104/128 scope global')
check "部分不一致只认交集" "100.101.102.104" \
  "$(r27_cross "$r27_iface2" 0 "$r27_facts_ok")"

# --- 中危 9：转发警告不被 Docker 抑制 + 异类管理器 ---
out_text=$(TSM_IP_FORWARD4=1 TSM_IP_FORWARD6=0 \
  TSM_CUSTOM_BRIDGES="" _tsm_lock_forwarding_warn 2>&1)
check_contains "有Docker网桥仍警告转发" \
  "开启了 IP 转发" "$out_text"
check_contains "转发警告明说非Docker转发被DROP" \
  "libvirt/Podman" "$out_text"
out_text=$(TSM_IP_FORWARD4=0 TSM_IP_FORWARD6=0 \
  TSM_CUSTOM_BRIDGES="" _tsm_lock_forwarding_warn 2>&1)
check_not_contains "转发关闭不警告转发" \
  "开启了 IP 转发" "$out_text"
mkdir -p "$TSM_STATE/fwbin"
for b in ufw firewall-cmd podman virsh; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$TSM_STATE/fwbin/$b"
  chmod +x "$TSM_STATE/fwbin/$b"
done
out_text=$(
  PATH="$TSM_STATE/fwbin:$PATH"
  TSM_IP_FORWARD4=0 TSM_IP_FORWARD6=0 TSM_CUSTOM_BRIDGES="" \
    _tsm_lock_forwarding_warn 2>&1)
check_contains "检测ufw警告" "ufw" "$out_text"
check_contains "检测firewalld警告" "firewalld" "$out_text"
check_contains "检测Podman警告" "Podman" "$out_text"
check_contains "检测libvirt警告" "libvirt" "$out_text"
check_contains "异类管理器警告明说审计不查" \
  "不查其链" "$out_text"

# --- 中危 10：cloudflared 高危 socket 名单 ---
for sock in /run/docker.sock /var/run/docker.sock \
    /run/podman/podman.sock /run/containerd/containerd.sock \
    /run/crio/crio.sock /run/buildkit/buildkitd.sock \
    /var/run/libvirt/libvirt-sock \
    /var/run/libvirt/libvirt-admin-sock \
    /run/snapd.socket /var/snap/lxd/common/lxd/unix.socket \
    /var/lib/incus/unix.socket \
    /run/dbus/system_bus_socket /run/systemd/private \
    /run/tailscale/tailscaled.sock \
    /var/lib/kubelet/kubelet.sock /run/my-docker.sock; do
  rc=0; _tsm_tunnel_unix_sock_high_risk_label "$sock" \
    >/dev/null || rc=$?
  check "高危socket命中 $sock" 0 "$rc"
done
for sock in /run/blog.sock /run/app.sock \
    /run/vaultwarden.sock /run/1panel.sock \
    /run/dockerized-app.sock /run/preview.sock; do
  rc=0; _tsm_tunnel_unix_sock_high_risk_label "$sock" \
    >/dev/null || rc=$?
  check "普通socket不误报 $sock" 1 "$rc"
done
# 报告层：docker.sock ingress 判暴露 rc2
cat >"$TSM_STATE/cf27.yml" <<'EOF2'
tunnel: 00000000-0000-0000-0000-000000000000
ingress:
  - hostname: docker.example.com
    service: unix:/run/docker.sock
  - hostname: blog.example.com
    service: unix:/run/blog.sock
  - service: http_status:404
EOF2
(
  _tsm_cloudflared_running() { return 1; }
  _tsm_cloudflared_config_binding() { return 0; }
  rc=0; out_text=$(tsm_tunnel_report "$TSM_STATE/cf27.yml" \
    2>&1) || rc=$?
  [[ $rc == 2 ]] || exit 1
  [[ $out_text == *"高危 unix socket"* ]] || exit 1
  [[ $out_text == *"容器运行时"* ]] || exit 1
) && echo "ok - tunnel报告docker.sock暴露rc2" || {
  echo "FAIL - tunnel报告docker.sock暴露rc2"; fail=1; }
# catch-all 高危 socket 同判
cat >"$TSM_STATE/cf27b.yml" <<'EOF2'
tunnel: 00000000-0000-0000-0000-000000000000
ingress:
  - service: unix:/run/podman/podman.sock
EOF2
(
  _tsm_cloudflared_running() { return 1; }
  _tsm_cloudflared_config_binding() { return 0; }
  rc=0; out_text=$(tsm_tunnel_report "$TSM_STATE/cf27b.yml" \
    2>&1) || rc=$?
  [[ $rc == 2 && $out_text == *"高危 unix socket"* ]] || exit 1
) && echo "ok - tunnel报告catch-all高危socket rc2" || {
  echo "FAIL - tunnel报告catch-all高危socket rc2"; fail=1; }


# --- 中危 11（第二段）：release 预检 list releases ---
# 假 gh 按夹具文件输出 list releases 分页结果；旧实现走
# /releases/tags/<tag> 看不见 draft，预存附件分支是死代码。
r27_gh_bin=$TSM_STATE/fakebin
mkdir -p "$r27_gh_bin"
cat >"$r27_gh_bin/gh" <<'EOF'
#!/usr/bin/env bash
# 只认 api --paginate .../releases?per_page=100，其余形态
# 报错——预检若退回 tags 端点，本样本直接红。
case " $* " in
  *" api --paginate "*"releases?per_page=100"*) ;;
  *) echo "fake gh: unexpected args: $*" >&2; exit 3 ;;
esac
if [[ -n ${FAKE_GH_FAIL:-} ]]; then
  echo "HTTP 500 Internal Server Error" >&2
  exit 1
fi
cat "$FAKE_GH_FIXTURE"
EOF
chmod +x "$r27_gh_bin/gh"
r27_preflight() { # fixture文件 -> stdout+rc 经全局
  local fixture=$1
  r27_out=$(PATH="$r27_gh_bin:$PATH" FAKE_GH_FIXTURE="$fixture" \
    GITHUB_REPOSITORY=owner/repo GITHUB_REF_NAME=v0.1.0 \
    GH_TOKEN=fake bash .github/scripts/release-preflight.sh 2>&1) &&
    r27_rc=0 || r27_rc=$?
}
# 无同 tag -> none 放行
printf '[{"tag_name":"v0.0.9","draft":false,"assets":[{"name":"a"}]}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检无同tag放行none" "0:none" "$r27_rc:$r27_out"
# 空 draft -> draft-empty 放行
printf '[{"tag_name":"v0.1.0","draft":true,"assets":[]}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检空draft放行" "0:draft-empty" "$r27_rc:$r27_out"
# draft 预存附件 -> 拒绝（旧 tags 端点看不见 draft 的死分支）
printf '[{"tag_name":"v0.1.0","draft":true,"assets":[{"name":"evil.tar.gz"}]}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检draft预存附件拒绝" 1 "$r27_rc"
check_contains "预检draft预存附件明说" "预存附件" "$r27_out"
# 已发布 -> 拒绝防 clobber
printf '[{"tag_name":"v0.1.0","draft":false,"assets":[]}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检已发布拒绝" 1 "$r27_rc"
check_contains "预检已发布明说" "已发布" "$r27_out"
# 已发布 + 空 draft 并存 -> 仍拒绝（逐个判定不被 draft 洗白）
printf '[{"tag_name":"v0.1.0","draft":true,"assets":[]},{"tag_name":"v0.1.0","draft":false,"assets":[]}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检已发布与draft并存拒绝" 1 "$r27_rc"
# 分页：同 tag 在第二页（--paginate 多数组相接）也要查到
printf '[{"tag_name":"v0.0.9","draft":false,"assets":[]}][{"tag_name":"v0.1.0","draft":true,"assets":[{"name":"x"}]}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检分页第二页draft附件拒绝" 1 "$r27_rc"
# tag 前缀同形不误伤：v0.1.0-rc1 已发布不挡 v0.1.0
printf '[{"tag_name":"v0.1.0-rc1","draft":false,"assets":[{"name":"a"}]}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检tag精确匹配不误伤" "0:none" "$r27_rc:$r27_out"
# 查询失败 -> 退出 2 fail-closed，不按不存在放行
r27_out=$(PATH="$r27_gh_bin:$PATH" FAKE_GH_FAIL=1 \
  FAKE_GH_FIXTURE="$TSM_STATE/rel.json" \
  GITHUB_REPOSITORY=owner/repo GITHUB_REF_NAME=v0.1.0 \
  GH_TOKEN=fake bash .github/scripts/release-preflight.sh 2>&1) &&
  r27_rc=0 || r27_rc=$?
check "预检查询失败fail-closed" 2 "$r27_rc"
# 畸形 JSON / 字段类型异常 -> 退出 2
printf 'not json' >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检畸形JSON拒绝" 2 "$r27_rc"
printf '[{"tag_name":"v0.1.0","draft":"yes","assets":[]}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检draft类型异常拒绝" 2 "$r27_rc"
printf '[{"tag_name":"v0.1.0","draft":true}]' \
  >"$TSM_STATE/rel.json"
r27_preflight "$TSM_STATE/rel.json"
check "预检assets缺失拒绝" 2 "$r27_rc"
# workflow 口径：--verify-tag 与 persist-credentials 收紧
r27_rel_yml=$(cat .github/workflows/release.yml)
check_contains "release create带verify-tag" \
  "gh release create \"\$GITHUB_REF_NAME\" --draft --verify-tag" \
  "$r27_rel_yml"
check_not_contains "release不再走tags端点" \
  "releases/tags/" "$r27_rel_yml"
check_contains "release不持久化凭据" \
  "persist-credentials: false" "$r27_rel_yml"
r27_ci_yml=$(cat .github/workflows/ci.yml)
check_contains "ci不持久化凭据" \
  "persist-credentials: false" "$r27_ci_yml"


# --- 中危 13（第二段）：CI 签名门禁口径 ---
# 真 git 仓库 + 真 SSH 签名样本，验
# .github/scripts/verify-main-signatures.sh 与
# CONTRIBUTING/维护者签名.md 口径一致。
r27_root=$PWD
r27_gate=$TSM_STATE/gate
mkdir -p "$r27_gate/repo/docs"
ssh-keygen -t ed25519 -N '' -C old -f "$r27_gate/old" -q
ssh-keygen -t ed25519 -N '' -C new -f "$r27_gate/new" -q
r27_git() {
  GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t \
  GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t \
    git -C "$r27_gate/repo" "$@"
}
r27_commit() { # key|none message
  local key=$1 msg=$2
  echo "$msg $RANDOM" >>"$r27_gate/repo/f"
  r27_git add -A
  if [[ $key == none ]]; then
    r27_git commit -qm "$msg"
  else
    r27_git -c gpg.format=ssh -c "user.signingkey=$r27_gate/$key" \
      -c commit.gpgsign=true commit -qm "$msg"
  fi
}
r27_gate_run() { # before -> r27_rc/r27_out
  r27_out=$(cd "$r27_gate/repo" && BEFORE=$1 \
    bash "$r27_root/.github/scripts/verify-main-signatures.sh" \
    2>&1) && r27_rc=0 || r27_rc=$?
}
r27_git init -q -b main
# 无 allowed-signers：警告跳过 rc0（首个签名版本前）
r27_commit none base
r27_base=$(r27_git rev-parse HEAD)
r27_gate_run "$r27_base"
check "门禁无signers警告跳过" 0 "$r27_rc"
check_contains "门禁无signers明说未启用" "未启用" "$r27_out"
# 首次引入：before 无 signers、当前树有，引入提交须新钥匙签
printf 'maintainer %s\n' "$(cat "$r27_gate/old.pub")" \
  >"$r27_gate/repo/docs/maintainer-allowed-signers"
r27_commit old introduce-signers
r27_intro=$(r27_git rev-parse HEAD)
r27_gate_run "$r27_base"
check "门禁首次引入旧钥匙签通过" 0 "$r27_rc"
# 普通 push 区间含未签名提交 -> 红
r27_commit none unsigned
r27_gate_run "$r27_intro"
check "门禁区间未签名拒绝" 1 "$r27_rc"
r27_git reset -q --hard "$r27_intro"
r27_commit old signed-ok
r27_signed=$(r27_git rev-parse HEAD)
r27_gate_run "$r27_intro"
check "门禁区间全签名通过" 0 "$r27_rc"
# 轮换错误顺序：直接用新钥匙签加新行提交 -> 红
# （before 树只有旧钥匙，有意设计）
printf 'maintainer %s\n' "$(cat "$r27_gate/new.pub")" \
  >>"$r27_gate/repo/docs/maintainer-allowed-signers"
r27_commit new rotate-wrong-order
r27_gate_run "$r27_signed"
check "门禁轮换新钥匙先行拒绝" 1 "$r27_rc"
r27_git reset -q --hard "$r27_signed"
# 轮换正确顺序：旧钥匙签追加新行 -> 过；之后新钥匙签 -> 过
printf 'maintainer %s\n' "$(cat "$r27_gate/new.pub")" \
  >>"$r27_gate/repo/docs/maintainer-allowed-signers"
r27_commit old rotate-step1
r27_rot1=$(r27_git rev-parse HEAD)
r27_gate_run "$r27_signed"
check "门禁轮换旧钥匙引入新行通过" 0 "$r27_rc"
r27_commit new rotate-step2
r27_gate_run "$r27_rot1"
check "门禁轮换后新钥匙签名通过" 0 "$r27_rc"
# 强推改写：before 非祖先、历史中段埋未签名、HEAD 已签名
# -> 红（旧口径只验 HEAD 会放行）
r27_before_force=$(r27_git rev-parse HEAD)
r27_git reset -q --hard "$r27_rot1"
r27_commit none buried-unsigned
r27_commit new signed-tip
r27_gate_run "$r27_before_force"
check "门禁强推埋未签名拒绝" 1 "$r27_rc"
check_contains "门禁强推明说口径" "强推" "$r27_out"
# 强推改写但新引入提交全签名 -> 过
r27_git reset -q --hard "$r27_rot1"
r27_commit new rewritten-signed
r27_gate_run "$r27_before_force"
check "门禁强推全签名通过" 0 "$r27_rc"
# 首推：before 全零只验 HEAD 并警告；HEAD 未签名 -> 红
r27_gate_run 0000000000000000000000000000000000000000
check "门禁首推签名HEAD通过" 0 "$r27_rc"
check_contains "门禁首推警告局限" "只能验 HEAD" "$r27_out"
r27_commit none unsigned-tip
r27_gate_run 0000000000000000000000000000000000000000
check "门禁首推未签名HEAD拒绝" 1 "$r27_rc"

r27_git -c gpg.format=ssh -c "user.signingkey=$r27_gate/new" \
  tag -s v0.3.0 -m release-fixture
r27_tag_object=$(r27_git rev-parse refs/tags/v0.3.0)
r27_git -c tag.gpgsign=false tag v0.3.1
r27_git -c gpg.format=ssh -c "user.signingkey=$r27_gate/new" \
  tag -s v0.3.2 "$r27_intro" -m wrong-commit
r27_git -c tag.gpgsign=false tag -a v0.3.3 -m unsigned-tag
git init -q --bare -b main "$r27_gate/release.git"
r27_git remote add release-fixture "$r27_gate/release.git"
r27_git push -q release-fixture HEAD:refs/heads/main \
  refs/tags/v0.3.0 refs/tags/v0.3.1 refs/tags/v0.3.2 refs/tags/v0.3.3
git clone -q "$r27_gate/release.git" "$r27_gate/release-clone"
r27_fetch_release() {
  r27_out=$(cd "$r27_gate/release-clone" && GH_TOKEN='' GITHUB_REF_NAME=$1 \
    bash "$r27_root/.github/scripts/release-fetch-tag.sh" 2>&1) \
    && r27_rc=0 || r27_rc=$?
}
r27_fetch_release v0.3.0
check "发布完整签名tag抓取通过" 0 "$r27_rc"
git -C "$r27_gate/release-clone" update-ref refs/tags/v0.3.0 HEAD
r27_fetch_release v0.3.0
check "发布commit引用恢复通过" 0 "$r27_rc"
check "发布恢复原始tag对象" "$r27_tag_object" \
  "$(git -C "$r27_gate/release-clone" rev-parse refs/tags/v0.3.0)"
rc=0; git -C "$r27_gate/release-clone" -c gpg.format=ssh \
  -c gpg.ssh.allowedSignersFile=docs/maintainer-allowed-signers \
  verify-tag v0.3.0 >/dev/null 2>&1 || rc=$?
check "发布恢复后真实验签通过" 0 "$rc"
for r27_tag in v0.3.1 v0.3.2 v0.3.4 v0.03.0 ''; do
  r27_fetch_release "$r27_tag"
  check "发布拒绝轻量或异提交或缺失或非法tag[$r27_tag]" \
    1 "$((r27_rc != 0))"
done
r27_fetch_release v0.3.3
rc=0; git -C "$r27_gate/release-clone" -c gpg.format=ssh \
  -c gpg.ssh.allowedSignersFile=docs/maintainer-allowed-signers \
  verify-tag v0.3.3 >/dev/null 2>&1 || rc=$?
check "发布未签名tag仍被原验签门拒绝" 1 "$((r27_rc == 0 && rc != 0))"
git -C "$r27_gate/release-clone" remote set-url origin "$r27_gate/missing.git"
r27_fetch_release v0.3.0
check "发布拉取失败不采信缓存tag" 1 "$((r27_rc != 0))"
check_contains "发布workflow执行完整tag拉取" \
  'bash .github/scripts/release-fetch-tag.sh' "$r27_rel_yml"


# --- 低危（第二段）：dry-run 过期 pending 报告口径 ---
# 过期 pending：readonly 门返回 2 专指此类，正式 lock
# 先回滚判定可继续，不报「将被拒绝」假阴性；dry-run
# 仍只读、退出码非零、不按全部通过计。
tsm_guard_write_state iptables 1 0 pending test
r27_state_before=$(cat "$TSM_GUARD_STATE")
rc=0; out_text=$(_tsm_lock_status_gate readonly 2>&1) || rc=$?
check "readonly门过期pending返回2" 2 "$rc"
check_contains "readonly门明说已过期" "已过期" "$out_text"
check_contains "readonly门明说回滚后可继续" \
  "回滚成功后可继续" "$out_text"
(
  _tsm_lock_other_backend_gate() { return 0; }
  _tsm_lock_preflight_extra() { return 0; }
  _tsm_guard_exec_precheck() { return 0; }
  tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
  rc=0; out_text=$(tsm_lock --dry-run 2>&1) || rc=$?
  [[ $rc == 1 ]] || exit 1
  [[ $out_text == *"不是必然被拒绝"* ]] || exit 1
  [[ $out_text != *"guard 状态门拒绝"* ]] || exit 1
  [[ $out_text != *"预检全部通过"* ]] || exit 1
) && echo "ok - dry-run过期pending不报将被拒绝" || {
  echo "FAIL - dry-run过期pending不报将被拒绝"; fail=1; }
check "dry-run过期pending状态不变" "$r27_state_before" \
  "$(cat "$TSM_GUARD_STATE")"
# 损坏 pending（deadline 畸形）同样返回 2 且明说损坏
tsm_guard_write_state iptables abc 0 pending test
rc=0; out_text=$(_tsm_lock_status_gate readonly 2>&1) || rc=$?
check "readonly门损坏pending返回2" 2 "$rc"
check_contains "readonly门明说损坏" "损坏" "$out_text"
# 真拒绝（confirmed）口径不变：返回 1、dry-run 报将被拒绝
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0; _tsm_lock_status_gate readonly >/dev/null 2>&1 || rc=$?
check "readonly门confirmed返回1" 1 "$rc"
(
  _tsm_lock_other_backend_gate() { return 0; }
  _tsm_lock_preflight_extra() { return 0; }
  _tsm_guard_exec_precheck() { return 0; }
  tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
  rc=0; out_text=$(tsm_lock --dry-run 2>&1) || rc=$?
  [[ $rc == 1 && $out_text == *"正式 lock 将被拒绝"* ]] || exit 1
) && echo "ok - dry-run confirmed仍报将被拒绝" || {
  echo "FAIL - dry-run confirmed仍报将被拒绝"; fail=1; }


# --- 低危（第二段）：uninstall 孤儿 timer/worker 清理 ---
# 状态记录丢失的 nohup worker：cmdline 精确为本安装
# 路径 manager + _guard-rollback，孤儿清理须杀掉；
# 他处路径同名 worker 不碰。
bash -c 'exec -a "$1 _guard-rollback iptables 60" sleep 30' \
  _ "$TSM_SCRIPTS_DIR/tvm-manager.sh" &
r27_orphan=$!
bash -c 'exec -a "$1 _guard-rollback iptables 60" sleep 30' \
  _ "/opt/other/scripts/tvm-manager.sh" &
r27_foreign=$!
sleep 0.2
rc=0; _tsm_guard_stop_orphan_timers || rc=$?
check "孤儿清理返回成功" 0 "$rc"
sleep 0.2
if kill -0 "$r27_orphan" 2>/dev/null &&
   [[ $(awk '{print $3}' "/proc/$r27_orphan/stat" 2>/dev/null) != Z ]]; then
  r27_orphan_alive=1
else
  r27_orphan_alive=0
fi
check "孤儿worker被杀" 0 "$r27_orphan_alive"
if kill -0 "$r27_foreign" 2>/dev/null; then
  r27_foreign_alive=1
else
  r27_foreign_alive=0
fi
check "他处安装worker不误杀" 1 "$r27_foreign_alive"
kill "$r27_orphan" "$r27_foreign" 2>/dev/null || true
wait "$r27_orphan" 2>/dev/null || true
wait "$r27_foreign" 2>/dev/null || true
# systemd 侧：假 systemctl 二进制（tsm_timeout 经
# timeout 执行，函数覆写不可见）模拟 stop 后 timer
# 仍在场 -> fail-closed 返回 1；不在场 -> 0；查失败 -> 1。
mkdir -p "$TSM_STATE/fakebin2"
cat >"$TSM_STATE/fakebin2/systemctl" <<'EOF'
#!/usr/bin/env bash
case " $* " in
  *" list-timers "*)
    case ${FAKE_SYSTEMCTL_MODE:-} in
      present)
        printf 'Mon 2026-01-01 00:00:00 UTC 1min left - - tsm-guard-rollback-window-123-456.timer tsm-guard-rollback-window-123-456.service\n'
        ;;
      fail) exit 1 ;;
      *) printf '' ;;
    esac
    ;;
  *) exit 0 ;;
esac
EOF
chmod +x "$TSM_STATE/fakebin2/systemctl"
for r27_mode in present empty fail; do
  (
    tsm_systemd_available() { return 0; }
    export PATH="$TSM_STATE/fakebin2:$PATH"
    export FAKE_SYSTEMCTL_MODE=$r27_mode
    rc=0; _tsm_guard_stop_orphan_timers >/dev/null 2>&1 || rc=$?
    case $r27_mode in
      empty) [[ $rc == 0 ]] || exit 1 ;;
      *) [[ $rc == 1 ]] || exit 1 ;;
    esac
  ) && echo "ok - 孤儿timer systemd模式$r27_mode" || {
    echo "FAIL - 孤儿timer systemd模式$r27_mode"; fail=1; }
done


# --- 低危（第二段）：poison 多毒全报 ---
# 跨作用域：service.d 与 timer.d 各一毒，顶层扫描一次
# 报全两个肇事文件，不再修一个露一个。
mkdir -p "$TSM_STATE/systemd/service.d" \
  "$TSM_STATE/systemd/timer.d"
printf '[Service]\nNice=19\n' \
  >"$TSM_STATE/systemd/service.d/10-bad.conf"
printf '[Timer]\nAccuracySec=1h\n' \
  >"$TSM_STATE/systemd/timer.d/10-bad.conf"
rc=0; _tsm_guard_boot_dropins_present \
  "$TSM_STATE/systemd" || rc=$?
check "多毒顶层判poison" 0 "$rc"
check_contains "多毒报service.d肇事" "service.d/10-bad.conf" \
  "$_TSM_GUARD_POISON_REASON"
check_contains "多毒报timer.d肇事" "timer.d/10-bad.conf" \
  "$_TSM_GUARD_POISON_REASON"
check_contains "多毒suffix含两处" "timer.d/10-bad.conf" \
  "$(_tsm_guard_poison_suffix)"
# 同作用域多危险键一次报全
printf '[Service]\nNice=19\nCPUWeight=1\n' \
  >"$TSM_STATE/systemd/service.d/10-bad.conf"
rm -rf "$TSM_STATE/systemd/timer.d"
rc=0; _tsm_guard_boot_dropins_present \
  "$TSM_STATE/systemd" || rc=$?
check "同作用域多键判poison" 0 "$rc"
check_contains "多键报Nice" "Nice=19" \
  "$_TSM_GUARD_POISON_REASON"
check_contains "多键报CPUWeight" "CPUWeight=1" \
  "$_TSM_GUARD_POISON_REASON"
# 修净后重扫不挂旧定位（跨扫描不残留口径不变）
printf '[Service]\nNice=-5\n' \
  >"$TSM_STATE/systemd/service.d/10-bad.conf"
rc=0; _tsm_guard_boot_dropins_present \
  "$TSM_STATE/systemd" || rc=$?
check "多毒修净后安全" 1 "$rc"
check "多毒修净后定位清除" "" "$_TSM_GUARD_POISON_REASON"
rm -rf "$TSM_STATE/systemd"
# note 上限与去重：重复不累积，超 10 条合并省略说明
_TSM_GUARD_POISON_REASON=""
_tsm_guard_poison_note "dup"
_tsm_guard_poison_note "dup"
check "poison note去重" "dup" "$_TSM_GUARD_POISON_REASON"
for r27_i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  _tsm_guard_poison_note "poison-$r27_i"
done
check_contains "poison note超限省略说明" "另有更多毒化点" \
  "$_TSM_GUARD_POISON_REASON"
r27_lines=$(printf '%s\n' "$_TSM_GUARD_POISON_REASON" | grep -c .)
check "poison note行数有界" 11 "$r27_lines"
_TSM_GUARD_POISON_REASON=""


# --- 低危（第二段）：facts 地址校验 ---
mkdir -p "$TSM_STATE/fakebin3"
cat >"$TSM_STATE/fakebin3/tailscale" <<'EOF'
#!/usr/bin/env bash
case " $* " in
  *" status --json "*) printf '%s' "$FAKE_TS_JSON" ;;
  *" ip -4 "*) printf '%s\n' "${FAKE_TS_IP4:-}" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$TSM_STATE/fakebin3/tailscale"
r27_facts() { # json
  PATH="$TSM_STATE/fakebin3:$PATH" FAKE_TS_JSON=$1 \
    tsm_tailscale_facts
}
# 畸形地址一律 facts_error，不进 tailnet_ips
for r27_bad in '999.1.1.1' '100.101.102.103,evil' \
    '100.101.102.103 ' 'fd7a:115c:a1e0::1%tailscale0' \
    'fd7a:115c:a1e0::invalid' '0100.101.102.103' ''; do
  r27_out=$(r27_facts "{\"BackendState\":\"Running\",\"Self\":{\"Online\":true,\"KeyExpiry\":\"0001-01-01T00:00:00Z\",\"TailscaleIPs\":[\"$r27_bad\"]}}")
  check_contains "facts畸形地址拒绝[$r27_bad]" \
    "facts_error	1" "$r27_out"
done
# v6 展开形规范化 + 去重 + tailnet_ip 优先 v4
r27_out=$(r27_facts '{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":"0001-01-01T00:00:00Z","TailscaleIPs":["fd7a:115c:a1e0:0000:0000:0000:0000:0104","100.101.102.104","100.101.102.104"]}}')
check "facts tailnet_ip优先v4" "100.101.102.104" \
  "$(tsm_fact_get tailnet_ip <<<"$r27_out")"
check "facts地址规范化去重" \
  "fd7a:115c:a1e0::104,100.101.102.104" \
  "$(tsm_fact_get tailnet_ips <<<"$r27_out")"
# 合法公网地址不误拒（类别判定在消费方，facts 只查形态）
r27_out=$(r27_facts '{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":"0001-01-01T00:00:00Z","TailscaleIPs":["203.0.113.7"]}}')
check_not_contains "facts合法公网不误拒" "facts_error" \
  "$r27_out"

rm -rf "$TSM_STATE"
exit $fail
