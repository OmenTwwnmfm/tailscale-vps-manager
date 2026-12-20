#!/usr/bin/env bash
# 第三十五轮回归：第34轮复审残留 M1——证据失败
# 预检终局路径不武装计时、不 ensure boot units，
# 重启场景自动回滚出口丢失、日志误导等待。矩阵：
# 预检终局×六种剥字段形态/武装失败/ensure 失败/
# 写盘后拒/重复 timer 键；低危：状态门 rc=2 信号
# 被 uninstall 失败降级吞掉、repair 计时死亡文案。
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
    echo "FAIL - $1: 不应包含[$2] 实际[$3]"; fail=1; fi
}

r35_snap() {
  {
    printf '# tsm firewall snapshot v4 backend=iptables time=2026-01-01T00:00:00+00:00\n'
    printf '# state=pre-lock\n# backend=iptables\n'
    printf '# generation=gen-35-p\n'
    cat <<'EOF2'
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
EOF2
  } >"$TSM_FW_SNAPSHOT"
  chmod 600 "$TSM_FW_SNAPSHOT"
}
r35_pending_good() {
  rm -f "$TSM_GUARD_STATE"
  r35_snap
  printf '' >"$TSM_GUARD_STATE.baseline"
  chmod 600 "$TSM_GUARD_STATE.baseline"
  local sh bh deadline
  sh=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
  bh=$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")
  deadline=$(( $(date +%s) + 600 ))
  tsm_guard_write_state iptables "$deadline" 111 pending \
    nohup 1000000000 1000000000 100 gen-35-p "$sh" "$bh"
}
r35_strip() {
  case $1 in
    gen) sed -i 's/^generation=.*/generation=/' \
      "$TSM_GUARD_STATE" ;;
    snap) sed -i 's/^snapshot_sha256=.*/snapshot_sha256=/' \
      "$TSM_GUARD_STATE" ;;
    both)
      sed -i 's/^generation=.*/generation=/' \
        "$TSM_GUARD_STATE"
      sed -i 's/^snapshot_sha256=.*/snapshot_sha256=/' \
        "$TSM_GUARD_STATE" ;;
    badgen) sed -i 's/^generation=.*/generation=bad gen!/' \
      "$TSM_GUARD_STATE" ;;
    badsnap) sed -i 's/^snapshot_sha256=.*/snapshot_sha256=xyz/' \
      "$TSM_GUARD_STATE" ;;
    badfmt) sed -i 's/^state_format=.*/state_format=9/' \
      "$TSM_GUARD_STATE" ;;
  esac
}
tsm_guard_install_boot_units >/dev/null 2>&1
# bootcheck 入口：武装/ensure 计数落文件。环境变量
# R35_ARM_FAIL/R35_ENSURE_FAIL/R35_WRITE_FAIL 注入失败。
r35_boot() {
  (
    tsm_guard_lock_intact() { return 0; }
    tsm_confirm_ss_established() {
      printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    }
    tsm_guard_start_timer() {
      local n=0
      [[ -f $TSM_STATE/arm-count ]] &&
        n=$(cat "$TSM_STATE/arm-count")
      printf '%s\n' "$((n + 1))" >"$TSM_STATE/arm-count"
      [[ ${R35_ARM_FAIL:-0} == 1 ]] && return 1
      printf 'test 4242'
    }
    _tsm_guard_bootcheck_ensure_units() {
      local n=0
      [[ -f $TSM_STATE/ensure-count ]] &&
        n=$(cat "$TSM_STATE/ensure-count")
      printf '%s\n' "$((n + 1))" >"$TSM_STATE/ensure-count"
      [[ ${R35_ENSURE_FAIL:-0} == 1 ]] && return 1
      return 0
    }
    if [[ ${R35_WRITE_FAIL:-0} == 1 ]]; then
      tsm_guard_write_state() { return 1; }
    fi
    tsm_guard_bootcheck
  )
}
r35_count() {
  if [[ -f $TSM_STATE/$1-count ]]; then
    cat "$TSM_STATE/$1-count"
  else
    printf '0'
  fi
}
r35_reset_counts() {
  printf '0\n' >"$TSM_STATE/arm-count"
  printf '0\n' >"$TSM_STATE/ensure-count"
}

# --- M1 预检终局×六种剥字段形态 ---
for r35_form in gen snap both badgen badsnap badfmt; do
  r35_pending_good
  r35_strip "$r35_form"
  r35_deadline_before=$(tsm_guard_read deadline_epoch)
  r35_gen_before=$(grep '^generation=' "$TSM_GUARD_STATE")
  r35_reset_counts
  rc=0; out_text=$(r35_boot 2>&1) || rc=$?
  check "35 剥$r35_form终局2" 2 "$rc"
  check "35 剥$r35_form武装一次" 1 "$(r35_count arm)"
  check "35 剥$r35_form ensure一次" 1 "$(r35_count ensure)"
  check "35 剥$r35_form timer记录更新kind" test \
    "$(tsm_guard_read timer_kind)"
  check "35 剥$r35_form timer记录更新pid" 4242 \
    "$(tsm_guard_read timer_pid)"
  check "35 剥$r35_form deadline不变" \
    "$r35_deadline_before" "$(tsm_guard_read deadline_epoch)"
  check "35 剥$r35_form证据行不变" "$r35_gen_before" \
    "$(grep '^generation=' "$TSM_GUARD_STATE")"
  check_contains "35 剥$r35_form日志明说已武装" \
    "已重新武装" "$out_text"
  check_not_contains "35 剥$r35_form日志不称不武装" \
    "不重新武装" "$out_text"
  # 复跑：再武装一次（停旧口径在 start_timer 内），
  # 仍终局 2 不成 rc=1 循环。
  rc=0; out_text=$(r35_boot 2>&1) || rc=$?
  check "35 剥$r35_form复跑终局2" 2 "$rc"
  check "35 剥$r35_form复跑再武装一次" 2 "$(r35_count arm)"
done
# 武装失败：仍 ensure、rc=1 退避、日志不称等待。
r35_pending_good
r35_strip gen
r35_reset_counts
rc=0; out_text=$(R35_ARM_FAIL=1 r35_boot 2>&1) || rc=$?
check "35 武装失败rc1退避" 1 "$rc"
check "35 武装失败仍ensure" 1 "$(r35_count ensure)"
check_contains "35 武装失败明说出口未确认" \
  "出口未确认" "$out_text"
check_not_contains "35 武装失败不称等待自动回滚" \
  "等待自动回滚" "$out_text"
# ensure 失败：计时已武装、rc=1、日志明说重启出口
# 未确认。
r35_pending_good
r35_strip snap
r35_reset_counts
rc=0; out_text=$(R35_ENSURE_FAIL=1 r35_boot 2>&1) || rc=$?
check "35 ensure失败rc1退避" 1 "$rc"
check "35 ensure失败已武装" 1 "$(r35_count arm)"
check_contains "35 ensure失败明说重启出口未确认" \
  "重启出口未确认" "$out_text"
check "35 ensure失败timer记录更新" 4242 \
  "$(tsm_guard_read timer_pid)"
# 写盘后拒（预检未覆盖形态）：证据失败（基线
# 篡改）+ write_state 失败，同样 ensure+记录更新。
r35_pending_good
printf '100.64.0.2 50000 100.101.102.103 22 sshd\n' \
  >>"$TSM_GUARD_STATE.baseline"
r35_reset_counts
rc=0; out_text=$(R35_WRITE_FAIL=1 r35_boot 2>&1) || rc=$?
check "35 写盘后拒终局2" 2 "$rc"
check "35 写盘后拒武装一次" 1 "$(r35_count arm)"
check "35 写盘后拒ensure一次" 1 "$(r35_count ensure)"
check "35 写盘后拒timer记录更新" 4242 \
  "$(tsm_guard_read timer_pid)"
# 重复 timer 键：更新后 canonical 唯一，读回新值。
r35_pending_good
r35_strip gen
printf 'timer_pid=999\ntimer_kind=nohup\n' >>"$TSM_GUARD_STATE"
r35_reset_counts
rc=0; out_text=$(r35_boot 2>&1) || rc=$?
check "35 重复timer键终局2" 2 "$rc"
check "35 重复timer键pid唯一" 1 \
  "$(grep -c '^timer_pid=' "$TSM_GUARD_STATE")"
check "35 重复timer键kind唯一" 1 \
  "$(grep -c '^timer_kind=' "$TSM_GUARD_STATE")"
check "35 重复timer键读回新pid" 4242 \
  "$(tsm_guard_read timer_pid)"

# --- 低危1 状态门信号不被 uninstall 失败吞掉 ---
r35_gate() { # uninstall_rc
  (
    export R35_UNINSTALL_RC=$1
    tsm_fw_restore() { return 0; }
    tsm_guard_uninstall_boot_units() {
      return "$R35_UNINSTALL_RC"
    }
    _tsm_lock_status_gate
  )
}
r35_expire() {
  sed -i "s/^deadline_epoch=.*/deadline_epoch=$(( $(date +%s) - 10 ))/" \
    "$TSM_GUARD_STATE"
}
r35_pending_good
r35_strip gen
r35_expire
rc=0; out_text=$(r35_gate 1 2>&1) || rc=$?
check "35 证据坏卸载失败状态门拒绝" 1 "$rc"
check_contains "35 证据坏卸载失败明说拒绝lock" \
  "拒绝本次 lock" "$out_text"
check "35 证据坏卸载失败状态rolled-back" rolled-back \
  "$(tsm_guard_read status)"
r35_pending_good
r35_expire
rc=0; out_text=$(r35_gate 1 2>&1) || rc=$?
check "35 证据好卸载失败状态门拒绝" 1 "$rc"
check_not_contains "35 证据好卸载失败不称终局" \
  "终局失败" "$out_text"
r35_pending_good
r35_expire
rc=0; out_text=$(r35_gate 0 2>&1) || rc=$?
check "35 证据好卸载成功状态门放行" 0 "$rc"
check_contains "35 状态门输出rolled-back" \
  "rolled-back" "$out_text"

# --- 低危2 repair 计时死亡文案分流 ---
r35_repair() { # intact alive reapply_rc
  (
    export R35_INTACT=$1 R35_ALIVE=$2 R35_REAPPLY_RC=${3:-0}
    tsm_fw_residual_present() { return 1; }
    tsm_guard_reapply_lock() { return 0; }
    tsm_guard_lock_intact() { [[ $R35_INTACT == 1 ]]; }
    _tsm_guard_timer_alive() { [[ $R35_ALIVE == 1 ]]; }
    _tsm_guard_pending_reapply() {
      return "$R35_REAPPLY_RC"
    }
    tsm_confirm_ss_established() {
      printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    }
    tsm_repair
  )
}
r35_pending_legacy() {
  rm -f "$TSM_GUARD_STATE"
  r35_snap
  sed -i '/^# generation=/d' "$TSM_FW_SNAPSHOT"
  printf '' >"$TSM_GUARD_STATE.baseline"
  chmod 600 "$TSM_GUARD_STATE.baseline"
  local deadline
  deadline=$(( $(date +%s) + 600 ))
  tsm_guard_write_state iptables "$deadline" 0 pending \
    test 1000000000 1000000000 100 "" "" ""
}
r35_pending_legacy
rc=0; out_text=$(r35_repair 1 0 2>&1) || rc=$?
check "35 legacy计时死亡repair拒绝" 1 "$rc"
check_contains "35 legacy计时死亡明说不会自动回滚" \
  "不会自动回滚" "$out_text"
check_not_contains "35 legacy计时死亡不称等待" \
  "等待自动回滚" "$out_text"
r35_pending_legacy
rc=0; out_text=$(r35_repair 0 1 2>&1) || rc=$?
check_contains "35 legacy计时存活称等待" \
  "等待自动回滚" "$out_text"
r35_pending_good
rc=0; out_text=$(r35_repair 0 0 1 2>&1) || rc=$?
check "35 reapply失败计时死亡rc1" 1 "$rc"
check_contains "35 reapply失败计时死亡明说不会" \
  "不会自动回滚" "$out_text"
check_not_contains "35 reapply失败计时死亡不称等待" \
  "等待自动回滚" "$out_text"
r35_pending_good
rc=0; out_text=$(r35_repair 0 1 1 2>&1) || rc=$?
check_contains "35 reapply失败计时存活称等待" \
  "等待自动回滚" "$out_text"

rm -rf "$TSM_STATE"
if ((fail)); then
  echo "test-round35: 有失败断言"
  exit 1
fi
echo "test-round35: 全部通过"
