#!/usr/bin/env bash
# 第三十四轮回归：第33轮复审残留——剥
# generation/snapshot_sha256 保留 state_format=2
# 时防降级拒绝写入使全零不落盘、bootcheck 每次
# rc=1 循环重武装；legacy pending 经 repair 漂移
# 重应用报成功却制造不可 confirm 状态；真实
# not-found 组合 inactive/4 矩阵缺失（未装
# nftables 机器假阳性警告）。矩阵：证据失败×
# 写盘结果、repair×证据形态、unit 状态真实组合。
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

r34_snap() { # generation(空=legacy 无代次行)
  {
    printf '# tsm firewall snapshot v4 backend=iptables time=2026-01-01T00:00:00+00:00\n'
    printf '# state=pre-lock\n# backend=iptables\n'
    [[ -n $1 ]] && printf '# generation=%s\n' "$1"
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
# 证据完好 pending（state_format=2 三证据齐全）。
r34_pending_good() {
  rm -f "$TSM_GUARD_STATE"
  r34_snap gen-34-p
  printf '' >"$TSM_GUARD_STATE.baseline"
  chmod 600 "$TSM_GUARD_STATE.baseline"
  local sh bh deadline
  sh=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
  bh=$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")
  deadline=$(( $(date +%s) + 600 ))
  tsm_guard_write_state iptables "$deadline" 0 pending \
    test 1000000000 1000000000 100 gen-34-p "$sh" "$bh"
}
# legacy pending：无标记、无任何证据痕迹（快照
# 无 generation 行、状态三证据全空）。
r34_pending_legacy() {
  rm -f "$TSM_GUARD_STATE"
  r34_snap ""
  printf '' >"$TSM_GUARD_STATE.baseline"
  chmod 600 "$TSM_GUARD_STATE.baseline"
  local deadline
  deadline=$(( $(date +%s) + 600 ))
  tsm_guard_write_state iptables "$deadline" 0 pending \
    test 1000000000 1000000000 100 "" "" ""
}
printf '#!/usr/bin/env bash\nsleep 10\n' >"$TSM_STATE/r34-timer"
chmod +x "$TSM_STATE/r34-timer"
tsm_guard_install_boot_units >/dev/null 2>&1
# bootcheck 入口：规则完整、基线捕获成功；武装
# 计时计数落文件，验不循环重武装。
r34_boot() {
  (
    export TSM_GUARD_TIMER_CMD=$TSM_STATE/r34-timer
    tsm_guard_lock_intact() { return 0; }
    tsm_confirm_ss_established() {
      printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    }
    tsm_guard_start_timer() {
      local n=0
      [[ -f $TSM_STATE/arm-count ]] &&
        n=$(cat "$TSM_STATE/arm-count")
      printf '%s\n' "$((n + 1))" >"$TSM_STATE/arm-count"
      printf 'test 4242'
    }
    tsm_guard_bootcheck
  )
}
r34_arm_count() {
  if [[ -f $TSM_STATE/arm-count ]]; then
    cat "$TSM_STATE/arm-count"
  else
    printf '0'
  fi
}

# --- 1 证据失败×写盘结果矩阵 ---
# 剥字段/畸形保留标记：防降级拒绝写入是确定性
# 失败，bootcheck 须武装一次计时+ensure 后终局
# 2（第三十五轮 M1：保到期/重启回滚出口，Prevent
# 不成环）；状态保持 pending 等 deadline 回滚。
for r34_strip in gen snap both badgen badsnap badfmt; do
  r34_pending_good
  case $r34_strip in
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
  printf '0\n' >"$TSM_STATE/arm-count"
  rc=0; out_text=$(r34_boot 2>&1) || rc=$?
  check "34 剥$r34_strip bootcheck终局2不循环" 2 "$rc"
  check "34 剥$r34_strip武装一次" 1 "$(r34_arm_count)"
  check_contains "34 剥$r34_strip证据红字" \
    "证据校验未过" "$out_text"
  check "34 剥$r34_strip仍pending等回滚" pending \
    "$(tsm_guard_read status)"
  # 再跑一次仍终局 2、再武装一次（无 rc=1 循环）。
  rc=0; out_text=$(r34_boot 2>&1) || rc=$?
  check "34 剥$r34_strip复跑仍终局2" 2 "$rc"
  check "34 剥$r34_strip复跑再武装一次" 2 "$(r34_arm_count)"
done
# 对照格：证据完好写盘成功 rc=0 武装一次；
# 证据失败但写盘可成功（基线篡改）终局 2 且
# 全零落盘（第33轮口径不回退）。
r34_pending_good
printf '0\n' >"$TSM_STATE/arm-count"
rc=0; out_text=$(r34_boot 2>&1) || rc=$?
check "34 证据完好bootcheck绿" 0 "$rc"
check "34 证据完好武装一次" 1 "$(r34_arm_count)"
r34_pending_good
printf '100.64.0.2 50000 100.101.102.103 22 sshd\n' \
  >>"$TSM_GUARD_STATE.baseline"
printf '0\n' >"$TSM_STATE/arm-count"
rc=0; out_text=$(r34_boot 2>&1) || rc=$?
check "34 基线篡改证据失败终局2" 2 "$rc"
check "34 基线篡改全零落盘" \
  "$(printf '0%.0s' {1..64})" \
  "$(tsm_guard_read baseline_sha256)"

# --- 2 repair×证据形态矩阵 ---
# legacy pending 漂移：repair 明确拒绝重应用并
# 指引出路，不报成功、不写部分证据、不武装。
r34_repair() { # intact alive
  (
    export R34_INTACT=$1 R34_ALIVE=$2
    tsm_fw_residual_present() { return 1; }
    tsm_guard_reapply_lock() { return 0; }
    tsm_guard_lock_intact() {
      [[ $R34_INTACT == 1 ]]
    }
    _tsm_guard_timer_alive() { [[ $R34_ALIVE == 1 ]]; }
    tsm_guard_start_timer() {
      local n=0
      [[ -f $TSM_STATE/arm-count ]] &&
        n=$(cat "$TSM_STATE/arm-count")
      printf '%s\n' "$((n + 1))" >"$TSM_STATE/arm-count"
      printf 'test 4242'
    }
    tsm_confirm_ss_established() {
      printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    }
    tsm_repair
  )
}
r34_pending_legacy
printf '0\n' >"$TSM_STATE/arm-count"
rc=0; out_text=$(r34_repair 0 1 2>&1) || rc=$?
check "34 legacy漂移repair拒绝" 1 "$rc"
check_contains "34 legacy漂移明说legacy" "legacy" "$out_text"
check_contains "34 legacy漂移指引出路" "unlock" "$out_text"
check_not_contains "34 legacy漂移不报成功" \
  "repair 完成" "$out_text"
check "34 legacy漂移不武装" 0 "$(r34_arm_count)"
check "34 legacy漂移不写部分证据" "" \
  "$(tsm_guard_read baseline_sha256)"
check "34 legacy漂移仍pending" pending \
  "$(tsm_guard_read status)"
# legacy timer 死亡（规则完整）同样是重应用路径，
# 同口径拒绝。
r34_pending_legacy
printf '0\n' >"$TSM_STATE/arm-count"
rc=0; out_text=$(r34_repair 1 0 2>&1) || rc=$?
check "34 legacy计时死亡repair拒绝" 1 "$rc"
check "34 legacy计时死亡不武装" 0 "$(r34_arm_count)"
# legacy 完整+存活：不重应用、不写证据，repair
# 可报就位（confirm 走 legacy 口径不死循环）。
r34_pending_legacy
rc=0; out_text=$(r34_repair 1 1 2>&1) || rc=$?
check "34 legacy完整存活repair就位" 0 "$rc"
check "34 legacy完整不写部分证据" "" \
  "$(tsm_guard_read baseline_sha256)"
# 证据完好漂移 repair 重应用成功（对照不误拒）。
r34_pending_good
printf '0\n' >"$TSM_STATE/arm-count"
rc=0; out_text=$(r34_repair 0 1 2>&1) || rc=$?
check "34 证据完好漂移repair成功" 0 "$rc"
check_contains "34 证据完好漂移repair完成文案" \
  "repair 完成" "$out_text"
# 证据剥字段 repair 预检拒绝（既有口径不回退）。
r34_pending_good
sed -i 's/^generation=.*/generation=/' "$TSM_GUARD_STATE"
rc=0; out_text=$(r34_repair 0 1 2>&1) || rc=$?
check "34 剥字段repair预检拒绝" 1 "$rc"

# --- 3 unit 状态真实组合矩阵 ---
# 真实 systemd：不存在 unit is-active 打印
# inactive 退出码 4，is-enabled 打印 not-found
# 退出码 4（本机实测）。inactive/4 须落 stage2
# 双重确认，stage2 形态决定结果；其余异常码
# 仍 unknown fail-closed。
# 第四十七轮：systemctl 经 tsm_cmd env -i 白名单，
# 函数 stub/FAKE_* 环境不进子进程，改 PATH stub
# + 控制文件驱动（状态路径写死进 stub）。
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/systemctl" <<EOF
#!/usr/bin/env bash
case "\$1" in
  is-active)
    out=\$(cat "$TSM_STATE/fake-active" 2>/dev/null)
    [[ -n \$out ]] && printf '%s\n' "\$out"
    exit "\$(cat "$TSM_STATE/fake-active-rc" 2>/dev/null || echo 0)" ;;
  is-enabled)
    out=\$(cat "$TSM_STATE/fake-enabled" 2>/dev/null)
    [[ -n \$out ]] && printf '%s\n' "\$out"
    if [[ -f "$TSM_STATE/fake-enabled-rc" ]]; then
      exit "\$(cat "$TSM_STATE/fake-enabled-rc")"
    fi
    case \$out in
      enabled|enabled-runtime|static|indirect|generated) exit 0 ;;
      not-found) exit 4 ;;
      *) exit 1 ;;
    esac ;;
esac
EOF
chmod +x "$TSM_STATE/bin/systemctl"
export PATH="$TSM_STATE/bin:$PATH"
r34_unit() { # active输出 active码 enabled输出 enabled码
  (
    printf '%s' "$1" >"$TSM_STATE/fake-active"
    printf '%s' "$2" >"$TSM_STATE/fake-active-rc"
    printf '%s' "$3" >"$TSM_STATE/fake-enabled"
    printf '%s' "$4" >"$TSM_STATE/fake-enabled-rc"
    tsm_test_mode() { return 1; }
    tsm_have() { [[ $1 == systemctl ]]; }
    tsm_timeout() { shift; "$@"; }
    _tsm_unit_state nftables.service
  )
}
check "34 inactive/4+not-found/4=not-found" not-found \
  "$(r34_unit inactive 4 not-found 4)"
check "34 inactive/4+not-found/1=not-found" not-found \
  "$(r34_unit inactive 4 not-found 1)"
check "34 inactive/4+disabled/1=disabled" disabled \
  "$(r34_unit inactive 4 disabled 1)"
check "34 inactive/4+masked/1=disabled" disabled \
  "$(r34_unit inactive 4 masked 1)"
check "34 inactive/4+enabled/0=enabled" enabled \
  "$(r34_unit inactive 4 enabled 0)"
check "34 inactive/4+static/0=enabled" enabled \
  "$(r34_unit inactive 4 static 0)"
check "34 inactive/4+空/4=unknown" unknown \
  "$(r34_unit inactive 4 "" 4)"
check "34 inactive/4+garbage/1=unknown" unknown \
  "$(r34_unit inactive 4 garbage 1)"
check "34 inactive/4+disabled/124=unknown" unknown \
  "$(r34_unit inactive 4 disabled 124)"
check "34 failed/4仍unknown" unknown \
  "$(r34_unit failed 4 not-found 4)"
check "34 inactive/42仍unknown" unknown \
  "$(r34_unit inactive 42 not-found 4)"
check "34 inactive/3+not-found/4对照" not-found \
  "$(r34_unit inactive 3 not-found 4)"
# 未装 nftables 机器：共存名单不假阳性警告。
printf 'inactive' >"$TSM_STATE/fake-active"
printf '4' >"$TSM_STATE/fake-active-rc"
printf 'not-found' >"$TSM_STATE/fake-enabled"
printf '4' >"$TSM_STATE/fake-enabled-rc"
r34_foreign=$(
  tsm_test_mode() { return 1; }
  tsm_have() { [[ $1 == systemctl ]]; }
  tsm_timeout() { shift; "$@"; }
  _tsm_foreign_fw_managers
)
check_not_contains "34 未装nftables不假阳性警告" \
  "nftables.service" "$r34_foreign"

# --- 附带低披露 ---
# lock 状态门不吞 bootcheck rc=2 信号：过期
# pending 回滚成功但证据失败终局 2 时，状态门
# 明说并拒绝本次 lock（复核后重试可继续）。
r34_pending_good
sed -i 's/^generation=.*/generation=/' "$TSM_GUARD_STATE"
sed -i "s/^deadline_epoch=.*/deadline_epoch=$(( $(date +%s) - 10 ))/" \
  "$TSM_GUARD_STATE"
rc=0
out_text=$(
  tsm_fw_restore() { return 0; }
  _tsm_lock_status_gate 2>&1
) || rc=$?
check "34 状态门不吞rc2拒绝lock" 1 "$rc"
check_contains "34 状态门明说回滚判定终局" \
  "终局" "$out_text"
# 证据日志顺序：pending 证据失败红字在重应用
# 日志之前（信号窗口内被杀证据已落日志）。
r34_pending_good
printf '100.64.0.2 50000 100.101.102.103 22 sshd\n' \
  >>"$TSM_GUARD_STATE.baseline"
printf '0\n' >"$TSM_STATE/arm-count"
rc=0; out_text=$(r34_boot 2>&1) || rc=$?
r34_ev_line=$(printf '%s\n' "$out_text" |
  grep -n '证据校验未过' | head -1 | cut -d: -f1)
r34_re_line=$(printf '%s\n' "$out_text" |
  grep -n '重新武装回滚计时' | head -1 | cut -d: -f1)
r34_order=bad
if [[ -n $r34_ev_line && -n $r34_re_line ]] &&
   ((r34_ev_line < r34_re_line)); then
  r34_order=ok
fi
check "34 证据红字先于重应用日志" ok "$r34_order"

rm -rf "$TSM_STATE"
if ((fail)); then
  echo "test-round34: 有失败断言"
  exit 1
fi
echo "test-round34: 全部通过"
