#!/usr/bin/env bash
# 第三十三轮回归：第32轮复审残留必修——pending
# bootcheck 证据失败时基线维度洗白（重应用刷新
# baseline_hash 使 confirm 可通过）、pending_rc=1
# 吞证据、pending_rc=2/3/4 与 deadline 过期/
# force_rollback 回滚终局不携带证据失败；unit
# 状态 is-enabled 阶段超时/报错/空输出误判
# not-found 与两阶段退出码守卫；低披露（README
# 真机未验清单、CI 注释断言量级、CONTRIBUTING
# 空 BEFORE 口径）。证据消费矩阵逐格：触发分支
# （pending_rc 0/1/2/3/4、deadline 过期、
# pending-like、deadline 远未来）× 证据完好/失败
# × 回滚成功/确定性/瞬时/卸载失败。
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

# --- A3 夹具（口径同 test-round31.sh 的 r31/r32） ---
r33_snap() { # generation
  cat >"$TSM_FW_SNAPSHOT" <<EOF2
# tsm firewall snapshot v4 backend=iptables time=2026-01-01T00:00:00+00:00
# state=pre-lock
# backend=iptables
# generation=$1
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
  chmod 600 "$TSM_FW_SNAPSHOT"
}
# pending 证据完好/失败（失败只动基线维度：基线
# 文件被改、记录哈希不变——第32轮洗白样本形态）。
r33_pending() { # deadline_offset good|bad
  r33_snap gen-33-p
  printf '' >"$TSM_GUARD_STATE.baseline"
  chmod 600 "$TSM_GUARD_STATE.baseline"
  local sh bh deadline
  sh=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
  bh=$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")
  deadline=$(( $(date +%s) + $1 ))
  tsm_guard_write_state iptables "$deadline" 0 pending \
    test 1000000000 1000000000 100 gen-33-p "$sh" "$bh"
  if [[ $2 == bad ]]; then
    printf '100.64.0.2 50000 100.101.102.103 22 sshd\n' \
      >>"$TSM_GUARD_STATE.baseline"
  fi
  printf '0\n' >"$TSM_STATE/validate-count"
}
printf '#!/usr/bin/env bash\nsleep 10\n' >"$TSM_STATE/r33-timer"
chmod +x "$TSM_STATE/r33-timer"
tsm_guard_install_boot_units >/dev/null 2>&1
# bootcheck 真实入口；触发分支与回滚结局由夹具
# 注入（goto=重应用确定性失败 pending_rc2，
# planfail=重应用瞬时失败 pending_rc3，slow=重
# 应用期间 deadline 到期 pending_rc4，ssfail=
# 基线捕获失败 pending_rc1，ensurefail=状态已写
# 后开机 unit 未就位 pending_rc1）。
r33_boot() { # trigger rollback
  (
    export R33_TRIGGER=$1 R33_ROLLBACK=$2
    export TSM_GUARD_TIMER_CMD=$TSM_STATE/r33-timer
    tsm_fw_foreign_goto_present() {
      [[ $R33_TRIGGER == goto ]] && return 0
      return 1
    }
    tsm_guard_lock_intact() {
      [[ $R33_TRIGGER == planfail ]] && return 1
      return 0
    }
    tsm_fw_reapply_plan() { return 1; }
    tsm_confirm_ss_established() {
      if [[ $R33_TRIGGER == ssfail ]]; then return 1; fi
      if [[ $R33_TRIGGER == slow ]]; then sleep 3; fi
      printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    }
    tsm_fw_restore() {
      case $R33_ROLLBACK in
        transient|deterministic) return 1 ;;
        *) return 0 ;;
      esac
    }
    if [[ $R33_ROLLBACK == deterministic ]]; then
      # 证据校验时快照校验过、回滚分类时校验不过：
      # 确定性回滚失败与证据完好可同格出现。
      eval "$(declare -f tsm_fw_snapshot_validate |
        sed '1s/^tsm_fw_snapshot_validate/r33_real_validate/')"
      tsm_fw_snapshot_validate() {
        local n
        n=$(cat "$TSM_STATE/validate-count")
        n=$((n + 1))
        printf '%s\n' "$n" >"$TSM_STATE/validate-count"
        ((n >= 2)) && return 1
        r33_real_validate "$@"
      }
    fi
    if [[ $R33_ROLLBACK == uninstallfail ]]; then
      tsm_guard_uninstall_boot_units() { return 1; }
    fi
    if [[ $R33_TRIGGER == ensurefail ]]; then
      _tsm_guard_bootcheck_ensure_units() { return 1; }
    fi
    tsm_guard_bootcheck
  )
}
r33_confirm() {
  (
    tsm_confirm_verify_channel() { printf '100.64.0.2'; }
    tsm_guard_lock_intact() { return 0; }
    tsm_systemd_available() { return 1; }
    tsm_confirm
  )
}
r33_zeros=$(printf '0%.0s' {1..64})

# pending_rc=0 × 证据完好/失败：完好绿且 confirm
# 可通过（不误拒）；失败终局 2、基线哈希全零
# 留痕、confirm 真被拒（文案与事实一致）。
r33_pending 600 good
rc=0; out_text=$(r33_boot ok success 2>&1) || rc=$?
check "33 A3 rc0证据完好bootcheck绿" 0 "$rc"
check_not_contains "33 A3 rc0证据完好无证据红字" \
  "证据校验未过" "$out_text"
check "33 A3 rc0证据完好基线哈希为实算" \
  "$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")" \
  "$(tsm_guard_read baseline_sha256)"
rc=0; out_text=$(r33_confirm 2>&1) || rc=$?
check "33 A3 证据完好confirm不误拒" 0 "$rc"
check "33 A3 证据完好confirm后confirmed" confirmed \
  "$(tsm_guard_read status)"

r33_pending 600 bad
rc=0; out_text=$(r33_boot ok success 2>&1) || rc=$?
check "33 A3 rc0证据失败bootcheck终局2" 2 "$rc"
check_contains "33 A3 rc0证据失败红字" "证据校验未过" \
  "$out_text"
check_contains "33 A3 rc0证据失败仍重应用" "重新武装" \
  "$out_text"
check "33 A3 rc0证据失败不砖仍pending" pending \
  "$(tsm_guard_read status)"
check "33 A3 rc0证据失败基线哈希全零留痕" "$r33_zeros" \
  "$(tsm_guard_read baseline_sha256)"
rc=0; out_text=$(r33_confirm 2>&1) || rc=$?
check "33 A3 证据失败confirm真被拒" 1 "$rc"
check_contains "33 A3 confirm被拒明说证据" "证据" "$out_text"
check "33 A3 confirm被拒后仍pending" pending \
  "$(tsm_guard_read status)"

# pending_rc=1 × 证据完好/失败：瞬时码不变，
# 失败时证据不被吞（至少报 evidence_out）。
for r33_ev in good bad; do
  r33_pending 600 "$r33_ev"
  rc=0; out_text=$(r33_boot ssfail success 2>&1) || rc=$?
  check "33 A3 rc1证据$r33_ev bootcheck瞬时1" 1 "$rc"
  if [[ $r33_ev == bad ]]; then
    check_contains "33 A3 rc1证据失败不吞证据" \
      "证据校验未过" "$out_text"
  else
    check_not_contains "33 A3 rc1证据完好无证据红字" \
      "证据校验未过" "$out_text"
  fi
done
# 状态已写后 ensure 失败的 rc1 同样不洗白基线。
r33_pending 600 bad
rc=0; out_text=$(r33_boot ensurefail success 2>&1) || rc=$?
check "33 A3 ensure失败rc1" 1 "$rc"
check_contains "33 A3 ensure失败证据不吞" "证据校验未过" \
  "$out_text"
check "33 A3 ensure失败基线哈希全零留痕" "$r33_zeros" \
  "$(tsm_guard_read baseline_sha256)"

# 回滚触发分支 × 证据完好/失败 × 回滚成功：
# 不阻断回滚；证据失败终局非零（2）且文案携带，
# 完好终局 0 无证据红字。
r33_trigger_setup() { # trigger evidence
  case $1 in
    goto|planfail) r33_pending 600 "$2" ;;
    slow) r33_pending 2 "$2" ;;
    expired) r33_pending -10 "$2" ;;
    farfuture) r33_pending 200000 "$2" ;;
    pendinglike)
      r33_pending 600 "$2"
      sed -i 's/^status=pending$/status=pendingX/' \
        "$TSM_GUARD_STATE" ;;
  esac
}
for r33_trig in goto planfail slow expired farfuture \
                pendinglike; do
  for r33_ev in good bad; do
    r33_trigger_setup "$r33_trig" "$r33_ev"
    rc=0; out_text=$(r33_boot "$r33_trig" success 2>&1) || rc=$?
    if [[ $r33_ev == bad ]]; then
      check "33 A3 $r33_trig证据失败回滚成功终局2" 2 "$rc"
      check_contains "33 A3 $r33_trig证据失败文案携带" \
        "证据校验未过" "$out_text"
    else
      check "33 A3 $r33_trig证据完好回滚成功终局0" 0 "$rc"
      check_not_contains "33 A3 $r33_trig证据完好无红字" \
        "证据校验未过" "$out_text"
    fi
    check "33 A3 $r33_trig证据$r33_ev已回滚" rolled-back \
      "$(tsm_guard_read status)"
    if [[ $r33_trig == slow ]]; then
      check_contains "33 A3 slow证据$r33_ev确为窗口到期" \
        "确认窗口已到期" "$out_text"
    fi
  done
done

# 回滚结局 × 证据完好/失败（deadline 过期触发）：
# 确定性失败终局 2、瞬时失败保留 pending 退避 1、
# 回滚成功但 unit 卸载失败退避 1；证据失败文案
# 一律携带，瞬时码不被证据改成终局。
for r33_outcome in deterministic transient uninstallfail; do
  for r33_ev in good bad; do
    r33_pending -10 "$r33_ev"
    rc=0
    out_text=$(r33_boot expired "$r33_outcome" 2>&1) || rc=$?
    case $r33_outcome in
      deterministic) r33_want_rc=2; r33_want_st=rollback-failed ;;
      transient) r33_want_rc=1; r33_want_st=pending ;;
      uninstallfail) r33_want_rc=1; r33_want_st=rolled-back ;;
    esac
    check "33 A3 回滚$r33_outcome证据$r33_ev终局码" \
      "$r33_want_rc" "$rc"
    check "33 A3 回滚$r33_outcome证据$r33_ev状态" \
      "$r33_want_st" "$(tsm_guard_read status)"
    if [[ $r33_ev == bad ]]; then
      check_contains "33 A3 回滚$r33_outcome证据失败文案携带" \
        "证据校验未过" "$out_text"
    else
      check_not_contains "33 A3 回滚$r33_outcome证据完好无红字" \
        "证据校验未过" "$out_text"
    fi
  done
done

# confirmed 对称面：重应用确定性/瞬时失败出口
# 同样携带证据失败，不吞。
for r33_trig in goto planfail; do
  r33_snap gen-33-c
  r33_sh=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
  tsm_guard_write_state iptables 0 0 confirmed "" \
    0 0 0 gen-33-c "$r33_sh" ""
  printf '# tamper\n' >>"$TSM_FW_SNAPSHOT"
  rc=0; out_text=$(r33_boot "$r33_trig" success 2>&1) || rc=$?
  if [[ $r33_trig == goto ]]; then r33_want_rc=2; else
    r33_want_rc=1; fi
  check "33 A3 confirmed $r33_trig证据失败终局码" \
    "$r33_want_rc" "$rc"
  check_contains "33 A3 confirmed $r33_trig证据失败文案携带" \
    "证据校验未过" "$out_text"
done
tsm_guard_write_state iptables 0 0 unlocked "" >/dev/null 2>&1 || true

# --- A1 unit 状态两阶段矩阵 ---
# 真实 systemctl 口径：is-active active=0、
# inactive/failed=3；is-enabled enabled 家族=0、
# disabled/masked 家族=1、not-found 打印
# not-found（新版退出码 4，旧版 1）；超时
# timeout 返回 124（kill 后 137）；空输出=
# 查询失败/报错，不是 not-found。输出与退出码
# 矛盾、未列形态一律 unknown fail-closed。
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
r33_unit() { # active输出 active码 enabled输出 enabled码
  (
    printf '%s' "$1" >"$TSM_STATE/fake-active"
    printf '%s' "$2" >"$TSM_STATE/fake-active-rc"
    printf '%s' "$3" >"$TSM_STATE/fake-enabled"
    printf '%s' "$4" >"$TSM_STATE/fake-enabled-rc"
    tsm_test_mode() { return 1; }
    tsm_have() { [[ $1 == systemctl ]]; }
    tsm_timeout() { shift; "$@"; }
    _tsm_unit_state ssh.socket
  )
}
# is-active 形态表：输出|退出码|类别
# （A=active，P=明确未运行落 is-enabled，U=unknown）
r33_active_forms=(
  "active|0|A" "inactive|3|P" "failed|3|P"
  "activating|3|U" "deactivating|3|U" "reloading|3|U"
  "unknown|3|U" "garbage|3|U" "|1|U" "|124|U"
  "active|3|U" "inactive|0|U" "inactive|124|U"
  "failed|137|U"
)
# is-enabled 形态表：输出|退出码|期望状态
r33_enabled_forms=(
  "enabled|0|enabled" "enabled-runtime|0|enabled"
  "static|0|enabled" "indirect|0|enabled"
  "generated|0|enabled" "disabled|1|disabled"
  "masked|1|disabled" "masked-runtime|1|disabled"
  "not-found|4|not-found" "not-found|1|not-found"
  "|1|unknown" "|124|unknown" "disabled|124|unknown"
  "enabled|1|unknown" "garbage|1|unknown"
  "linked|0|unknown"
)
for r33_af in "${r33_active_forms[@]}"; do
  r33_a_out=${r33_af%%|*}
  r33_a_rest=${r33_af#*|}
  r33_a_rc=${r33_a_rest%%|*}
  r33_a_class=${r33_a_rest##*|}
  for r33_ef in "${r33_enabled_forms[@]}"; do
    r33_e_out=${r33_ef%%|*}
    r33_e_rest=${r33_ef#*|}
    r33_e_rc=${r33_e_rest%%|*}
    r33_e_want=${r33_e_rest##*|}
    case $r33_a_class in
      A) r33_want=active ;;
      P) r33_want=$r33_e_want ;;
      *) r33_want=unknown ;;
    esac
    check "33 A1 active[${r33_a_out:-空}/$r33_a_rc]+enabled[${r33_e_out:-空}/$r33_e_rc]" \
      "$r33_want" \
      "$(r33_unit "$r33_a_out" "$r33_a_rc" \
         "$r33_e_out" "$r33_e_rc")"
  done
done
# 矩阵外单点：多行输出、137、异常退出码。
check "33 A1 is-active多行输出unknown" unknown \
  "$(r33_unit $'inactive\ndisabled' 3 disabled 1)"
check "33 A1 is-enabled多行输出unknown" unknown \
  "$(r33_unit inactive 3 $'disabled\nenabled' 1)"
check "33 A1 is-enabled空输出137unknown" unknown \
  "$(r33_unit inactive 3 "" 137)"
check "33 A1 is-enabled disabled异常码42unknown" unknown \
  "$(r33_unit inactive 3 disabled 42)"
check "33 A1 is-active inactive异常码42unknown" unknown \
  "$(r33_unit inactive 42 disabled 1)"
# systemctl 缺失与查询失败文案不混淆。
r33_reason=$(
  tsm_have() { return 1; }
  _tsm_systemd_unavailable_reason
)
check_contains "33 A1 systemctl缺失文案明说缺失" \
  "systemctl" "$r33_reason"
check_contains "33 A1 systemctl缺失文案明说缺失词" \
  "缺失" "$r33_reason"
rc=0
out_text=$(
  tsm_test_mode() { return 1; }
  tsm_systemd_available() { return 1; }
  tsm_have() { return 1; }
  _tsm_guard_bootcheck_ensure_units 2>&1
) || rc=$?
check_contains "33 A1 bootcheck无systemd文案区分缺失" \
  "systemctl" "$out_text"

# --- 低披露 ---
r33_unverified=$(awk '/^\*\*尚未真机验证/,/^## 迁移顺序/' README.md)
check_contains "33 低 README未验含transient原文" \
  "transient" "$r33_unverified"
check_contains "33 低 README未验含ssh.socket真机改绑" \
  "ssh.socket" "$r33_unverified"
check_contains "33 低 README未验含Docker重启持久性" \
  "Docker" "$r33_unverified"
check_contains "33 低 README未验含外部端口扫描" \
  "外部端口扫描" "$r33_unverified"
check_not_contains "33 低 ci注释断言量级已更新" "3707" \
  "$(cat .github/workflows/ci.yml)"
check_contains "33 低 CONTRIBUTING空BEFORE口径" \
  "before 为空" "$(cat CONTRIBUTING.md)"

rm -rf "$TSM_STATE"
if ((fail)); then
  echo "test-round33: 有失败断言"
  exit 1
fi
echo "test-round33: 全部通过"
