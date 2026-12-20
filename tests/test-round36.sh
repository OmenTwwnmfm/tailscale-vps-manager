#!/usr/bin/env bash
# 第三十六轮回归：第35轮复审残留中危——
# _tsm_guard_update_timer_record 读失败截断状态
# 文件。输入重定向打开失败/读中途 I/O 错误时旧
# 实现 tmp 只剩 timer 两行仍 mv 覆盖，销毁回滚
# 依据（status/deadline/证据行全丢）。修法：打开
# 校验+cat 快照传播读 rc，mv 前校验 tmp 内
# status/deadline_epoch 存在且非 timer 行数与原
# 文件一致，读后文件被删/换（inode 变化）不
# mv、不复活、不覆盖新文件；任一失败返 1 走
# 调用方退避。读失败注入：PATH stub cat（无参
# stdin 快照读）模拟首读失败/中途错误/读中删
# 换；带参 cat 一律委托真 cat，不扰其他路径。
# 附带低披露：手动 bootcheck 武装失败文案不得
# 无条件承诺退避重试（手动调用无 systemd 重试）。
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

# cat stub：仅无参（stdin 快照读）按 R36_CAT_MODE
# 注入；带参委托真 cat。模式经环境变量传入，
# 状态/受害文件路径同经环境变量。
mkdir -p "$TSM_STATE/stubbin"
cat >"$TSM_STATE/stubbin/cat" <<'STUB'
#!/usr/bin/env bash
if (($# > 0)); then exec /usr/bin/cat "$@"; fi
case ${R36_CAT_MODE:-delegate} in
  fail0) exit 1 ;;
  partial)
    n=0
    while IFS= read -r line && ((n < 2)); do
      printf '%s\n' "$line"
      n=$((n + 1))
    done
    exit 1 ;;
  swap)
    printf 'status=pending\ndeadline_epoch=9999999999\nmarker=swapped-in\ntimer_pid=777\ntimer_kind=nohup\n' \
      >"$R36_STATE.swapped"
    mv -f "$R36_STATE.swapped" "$R36_STATE"
    exec /usr/bin/cat ;;
  delete)
    rm -f "$R36_STATE"
    exec /usr/bin/cat ;;
  symlink)
    rm -f "$R36_STATE"
    ln -s "$R36_VICTIM" "$R36_STATE"
    exec /usr/bin/cat ;;
  *) exec /usr/bin/cat ;;
esac
STUB
chmod +x "$TSM_STATE/stubbin/cat"
export R36_STATE=$TSM_GUARD_STATE
export R36_VICTIM=$TSM_STATE/victim.txt

r36_state() {
  cat >"$TSM_GUARD_STATE" <<'EOF'
state_format=2
backend=iptables
deadline_epoch=9999999999
timer_pid=111
timer_kind=nohup
status=pending
lock_epoch=1000000000
lock_boot_epoch=1000000000
lock_uptime_ticks=100
generation=gen-36
snapshot_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
baseline_sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
EOF
  chmod 600 "$TSM_GUARD_STATE"
}
r36_sha() { _tsm_file_sha256 "$1"; }
r36_update() { # mode kind pid
  (
    export PATH="$TSM_STATE/stubbin:$PATH"
    export R36_CAT_MODE=$1
    _tsm_guard_update_timer_record "$2" "$3"
  )
}

# --- 正常路径：只换 timer 两行，其余逐字保留 ---
r36_state
rc=0; r36_update delegate test 4242 || rc=$?
check "36 正常更新rc0" 0 "$rc"
check "36 正常更新pid" 4242 "$(tsm_guard_read timer_pid)"
check "36 正常更新kind" test "$(tsm_guard_read timer_kind)"
check "36 正常更新status保留" pending \
  "$(tsm_guard_read status)"
check "36 正常更新deadline保留" 9999999999 \
  "$(tsm_guard_read deadline_epoch)"
check "36 正常更新证据保留" gen-36 \
  "$(tsm_guard_read generation)"
check "36 正常更新总行数不变" 12 \
  "$(grep -c '' "$TSM_GUARD_STATE")"

# 重复/变体 timer 键归一唯一，非 timer 行不丢。
r36_state
printf 'TIMER_PID=999\n timer_kind = nohup\n' \
  >>"$TSM_GUARD_STATE"
rc=0; r36_update delegate systemd 0 || rc=$?
check "36 变体键更新rc0" 0 "$rc"
check "36 变体键pid唯一" 1 \
  "$(grep -ci '^timer_pid=' "$TSM_GUARD_STATE")"
check "36 变体键kind读回" systemd \
  "$(tsm_guard_read timer_kind)"
check "36 变体键非timer行保留" 10 \
  "$(grep -civ '^ *timer_' "$TSM_GUARD_STATE")"

# 缺 timer 键：补齐两行，其余保留。
r36_state
grep -v '^timer_' "$TSM_GUARD_STATE" >"$TSM_STATE/s2"
mv "$TSM_STATE/s2" "$TSM_GUARD_STATE"
rc=0; r36_update delegate test 4242 || rc=$?
check "36 缺timer键补齐rc0" 0 "$rc"
check "36 缺timer键pid补齐" 4242 \
  "$(tsm_guard_read timer_pid)"
check "36 缺timer键status保留" pending \
  "$(tsm_guard_read status)"

# --- 读失败注入：不 mv、原文件逐字节不变 ---
for r36_mode in fail0 partial; do
  r36_state
  r36_before=$(r36_sha "$TSM_GUARD_STATE")
  rc=0; r36_update "$r36_mode" test 4242 || rc=$?
  check "36 读失败$r36_mode返1" 1 "$rc"
  check "36 读失败$r36_mode原文件不变" \
    "$r36_before" "$(r36_sha "$TSM_GUARD_STATE")"
  check "36 读失败$r36_mode timer未更新" 111 \
    "$(tsm_guard_read timer_pid)"
done

# 读中被换（新 inode）：拒绝，不覆盖换入文件。
r36_state
rc=0; r36_update swap test 4242 || rc=$?
check "36 读中被换返1" 1 "$rc"
check "36 读中被换换入文件未覆盖" 1 \
  "$(grep -c '^marker=swapped-in$' "$TSM_GUARD_STATE")"
check "36 读中被换timer未更新" 777 \
  "$(tsm_guard_read timer_pid)"

# 读中被删：拒绝，不复活状态文件。
r36_state
rc=0; r36_update delete test 4242 || rc=$?
check "36 读中被删返1" 1 "$rc"
if [[ -e $TSM_GUARD_STATE ]]; then r36_exists=1; else
  r36_exists=0; fi
check "36 读中被删不复活" 0 "$r36_exists"

# 读中被换成符号链接：拒绝，受害文件不动。
r36_state
printf 'victim-content\n' >"$R36_VICTIM"
rc=0; r36_update symlink test 4242 || rc=$?
check "36 读中换链接返1" 1 "$rc"
if [[ -L $TSM_GUARD_STATE ]]; then r36_islink=1; else
  r36_islink=0; fi
check "36 读中换链接仍为链接" 1 "$r36_islink"
check "36 读中换链接受害文件不变" victim-content \
  "$(cat "$R36_VICTIM")"

# 调用前已被删：返 1 且不创建。
rm -f "$TSM_GUARD_STATE"
rc=0; r36_update delegate test 4242 || rc=$?
check "36 调用前已删返1" 1 "$rc"
if [[ -e $TSM_GUARD_STATE ]]; then r36_exists=1; else
  r36_exists=0; fi
check "36 调用前已删不创建" 0 "$r36_exists"

# status/deadline 缺失：mv 前校验拒绝，原文件不变
# （回滚依据已残缺时不许再写成只剩 timer 的形态，
# 也不许把残缺形态当成功更新）。
for r36_drop in status deadline_epoch; do
  r36_state
  grep -v "^$r36_drop=" "$TSM_GUARD_STATE" \
    >"$TSM_STATE/s2"
  mv "$TSM_STATE/s2" "$TSM_GUARD_STATE"
  r36_before=$(r36_sha "$TSM_GUARD_STATE")
  rc=0; r36_update delegate test 4242 || rc=$?
  check "36 缺$r36_drop返1" 1 "$rc"
  check "36 缺$r36_drop原文件不变" \
    "$r36_before" "$(r36_sha "$TSM_GUARD_STATE")"
done

# --- bootcheck 真入口：证据剥离+读中途错误 ---
# 武装成功但 timer 记录读失败：rc=1 退避，状态
# 不截断（status/deadline/证据行全在）。
r36_snap() {
  {
    printf '# tsm firewall snapshot v4 backend=iptables time=2026-01-01T00:00:00+00:00\n'
    printf '# state=pre-lock\n# backend=iptables\n'
    printf '# generation=gen-36\n'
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
tsm_guard_install_boot_units >/dev/null 2>&1
r36_snap
printf '' >"$TSM_GUARD_STATE.baseline"
chmod 600 "$TSM_GUARD_STATE.baseline"
r36_sh=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
r36_bh=$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")
r36_deadline=$(( $(date +%s) + 600 ))
# 本节模拟首次 lock 写 pending：清掉上一节残留
# 状态（第四十五轮起，带证据痕迹但剥
# tailnet_ports 的旧锁定状态拒绝降级写盘洗白）。
rm -f "$TSM_GUARD_STATE"
tsm_guard_write_state iptables "$r36_deadline" 111 \
  pending nohup 1000000000 1000000000 100 gen-36 \
  "$r36_sh" "$r36_bh"
sed -i 's/^generation=.*/generation=/' \
  "$TSM_GUARD_STATE"
r36_before=$(r36_sha "$TSM_GUARD_STATE")
rc=0
out_text=$(
  (
    export PATH="$TSM_STATE/stubbin:$PATH"
    export R36_CAT_MODE=partial
    tsm_guard_lock_intact() { return 0; }
    tsm_confirm_ss_established() {
      printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    }
    tsm_guard_start_timer() { printf 'test 4242'; }
    _tsm_guard_bootcheck_ensure_units() { return 0; }
    tsm_guard_bootcheck
  ) 2>&1
) || rc=$?
check "36 bootcheck读失败rc1退避" 1 "$rc"
check "36 bootcheck读失败状态不截断" \
  "$r36_before" "$(r36_sha "$TSM_GUARD_STATE")"
check_contains "36 bootcheck读失败明说记录更新失败" \
  "timer 记录更新失败" "$out_text"

# --- 低披露：手动 bootcheck 武装失败文案 ---
# 手动调用无 systemd 退避重试，文案须分流明说，
# 不得无条件承诺「退避重试」后自动恢复。
check "36 武装失败文案明说手动不自动重试" 1 \
  "$(( $(grep -c '手动调用不会自动重试' \
    scripts/lib/guard.sh) >= 1 ))"

exit "$fail"
