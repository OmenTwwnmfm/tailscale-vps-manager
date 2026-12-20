#!/usr/bin/env bash
# 第三十七轮回归：第36轮复审4项低危。
# 1) timer 行 printf 瞬时写失败假成功：改写块
#    退出码只反映最后一条命令，timer_pid/kind
#    行写失败/写截断/重复而后续行成功时旧复数
#    校验（只数非 timer 行）放行 mv，报成功却
#    没落新 timer 记录。现复数须 timer 两行恰
#    一行且逐字等于入参。
# 2) 同 inode 原地改写/截断不被发现：-ef 只比
#    dev+inode，快照后原地改写/截断/追加同一
#    inode 旧校验全过、mv 覆盖新内容。现 mv 前
#    重读路径与快照逐字节比对（cmp），内容变
#    即拒绝；同内容原地重写不误拒。
# 3) 最终校验后 mv 前窗口：chmod/fsync 前移到
#    最终校验之前、fd 保持到 mv 后，窗口收窄
#    至仅 mv 本身；无 CAS rename，该残余窗口
#    不可消除，注释/CHANGELOG 明说边界。
# 4) 文档口径：CONTRIBUTING/ci.yml 断言量级与
#    时长更新为当前数字。
# 注入：printf 函数覆写（瞬时失败/截断/重复、
# 快照后原地改写）、PATH stub chmod（校验后
# 窗口内原地改写）。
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

r37_state() {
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
generation=gen-37
snapshot_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
baseline_sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
EOF
  chmod 600 "$TSM_GUARD_STATE"
}
r37_sha() { _tsm_file_sha256 "$1"; }
export R37_COPY=$TSM_STATE/state.copy

# 快照后（改写块首行 printf 时）原地改状态文件，
# 全部保持同一 inode：> 截断重写、>> 追加、
# python 原地字节替换并恢复 mtime、同内容重写。
r37_inplace() { # mode
  case $1 in
    inplace-rewrite|chmod-window)
      builtin printf 'state_format=2\nbackend=iptables\ndeadline_epoch=9999999999\ntimer_pid=777\ntimer_kind=nohup\nstatus=pending\nmarker=%s\n' \
        "$1" >"$TSM_GUARD_STATE" ;;
    inplace-truncate) : >"$TSM_GUARD_STATE" ;;
    inplace-append)
      builtin printf 'extra=inplace-append\n' \
        >>"$TSM_GUARD_STATE" ;;
    inplace-samesize)
      python3 - "$TSM_GUARD_STATE" <<'PY'
import os, sys
p = sys.argv[1]
st = os.stat(p)
with open(p, "r+b") as f:
    data = f.read().replace(b"generation=gen-37",
                             b"generation=gen-99")
    f.seek(0)
    f.write(data)
os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
PY
      ;;
    inplace-identical) cat "$R37_COPY" >"$TSM_GUARD_STATE" ;;
  esac
}

r37_update() { # mode kind pid
  (
    R37_MODE=$1 R37_DONE=0
    printf() {
      case $R37_MODE in
        drop-pid)
          [[ $1 == 'timer_pid=%s\n' ]] && return 1 ;;
        drop-kind)
          [[ $1 == 'timer_kind=%s\n' ]] && return 1 ;;
        trunc-pid)
          if [[ $1 == 'timer_pid=%s\n' ]]; then
            builtin printf 'timer_pid=42\n'
            return 1
          fi ;;
        dup-pid)
          if [[ $1 == 'timer_pid=%s\n' ]]; then
            builtin printf 'timer_pid=%s\ntimer_pid=%s\n' \
              "$2" "$2"
            return 0
          fi ;;
        inplace-*)
          if ((R37_DONE == 0)) &&
             [[ $1 == '%s\n' && $2 == state_format=2 ]]; then
            R37_DONE=1
            r37_inplace "$R37_MODE"
          fi ;;
      esac
      builtin printf "$@"
    }
    _tsm_guard_update_timer_record "$2" "$3"
  )
}

# --- 正常路径 sanity ---
r37_state
rc=0; r37_update delegate test 4242 || rc=$?
check "37 正常更新rc0" 0 "$rc"
check "37 正常更新pid" 4242 "$(tsm_guard_read timer_pid)"
check "37 正常更新kind" test "$(tsm_guard_read timer_kind)"
check "37 正常更新证据保留" gen-37 \
  "$(tsm_guard_read generation)"

# --- 1) timer 行 printf 瞬时失败假成功 ---
for r37_mode in drop-pid drop-kind trunc-pid dup-pid; do
  r37_state
  r37_before=$(r37_sha "$TSM_GUARD_STATE")
  rc=0; r37_update "$r37_mode" test 4242 || rc=$?
  check "37 timer写失败$r37_mode返1" 1 "$rc"
  check "37 timer写失败$r37_mode原文件不变" \
    "$r37_before" "$(r37_sha "$TSM_GUARD_STATE")"
  check "37 timer写失败$r37_mode旧pid保留" 111 \
    "$(tsm_guard_read timer_pid)"
done
# 缺 timer 键时补齐路径的 pid printf 失败、
# kind 成功（改写块末命令成功）同样不许假成功。
r37_state
grep -v '^timer_' "$TSM_GUARD_STATE" >"$TSM_STATE/s2"
mv "$TSM_STATE/s2" "$TSM_GUARD_STATE"
r37_before=$(r37_sha "$TSM_GUARD_STATE")
rc=0; r37_update drop-pid test 4242 || rc=$?
check "37 缺键补齐pid写失败返1" 1 "$rc"
check "37 缺键补齐pid写失败原文件不变" \
  "$r37_before" "$(r37_sha "$TSM_GUARD_STATE")"
check "37 缺键补齐pid写失败pid仍缺" "" \
  "$(tsm_guard_read timer_pid)"

# --- 2) 同 inode 原地改写/截断/追加 ---
r37_state
rc=0; r37_update inplace-rewrite test 4242 || rc=$?
check "37 原地改写返1" 1 "$rc"
check "37 原地改写新内容保留" 1 \
  "$(grep -c '^marker=inplace-rewrite$' "$TSM_GUARD_STATE")"
check "37 原地改写timer未覆盖" 777 \
  "$(tsm_guard_read timer_pid)"

r37_state
rc=0; r37_update inplace-truncate test 4242 || rc=$?
check "37 原地截断返1" 1 "$rc"
if [[ -s $TSM_GUARD_STATE ]]; then r37_nonempty=1; else
  r37_nonempty=0; fi
check "37 原地截断不复活旧内容" 0 "$r37_nonempty"
check "37 原地截断timer未写入" "" \
  "$(tsm_guard_read timer_pid)"

r37_state
rc=0; r37_update inplace-append test 4242 || rc=$?
check "37 原地追加返1" 1 "$rc"
check "37 原地追加行保留" 1 \
  "$(grep -c '^extra=inplace-append$' "$TSM_GUARD_STATE")"
check "37 原地追加timer未覆盖" 111 \
  "$(tsm_guard_read timer_pid)"

# 同大小+恢复 mtime 的原地改写：stat 大小/mtime
# 口径会漏，逐字节比对须拦下。
r37_state
rc=0; r37_update inplace-samesize test 4242 || rc=$?
check "37 同大小恢复mtime改写返1" 1 "$rc"
check "37 同大小改写新值保留" gen-99 \
  "$(tsm_guard_read generation)"
check "37 同大小改写timer未覆盖" 111 \
  "$(tsm_guard_read timer_pid)"

# 同内容原地重写：内容未变不误拒，正常更新。
r37_state
cp "$TSM_GUARD_STATE" "$R37_COPY"
rc=0; r37_update inplace-identical test 4242 || rc=$?
check "37 同内容重写rc0" 0 "$rc"
check "37 同内容重写pid更新" 4242 \
  "$(tsm_guard_read timer_pid)"

# --- 3) chmod 窗口：chmod 期间原地改写 ---
# chmod/fsync 前移至最终校验之前后，此改写须被
# 最终重读比对拦下；旧顺序（校验后 chmod/fsync
# 再 mv）会被 mv 覆盖。
mkdir -p "$TSM_STATE/stubbin"
r37_real_chmod=$(command -v chmod)
cat >"$TSM_STATE/stubbin/chmod" <<STUB
#!/usr/bin/env bash
if [[ \$1 == 600 && ! -e $TSM_STATE/chmod-done ]]; then
  : >"$TSM_STATE/chmod-done"
  printf 'state_format=2\nbackend=iptables\ndeadline_epoch=9999999999\ntimer_pid=777\ntimer_kind=nohup\nstatus=pending\nmarker=chmod-window\n' \\
    >"$TSM_GUARD_STATE"
fi
exec $r37_real_chmod "\$@"
STUB
chmod +x "$TSM_STATE/stubbin/chmod"
r37_state
rc=0
(
  export PATH="$TSM_STATE/stubbin:$PATH"
  _tsm_guard_update_timer_record test 4242
) || rc=$?
check "37 chmod窗口改写返1" 1 "$rc"
check "37 chmod窗口改写内容保留" 1 \
  "$(grep -c '^marker=chmod-window$' "$TSM_GUARD_STATE")"
check "37 chmod窗口timer未覆盖" 777 \
  "$(tsm_guard_read timer_pid)"

# --- 3/4) 边界与文档口径披露 ---
check "37 guard注释明说mv窗口不可消除" 1 \
  "$(( $(grep -c '不可消除' scripts/lib/guard.sh) >= 1 ))"
check "37 CONTRIBUTING披露环境相关断言计数" 1 \
  "$(( $(grep -c '断言数随环境变化' \
    CONTRIBUTING.md) >= 1 ))"
ci_timeout=$(sed -nE 's/^    timeout-minutes: ([0-9]+)$/\1/p' \
  .github/workflows/ci.yml)
check "37 ci.yml完整套件超时预算" 1 \
  "$([[ $ci_timeout =~ ^[0-9]+$ && $ci_timeout -ge 90 ]] && echo 1 || echo 0)"

exit "$fail"
