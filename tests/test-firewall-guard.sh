#!/usr/bin/env bash
# 锁网规则生成、快照完整性、guard 状态机与 confirm 通道校验测试：
# 假执行器记录命令，不真改防火墙。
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
export TSM_DOCKER_BRIDGES=br-0123456789ab
# shellcheck source=../scripts/tvm-common.sh
source scripts/tvm-common.sh
for m in status audit firewall guard vhm-link; do tsm_load_lib "$m"; done

# confirm 实连校验的 ss 样本：tailnet 对端已建立连接
tsm_confirm_ss_established() {
  # 真实 ss -tnp state established 输出：无 State 列
  printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
  printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))\n'
}

# confirm 流程测试默认规则完整；lock_intact 本体在文末单独测（M11），
# 漂移拒绝（M5）单独覆写为失败。
tsm_guard_lock_intact() { return 0; }

# 第十五轮中危 3 + 第十六轮中危 2 + 第十七轮中危 2
# 测试夹具：手工 pending 默认带新连接证明
# （lock_epoch=now + lock_boot_epoch=now +
# lock_uptime_ticks=当前 uptime 阈值 + 空基线），mock
# sshd 进程启动时刻为当前时间+5s、starttime ticks 为
# 当前阈值+1000；旧状态/旧会话/时钟跳变形态在第十五
# 至十七轮段用真实函数构造（不经 wrapper 补阈值）。
_install_write_state_wrapper() {
eval "$(declare -f tsm_guard_write_state |
  sed '1s/^tsm_guard_write_state/_tsm_guard_write_state_real/')"
# 第三十一轮 A3：手工 pending/confirmed 夹具默认带
# 完整证据（代次+快照哈希，pending 另含基线哈希），
# 与 audit/bootcheck 内容级证据校验口径对齐；快照
# 缺失/无效/后端不符时不补（legacy/坏快照形态由
# 各段自行构造）。输出 "gen hash" 或空。
_fixture_evidence() { # backend
  local backend gen hash
  [[ -f $TSM_FW_SNAPSHOT && ! -L $TSM_FW_SNAPSHOT ]] ||
    return 0
  backend=$(tsm_fw_snapshot_backend 2>/dev/null || true)
  [[ $backend == "$1" ]] || return 0
  chmod 600 "$TSM_FW_SNAPSHOT" 2>/dev/null || true
  tsm_fw_snapshot_validate "$backend" 2>/dev/null ||
    return 0
  gen=$(tsm_fw_snapshot_meta generation 2>/dev/null ||
    true)
  if [[ -z $gen ]]; then
    gen='gen-fixture'
    sed -i '/^# generation=$/d' "$TSM_FW_SNAPSHOT"
    sed -i "1a # generation=$gen" "$TSM_FW_SNAPSHOT"
    tsm_fw_snapshot_validate "$backend" 2>/dev/null ||
      return 0
  fi
  hash=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT" || true)
  [[ -n $hash ]] && printf '%s %s' "$gen" "$hash"
  return 0
}
tsm_guard_write_state() {
  # 第三十一轮：只补手工夹具写入（调用方为本测试文件）；
  # guard 内部写入（confirm/lock 等）走真实口径，
  # 不污染 legacy 形态夹具（快照代次插入等）。
  if [[ ${BASH_SOURCE[1]:-} != *test-firewall-guard.sh ]]; then
    _tsm_guard_write_state_real "$@"
    return
  fi
  # 第二十九轮：手工 pending 同步补空基线哈希，
  # 与 state_format=2 完整证据口径对齐。
  # 第三十一轮：快照有效时补齐代次/快照哈希，
  # 基线哈希按基线文件实际内容算。
  local _empty_hash="" _gen="" _snap_hash="" _base_hash=""
  local -a _ev=()
  if [[ ${4:-} == pending || ${4:-} == confirmed ]] &&
     [[ -z ${9:-} ]]; then
    read -ra _ev <<<"$(_fixture_evidence "$1")"
    _gen=${_ev[0]:-} _snap_hash=${_ev[1]:-}
  fi
  if grep -q '^state_format=2$' "$TSM_GUARD_STATE" 2>/dev/null; then
    _empty_hash=$(printf '' | sha256sum | awk '{print $1}')
  fi
  if [[ ${4:-} == pending && -z ${6:-} ]]; then
    : >"$TSM_GUARD_STATE.baseline"
    _base_hash=$_empty_hash
    [[ -n $_base_hash ]] ||
      _base_hash=$(printf '' | sha256sum | awk '{print $1}')
    _tsm_guard_write_state_real "$1" "$2" "$3" "$4" "${5:-}" \
      "$(date +%s)" "$(date +%s)" \
      "$(_tsm_guard_lock_uptime_ticks_now)" \
      "$_gen" "$_snap_hash" "$_base_hash"
  elif [[ ${4:-} == pending && $# -le 8 ]]; then
    if [[ -f $TSM_GUARD_STATE.baseline &&
          ! -L $TSM_GUARD_STATE.baseline ]]; then
      _base_hash=$(_tsm_file_sha256 \
        "$TSM_GUARD_STATE.baseline" || true)
    fi
    [[ -n $_base_hash ]] || _base_hash=$_empty_hash
    local -a _args=("$@")
    # lock_epoch/boot/ticks 缺省（未传参）补当前阈值，
    # 显式传 0 的旧 pending 形态不改（同旧口径）。
    ((${#_args[@]} < 6)) && _args+=("$(date +%s)")
    ((${#_args[@]} < 7)) && _args+=("$(date +%s)")
    ((${#_args[@]} < 8)) &&
      _args+=("$(_tsm_guard_lock_uptime_ticks_now)")
    _tsm_guard_write_state_real "${_args[@]}" \
      "$_gen" "$_snap_hash" "$_base_hash"
  elif [[ ${4:-} == confirmed && $# -le 8 &&
          -n $_gen ]]; then
    local -a _cargs=("$@")
    while ((${#_cargs[@]} < 8)); do _cargs+=(0); done
    _tsm_guard_write_state_real "${_cargs[@]}" \
      "$_gen" "$_snap_hash" ""
  else
    _tsm_guard_write_state_real "$@"
  fi
}
}
_install_write_state_wrapper
_install_confirm_process_fixture() {
  _tsm_confirm_process_start_epoch() { printf '%s' $(( $(date +%s) + 5 )); }
  _tsm_confirm_process_starttime_ticks() {
    local fixture_ticks
    fixture_ticks=$(_tsm_guard_lock_uptime_ticks_now)
    printf '%s' $((fixture_ticks + 1000))
  }
}
_install_confirm_process_fixture

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
check_contains() {
  if [[ $3 == *"$2"* ]]; then echo "ok - $1"; else echo "FAIL - $1: 未包含[$2]"; fail=1; fi
}
check_not_contains() {
  if [[ $3 != *"$2"* ]]; then echo "ok - $1"; else echo "FAIL - $1: 不应包含[$2]"; fail=1; fi
}

rc=0; _tsm_guard_exec_system_file_trusted /usr/bin/env || rc=$?
check "系统 env 的受信任链接链可用于回滚" 0 "$rc"
rc=0; _tsm_guard_exec_system_file_trusted "$(_tsm_guard_exec_bash_path)" || rc=$?
check "固定 PATH 的 bash 通过系统程序信任检查" 0 "$rc"
ln -s /usr/bin/env "$TSM_STATE/env-link"
rc=0; _tsm_guard_exec_system_file_trusted "$TSM_STATE/env-link" || rc=$?
check "临时目录中的 env 链接拒绝" 1 "$rc"
rc=0; _tsm_guard_exec_file_trusted "$TSM_STATE/env-link" || rc=$?
check "manager 文件信任仍拒绝符号链接" 1 "$rc"
rc=0; _tsm_guard_exec_system_file_trusted usr/bin/env || rc=$?
check "系统程序信任拒绝相对路径" 1 "$rc"
rm -f "$TSM_STATE/env-link"

# --- 规则计划：终结 DROP / FORWARD / 附带流量 ---
plan_ipt=$(tsm_fw_plan iptables)
check_contains "iptables 默认 DROP" "iptables -w 5 -P INPUT DROP" "$plan_ipt"
check_contains "H1 链尾终结 DROP v4" "iptables -w 5 -A TSM-LOCK -j DROP" "$plan_ipt"
check_contains "H1 链尾终结 DROP v6" "ip6tables -w 5 -A TSM-LOCK -j DROP" "$plan_ipt"
check_contains "放行 tailscale0" "-i tailscale0 -j ACCEPT" "$plan_ipt"
check_contains "H2 DOCKER-USER 跳转" "iptables -w 5 -I DOCKER-USER 1 -j TSM-FWD" "$plan_ipt"
check_contains "N2 FORWARD 跳转先删后插首位" "while iptables -w 5 -C FORWARD -j DOCKER-USER" "$plan_ipt"
check_contains "N2 FORWARD 跳转插第1位" "iptables -w 5 -I FORWARD 1 -j DOCKER-USER" "$plan_ipt"
check_contains "N2 INPUT 跳转先删后插首位" "while iptables -w 5 -C INPUT -j TSM-LOCK" "$plan_ipt"
check_contains "H2 TSM-FWD 终结 DROP" "iptables -w 5 -A TSM-FWD -j DROP" "$plan_ipt"
check_contains "H2 容器网桥 RETURN" "iptables -w 5 -A TSM-FWD -i docker0 -j RETURN" "$plan_ipt"
check_contains "M7 DHCP 放行" "--sport 67 --dport 68" "$plan_ipt"
check_contains "M7 ICMPv6 NDP 放行" "neighbour-solicitation" "$plan_ipt"
check_contains "M7 PMTUD 放行" "packet-too-big" "$plan_ipt"
check_not_contains "不开 41641" "41641" "$plan_ipt"
# 终结 DROP 必须在 tailscale0 放行之后、INPUT 跳转之前
drop_line=$(grep -n "iptables -w 5 -A TSM-LOCK -j DROP" <<<"$plan_ipt" | cut -d: -f1)
jump_line=$(grep -n "iptables -w 5 -I INPUT 1 -j TSM-LOCK" <<<"$plan_ipt" | cut -d: -f1)
check "H1 DROP 在跳转之前" 1 "$([[ $drop_line -lt $jump_line ]] && echo 1 || echo 0)"

plan_nft=$(tsm_fw_plan nftables)
check_contains "nft policy drop" "policy drop" "$plan_nft"
check_contains "nft forward 链" "hook forward" "$plan_nft"
check_contains "nft forward 终结 drop" "add rule inet tsm forward drop" "$plan_nft"
check_contains "nft ICMPv6" "nd-neighbor-solicit" "$plan_nft"
rc=0; tsm_fw_plan bogus >/dev/null 2>&1 || rc=$?
check "未知后端报错" 1 "$rc"

# --- dry-run 不执行 ---
export TSM_FW_BACKEND=iptables
output_text=$(tsm_lock --dry-run 2>&1 || true)
check_contains "dry-run 打印计划" "dry-run" "$output_text"
check "dry-run 无 guard 状态" "" "$(cat "$TSM_GUARD_STATE" 2>/dev/null || true)"
rc=0; tsm_lock --bogus >/dev/null 2>&1 || rc=$?
check "lock 未知参数报错" 64 "$rc"

# --- 假执行器与假防火墙命令 ---
exec_log=$TSM_STATE/exec.log
cat >"$TSM_STATE/fake-exec" <<EOF
#!/usr/bin/env bash
echo "\$1" >>"$exec_log"
# 记录执行时 guard 状态，验证状态先写
echo "STATE_AT_EXEC=\$(awk -F= '\$1=="status"{print \$2}' "$TSM_GUARD_STATE" 2>/dev/null)" >>"$exec_log"
EOF
chmod +x "$TSM_STATE/fake-exec"
export TSM_FW_EXEC=$TSM_STATE/fake-exec

# 假 iptables 家族：快照查询返回固定样本；FAKE_V6_SAVE_FAIL=1 时 v6 save 失败
mkdir -p "$TSM_STATE/bin"
for cmd in iptables ip6tables; do
  cat >"$TSM_STATE/bin/$cmd" <<'EOF'
#!/usr/bin/env bash
[[ $1 == -w ]] && shift 2
case "$*" in
  "-S INPUT") echo "-P INPUT ACCEPT"; if [[ ${FAKE_RESIDUAL:-0} == 1 ]]; then echo "-A INPUT -j TSM-LOCK"; fi ;;
  "-S DOCKER-USER")
    if [[ ${FAKE_DU_FAIL:-0} == 1 ]]; then echo "iptables: Resource temporarily unavailable." >&2; exit 4; fi
    if [[ ${FAKE_DU_ABSENT:-0} == 1 ]]; then echo "iptables: No chain/target/match by that name." >&2; exit 1; fi
    echo "-N DOCKER-USER"; echo "-A DOCKER-USER -j RETURN" ;;
  "-S FORWARD") echo "-P FORWARD DROP"; echo "-A FORWARD -p tcp --dport 8080 -j ACCEPT"; echo "-A FORWARD -j DOCKER-USER" ;;
  "-C FORWARD -j DOCKER-USER") exit 0 ;;
  "-S")
    if [[ -n ${FAKE_FULL_FILE:-} && -f $FAKE_FULL_FILE ]]; then cat "$FAKE_FULL_FILE"; exit 0; fi
    case ${FAKE_RESIDUAL_MODE:-} in
      conditional) echo "-P INPUT ACCEPT"; echo "-A INPUT -p tcp --dport 22 -j TSM-LOCK"; exit 0 ;;
      goto) echo "-P INPUT ACCEPT"; echo "-A FOO -g TSM-FWD"; exit 0 ;;
      cross) echo "-P INPUT ACCEPT"; echo "-A DOCKER -j TSM-LOCK"; exit 0 ;;
      chain) echo "-P INPUT ACCEPT"; echo "-N TSM-LOCK"; exit 0 ;;
      fwdcond) echo "-P INPUT ACCEPT"; echo "-A DOCKER-USER -i eth0 -j TSM-FWD"; exit 0 ;;
    esac
    if [[ ${FAKE_RESIDUAL:-0} == 1 ]]; then
      echo "-P INPUT ACCEPT"; echo "-A INPUT -j TSM-LOCK"; exit 0
    fi
    if [[ ${FAKE_LOCKED:-0} == 1 ]]; then
      cat <<'RULES'
-P INPUT DROP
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
-A TSM-LOCK -p udp --sport 547 --dport 546 -j ACCEPT
-A TSM-LOCK -p ipv6-icmp -m icmp6 --icmpv6-type destination-unreachable -j ACCEPT
-A TSM-LOCK -p ipv6-icmp -m icmp6 --icmpv6-type packet-too-big -j ACCEPT
-A TSM-LOCK -p ipv6-icmp -m icmp6 --icmpv6-type time-exceeded -j ACCEPT
-A TSM-LOCK -p ipv6-icmp -m icmp6 --icmpv6-type parameter-problem -j ACCEPT
-A TSM-LOCK -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type router-advertisement -j ACCEPT
-A TSM-LOCK -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type neighbour-solicitation -j ACCEPT
-A TSM-LOCK -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type neighbour-advertisement -j ACCEPT
-A TSM-LOCK -j DROP
-A DOCKER-USER -j TSM-FWD
-A TSM-FWD -i lo -j ACCEPT
-A TSM-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-FWD -i tailscale0 -j ACCEPT
-A TSM-FWD -i docker0 -j RETURN
-A TSM-FWD -i br-0123456789ab -j RETURN
-A TSM-FWD -j DROP
RULES
    else
      echo "-P INPUT ACCEPT"; echo "-P FORWARD DROP"; echo "-N DOCKER-USER"
    fi ;;
  "-t nat -S") echo "-P PREROUTING ACCEPT" ;;
  *) echo "fake $0 $*" ;;
esac
EOF
  chmod +x "$TSM_STATE/bin/$cmd"
done
# 假 *-save：与假 iptables 同一规则集的 save 渲染（声明在前、
# 规则带计数前缀），供 -S/save 交叉校验（第九轮）对照；
# FAKE_V6_SAVE_FAIL=1 时 v6 save 失败。
for cmd in iptables-save ip6tables-save; do
  cat >"$TSM_STATE/bin/$cmd" <<'EOF'
#!/usr/bin/env bash
ipt=iptables
case $0 in *ip6tables-save) ipt=ip6tables ;; esac
if [[ $ipt == ip6tables && ${FAKE_V6_SAVE_FAIL:-0} == 1 ]]; then
  echo "boom" >&2; exit 1
fi
table=filter
while (($# > 0)); do
  case $1 in
    -t) table=$2; shift 2 ;;
    *) shift ;;
  esac
done
bin_dir=$(dirname "$0")
if [[ $table == nat ]]; then
  rules=$("$bin_dir/$ipt" -w 5 -t nat -S) || exit 1
else
  rules=$("$bin_dir/$ipt" -w 5 -S) || exit 1
fi
echo "*$table"
# 先声明后规则（真实 save 形态）
while IFS= read -r line; do
  case $line in
    "-P "*) set -- $line; echo ":$2 $3 [0:0]" ;;
    "-N "*) set -- $line; echo ":$2 - [0:0]" ;;
  esac
done <<<"$rules"
while IFS= read -r line; do
  case $line in
    "-A "*) echo "[0:0] $line" ;;
  esac
done <<<"$rules"
echo "COMMIT"
EOF
  chmod +x "$TSM_STATE/bin/$cmd"
done
# 假 nft：默认表不存在（沙箱真 nft 无 netlink 权限会报无法判定；
# 第五轮 M3 段会覆写为可控版本）
cat >"$TSM_STATE/bin/nft" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "list table inet tsm"|"list table inet tsmhold")
    echo "Error: No such file or directory" >&2; exit 1 ;;
  "list ruleset") printf 'table inet filter {\n}\n' ;;
  *) echo "fake nft $*" ;;
esac
EOF
chmod +x "$TSM_STATE/bin/nft"
export PATH="$TSM_STATE/bin:$PATH"

# 快照成功且元数据齐全
tsm_fw_snapshot iptables
check "快照 state 标记" "pre-lock" "$(tsm_fw_snapshot_meta state)"
check "快照策略 v4" "ACCEPT" "$(tsm_fw_snapshot_meta input_policy_v4)"
check "快照 DOCKER-USER 存在" "1" "$(tsm_fw_snapshot_meta docker_user_existed_v4)"
check "N2 快照记录 FORWARD 跳转原位置" "2" "$(tsm_fw_snapshot_meta forward_docker_user_jump_positions_v4)"

# M2：v6 快照失败不吞错，整体拒绝
rc=0; FAKE_V6_SAVE_FAIL=1 tsm_fw_snapshot iptables 2>/dev/null || rc=$?
check "M2 v6 快照失败拒绝" 1 "$rc"

# 恢复计划：只撤销本项目改动，不全量 restore
restore_plan=$(tsm_fw_unlock_plan iptables)
check_contains "恢复删 TSM-LOCK 跳转" "iptables -w 5 -D INPUT -j TSM-LOCK" "$restore_plan"
check_contains "恢复 INPUT 策略" "iptables -w 5 -P INPUT ACCEPT" "$restore_plan"
check_contains "恢复删 TSM-FWD" "iptables -w 5 -X TSM-FWD" "$restore_plan"
check_not_contains "M2 不全量 iptables-restore" "iptables-restore" "$restore_plan"
check_contains "N2 恢复 FORWARD 跳转原位置" "_tsm_pos=2" "$restore_plan"
check_contains "M8 恢复插入位置 clamp" '-I FORWARD "$_tsm_pos" -j DOCKER-USER' "$restore_plan"
check_contains "恢复重复跳转全删" "while iptables -w 5 -C INPUT -j TSM-LOCK" "$restore_plan"
# 第二十三轮中危 2：existed=1 时恢复计划先重建 DOCKER-USER
# 空链（锁定期间链被删也能自愈），且重建在 FORWARD 跳转
# 重插之前。
check_contains "第二十三轮2 恢复重建 DOCKER-USER" \
  "iptables -w 5 -N DOCKER-USER 2>/dev/null || iptables -w 5 -S DOCKER-USER >/dev/null" "$restore_plan"
rc=0
awk '/-N DOCKER-USER/{n=NR} /-I FORWARD/{i=NR} END{exit !(n && i && n<i)}' \
  <<<"$restore_plan" || rc=$?
check "第二十三轮2 重建先于 FORWARD 重插" 0 "$rc"

# --- guard 状态机：超时回滚 ---
printf '# tsm firewall snapshot v2 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- iptables-save ---\n*filter\nCOMMIT\n# --- ip6tables -w 5 -S ---\n-P INPUT ACCEPT\n# --- ip6tables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- ip6tables-save ---\n*filter\nCOMMIT\n' >"$TSM_FW_SNAPSHOT"
: >"$exec_log"
tsm_guard_write_state iptables 1 0 pending ""
tsm_guard_bootcheck
check "超时后状态 rolled-back" "rolled-back" "$(tsm_guard_read status)"
check_contains "回滚撤销 TSM-LOCK" "iptables -w 5 -D INPUT -j TSM-LOCK" "$(cat "$exec_log")"

# --- confirm 通道校验 ---
future=$(( $(date +%s) + 600 ))
tsm_guard_write_state iptables "$future" 0 pending ""
rc=0; SSH_CONNECTION="203.0.113.9 50000 203.0.113.7 22" tsm_confirm >/dev/null 2>&1 || rc=$?
check "H4 公网来源 confirm 拒绝" 1 "$rc"
check "拒绝后仍 pending" "pending" "$(tsm_guard_read status)"
rc=0; ( unset SSH_CONNECTION; tsm_confirm ) >/dev/null 2>&1 || rc=$?
check "H4 无 SSH 来源 confirm 拒绝" 1 "$rc"
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null
check "tailnet 来源 confirm 成功" "confirmed" "$(tsm_guard_read status)"

# 过期 deadline 拒绝确认
tsm_guard_write_state iptables 1 0 pending ""
rc=0; SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null 2>&1 || rc=$?
check "H4 过期 confirm 拒绝" 1 "$rc"

# 无 pending 时 confirm 报错
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null 2>&1 || rc=$?
check "无 pending confirm 报错" 1 "$rc"

# --- H3：confirmed 状态拒绝重锁 ---
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0; tsm_lock --yes-i-have-rescue-console >/dev/null 2>&1 || rc=$?
check "H3 confirmed 重锁拒绝" 1 "$rc"

# --- 完整 lock 流程：状态先写、计时武装、应用顺序 ---
# 覆写前置条件与计时器（测试注入）
tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
cat >"$TSM_STATE/fake-timer" <<'EOF'
#!/usr/bin/env bash
sleep 5
EOF
chmod +x "$TSM_STATE/fake-timer"
export TSM_GUARD_TIMER_CMD=$TSM_STATE/fake-timer
tsm_guard_write_state iptables 0 0 unlocked ""
: >"$exec_log"
tsm_lock --yes-i-have-rescue-console >/dev/null
check "lock 后状态 pending" "pending" "$(tsm_guard_read status)"
check_contains "H4 应用规则时状态已 pending" "STATE_AT_EXEC=pending" "$(cat "$exec_log")"
check_contains "lock 应用了终结 DROP" "iptables -w 5 -A TSM-LOCK -j DROP" "$(cat "$exec_log")"
# 经 tailnet confirm 收尾，并验证计时器被停
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null
check "完整流程 confirm" "confirmed" "$(tsm_guard_read status)"

# --- kill PID cmdline 校验：无关进程不被误杀 ---
sleep 60 &
innocent=$!
tsm_guard_write_state iptables "$future" "$innocent" pending "nohup"
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null
if kill -0 "$innocent" 2>/dev/null; then alive=1; else alive=0; fi
check "H4 无关 PID 不误杀" 1 "$alive"
kill "$innocent" 2>/dev/null || true

# 无快照时 restore 报错（不静默）
rm -f "$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_restore iptables >/dev/null 2>&1 || rc=$?
check "无快照 restore 报错" 1 "$rc"
# 第二十八轮：confirm 验快照完整性，后续 confirm
# 夹具须有完整快照，恢复生成一份。
r28_gen=$(tsm_guard_read generation 2>/dev/null || true)
tsm_fw_snapshot iptables "$r28_gen" >/dev/null 2>&1 || true
r28_hash=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT" 2>/dev/null || true)
tsm_guard_write_state iptables 0 0 confirmed "" 0 0 0 \
  "$r28_gen" "$r28_hash"

# 密钥过期判定
rc=0; tsm_key_expiry_ok "0001-01-01T00:00:00Z" || rc=$?
check "密钥过期已关闭通过" 0 "$rc"
rc=0; tsm_key_expiry_ok "" 2>/dev/null || rc=$?
check "密钥过期未知拒绝" 1 "$rc"
soon=$(date -d '+1 day' -Is)
rc=0; tsm_key_expiry_ok "$soon" 2>/dev/null || rc=$?
check "密钥临近过期拒绝" 1 "$rc"
far=$(date -d '+90 days' -Is)
rc=0; tsm_key_expiry_ok "$far" 2>/dev/null || rc=$?
check "N6 密钥未关闭一律拒绝" 1 "$rc"

# --- N5 confirm 实连校验：伪造环境变量拒绝、sudo 路径放行 ---
future=$(( $(date +%s) + 600 ))
tsm_guard_write_state iptables "$future" 0 pending ""
tsm_confirm_ss_established() {
  printf '0 0 203.0.113.7:22 203.0.113.9:50000 users:(("sshd",pid=100,fd=3))\n'
}
rc=0; SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null 2>&1 || rc=$?
check "N5 伪造 SSH_CONNECTION 拒绝" 1 "$rc"
check "伪造拒绝后仍 pending" "pending" "$(tsm_guard_read status)"
tsm_confirm_ss_established() {
  # 真实 ss -tnp state established 输出：无 State 列
  printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
  printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))\n'
}
tsm_loginctl_session_peer() { printf '100.101.102.103'; }
rc=0; ( unset SSH_CONNECTION; tsm_confirm ) >/dev/null 2>&1 || rc=$?
check "N5 sudo 无环境变量经 loginctl 确认" 0 "$rc"
check "sudo 路径确认后 confirmed" "confirmed" "$(tsm_guard_read status)"

# --- N8 开机重应用：confirmed 与 pending 未到期 ---
# lock_intact 假实现按真实语义：重应用执行前不完整、计划执行
# 后完整（第九轮重应用后复验 lock_intact）。
tsm_guard_lock_intact() { grep -q 'TSM-LOCK -j DROP' "$exec_log"; }
: >"$exec_log"
tsm_guard_write_state iptables 0 0 confirmed ""
tsm_guard_bootcheck
check_contains "N8 confirmed 开机重应用锁定" "iptables -w 5 -A TSM-LOCK -j DROP" "$(cat "$exec_log")"
check "N8 重应用后仍 confirmed" "confirmed" "$(tsm_guard_read status)"
: >"$exec_log"
future=$(( $(date +%s) + 600 ))
tsm_guard_write_state iptables "$future" 0 pending ""
tsm_guard_bootcheck
check_contains "N8 pending 开机重应用规则" "iptables -w 5 -A TSM-LOCK -j DROP" "$(cat "$exec_log")"
check "N8 pending 重应用后仍 pending" "pending" "$(tsm_guard_read status)"
tsm_guard_lock_intact() { return 0; }
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null

# --- N3 锁 fd 不被后台计时器继承 ---
cat >"$TSM_STATE/fd-test.sh" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
cd "$PWD"
export TSM_TEST_MODE=1 TSM_STATE="$TSM_STATE" TSM_CONF="$TSM_STATE/none.conf"
export TSM_GUARD_STATE="$TSM_STATE/guard.state" TSM_FW_SNAPSHOT="$TSM_STATE/firewall.snapshot"
export TSM_LOG="$TSM_STATE/manager.log" TSM_LOCK="$TSM_STATE/fd.lock"
export TSM_GUARD_TIMER_CMD="$TSM_STATE/fake-timer"
source scripts/tvm-common.sh
for m in status audit firewall guard vhm-link; do tsm_load_lib "\$m"; done
tsm_lock_acquire
tsm_guard_start_timer iptables 5 >/dev/null
EOF
chmod +x "$TSM_STATE/fd-test.sh"
bash "$TSM_STATE/fd-test.sh"
rc=0; flock -n "$TSM_STATE/fd.lock" true || rc=$?
check "N3 父进程退出后锁可立即取得" 0 "$rc"

# --- N6 sshd 仅 loopback 不合规，tailnet 监听合规 ---
cat >"$TSM_STATE/bin/sshd" <<'EOF'
#!/usr/bin/env bash
echo "listenaddress 127.0.0.1:22"
EOF
chmod +x "$TSM_STATE/bin/sshd"
rc=0; tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "N6 sshd 仅 loopback 拒绝" 2 "$rc"
cat >"$TSM_STATE/bin/sshd" <<'EOF'
#!/usr/bin/env bash
echo "listenaddress 100.101.102.104:22"
echo "listenaddress 127.0.0.1:22"
EOF
chmod +x "$TSM_STATE/bin/sshd"
rc=0; (
  tsm_audit_collect() { printf 'tcp\t100.101.102.104\t22\ttailnet\tsshd\n'; }
  tsm_sshd_bind_check
) >/dev/null 2>&1 || rc=$?
check "N6 sshd tailnet 监听合规" 0 "$rc"
rm -f "$TSM_STATE/bin/sshd"

# systemd unit 路径引用
check "unit 路径引用空格" '"/opt/my dir/tvm-manager.sh"' "$(tsm_systemd_quote '/opt/my dir/tvm-manager.sh')"

# --- R1 confirm ss 解析：真实格式（无 State 列）与带 State 列都认 ---
ss_real='Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))'
rc=0; printf '%s\n' "$ss_real" | tsm_confirm_connection_match 100.101.102.103 50000 100.101.102.104 22 || rc=$?
check "R1 真实 ss 格式匹配" 0 "$rc"
ss_estab='State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))'
rc=0; printf '%s\n' "$ss_estab" | tsm_confirm_connection_match 100.101.102.103 50000 100.101.102.104 22 || rc=$?
check "R1 带 State 列格式匹配" 0 "$rc"
ss_listen='State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0 4096 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))'
rc=0; printf '%s\n' "$ss_listen" | tsm_confirm_connection_match 100.101.102.103 || rc=$?
check "R1 LISTEN 行不算实连" 1 "$rc"
ss_v6='0 0 [fd7a:115c:a1e0::104]:22 [fd7a:115c:a1e0::103]:50000 users:(("sshd",pid=100,fd=3))'
rc=0; printf '%s\n' "$ss_v6" | tsm_confirm_connection_match fd7a:115c:a1e0::103 50000 fd7a:115c:a1e0::104 22 || rc=$?
check "R1 tailnet IPv6 真实格式匹配" 0 "$rc"
rc=0; printf '%s\n' "$ss_real" | tsm_confirm_connection_match 100.101.102.103 50001 || rc=$?
check "R1 对端端口不符拒绝" 1 "$rc"

# --- R2 残留跳转：快照拒绝锁网；旧快照恢复计划不删链 ---
rc=0; FAKE_RESIDUAL=1 tsm_fw_snapshot iptables 2>/dev/null || rc=$?
check "R2 残留 TSM 跳转快照拒绝" 1 "$rc"
rc=0; FAKE_DU_FAIL=1 tsm_fw_snapshot iptables 2>/dev/null || rc=$?
check "DOCKER-USER 查询失败（非不存在）拒绝" 1 "$rc"
rc=0; FAKE_DU_ABSENT=1 tsm_fw_snapshot iptables 2>/dev/null || rc=$?
check "DOCKER-USER 链不存在快照通过" 0 "$rc"
check "DOCKER-USER 不存在记录 existed=0" "0" "$(tsm_fw_snapshot_meta docker_user_existed_v4)"
printf '# tsm firewall snapshot v3 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# input_lock_jump_positions_v4=2\n# forward_docker_user_jump_positions_v4=1\n# docker_user_fwd_jump_positions_v4=1\n# input_lock_jump_positions_v6=\n# forward_docker_user_jump_positions_v6=1\n# docker_user_fwd_jump_positions_v6=\n' >"$TSM_FW_SNAPSHOT"
residual_plan=$(tsm_fw_unlock_plan iptables)
check_contains "R2 残留场景重建空链" "iptables -w 5 -N TSM-LOCK" "$residual_plan"
check_contains "R2 残留场景恢复跳转原位" "_tsm_pos=2" "$residual_plan"
check_not_contains "R2 残留场景不删 TSM-LOCK" "iptables -w 5 -X TSM-LOCK" "$residual_plan"
check_not_contains "R2 残留场景不删 TSM-FWD" "iptables -w 5 -X TSM-FWD" "$residual_plan"
recreate_line=$(grep -n "iptables -w 5 -N TSM-LOCK" <<<"$residual_plan" | cut -d: -f1)
restore_jump_line=$(grep -n -- '-I INPUT "$_tsm_pos" -j TSM-LOCK' <<<"$residual_plan" | cut -d: -f1)
check "R2 先建链后恢复跳转" 1 "$([[ $recreate_line -lt $restore_jump_line ]] && echo 1 || echo 0)"

# --- R3 重应用幂等：锁定完整时跳过，不 flush 不重复应用 ---
tsm_guard_lock_intact() { return 0; }
: >"$exec_log"
# 第三十一轮 A3：confirmed 夹具带完整证据（代次+
# 快照哈希），bootcheck 证据校验通过才 rc=0。
printf '# tsm firewall snapshot v4 backend=iptables time=2026-01-01T00:00:00+00:00\n# state=pre-lock\n# backend=iptables\n# generation=gen-r3\n# input_policy_v4=ACCEPT\n# docker_user_existed_v4=0\n# docker_user_jump_existed_v4=0\n# input_lock_jump_positions_v4=\n# forward_docker_user_jump_positions_v4=\n# docker_user_fwd_jump_positions_v4=\n# input_policy_v6=absent\n# docker_user_existed_v6=0\n# docker_user_jump_existed_v6=0\n# input_lock_jump_positions_v6=\n# forward_docker_user_jump_positions_v6=\n# docker_user_fwd_jump_positions_v6=\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n# --- iptables-save ---\n# tsm-snapshot-complete=1\n' >"$TSM_FW_SNAPSHOT"
chmod 600 "$TSM_FW_SNAPSHOT"
tsm_guard_write_state iptables 0 0 confirmed "" 0 0 0 \
  gen-r3 "$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")" ""
tsm_guard_bootcheck
check "R3 锁定完整跳过重应用" "" "$(cat "$exec_log")"
tsm_guard_bootcheck
check "R3 双触发第二次仍跳过" "" "$(cat "$exec_log")"
tsm_guard_lock_intact() { grep -q 'TSM-LOCK -j DROP' "$exec_log"; }
tsm_guard_bootcheck
check_contains "R3 锁定不完整才重应用" "TSM-LOCK" "$(cat "$exec_log")"
tsm_guard_lock_intact() { return 0; }

# --- pending 过期自检：lock 先触发回滚判定再继续 ---
printf '# tsm firewall snapshot v3 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# forward_docker_user_jump_positions_v4=1\n# forward_docker_user_jump_positions_v6=1\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- iptables-save ---\n*filter\nCOMMIT\n# --- ip6tables -w 5 -S ---\n-P INPUT ACCEPT\n# --- ip6tables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- ip6tables-save ---\n*filter\nCOMMIT\n' >"$TSM_FW_SNAPSHOT"
tsm_guard_write_state iptables 1 0 pending ""
: >"$exec_log"
tsm_lock --yes-i-have-rescue-console >/dev/null 2>&1
check_contains "pending 过期先回滚" "iptables -w 5 -D INPUT -j TSM-LOCK" "$(cat "$exec_log")"
check "pending 过期自检后新锁 pending" "pending" "$(tsm_guard_read status)"
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null

# --- H2 单实例锁释放：lock 返回后本进程不再持锁，第二进程可 confirm ---
tsm_guard_write_state iptables 0 0 unlocked ""
tsm_lock --yes-i-have-rescue-console >/dev/null
check "H2 lock 后状态 pending" "pending" "$(tsm_guard_read status)"
rc=0; flock -n "$TSM_LOCK" true || rc=$?
check "H2 lock 返回后锁已释放" 0 "$rc"
sleep 2
sleep 30 &
h2_sshd_pid=$!
cat >"$TSM_STATE/bin/ss" <<EOF
#!/usr/bin/env bash
printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
# pid 用锁后启动的长命进程：第十五轮新连接证明查 sshd
# 进程启动时刻，假 pid=100 的旧进程/已退出进程会被拒。
printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=$h2_sshd_pid,fd=3))\n'
EOF
chmod +x "$TSM_STATE/bin/ss"
rc=0
FAKE_LOCKED=1 SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
  bash scripts/tvm-manager.sh confirm >"$TSM_STATE/h2-confirm.log" 2>&1 || rc=$?
check "H2 第二进程 confirm 成功" 0 "$rc"
[[ $rc == 0 ]] || cat "$TSM_STATE/h2-confirm.log"
check "H2 第二进程 confirm 后 confirmed" "confirmed" "$(tsm_guard_read status)"
kill "$h2_sshd_pid" 2>/dev/null || true
rm -f "$TSM_STATE/bin/ss"
# 引用计数：嵌套 acquire 两次，release 一次仍持锁，第二次才释放
tsm_lock_acquire
tsm_lock_acquire
tsm_lock_release
rc=0; flock -n "$TSM_LOCK" true || rc=$?
check "H2 嵌套 release 一次仍持锁" 1 "$rc"
tsm_lock_release
rc=0; flock -n "$TSM_LOCK" true || rc=$?
check "H2 嵌套 release 两次锁释放" 0 "$rc"

# --- M7 交互确认/通道校验在拿锁前：外部持锁时先报确认/通道错误而非 75 ---
flock "$TSM_LOCK" sleep 3 &
holder=$!
sleep 0.3
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0; tsm_unlock </dev/null >/dev/null 2>&1 || rc=$?
check "M7 unlock 交互确认先于拿锁" 1 "$rc"
future=$(( $(date +%s) + 600 ))
tsm_guard_write_state iptables "$future" 0 pending ""
rc=0; SSH_CONNECTION="203.0.113.9 50000 203.0.113.7 22" tsm_confirm >/dev/null 2>&1 || rc=$?
check "M7 confirm 通道校验先于拿锁" 1 "$rc"
kill "$holder" 2>/dev/null || true
wait "$holder" 2>/dev/null || true
rc=0; tsm_unlock --bogus </dev/null >/dev/null 2>&1 || rc=$?
check "unlock 未知参数报错" 64 "$rc"

# --- M2 unlock 前置查 status：未锁 no-op，未知拒绝不覆盖 ---
# M7 外部持锁的 sleep 子进程可能短暂残留持锁，等锁释放再测
# （第九轮 noop unlock 也拿锁复检，持锁时返回 75 属预期）。
for _wait_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  flock -n "$TSM_LOCK" true && break
  sleep 0.2
done
rm -f "$TSM_GUARD_STATE"
rc=0; tsm_unlock </dev/null >/dev/null 2>&1 || rc=$?
check "M2 从未锁网 unlock 无操作成功" 0 "$rc"
check "M2 从未锁网 unlock 不写状态" "none" "$(tsm_guard_status)"
for st in unlocked rolled-back; do
  tsm_guard_write_state iptables 0 0 "$st" ""
  rc=0; tsm_unlock </dev/null >/dev/null 2>&1 || rc=$?
  check "M2 $st unlock 无操作成功" 0 "$rc"
  check "M2 $st unlock 状态不变" "$st" "$(tsm_guard_read status)"
done
printf 'backend=iptables\ndeadline_epoch=0\ntimer_pid=0\ntimer_kind=\nstatus=confirmd\n' >"$TSM_GUARD_STATE"
rc=0; tsm_unlock </dev/null >/dev/null 2>&1 || rc=$?
check "M3 未知状态 unlock 拒绝" 1 "$rc"
check "M3 未知状态 unlock 不覆盖" "confirmd" "$(tsm_guard_read status)"
rc=0; tsm_lock --yes-i-have-rescue-console >/dev/null 2>&1 || rc=$?
check "M3 未知状态 lock 拒绝" 1 "$rc"
rc=0; tsm_guard_audit_check 1 >/dev/null || rc=$?
check "M3 未知状态 audit 报 BAD" 2 "$rc"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "M7 未知状态 bootcheck 终局码" 2 "$rc"
check "M3 未知状态 bootcheck 不覆盖" "confirmd" "$(tsm_guard_read status)"

# --- M3 pending\r 剥 CR 后判定 pending 并回滚；pending 形似损坏强制回滚 ---
printf '# tsm firewall snapshot v3 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# forward_docker_user_jump_positions_v4=1\n# forward_docker_user_jump_positions_v6=1\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- iptables-save ---\n*filter\nCOMMIT\n# --- ip6tables -w 5 -S ---\n-P INPUT ACCEPT\n# --- ip6tables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- ip6tables-save ---\n*filter\nCOMMIT\n' >"$TSM_FW_SNAPSHOT"
printf 'backend=iptables\r\ndeadline_epoch=1\r\ntimer_pid=0\r\ntimer_kind=\r\nstatus=pending\r\n' >"$TSM_GUARD_STATE"
check "M3 status 剥 CR" "pending" "$(tsm_guard_status)"
# legacy 无证据 pending：回滚照常成功，但证据
# 失败携带终局 2（第三十三轮 A3）。
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "M3 pending CR 过期回滚证据终局" 2 "$rc"
check "M3 pending CR 过期回滚" "rolled-back" "$(tsm_guard_read status)"
future=$(( $(date +%s) + 600 ))
printf 'backend=iptables\ndeadline_epoch=%s\ntimer_pid=0\ntimer_kind=\nstatus=pendingX\n' "$future" >"$TSM_GUARD_STATE"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "M3 pending 形似损坏回滚证据终局" 2 "$rc"
check "M3 pending 形似损坏强制回滚" "rolled-back" "$(tsm_guard_read status)"

# --- M3 backend 损坏回退快照后端；双坏明确失败 ---
printf 'backend=bogus\ndeadline_epoch=1\ntimer_pid=0\ntimer_kind=\nstatus=pending\n' >"$TSM_GUARD_STATE"
check "M3 有效后端回退快照" "iptables" "$(tsm_guard_effective_backend)"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "M3 backend 损坏回滚证据终局" 2 "$rc"
check "M3 backend 损坏靠快照回滚" "rolled-back" "$(tsm_guard_read status)"
printf '# tsm firewall snapshot v3 backend=bogus\n# state=pre-lock\n' >"$TSM_FW_SNAPSHOT"
printf 'backend=bogus\ndeadline_epoch=1\ntimer_pid=0\ntimer_kind=\nstatus=pending\n' >"$TSM_GUARD_STATE"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "M7 backend 双坏 bootcheck 终局码" 2 "$rc"
check "M3 backend 双坏留 rollback-failed" "rollback-failed" "$(tsm_guard_read status)"

# --- M3 audit 状态一致性 ---
# audit 查 boot unit 存在与内容：先装 unit 再测 confirmed 绿
# 第三十一轮 A3：confirmed 夹具须带完整证据，先备
# 有效快照（wrapper 据此补代次/哈希）。
printf '# tsm firewall snapshot v4 backend=iptables time=2026-01-01T00:00:00+00:00\n# state=pre-lock\n# backend=iptables\n# generation=gen-m3\n# input_policy_v4=ACCEPT\n# docker_user_existed_v4=0\n# docker_user_jump_existed_v4=0\n# input_lock_jump_positions_v4=\n# forward_docker_user_jump_positions_v4=\n# docker_user_fwd_jump_positions_v4=\n# input_policy_v6=absent\n# docker_user_existed_v6=0\n# docker_user_jump_existed_v6=0\n# input_lock_jump_positions_v6=\n# forward_docker_user_jump_positions_v6=\n# docker_user_fwd_jump_positions_v6=\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n# --- iptables-save ---\n# tsm-snapshot-complete=1\n' >"$TSM_FW_SNAPSHOT"
chmod 600 "$TSM_FW_SNAPSHOT"
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0; tsm_guard_audit_check 0 >/dev/null 2>&1 || rc=$?
if tsm_systemd_available; then
  check "低危 confirmed 缺 boot unit audit 红" 2 "$rc"
fi
tsm_guard_install_boot_units
rc=0; tsm_guard_audit_check 1 >/dev/null || rc=$?
check "M3 confirmed 规则不完整 audit 红" 2 "$rc"
rc=0; tsm_guard_audit_check 0 >/dev/null || rc=$?
check "M3 confirmed 规则完整 audit 绿" 0 "$rc"
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; tsm_guard_audit_check 0 >/dev/null || rc=$?
check "M3 规则锁定但状态 unlocked audit 红" 2 "$rc"
tsm_guard_write_state iptables 0 0 rollback-failed ""
rc=0; tsm_guard_audit_check 1 >/dev/null || rc=$?
check "M3 rollback-failed audit 红" 2 "$rc"
future=$(( $(date +%s) + 600 ))
# 第四十七轮跨状态防洗白：rollback-failed 剥核心
# 后直写 pending 被拒，构造 pending 前先终态解锁
tsm_guard_write_state iptables 0 0 unlocked ""
tsm_guard_write_state bogus "$future" 0 pending ""
rc=0; tsm_guard_audit_check 0 >/dev/null || rc=$?
check "M3 pending backend 损坏 audit 红" 2 "$rc"

# --- M1 confirm 进程白名单：sshd-session、多 users、空格名、不可见 ---
ss_sess='0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd-session",pid=101,fd=3))'
rc=0; printf '%s\n' "$ss_sess" | tsm_confirm_connection_match 100.101.102.103 50000 100.101.102.104 22 || rc=$?
check "M1 sshd-session 命中" 0 "$rc"
ss_multi='0 0 100.101.102.104:22 100.101.102.103:50000 users:(("evil",pid=999,fd=3),("sshd",pid=100,fd=4))'
rc=0; printf '%s\n' "$ss_multi" | tsm_confirm_connection_match 100.101.102.103 || rc=$?
check "M1 多 users 任一命中" 0 "$rc"
ss_space='0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd evil",pid=999,fd=3))'
rc=0; printf '%s\n' "$ss_space" | tsm_confirm_connection_match 100.101.102.103 || rc=$?
check "M1 进程名含空格不绕过" 1 "$rc"
ss_noproc='0 0 100.101.102.104:22 100.101.102.103:50000'
rc=0; printf '%s\n' "$ss_noproc" | tsm_confirm_connection_match 100.101.102.103 || rc=$?
check "M1 进程不可见拒绝" 1 "$rc"
ss_evil='0 0 100.101.102.104:22 100.101.102.103:50000 users:(("evil",pid=999,fd=3))'
rc=0; printf '%s\n' "$ss_evil" | tsm_confirm_connection_match 100.101.102.103 || rc=$?
check "M1 非白名单进程拒绝" 1 "$rc"

# --- M5 confirm 规则漂移拒绝，状态保留 pending ---
# 第二十八轮 confirm 验快照：先恢复完整快照夹具
tsm_fw_snapshot iptables >/dev/null 2>&1 || true
future=$(( $(date +%s) + 600 ))
tsm_guard_write_state iptables "$future" 0 pending ""
tsm_guard_lock_intact() { return 1; }
rc=0; SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null 2>&1 || rc=$?
check "M5 规则漂移 confirm 拒绝" 1 "$rc"
check "M5 漂移拒绝后仍 pending" "pending" "$(tsm_guard_read status)"
tsm_guard_lock_intact() { return 0; }
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null
check "M5 规则完整 confirm 成功" "confirmed" "$(tsm_guard_read status)"

# --- M4 快照完整性：v4 完整标记、截断/缺元数据/backend 不符拒绝 ---
tsm_fw_snapshot iptables
check "M4 快照完整标记" "1" "$(grep -c '^# tsm-snapshot-complete=1$' "$TSM_FW_SNAPSHOT")"
check "M4 快照 backend 元数据" "iptables" "$(tsm_fw_snapshot_meta backend)"
rc=0; tsm_fw_snapshot_validate iptables || rc=$?
check "M4 完整快照校验通过" 0 "$rc"
cp "$TSM_FW_SNAPSHOT" "$TSM_STATE/snapshot.good"
grep -v 'tsm-snapshot-complete' "$TSM_STATE/snapshot.good" >"$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "M4 截断快照校验拒绝" 1 "$rc"
rc=0; tsm_fw_restore iptables >/dev/null 2>&1 || rc=$?
check "M4 截断快照 restore 不报成功" 1 "$rc"
grep -v '^# input_policy_v4=' "$TSM_STATE/snapshot.good" >"$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "M4 缺元数据快照拒绝" 1 "$rc"
cp "$TSM_STATE/snapshot.good" "$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_snapshot_validate nftables 2>/dev/null || rc=$?
check "M4 backend 不符拒绝" 1 "$rc"

# --- M9 残留任意引用拒绝：条件跳转/goto/交叉链/链残留 ---
for mode in conditional goto cross chain fwdcond; do
  rc=0; FAKE_RESIDUAL_MODE=$mode tsm_fw_snapshot iptables 2>/dev/null || rc=$?
  check "M9 残留 $mode 快照拒绝" 1 "$rc"
done
cp "$TSM_STATE/snapshot.good" "$TSM_FW_SNAPSHOT"

# --- M8 DOCKER-USER existed=0 条件删除 + 位置 clamp 计划 ---
FAKE_DU_ABSENT=1 tsm_fw_snapshot iptables
du_plan=$(tsm_fw_unlock_plan iptables)
check_contains "M8 DU 条件保留逻辑" "保留该链与 FORWARD 跳转" "$du_plan"
check_not_contains "M8 DU 不无条件 flush" $'\niptables -w 5 -F DOCKER-USER' "$du_plan"
check_not_contains "第二十三轮2 existed=0 不重建 DU" \
  "iptables -w 5 -N DOCKER-USER" "$du_plan"
sed -i 's/^# forward_docker_user_jump_positions_v4=.*/# forward_docker_user_jump_positions_v4=99/' "$TSM_FW_SNAPSHOT"
sed -i 's/^# docker_user_existed_v4=.*/# docker_user_existed_v4=1/' "$TSM_FW_SNAPSHOT"
sed -i 's/^# docker_user_jump_existed_v4=.*/# docker_user_jump_existed_v4=1/' "$TSM_FW_SNAPSHOT"
clamp_plan=$(tsm_fw_unlock_plan iptables)
check_contains "M8 越界位置 clamp 计划" "_tsm_pos=99" "$clamp_plan"
check_contains "M8 clamp 条件" '_tsm_pos" -gt $((_tsm_n + 1))' "$clamp_plan"

# --- M10/M8 恢复校验本体：残留空链、保留 DU、clamp 位置 ---
cat >"$TSM_FW_SNAPSHOT" <<'EOF'
# tsm firewall snapshot v3 backend=iptables
# state=pre-lock
# input_policy_v4=ACCEPT
# docker_user_existed_v4=1
# docker_user_jump_existed_v4=1
# input_lock_jump_positions_v4=2
# forward_docker_user_jump_positions_v4=1
# docker_user_fwd_jump_positions_v4=1
# input_policy_v6=ACCEPT
# docker_user_existed_v6=1
# docker_user_jump_existed_v6=1
# input_lock_jump_positions_v6=2
# forward_docker_user_jump_positions_v6=1
# docker_user_fwd_jump_positions_v6=1
EOF
cat >"$TSM_STATE/full.rules" <<'EOF'
-P INPUT ACCEPT
-P FORWARD DROP
-N DOCKER-USER
-N TSM-LOCK
-N TSM-FWD
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -j TSM-LOCK
-A FORWARD -j DOCKER-USER
-A DOCKER-USER -j TSM-FWD
EOF
rc=0; FAKE_FULL_FILE="$TSM_STATE/full.rules" tsm_fw_restore_verify iptables 2>/dev/null || rc=$?
check "M10 残留空链恢复校验通过" 0 "$rc"
printf '%s\n-A TSM-LOCK -j ACCEPT\n' "$(cat "$TSM_STATE/full.rules")" >"$TSM_STATE/full2.rules"
rc=0; FAKE_FULL_FILE="$TSM_STATE/full2.rules" tsm_fw_restore_verify iptables 2>/dev/null || rc=$?
check "M10 残留链非空校验拒绝" 1 "$rc"
cat >"$TSM_FW_SNAPSHOT" <<'EOF'
# tsm firewall snapshot v3 backend=iptables
# state=pre-lock
# input_policy_v4=ACCEPT
# docker_user_existed_v4=0
# docker_user_jump_existed_v4=0
# input_lock_jump_positions_v4=
# forward_docker_user_jump_positions_v4=
# docker_user_fwd_jump_positions_v4=
# input_policy_v6=ACCEPT
# docker_user_existed_v6=0
# docker_user_jump_existed_v6=0
# input_lock_jump_positions_v6=
# forward_docker_user_jump_positions_v6=
# docker_user_fwd_jump_positions_v6=
EOF
cat >"$TSM_STATE/full.rules" <<'EOF'
-P INPUT ACCEPT
-P FORWARD DROP
-N DOCKER-USER
-A FORWARD -j DOCKER-USER
-A DOCKER-USER -j RETURN
EOF
rc=0; FAKE_FULL_FILE="$TSM_STATE/full.rules" tsm_fw_restore_verify iptables 2>/dev/null || rc=$?
check "M8 Docker 已填充 DU 保留校验通过" 0 "$rc"
cat >"$TSM_STATE/full.rules" <<'EOF'
-P INPUT ACCEPT
-P FORWARD DROP
-N DOCKER-USER
-A FORWARD -j DOCKER-USER
EOF
rc=0; FAKE_FULL_FILE="$TSM_STATE/full.rules" tsm_fw_restore_verify iptables 2>/dev/null || rc=$?
check "M8 DU 空链残留校验拒绝" 1 "$rc"
sed -i 's/^# docker_user_existed_v4=0/# docker_user_existed_v4=1/; s/^# docker_user_existed_v6=0/# docker_user_existed_v6=1/; s/^# docker_user_jump_existed_v4=0/# docker_user_jump_existed_v4=1/; s/^# docker_user_jump_existed_v6=0/# docker_user_jump_existed_v6=1/; s/^# forward_docker_user_jump_positions_v4=/# forward_docker_user_jump_positions_v4=99/; s/^# forward_docker_user_jump_positions_v6=/# forward_docker_user_jump_positions_v6=99/' "$TSM_FW_SNAPSHOT"
cat >"$TSM_STATE/full.rules" <<'EOF'
-P INPUT ACCEPT
-P FORWARD DROP
-N DOCKER-USER
-A FORWARD -p tcp --dport 8080 -j ACCEPT
-A FORWARD -j DOCKER-USER
-A DOCKER-USER -j RETURN
EOF
rc=0; FAKE_FULL_FILE="$TSM_STATE/full.rules" tsm_fw_restore_verify iptables 2>/dev/null || rc=$?
check "M8 clamp 到链尾位置校验通过" 0 "$rc"

# --- R5 计划中每条 iptables/ip6tables 命令都带 -w 5 锁等待 ---
no_wait=$(printf '%s\n%s\n' "$(tsm_fw_plan iptables)" "$(tsm_fw_unlock_plan iptables)" \
  | grep -E '(^| )(iptables|ip6tables) -' | grep -vEc '(iptables|ip6tables) -w 5 -' || true)
check "R5 计划命令全带 -w 5" 0 "$no_wait"


# --- 第五轮 H1：ss 输出 >64KB 且首行命中，管道不吃 SIGPIPE ---
rc=0
{
  printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))\n'
  awk 'BEGIN{for(i=0;i<3000;i++) printf "0 0 100.101.102.104:443 100.101.102.103:%d users:((\"nginx\",pid=200,fd=3)) padding-padding-padding\n", 20000+i}'
} | tsm_confirm_connection_match 100.101.102.103 50000 100.101.102.104 22 || rc=$?
check "H1 大 ss 输出首行命中不 SIGPIPE" 0 "$rc"

# --- 第五轮 M1：confirm 写状态失败不假成功、计时保留（pending 不变）---
future=$(( $(date +%s) + 600 ))
tsm_guard_write_state iptables "$future" 0 pending ""
rc=0
(
  tsm_guard_write_state() { return 1; }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm
) >/dev/null 2>&1 || rc=$?
check "M1 confirm 写失败报错" 1 "$rc"
check "M1 confirm 写失败仍 pending" "pending" "$(tsm_guard_read status)"

# --- 第五轮 M9：deadline 远未来按损坏回滚/拒绝确认 ---
far_future=$(( $(date +%s) + 86400 * 30 ))
tsm_guard_write_state iptables "$far_future" 0 pending ""
rc=0; SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null 2>&1 || rc=$?
check "M9 远未来 deadline confirm 拒绝" 1 "$rc"
printf '# tsm firewall snapshot v3 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# forward_docker_user_jump_positions_v4=1\n# forward_docker_user_jump_positions_v6=1\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- iptables-save ---\n*filter\nCOMMIT\n# --- ip6tables -w 5 -S ---\n-P INPUT ACCEPT\n# --- ip6tables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- ip6tables-save ---\n*filter\nCOMMIT\n' >"$TSM_FW_SNAPSHOT"
# 快照已被换成 legacy 形态，证据哈希不符：回滚
# 照常成功，证据失败携带终局 2（第三十三轮 A3）。
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "M9 远未来 deadline bootcheck 证据终局" 2 "$rc"
check "M9 远未来 deadline bootcheck 回滚" "rolled-back" "$(tsm_guard_read status)"

# --- 第五轮 M10：形似损坏状态统一出路 ---
printf 'backend=iptables\ndeadline_epoch=%s\ntimer_pid=0\ntimer_kind=\nstatus=pendingX\n' "$future" >"$TSM_GUARD_STATE"
rc=0; SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null 2>&1 || rc=$?
check "M10 pendingX confirm 拒绝" 1 "$rc"
out_text=$(SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm 2>&1 || true)
check_contains "M10 pendingX 指引 unlock" "tvm unlock" "$out_text"
printf 'backend=iptables\ndeadline_epoch=0\ntimer_pid=0\ntimer_kind=\nstatus=confirmedX\n' >"$TSM_GUARD_STATE"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "M10 confirmedX bootcheck 终局码" 2 "$rc"
rc=0; tsm_lock --yes-i-have-rescue-console >/dev/null 2>&1 || rc=$?
check "M10 confirmedX lock 拒绝" 1 "$rc"
out_text=$(tsm_lock --yes-i-have-rescue-console 2>&1 || true)
check_contains "M10 confirmedX lock 指引修正 status" "修正为 confirmed" "$out_text"

# --- 第五轮 M7：rollback-failed bootcheck 终局码；unit 防重试环 ---
tsm_guard_write_state iptables 0 0 rollback-failed ""
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "M7 rollback-failed 终局码" 2 "$rc"
tsm_guard_install_boot_units
unit_text=$(cat "$TSM_STATE/systemd/tsm-guard-rollback.service")
check_contains "M7 unit RestartPreventExitStatus" "RestartPreventExitStatus=2" "$unit_text"
check_not_contains "第八轮3 unit 无 StartLimit 放弃上限" "StartLimitBurst" "$unit_text"

# --- 第五轮 M11：systemd 在但 boot unit 补装失败，confirm 拒绝 ---
tsm_guard_write_state iptables "$future" 0 pending ""
rc=0
(
  tsm_systemd_available() { return 0; }
  tsm_guard_boot_units_present() { return 1; }
  tsm_guard_install_boot_units() { return 1; }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm
) >/dev/null 2>&1 || rc=$?
check "M11 boot unit 缺失补装失败 confirm 拒绝" 1 "$rc"
check "M11 拒绝后仍 pending" "pending" "$(tsm_guard_read status)"

# --- 第五轮 M8：nohup worker 等锁失败重试而非一次性退出 ---
retry_count=0
rc=0
(
  tsm_guard_bootcheck() {
    retry_count=$((retry_count + 1))
    echo "$retry_count" >"$TSM_STATE/retry.count"
    if ((retry_count < 3)); then return 75; fi
    return 0
  }
  TSM_ROLLBACK_RETRY_SEC=0 TSM_ROLLBACK_RETRY_MAX=5 tsm_guard_rollback_worker iptables 0
) >/dev/null 2>&1 || rc=$?
check "M8 nohup worker 重试后成功" 0 "$rc"
check "M8 nohup worker 重试次数" 3 "$(cat "$TSM_STATE/retry.count")"

# --- 状态解析：重复 status 键判 unknown（第
# 四十九轮低危，不再取最后一行）、大小写规范化 ---
printf 'backend=iptables\nstatus=pending\nstatus=CONFIRMED\n' >"$TSM_GUARD_STATE"
check "状态重复键判unknown" "unknown" "$(tsm_guard_status)"
printf 'backend=iptables\nstatus=CONFIRMED\n' >"$TSM_GUARD_STATE"
check "状态大小写规范化" "confirmed" "$(tsm_guard_status)"


# --- 第五轮 H2：状态未锁但有残留规则，unlock 清理而非假成功 ---
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; FAKE_RESIDUAL=1 tsm_fw_residual_present iptables || rc=$?
check "H2 残留检测命中" 0 "$rc"
rc=0; FAKE_RESIDUAL=0 tsm_fw_residual_present iptables || rc=$?
check "H2 无残留检测" 1 "$rc"
# 非交互时残留 unlock 必须拒绝（不报成功）
rc=0; FAKE_RESIDUAL=1 tsm_unlock </dev/null >/dev/null 2>&1 || rc=$?
check "H2 残留 unlock 非交互拒绝" 1 "$rc"
# 交互确认后按快照清理
printf '# tsm firewall snapshot v3 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# forward_docker_user_jump_positions_v4=1\n# forward_docker_user_jump_positions_v6=1\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- iptables-save ---\n*filter\nCOMMIT\n# --- ip6tables -w 5 -S ---\n-P INPUT ACCEPT\n# --- ip6tables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- ip6tables-save ---\n*filter\nCOMMIT\n' >"$TSM_FW_SNAPSHOT"
: >"$exec_log"
rc=0
(
  tsm_confirm_yes() { return 0; }
  FAKE_RESIDUAL=1 tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "H2 残留 unlock 清理成功" 0 "$rc"
check_contains "H2 残留清理执行恢复计划" "iptables -w 5 -D INPUT -j TSM-LOCK" "$(cat "$exec_log")"
check "H2 残留清理后状态 unlocked" "unlocked" "$(tsm_guard_read status)"
# 无快照残留清理计划含策略恢复与 hold 清理
rm -f "$TSM_FW_SNAPSHOT"
cleanup_plan=$(tsm_fw_residual_cleanup_plan iptables)
check_contains "H2 无快照清理恢复 INPUT 策略" "iptables -w 5 -P INPUT ACCEPT" "$cleanup_plan"
check_contains "H2 无快照清理删 hold 链" "iptables -w 5 -X TSM-HOLD" "$cleanup_plan"
tsm_guard_write_state iptables 0 0 rolled-back ""
: >"$exec_log"
rc=0
(
  tsm_confirm_yes() { return 0; }
  FAKE_RESIDUAL=1 tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "H2 无快照残留 unlock 成功" 0 "$rc"
check_contains "H2 无快照残留执行清理计划" "iptables -w 5 -P INPUT ACCEPT" "$(cat "$exec_log")"
# pending-like unlock 回滚（M10 统一出路）
printf '# tsm firewall snapshot v3 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# forward_docker_user_jump_positions_v4=1\n# forward_docker_user_jump_positions_v6=1\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- iptables-save ---\n*filter\nCOMMIT\n# --- ip6tables -w 5 -S ---\n-P INPUT ACCEPT\n# --- ip6tables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- ip6tables-save ---\n*filter\nCOMMIT\n' >"$TSM_FW_SNAPSHOT"
printf 'backend=iptables\ndeadline_epoch=%s\ntimer_pid=0\ntimer_kind=\nstatus=pendingX\n' "$future" >"$TSM_GUARD_STATE"
rc=0
(
  tsm_confirm_yes() { return 0; }
  tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "M10 pendingX unlock 回滚成功" 0 "$rc"
check "M10 pendingX unlock 后 unlocked" "unlocked" "$(tsm_guard_read status)"
# unlock 写状态失败不假成功（M1）
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0
(
  tsm_confirm_yes() { return 0; }
  tsm_guard_write_state() { return 1; }
  tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "M1 unlock 写失败报错" 1 "$rc"
check "M1 unlock 写失败状态不变" "confirmed" "$(tsm_guard_read status)"

# --- 第五轮 M6：重应用 hold 链先于 flush、撤 hold 在后 ---
reapply_plan=$(tsm_fw_reapply_plan iptables)
hold_line=$(grep -m1 -n "TSM-HOLD" <<<"$reapply_plan" | cut -d: -f1)
flush_line=$(grep -m1 -n "iptables -w 5 -F TSM-LOCK" <<<"$reapply_plan" | cut -d: -f1)
unhold_line=$(grep -m1 -n "iptables -w 5 -X TSM-HOLD" <<<"$reapply_plan" | cut -d: -f1)
check "M6 hold 先于自有链重建" 1 "$([[ $hold_line -lt $flush_line ]] && echo 1 || echo 0)"
check "M6 撤 hold 在重建之后" 1 "$([[ $unhold_line -gt $flush_line ]] && echo 1 || echo 0)"
check_contains "M6 hold 链终结 DROP" "-A TSM-HOLD -j DROP" "$reapply_plan"
check_contains "M6 FORWARD hold" "-j TSM-HOLD-FWD" "$reapply_plan"
reapply_nft=$(tsm_fw_reapply_plan nftables)
check_contains "M6 nft hold 表" "table inet tsmhold" "$reapply_nft"
check_contains "M6 nft 撤 hold 表" "nft delete table inet tsmhold" "$reapply_nft"
check_contains "M6 恢复计划撤 hold" "iptables -w 5 -X TSM-HOLD" "$(tsm_fw_unlock_plan iptables)"

# --- 第五轮 M4：ip6tables 缺失且 IPv6 禁用，计划无 v6 命令 ---
rc=0
(
  tsm_have() { [[ $1 != ip6tables ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_ipv6_enabled() { return 1; }
  plan_no6=$(tsm_fw_plan iptables)
  [[ $plan_no6 != *ip6tables* ]] || exit 3
  tsm_fw_snapshot iptables || exit 4
  [[ $(tsm_fw_snapshot_meta input_policy_v6) == absent ]] || exit 5
  tsm_fw_snapshot_validate iptables || exit 6
  unlock_no6=$(tsm_fw_unlock_plan iptables)
  [[ $unlock_no6 != *ip6tables* ]] || exit 7
) >/dev/null 2>&1 || rc=$?
check "M4 无 ip6tables 计划/快照/恢复无 v6 命令" 0 "$rc"

# --- 第五轮 M3：nft 残留/foreign 表拒绝快照与恢复 ---
cat >"$TSM_STATE/bin/nft" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "list ruleset")
    if [[ ${FAKE_NFT_TSM:-0} == 1 ]]; then
      printf 'table inet tsm {\n\tchain input {\n\t}\n}\n'
    else
      printf 'table inet filter {\n}\n'
    fi ;;
  "list table inet tsm") [[ ${FAKE_NFT_TSM:-0} == 1 ]] ;;
  "list table inet tsmhold") exit 1 ;;
  *) echo "fake nft $*" ;;
esac
EOF
chmod +x "$TSM_STATE/bin/nft"
rc=0; FAKE_NFT_TSM=1 tsm_fw_snapshot nftables 2>/dev/null || rc=$?
check "M3 nft 残留表快照拒绝" 1 "$rc"
rc=0; FAKE_NFT_TSM=0 tsm_fw_snapshot nftables 2>/dev/null || rc=$?
check "M3 nft 无残留表快照通过" 0 "$rc"
printf '# tsm firewall snapshot v4 backend=nftables\n# state=pre-lock\n# backend=nftables\n# --- nft list ruleset ---\ntable inet tsm {\n}\n# tsm-snapshot-complete=1\n' >"$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_restore nftables >/dev/null 2>&1 || rc=$?
check "M3 快照含 foreign tsm 表拒绝恢复" 1 "$rc"
# 保留假 nft（表不存在）供后续双后端残留检查

# --- 第五轮 M8：计划逐行超时 + fd 9 不继承 ---
rc=0
(
  unset TSM_FW_EXEC
  TSM_PLAN_TIMEOUT=1 tsm_fw_exec_plan "sleep 3"
) >/dev/null 2>&1 || rc=$?
check "M8 计划行超时失败" 1 "$rc"
tsm_lock_acquire
rc=0
(
  unset TSM_FW_EXEC
  tsm_fw_exec_plan 'if [ -e /proc/$$/fd/9 ]; then exit 3; fi'
) >/dev/null 2>&1 || rc=$?
check "M8 计划子进程不继承 fd 9" 0 "$rc"
tsm_lock_release
rc=0
(
  unset TSM_FW_EXEC
  tsm_fw_exec_plan 'false || return 1; echo should-not-print'
) >/dev/null 2>&1 || rc=$?
check "M8 计划行 return 语义保留" 1 "$rc"


# --- 第五轮 M5：无 python3 锁前明确报缺依赖 ---
rc=0
out_text=$(
  # 前文覆写过前置条件为假实现，重载 status.sh 恢复真实函数
  source scripts/lib/status.sh
  tsm_have() { [[ $1 != python3 ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_tailscale_lock_preconditions 2>&1
) || rc=$?
check "M5 无 python3 前置校验拒绝" 1 "$rc"
check_contains "M5 无 python3 明说缺依赖" "缺少依赖 python3" "$out_text"

# --- M11 lock_intact 本体：重载 guard.sh 恢复真实函数后测 ---
# shellcheck source=../scripts/lib/guard.sh
source scripts/lib/guard.sh
# 第三十一轮：重载覆盖了 write_state wrapper，重新安装
# （手工 pending/confirmed 夹具完整证据口径）。
_install_write_state_wrapper
_install_confirm_process_fixture
fixture_lock_ticks=$(_tsm_guard_lock_uptime_ticks_now)
fixture_process_ticks=$(_tsm_confirm_process_starttime_ticks 2147483647 || true)
check "重载后 sshd starttime 夹具恢复" 1 \
  "$([[ $fixture_process_ticks =~ ^[0-9]+$ &&
        $fixture_process_ticks -gt $fixture_lock_ticks ]] && echo 1 || echo 0)"
fixture_process_epoch=$(_tsm_confirm_process_start_epoch 2147483647 || true)
check "重载后 sshd epoch 夹具恢复" 1 \
  "$([[ $fixture_process_epoch =~ ^[0-9]+$ &&
        $fixture_process_epoch -ge $(date +%s) ]] && echo 1 || echo 0)"
rc=0; FAKE_LOCKED=1 tsm_guard_lock_intact iptables || rc=$?
check "M11 lock_intact 锁定完整" 0 "$rc"
rc=0; FAKE_LOCKED=0 tsm_guard_lock_intact iptables || rc=$?
check "M11 lock_intact 未锁不完整" 1 "$rc"
tsm_have() { [[ $1 != ip6tables ]] && command -v "$1" >/dev/null 2>&1; }
tsm_ipv6_enabled() { return 0; }
rc=0; FAKE_LOCKED=1 tsm_guard_lock_intact iptables || rc=$?
check "M6 lock_intact IPv6 缺 ip6tables 不完整" 1 "$rc"
tsm_have() { [[ $1 != iptables && $1 != ip6tables && $1 != nft ]] && command -v "$1" >/dev/null 2>&1; }
rc=0; tsm_guard_lock_intact iptables || rc=$?
check "M6 lock_intact 双缺失不完整" 1 "$rc"
rc=0; tsm_guard_lock_intact nftables || rc=$?
check "M6 lock_intact nft 缺失不完整" 1 "$rc"
rc=0; tsm_guard_lock_intact bogus || rc=$?
check "M11 lock_intact 未知后端不完整" 1 "$rc"
tsm_have() { command -v "$1" >/dev/null 2>&1; }
tsm_ipv6_enabled() { [[ -e /proc/net/if_inet6 ]]; }

# --- 第六轮 H1 + 第七轮 H1：无 ip6tables 重应用分情形 ---
# IPv6 禁用 + 无 ip6tables：计划生成成功且无 v6 命令
rc=0
(
  tsm_have() { [[ $1 != ip6tables ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_ipv6_enabled() { return 1; }
  plan_reapply_no6=$(tsm_fw_reapply_plan iptables) || exit 3
  # 警告注释可提 ip6tables，但不许有 ip6tables 命令行
  if grep -Eq '(^| )ip6tables -w' <<<"$plan_reapply_no6"; then exit 4; fi
  [[ $plan_reapply_no6 == *"TSM-HOLD"* ]] || exit 5
) >/dev/null 2>&1 || rc=$?
check "H1 IPv6禁用无 ip6tables 重应用计划生成成功" 0 "$rc"

# --- 第六轮 M1/M2：hold 行 && 串联、复用校验、nft 撤 hold 不掩盖 ---
reapply_plan2=$(tsm_fw_reapply_plan iptables)
check_contains "M1 hold 建立 && 串联" "&& iptables -w 5 -A TSM-HOLD -j DROP" "$reapply_plan2"
check_contains "M2 hold 复用验内容白名单" "grep -qvE" "$reapply_plan2"
check_contains "M2 hold 复用验首位" "grep -c '^-A INPUT -j TSM-HOLD" "$reapply_plan2"
reapply_nft2=$(tsm_fw_reapply_plan nftables)
check_not_contains "M1 nft 撤 hold 不 || true 掩盖" "delete table inet tsmhold 2>/dev/null || true" "$reapply_nft2"
check_contains "M1 nft hold 建立 && 串联" "&& nft add table inet tsmhold" "$reapply_nft2"
unlock_nft_plan=$(tsm_fw_unlock_plan nftables)
check_not_contains "M1 nft 解锁删表不掩盖" "delete table inet tsm 2>/dev/null || true" "$unlock_nft_plan"

# --- 第六轮 M3：nft 表状态区分不存在/无法判定 ---
cat >"$TSM_STATE/bin/nft" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "list table inet tsm")
    case ${FAKE_NFT_STATE:-absent} in
      exists) echo "table inet tsm { }"; exit 0 ;;
      perm) echo "mnl.c:61: Unable to initialize Netlink socket: Operation not permitted" >&2; exit 3 ;;
      *) echo "Error: No such file or directory" >&2; exit 1 ;;
    esac ;;
  "list table inet tsmhold") echo "Error: No such file or directory" >&2; exit 1 ;;
  "list ruleset") printf 'table inet filter {\n}\n' ;;
  *) echo "fake nft $*" ;;
esac
EOF
chmod +x "$TSM_STATE/bin/nft"
rc=0; FAKE_NFT_STATE=exists tsm_nft_table_state tsm || rc=$?
check "M3 nft 表存在" 0 "$rc"
rc=0; FAKE_NFT_STATE=absent tsm_nft_table_state tsm || rc=$?
check "M3 nft 表不存在" 1 "$rc"
rc=0; FAKE_NFT_STATE=perm tsm_nft_table_state tsm || rc=$?
check "M3 nft 权限失败无法判定" 2 "$rc"
rc=0; FAKE_NFT_STATE=perm tsm_fw_residual_present nftables || rc=$?
check "M3 nft 残留权限失败无法判定" 2 "$rc"
rc=0; FAKE_NFT_STATE=perm tsm_fw_restore_verify nftables >/dev/null 2>&1 || rc=$?
check "M3 nft 恢复校验权限失败不报成功" 1 "$rc"

# --- 第六轮 M5：foreign tsmhold 拒绝恢复与重应用 ---
printf '# tsm firewall snapshot v4 backend=nftables\n# state=pre-lock\n# backend=nftables\n# --- nft list ruleset ---\ntable inet tsmhold {\n}\n# tsm-snapshot-complete=1\n' >"$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_restore nftables >/dev/null 2>&1 || rc=$?
check "M5 快照含 foreign tsmhold 拒绝恢复" 1 "$rc"
rc=0; tsm_guard_reapply_lock nftables >/dev/null 2>&1 || rc=$?
check "M5 foreign tsmhold 拒绝重应用终局码" 2 "$rc"

# --- 第六轮 M6：仅 INPUT 策略 DROP 残留 rc=3；空链引用无锁定效果 ---
printf -- '-P INPUT DROP\n-P FORWARD DROP\n-N DOCKER-USER\n' >"$TSM_STATE/full-policy.txt"
rc=0; FAKE_FULL_FILE="$TSM_STATE/full-policy.txt" tsm_fw_residual_present iptables || rc=$?
check "M6 仅策略 DROP 残留 rc=3" 3 "$rc"
printf -- '-P INPUT ACCEPT\n-N FOO\n-N TSM-LOCK\n-A FOO -p tcp --dport 22 -j TSM-LOCK\n' >"$TSM_STATE/full-empty.txt"
rc=0; FAKE_FULL_FILE="$TSM_STATE/full-empty.txt" tsm_fw_residual_active iptables || rc=$?
check "M7 空链被他人引用无锁定效果" 1 "$rc"
printf -- '-P INPUT ACCEPT\n-N TSM-LOCK\n-A TSM-LOCK -j DROP\n' >"$TSM_STATE/full-nonempty.txt"
rc=0; FAKE_FULL_FILE="$TSM_STATE/full-nonempty.txt" tsm_fw_residual_active iptables || rc=$?
check "M7 非空自有链仍有锁定效果" 0 "$rc"

# --- 第六轮 M7：rollback-failed + 坏快照 unlock 转残留清理 ---
printf 'backend=iptables\ndeadline_epoch=0\ntimer_pid=0\ntimer_kind=\nstatus=rollback-failed\n' >"$TSM_GUARD_STATE"
printf 'garbage snapshot\n' >"$TSM_FW_SNAPSHOT"
: >"$exec_log"
rc=0
(
  tsm_confirm_yes() { return 0; }
  FAKE_RESIDUAL=1 tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "M7 rollback-failed 坏快照转残留清理成功" 0 "$rc"
check "M7 转残留清理后 unlocked" "unlocked" "$(tsm_guard_read status)"
check_contains "M7 残留清理恢复策略" "iptables -w 5 -P INPUT ACCEPT" "$(cat "$exec_log")"
# 无快照 rollback-failed 同样有出路
printf 'backend=iptables\ndeadline_epoch=0\ntimer_pid=0\ntimer_kind=\nstatus=rollback-failed\n' >"$TSM_GUARD_STATE"
rm -f "$TSM_FW_SNAPSHOT"
rc=0
(
  tsm_confirm_yes() { return 0; }
  FAKE_RESIDUAL=1 tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "M7 rollback-failed 无快照转残留清理成功" 0 "$rc"

# --- 第六轮 M8：状态键名变体不读成 none ---
printf 'backend=iptables\nSTATUS=pending\n' >"$TSM_GUARD_STATE"
check "M8 STATUS 大写键读出 pending" "pending" "$(tsm_guard_status)"
printf 'backend=iptables\nstatus = pendingX\n' >"$TSM_GUARD_STATE"
check "M8 键侧空格读出 pendingX" "pendingx" "$(tsm_guard_status)"
printf 'backend = iptables\nstatus=confirmed\n' >"$TSM_GUARD_STATE"
check "M8 backend 键空格读出" "iptables" "$(tsm_guard_read backend)"

# --- 第六轮 M11：数值环境变量算术注入不执行 ---
rm -f "$TSM_STATE/pwned"
rc=0
(
  tsm_guard_bootcheck() { return 0; }
  TSM_ROLLBACK_RETRY_MAX='x[$(touch '"$TSM_STATE"'/pwned)]' \
  TSM_ROLLBACK_RETRY_SEC='y[$(touch '"$TSM_STATE"'/pwned)]' \
    tsm_guard_rollback_worker iptables 0
) >/dev/null 2>&1 || rc=$?
check "M11 回滚重试参数注入不执行 rc" 0 "$rc"
check "M11 注入文件未创建" 0 "$([[ -e $TSM_STATE/pwned ]] && echo 1 || echo 0)"
rc=0
(
  unset TSM_FW_EXEC
  TSM_PLAN_TIMEOUT='x[$(touch '"$TSM_STATE"'/pwned)]' tsm_fw_exec_plan "true"
) >/dev/null 2>&1 || rc=$?
check "M11 计划超时参数注入不执行 rc" 0 "$rc"
check "M11 计划超时注入文件未创建" 0 "$([[ -e $TSM_STATE/pwned ]] && echo 1 || echo 0)"

# --- 第六轮 M14：boot unit 带自定义路径环境 ---
tsm_guard_install_boot_units
check_contains "M14 boot unit 带 TSM_STATE 环境" "\"TSM_STATE=$TSM_STATE\"" "$(cat "$TSM_STATE/systemd/tsm-guard-rollback.service")"

# --- 第六轮 M10：可写路径指向系统关键路径拒绝 ---
rc=0
(
  tsm_test_mode() { return 1; }
  TSM_LOCK=/etc/passwd tsm_state_init
) >/dev/null 2>&1 || rc=$?
check "M10 TSM_LOCK 系统路径拒绝" 1 "$rc"


# --- 第七轮 H1：IPv6 启用无 ip6tables 重应用失败，不假成功 ---
rc=0
(
  tsm_have() { [[ $1 != ip6tables ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_ipv6_enabled() { return 0; }
  tsm_fw_reapply_plan iptables >/dev/null 2>&1
) || rc=$?
check "H1 IPv6启用无 ip6tables 重应用计划失败" 1 "$rc"
rc=0
(
  tsm_have() { [[ $1 != ip6tables ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_ipv6_enabled() { return 0; }
  tsm_guard_lock_intact() { return 1; }
  tsm_guard_reapply_lock iptables >/dev/null 2>&1
) || rc=$?
check "H1 IPv6启用无 ip6tables 重应用不假成功" 1 "$rc"

# --- 第七轮 M1：nft hold 结构化白名单 ---
nft_hold_good='table inet tsmhold {
	chain forward {
		type filter hook forward priority -20; policy drop;
		iifname "lo" accept
		ct state established,related accept
		iifname "tailscale0" accept
		iifname "docker0" accept
		iifname "br-0123456789ab" accept
	}
	chain input {
		type filter hook input priority -20; policy drop;
		iifname "lo" accept
		ct state established,related accept
		iifname "tailscale0" accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
		ip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
	}
}'
rc=0; printf '%s\n' "$nft_hold_good" | tsm_nft_hold_valid || rc=$?
check "M1 nft hold 合法表通过" 0 "$rc"
rc=0; printf '%s\n' "${nft_hold_good/iifname \"docker0\" accept/iifname \"eth0\" accept}" | tsm_nft_hold_valid || rc=$?
check "M1 nft hold eth0 accept 拒绝" 1 "$rc"
rc=0; printf '%s\n' "${nft_hold_good/priority -20; policy drop/priority -30; policy accept}" | tsm_nft_hold_valid || rc=$?
check "M1 nft hold priority/policy 异常拒绝" 1 "$rc"
nft_hold_comment='table inet tsmhold {
	chain input {
		type filter hook input priority -20; policy drop;
		iifname "tailscale0" accept comment "tailscale0 tailscale0 policy drop hook forward"
	}
	chain forward {
		type filter hook forward priority -20; policy drop;
		iifname "eth0" accept comment "tailscale0"
	}
}'
rc=0; printf '%s\n' "$nft_hold_comment" | tsm_nft_hold_valid || rc=$?
check "M1 nft hold comment 凑数拒绝" 1 "$rc"
reapply_nft7=$(tsm_fw_reapply_plan nftables)
check_contains "M1 nft hold 计划用 awk 白名单" "awk -v expected='docker0 br-0123456789ab' 'function trim" "$reapply_nft7"
check_not_contains "M1 nft hold 计划无子串计数" "grep -cw accept" "$reapply_nft7"
# M3 nft forward hold 先建
fwd_hold_line=$(grep -n "add chain inet tsmhold forward" <<<"$reapply_nft7" | cut -d: -f1)
in_hold_line=$(grep -n "add chain inet tsmhold input" <<<"$reapply_nft7" | cut -d: -f1)
# 同一行内比较字符位置
fwd_pos=$(printf '%s' "$reapply_nft7" | awk 'NR==1{print index($0, "add chain inet tsmhold forward")}')
in_pos=$(printf '%s' "$reapply_nft7" | awk 'NR==1{print index($0, "add chain inet tsmhold input")}')
check "M3 nft forward hold 先于 input 建" 1 "$([[ $fwd_pos -gt 0 && $fwd_pos -lt $in_pos ]] && echo 1 || echo 0)"
: "${fwd_hold_line:-}" "${in_hold_line:-}"

# --- 第七轮 M3 + 第九轮 7：iptables hold 先 flush 重建再插
# 首位跳转（坏 hold 不可达时不先激活它；已在首位原地 flush）---
reapply_ipt7=$(tsm_fw_reapply_plan iptables)
hold_first=$(printf '%s\n' "$reapply_ipt7" | head -1)
hold_flush_pos=$(printf '%s' "$hold_first" | awk '{print index($0, "-F TSM-HOLD")}')
hold_insert_pos=$(printf '%s' "$hold_first" | awk '{print index($0, "-I INPUT 1 -j TSM-HOLD")}')
check "第九轮7 hold 先 flush 后插跳转" 1 \
  "$([[ $hold_flush_pos -gt 0 && $hold_insert_pos -gt $hold_flush_pos ]] && echo 1 || echo 0)"

# --- 第七轮 M4：unhold 他人引用保留空链计划 ---
unlock_plan7=$(tsm_fw_unlock_plan iptables)
check_contains "M4 unhold 保留空链提示" "仍被他人规则引用，保留空链" "$unlock_plan7"

# --- 第七轮 M6：unlock 另一后端无法判定不报成功 ---
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0
(
  tsm_fw_residual_present() { if [[ $1 == nftables ]]; then return 2; fi; return 1; }
  _tsm_unlock_candidates() { printf 'iptables\nnftables\n'; }
  tsm_unlock </dev/null >/dev/null 2>&1
) || rc=$?
check "M6 unlock 另一后端无法判定拒绝成功" 1 "$rc"

# --- 第七轮 M7：lock 前查另一后端残留 ---
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0
(
  export TSM_FW_BACKEND=iptables
  tsm_fw_residual_present() { if [[ $1 == nftables ]]; then return 0; fi; return 1; }
  tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
  tsm_lock --yes-i-have-rescue-console >/dev/null 2>&1
) || rc=$?
check "M7 lock 另一后端残留拒绝" 1 "$rc"
check "M7 lock 拒绝后状态不变" "unlocked" "$(tsm_guard_read status)"

# --- 第七轮 M8：fallback foreign 保护 + 整表删除确认文案 ---
printf '# tsm firewall snapshot v4 backend=nftables\n# state=pre-lock\n# backend=nftables\n# --- nft list ruleset ---\ntable inet tsm {\n}\n# tsm-snapshot-complete=1\n' >"$TSM_FW_SNAPSHOT"
rc=0; _tsm_unlock_residual_cleanup nftables >/dev/null 2>&1 || rc=$?
check "M8 快照 foreign 表残留清理拒绝" 1 "$rc"
rm -f "$TSM_FW_SNAPSHOT"
# 整表删除确认文案存在于 unlock 流程（源码核查）
check_contains "M8 整表删除明说确认" "整表删除 table inet tsm" "$(cat scripts/lib/guard.sh)"

# --- 第七轮 M9：恢复路径白名单 ---
for bad_path in /var /home /srv /opt /var/lib /home/user/.ssh/authorized_keys /srv/authorized_keys; do
  rc=0; tsm_path_writable_ok "$bad_path" state || rc=$?
  check "M9 宽目录/敏感路径拒绝 $bad_path" 1 "$rc"
done
rc=0; tsm_path_writable_ok /srv/tsm-state state || rc=$?
check "M9 合理自定义状态目录放行" 0 "$rc"
rc=0; tsm_path_writable_ok /opt/tsm/state/manager.lock file || rc=$?
check "M9 合理自定义锁文件放行" 0 "$rc"
rc=0
(
  tsm_test_mode() { return 1; }
  TSM_STATE=/home tsm_state_init
) >/dev/null 2>&1 || rc=$?
check "M9 TSM_STATE=/home 拒绝" 1 "$rc"
rc=0
(
  tsm_test_mode() { return 1; }
  TSM_LOCK=/home/user/.ssh/authorized_keys tsm_state_init
) >/dev/null 2>&1 || rc=$?
check "M9 TSM_LOCK=authorized_keys 拒绝" 1 "$rc"

# --- 第七轮低危：stop_timer 捕获值、状态 BOM/空值/backend 大小写 ---
for manager in tvm-manager.sh tsm-manager.sh; do
  bash -c 'exec -a "$1 _guard-rollback" sleep 60' _ "$manager" &
  timer_victim=$!
  tsm_guard_stop_timer nohup "$timer_victim"
  sleep 0.2
  if [[ -r /proc/$timer_victim/stat ]] && [[ $(awk '{print $3}' "/proc/$timer_victim/stat") != Z ]]; then
    alive=1; kill "$timer_victim" 2>/dev/null || true
  else
    alive=0
  fi
  wait "$timer_victim" 2>/dev/null || true
  check "低危 stop_timer 捕获 pid 真停 $manager" 0 "$alive"
done
printf '\xef\xbb\xbfbackend=IPTABLES\nstatus=confirmed\n' >"$TSM_GUARD_STATE"
check "低危 BOM 状态读出" "confirmed" "$(tsm_guard_status)"
check "低危 backend 大小写归一" "iptables" "$(tsm_guard_effective_backend)"
printf 'backend=iptables\nstatus=\n' >"$TSM_GUARD_STATE"
check "低危 status 空值 unknown" "unknown" "$(tsm_guard_status)"
rm -f "$TSM_GUARD_STATE"
check "低危 无状态文件 none" "none" "$(tsm_guard_status)"
mkdir -p "$TSM_STATE/state-dir-target"
ln -sfn "$TSM_STATE/state-dir-target" "$TSM_GUARD_STATE"
rc=0; tsm_guard_write_state iptables 0 0 unlocked "" >/dev/null 2>&1 || rc=$?
check "低危 write_state 符号链接拒绝" 1 "$rc"
rm -f "$TSM_GUARD_STATE"
# boot unit 内容损坏 audit 红
tsm_guard_install_boot_units
printf 'garbage\n' >"$TSM_STATE/systemd/tsm-guard-rollback.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "低危 boot unit 内容损坏判定" 1 "$rc"
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "低危 boot unit 内容完好判定" 0 "$rc"

# --- 第八轮 1：快照模式另一后端 nft 整表删除须明说确认 ---
tsm_fw_snapshot iptables
tsm_guard_write_state iptables 0 0 confirmed ""
: >"$exec_log"
: >"$TSM_STATE/prompts.log"
rc=0
out_text=$(
  tsm_fw_residual_present() { return 0; }
  tsm_confirm_yes() {
    printf '%s\n' "$1" >>"$TSM_STATE/prompts.log"
    [[ $1 != *整表删除* ]]
  }
  tsm_unlock 2>&1
) || rc=$?
check "第八轮1 整表确认拒绝 unlock 失败" 1 "$rc"
check_contains "第八轮1 补明说确认文案" "整表删除 table inet tsm" "$(cat "$TSM_STATE/prompts.log")"
check "第八轮1 拒绝时未动任何规则" "" "$(cat "$exec_log")"
check "第八轮1 拒绝后状态不变" "confirmed" "$(tsm_guard_read status)"
: >"$exec_log"
rc=0
(
  tsm_fw_residual_present() { return 0; }
  tsm_confirm_yes() { return 0; }
  tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "第八轮1 整表明说确认后 unlock 成功" 0 "$rc"
check_contains "第八轮1 确认后才整表删除" "nft delete table inet tsm" "$(cat "$exec_log")"
check "第八轮1 unlock 后状态 unlocked" "unlocked" "$(tsm_guard_read status)"

# 提示期间模式切换：confirmed 通用确认后状态变 unlocked +
# nft 残留出现，拿锁后重新判定模式并补整表明说确认
tsm_fw_snapshot iptables
tsm_guard_write_state iptables 0 0 confirmed ""
rm -f "$TSM_STATE/mode-switched"
: >"$exec_log"
rc=0
(
  tsm_fw_residual_present() {
    if [[ -e $TSM_STATE/mode-switched ]]; then return 0; fi
    return 1
  }
  tsm_confirm_yes() {
    case $1 in
      *整表删除*) return 1 ;;
      *)
        printf 'backend=iptables\ndeadline_epoch=0\ntimer_pid=0\ntimer_kind=\nstatus=unlocked\n' >"$TSM_GUARD_STATE"
        touch "$TSM_STATE/mode-switched"
        return 0
        ;;
    esac
  }
  tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "第八轮1 模式切换整表拒绝 unlock 失败" 1 "$rc"
check "第八轮1 模式切换拒绝未动规则" "" "$(cat "$exec_log")"
check "第八轮1 模式切换状态不变" "unlocked" "$(tsm_guard_read status)"
rm -f "$TSM_STATE/mode-switched"
# 残留清理本体最后一道：未明说确认不删
: >"$exec_log"
rc=0
(
  unset nft_delete_consented
  tsm_confirm_yes() { return 1; }
  _tsm_unlock_residual_cleanup nftables
) >/dev/null 2>&1 || rc=$?
check "第八轮1 残留清理本体未确认拒绝" 1 "$rc"
check "第八轮1 本体拒绝未执行删表" "" "$(cat "$exec_log")"

# --- 第八轮 4：另一后端二进制缺失按无法判定 ---
rm -f "$TSM_GUARD_STATE" "$TSM_FW_SNAPSHOT"
rc=0
out_text=$(
  export TSM_FW_BACKEND=iptables
  tsm_have() { [[ $1 != nft ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
  tsm_lock --yes-i-have-rescue-console 2>&1
) || rc=$?
check "第八轮4 nft 缺失无证明 lock 拒绝" 1 "$rc"
check_contains "第八轮4 lock 指引安装 nftables" "安装 nftables 包" "$out_text"
check "第八轮4 lock 拒绝未写状态" "none" "$(tsm_guard_status)"
check "第八轮4 lock 拒绝未覆盖快照" 0 "$([[ -e $TSM_FW_SNAPSHOT ]] && echo 1 || echo 0)"
# 状态+快照明确记录本后端且已解锁、boot unit 已卸载：证明放行
tsm_fw_snapshot iptables
tsm_guard_write_state iptables 0 0 unlocked ""
rm -rf "$TSM_STATE/systemd"
rc=0
(
  export TSM_FW_BACKEND=iptables
  tsm_have() { [[ $1 != nft ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_tailscale_lock_preconditions() { printf '100.101.102.103'; }
  # 应用后复验夹具（第二十七轮中危 5）：假执行器不落规则
  tsm_guard_lock_intact() { return 0; }
  tsm_lock --yes-i-have-rescue-console
) >/dev/null 2>&1 || rc=$?
check "第八轮4 有从未用过证明 lock 放行" 0 "$rc"
check "第八轮4 放行后 pending" "pending" "$(tsm_guard_read status)"
# unlock 另一后端缺失不报完全成功
tsm_fw_snapshot iptables
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0
out_text=$(
  tsm_have() { [[ $1 != nft ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_fw_residual_present() { return 0; }
  tsm_confirm_yes() { return 0; }
  tsm_unlock 2>&1
) || rc=$?
check "第八轮4 nft 缺失 unlock 不报成功" 1 "$rc"
check_contains "第八轮4 unlock 明说工具缺失" "工具缺失" "$out_text"
check "第八轮4 unlock 状态保留可重试" "confirmed" "$(tsm_guard_read status)"
# 未锁无残留但另一后端缺失同样不报成功
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0
(
  tsm_have() { [[ $1 != nft ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_fw_residual_present() { return 1; }
  tsm_unlock </dev/null
) >/dev/null 2>&1 || rc=$?
check "第八轮4 未锁 nft 缺失 unlock 拒绝成功" 1 "$rc"

# --- 第八轮 2：恢复路径信任检查 + 日志不跟随符号链接 ---
mkdir -p "$TSM_STATE/userhome"
printf 'user-secret\n' >"$TSM_STATE/userhome/x.lock"
printf 'important\n' >"$TSM_STATE/userhome/important"
if ((EUID == 0)); then
  chown -R nobody:nogroup "$TSM_STATE/userhome" 2>/dev/null || chown -R nobody "$TSM_STATE/userhome"
fi
ln -sfn "$TSM_STATE/userhome/important" "$TSM_STATE/guard-link"
orig_state=$TSM_STATE
out_text=$(
  tsm_test_mode() { return 1; }
  TSM_STATE=/var/lib/tailscale-vps-manager
  TSM_LOG=/var/lib/tailscale-vps-manager/manager.log
  TSM_LOCK=$orig_state/userhome/x.lock
  TSM_GUARD_STATE=$orig_state/guard-link
  TSM_FW_SNAPSHOT=/srv/tsm-state-8th/firewall.snapshot
  tsm_recovery_sanitize_paths 2>/dev/null
  printf 'STATE=%s\nLOG=%s\nLOCK=%s\nGUARD=%s\nSNAP=%s\n' \
    "$TSM_STATE" "$TSM_LOG" "$TSM_LOCK" "$TSM_GUARD_STATE" "$TSM_FW_SNAPSHOT"
)
check_contains "第八轮2 默认状态路径不误拒" "STATE=/var/lib/tailscale-vps-manager" "$out_text"
check_contains "第八轮2 用户锁文件重置默认" "LOCK=/var/lib/tailscale-vps-manager/manager.lock" "$out_text"
check_contains "第八轮2 符号链接状态重置默认" "GUARD=/var/lib/tailscale-vps-manager/guard.state" "$out_text"
check_contains "第八轮2 合法自定义快照不误拒" "SNAP=/srv/tsm-state-8th/firewall.snapshot" "$out_text"
check "第八轮2 用户文件未被截断" "user-secret" "$(cat "$TSM_STATE/userhome/x.lock")"
out_text=$(
  tsm_test_mode() { return 1; }
  TSM_STATE=/srv/tsm-state-8th
  TSM_LOG=/srv/tsm-state-8th/manager.log
  TSM_LOCK=/srv/tsm-state-8th/manager.lock
  TSM_GUARD_STATE=/srv/tsm-state-8th/guard.state
  TSM_FW_SNAPSHOT=/srv/tsm-state-8th/firewall.snapshot
  tsm_recovery_sanitize_paths 2>/dev/null
  printf 'STATE=%s LOCK=%s\n' "$TSM_STATE" "$TSM_LOCK"
)
check "第八轮2 合法自定义路径全保留" \
  "STATE=/srv/tsm-state-8th LOCK=/srv/tsm-state-8th/manager.lock" "$out_text"
# state_init 第二道：生产模式用户锁文件拒绝拿锁且不截断
rc=0
(
  tsm_test_mode() { return 1; }
  TSM_STATE=/var/lib/tailscale-vps-manager
  TSM_LOG=/var/lib/tailscale-vps-manager/manager.log
  TSM_LOCK=$orig_state/userhome/x.lock
  TSM_GUARD_STATE=/var/lib/tailscale-vps-manager/guard.state
  TSM_FW_SNAPSHOT=/var/lib/tailscale-vps-manager/firewall.snapshot
  TSM_LOCK_HELD=0 TSM_LOCK_DEPTH=0
  tsm_lock_acquire
) >/dev/null 2>&1 || rc=$?
check "第八轮2 state_init 信任检查拒绝用户锁" 1 "$rc"
check "第八轮2 拒绝后用户文件仍完整" "user-secret" "$(cat "$TSM_STATE/userhome/x.lock")"
# 日志符号链接不写文件（测试模式也适用）
printf 'log-target\n' >"$TSM_STATE/log-target"
ln -sfn "$TSM_STATE/log-target" "$TSM_STATE/log-link"
( TSM_LOG=$TSM_STATE/log-link tsm_log 信息 "不应写入" ) >/dev/null 2>&1
check "第八轮2 日志符号链接不跟随" "log-target" "$(cat "$TSM_STATE/log-target")"
mkdir -p "$TSM_STATE/real-log-dir"
ln -sfn "$TSM_STATE/real-log-dir" "$TSM_STATE/log-dir-link"
( TSM_LOG=$TSM_STATE/log-dir-link/manager.log tsm_log 信息 "不应写入" ) >/dev/null 2>&1
check "第八轮2 日志父目录符号链接不跟随" 0 \
  "$([[ -e $TSM_STATE/real-log-dir/manager.log ]] && echo 1 || echo 0)"

# --- 第八轮 3：持久失败无限重试、终局码 2 不重试 ---
tsm_guard_install_boot_units
unit_text=$(cat "$TSM_STATE/systemd/tsm-guard-rollback.service")
# 第十二轮低危：StartLimitIntervalSec=0 显式钉死关闭速率限制
# （旧断言“不写”会吃 DefaultStartLimit*，语义随机器漂移）
check_contains "第八轮3 boot unit StartLimitIntervalSec=0 钉死" \
  "StartLimitIntervalSec=0" "$unit_text"
check_contains "第八轮3 boot unit Restart" "Restart=on-failure" "$unit_text"
check_contains "第八轮3 boot unit 终局码不重试" "RestartPreventExitStatus=2" "$unit_text"
# 第十四轮 6：首发与去掉退避属性的重试分支各一份，共 2 处
check "第八轮3 window timer StartLimitIntervalSec=0 属性" 2 \
  "$(grep -c 'property=StartLimitIntervalSec=0' scripts/lib/guard.sh || true)"
printf 'StartLimitBurst=10\n' >>"$TSM_STATE/systemd/tsm-guard-rollback.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第八轮3 旧 StartLimit unit 判不就位" 1 "$rc"
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第八轮3 补装覆盖后就位" 0 "$rc"
# nohup worker 默认无限重试（超过旧上限 12 次仍继续）
echo 0 >"$TSM_STATE/retry.count"
rc=0
(
  tsm_guard_bootcheck() {
    n=$(cat "$TSM_STATE/retry.count"); n=$((n + 1)); echo "$n" >"$TSM_STATE/retry.count"
    if ((n < 15)); then return 1; fi
    return 0
  }
  unset TSM_ROLLBACK_RETRY_MAX
  TSM_ROLLBACK_RETRY_SEC=0 tsm_guard_rollback_worker iptables 0
) >/dev/null 2>&1 || rc=$?
check "第八轮3 nohup worker 超旧上限仍重试成功" 0 "$rc"
check "第八轮3 nohup worker 重试次数" 15 "$(cat "$TSM_STATE/retry.count")"
echo 0 >"$TSM_STATE/retry.count"
rc=0
(
  tsm_guard_bootcheck() {
    n=$(cat "$TSM_STATE/retry.count"); n=$((n + 1)); echo "$n" >"$TSM_STATE/retry.count"
    return 2
  }
  TSM_ROLLBACK_RETRY_SEC=0 tsm_guard_rollback_worker iptables 0
) >/dev/null 2>&1 || rc=$?
check "第八轮3 终局码 2 不重试 rc" 2 "$rc"
check "第八轮3 终局码 2 只判定一次" 1 "$(cat "$TSM_STATE/retry.count")"

# --- 第八轮 11：WEBDAV_DIR 规范化后宽目录比较 ---
for bad_dir in /srv/ /srv/. //srv /opt/ /var/lib/ /tmp/. //data /media/ /mnt/. /home/ /var/ /; do
  rc=0
  ( TSM_WEBDAV_DIR=$bad_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第八轮11 宽目录绕过拒绝 $bad_dir" 1 "$rc"
done
for good_dir in /srv/tsm-webdav /srv/tsm-webdav/ //srv/tsm-webdav /opt/tsm/webdav; do
  rc=0
  ( TSM_WEBDAV_DIR=$good_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第八轮11 合法目录放行 $good_dir" 0 "$rc"
done

# --- 第八轮低危：状态路径类型 + boot unit ExecStart 精确校验 ---
saved_guard_state=$TSM_GUARD_STATE
mkdir -p "$TSM_STATE/guard-dir"
TSM_GUARD_STATE=$TSM_STATE/guard-dir
check "低危 状态路径目录 unknown" "unknown" "$(tsm_guard_status)"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "低危 状态目录 bootcheck 终局码" 2 "$rc"
TSM_GUARD_STATE=/dev/null
check "低危 状态路径 /dev/null unknown" "unknown" "$(tsm_guard_status)"
printf 'backend=iptables\nstatus=confirmed\n' >"$TSM_STATE/guard-real"
ln -sfn "$TSM_STATE/guard-real" "$TSM_STATE/guard-symlink"
TSM_GUARD_STATE=$TSM_STATE/guard-symlink
check "低危 状态路径符号链接 unknown" "unknown" "$(tsm_guard_status)"
rc=0; tsm_unlock </dev/null >/dev/null 2>&1 || rc=$?
check "低危 状态符号链接 unlock 拒绝" 1 "$rc"
ln -sfn "$TSM_STATE/no-such-target" "$TSM_STATE/guard-dangling"
TSM_GUARD_STATE=$TSM_STATE/guard-dangling
check "低危 状态悬空符号链接 unknown" "unknown" "$(tsm_guard_status)"
TSM_GUARD_STATE=$saved_guard_state
tsm_guard_install_boot_units
sed -i 's|^ExecStart=.*|ExecStart=/bin/true # /opt/x/tvm-manager.sh _guard-bootcheck|' \
  "$TSM_STATE/systemd/tsm-guard-rollback.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "低危 ExecStart 伪装子串判不就位" 1 "$rc"
tsm_guard_install_boot_units
grep '^ExecStart=' "$TSM_STATE/systemd/tsm-guard-rollback.service" >"$TSM_STATE/execstart.line"
cat "$TSM_STATE/execstart.line" >>"$TSM_STATE/systemd/tsm-guard-rollback.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "低危 ExecStart 重复行判不就位" 1 "$rc"
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "低危 ExecStart 精确就位" 0 "$rc"
# 低危 audit 无 systemd 跨重启风险：confirmed 无 systemd 不报全绿
tsm_guard_write_state iptables 0 0 confirmed ""
tsm_systemd_available() { return 1; }
audit_out=$(tsm_guard_audit_check 0 2>&1) && rc=0 || rc=$?
check "低危 confirmed 无 systemd audit 注意" 1 "$rc"
case $audit_out in *"不跨重启"*) check "低危 无 systemd 明说不跨重启" ok ok ;; *) check "低危 无 systemd 明说不跨重启" ok "$audit_out" ;; esac
tsm_systemd_available() { tsm_have systemctl && [[ -d /run/systemd/system ]]; }

# --- 第九轮 1：开机 unit 全文比对，额外指令/后值覆盖假绿 ---
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第九轮1 完好 unit 全文就位" 0 "$rc"
for poison in 'ConditionPathExists=/nonexistent' 'ExecStartPre=/bin/false' \
              'User=nobody' 'Restart=no' 'RestartSec=5' 'StartLimitBurst=3'; do
  printf '%s\n' "$poison" >>"$TSM_STATE/systemd/tsm-guard-rollback.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第九轮1 service 额外指令判不就位 $poison" 1 "$rc"
  tsm_guard_install_boot_units
done
printf '\n' >>"$TSM_STATE/systemd/tsm-guard-rollback.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第九轮1 service 尾随空行判不就位" 1 "$rc"
tsm_guard_install_boot_units
for poison in 'OnBootSec=0' 'Persistent=true' 'Unit=other.service'; do
  printf '%s\n' "$poison" >>"$TSM_STATE/systemd/tsm-guard-rollback.timer"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第九轮1 timer 额外指令判不就位 $poison" 1 "$rc"
  tsm_guard_install_boot_units
done
# drop-in 覆盖：主 unit 全文正确也不就位，install 明确失败
mkdir -p "$TSM_STATE/systemd/tsm-guard-rollback.service.d"
printf '[Service]\nUser=nobody\n' >"$TSM_STATE/systemd/tsm-guard-rollback.service.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第九轮1 drop-in 覆盖判不就位" 1 "$rc"
rc=0; tsm_guard_install_boot_units >/dev/null 2>&1 || rc=$?
check "第九轮1 drop-in 存在 install 失败" 1 "$rc"
# bootcheck confirmed 查 unit 补装失败不报成功
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0
(
  tsm_guard_lock_intact() { return 0; }
  tsm_guard_bootcheck
) >/dev/null 2>&1 || rc=$?
check "第九轮1 bootcheck confirmed unit 补装失败 rc1" 1 "$rc"
rm -rf "$TSM_STATE/systemd/tsm-guard-rollback.service.d"
tsm_guard_install_boot_units
# 符号链接 unit 不就位，补装替换为普通文件
rm -f "$TSM_STATE/systemd/tsm-guard-rollback.service"
ln -s tsm-guard-rollback.timer "$TSM_STATE/systemd/tsm-guard-rollback.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第九轮1 符号链接 unit 判不就位" 1 "$rc"
tsm_guard_install_boot_units
check "第九轮1 补装后 unit 非符号链接" 0 \
  "$([[ -L $TSM_STATE/systemd/tsm-guard-rollback.service ]] && echo 1 || echo 0)"
# install 写失败返回值全查：unit 目录被普通文件占据
rc=0
(
  rm -rf "$TSM_STATE/systemd"
  touch "$TSM_STATE/systemd"
  tsm_guard_install_boot_units
) >/dev/null 2>&1 || rc=$?
check "第九轮1 install 写失败报错" 1 "$rc"
rm -f "$TSM_STATE/systemd"
tsm_guard_install_boot_units
# uninstall 返回值全查：成功删净、幂等、drop-in 残留报错
rc=0; tsm_guard_uninstall_boot_units || rc=$?
check "第九轮1 uninstall 成功" 0 "$rc"
check "第九轮1 uninstall 后文件删净" 0 \
  "$([[ -e $TSM_STATE/systemd/tsm-guard-rollback.service ]] && echo 1 || echo 0)"
rc=0; tsm_guard_uninstall_boot_units || rc=$?
check "第九轮1 uninstall 幂等" 0 "$rc"
mkdir -p "$TSM_STATE/systemd/tsm-guard-rollback.timer.d"
printf '[Timer]\nOnBootSec=0\n' >"$TSM_STATE/systemd/tsm-guard-rollback.timer.d/override.conf"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第九轮1 uninstall drop-in 残留报错" 1 "$rc"
rm -rf "$TSM_STATE/systemd/tsm-guard-rollback.timer.d"
# bootcheck confirmed 路径查 unit 并补装（损坏/缺失都修复）
tsm_guard_install_boot_units
printf 'Restart=no\n' >>"$TSM_STATE/systemd/tsm-guard-rollback.service"
tsm_guard_write_state iptables 0 0 confirmed ""
: >"$exec_log"
rc=0
(
  tsm_guard_lock_intact() { return 0; }
  tsm_guard_bootcheck
) >/dev/null 2>&1 || rc=$?
check "第九轮1 bootcheck confirmed 补装损坏 unit rc" 0 "$rc"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第九轮1 bootcheck 补装后 unit 就位" 0 "$rc"
check "第九轮1 锁定完整 bootcheck 不重应用" "" "$(cat "$exec_log")"
rm -rf "$TSM_STATE/systemd"
rc=0
(
  tsm_guard_lock_intact() { return 0; }
  tsm_guard_bootcheck
) >/dev/null 2>&1 || rc=$?
check "第九轮1 bootcheck confirmed 补装缺失 unit rc" 0 "$rc"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第九轮1 bootcheck 缺失补装后就位" 0 "$rc"
# confirm 补装后复检：unit 损坏补装成功才确认
future=$(( $(date +%s) + 600 ))
printf 'User=nobody\n' >>"$TSM_STATE/systemd/tsm-guard-rollback.service"
tsm_guard_write_state iptables "$future" 0 pending ""
rc=0
out_text=$(
  tsm_systemd_available() { return 0; }
  tsm_guard_lock_intact() { return 0; }
  # 中途重载 guard.sh 后 ss 样本函数已被真实实现覆盖，重新注入
  tsm_confirm_ss_established() {
    printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))\n'
  }
  # 重载后新连接证明夹具同样重新注入（第十五轮中危 3）
  _tsm_confirm_process_start_epoch() {
    printf '%s' $(( $(date +%s) + 5 ))
  }
  tsm_guard_write_state iptables "$future" 0 pending "" \
    "$(( $(date +%s) - 10 ))"
  : >"$TSM_GUARD_STATE.baseline"
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm 2>&1
) || rc=$?
check "第九轮1 confirm 补装损坏 unit 后确认" 0 "$rc"
if ((rc != 0)); then printf '%s\n' "$out_text"; fi
check_contains "第九轮1 confirm 成功文案" "锁网已确认生效" "$out_text"
check "第九轮1 confirm 后 confirmed" "confirmed" "$(tsm_guard_read status)"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第九轮1 confirm 补装后 unit 就位" 0 "$rc"

# --- 第九轮 2：unlock 另一后端缺失进不重锁中间态 ---
tsm_fw_snapshot iptables
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0
out_text=$(
  tsm_have() { [[ $1 != nft ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_fw_residual_present() { return 0; }
  tsm_confirm_yes() { return 0; }
  tsm_unlock 2>&1
) || rc=$?
check "第九轮2 nft 缺失 unlock 仍不报成功" 1 "$rc"
check_contains "第九轮2 明说不重锁中间态" "不重锁中间态" "$out_text"
check_contains "第九轮2 明说重启不重应用" "重启不会经 tsm boot unit 重应用" "$out_text"
check "第九轮2 状态保留 confirmed 待重试" "confirmed" "$(tsm_guard_read status)"
check "第九轮2 开机 unit 已卸载防重锁" 0 \
  "$([[ -e $TSM_STATE/systemd/tsm-guard-rollback.service ]] && echo 1 || echo 0)"
# pending 变体：停计时 + 卸 unit，重启不重应用/不回滚判定空转
tsm_guard_install_boot_units
"$TSM_GUARD_TIMER_CMD" iptables 180 &
ninth_timer_pid=$!
future=$(( $(date +%s) + 600 ))
tsm_guard_write_state iptables "$future" "$ninth_timer_pid" pending "test"
rc=0
out_text=$(
  tsm_have() { [[ $1 != nft ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_fw_residual_present() { return 0; }
  tsm_confirm_yes() { return 0; }
  tsm_unlock 2>&1
) || rc=$?
check "第九轮2 pending nft 缺失 unlock 不报成功" 1 "$rc"
check "第九轮2 pending 状态保留" "pending" "$(tsm_guard_read status)"
check "第九轮2 pending 开机 unit 已卸载" 0 \
  "$([[ -e $TSM_STATE/systemd/tsm-guard-rollback.timer ]] && echo 1 || echo 0)"
sleep 0.2
if kill -0 "$ninth_timer_pid" 2>/dev/null &&
   [[ $(awk '{print $3}' "/proc/$ninth_timer_pid/stat" 2>/dev/null) != Z ]]; then
  ninth_timer_alive=1
else
  ninth_timer_alive=0
fi
check "第九轮2 pending 回滚计时已停" 0 "$ninth_timer_alive"
kill "$ninth_timer_pid" 2>/dev/null || true
# unlocked 写失败同样进不重锁中间态
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 confirmed ""
rc=0
out_text=$(
  tsm_guard_write_state() { return 1; }
  tsm_fw_residual_present() { return 1; }
  tsm_confirm_yes() { return 0; }
  tsm_unlock 2>&1
) || rc=$?
check "第九轮2 写状态失败 unlock 不报成功" 1 "$rc"
check_contains "第九轮2 写失败明说不重锁" "不重锁中间态" "$out_text"
check "第九轮2 写失败开机 unit 已卸载" 0 \
  "$([[ -e $TSM_STATE/systemd/tsm-guard-rollback.service ]] && echo 1 || echo 0)"
check "第九轮2 写失败状态保留 confirmed" "confirmed" "$(tsm_guard_read status)"

# --- 第九轮 3：unlock 全部交互提示在单实例锁外 ---
tsm_fw_snapshot iptables
tsm_guard_write_state iptables 0 0 confirmed ""
: >"$TSM_STATE/prompt-lock.log"
rc=0
(
  tsm_fw_residual_present() { return 1; }
  tsm_confirm_yes() {
    if flock -n "$TSM_LOCK" true; then
      echo "free:$1" >>"$TSM_STATE/prompt-lock.log"
    else
      echo "held:$1" >>"$TSM_STATE/prompt-lock.log"
    fi
    return 0
  }
  tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "第九轮3 unlock 成功" 0 "$rc"
check "第九轮3 提示时锁均空闲" 0 "$(grep -c '^held:' "$TSM_STATE/prompt-lock.log" || true)"
check "第九轮3 通用+fallback 预确认都在锁外" 1 \
  "$([[ $(grep -c '^free:' "$TSM_STATE/prompt-lock.log") -ge 2 ]] && echo 1 || echo 0)"
check_contains "第九轮3 fallback 条件预确认文案" "若快照恢复失败" "$(cat "$TSM_STATE/prompt-lock.log")"
# fallback 实际触发：快照坏，提示仍全在锁外，执行不提示
printf 'garbage snapshot\n' >"$TSM_FW_SNAPSHOT"
tsm_guard_write_state iptables 0 0 rollback-failed ""
: >"$TSM_STATE/prompt-lock.log"
: >"$exec_log"
rc=0
(
  tsm_confirm_yes() {
    if flock -n "$TSM_LOCK" true; then
      echo "free" >>"$TSM_STATE/prompt-lock.log"
    else
      echo "held" >>"$TSM_STATE/prompt-lock.log"
    fi
    return 0
  }
  FAKE_RESIDUAL=1 tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "第九轮3 fallback 转残留清理成功" 0 "$rc"
check "第九轮3 fallback 提示时锁空闲" 0 "$(grep -c '^held$' "$TSM_STATE/prompt-lock.log" || true)"
check "第九轮3 fallback 后 unlocked" "unlocked" "$(tsm_guard_read status)"
# 持锁残留清理最后一道：未预确认不提示不删
tsm_fw_snapshot iptables
: >"$exec_log"
rm -f "$TSM_STATE/prompted"
rc=0
(
  unset nft_delete_consented
  tsm_confirm_yes() { touch "$TSM_STATE/prompted"; return 0; }
  tsm_lock_acquire
  _tsm_unlock_residual_cleanup nftables
) >/dev/null 2>&1 || rc=$?
check "第九轮3 持锁未确认整表删除拒绝" 1 "$rc"
check "第九轮3 持锁时未交互提示" 0 "$([[ -e $TSM_STATE/prompted ]] && echo 1 || echo 0)"
check "第九轮3 持锁拒绝未执行删表" "" "$(cat "$exec_log")"

# --- 第九轮低危：own-backend nft 解锁一律整表明说确认 ---
tsm_fw_snapshot nftables
tsm_guard_write_state nftables 0 0 confirmed ""
: >"$exec_log"
: >"$TSM_STATE/prompts.log"
rc=0
(
  tsm_fw_residual_present() { [[ $1 == nftables ]] && return 0; return 1; }
  tsm_confirm_yes() {
    printf '%s\n' "$1" >>"$TSM_STATE/prompts.log"
    [[ $1 != *整表删除* ]]
  }
  tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "第九轮低危 own-nft 整表拒绝 unlock 失败" 1 "$rc"
check_contains "第九轮低危 own-nft 明说确认文案" "整表删除 table inet tsm" "$(cat "$TSM_STATE/prompts.log")"
check "第九轮低危 own-nft 拒绝未动规则" "" "$(cat "$exec_log")"
check "第九轮低危 own-nft 拒绝状态不变" "confirmed" "$(tsm_guard_read status)"
: >"$exec_log"
rc=0
(
  tsm_fw_residual_present() { [[ $1 == nftables ]] && return 0; return 1; }
  tsm_confirm_yes() { return 0; }
  tsm_unlock
) >/dev/null 2>&1 || rc=$?
check "第九轮低危 own-nft 明说确认后 unlock 成功" 0 "$rc"
check_contains "第九轮低危 own-nft 确认后整表删除" "nft delete table inet tsm" "$(cat "$exec_log")"
check "第九轮低危 own-nft unlock 后 unlocked" "unlocked" "$(tsm_guard_read status)"

# --- 第九轮 4：确定性终局码、真退避、日志轮转、取证清理 ---
check "第九轮4 退避间隔序列" "30 60 120 240 480 960 1920 3600" \
  "$(for i in 1 2 3 4 5 6 7 8; do _tsm_guard_retry_delay "$i" 1 30; printf ' '; done | sed 's/ $//')"
check "第九轮4 锁忙退避上限 300" "300" "$(_tsm_guard_retry_delay 9 75 30)"
check "第九轮4 基础间隔 0 恒 0" "0" "$(_tsm_guard_retry_delay 5 1 0)"
# worker 实际按退避 sleep（记录 sleep 参数，含初始计时 0）
: >"$TSM_STATE/sleeps.log"
echo 0 >"$TSM_STATE/retry.count"
rc=0
(
  tsm_guard_bootcheck() {
    n=$(cat "$TSM_STATE/retry.count"); n=$((n + 1)); echo "$n" >"$TSM_STATE/retry.count"
    if ((n < 4)); then return 1; fi
    return 0
  }
  sleep() { printf '%s\n' "$1" >>"$TSM_STATE/sleeps.log"; }
  TSM_ROLLBACK_RETRY_SEC=10 tsm_guard_rollback_worker iptables 0
) >/dev/null 2>&1 || rc=$?
check "第九轮4 worker 退避后成功" 0 "$rc"
check "第九轮4 worker sleep 退避序列" "0 10 20 40" \
  "$(paste -sd' ' "$TSM_STATE/sleeps.log")"
# unit 真退避属性 + 终局码不重试
tsm_guard_install_boot_units
unit_text=$(cat "$TSM_STATE/systemd/tsm-guard-rollback.service")
check_contains "第九轮4 unit RestartSteps 退避" "RestartSteps=6" "$unit_text"
check_contains "第九轮4 unit RestartMaxDelaySec 上限" "RestartMaxDelaySec=3600" "$unit_text"
check_contains "第九轮4 unit 终局码不重试" "RestartPreventExitStatus=2" "$unit_text"
# foreign 表 confirmed bootcheck 终局码 2，不重试不删表
printf '# tsm firewall snapshot v4 backend=nftables\n# state=pre-lock\n# backend=nftables\n# --- nft list ruleset ---\ntable inet tsm {\n}\n# tsm-snapshot-complete=1\n' >"$TSM_FW_SNAPSHOT"
tsm_guard_write_state nftables 0 0 confirmed ""
: >"$exec_log"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "第九轮4 foreign confirmed bootcheck 终局码" 2 "$rc"
check "第九轮4 foreign 未执行删表" "" "$(cat "$exec_log")"
check "第九轮4 foreign 状态保留 confirmed" "confirmed" "$(tsm_guard_read status)"
# 快照缺失 pending 过期回滚确定性终局
rm -f "$TSM_FW_SNAPSHOT"
tsm_guard_write_state iptables 1 0 pending ""
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "第九轮4 无快照回滚终局码" 2 "$rc"
check "第九轮4 无快照留 rollback-failed" "rollback-failed" "$(tsm_guard_read status)"
# 瞬时恢复失败保留 pending 退避重试，不写 rollback-failed
tsm_fw_snapshot iptables
tsm_guard_write_state iptables 1 0 pending ""
cat >"$TSM_STATE/fail-exec" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$TSM_STATE/fail-exec"
rc=0
(
  export TSM_FW_EXEC=$TSM_STATE/fail-exec
  tsm_guard_bootcheck
) >/dev/null 2>&1 || rc=$?
check "第九轮4 瞬时恢复失败 rc1 重试" 1 "$rc"
check "第九轮4 瞬时失败状态保留 pending" "pending" "$(tsm_guard_read status)"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "第九轮4 瞬时失败重试后回滚成功" 0 "$rc"
check "第九轮4 重试后 rolled-back" "rolled-back" "$(tsm_guard_read status)"
# 取证文件保留上限清理（最新 5 份，符号链接不碰）
rm -rf "$TSM_STATE/systemd"
printf 'evidence-important\n' >"$TSM_STATE/evidence-important"
ln -sfn "$TSM_STATE/evidence-important" "$TSM_STATE/firewall.before-restore.link"
ninth_now=$(date +%s)
for i in 1 2 3 4 5 6 7 8; do
  printf 'evidence %s\n' "$i" >"$TSM_STATE/firewall.before-restore.2026010100000$i.XXXXXX"
  touch -d "@$((ninth_now - (9 - i) * 100))" "$TSM_STATE/firewall.before-restore.2026010100000$i.XXXXXX"
done
tsm_guard_write_state iptables 0 0 rolled-back ""
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "第九轮4 取证清理 bootcheck rc" 0 "$rc"
ninth_evidence_count=0
for f in "$TSM_STATE"/firewall.before-restore.*; do
  [[ -f $f && ! -L $f ]] && ninth_evidence_count=$((ninth_evidence_count + 1))
done
check "第九轮4 取证文件保留上限 5" 5 "$ninth_evidence_count"
check "第九轮4 最新取证保留" 1 \
  "$([[ -f $TSM_STATE/firewall.before-restore.20260101000008.XXXXXX ]] && echo 1 || echo 0)"
check "第九轮4 最旧取证清理" 0 \
  "$([[ -f $TSM_STATE/firewall.before-restore.20260101000001.XXXXXX ]] && echo 1 || echo 0)"
check "第九轮4 取证符号链接不碰" "evidence-important" "$(cat "$TSM_STATE/evidence-important")"
rm -f "$TSM_STATE"/firewall.before-restore.*
# 日志轮转有界：保留 .1/.2/.3，无 .4，主日志轮转后变小
(
  export TSM_LOG=$TSM_STATE/rotate.log
  export TSM_LOG_MAX_BYTES=1024
  for round in 1 2 3 4; do
    head -c 2000 /dev/zero | tr '\0' 'x' >"$TSM_LOG"
    tsm_log 信息 "轮转测试 $round"
  done
) >/dev/null 2>&1
check "第九轮4 日志轮转 .1 存在" 1 "$([[ -f $TSM_STATE/rotate.log.1 ]] && echo 1 || echo 0)"
check "第九轮4 日志轮转 .3 存在" 1 "$([[ -f $TSM_STATE/rotate.log.3 ]] && echo 1 || echo 0)"
check "第九轮4 日志轮转无 .4" 0 "$([[ -e $TSM_STATE/rotate.log.4 ]] && echo 1 || echo 0)"
check "第九轮4 轮转后主日志有界" 1 \
  "$([[ $(stat -c '%s' "$TSM_STATE/rotate.log") -lt 1024 ]] && echo 1 || echo 0)"
check_contains "第九轮4 轮转后新日志写入" "轮转测试 4" "$(cat "$TSM_STATE/rotate.log")"

# --- 第九轮低危：lock 立即回滚卸 boot unit + 重应用复验 ---
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 unlocked ""
cat >"$TSM_STATE/fail-lock-exec" <<EOF
#!/usr/bin/env bash
case \$1 in
  *"-A TSM-LOCK -j DROP"*) exit 1 ;;
esac
echo "\$1" >>"$exec_log"
EOF
chmod +x "$TSM_STATE/fail-lock-exec"
: >"$exec_log"
rc=0
(
  export TSM_FW_BACKEND=iptables
  export TSM_FW_EXEC=$TSM_STATE/fail-lock-exec
  tsm_lock --yes-i-have-rescue-console
) >/dev/null 2>&1 || rc=$?
check "第九轮低危 lock 应用失败立即回滚 rc" 1 "$rc"
check "第九轮低危 lock 回滚后 rolled-back" "rolled-back" "$(tsm_guard_read status)"
check "第九轮低危 lock 立即回滚卸 boot unit" 0 \
  "$([[ -e $TSM_STATE/systemd/tsm-guard-rollback.service ]] && echo 1 || echo 0)"
rc=0
(
  tsm_have() { [[ $1 != nft ]] && command -v "$1" >/dev/null 2>&1; }
  _tsm_other_backend_never_used iptables
) || rc=$?
check "第九轮低危 卸 unit 不挡 never-used 证明" 0 "$rc"
# bootcheck 重应用后复验 lock_intact：计划执行但仍不完整不报成功
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 confirmed ""
: >"$exec_log"
rc=0
out_text=$(
  tsm_guard_lock_intact() { return 1; }
  tsm_guard_bootcheck 2>&1
) || rc=$?
check "第九轮低危 重应用复验不完整 rc1" 1 "$rc"
check_contains "第九轮低危 重应用已执行计划" "TSM-LOCK" "$(cat "$exec_log")"
check_contains "第九轮低危 复验失败明说" "复验仍不完整" "$out_text"

# --- 第十轮 1/低危：unit 遮蔽搜索路径、mode、quote $、终态残留 ---
check "第十轮低危 systemd quote 转义美元符" '"/opt/$$HOME/tvm-manager.sh"' \
  "$(tsm_systemd_quote '/opt/$HOME/tvm-manager.sh')"
tsm_guard_install_boot_units
mkdir -p "$TSM_STATE/shadow-system"
printf '[Service]\nExecStart=/bin/true\n' \
  >"$TSM_STATE/shadow-system/tsm-guard-rollback.service"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十轮1 高优先级同名 unit 遮蔽判不就位" 1 "$rc"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_install_boot_units
) >/dev/null 2>&1 || rc=$?
check "第十轮1 遮蔽存在 install 失败" 1 "$rc"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_uninstall_boot_units
) >/dev/null 2>&1 || rc=$?
check "第十轮1 uninstall 遮蔽残留报错" 1 "$rc"
rm -f "$TSM_STATE/shadow-system/tsm-guard-rollback.service"
mkdir -p "$TSM_STATE/shadow-system/tsm-guard-rollback.service.d"
printf '[Service]\nUser=nobody\n' \
  >"$TSM_STATE/shadow-system/tsm-guard-rollback.service.d/override.conf"
tsm_guard_install_boot_units
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十轮1 高优先级 drop-in 判不就位" 1 "$rc"
rm -rf "$TSM_STATE/shadow-system/tsm-guard-rollback.service.d"
printf '[Service]\nExecStart=/bin/true\n' \
  >"$TSM_STATE/shadow-system/tsm-guard-rollback.service"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/systemd" "$TSM_STATE/shadow-system"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十轮1 低优先级同名 unit 不遮蔽规范 unit" 0 "$rc"
rm -rf "$TSM_STATE/shadow-system"
chmod 777 "$TSM_STATE/systemd/tsm-guard-rollback.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十轮低危 unit mode 777 判不就位" 1 "$rc"
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十轮低危 unit mode 修复后就位" 0 "$rc"
# none 终态 bootcheck 卸载残留 unit，不每开机空转
rm -f "$TSM_GUARD_STATE"
check "第十轮低危 无状态文件 status none" "none" "$(tsm_guard_status)"
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "第十轮低危 none bootcheck rc" 0 "$rc"
check "第十轮低危 none bootcheck 卸载残留 unit" 0 \
  "$([[ -e $TSM_STATE/systemd/tsm-guard-rollback.service ]] && echo 1 || echo 0)"
# unlock noop 卸载残留 unit 后才报成功
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0
out_text=$(
  tsm_fw_residual_present() { return 1; }
  tsm_unlock 2>&1
) || rc=$?
check "第十轮低危 unlock noop 残留 unit rc" 0 "$rc"
check_contains "第十轮低危 unlock noop 明说残留 unit 已卸载" "残留开机 unit 已卸载" "$out_text"
check "第十轮低危 unlock noop 后 unit 删净" 0 \
  "$([[ -e $TSM_STATE/systemd/tsm-guard-rollback.timer ]] && echo 1 || echo 0)"
# 内部 guard 命令多余参数报错
rc=0; bash scripts/tvm-manager.sh _guard-bootcheck extra >/dev/null 2>&1 || rc=$?
check "第十轮低危 _guard-bootcheck 多余参数报错" 64 "$rc"
rc=0; bash scripts/tvm-manager.sh _guard-rollback iptables 1 extra >/dev/null 2>&1 || rc=$?
check "第十轮低危 _guard-rollback 多余参数报错" 64 "$rc"

# --- 第十一轮中危1/低危：前缀/类型 drop-in、Environment 转义、
# unit 搜索路径清单、残留 wants 链接 ---
tsm_guard_install_boot_units
for d in tsm-.service.d tsm-guard-.service.d tsm-.timer.d tsm-guard-.timer.d; do
  mkdir -p "$TSM_STATE/systemd/$d"
  printf '[Unit]\nConditionPathExists=/nonexistent\n' >"$TSM_STATE/systemd/$d/poison.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十一轮1 前缀 drop-in $d 判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$d"
done
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nLimitNOFILE=65536\nNice=-5\n' >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十一轮1 类型 drop-in 无害键不误报" 0 "$rc"
printf '[Service]\nUser=nobody\n' >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十一轮1 类型 drop-in 危险键判不就位" 1 "$rc"
printf '[Unit]\nConditionPathExists=/nonexistent\n' >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十一轮1 类型 drop-in Condition 判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
mkdir -p "$TSM_STATE/systemd/timer.d"
printf '[Timer]\nOnBootSec=1h\n' >"$TSM_STATE/systemd/timer.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十一轮1 timer 类型 drop-in 危险键判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/timer.d"
# Environment= 不做 $ 展开：$$ 过度转义会使含 $ 路径错位
check "第十一轮低危 Environment quote 不转义美元符" '"TSM_STATE=/srv/a$b"' \
  "$(tsm_systemd_env_quote 'TSM_STATE=/srv/a$b')"
check "第十一轮低危 ExecStart quote 转义美元符" '"/srv/a$$b"' \
  "$(tsm_systemd_quote '/srv/a$b')"
# unit 搜索路径清单覆盖（生产清单逐项核对，测试模式覆写不算）
search_dirs_prod=$(TSM_TEST_MODE=0 _tsm_guard_systemd_unit_search_dirs)
for d in /etc/systemd/system.control /run/systemd/system.control \
         /run/systemd/transient /run/systemd/generator.early \
         /etc/systemd/system /etc/systemd/system.attached \
         /run/systemd/system /run/systemd/system.attached \
         /run/systemd/generator /usr/local/lib/systemd/system \
         /usr/lib/systemd/system /lib/systemd/system \
         /run/systemd/generator.late; do
  case $'\n'$search_dirs_prod$'\n' in
    *$'\n'"$d"$'\n'*) check "第十一轮低危 搜索路径含 $d" 1 1 ;;
    *) check "第十一轮低危 搜索路径含 $d" 1 0 ;;
  esac
done
gen_dirs_prod=$(TSM_TEST_MODE=0 _tsm_guard_systemd_generator_dirs)
case $'\n'$gen_dirs_prod$'\n' in
  *$'\n'/run/systemd/system-generators$'\n'*)
    check "第十一轮低危 generator 最高优先级目录在清单" 1 1 ;;
  *) check "第十一轮低危 generator 最高优先级目录在清单" 1 0 ;;
esac
# wants 链接残留：规范 unit 删净但 wants 链接在，残留判定命中，
# uninstall 报错不假成功
tsm_guard_uninstall_boot_units
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants"
ln -s ../tsm-guard-rollback.service \
  "$TSM_STATE/systemd/multi-user.target.wants/tsm-guard-rollback.service"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十一轮低危 wants 链接残留判定命中" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十一轮低危 wants 链接残留 uninstall 报错" 1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.wants"

# --- 第十二轮中危 1/2/3/6 + 低危：window 前缀 drop-in、
# .requires、类型 drop-in 危险键扩全与值感知、残留语义、
# unit 钉字段 ---
rm -rf "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d"
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十二轮 完好 unit 就位" 0 "$rc"
unit_text=$(cat "$TSM_STATE/systemd/tsm-guard-rollback.service")
check_contains "第十二轮低危 boot unit TimeoutStartSec=300" \
  "TimeoutStartSec=300" "$unit_text"
check_contains "第十二轮低危 boot unit StartLimitIntervalSec=0" \
  "StartLimitIntervalSec=0" "$unit_text"
check_contains "第十二轮低危 boot unit PATH 固定值" \
  "Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  "$unit_text"
timer_text=$(cat "$TSM_STATE/systemd/tsm-guard-rollback.timer")
check_contains "第十二轮低危 boot timer AccuracySec=1s" \
  "AccuracySec=1s" "$timer_text"
check_contains "第十二轮低危 boot timer RandomizedDelaySec=0" \
  "RandomizedDelaySec=0" "$timer_text"

# 中危 1：window transient unit 前缀 drop-in 全层级（含空目录本身）
for d in tsm-guard-rollback-window-.service.d \
         tsm-guard-rollback-window-1234567890-4242.service.d \
         tsm-guard-rollback-window-1234567890-.service.d \
         tsm-guard-rollback-window-.timer.d \
         tsm-guard-rollback-foo.timer.d \
         tsm-guard-rollback-.service.d; do
  mkdir -p "$TSM_STATE/systemd/$d"
  printf '[Service]\nUser=nobody\n' >"$TSM_STATE/systemd/$d/poison.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十二轮1 window 前缀 drop-in $d 判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$d"
done
mkdir -p "$TSM_STATE/systemd/tsm-guard-rollback-window-.service.d"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十二轮1 window drop-in 空目录本身判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十二轮1 window drop-in 目录计入残留" 0 "$rc"
rm -rf "$TSM_STATE/systemd/tsm-guard-rollback-window-.service.d"

# 中危 2：.requires 依赖目录（精确/前缀/window）任一条目判不就位
for d in tsm-guard-rollback.service.requires \
         tsm-guard-rollback.timer.requires \
         tsm-.service.requires tsm-guard-.timer.requires \
         tsm-guard-rollback-.service.requires \
         tsm-guard-rollback-window-1234567890-4242.service.requires; do
  mkdir -p "$TSM_STATE/systemd/$d"
  ln -s ../evil.service "$TSM_STATE/systemd/$d/evil.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十二轮2 .requires 条目 $d 判不就位" 1 "$rc"
  rc=0; _tsm_guard_boot_units_residual_present || rc=$?
  check "第十二轮2 .requires 条目 $d 计入残留" 0 "$rc"
  rm -rf "$TSM_STATE/systemd/$d"
done
mkdir -p "$TSM_STATE/systemd/tsm-guard-rollback.service.requires"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十二轮2 .requires 空目录不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/tsm-guard-rollback.service.requires"

# 中危 3：类型 drop-in 新增危险键样本（整键危险）
r12_dangerous=(
  'Unit|After=network.target' 'Unit|Before=multi-user.target'
  'Unit|BindsTo=evil.service' 'Unit|PartOf=evil.service'
  'Unit|PropagatesTo=evil.service' 'Unit|Wants=evil.service'
  'Unit|AllowIsolate=yes'
  'Unit|JobTimeoutSec=5' 'Unit|OnFailure=evil.service'
  'Service|SuccessExitStatus=1'
  'Service|StandardOutput=null' 'Service|StandardError=null'
  'Service|TemporaryFileSystem=/var'
  'Service|EnvironmentFile=/etc/evil.env' 'Service|TimeoutStartSec=5'
  'Service|TimeoutStopSec=5' 'Service|TimeoutSec=5'
  'Service|WatchdogSec=5' 'Service|KillMode=process'
  'Service|KillSignal=SIGKILL' 'Service|SendSIGKILL=no'
  'Service|Delegate=yes' 'Service|PrivateUsers=yes'
  'Service|PrivateDevices=yes' 'Service|ProtectSystem=full'
  'Service|ProtectSystem=strict'
  'Service|ReadOnlyPaths=/var'
  'Service|InaccessiblePaths=/var' 'Service|BindPaths=/x:/var'
  'Service|BindReadOnlyPaths=/x:/var' 'Service|RootDirectory=/x'
  'Service|RootImage=/x.raw' 'Service|MountAPIVFS=yes'
  'Service|DevicePolicy=closed' 'Service|IPAddressDeny=any'
  'Service|IPAddressAllow=10.0.0.0/8' 'Service|SocketBindDeny=any'
  'Service|RestrictAddressFamilies=AF_UNIX'
  'Service|SystemCallFilter=@system-service'
  'Service|AmbientCapabilities=CAP_NET_ADMIN'
  'Service|LimitNOFILE=64' 'Service|LimitNOFILE=65536:64'
  'Service|LimitNPROC=16' 'Service|LimitFSIZE=1048576'
  'Service|LimitCPU=60' 'Service|LimitSTACK=1048576'
  'Service|TasksMax=1' 'Service|MemoryMax=1M'
  'Timer|RandomizedDelaySec=1h' 'Timer|AccuracySec=1h'
  'Timer|OnUnitActiveSec=1h' 'Timer|OnCalendar=daily'
  'Timer|Persistent=true' 'Timer|WakeSystem=true'
)
for entry in "${r12_dangerous[@]}"; do
  r12_section=${entry%%|*} r12_line=${entry#*|}
  printf '[%s]\n%s\n' "$r12_section" "$r12_line" >"$TSM_STATE/r12-dangerous.conf"
  rc=0; _tsm_guard_type_dropin_dangerous "$TSM_STATE/r12-dangerous.conf" || rc=$?
  check "第十二轮3 类型 drop-in 危险键 $r12_line 判危险" 0 "$rc"
done
rm -f "$TSM_STATE/r12-dangerous.conf"
for entry in 'Unit|Wants=evil.service' 'Service|KillMode=process' 'Timer|OnCalendar=daily'; do
  r12_section=${entry%%|*} r12_line=${entry#*|}
  r12_kind=service
  [[ $r12_section == Timer ]] && r12_kind=timer
  mkdir -p "$TSM_STATE/systemd/$r12_kind.d"
  printf '[%s]\n%s\n' "$r12_section" "$r12_line" \
    >"$TSM_STATE/systemd/$r12_kind.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十二轮3 类型 drop-in $r12_section 代表完整扫描拒绝" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r12_kind.d"
done
# 中危 3：安全值不误报（值感知）
mkdir -p "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d"
printf '[Service]\nNoNewPrivileges=yes\nProtectSystem=yes\nLimitNOFILE=65536\nLimitNPROC=infinity\nLimitCORE=0\nNice=-5\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
printf '# 全局 timer 策略注释\n[Unit]\nDescription=global timer policy\n' \
  >"$TSM_STATE/systemd/timer.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十二轮3 类型 drop-in 安全值组合不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d"
# PrivateTmp/ProtectHome 安全值路径敏感：生产路径下安全，
# 状态在 /tmp、脚本在 /home 的本测试环境下同值即 poison
printf '[Service]\nPrivateTmp=yes\nProtectHome=yes\n' >"$TSM_STATE/r12-safe.conf"
r12_safe_conf=$TSM_STATE/r12-safe.conf
rc=0
(
  tsm_test_mode() { return 0; }
  TSM_STATE=/var/lib/tailscale-vps-manager
  TSM_SCRIPTS_DIR=/opt/tailscale-vps-manager/scripts
  TSM_CONF=/etc/tailscale-vps-manager/tvm.conf
  TSM_LOG=/var/lib/tailscale-vps-manager/manager.log
  TSM_LOCK=/var/lib/tailscale-vps-manager/manager.lock
  TSM_GUARD_STATE=/var/lib/tailscale-vps-manager/guard.state
  TSM_FW_SNAPSHOT=/var/lib/tailscale-vps-manager/firewall.snapshot
  _tsm_guard_type_dropin_dangerous "$r12_safe_conf"
) || rc=$?
check "第十二轮3 PrivateTmp/ProtectHome=yes 生产路径不误报" 1 "$rc"
rc=0; _tsm_guard_type_dropin_dangerous "$TSM_STATE/r12-safe.conf" || rc=$?
check "第十二轮3 PrivateTmp/ProtectHome=yes 路径被遮蔽判危险" 0 "$rc"
# Limit* 阈值/后缀解析
rc=0; _tsm_guard_limit_value_safe LimitNOFILE 64K || rc=$?
check "第十二轮3 LimitNOFILE=64K 安全" 0 "$rc"
rc=0; _tsm_guard_limit_value_safe LimitFSIZE 64M || rc=$?
check "第十二轮3 LimitFSIZE=64M 安全" 0 "$rc"
rc=0; _tsm_guard_limit_value_safe LimitFSIZE 63M || rc=$?
check "第十二轮3 LimitFSIZE=63M 危险" 1 "$rc"
rc=0; _tsm_guard_limit_value_safe LimitNOFILE bogus || rc=$?
check "第十二轮3 LimitNOFILE 无法解析危险" 1 "$rc"
# BOM/CRLF 不绕过段名核对；续行不冒充新键
mkdir -p "$TSM_STATE/systemd/service.d"
printf '\xef\xbb\xbf[Service]\r\nUser=nobody\r\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十二轮3 BOM/CRLF 危险键不绕过" 1 "$rc"
printf '[Service]\r\nNoNewPrivileges=yes\r\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十二轮3 CRLF 安全值不误报" 0 "$rc"
printf '[Service]\nDescription=foo \\\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十二轮3 续行不冒充新键" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"

# --- 第十二轮中危 4/5：start_timer poison 降级与 nohup 真武装 ---
printf '0::/user.slice/user-%s.slice/session-3.scope\n' "$EUID" >"$TSM_STATE/session-cgroup"
_tsm_guard_self_cgroup_file() { printf '%s' "$TSM_STATE/session-cgroup"; }
cat >"$TSM_STATE/bin/systemd-run" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$TSM_STATE/systemd-run.log"
[[ \${FAKE_SYSTEMD_RUN_FAIL:-0} == 1 ]] && exit 1
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemd-run"
cat >"$TSM_STATE/bin/systemctl" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$TSM_STATE/systemctl.log"
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemctl"
# poison（类型 drop-in 危险键）：不武装 transient，降级 nohup
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nUser=nobody\n' >"$TSM_STATE/systemd/service.d/global.conf"
rm -f "$TSM_STATE/systemd-run.log"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 0; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮4 poison 降级 rc" 0 "$rc"
check "第十二轮4 poison 降级 nohup" "nohup" "${out_text%% *}"
check "第十二轮4 poison 不武装 transient" 0 \
  "$([[ -s $TSM_STATE/systemd-run.log ]] && echo 1 || echo 0)"
check_contains "第十二轮4 poison 警告明说" "poison" "$(cat "$TSM_STATE/r12.err")"
kill "${out_text##* }" 2>/dev/null || true
rm -rf "$TSM_STATE/systemd/service.d"
# poison（window drop-in 目录）：同样降级 nohup
mkdir -p "$TSM_STATE/systemd/tsm-guard-rollback-window-.service.d"
rm -f "$TSM_STATE/systemd-run.log"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 0; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮4 window poison 降级 nohup" "nohup" "${out_text%% *}"
check "第十二轮4 window poison 不武装 transient" 0 \
  "$([[ -s $TSM_STATE/systemd-run.log ]] && echo 1 || echo 0)"
kill "${out_text##* }" 2>/dev/null || true
rm -rf "$TSM_STATE/systemd/tsm-guard-rollback-window-.service.d"
tsm_guard_install_boot_units
# 非 poison 安装失败：transient 照常武装
rm -f "$TSM_STATE/systemd-run.log"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 0; }
  tsm_guard_install_boot_units() { return 1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮4 非 poison 安装失败仍武装 transient" "systemd 0" "$out_text"
check_contains "第十二轮4 transient 钉 TimeoutStartSec" \
  "TimeoutStartSec=300" "$(cat "$TSM_STATE/systemd-run.log")"
check_contains "第十二轮4 transient 钉 StartLimitIntervalSec=0" \
  "StartLimitIntervalSec=0" "$(cat "$TSM_STATE/systemd-run.log")"
check_contains "第十二轮4 transient 钉 PATH" \
  "PATH=/usr/local/sbin" "$(cat "$TSM_STATE/systemd-run.log")"
# systemd-run 两次都失败：降级 nohup 且真存活
rm -f "$TSM_STATE/systemd-run.log"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  export FAKE_SYSTEMD_RUN_FAIL=1
  tsm_systemd_available() { return 0; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮4 transient 失败降级 nohup" "nohup" "${out_text%% *}"
check "第十二轮4 transient 重试两次" 2 \
  "$(grep -c 'tsm-guard-rollback-window-' "$TSM_STATE/systemd-run.log")"
kill "${out_text##* }" 2>/dev/null || true
# 中危 5：nohup 成功真存活
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮5 nohup 武装 rc" 0 "$rc"
check "第十二轮5 nohup kind" "nohup" "${out_text%% *}"
rc=0; kill -0 "${out_text##* }" 2>/dev/null || rc=$?
check "第十二轮5 nohup worker 存活" 0 "$rc"
kill "${out_text##* }" 2>/dev/null || true
# 中危 5：nohup 缺失返回失败
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 1; }
  tsm_have() { [[ $1 != nohup ]] && command -v "$1" >/dev/null 2>&1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮5 nohup 缺失失败" 1 "$rc"
check "第十二轮5 nohup 缺失无假输出" "" "$out_text"
check_contains "第十二轮5 nohup 缺失明说" "nohup" "$(cat "$TSM_STATE/r12.err")"
# 中危 5：INVOCATION_ID 非空拒绝 nohup 假武装
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD
  export INVOCATION_ID=r12-test-invocation
  tsm_systemd_available() { return 1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮5 INVOCATION_ID 拒绝 nohup" 1 "$rc"
check_contains "第十二轮5 INVOCATION_ID 明说 cgroup" \
  "INVOCATION_ID" "$(cat "$TSM_STATE/r12.err")"
# poison + INVOCATION_ID（bootcheck 场景）：不武装 transient、
# 不假武装 nohup，返回失败靠 Restart 重试
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nUser=nobody\n' >"$TSM_STATE/systemd/service.d/global.conf"
rm -f "$TSM_STATE/systemd-run.log"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD
  export INVOCATION_ID=r12-test-invocation
  tsm_systemd_available() { return 0; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮5 poison+INVOCATION_ID 返回失败" 1 "$rc"
check "第十二轮5 poison+INVOCATION_ID 不武装 transient" 0 \
  "$([[ -s $TSM_STATE/systemd-run.log ]] && echo 1 || echo 0)"
rm -rf "$TSM_STATE/systemd/service.d"
# 中危 5：脚本路径不存在返回失败（第十四轮 7 起由
# ExecStart 预检在武装前明确报错，不再 spawn 后即死）
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 1; }
  TSM_SCRIPTS_DIR=/nonexistent-tsm-r12
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r12.err"
) || rc=$?
check "第十二轮5 nohup 脚本不存在失败" 1 "$rc"
check_contains "第十四轮7 nohup 脚本不存在预检明说" \
  "ExecStart 预检失败" "$(cat "$TSM_STATE/r12.err")"

# --- 第十二轮中危 6 + 低危：全局类型 drop-in 不计残留、
# uninstall 幂等 ---
tsm_guard_install_boot_units
tsm_guard_uninstall_boot_units
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nUser=nobody\n' >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十二轮6 仅全局 service.d 无残留" 1 "$rc"
rc=0; tsm_guard_uninstall_boot_units || rc=$?
check "第十二轮6 仅全局 service.d uninstall 成功" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units || rc=$?
check "第十二轮低危 uninstall 重复调用幂等" 0 "$rc"
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; tsm_guard_bootcheck >/dev/null 2>&1 || rc=$?
check "第十二轮6 终态 bootcheck 不因全局 service.d 重试" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
mkdir -p "$TSM_STATE/systemd/timer.d"
printf '[Timer]\nOnBootSec=1h\n' >"$TSM_STATE/systemd/timer.d/global.conf"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十二轮6 仅全局 timer.d 无残留" 1 "$rc"
rc=0; tsm_guard_uninstall_boot_units || rc=$?
check "第十二轮6 仅全局 timer.d uninstall 成功" 0 "$rc"
rm -rf "$TSM_STATE/systemd/timer.d"
# 名下 drop-in 仍是残留，uninstall 报错不假成功
mkdir -p "$TSM_STATE/systemd/tsm-guard-rollback.service.d"
printf '[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/tsm-guard-rollback.service.d/override.conf"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十二轮6 名下 drop-in 仍计残留" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十二轮6 名下 drop-in uninstall 报错" 1 "$rc"
rm -rf "$TSM_STATE/systemd/tsm-guard-rollback.service.d"
# 生产形态幂等：无残留时 systemctl 停/reload 失败不翻案
rm -f "$TSM_STATE/r12-timeout.log"
rc=0
(
  tsm_test_mode() { return 1; }
  _tsm_guard_boot_unit_dir() { printf '%s/systemd' "$TSM_STATE"; }
  _tsm_guard_systemd_unit_search_dirs() { printf '%s/systemd\n' "$TSM_STATE"; }
  _tsm_guard_systemd_generator_dirs() { return 0; }
  tsm_systemd_available() { return 0; }
  tsm_timeout() { echo "$*" >>"$TSM_STATE/r12-timeout.log"; return 1; }
  tsm_guard_uninstall_boot_units
) >/dev/null 2>&1 || rc=$?
check "第十二轮低危 无残留 uninstall 生产形态幂等" 0 "$rc"
check_contains "第十二轮低危 无残留仍尽力停 timer" \
  "stop tsm-guard-rollback.timer" "$(cat "$TSM_STATE/r12-timeout.log")"



# --- 第十三轮 1：注释/空行不置续行标志、段头变体 ---
rm -rf "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d" \
  "$TSM_STATE/systemd/system.conf.d" "$TSM_STATE/systemd/system.slice.d" \
  "$TSM_STATE/systemd/slice.d" "$TSM_STATE/systemd/multi-user.target.d" \
  "$TSM_STATE/systemd/basic.target.d" "$TSM_STATE/systemd/sysinit.target.d"
rm -f "$TSM_STATE/systemd/system.conf"
tsm_guard_install_boot_units
mkdir -p "$TSM_STATE/systemd/service.d"
printf '# comment \\\n[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮1 注释续行不吞危险键" 1 "$rc"
printf '; comment \\\n[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮1 分号注释续行不吞危险键" 1 "$rc"
printf '\n   \n# comment \\\n\n[Service]\nNoNewPrivileges=yes\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮1 注释续行不吞段头安全值不误报" 0 "$rc"
for r13_header in '[Service] \' '[Service] junk' '[ Service ]' \
                  '[service]' '[Service ]' '[[Service]]' '[Unknown]'; do
  printf '%s\nUser=nobody\n' "$r13_header" \
    >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十三轮1 段头变体 $r13_header 判不就位" 1 "$rc"
done
rm -rf "$TSM_STATE/systemd/service.d"

# --- 第十三轮 2：危险键扩全/值感知/未知键保守 ---
r13_dangerous=(
  'Service|NetworkNamespacePath=/run/netns/evil'
  'Service|UserNamespacePath=/run/userns/evil'
  'Service|Slice=evil.slice'
  'Service|LoadCredential=foo:/etc/shadow'
  'Service|LoadCredentialEncrypted=foo:/etc/cred'
  'Service|ImportCredential=foo'
  'Service|SetCredential=foo:bar'
  'Service|CPUAffinity=0'
  'Service|NUMAPolicy=bind'
  'Unit|StopPropagatedFrom=evil.service'
  'Unit|PropagatesStopTo=evil.service'
  'Unit|UpheldBy=evil.service'
  'Service|MemoryHigh=1M' 'Service|MemorySwapMax=0'
  'Service|CPUWeight=1' 'Service|IOWeight=1'
  'Service|Nice=19' 'Service|CPUSchedulingPolicy=idle'
  'Service|IOSchedulingClass=idle'
  'Service|ManagedOOMSwap=kill'
  'Service|ManagedOOMMemoryPressure=kill'
  'Service|ManagedOOMPreference=omit'
  'Service|Personality=x86' 'Service|RestrictFileSystems=ext4'
  'Service|NFTSet=inet:filter:evil'
  'Service|BPFProgram=egress:/sys/fs/bpf/evil'
  'Service|DelegateControllers=cpu' 'Service|Delegate=yes'
  'Service|AllowedCPUs=0' 'Service|RestrictNetworkInterfaces=eth0'
  'Service|StateDirectory=evil' 'Service|OOMPolicy=kill'
  'Service|OOMScoreAdjust=500' 'Service|TasksMax=1'
  'Service|CPUQuota=1%' 'Service|UMask=0777'
  'Service|PrivateNetwork=yes' 'Service|UnknownFutureKey=1'
  'Unit|UnknownFutureKey=1'
)
for entry in "${r13_dangerous[@]}"; do
  printf '[%s]\n%s\n' "${entry%%|*}" "${entry#*|}" >"$TSM_STATE/r13.conf"
  rc=0; _tsm_guard_dropin_dangerous "$TSM_STATE/r13.conf" type || rc=$?
  check "第十三轮2 危险键 ${entry#*|} 判危险" 0 "$rc"
done
r13_safe=(
  'Service|Nice=-5' 'Service|Nice=0' 'Service|CPUWeight=100'
  'Service|CPUWeight=200' 'Service|MemoryHigh=infinity'
  'Service|MemoryHigh=1G' 'Service|Slice=system.slice'
  'Service|Delegate=no' 'Service|DelegateControllers='
  'Service|NetworkNamespacePath=' 'Service|LoadCredential='
  'Service|ManagedOOMPreference=avoid'
  'Service|ManagedOOMSwap=none' 'Service|TasksMax=infinity'
  'Service|CPUQuota=100%' 'Service|UMask=0022'
  'Service|TimeoutStartSec=600' 'Service|RestartSec=30'
  'Service|User=root' 'Service|Type=oneshot'
  'Service|Restart=on-failure' 'Service|LimitNOFILE=65536'
  'Service|SyslogIdentifier=global' 'Service|MemoryAccounting=yes'
  'Service|ProtectKernelTunables=yes' 'Service|LockPersonality=yes'
  'Service|SystemCallArchitectures=native'
  'Unit|Description=global policy' 'Unit|DefaultDependencies=yes'
  'Unit|RefuseManualStop=no' 'Unit|JobTimeoutSec=600'
  'Unit|StopPropagatedFrom='
  'Timer|AccuracySec=500ms' 'Timer|RandomizedDelaySec=0'
)
for entry in "${r13_safe[@]}"; do
  printf '[%s]\n%s\n' "${entry%%|*}" "${entry#*|}" >"$TSM_STATE/r13.conf"
  rc=0; _tsm_guard_dropin_dangerous "$TSM_STATE/r13.conf" type || rc=$?
  check "第十三轮2 安全值 ${entry#*|} 不误报" 1 "$rc"
done
# 常见安全全局策略组合经 boot_units_ok 不误报
mkdir -p "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d"
printf '[Service]\nLimitNOFILE=65536\nNice=-5\nCPUWeight=100\nMemoryHigh=1G\nNoNewPrivileges=yes\nProtectSystem=yes\nDelegate=no\nSlice=system.slice\nTasksMax=1024\nIOSchedulingClass=best-effort\nOOMScoreAdjust=-100\nRestart=on-failure\nType=oneshot\nUser=root\nTimeoutStartSec=300\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
printf '[Timer]\nAccuracySec=1s\nRandomizedDelaySec=0\n' \
  >"$TSM_STATE/systemd/timer.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮2 常见安全全局策略组合不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d"

# --- 第十三轮 3：env -i 全集、window timer 钉精度、manager/slice 层 ---
unit_text=$(cat "$TSM_STATE/systemd/tsm-guard-rollback.service")
check_contains "第十三轮3 boot ExecStart env -i" \
  "ExecStart=/usr/bin/env -i " "$unit_text"
for r13_kv in 'PATH=/usr/local/sbin' 'HOME=/root' \
  "TSM_STATE=$TSM_STATE" "TSM_CONF=$TSM_CONF" "TSM_LOG=$TSM_LOG" \
  "TSM_LOCK=$TSM_LOCK" "TSM_GUARD_STATE=$TSM_GUARD_STATE" \
  "TSM_FW_SNAPSHOT=$TSM_FW_SNAPSHOT" \
  "TSM_TRUST_FILE=$TSM_TRUST_FILE"; do
  check_contains "第十三轮3 boot env 全集含 $r13_kv" \
    "\"$r13_kv" "$unit_text"
done
check_not_contains "第十三轮3 boot env 无 LD_PRELOAD" \
  "LD_PRELOAD" "$unit_text"
check_not_contains "第十三轮3 boot env 无 BASH_ENV" \
  "BASH_ENV" "$unit_text"
r13_assignments=$(_tsm_guard_exec_env_assignments)
check_not_contains "第十三轮3 env 全集无 SSH 继承" \
  "SSH_CONNECTION" "$r13_assignments"
# window transient：env -i + timer-property 钉精度，无 --setenv
rm -f "$TSM_STATE/systemd-run.log"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 0; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r13.err"
) || rc=$?
check "第十三轮3 window transient 武装" "systemd 0" "$out_text"
r13_run_log=$(cat "$TSM_STATE/systemd-run.log")
check_contains "第十三轮3 window timer AccuracySec=1s" \
  "--timer-property=AccuracySec=1s" "$r13_run_log"
check_contains "第十三轮3 window timer RandomizedDelaySec=0" \
  "--timer-property=RandomizedDelaySec=0" "$r13_run_log"
check_contains "第十三轮3 window env -i" "env -i" "$r13_run_log"
check_contains "第十三轮3 window env HOME=/root" \
  "HOME=/root" "$r13_run_log"
check_contains "第十三轮3 window env TSM_STATE 全集" \
  "TSM_STATE=$TSM_STATE" "$r13_run_log"
check_not_contains "第十三轮3 window 不用 --setenv" \
  "--setenv" "$r13_run_log"
# manager 层：LD_* 危险，TSM_STATE/BASH_ENV 被 env -i 剥离不误报
mkdir -p "$TSM_STATE/systemd/system.conf.d"
printf '[Manager]\nDefaultEnvironment=LD_PRELOAD=/evil.so\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 system.conf.d LD_PRELOAD 判不就位" 1 "$rc"
printf '[Manager]\nDefaultEnvironment="LD_PRELOAD=/evil.so"\nCrashShell=no\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 DefaultEnvironment 引号 LD_PRELOAD 不绕过" 1 "$rc"
printf '[Manager]\nDefaultEnvironment=TSM_STATE=/evil BASH_ENV=/evil\nManagerEnvironment=HOME=/evil\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 DefaultEnvironment 非加载器毒化被 env -i 剥离不误报" 0 "$rc"
printf '[Manager]\nDefaultLimitNOFILE=64\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 DefaultLimitNOFILE 过低判不就位" 1 "$rc"
printf '[Manager]\nDefaultLimitNOFILE=65536\nDefaultTasksMax=1024\nLogLevel=info\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 manager 安全默认不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/system.conf.d"
printf '[Manager]\nCPUAffinity=0\n' >"$TSM_STATE/systemd/system.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 system.conf CPUAffinity 判不就位" 1 "$rc"
printf '[Manager]\nLogLevel=info\nDefaultTimeoutStopSec=90s\n' \
  >"$TSM_STATE/systemd/system.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 system.conf 安全值不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/system.conf"
# slice 层
mkdir -p "$TSM_STATE/systemd/system.slice.d"
printf '[Slice]\nMemoryHigh=1M\n' \
  >"$TSM_STATE/systemd/system.slice.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 system.slice.d MemoryHigh 过低判不就位" 1 "$rc"
printf '[Slice]\nMemoryHigh=1G\nCPUWeight=200\nTasksMax=1024\n' \
  >"$TSM_STATE/systemd/system.slice.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 system.slice.d 安全值不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/system.slice.d"
mkdir -p "$TSM_STATE/systemd/slice.d"
printf '[Slice]\nTasksMax=1\n' >"$TSM_STATE/systemd/slice.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 slice.d TasksMax 过低判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/slice.d"
mkdir -p "$TSM_STATE/systemd/-.slice.d"
printf '[Slice]\nDelegate=yes\n' >"$TSM_STATE/systemd/-.slice.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮3 -.slice.d Delegate 判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/-.slice.d"
# 全局层不计残留：仅 slice 毒化时 uninstall 成功
tsm_guard_uninstall_boot_units
mkdir -p "$TSM_STATE/systemd/system.slice.d"
printf '[Slice]\nMemoryHigh=1M\n' \
  >"$TSM_STATE/systemd/system.slice.d/global.conf"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十三轮3 仅全局 slice.d 无残留" 1 "$rc"
rc=0; tsm_guard_uninstall_boot_units || rc=$?
check "第十三轮3 仅全局 slice.d uninstall 成功" 0 "$rc"
rm -rf "$TSM_STATE/systemd/system.slice.d"
tsm_guard_install_boot_units

# --- 第十三轮 4：.wants/.upholds、target 层、异名依赖链接残留 ---
for d in tsm-guard-rollback.service.wants \
         tsm-guard-rollback.timer.upholds \
         tsm-.service.wants tsm-guard-.timer.upholds \
         tsm-guard-rollback-window-1234567890-4242.service.wants \
         tsm-guard-rollback-window-1234567890-4242.timer.upholds; do
  mkdir -p "$TSM_STATE/systemd/$d"
  ln -s ../evil.service "$TSM_STATE/systemd/$d/evil.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十三轮4 依赖目录条目 $d 判不就位" 1 "$rc"
  rc=0; _tsm_guard_boot_units_residual_present || rc=$?
  check "第十三轮4 依赖目录条目 $d 计入残留" 0 "$rc"
  rm -rf "$TSM_STATE/systemd/$d"
done
mkdir -p "$TSM_STATE/systemd/tsm-guard-rollback.service.wants"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮4 .wants 空目录不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/tsm-guard-rollback.service.wants"
# target 层
mkdir -p "$TSM_STATE/systemd/multi-user.target.d"
for r13_line in 'Conflicts=tsm-guard-rollback.service' \
                'Before=tsm-guard-rollback.service' \
                'After=tsm-guard-rollback.service' \
                'Requires=evil.service' \
                'Wants=tsm-guard-rollback.service'; do
  printf '[Unit]\n%s\n' "$r13_line" \
    >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十三轮4 multi-user.target.d $r13_line 判不就位" 1 "$rc"
done
printf '[Unit]\nWants=evil.service\nAfter=network.target\nDescription=admin target policy\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮4 multi-user.target.d 普通 Wants/After 不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.d"
mkdir -p "$TSM_STATE/systemd/basic.target.d"
printf '[Unit]\nConditionPathExists=/nonexistent\n' \
  >"$TSM_STATE/systemd/basic.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮4 basic.target.d Condition 判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/basic.target.d"
mkdir -p "$TSM_STATE/systemd/sysinit.target.d"
printf '[Unit]\nConflicts=multi-user.target\n' \
  >"$TSM_STATE/systemd/sysinit.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮4 sysinit.target.d Conflicts 关键 target 判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/sysinit.target.d"
# 规范 enable 链接在位时不毒化自己，删 unit 后计残留
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants" \
  "$TSM_STATE/systemd/timers.target.wants"
ln -s ../tsm-guard-rollback.service \
  "$TSM_STATE/systemd/multi-user.target.wants/tsm-guard-rollback.service"
ln -s ../tsm-guard-rollback.timer \
  "$TSM_STATE/systemd/timers.target.wants/tsm-guard-rollback.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十三轮4 规范 enable 链接在位不误报" 0 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十三轮4 enable 链接计入残留" 0 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.wants" \
  "$TSM_STATE/systemd/timers.target.wants"
# 异名 target/unit 依赖链接指向本项目：残留 + uninstall 不假成功
tsm_guard_uninstall_boot_units
for d in evil.target.wants other.target.requires foo.service.upholds; do
  mkdir -p "$TSM_STATE/systemd/$d"
  case $d in
    evil.target.wants)
      ln -s ../tsm-guard-rollback.service \
        "$TSM_STATE/systemd/$d/tsm-guard-rollback.service" ;;
    other.target.requires)
      ln -s ../tsm-guard-rollback.timer \
        "$TSM_STATE/systemd/$d/alias.timer" ;;
    foo.service.upholds)
      ln -s ../tsm-guard-rollback-window-1234567890-4242.service \
        "$TSM_STATE/systemd/$d/alias.service" ;;
  esac
  rc=0; _tsm_guard_boot_units_residual_present || rc=$?
  check "第十三轮4 异名依赖链接 $d 计入残留" 0 "$rc"
  rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
  check "第十三轮4 异名依赖链接 $d uninstall 不假成功" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$d"
done
rc=0; tsm_guard_uninstall_boot_units || rc=$?
check "第十三轮4 异名链接清除后 uninstall 成功" 0 "$rc"

# --- 第十三轮低危：nohup cgroup 查证、有界 wait、回滚时刻量化 ---
printf '0::/system.slice/sshd.service\n' >"$TSM_STATE/r13-cgroup"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  _tsm_guard_self_cgroup_file() { printf '%s' "$TSM_STATE/r13-cgroup"; }
  tsm_systemd_available() { return 1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r13.err"
) || rc=$?
check "第十三轮低危 service cgroup 无 INVOCATION_ID 也拒绝 nohup" 1 "$rc"
check_contains "第十三轮低危 cgroup 拒绝明说 setsid 逃不出" \
  "setsid" "$(cat "$TSM_STATE/r13.err")"
printf '0::/user.slice/user-1000.slice/session-3.scope\n' \
  >"$TSM_STATE/r13-cgroup"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  _tsm_guard_self_cgroup_file() { printf '%s' "$TSM_STATE/r13-cgroup"; }
  tsm_systemd_available() { return 1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r13.err"
) || rc=$?
check "第十三轮低危 session scope nohup 武装" "nohup" "${out_text%% *}"
kill "${out_text##* }" 2>/dev/null || true
sleep 60 &
r13_sleep_pid=$!
rc=0; _tsm_guard_wait_bounded "$r13_sleep_pid" 2 || rc=$?
check "第十三轮低危 wait 有界超时返回 124" 124 "$rc"
kill "$r13_sleep_pid" 2>/dev/null || true
wait "$r13_sleep_pid" 2>/dev/null || true
bash -c 'exit 3' &
r13_dead_pid=$!
rc=0; _tsm_guard_wait_bounded "$r13_dead_pid" 20 || rc=$?
check "第十三轮低危 wait 有界取退出码" 3 "$rc"
# /proc 状态读取与进程退出可能同时发生。用真实子进程，
# 只在子 shell 覆写读取步骤，避免靠调度时机复现。
rc=0
(
  tsm_guard_read() { case $1 in timer_kind) echo test ;; timer_pid) echo "$$" ;; esac; }
  _tsm_guard_pid_state() { return 1; }
  _tsm_guard_timer_alive
) || rc=$?
check "计时进程仍存在但状态读取失败不报存活" 1 "$rc"
rc=0
(
  _tsm_guard_pid_state() { return 1; }
  _tsm_guard_wait_bounded "$$" 1
) || rc=$?
check "进程可见但状态不可读时等待仍有界" 124 "$rc"
rc=0
(
  sleep 30 &
  child=$!
  _tsm_guard_pid_state() { kill "$1" 2>/dev/null || true; return 1; }
  result=0
  _tsm_guard_wait_bounded "$child" 10 || result=$?
  if ((result == 124)); then
    kill "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
  fi
  exit "$result"
) || rc=$?
check "读取状态时子进程退出仍取回 SIGTERM 退出码" 143 "$rc"
rc=0
out_text=$(_tsm_guard_pid_state 0 2>&1) || rc=$?
check "不存在的进程无状态" 1 "$rc"
check "读取已消失的进程不泄漏重定向报错" "" "$out_text"
# 回滚时刻量化披露：lock 输出含 deadline 与精度/退避边界
tsm_guard_write_state iptables 0 0 unlocked ""
# 应用后复验夹具（第二十七轮中危 5）
tsm_guard_lock_intact() { return 0; }
out_text=$(tsm_lock --yes-i-have-rescue-console 2>&1)
check_contains "第十三轮低危 lock 披露 deadline_epoch" \
  "deadline_epoch=$(tsm_guard_read deadline_epoch)" "$out_text"
check_contains "第十三轮低危 lock 披露 timer 精度" \
  "timer 精度 1s" "$out_text"
check_contains "第十三轮低危 lock 披露重试退避" \
  "退避 30s 起逐步至 3600s" "$out_text"
rc=0
(
  tsm_guard_lock_intact() { return 0; }
  tsm_confirm_ss_established() {
    printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))\n'
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm
) >/dev/null 2>"$TSM_STATE/r13-confirm.err" || rc=$?
check "第十三轮低危 量化披露后 confirm rc" 0 "$rc"
if ((rc != 0)); then cat "$TSM_STATE/r13-confirm.err"; fi
check "第十三轮低危 量化披露后 confirm 收尾" \
  "confirmed" "$(tsm_guard_read status)"

# --- 第十四轮 1：列表 tab 切分、续行并入判定 ---
rm -rf "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d" \
  "$TSM_STATE/systemd/system.conf.d" "$TSM_STATE/systemd/system.slice.d" \
  "$TSM_STATE/systemd/slice.d" "$TSM_STATE/systemd/multi-user.target.d"
rm -f "$TSM_STATE/systemd/system.conf" \
  "$TSM_STATE/systemd/system.slice" "$TSM_STATE/systemd/default.target"
tsm_guard_install_boot_units
mkdir -p "$TSM_STATE/systemd/system.conf.d"
printf '[Manager]\nDefaultEnvironment=FOO=bar \\\nLD_PRELOAD=/evil.so\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 DefaultEnvironment 续行藏 LD_PRELOAD 判不就位" 1 "$rc"
printf '[Manager]\nDefaultEnvironment=FOO=bar \\\nBAZ=qux\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 DefaultEnvironment 续行安全值不误报" 0 "$rc"
printf '[Manager]\nDefaultEnvironment=FOO=bar\tLD_PRELOAD=/evil.so\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 DefaultEnvironment tab 分隔 LD_PRELOAD 判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/system.conf.d"
mkdir -p "$TSM_STATE/systemd/multi-user.target.d"
printf '[Unit]\nWants=foo.service\ttsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 target Wants tab 切分判不就位" 1 "$rc"
printf '[Unit]\nConflicts=foo.service\tmulti-user.target\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 target Conflicts tab 切分判不就位" 1 "$rc"
printf '[Unit]\nWants=evil.service \\\ntsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 target Wants 续行并入判不就位" 1 "$rc"
printf '[Unit]\nWants=evil.service\tother.service\nAfter=network.target\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 target Wants tab 普通依赖不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.d"
# 注释续行不吞、段头变体仍危险（既有语义不回归）
mkdir -p "$TSM_STATE/systemd/service.d"
printf '# comment \\\n[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 注释续行不吞危险键" 1 "$rc"
printf '[Service] \\\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮1 段头续行变体判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"

# --- 第十四轮 5：后值覆盖/空值重置/列表清空合并判定 ---
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nUser=nobody\nUser=root\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 先危险后安全值覆盖判安全" 0 "$rc"
printf '[Service]\nUser=root\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 先安全后危险值覆盖判不就位" 1 "$rc"
printf '[Service]\nUser=nobody\nUser=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 先危险后空值重置判安全" 0 "$rc"
printf '[Service]\nLimitNOFILE=64\nLimitNOFILE=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 Limit 过低后空值重置判安全" 0 "$rc"
printf '[Service]\nProtectSystem=full\nProtectSystem=yes\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 ProtectSystem 后安全值覆盖判安全" 0 "$rc"
printf '[Service]\nProtectSystem=full\nProtectSystem=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危5 ProtectSystem 空值重置为 no 不误报" 0 "$rc"
printf '[Service]\nRestart=no\nRestart=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 Restart 空值重置为 no 仍判不就位" 1 "$rc"
printf '[Service]\nExecStart=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 ExecStart 空值清空命令判不就位" 1 "$rc"
printf '[Service]\nUnknownFutureKey=1\nUnknownFutureKey=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 未知键空值不洗白判不就位" 1 "$rc"
# 跨文件同作用域按文件名序合并：90 覆盖 10
printf '[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/10-global.conf"
printf '[Service]\nUser=root\n' \
  >"$TSM_STATE/systemd/service.d/90-global.conf"
rm -f "$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 跨文件后文件安全值覆盖判安全" 0 "$rc"
printf '[Service]\nUser=root\n' \
  >"$TSM_STATE/systemd/service.d/10-global.conf"
printf '[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/90-global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 跨文件后文件危险值覆盖判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
mkdir -p "$TSM_STATE/systemd/multi-user.target.d"
# 第十六轮中危 1 修正预期：依赖类键空赋值 no-op，
# Conflicts/Wants 先毒化后空值不再洗白（第十四轮原
# 「列表清空判安全」预期作废）。
printf '[Unit]\nConflicts=tsm-guard-rollback.service\nConflicts=\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮中危1 Conflicts空值不洗白判不就位" 1 "$rc"
printf '[Unit]\nWants=tsm-guard-rollback.service\nWants=\nWants=evil.service\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮中危1 Wants空值不洗白判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.d"
# manager 主文件 + drop-in 合并：drop-in 空值清空主文件毒化
printf '[Manager]\nDefaultEnvironment=LD_PRELOAD=/evil.so\n' \
  >"$TSM_STATE/systemd/system.conf"
mkdir -p "$TSM_STATE/systemd/system.conf.d"
printf '[Manager]\nDefaultEnvironment=\n' \
  >"$TSM_STATE/systemd/system.conf.d/90-global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 manager drop-in 空值清空主文件 LD 判安全" 0 "$rc"
printf '[Manager]\nDefaultEnvironment=LD_PRELOAD=/evil.so\n' \
  >"$TSM_STATE/systemd/system.conf.d/90-global.conf"
printf '[Manager]\nLogLevel=info\n' >"$TSM_STATE/systemd/system.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 manager drop-in LD 判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/system.conf.d"
rm -f "$TSM_STATE/systemd/system.conf"

# --- 第十四轮 5：同名 mask/空文件覆盖低优先级同名文件 ---
mkdir -p "$TSM_STATE/shadow-system/service.d" \
  "$TSM_STATE/systemd/service.d"
printf '[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
ln -s /dev/null "$TSM_STATE/shadow-system/service.d/global.conf"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十四轮5 同名 mask 覆盖低优先级危险 drop-in 不误报" 0 "$rc"
rm -f "$TSM_STATE/shadow-system/service.d/global.conf"
: >"$TSM_STATE/shadow-system/service.d/global.conf"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十四轮5 同名空文件覆盖低优先级危险 drop-in 不误报" 0 "$rc"
printf '[Service]\nNice=-5\n' \
  >"$TSM_STATE/shadow-system/service.d/global.conf"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十四轮5 同名安全文件覆盖低优先级危险 drop-in 不误报" 0 "$rc"
printf '[Service]\nUser=nobody\n' \
  >"$TSM_STATE/shadow-system/service.d/global.conf"
printf '[Service]\nNice=-5\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十四轮5 同名高优先级危险 drop-in 判不就位" 1 "$rc"
rm -rf "$TSM_STATE/shadow-system" "$TSM_STATE/systemd/service.d"
# 单文件 mask/空文件语义
mkdir -p "$TSM_STATE/systemd/service.d"
ln -s /dev/null "$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 drop-in 指向 /dev/null mask 判安全" 0 "$rc"
rm -f "$TSM_STATE/systemd/service.d/global.conf"
: >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 空文件 drop-in 判安全" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"

# --- 第十四轮 5：现实全局策略安全值扩表 ---
mkdir -p "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d" \
  "$TSM_STATE/systemd/system.slice.d" \
  "$TSM_STATE/systemd/system.conf.d" \
  "$TSM_STATE/systemd/multi-user.target.d"
printf '[Service]\nProtectProc=invisible\nProcSubset=all\nRemoveIPC=yes\nKeyringMode=private\nPrivateMounts=yes\nProtectControlGroups=strict\nRestrictNamespaces=~net ~mnt ~user\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\nStandardOutput=journal\nStandardError=journal+console\nLogLevelMax=info\nOOMPolicy=continue\nMemoryPressureWatch=auto\nManagedOOMMemoryPressureLimit=80%%\nMemoryHigh=80%%\nTasksMax=50%%\nCPUQuota=100%%\nTimeoutSec=600\nWatchdogSec=0\nKillMode=control-group\nDevicePolicy=auto\nSupplementaryGroups=root\nWorkingDirectory=/\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
printf '[Timer]\nAccuracySec=1s\nRandomizedDelaySec=0\nFixedRandomDelay=true\nOnClockChange=true\nWakeSystem=no\nRemainAfterElapse=yes\n' \
  >"$TSM_STATE/systemd/timer.d/global.conf"
printf '[Slice]\nMemoryHigh=80%%\nMemoryMax=90%%\nMemorySwapMax=50%%\nTasksMax=50%%\nCPUWeight=200\n' \
  >"$TSM_STATE/systemd/system.slice.d/global.conf"
printf '[Manager]\nLogLevel=info\nLogFormat=short\nDefaultTimerAccuracySec=1min\nDefaultTasksMax=50%%\nDefaultOOMPolicy=continue\nRuntimeDirectorySize=20%%\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
printf '[Unit]\nWants=evil.service\nAfter=network.target\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 现实全局策略安全组合不误报" 0 "$rc"
printf '[Service]\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 RestrictAddressFamilies 缺 AF_NETLINK 判不就位" 1 "$rc"
printf '[Service]\nManagedOOMMemoryPressureLimit=50%%\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 oomd 压力阈值过低判不就位" 1 "$rc"
printf '[Slice]\nMemoryHigh=10%%\n' \
  >"$TSM_STATE/systemd/system.slice.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮5 slice 百分比限额过低判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/service.d" "$TSM_STATE/systemd/timer.d" \
  "$TSM_STATE/systemd/system.slice.d" \
  "$TSM_STATE/systemd/system.conf.d" \
  "$TSM_STATE/systemd/multi-user.target.d"

# --- 第十四轮 3：slice/target 整文件覆盖/mask、default.target ---
for r14_unit in system.slice -.slice multi-user.target \
                graphical.target basic.target timers.target \
                network-online.target; do
  printf '[Unit]\nDescription=override\n' \
    >"$TSM_STATE/systemd/$r14_unit"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十四轮3 整文件覆盖 $r14_unit 判不就位" 1 "$rc"
  rm -f "$TSM_STATE/systemd/$r14_unit"
done
ln -s /dev/null "$TSM_STATE/systemd/system.slice"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮3 system.slice mask 判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/system.slice"
ln -s /dev/null "$TSM_STATE/systemd/multi-user.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮3 multi-user.target mask 判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/multi-user.target"
ln -s multi-user.target "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮3 default.target 指向 multi-user 不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
ln -s /usr/lib/systemd/system/graphical.target \
  "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮3 default.target 指向 graphical 不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
ln -s rescue.target "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮3 default.target 指向 rescue 判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
ln -s /dev/null "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮3 default.target mask 判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
printf '[Unit]\nDescription=default\n' \
  >"$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮3 default.target 整文件判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮3 整文件清除后就位" 0 "$rc"
mkdir -p "$TSM_STATE/shadow-system"
ln -s multi-user.target "$TSM_STATE/shadow-system/default.target"
ln -s rescue.target "$TSM_STATE/systemd/default.target"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/shadow-system" "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十四轮3 default.target 高优先级指向优先不误报" 0 "$rc"
rm -rf "$TSM_STATE/shadow-system"
rm -f "$TSM_STATE/systemd/default.target"

# --- 第十四轮 4：全局 drop-in 属主/mode/符号链接目标信任 ---
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nNice=-5\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
chmod 777 "$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮4 service.d drop-in 777 判不就位" 1 "$rc"
chmod 644 "$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮4 service.d drop-in 644 不误报" 0 "$rc"
chmod 777 "$TSM_STATE/systemd/service.d"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮4 service.d 目录 777 判不就位" 1 "$rc"
chmod 755 "$TSM_STATE/systemd/service.d"
printf '[Service]\nNice=-5\n' >"$TSM_STATE/r14-real.conf"
chmod 777 "$TSM_STATE/r14-real.conf"
rm -f "$TSM_STATE/systemd/service.d/global.conf"
ln -s "$TSM_STATE/r14-real.conf" \
  "$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮4 drop-in 符号链接目标 777 判不就位" 1 "$rc"
chmod 644 "$TSM_STATE/r14-real.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮4 drop-in 符号链接目标 644 不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/service.d/global.conf"
ln -s /nonexistent-r14-target \
  "$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮4 drop-in 悬空符号链接判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
for r14_scope in timer.d system.slice.d multi-user.target.d \
                 system.conf.d; do
  mkdir -p "$TSM_STATE/systemd/$r14_scope"
  case $r14_scope in
    timer.d)
      printf '[Timer]\nAccuracySec=1s\n' \
        >"$TSM_STATE/systemd/$r14_scope/global.conf" ;;
    system.slice.d)
      printf '[Slice]\nMemoryHigh=1G\n' \
        >"$TSM_STATE/systemd/$r14_scope/global.conf" ;;
    multi-user.target.d)
      printf '[Unit]\nWants=evil.service\n' \
        >"$TSM_STATE/systemd/$r14_scope/global.conf" ;;
    system.conf.d)
      printf '[Manager]\nLogLevel=info\n' \
        >"$TSM_STATE/systemd/$r14_scope/global.conf" ;;
  esac
  chmod 777 "$TSM_STATE/systemd/$r14_scope/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十四轮4 $r14_scope drop-in 777 判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r14_scope"
done
printf '[Manager]\nLogLevel=info\n' >"$TSM_STATE/systemd/system.conf"
chmod 777 "$TSM_STATE/systemd/system.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮4 system.conf 777 判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/system.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十四轮4 信任问题清除后就位" 0 "$rc"

# --- 第十四轮 2：poison 降级警告明说 confirm 必然被拒 ---
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rm -f "$TSM_STATE/systemd-run.log"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 0; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r14.err"
) || rc=$?
check "第十四轮2 poison 降级 nohup" "nohup" "${out_text%% *}"
check_contains "第十四轮2 poison 警告明说 confirm 必然被拒" \
  "confirm 必然被拒" "$(cat "$TSM_STATE/r14.err")"
check_contains "第十四轮2 poison 警告明说只能试运行到自动回滚" \
  "只能试运行到确认窗口到期自动回滚" "$(cat "$TSM_STATE/r14.err")"
kill "${out_text##* }" 2>/dev/null || true
rm -rf "$TSM_STATE/systemd/service.d"
tsm_guard_install_boot_units

# --- 第十四轮 6：window retry 保留 StartLimitIntervalSec=0 ---
cat >"$TSM_STATE/bin/systemd-run" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$TSM_STATE/systemd-run.log"
count=0
[[ -f $TSM_STATE/r14-run.count ]] && count=\$(cat "$TSM_STATE/r14-run.count")
count=\$((count + 1))
printf '%s' "\$count" >"$TSM_STATE/r14-run.count"
[[ \$count -lt 2 ]] && exit 1
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemd-run"
rm -f "$TSM_STATE/systemd-run.log" "$TSM_STATE/r14-run.count"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 0; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r14.err"
) || rc=$?
check "第十四轮6 window retry 武装" "systemd 0" "$out_text"
r14_retry_line=$(sed -n '2p' "$TSM_STATE/systemd-run.log")
check_contains "第十四轮6 window retry 含 StartLimitIntervalSec=0" \
  "StartLimitIntervalSec=0" "$r14_retry_line"
check_not_contains "第十四轮6 window retry 去掉退避属性" \
  "RestartSteps" "$r14_retry_line"
check_contains "第十四轮6 window retry 警告明说保留 StartLimit" \
  "保留 StartLimitIntervalSec=0" "$(cat "$TSM_STATE/r14.err")"
cat >"$TSM_STATE/bin/systemd-run" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$TSM_STATE/systemd-run.log"
[[ \${FAKE_SYSTEMD_RUN_FAIL:-0} == 1 ]] && exit 1
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemd-run"

# --- 第十四轮 7：ExecStart 可执行性预检 ---
printf '#!/bin/sh\nexit 0\n' >"$TSM_STATE/fake-env"
chmod 644 "$TSM_STATE/fake-env"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  _tsm_guard_exec_env_path() { printf '%s' "$TSM_STATE/fake-env"; }
  tsm_systemd_available() { return 1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r14.err"
) || rc=$?
check "第十四轮7 env 不可执行 start_timer 拒绝武装" 1 "$rc"
check "第十四轮7 env 不可执行无假输出" "" "$out_text"
check_contains "第十四轮7 env 预检明说" \
  "ExecStart 预检失败" "$(cat "$TSM_STATE/r14.err")"
rc=0
(
  _tsm_guard_exec_env_path() { printf '%s' "$TSM_STATE/fake-env"; }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十四轮7 env 不可执行 boot unit 判不就位" 1 "$rc"
printf '#!/bin/sh\nexit 0\n' >"$TSM_STATE/fake-bash"
chmod 644 "$TSM_STATE/fake-bash"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  _tsm_guard_exec_bash_path() { printf '%s' "$TSM_STATE/fake-bash"; }
  tsm_systemd_available() { return 1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r14.err"
) || rc=$?
check "第十四轮7 bash 不可执行 start_timer 拒绝武装" 1 "$rc"
check_contains "第十四轮7 bash 预检明说" \
  "bash" "$(cat "$TSM_STATE/r14.err")"
mkdir -p "$TSM_STATE/fake-scripts"
printf '#!/usr/bin/env bash\nexit 0\n' \
  >"$TSM_STATE/fake-scripts/tvm-manager.sh"
chmod 644 "$TSM_STATE/fake-scripts/tvm-manager.sh"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  TSM_SCRIPTS_DIR=$TSM_STATE/fake-scripts
  tsm_systemd_available() { return 1; }
  tsm_guard_start_timer iptables 30 2>"$TSM_STATE/r14.err"
) || rc=$?
check "第十四轮7 manager 不可执行 start_timer 拒绝武装" 1 "$rc"
check_contains "第十四轮7 manager 预检明说" \
  "manager 脚本" "$(cat "$TSM_STATE/r14.err")"
chmod 755 "$TSM_STATE/fake-scripts/tvm-manager.sh"
rc=0
(
  TSM_SCRIPTS_DIR=$TSM_STATE/fake-scripts
  _tsm_guard_exec_precheck
) >/dev/null 2>&1 || rc=$?
check "第十四轮7 manager 可执行预检通过" 0 "$rc"
chmod 644 "$TSM_STATE/fake-scripts/tvm-manager.sh"
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD
  TSM_SCRIPTS_DIR=$TSM_STATE/fake-scripts
  tsm_lock --yes-i-have-rescue-console 2>&1
) || rc=$?
check "第十四轮7 manager 不可执行 lock 拒绝" 1 "$rc"
check_contains "第十四轮7 lock 预检明说" \
  "ExecStart 预检失败" "$out_text"
check "第十四轮7 lock 拒绝未写 pending" "unlocked" \
  "$(tsm_guard_read status)"

# 第二十九轮：legacy 夹具用无代次 v2 快照，
# 与无标记状态同代（新代次快照+无标记状态属
# 证据剥离形态，audit/confirm 应拒绝）。
printf '# tsm firewall snapshot v2 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- iptables-save ---\n*filter\nCOMMIT\n# --- ip6tables -w 5 -S ---\n-P INPUT ACCEPT\n# --- ip6tables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- ip6tables-save ---\n*filter\nCOMMIT\n' >"$TSM_FW_SNAPSHOT"
# --- 第十四轮低危：audit 查计时器存活 ---
r14_future=$(( $(date +%s) + 600 ))
sleep 5 &
r14_dead_pid=$!
kill "$r14_dead_pid" 2>/dev/null || true
wait "$r14_dead_pid" 2>/dev/null || true
tsm_guard_write_state iptables "$r14_future" "$r14_dead_pid" \
  pending nohup
rc=0
out_text=$(
  tsm_systemd_available() { return 1; }
  tsm_guard_audit_check 0 2>&1
) || rc=$?
check "第十四轮低危 audit 计时器已死报红" 2 "$rc"
check_contains "第十四轮低危 audit 明说计时器不存活" \
  "回滚计时器不存活" "$out_text"
rc=0
out_text=$(
  unset TSM_GUARD_TIMER_CMD INVOCATION_ID
  tsm_systemd_available() { return 1; }
  # 与 r14_future 同为 600 秒，避免慢 runner 在 audit 前耗尽窗口。
  tsm_guard_start_timer iptables 600 2>"$TSM_STATE/r14.err"
) || rc=$?
r14_timer_pid=${out_text##* }
tsm_guard_write_state iptables "$r14_future" "$r14_timer_pid" \
  pending nohup
rc=0
out_text=$(
  # 此处检查 nohup 降级路径；与启动计时器时使用相同环境。
  tsm_systemd_available() { return 1; }
  tsm_guard_audit_check 0 2>&1
) || rc=$?
check "第十四轮低危 audit 计时器存活只报注意" 1 "$rc"
check_contains "第十四轮低危 audit 明说计时器存活" \
  "回滚计时器存活" "$out_text"
kill "$r14_timer_pid" 2>/dev/null || true
cat >"$TSM_STATE/bin/systemctl" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$TSM_STATE/systemctl.log"
case " \$* " in
  *" list-timers "*)
    printf 'NEXT LEFT LAST PASSED UNIT ACTIVATES\n'
    printf '%s 9min left - - tsm-guard-rollback-window-1-2.timer tsm-guard-rollback-window-1-2.service\n' "\$(date -u -d @$r14_future '+%a %Y-%m-%d %H:%M:%S UTC')"
    ;;
esac
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemctl"
tsm_guard_install_boot_units
tsm_guard_write_state iptables "$r14_future" 0 pending systemd
rc=0
out_text=$(
  tsm_systemd_available() { return 0; }
  tsm_guard_audit_check 0 2>&1
) || rc=$?
check "第十四轮低危 audit systemd window timer 存活只报注意" 1 "$rc"
cat >"$TSM_STATE/bin/systemctl" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$TSM_STATE/systemctl.log"
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemctl"
rc=0
out_text=$(
  tsm_systemd_available() { return 0; }
  tsm_guard_audit_check 0 2>&1
) || rc=$?
check "第十四轮低危 audit systemd window timer 缺失报红" 2 "$rc"
tsm_guard_write_state iptables 0 0 unlocked ""
tsm_guard_uninstall_boot_units



# --- 第十五轮：guard/systemd/confirm ---
tsm_guard_install_boot_units
# 中途重载 guard.sh 覆盖了 ss 样本与 lock_intact 夹具，重新注入
tsm_guard_lock_intact() { return 0; }
tsm_confirm_ss_established() {
  printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
  printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("sshd",pid=100,fd=3))\n'
}
# H1 Restart 只认 on-failure
for r15_line in 'Restart=on-abnormal' 'Restart=always' 'Restart=no'; do
  mkdir -p "$TSM_STATE/systemd/service.d"
  printf '[Service]\n%s\n' "$r15_line" >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十五轮H1 $r15_line 判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/service.d"
done
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nRestart=on-failure\n' >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮H1 Restart=on-failure 不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
# H2 CapabilityBoundingSet 值感知
r15_cap_safe=('CapabilityBoundingSet=CAP_NET_ADMIN'
  'CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN'
  'CapabilityBoundingSet=~CAP_SYS_ADMIN')
r15_cap_bad=('CapabilityBoundingSet=' 'CapabilityBoundingSet=CAP_SYS_ADMIN'
  'CapabilityBoundingSet=~CAP_NET_ADMIN'
  'CapabilityBoundingSet=CAP_NET_ADMIN CAP_FOO')
for r15_line in "${r15_cap_safe[@]}"; do
  mkdir -p "$TSM_STATE/systemd/service.d"
  printf '[Service]\n%s\n' "$r15_line" >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十五轮H2 安全 [$r15_line]" 0 "$rc"
  rm -rf "$TSM_STATE/systemd/service.d"
done
for r15_line in "${r15_cap_bad[@]}"; do
  mkdir -p "$TSM_STATE/systemd/service.d"
  printf '[Service]\n%s\n' "$r15_line" >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十五轮H2 危险 [$r15_line]" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/service.d"
done
# H2 多赋值合并：空后补 NET_ADMIN 安全；NET_ADMIN 后空危险；后去除危险
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nCapabilityBoundingSet=\nCapabilityBoundingSet=CAP_NET_ADMIN\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮H2 空后补CAP_NET_ADMIN 安全" 0 "$rc"
printf '[Service]\nCapabilityBoundingSet=CAP_NET_ADMIN\nCapabilityBoundingSet=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮H2 CAP_NET_ADMIN后空危险" 1 "$rc"
printf '[Service]\nCapabilityBoundingSet=CAP_NET_ADMIN\nCapabilityBoundingSet=~CAP_NET_ADMIN\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮H2 后去除CAP_NET_ADMIN危险" 1 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
# H2 manager 层同理
mkdir -p "$TSM_STATE/systemd/system.conf.d"
printf '[Manager]\nCapabilityBoundingSet=\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮H2 manager空capability危险" 1 "$rc"
printf '[Manager]\nCapabilityBoundingSet=CAP_NET_ADMIN\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮H2 manager含CAP_NET_ADMIN安全" 0 "$rc"
rm -rf "$TSM_STATE/systemd/system.conf.d"
# 中危1 跨作用域空值重置清钉死值危险；安全重置不误报
r15_empty_bad=('[Unit]\nStartLimitIntervalSec=' '[Service]\nType='
  '[Service]\nRestart=' '[Service]\nRestartSec='
  '[Service]\nTimeoutStartSec=' '[Install]\nWantedBy=')
for r15_body in "${r15_empty_bad[@]}"; do
  mkdir -p "$TSM_STATE/systemd/service.d"
  printf '%b\n' "$r15_body" >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十五轮中危1 空重置危险 [$r15_body]" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/service.d"
done
mkdir -p "$TSM_STATE/systemd/timer.d"
printf '[Timer]\nOnBootSec=\n' >"$TSM_STATE/systemd/timer.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危1 Timer OnBootSec空危险" 1 "$rc"
printf '[Timer]\nRandomizedDelaySec=\n' >"$TSM_STATE/systemd/timer.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危1 RandomizedDelaySec空安全" 0 "$rc"
rm -rf "$TSM_STATE/systemd/timer.d"
# 中危5 误报收窄：硬化关闭/空重置、Environment=TZ、StandardInput=null、
# 错段已知键、无关段
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nNoNewPrivileges=no\nPrivateTmp=no\nProtectSystem=no\nProtectHome=no\nEnvironment=TZ=UTC LANG=C.UTF-8\nStandardInput=null\nUnsetEnvironment=TSM_STATE\nCapabilityBoundingSet=CAP_NET_ADMIN\n[Timer]\nOnBootSec=1h\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危5 安全全局策略组合不误报" 0 "$rc"
printf '[Service]\nEnvironment=LD_PRELOAD=/tmp/evil.so\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危5 Environment加载器变量仍危险" 1 "$rc"
printf '[Service]\nEnvironment="MSG=LD_PRELOAD=x" TZ=UTC\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危5 引号值内加载器字样不误报" 0 "$rc"
printf '[Service]\nNoNewPrivileges=\nProtectSystem=\nManagedOOMPreference=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危5 硬化空重置不误报" 0 "$rc"
printf '[Service]\nUser=Root\n' >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮低危 User=Root大小写敏感危险" 1 "$rc"
printf '[Service]\nUser=root\nGroup=root\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮低危 User/Group=root安全" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
# 中危6 空目录与祖先信任：777 空 service.d 判不就位；可信空目录不误报
mkdir -p "$TSM_STATE/systemd/service.d"
chmod 777 "$TSM_STATE/systemd/service.d"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危6 777空service.d判不就位" 1 "$rc"
chmod 755 "$TSM_STATE/systemd/service.d"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危6 可信空service.d不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
mkdir -p "$TSM_STATE/systemd/system.conf.d"
chmod 777 "$TSM_STATE/systemd/system.conf.d"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十五轮中危6 777空system.conf.d判不就位" 1 "$rc"
chmod 755 "$TSM_STATE/systemd/system.conf.d"
rm -rf "$TSM_STATE/systemd/system.conf.d"
# 中危4 开机 unit 无 network-online/tailscaled 排序依赖
r15_boot_text=$(_tsm_guard_boot_service_text)
check_not_contains "第十五轮中危4 boot unit无network-online依赖" \
  "network-online" "$r15_boot_text"
check_not_contains "第十五轮中危4 boot unit无tailscaled排序" \
  "tailscaled.service" "$r15_boot_text"
# 第二十九轮：legacy 夹具用无代次 v2 快照，
# 与无标记状态同代（新代次快照+无标记状态属
# 证据剥离形态，audit/confirm 应拒绝）。
printf '# tsm firewall snapshot v2 backend=iptables\n# state=pre-lock\n# input_policy_v4=ACCEPT\n# input_policy_v6=ACCEPT\n# docker_user_existed_v4=1\n# docker_user_jump_existed_v4=1\n# docker_user_existed_v6=1\n# docker_user_jump_existed_v6=1\n# --- iptables -w 5 -S ---\n-P INPUT ACCEPT\n# --- iptables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- iptables-save ---\n*filter\nCOMMIT\n# --- ip6tables -w 5 -S ---\n-P INPUT ACCEPT\n# --- ip6tables -w 5 -t nat -S ---\n-P PREROUTING ACCEPT\n# --- ip6tables-save ---\n*filter\nCOMMIT\n' >"$TSM_FW_SNAPSHOT"
# 中危3 confirm 新连接：旧基线会话拒绝、新 sshd 接受、旧状态拒绝
r15_future=$(( $(date +%s) + 600 ))
_tsm_guard_write_state_real iptables "$r15_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))"
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
out15=$(
  _tsm_confirm_process_start_epoch() { printf '1'; }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm 2>&1
) || rc=$?
check "第十五轮中危3 锁前旧会话confirm拒绝" 1 "$rc"
check_contains "第十五轮中危3 旧会话明说新连接" "新连接" "$out15"
check "第十五轮中危3 拒绝后仍pending" "pending" "$(tsm_guard_read status)"
# 同元组但 sshd 进程锁后启动（锁后新连接、基线捕获前建立）接受：
# 第十七轮中危 2 起须带 lock_uptime_ticks 阈值（进程
# starttime ticks >= 阈值），只有 lock_boot_epoch 的旧
# pending 同元组降级拒绝见第十七轮段。
# （中途重载 guard.sh 覆盖了进程时刻夹具，重新注入）
_tsm_confirm_process_start_epoch() {
  printf '%s' $(( $(date +%s) + 5 ))
}
r15_ticks=$(_tsm_guard_lock_uptime_ticks_now)
_tsm_confirm_process_starttime_ticks() {
  printf '%s' $((r15_ticks + 100))
}
_tsm_guard_write_state_real iptables "$r15_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" \
  "$r15_ticks"
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" tsm_confirm >/dev/null
check "第十五轮中危3 锁后新sshd进程confirm成功" "confirmed" \
  "$(tsm_guard_read status)"
# 旧 pending 无证明拒绝（先清 state_format=2 confirmed，
# 否则降级写入被拒，第三十一轮证据口径）
rm -f "$TSM_GUARD_STATE"
_tsm_guard_write_state_real iptables "$r15_future" 0 pending "" 0
rm -f "$TSM_GUARD_STATE.baseline"
rc=0
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
  tsm_confirm >/dev/null 2>&1 || rc=$?
check "第十五轮中危3 无新连接证明pending拒绝" 1 "$rc"
# tailscaled 基线内旧连接拒绝、基线外新连接接受
_tsm_guard_write_state_real iptables "$r15_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))"
printf '100.101.102.103 50000 100.101.102.104 22 tailscaled\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
out15=$(
  tsm_confirm_ss_established() {
    printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("tailscaled",pid=200,fd=3))\n'
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm 2>&1
) || rc=$?
check "第十五轮中危3 tailscaled基线旧连接拒绝" 1 "$rc"
: >"$TSM_GUARD_STATE.baseline"
rc=0
out15=$(
  tsm_confirm_ss_established() {
    printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    printf '0 0 100.101.102.104:22 100.101.102.103:50000 users:(("tailscaled",pid=200,fd=3))\n'
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm 2>&1
) || rc=$?
[[ $rc == 0 ]] || echo "第十五轮中危3 confirm失败输出: $out15"
check "第十五轮中危3 tailscaled新连接confirm成功" "confirmed" \
  "$(tsm_guard_read status)"
tsm_guard_write_state iptables 0 0 unlocked ""
# 低危 Exec 预检信任：manager 他人可写拒绝（子 shell 改路径）
rc=0
out15=$(
  mkdir -p "$TSM_STATE/r15-scripts"
  printf '#!/usr/bin/env bash\n' >"$TSM_STATE/r15-scripts/tvm-manager.sh"
  chmod 777 "$TSM_STATE/r15-scripts/tvm-manager.sh"
  TSM_SCRIPTS_DIR=$TSM_STATE/r15-scripts
  _tsm_guard_exec_precheck 2>&1
) || rc=$?
check "第十五轮低危 Exec预检777manager拒绝" 1 "$rc"
check_contains "第十五轮低危 Exec预检明说信任" "信任" "$out15"

# --- 第十六轮 guard：target 层 drop-in 补全、依赖空赋值
# no-op、confirm 同域时钟、依赖/generator 目录信任、低危 ---
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮 完好 unit 就位" 0 "$rc"
# H1 target.d/default.target.d/前缀目录/rescue/emergency/
# shutdown target.d：Requires 毒化判不就位
for r16_scope in target.d default.target.d multi-.target.d \
                 network-.target.d local-.target.d \
                 remote-.target.d time-.target.d \
                 rescue.target.d emergency.target.d \
                 shutdown.target.d; do
  mkdir -p "$TSM_STATE/systemd/$r16_scope"
  printf '[Unit]\nRequires=evil.service\n' \
    >"$TSM_STATE/systemd/$r16_scope/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十六轮H1 $r16_scope Requires判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r16_scope"
done
# target.d 普通 Wants 不误报；Conflicts 关键 target 危险
mkdir -p "$TSM_STATE/systemd/target.d"
printf '[Unit]\nWants=evil.service\nAfter=network.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮H1 target.d普通Wants不误报" 0 "$rc"
printf '[Unit]\nConflicts=multi-user.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮H1 target.d Conflicts关键target判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/target.d"
# H1 相关 target/slice/default .requires 任一条目危险；
# .wants 普通条目不全判
for r16_base in multi-user.target basic.target rescue.target \
                shutdown.target default.target system.slice \
                -.slice; do
  mkdir -p "$TSM_STATE/systemd/$r16_base.requires"
  ln -s ../evil.service \
    "$TSM_STATE/systemd/$r16_base.requires/evil.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十六轮H1 $r16_base.requires条目判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r16_base.requires"
done
for r16_base in multi-user.target system.slice default.target; do
  mkdir -p "$TSM_STATE/systemd/$r16_base.wants"
  ln -s ../evil.service \
    "$TSM_STATE/systemd/$r16_base.wants/evil.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十六轮H1 $r16_base.wants普通条目不误报" 0 "$rc"
  rm -rf "$TSM_STATE/systemd/$r16_base.wants"
done
# H1 vendor/generator 输出目录合法 .requires 不恒误报：
# 搜索目录只给 vendor 路径时 helper 不扫其 .requires
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '/usr/lib/systemd/system\n/run/systemd/generator\n'
  }
  _tsm_guard_global_dep_dirs_dangerous "$TSM_STATE/systemd"
) || rc=$?
check "第十六轮H1 vendor/generator合法.requires不误报" 1 "$rc"
# 中危1 依赖类键与 Sockets 空赋值 no-op：先毒化后空值
# 不洗白；普通列表 Environment 空值清空保持
mkdir -p "$TSM_STATE/systemd/service.d"
for r16_key in Requires Requisite Wants Upholds UpheldBy \
               BindsTo PartOf ConsistsOf Conflicts \
               PropagatesTo PropagatesReloadTo \
               ReloadPropagatedFrom PropagatesStopTo \
               StopPropagatedFrom; do
  printf '[Unit]\n%s=evil.service\n%s=\n' "$r16_key" "$r16_key" \
    >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十六轮中危1 $r16_key空值不洗白" 1 "$rc"
done
printf '[Service]\nSockets=evil.socket\nSockets=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮中危1 Sockets空值不洗白" 1 "$rc"
printf '[Service]\nSockets=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮中危1 Sockets空值 alone不误报" 0 "$rc"
printf '[Service]\nEnvironment=LD_PRELOAD=/evil.so\nEnvironment=\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮中危1 Environment空值清空保持" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
mkdir -p "$TSM_STATE/systemd/multi-user.target.d"
printf '[Unit]\nRequires=evil.service\nRequires=\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮中危1 target Requires空值不洗白" 1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.d"
# 低危 TimeoutStartSec/TimeoutSec infinity 与超长危险，
# 合理值不误报
mkdir -p "$TSM_STATE/systemd/service.d"
for r16_line in 'TimeoutStartSec=infinity' 'TimeoutSec=infinity' \
                'TimeoutStartSec=2h' 'TimeoutSec=86400'; do
  printf '[Service]\n%s\n' "$r16_line" \
    >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十六轮低危 $r16_line判不就位" 1 "$rc"
done
printf '[Service]\nTimeoutStartSec=600\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十六轮低危 TimeoutStartSec=600不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
# 中危3 依赖目录空目录信任：相关 target/slice/default
# 与 tsm 前缀 .wants/.requires/.upholds 777 空目录判
# 不就位，可信空目录不误报
for r16_dep in multi-user.target.wants basic.target.requires \
               system.slice.upholds -.slice.wants \
               default.target.requires rescue.target.upholds \
               tsm-.service.wants tsm-guard-.timer.requires \
               tsm-.timer.upholds; do
  mkdir -p "$TSM_STATE/systemd/$r16_dep"
  chmod 777 "$TSM_STATE/systemd/$r16_dep"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十六轮中危3 777空依赖目录 $r16_dep判不就位" 1 "$rc"
  chmod 755 "$TSM_STATE/systemd/$r16_dep"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十六轮中危3 可信空依赖目录 $r16_dep不误报" 0 "$rc"
  rm -rf "$TSM_STATE/systemd/$r16_dep"
done
# 中危3 generator 目录信任：覆写函数注入 fixture，
# 777 空目录判不就位、755 不误报
mkdir -p "$TSM_STATE/r16-generators"
chmod 777 "$TSM_STATE/r16-generators"
rc=0
(
  _tsm_guard_systemd_generator_dirs() {
    printf '%s\n' "$TSM_STATE/r16-generators"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十六轮中危3 777空generator目录判不就位" 1 "$rc"
chmod 755 "$TSM_STATE/r16-generators"
rc=0
(
  _tsm_guard_systemd_generator_dirs() {
    printf '%s\n' "$TSM_STATE/r16-generators"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第十六轮中危3 可信空generator目录不误报" 0 "$rc"
# 低危 同名 socket/path unit：规范目录在位/残留、
# shadow、any、generator 同名
for r16_unit in tsm-guard-rollback.socket \
                tsm-guard-rollback.path; do
  printf '[Socket]\nListenStream=22\n' \
    >"$TSM_STATE/systemd/$r16_unit"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十六轮低危 规范目录 $r16_unit判不就位" 1 "$rc"
  rc=0; _tsm_guard_boot_units_residual_present || rc=$?
  check "第十六轮低危 规范目录 $r16_unit计残留" 0 "$rc"
  rm -f "$TSM_STATE/systemd/$r16_unit"
  mkdir -p "$TSM_STATE/shadow-system"
  printf '[Socket]\nListenStream=22\n' \
    >"$TSM_STATE/shadow-system/$r16_unit"
  rc=0
  (
    _tsm_guard_systemd_unit_search_dirs() {
      printf '%s\n%s\n' "$TSM_STATE/shadow-system" \
        "$TSM_STATE/systemd"
    }
    tsm_guard_boot_units_ok
  ) >/dev/null 2>&1 || rc=$?
  check "第十六轮低危 shadow $r16_unit判不就位" 1 "$rc"
  rc=0
  (
    _tsm_guard_systemd_unit_search_dirs() {
      printf '%s\n%s\n' "$TSM_STATE/systemd" \
        "$TSM_STATE/shadow-system"
    }
    _tsm_guard_boot_any_unit_present
  ) || rc=$?
  check "第十六轮低危 any低优先级 $r16_unit计残留" 0 "$rc"
  rc=0
  (
    _tsm_guard_systemd_unit_search_dirs() {
      printf '%s\n%s\n' "$TSM_STATE/systemd" \
        "$TSM_STATE/shadow-system"
    }
    tsm_guard_uninstall_boot_units
  ) >/dev/null 2>&1 || rc=$?
  check "第十六轮低危 低优先级 $r16_unit uninstall不假成功" 1 "$rc"
  rm -rf "$TSM_STATE/shadow-system"
  tsm_guard_install_boot_units
done
printf '#!/bin/sh\nexit 0\n' \
  >"$TSM_STATE/r16-generators/tsm-guard-rollback.socket"
rc=0
(
  _tsm_guard_systemd_generator_dirs() {
    printf '%s\n' "$TSM_STATE/r16-generators"
  }
  _tsm_guard_boot_shadow_present "$TSM_STATE/systemd"
) || rc=$?
check "第十六轮低危 generator同名socket计shadow" 0 "$rc"
rm -rf "$TSM_STATE/r16-generators"
# 规范 socket 残留 uninstall 能删净并成功
tsm_guard_uninstall_boot_units
printf '[Socket]\nListenStream=22\n' \
  >"$TSM_STATE/systemd/tsm-guard-rollback.socket"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十六轮低危 规范socket uninstall删净成功" 0 "$rc"
check "第十六轮低危 规范socket已删除" 0 \
  "$([[ -e $TSM_STATE/systemd/tsm-guard-rollback.socket ]] && echo 1 || echo 0)"
tsm_guard_install_boot_units
# 中危2 状态字段：pending 保留 lock_boot_epoch，
# 非 pending 清零；boot epoch helper 输出合理 epoch
r16_future=$(( $(date +%s) + 600 ))
_tsm_guard_write_state_real iptables "$r16_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" 1234567890
check "第十六轮中危2 pending保留lock_boot_epoch" \
  "1234567890" "$(tsm_guard_read lock_boot_epoch)"
_tsm_guard_write_state_real iptables 0 0 confirmed "" \
  "$(( $(date +%s) - 10 ))" 1234567890
check "第十六轮中危2 confirmed清零lock_boot_epoch" \
  "0" "$(tsm_guard_read lock_boot_epoch)"
r16_boot_now=$(_tsm_guard_boot_epoch_now)
rc=0; tsm_epoch_valid "$r16_boot_now" || rc=$?
check "第十六轮中危2 boot epoch helper输出有效epoch" 0 "$rc"
check "第十六轮中危2 boot epoch helper非零" 1 \
  "$([[ $r16_boot_now != 0 ]] && echo 1 || echo 0)"
# 中危2 时钟回拨构造：lock_epoch 远过去、boot_epoch 在
# 进程时刻之后、基线含元组——旧会话拒绝
_tsm_guard_write_state_real iptables "$r16_future" 0 pending "" \
  1000000000 2000000100
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
out16=$(
  _tsm_confirm_process_start_epoch() { printf '2000000000'; }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm 2>&1
) || rc=$?
check "第十六轮中危2 时钟回拨旧会话confirm拒绝" 1 "$rc"
check_contains "第十六轮中危2 回拨拒绝明说新连接" \
  "新连接" "$out16"
check "第十六轮中危2 回拨拒绝后仍pending" \
  "pending" "$(tsm_guard_read status)"
# 中危2 旧 pending 无 lock_boot_epoch：同元组即使进程
# 时刻达标也拒绝，新元组接受
_tsm_guard_write_state_real iptables "$r16_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))"
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
  tsm_confirm >/dev/null 2>&1 || rc=$?
check "第十六轮中危2 旧pending同元组confirm拒绝" 1 "$rc"
printf '100.101.102.103 50001 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
  tsm_confirm >/dev/null
check "第十六轮中危2 旧pending新元组confirm成功" \
  "confirmed" "$(tsm_guard_read status)"
tsm_guard_write_state iptables 0 0 unlocked ""

# --- 第十七轮 guard：依赖目录三层、空赋值 no-op 补全、
# confirm uptime 域、开机事务 target、通用触发扫描 ---
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮 完好 unit 就位" 0 "$rc"
# H1 类型层依赖目录：service/timer/target/slice.requires
# 任一条目判不就位；.wants 普通条目不全判（enable 机制）
for r17_base in service timer target slice; do
  mkdir -p "$TSM_STATE/systemd/$r17_base.requires"
  ln -s ../evil.service \
    "$TSM_STATE/systemd/$r17_base.requires/evil.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮H1 类型层 $r17_base.requires条目判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r17_base.requires"
done
for r17_base in service target slice; do
  mkdir -p "$TSM_STATE/systemd/$r17_base.wants"
  ln -s ../evil.service \
    "$TSM_STATE/systemd/$r17_base.wants/evil.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮H1 类型层 $r17_base.wants普通条目不误报" 0 "$rc"
  rm -rf "$TSM_STATE/systemd/$r17_base.wants"
done
# H1 前缀层依赖目录：multi-.target.requires 等任一条目
# 判不就位；前缀 .wants 普通条目不全判
for r17_base in multi-.target network-.target local-.target \
                local-fs-.target remote-.target time-.target \
                nss-.target system-.slice; do
  mkdir -p "$TSM_STATE/systemd/$r17_base.requires"
  ln -s ../evil.service \
    "$TSM_STATE/systemd/$r17_base.requires/evil.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮H1 前缀层 $r17_base.requires条目判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r17_base.requires"
done
mkdir -p "$TSM_STATE/systemd/multi-.target.wants"
ln -s ../evil.service \
  "$TSM_STATE/systemd/multi-.target.wants/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 前缀层 multi-.target.wants普通条目不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/multi-.target.wants"
# H1 目录信任同步覆盖类型/前缀层：777 空目录判不就位，
# 可信空目录不误报
for r17_dep in service.requires multi-.target.wants \
               target.upholds slice.requires \
               network-.target.requires; do
  mkdir -p "$TSM_STATE/systemd/$r17_dep"
  chmod 777 "$TSM_STATE/systemd/$r17_dep"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮H1 777空依赖目录 $r17_dep判不就位" 1 "$rc"
  chmod 755 "$TSM_STATE/systemd/$r17_dep"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮H1 可信空依赖目录 $r17_dep不误报" 0 "$rc"
  rm -rf "$TSM_STATE/systemd/$r17_dep"
done
# H1 别名层（相关 target）：别名本身不判，.requires
# 条目/.d 危险键判不就位，.wants 普通条目与 .d 普通
# Wants 不误报，依赖目录信任同查
ln -s multi-user.target "$TSM_STATE/systemd/evil-alias.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 相关target别名本身不误报" 0 "$rc"
mkdir -p "$TSM_STATE/systemd/evil-alias.target.requires"
ln -s ../evil.service \
  "$TSM_STATE/systemd/evil-alias.target.requires/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名.requires条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil-alias.target.requires"
mkdir -p "$TSM_STATE/systemd/evil-alias.target.wants"
ln -s ../evil.service \
  "$TSM_STATE/systemd/evil-alias.target.wants/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名.wants普通条目不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/evil-alias.target.wants"
mkdir -p "$TSM_STATE/systemd/evil-alias.target.wants"
chmod 777 "$TSM_STATE/systemd/evil-alias.target.wants"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名777空.wants判不就位" 1 "$rc"
chmod 755 "$TSM_STATE/systemd/evil-alias.target.wants"
rm -rf "$TSM_STATE/systemd/evil-alias.target.wants"
mkdir -p "$TSM_STATE/systemd/evil-alias.target.d"
printf '[Unit]\nRequires=evil.service\n' \
  >"$TSM_STATE/systemd/evil-alias.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名.d Requires判不就位" 1 "$rc"
printf '[Unit]\nWants=evil.service\nAfter=network.target\n' \
  >"$TSM_STATE/systemd/evil-alias.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名.d普通Wants不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/evil-alias.target.d"
rm -f "$TSM_STATE/systemd/evil-alias.target"
# H1 别名前缀层：foo-bar.target -> multi-user.target，
# foo-.target 的 .requires/.d/目录信任同查，.wants 不全判
ln -s multi-user.target "$TSM_STATE/systemd/foo-bar.target"
mkdir -p "$TSM_STATE/systemd/foo-.target.requires"
ln -s ../evil.service \
  "$TSM_STATE/systemd/foo-.target.requires/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名前缀.requires条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/foo-.target.requires"
mkdir -p "$TSM_STATE/systemd/foo-.target.d"
printf '[Unit]\nRequires=evil.service\n' \
  >"$TSM_STATE/systemd/foo-.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名前缀.d Requires判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/foo-.target.d"
mkdir -p "$TSM_STATE/systemd/foo-.target.wants"
ln -s ../evil.service \
  "$TSM_STATE/systemd/foo-.target.wants/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名前缀.wants普通条目不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/foo-.target.wants"
mkdir -p "$TSM_STATE/systemd/foo-.target.upholds"
chmod 777 "$TSM_STATE/systemd/foo-.target.upholds"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 别名前缀777空.upholds判不就位" 1 "$rc"
chmod 755 "$TSM_STATE/systemd/foo-.target.upholds"
rm -rf "$TSM_STATE/systemd/foo-.target.upholds"
rm -f "$TSM_STATE/systemd/foo-bar.target"
# H1 别名指向 default.target：.requires 条目判不就位
ln -s default.target "$TSM_STATE/systemd/my-default.target"
mkdir -p "$TSM_STATE/systemd/my-default.target.requires"
ln -s ../evil.service \
  "$TSM_STATE/systemd/my-default.target.requires/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 default别名.requires条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/my-default.target.requires"
rm -f "$TSM_STATE/systemd/my-default.target"
# H1 别名指向 tsm unit：别名本身计通用触发/残留，
# 精确层 .wants 条目、前缀层 .requires 条目、精确层
# .d 任一 conf 判不就位
ln -s tsm-guard-rollback.service \
  "$TSM_STATE/systemd/evil-foo.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 tsm别名判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十七轮H1 tsm别名计残留" 0 "$rc"
mkdir -p "$TSM_STATE/systemd/evil-foo.service.wants"
ln -s ../bar.service \
  "$TSM_STATE/systemd/evil-foo.service.wants/bar.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 tsm别名.wants条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil-foo.service.wants"
mkdir -p "$TSM_STATE/systemd/evil-.service.requires"
ln -s ../bar.service \
  "$TSM_STATE/systemd/evil-.service.requires/bar.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 tsm别名前缀.requires条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil-.service.requires"
mkdir -p "$TSM_STATE/systemd/evil-foo.service.d"
printf '[Unit]\nDescription=alias policy\n' \
  >"$TSM_STATE/systemd/evil-foo.service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮H1 tsm别名.d任一conf判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil-foo.service.d"
rm -f "$TSM_STATE/systemd/evil-foo.service"
# H1 vendor/generator 豁免收窄：合法形态豁免，悬空/
# 改名/类型层/异形条目不豁免
mkdir -p "$TSM_STATE/r17-exempt"
printf '[Unit]\n' >"$TSM_STATE/r17-exempt/foo.mount"
mkdir -p "$TSM_STATE/r17-exempt/req"
ln -s ../foo.mount "$TSM_STATE/r17-exempt/req/foo.mount"
rc=0
_tsm_guard_requires_entry_exempt /run/systemd/generator \
  local-fs.target "$TSM_STATE/r17-exempt/req/foo.mount" \
  exact || rc=$?
check "第十七轮H1 generator合法mount.requires豁免" 0 "$rc"
ln -s ../foo.mount "$TSM_STATE/r17-exempt/req/evil.service"
rc=0
_tsm_guard_requires_entry_exempt /run/systemd/generator \
  local-fs.target "$TSM_STATE/r17-exempt/req/evil.service" \
  exact || rc=$?
check "第十七轮H1 generator异形service.requires不豁免" 1 "$rc"
# 第十八轮 4 起豁免须解析 basename 与条目一致：
# 合法形态是生成器同目录的同名实例 unit 文件
printf '[Unit]\n' \
  >"$TSM_STATE/r17-exempt/systemd-cryptsetup@foo.service"
ln -s ../systemd-cryptsetup@foo.service \
  "$TSM_STATE/r17-exempt/req/systemd-cryptsetup@foo.service"
rc=0
_tsm_guard_requires_entry_exempt /run/systemd/generator \
  cryptsetup.target \
  "$TSM_STATE/r17-exempt/req/systemd-cryptsetup@foo.service" \
  exact || rc=$?
check "第十七轮H1 generator合法cryptsetup.requires豁免" 0 "$rc"
rc=0
_tsm_guard_requires_entry_exempt /run/systemd/generator \
  local-fs.target "$TSM_STATE/r17-exempt/req/foo.mount" \
  other || rc=$?
check "第十七轮H1 类型/前缀层.requires不豁免" 1 "$rc"
ln -s ../bar.service "$TSM_STATE/r17-exempt/req/bar.service"
rc=0
_tsm_guard_requires_entry_exempt /usr/lib/systemd/system \
  multi-user.target "$TSM_STATE/r17-exempt/req/bar.service" \
  exact || rc=$?
check "第十七轮H1 vendor悬空.requires不豁免" 1 "$rc"
if [[ -f /usr/lib/systemd/system/multi-user.target ]]; then
  ln -s /usr/lib/systemd/system/multi-user.target \
    "$TSM_STATE/r17-exempt/req/multi-user.target"
  rc=0
  _tsm_guard_requires_entry_exempt /usr/lib/systemd/system \
    basic.target "$TSM_STATE/r17-exempt/req/multi-user.target" \
    exact || rc=$?
  check "第十七轮H1 vendor同名unit.requires豁免" 0 "$rc"
  ln -s /usr/lib/systemd/system/multi-user.target \
    "$TSM_STATE/r17-exempt/req/renamed.target"
  rc=0
  _tsm_guard_requires_entry_exempt /usr/lib/systemd/system \
    basic.target "$TSM_STATE/r17-exempt/req/renamed.target" \
    exact || rc=$?
  check "第十七轮H1 vendor改名.requires不豁免" 1 "$rc"
fi
rm -rf "$TSM_STATE/r17-exempt"
# 中危3 开机事务 target 补齐：.target.d Requires 与
# .target.requires 条目判不就位，整文件覆盖判不就位，
# .wants 普通条目不误报
for r17_target in getty machines local-fs-pre network-pre \
                  nss-lookup time-set getty-pre \
                  nss-user-lookup remote-fs-pre \
                  remote-cryptsetup veritysetup; do
  mkdir -p "$TSM_STATE/systemd/$r17_target.target.d"
  printf '[Unit]\nRequires=evil.service\n' \
    >"$TSM_STATE/systemd/$r17_target.target.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮中危3 $r17_target.target.d Requires判不就位" \
    1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r17_target.target.d"
  mkdir -p "$TSM_STATE/systemd/$r17_target.target.requires"
  ln -s ../evil.service \
    "$TSM_STATE/systemd/$r17_target.target.requires/evil.service"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮中危3 $r17_target.target.requires条目判不就位" \
    1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r17_target.target.requires"
done
for r17_target in getty machines time-set local-fs-pre; do
  printf '[Unit]\nDescription=override\n' \
    >"$TSM_STATE/systemd/$r17_target.target"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮中危3 $r17_target.target整文件覆盖判不就位" \
    1 "$rc"
  rm -f "$TSM_STATE/systemd/$r17_target.target"
done
mkdir -p "$TSM_STATE/systemd/getty.target.wants"
ln -s ../evil.service \
  "$TSM_STATE/systemd/getty.target.wants/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮中危3 getty.target.wants普通条目不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/getty.target.wants"
for r17_scope in local-fs-.target.d nss-.target.d \
                 nss-user-.target.d network-.target.d; do
  mkdir -p "$TSM_STATE/systemd/$r17_scope"
  printf '[Unit]\nRequires=evil.service\n' \
    >"$TSM_STATE/systemd/$r17_scope/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮中危3 前缀 $r17_scope Requires判不就位" 1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r17_scope"
done
mkdir -p "$TSM_STATE/systemd/target.d"
printf '[Unit]\nConflicts=getty.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮中危3 target.d Conflicts开机事务target判不就位" \
  1 "$rc"
printf '[Unit]\nConflicts=evil.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮中危3 target.d Conflicts普通target不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/target.d"
# 中危1 空赋值 no-op 补全：Before/After/OnFailure/
# OnSuccess/JoinsNamespaceOf/RequiresMountsFor 先毒化
# 后空值不洗白；空值 alone 不误报
mkdir -p "$TSM_STATE/systemd/service.d"
for r17_spec in 'Before evil.service' 'After evil.service' \
                'OnFailure evil.service' \
                'OnSuccess evil.service' \
                'JoinsNamespaceOf evil.service' \
                'RequiresMountsFor /evil'; do
  read -r r17_key r17_val <<<"$r17_spec"
  printf '[Unit]\n%s=%s\n%s=\n' "$r17_key" "$r17_val" \
    "$r17_key" >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮中危1 $r17_key空值不洗白" 1 "$rc"
done
for r17_key in Before OnFailure JoinsNamespaceOf \
               RequiresMountsFor; do
  printf '[Unit]\n%s=\n' "$r17_key" \
    >"$TSM_STATE/systemd/service.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十七轮中危1 $r17_key空值alone不误报" 0 "$rc"
done
rm -rf "$TSM_STATE/systemd/service.d"
mkdir -p "$TSM_STATE/systemd/multi-user.target.d"
printf '[Unit]\nBefore=tsm-guard-rollback.service\nBefore=\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮中危1 target Before空值不洗白" 1 "$rc"
printf '[Unit]\nAfter=tsm-guard-rollback.service\nAfter=\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮中危1 target After空值不洗白" 1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.d"
# 低危 通用触发 unit 扫描：异名 socket/path/timer 的
# Unit= 指向 tsm 判不就位/残留，指向他人/注释/错段
# 不误报，异名 .d 与类型层 socket.d 同查
printf '[Timer]\nOnBootSec=1\nUnit=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮低危 异名timer Unit指向tsm判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十七轮低危 异名timer计残留" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十七轮低危 异名timer uninstall不假成功" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.timer"
tsm_guard_install_boot_units
printf '[Socket]\nListenStream=1234\nUnit=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮低危 异名socket Unit指向tsm判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.socket"
printf '[Path]\nPathChanged=/tmp/x\nUnit=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.path"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮低危 异名path Unit指向tsm判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.path"
printf '[Timer]\nOnBootSec=1\nUnit=other.service\n#Unit=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮低危 异名timer指向他人不误报" 0 "$rc"
printf '[Unit]\nUnit=tsm-guard-rollback.service\n[Timer]\nOnBootSec=1\nUnit=other.service\n' \
  >"$TSM_STATE/systemd/evil.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮低危 错段Unit字样不误报" 0 "$rc"
printf '[Timer]\nOnBootSec=1\nUnit=\\\n  tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮低危 续行Unit指向tsm判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.timer"
printf '[Socket]\nListenStream=1234\nUnit=other.service\n' \
  >"$TSM_STATE/systemd/evil.socket"
mkdir -p "$TSM_STATE/systemd/evil.socket.d"
printf '[Socket]\nUnit=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.socket.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮低危 异名socket.d Unit指向tsm判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil.socket.d"
rm -f "$TSM_STATE/systemd/evil.socket"
mkdir -p "$TSM_STATE/systemd/socket.d"
printf '[Socket]\nUnit=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/socket.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十七轮低危 socket.d Unit指向tsm判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/socket.d"
# 中危2 状态字段与阈值 helper：pending 保留
# lock_uptime_ticks，非 pending 清零；阈值约为当前
# uptime ticks + 1s
r17_future=$(( $(date +%s) + 600 ))
_tsm_guard_write_state_real iptables "$r17_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" 123456789
check "第十七轮中危2 pending保留lock_uptime_ticks" \
  "123456789" "$(tsm_guard_read lock_uptime_ticks)"
_tsm_guard_write_state_real iptables 0 0 confirmed "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" 123456789
check "第十七轮中危2 confirmed清零lock_uptime_ticks" \
  "0" "$(tsm_guard_read lock_uptime_ticks)"
r17_raw=$(_tsm_guard_uptime_ticks_raw)
r17_ticks=$(_tsm_guard_lock_uptime_ticks_now)
r17_clk=$(_tsm_guard_clk_tck)
check "第十七轮中危2 uptime阈值约为raw+1s" 1 \
  "$([[ $r17_ticks -gt $r17_raw && \
       $((r17_ticks - r17_raw)) -le $((r17_clk * 2)) ]] && \
     echo 1 || echo 0)"
# 中危2 旧 pending 墙钟前跳：只有 lock_boot_epoch 的
# pending，旧会话 epoch 时刻被前跳抬高也不能冒充同
# 元组新连接；新元组降级仍可确认
_tsm_guard_write_state_real iptables "$r17_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))"
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
out17=$(
  _tsm_confirm_process_start_epoch() {
    printf '%s' $(( $(date +%s) + 3600 ))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm 2>&1
) || rc=$?
check "第十七轮中危2 墙钟前跳旧pending同元组拒绝" 1 "$rc"
check_contains "第十七轮中危2 前跳拒绝明说新连接" \
  "新连接" "$out17"
check "第十七轮中危2 前跳拒绝后仍pending" \
  "pending" "$(tsm_guard_read status)"
printf '100.101.102.103 50001 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_confirm_process_start_epoch() {
    printf '%s' $(( $(date +%s) + 3600 ))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十七轮中危2 旧pending新元组降级确认成功" 0 "$rc"
check "第十七轮中危2 降级确认后confirmed" \
  "confirmed" "$(tsm_guard_read status)"
# 中危2 lock_boot_epoch 不合理（与 lock_epoch 相差
# 过大）清零降级：同元组旧会话拒绝
_tsm_guard_write_state_real iptables "$r17_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) + 100000 ))"
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_confirm_process_start_epoch() {
    printf '%s' $(( $(date +%s) + 3600 ))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十七轮中危2 boot_epoch不合理降级同元组拒绝" 1 "$rc"
# 中危2 uptime 域直接比较：墙钟前跳抬高 epoch 时刻
# 也不能让 starttime 未达阈值的旧进程冒充；starttime
# 达阈值的同元组新进程接受
r17_ticks=$(_tsm_guard_lock_uptime_ticks_now)
_tsm_guard_write_state_real iptables "$r17_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" \
  "$r17_ticks"
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_confirm_process_start_epoch() {
    printf '%s' $(( $(date +%s) + 3600 ))
  }
  _tsm_confirm_process_starttime_ticks() {
    printf '%s' $((r17_ticks - 100))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十七轮中危2 前跳旧进程starttime未达阈值拒绝" 1 "$rc"
rc=0
(
  _tsm_confirm_process_starttime_ticks() {
    printf '%s' $((r17_ticks + 100))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十七轮中危2 同元组新进程starttime达阈值确认" 0 "$rc"
# 中危2 lock_uptime_ticks 不合理降级：过旧阈值（相对
# 当前 uptime 超出确认窗口）清零后同元组拒绝；过新
# 阈值清零后新元组仍可确认
r17_ticks=$(_tsm_guard_lock_uptime_ticks_now)
_tsm_guard_write_state_real iptables "$r17_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" \
  "$r17_ticks"
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_guard_uptime_ticks_raw() {
    printf '%s' $((r17_ticks + 100000 * r17_clk))
  }
  _tsm_confirm_process_start_epoch() {
    printf '%s' $(( $(date +%s) + 5 ))
  }
  _tsm_confirm_process_starttime_ticks() {
    printf '%s' $((r17_ticks + 100))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十七轮中危2 ticks过旧降级同元组拒绝" 1 "$rc"
_tsm_guard_write_state_real iptables "$r17_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" \
  "$((r17_ticks + 1000000))"
printf '100.101.102.103 50001 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_confirm_process_start_epoch() {
    printf '%s' $(( $(date +%s) + 5 ))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十七轮中危2 ticks过新降级新元组确认" 0 "$rc"
# 中危2 starttime 读不到退回元组不在基线
r17_ticks=$(_tsm_guard_lock_uptime_ticks_now)
_tsm_guard_write_state_real iptables "$r17_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" \
  "$r17_ticks"
: >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_confirm_process_starttime_ticks() { return 1; }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十七轮中危2 starttime读不到元组不在基线确认" 0 "$rc"
# 中危2 lock 实流程写入 uptime 阈值并经新进程确认
tsm_guard_write_state iptables 0 0 unlocked ""
out17=$(tsm_lock --yes-i-have-rescue-console 2>&1)
check_contains "第十七轮中危2 lock输出等待确认" \
  "等待确认" "$out17"
r17_ticks=$(tsm_guard_read lock_uptime_ticks)
rc=0; _tsm_guard_ticks_valid "$r17_ticks" || rc=$?
check "第十七轮中危2 lock写入有效lock_uptime_ticks" 0 "$rc"
check "第十七轮中危2 lock_uptime_ticks非零" 1 \
  "$([[ $r17_ticks != 0 ]] && echo 1 || echo 0)"
rc=0
(
  _tsm_confirm_process_starttime_ticks() {
    local t
    t=$(tsm_guard_read lock_uptime_ticks)
    printf '%s' $((t + 100))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十七轮中危2 lock后新进程confirm成功" 0 "$rc"
check "第十七轮中危2 lock确认后confirmed" \
  "confirmed" "$(tsm_guard_read status)"
tsm_guard_write_state iptables 0 0 unlocked ""

# --- 第十八轮 guard：解析路径口径、通用触发三漏检、
# .upholds 冲突条目、豁免收窄、ticks/epoch 交叉校验 ---
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮 完好 unit 就位" 0 "$rc"
mkdir -p "$TSM_STATE/r18-outside"
# 1 default.target 解析路径口径：指向搜索路径外同名
# 伪造文件（内容藏 Requires=missing）判不就位，
# 相对路径逃出搜索目录同理；合法相对/生产绝对/
# 搜索目录内链形态不误报
printf '[Unit]\nRequires=missing.service\n' \
  >"$TSM_STATE/r18-outside/multi-user.target"
ln -s "$TSM_STATE/r18-outside/multi-user.target" \
  "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮1 default指向搜索路径外同名文件判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
ln -s ../r18-outside/multi-user.target \
  "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮1 default相对路径逃出搜索目录判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
ln -s runlevel3.target "$TSM_STATE/systemd/default.target"
ln -s "$TSM_STATE/r18-outside/multi-user.target" \
  "$TSM_STATE/systemd/runlevel3.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮1 default经链指向搜索路径外判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/default.target" \
  "$TSM_STATE/systemd/runlevel3.target"
ln -s multi-user.target "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮1 default指向搜索目录内multi-user不误报" \
  0 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
ln -s /usr/lib/systemd/system/graphical.target \
  "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮1 default指向vendor graphical不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/default.target"
ln -s multi-user.target "$TSM_STATE/systemd/runlevel3.target"
ln -s runlevel3.target "$TSM_STATE/systemd/default.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮1 default经搜索目录内链指向multi-user不误报" \
  0 "$rc"
rm -f "$TSM_STATE/systemd/default.target" \
  "$TSM_STATE/systemd/runlevel3.target"
# 1 别名分类解析路径口径：指向搜索路径外同名文件
# 不按相关 target 别名判定（其 .requires 不连带判），
# 搜索目录内别名链仍按别名判定
ln -s "$TSM_STATE/r18-outside/multi-user.target" \
  "$TSM_STATE/systemd/outside-alias.target"
mkdir -p "$TSM_STATE/systemd/outside-alias.target.requires"
ln -s ../evil.service \
  "$TSM_STATE/systemd/outside-alias.target.requires/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮1 别名指向搜索路径外不按相关target别名判定" \
  0 "$rc"
rm -rf "$TSM_STATE/systemd/outside-alias.target.requires"
rm -f "$TSM_STATE/systemd/outside-alias.target"
ln -s multi-user.target "$TSM_STATE/systemd/bar-alias.target"
ln -s bar-alias.target "$TSM_STATE/systemd/foo-alias.target"
mkdir -p "$TSM_STATE/systemd/foo-alias.target.requires"
ln -s ../evil.service \
  "$TSM_STATE/systemd/foo-alias.target.requires/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮1 搜索目录内别名链.requires条目判不就位" \
  1 "$rc"
rm -rf "$TSM_STATE/systemd/foo-alias.target.requires"
rm -f "$TSM_STATE/systemd/foo-alias.target" \
  "$TSM_STATE/systemd/bar-alias.target"
# 2a 别名链跟随到尾：foo.service -> 搜索路径外
# bar.service -> tsm unit，判不就位/计残留/
# uninstall 不假成功；链到普通 unit 不误报
ln -s "$TSM_STATE/systemd/tsm-guard-rollback.service" \
  "$TSM_STATE/r18-outside/bar.service"
ln -s "$TSM_STATE/r18-outside/bar.service" \
  "$TSM_STATE/systemd/foo.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2a 别名链指向tsm判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十八轮2a 别名链计残留" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十八轮2a 别名链uninstall不假成功" 1 "$rc"
rm -f "$TSM_STATE/systemd/foo.service"
tsm_guard_install_boot_units
printf '[Unit]\nDescription=other\n' \
  >"$TSM_STATE/r18-outside/other.service"
ln -s "$TSM_STATE/r18-outside/other.service" \
  "$TSM_STATE/systemd/foo.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2a 别名链指向普通unit不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/foo.service"
# 2a 异名依赖链接经中间链接指向 tsm 同样计残留
mkdir -p "$TSM_STATE/systemd/evil.target.wants"
ln -s "$TSM_STATE/r18-outside/bar.service" \
  "$TSM_STATE/systemd/evil.target.wants/foo.service"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十八轮2a 依赖链接链指向tsm计残留" 0 "$rc"
rm -rf "$TSM_STATE/systemd/evil.target.wants"
# 2b socket Service= 触发键：本体/drop-in/类型层
# 同查，指向他人/错段不误报
printf '[Socket]\nListenStream=1234\nService=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2b socket本体Service指向tsm判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十八轮2b socket本体Service计残留" 0 "$rc"
printf '[Socket]\nListenStream=1234\nService=other.service\n' \
  >"$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2b socket Service指向他人不误报" 0 "$rc"
mkdir -p "$TSM_STATE/systemd/evil.socket.d"
printf '[Socket]\nService=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.socket.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2b socket.d Service指向tsm判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil.socket.d"
mkdir -p "$TSM_STATE/systemd/socket.d"
printf '[Socket]\nService=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/socket.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2b 类型层socket.d Service指向tsm判不就位" \
  1 "$rc"
rm -rf "$TSM_STATE/systemd/socket.d"
printf '[Unit]\nService=tsm-guard-rollback.service\n[Socket]\nListenStream=1234\nService=other.service\n' \
  >"$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2b 错段Service字样不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/evil.socket"
# 2c = 两侧空白变体：Unit =/Service<TAB>= 等认，
# 指向他人不误报
printf '[Timer]\nOnBootSec=1\nUnit = tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2c timer Unit空白变体指向tsm判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十八轮2c timer Unit空白变体计残留" 0 "$rc"
printf '[Timer]\nOnBootSec=1\nUnit = other.service\n' \
  >"$TSM_STATE/systemd/evil.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2c timer Unit空白变体指向他人不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/evil.timer"
printf '[Path]\nPathChanged=/tmp/x\nUnit\t=\ttsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.path"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2c path Unit tab空白变体判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.path"
printf '[Socket]\nListenStream=1234\nService = tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮2c socket Service空白变体判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.socket"
# 3 .upholds 冲突 target 条目：类型层/精确层/改名
# 链接链到冲突 target 判不就位，普通条目不误报
mkdir -p "$TSM_STATE/systemd/service.upholds"
ln -s ../emergency.target \
  "$TSM_STATE/systemd/service.upholds/emergency.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮3 service.upholds冲突target条目判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/service.upholds/emergency.target"
ln -s ../shutdown.target \
  "$TSM_STATE/systemd/service.upholds/foo.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮3 service.upholds改名链到shutdown判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/service.upholds/foo.target"
ln -s ../foo.service \
  "$TSM_STATE/systemd/service.upholds/foo.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮3 service.upholds普通条目不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/service.upholds/foo.service"
ln -s ../multi-user.target \
  "$TSM_STATE/systemd/service.upholds/multi-user.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮3 service.upholds multi-user条目不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.upholds"
mkdir -p "$TSM_STATE/systemd/multi-user.target.upholds"
ln -s ../shutdown.target \
  "$TSM_STATE/systemd/multi-user.target.upholds/shutdown.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十八轮3 精确层.upholds shutdown条目判不就位" \
  1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.upholds"
# 4 vendor/generator .requires 豁免收窄：同名外部
# 文件/冲突 target 条目不豁免，合法同名形态豁免
mkdir -p "$TSM_STATE/r18-exempt/req" "$TSM_STATE/r18-exempt/opt"
printf '[Unit]\n' >"$TSM_STATE/r18-exempt/opt/foo.mount"
ln -s ../opt/foo.mount "$TSM_STATE/r18-exempt/req/foo.mount"
rc=0
_tsm_guard_requires_entry_exempt /run/systemd/generator \
  local-fs.target "$TSM_STATE/r18-exempt/req/foo.mount" \
  exact || rc=$?
check "第十八轮4 generator同名外部文件不豁免" 1 "$rc"
rm -f "$TSM_STATE/r18-exempt/req/foo.mount"
printf '[Unit]\n' >"$TSM_STATE/r18-exempt/foo.mount"
ln -s ../foo.mount "$TSM_STATE/r18-exempt/req/foo.mount"
rc=0
_tsm_guard_requires_entry_exempt /run/systemd/generator \
  local-fs.target "$TSM_STATE/r18-exempt/req/foo.mount" \
  exact || rc=$?
check "第十八轮4 generator同目录同名mount豁免" 0 "$rc"
printf '[Unit]\n' >"$TSM_STATE/r18-exempt/opt/shutdown.target"
ln -s ../opt/shutdown.target \
  "$TSM_STATE/r18-exempt/req/shutdown.target"
rc=0
_tsm_guard_requires_entry_exempt /usr/lib/systemd/system \
  multi-user.target \
  "$TSM_STATE/r18-exempt/req/shutdown.target" exact || rc=$?
check "第十八轮4 vendor冲突target条目不豁免" 1 "$rc"
rm -f "$TSM_STATE/r18-exempt/req/shutdown.target"
printf '[Unit]\n' >"$TSM_STATE/r18-exempt/emergency.target"
ln -s ../emergency.target \
  "$TSM_STATE/r18-exempt/req/emergency.target"
rc=0
_tsm_guard_requires_entry_exempt /usr/lib/systemd/system \
  multi-user.target \
  "$TSM_STATE/r18-exempt/req/emergency.target" exact || rc=$?
check "第十八轮4 vendor同名emergency条目不豁免" 1 "$rc"
rm -f "$TSM_STATE/r18-exempt/req/emergency.target"
printf '[Unit]\n' \
  >"$TSM_STATE/r18-exempt/opt/systemd-fsck@foo.service"
ln -s ../opt/systemd-fsck@foo.service \
  "$TSM_STATE/r18-exempt/req/systemd-fsck@foo.service"
rc=0
_tsm_guard_requires_entry_exempt /run/systemd/generator \
  local-fs.target \
  "$TSM_STATE/r18-exempt/req/systemd-fsck@foo.service" \
  exact || rc=$?
check "第十八轮4 generator同名外部fsck不豁免" 1 "$rc"
rm -rf "$TSM_STATE/r18-exempt" "$TSM_STATE/r18-outside"
# 5 ticks/epoch 年龄交叉校验：窗口内伪造小 ticks
# （阈值压到旧 sshd starttime 之前）而 lock_epoch
# 为近期，年龄不一致拒绝 confirm（同元组与新元组
# 都不降级放行）；年龄一致/容差内正常确认
r18_future=$(( $(date +%s) + 600 ))
# 第二十九轮：legacy 夹具快照去代次（同 wrapper 口径）
sed -i '/^# generation=/d' "$TSM_FW_SNAPSHOT" 2>/dev/null || true
r18_clk=$(_tsm_guard_clk_tck)
r18_raw=$(_tsm_guard_uptime_ticks_raw)
# 伪造偏移须超过 60s 容差且不为负：uptime 不足 2 小时
# 时按 uptime 一半偏移（第十九轮整合：VM 重启后低
# uptime 下固定 3600s 偏移使 forged 为负、前提失效）
r18_age_sec=$((r18_raw / r18_clk))
if ((r18_age_sec > 7200)); then
  r18_forged=$((r18_raw - 3600 * r18_clk))
else
  r18_forged=$((r18_raw - r18_age_sec / 2 * r18_clk))
fi
_tsm_guard_write_state_real iptables "$r18_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" \
  "$r18_forged"
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
out18=$(
  _tsm_confirm_process_starttime_ticks() {
    printf '%s' $((r18_forged + 100))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm 2>&1
) || rc=$?
check "第十八轮5 伪造小ticks旧会话confirm拒绝" 1 "$rc"
check_contains "第十八轮5 拒绝明说证明不一致" \
  "不一致" "$out18"
check "第十八轮5 拒绝后仍pending" \
  "pending" "$(tsm_guard_read status)"
printf '100.101.102.103 50001 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_confirm_process_starttime_ticks() {
    printf '%s' $((r18_forged + 100))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十八轮5 伪造小ticks新元组同样拒绝" 1 "$rc"
r18_raw=$(_tsm_guard_uptime_ticks_raw)
r18_ticks=$((r18_raw - 9 * r18_clk))
_tsm_guard_write_state_real iptables "$r18_future" 0 pending "" \
  "$(( $(date +%s) - 10 ))" "$(( $(date +%s) - 10 ))" \
  "$r18_ticks"
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_confirm_process_starttime_ticks() {
    printf '%s' $((r18_ticks + 100))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十八轮5 年龄一致同元组新进程confirm成功" 0 "$rc"
check "第十八轮5 年龄一致确认后confirmed" \
  "confirmed" "$(tsm_guard_read status)"
r18_raw=$(_tsm_guard_uptime_ticks_raw)
r18_ticks=$((r18_raw - 9 * r18_clk))
_tsm_guard_write_state_real iptables "$r18_future" 0 pending "" \
  "$(( $(date +%s) - 40 ))" "$(( $(date +%s) - 40 ))" \
  "$r18_ticks"
printf '100.101.102.103 50001 100.101.102.104 22 sshd\n' \
  >"$TSM_GUARD_STATE.baseline"
rc=0
(
  _tsm_confirm_process_starttime_ticks() {
    printf '%s' $((r18_ticks + 100))
  }
  SSH_CONNECTION="100.101.102.103 50000 100.101.102.104 22" \
    tsm_confirm >/dev/null 2>&1
) || rc=$?
check "第十八轮5 容差内年龄差confirm成功" 0 "$rc"
tsm_guard_write_state iptables 0 0 unlocked ""

# --- 第十九轮 guard：类型层补全、.wants 冲突条目与
# 电源类 denylist、依赖条目 entry-name、硬链接/拷贝
# 别名、通用触发解析器 BOM/NUL ---
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮 完好 unit 就位" 0 "$rc"
# 1 类型层依赖目录：socket/path/mount/automount/
# swap/device/scope 的 .requires 任一条目判不就位
# （mount.requires/emergency.target 把 emergency
# 拉进 local-fs 事务），.wants/.upholds 冲突条目
# 与目录信任同查
for r19_base in socket path mount automount swap \
                device scope; do
  mkdir -p "$TSM_STATE/systemd/$r19_base.requires"
  ln -s ../emergency.target \
    "$TSM_STATE/systemd/$r19_base.requires/emergency.target"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十九轮1 类型层 $r19_base.requires条目判不就位" \
    1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r19_base.requires"
  mkdir -p "$TSM_STATE/systemd/$r19_base.wants"
  ln -s ../emergency.target \
    "$TSM_STATE/systemd/$r19_base.wants/emergency.target"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十九轮1 类型层 $r19_base.wants冲突条目判不就位" \
    1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r19_base.wants"
done
mkdir -p "$TSM_STATE/systemd/mount.upholds"
ln -s ../shutdown.target \
  "$TSM_STATE/systemd/mount.upholds/shutdown.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 mount.upholds冲突条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/mount.upholds"
mkdir -p "$TSM_STATE/systemd/socket.wants"
chmod 777 "$TSM_STATE/systemd/socket.wants"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 777空socket.wants判不就位" 1 "$rc"
chmod 755 "$TSM_STATE/systemd/socket.wants"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 可信空socket.wants不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/socket.wants"
mkdir -p "$TSM_STATE/systemd/mount.wants"
ln -s ../evil.service \
  "$TSM_STATE/systemd/mount.wants/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 mount.wants普通条目不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/mount.wants"
# 1 类型层 .d drop-in 作用域：[Unit] Requires=
# 对该类型全部 unit 生效，逐类型判不就位；
# 安全全局策略不误报
for r19_scope in socket path mount automount swap \
                 device scope; do
  mkdir -p "$TSM_STATE/systemd/$r19_scope.d"
  printf '[Unit]\nRequires=emergency.target\n' \
    >"$TSM_STATE/systemd/$r19_scope.d/global.conf"
  rc=0; tsm_guard_boot_units_ok || rc=$?
  check "第十九轮1 类型层 $r19_scope.d Requires判不就位" \
    1 "$rc"
  rm -rf "$TSM_STATE/systemd/$r19_scope.d"
done
mkdir -p "$TSM_STATE/systemd/mount.d"
printf '[Unit]\nWants=systemd-poweroff.service\n' \
  >"$TSM_STATE/systemd/mount.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 mount.d Wants电源service判不就位" 1 "$rc"
printf '[Mount]\nOptions=ro\n' \
  >"$TSM_STATE/systemd/mount.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 mount.d Mount段键判不就位" 1 "$rc"
printf '[Unit]\nDescription=mount policy\n' \
  >"$TSM_STATE/systemd/mount.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 mount.d Description不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/mount.d"
mkdir -p "$TSM_STATE/systemd/scope.d"
printf '[Scope]\nCPUWeight=100\n' \
  >"$TSM_STATE/systemd/scope.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 scope.d资源键安全值不误报" 0 "$rc"
printf '[Scope]\nCPUWeight=1\n' \
  >"$TSM_STATE/systemd/scope.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 scope.d资源键危险值判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/scope.d"
mkdir -p "$TSM_STATE/systemd/socket.d"
printf '[Socket]\nListenStream=\n' \
  >"$TSM_STATE/systemd/socket.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮1 socket.d ListenStream空清空判不就位" \
  1 "$rc"
rm -rf "$TSM_STATE/systemd/socket.d"
# 2 .wants 冲突条目 + denylist 电源/emergency/
# rescue 类 service：精确层/类型层 .wants 与
# .upholds 拉起判不就位，普通条目不误报，
# vendor 豁免同样不放行，target.d Wants= 冲突
# unit 与 .wants 同口径
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants"
ln -s ../emergency.target \
  "$TSM_STATE/systemd/multi-user.target.wants/emergency.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 精确层.wants emergency条目判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/multi-user.target.wants/emergency.target"
ln -s ../systemd-poweroff.service \
  "$TSM_STATE/systemd/multi-user.target.wants/systemd-poweroff.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 精确层.wants电源service条目判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/multi-user.target.wants/systemd-poweroff.service"
ln -s ../emergency.service \
  "$TSM_STATE/systemd/multi-user.target.wants/emergency.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 精确层.wants emergency.service判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/multi-user.target.wants/emergency.service"
ln -s ../evil.service \
  "$TSM_STATE/systemd/multi-user.target.wants/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 精确层.wants普通条目不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.wants"
mkdir -p "$TSM_STATE/systemd/service.wants"
ln -s ../systemd-reboot.service \
  "$TSM_STATE/systemd/service.wants/systemd-reboot.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 类型层.wants电源service条目判不就位" \
  1 "$rc"
rm -rf "$TSM_STATE/systemd/service.wants"
mkdir -p "$TSM_STATE/systemd/service.upholds"
ln -s ../rescue.service \
  "$TSM_STATE/systemd/service.upholds/rescue.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 .upholds rescue.service条目判不就位" \
  1 "$rc"
rm -f "$TSM_STATE/systemd/service.upholds/rescue.service"
ln -s ../systemd-hibernate.service \
  "$TSM_STATE/systemd/service.upholds/foo.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 .upholds改名链到电源service判不就位" \
  1 "$rc"
rm -rf "$TSM_STATE/systemd/service.upholds"
mkdir -p "$TSM_STATE/r19-exempt/req"
printf '[Unit]\n' \
  >"$TSM_STATE/r19-exempt/systemd-poweroff.service"
ln -s ../systemd-poweroff.service \
  "$TSM_STATE/r19-exempt/req/systemd-poweroff.service"
rc=0
_tsm_guard_requires_entry_exempt /usr/lib/systemd/system \
  multi-user.target \
  "$TSM_STATE/r19-exempt/req/systemd-poweroff.service" \
  exact || rc=$?
check "第十九轮2 vendor同名电源service条目不豁免" 1 "$rc"
printf '[Unit]\n' >"$TSM_STATE/r19-exempt/emergency.service"
ln -s ../emergency.service \
  "$TSM_STATE/r19-exempt/req/emergency.service"
rc=0
_tsm_guard_requires_entry_exempt /usr/lib/systemd/system \
  multi-user.target \
  "$TSM_STATE/r19-exempt/req/emergency.service" \
  exact || rc=$?
check "第十九轮2 vendor同名emergency.service不豁免" \
  1 "$rc"
rm -rf "$TSM_STATE/r19-exempt"
mkdir -p "$TSM_STATE/systemd/target.d"
printf '[Unit]\nWants=emergency.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 target.d Wants冲突target判不就位" 1 "$rc"
printf '[Unit]\nWants=systemd-reboot.service\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 target.d Wants电源service判不就位" \
  1 "$rc"
printf '[Unit]\nWants=evil.service\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮2 target.d Wants普通unit不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/target.d"
# 3 依赖条目 entry-name：条目名是本项目名而链指向
# 他人/悬空/成环，判不就位/计残留/uninstall 不
# 假成功；冲突条目名同理
mkdir -p "$TSM_STATE/systemd/evil.target.wants"
ln -s ../foo.service \
  "$TSM_STATE/systemd/evil.target.wants/tsm-guard-rollback.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮3 条目名tsm链指向他人判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮3 条目名tsm链指向他人计残留" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十九轮3 条目名tsm uninstall不假成功" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil.target.wants"
tsm_guard_install_boot_units
mkdir -p "$TSM_STATE/systemd/evil.target.wants"
ln -s ../missing.timer \
  "$TSM_STATE/systemd/evil.target.wants/tsm-guard-rollback.timer"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮3 条目名tsm悬空链计残留" 0 "$rc"
rm -f "$TSM_STATE/systemd/evil.target.wants/tsm-guard-rollback.timer"
ln -s tsm-guard-rollback.service \
  "$TSM_STATE/systemd/evil.target.wants/tsm-guard-rollback.service"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮3 条目名tsm成环链计残留" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十九轮3 条目名tsm成环uninstall不假成功" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil.target.wants"
tsm_guard_install_boot_units
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants"
ln -s ../foo.target \
  "$TSM_STATE/systemd/multi-user.target.wants/emergency.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮3 冲突条目名链指向他人判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/multi-user.target.wants/emergency.target"
ln -s ../missing.service \
  "$TSM_STATE/systemd/multi-user.target.wants/systemd-halt.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮3 电源条目名悬空链判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.wants"
# 4 硬链接/拷贝/模板拷贝别名：异名 unit 与规范
# service 同 inode/逐字节相同/ExecStart 跑
# bootcheck，判不就位/计残留/uninstall 不假成功；
# 普通异名 service 不误报
ln "$TSM_STATE/systemd/tsm-guard-rollback.service" \
  "$TSM_STATE/systemd/foo.service"
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants"
ln -s ../foo.service \
  "$TSM_STATE/systemd/multi-user.target.wants/foo.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮4 硬链接别名判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮4 硬链接别名计残留" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十九轮4 硬链接别名uninstall不假成功" 1 "$rc"
rm -f "$TSM_STATE/systemd/foo.service"
rm -rf "$TSM_STATE/systemd/multi-user.target.wants"
tsm_guard_install_boot_units
cp "$TSM_STATE/systemd/tsm-guard-rollback.service" \
  "$TSM_STATE/systemd/bar.service"
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants"
ln -s ../bar.service \
  "$TSM_STATE/systemd/multi-user.target.wants/bar.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮4 拷贝别名判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮4 拷贝别名计残留" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十九轮4 拷贝别名uninstall不假成功" 1 "$rc"
rm -f "$TSM_STATE/systemd/bar.service"
rm -rf "$TSM_STATE/systemd/multi-user.target.wants"
tsm_guard_install_boot_units
sed 's/guard boot check/guard boot check copy/' \
  "$TSM_STATE/systemd/tsm-guard-rollback.service" \
  >"$TSM_STATE/systemd/foo@.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮4 模板拷贝别名判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮4 模板拷贝别名计残留" 0 "$rc"
rm -f "$TSM_STATE/systemd/foo@.service"
printf '[Unit]\nDescription=clone\n[Service]\nExecStart=/bin/bash %s/tvm-manager.sh _guard-bootcheck\n[Install]\nWantedBy=multi-user.target\n' \
  "$TSM_SCRIPTS_DIR" >"$TSM_STATE/systemd/clone.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮4 ExecStart克隆别名判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/clone.service"
ln "$TSM_STATE/systemd/tsm-guard-rollback.timer" \
  "$TSM_STATE/systemd/foo.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮4 timer硬链接别名判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮4 timer硬链接别名计残留" 0 "$rc"
rm -f "$TSM_STATE/systemd/foo.timer"
printf '[Unit]\nDescription=tvm-manager.sh _guard-bootcheck mention\n[Service]\nExecStart=/bin/true\n' \
  >"$TSM_STATE/systemd/plain.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮4 普通service提及字样不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/plain.service"
cp "$TSM_STATE/systemd/tsm-guard-rollback.service" \
  "$TSM_STATE/systemd/baz.service"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第十九轮4 规范删后拷贝残留uninstall不假成功" \
  1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮4 规范删后拷贝仍计残留" 0 "$rc"
rm -f "$TSM_STATE/systemd/baz.service"
tsm_guard_install_boot_units
# 5 通用触发解析器 BOM/NUL：BOM 段头/键剥除后
# 正常判定，含 NUL fail-closed 判触发，BOM 普通
# 指向不误报
printf '\xef\xbb\xbf[Socket]\nListenStream=1234\nUnit=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮5 BOM段头socket判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮5 BOM段头socket计残留" 0 "$rc"
printf '\xef\xbb\xbf[Socket]\nListenStream=1234\nUnit=other.service\n' \
  >"$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮5 BOM普通指向不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/evil.socket"
printf '[Timer]\nOnBootSec=1\n\xef\xbb\xbfUnit=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮5 BOM键timer判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.timer"
mkdir -p "$TSM_STATE/systemd/evil.socket.d"
printf '\xef\xbb\xbf[Socket]\nService=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.socket.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮5 BOM drop-in判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil.socket.d"
printf '[Timer]\nOnBootSec=1\nUnit=tsm-guard-rollback.service\0junk\n' \
  >"$TSM_STATE/systemd/evil.timer"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮5 NUL timer判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第十九轮5 NUL timer计残留" 0 "$rc"
rm -f "$TSM_STATE/systemd/evil.timer"
printf '[Socket]\nListenStream=1234\0junk\n' \
  >"$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮5 NUL无关行fail-closed判不就位" 1 "$rc"
rc=0
_tsm_guard_unit_file_refs_tsm \
  "$TSM_STATE/systemd/evil.socket" socket || rc=$?
check "第十九轮5 NUL解析器直接判触发" 0 "$rc"
rm -f "$TSM_STATE/systemd/evil.socket"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第十九轮 清理后完好 unit 就位" 0 "$rc"

# --- 第二十轮 guard：drop-in NUL、target/slice 通用
# 触发、Exec 单 token、冲突 denylist 补全、
# -.mount/init.scope 精确层、扫描缓存作用域 ---
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮 完好 unit 就位" 0 "$rc"
# 中危 1 drop-in 解析器 NUL fail-closed 三例：
# bash 拼 token 判安全、systemd NUL 截断读危险值
mkdir -p "$TSM_STATE/systemd/multi-user.target.d"
printf '[Unit]\nWants=emergency.target\0x\n' \
  >"$TSM_STATE/systemd/multi-user.target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮1 target drop-in Wants NUL判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.d"
mkdir -p "$TSM_STATE/systemd/system.slice.d"
printf '[Slice]\nMemoryMax=26843545\0%s\n' 6 \
  >"$TSM_STATE/systemd/system.slice.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮1 slice MemoryMax NUL判不就位" 1 "$rc"
printf '[Slice]\nMemoryMax=268435456\n' \
  >"$TSM_STATE/systemd/system.slice.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮1 slice MemoryMax安全值不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/system.slice.d"
mkdir -p "$TSM_STATE/systemd/system.conf.d"
printf '[Manager]\nCapabilityBoundingSet=CAP_NET_ADMI\0N\n' \
  >"$TSM_STATE/systemd/system.conf.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮1 manager CapabilityBoundingSet NUL判不就位" \
  1 "$rc"
rm -rf "$TSM_STATE/systemd/system.conf.d"
# 中危 2 target/slice 本体与异名 drop-in 通用触发：
# 本体 Wants 本项目 + enable 链接判不就位/计残留/
# uninstall 不假成功，普通 target/slice 不误报
printf '[Unit]\nWants=tsm-guard-rollback.service\n[Install]\nWantedBy=multi-user.target\n' \
  >"$TSM_STATE/systemd/evil.target"
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants"
ln -s ../evil.target \
  "$TSM_STATE/systemd/multi-user.target.wants/evil.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮2 evil.target本体判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第二十轮2 evil.target本体计残留" 0 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第二十轮2 evil.target uninstall不假成功" 1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.wants"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第二十轮2 evil.target无enable链接仍计残留" 0 "$rc"
rm -f "$TSM_STATE/systemd/evil.target"
tsm_guard_install_boot_units
printf '[Unit]\nWants=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.slice"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮2 evil.slice本体判不就位" 1 "$rc"
rc=0; tsm_guard_uninstall_boot_units >/dev/null 2>&1 || rc=$?
check "第二十轮2 evil.slice uninstall不假成功" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.slice"
tsm_guard_install_boot_units
mkdir -p "$TSM_STATE/systemd/evil.target.d"
printf '[Unit]\nWants=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.target.d/override.conf"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第二十轮2 evil.target.d drop-in计残留" 0 "$rc"
rm -rf "$TSM_STATE/systemd/evil.target.d"
mkdir -p "$TSM_STATE/systemd/evil.slice.d"
printf '[Unit]\nWants=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/evil.slice.d/override.conf"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第二十轮2 evil.slice.d drop-in计残留" 0 "$rc"
rm -rf "$TSM_STATE/systemd/evil.slice.d"
mkdir -p "$TSM_STATE/systemd/slice.d"
printf '[Unit]\nWants=tsm-guard-rollback.service\n' \
  >"$TSM_STATE/systemd/slice.d/global.conf"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第二十轮2 slice.d类型层Wants本项目计残留" 0 "$rc"
rm -rf "$TSM_STATE/systemd/slice.d"
printf '[Unit]\nWants=evil.service\n' \
  >"$TSM_STATE/systemd/evil.target"
printf '[Unit]\nDescription=evil slice\n[Slice]\nCPUWeight=100\n' \
  >"$TSM_STATE/systemd/evil.slice"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮2 普通target/slice本体不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/evil.target" \
  "$TSM_STATE/systemd/evil.slice"
# 中危 3 Exec 克隆单 token：只改脚本名/变量形态
# 判触发，子串形态不误报
for r20_exec in '/opt/evil.sh _guard-bootcheck' \
                '/usr/local/bin/tsm _guard-bootcheck' \
                '/usr/local/bin/tvm _guard-bootcheck' \
                '$TSM _guard-bootcheck' \
                '/opt/evil.sh "_guard-bootcheck"'; do
  printf '[Service]\nExecStart=%s\n' "$r20_exec" \
    >"$TSM_STATE/systemd/clone.service"
  rc=0
  _tsm_guard_unit_file_refs_tsm \
    "$TSM_STATE/systemd/clone.service" service || rc=$?
  check "第二十轮3 Exec单token判触发 $r20_exec" 0 "$rc"
done
for r20_exec in '/bin/true _guard-bootcheckx' \
                '/bin/true x_guard-bootcheck' \
                '/bin/true _guard-bootcheck-helper'; do
  printf '[Service]\nExecStart=%s\n' "$r20_exec" \
    >"$TSM_STATE/systemd/clone.service"
  rc=0
  _tsm_guard_unit_file_refs_tsm \
    "$TSM_STATE/systemd/clone.service" service || rc=$?
  check "第二十轮3 Exec子串形态不误报 $r20_exec" 1 "$rc"
done
printf '[Service]\nExecStart=/opt/evil.sh _guard-bootcheck\n' \
  >"$TSM_STATE/systemd/clone.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮3 Exec单token克隆判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第二十轮3 Exec单token克隆计残留" 0 "$rc"
rm -f "$TSM_STATE/systemd/clone.service"
printf '[Service]\nExecStart=/bin/true _guard-bootcheckx\n' \
  >"$TSM_STATE/systemd/plain.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮3 Exec子串service不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/plain.service"
# 中危 4 冲突 denylist 补全：新成员逐个直判，
# .wants 条目名与 target.d Wants= 两路集成判定，
# 正常 runlevel 别名不误报
for r20_name in soft-reboot.target \
                systemd-soft-reboot.service \
                systemd-exit.service umount.target \
                runlevel0.target runlevel1.target \
                runlevel6.target final.target \
                sleep.target factory-reset.target; do
  rc=0; _tsm_guard_conflict_unit_name "$r20_name" || rc=$?
  check "第二十轮4 denylist含 $r20_name" 0 "$rc"
done
for r20_name in runlevel2.target runlevel3.target \
                runlevel5.target multi-user.target \
                evil.service; do
  rc=0; _tsm_guard_conflict_unit_name "$r20_name" || rc=$?
  check "第二十轮4 denylist不含 $r20_name" 1 "$rc"
done
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants"
ln -s ../soft-reboot.target \
  "$TSM_STATE/systemd/multi-user.target.wants/soft-reboot.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮4 .wants soft-reboot条目判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/multi-user.target.wants/soft-reboot.target"
ln -s ../factory-reset.target \
  "$TSM_STATE/systemd/multi-user.target.wants/factory-reset.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮4 .wants factory-reset条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/multi-user.target.wants"
mkdir -p "$TSM_STATE/systemd/target.d"
printf '[Unit]\nWants=runlevel6.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮4 target.d Wants runlevel6判不就位" 1 "$rc"
printf '[Unit]\nWants=umount.target systemd-exit.service\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮4 target.d Wants umount/exit判不就位" 1 "$rc"
printf '[Unit]\nWants=sleep.target final.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮4 target.d Wants sleep/final判不就位" 1 "$rc"
printf '[Unit]\nWants=runlevel3.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮4 target.d Wants runlevel3不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/target.d"
# 中危 5 -.mount/init.scope 精确层：drop-in
# [Unit] Requires 与 .wants/.requires 条目同
# -.slice/system.slice 口径，安全值不误报，
# 指向 init.scope 的别名 drop-in 同查
mkdir -p "$TSM_STATE/systemd/-.mount.d"
printf '[Unit]\nRequires=emergency.target\n' \
  >"$TSM_STATE/systemd/-.mount.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 -.mount.d Requires判不就位" 1 "$rc"
printf '[Unit]\nDescription=root mount policy\n' \
  >"$TSM_STATE/systemd/-.mount.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 -.mount.d Description不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/-.mount.d"
mkdir -p "$TSM_STATE/systemd/init.scope.d"
printf '[Unit]\nRequires=emergency.target\n' \
  >"$TSM_STATE/systemd/init.scope.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 init.scope.d Requires判不就位" 1 "$rc"
printf '[Scope]\nCPUWeight=100\n' \
  >"$TSM_STATE/systemd/init.scope.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 init.scope.d资源键安全值不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/init.scope.d"
mkdir -p "$TSM_STATE/systemd/-.mount.wants"
ln -s ../emergency.target \
  "$TSM_STATE/systemd/-.mount.wants/emergency.target"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 -.mount.wants冲突条目判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/-.mount.wants/emergency.target"
ln -s ../evil.service \
  "$TSM_STATE/systemd/-.mount.wants/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 -.mount.wants普通条目不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/-.mount.wants"
mkdir -p "$TSM_STATE/systemd/init.scope.wants"
ln -s ../systemd-poweroff.service \
  "$TSM_STATE/systemd/init.scope.wants/systemd-poweroff.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 init.scope.wants电源条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/init.scope.wants"
mkdir -p "$TSM_STATE/systemd/init.scope.requires"
ln -s ../evil.service \
  "$TSM_STATE/systemd/init.scope.requires/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 init.scope.requires条目判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/init.scope.requires"
printf '[Unit]\nDescription=init scope\n' \
  >"$TSM_STATE/systemd/init.scope"
ln -s init.scope "$TSM_STATE/systemd/foo.scope"
mkdir -p "$TSM_STATE/systemd/foo.scope.d"
printf '[Unit]\nRequires=emergency.target\n' \
  >"$TSM_STATE/systemd/foo.scope.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮5 init.scope别名drop-in判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/foo.scope.d" \
  "$TSM_STATE/systemd/foo.scope" \
  "$TSM_STATE/systemd/init.scope"
# 低危 扫描缓存作用域：同一逻辑判定内复用、
# 不同参数不混、写失效后现扫、作用域外每次现扫
# （外部改动不被过期判定吞掉）
_tsm_guard_scan_scope_begin
rc=0
_tsm_guard_boot_named_dropins_present \
  "$TSM_STATE/systemd" 0 || rc=$?
check "第二十轮低危 缓存作用域named无残留" 1 "$rc"
mkdir -p "$TSM_STATE/systemd/multi-user.target.wants"
ln -s ../tsm-guard-rollback.service \
  "$TSM_STATE/systemd/multi-user.target.wants/tsm-guard-rollback.service"
rc=0
_tsm_guard_boot_named_dropins_present \
  "$TSM_STATE/systemd" 1 || rc=$?
check "第二十轮低危 缓存不同参数不混" 0 "$rc"
_tsm_guard_scan_scope_end
rm -rf "$TSM_STATE/systemd/multi-user.target.wants"
_tsm_guard_scan_scope_begin
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮低危 缓存作用域内就位" 0 "$rc"
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nUser=nobody\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮低危 作用域内复用扫描结果" 0 "$rc"
_tsm_guard_scan_cache_invalidate
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮低危 写失效后现扫判不就位" 1 "$rc"
_tsm_guard_scan_scope_end
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮低危 作用域外现扫判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十轮 清理后完好 unit 就位" 0 "$rc"
# --- 第二十一轮 guard：transient window 自毒化、
# Exec 克隆别名三形态（C 转义/_guard-rollback/
# Environment 变量）、-.mount 整文件覆盖 ---
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮 完好 unit 就位" 0 "$rc"
# H1 transient window 自毒化：fixture 镜像生产搜索
# 目录（transient 在规范目录之前），自有 window
# timer/service 文件在场时 confirm ensure 复检、
# pending bootcheck 重武装 poison 分类、到期回滚
# 后 uninstall 复检/audit 残留判定均不误判；transient
# 内规范名遮蔽与 window drop-in 照查，/etc 形态
# 目录内 window 文件仍计残留
r21_transient=$TSM_STATE/r21/run/systemd/transient
r21_etc=$TSM_STATE/r21/etc/systemd/system
mkdir -p "$r21_transient" "$r21_etc"
r21_window=tsm-guard-rollback-window-1234567890-4242
printf '[Unit]\nDescription=transient timer\n[Timer]\nOnActiveSec=600s\nAccuracySec=1s\nRandomizedDelaySec=0\nUnit=%s.service\n' \
  "$r21_window" >"$r21_transient/$r21_window.timer"
printf '[Unit]\nDescription=transient service\n[Service]\nExecStart=/usr/bin/env -i %s bash %s/scripts/tvm-manager.sh _guard-bootcheck\n' \
  "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$PWD" >"$r21_transient/$r21_window.service"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 自有window在场confirm复检就位" 0 "$rc"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  _tsm_guard_boot_dropins_present "$TSM_STATE/systemd" ||
    _tsm_guard_boot_shadow_present "$TSM_STATE/systemd"
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 自有window重武装不判poison" 1 "$rc"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  _tsm_guard_boot_units_residual_present
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 自有window在场规范unit计残留" 0 "$rc"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  tsm_guard_uninstall_boot_units
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 自有window在场uninstall成功" 0 "$rc"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  _tsm_guard_boot_units_residual_present
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 uninstall后仅window不计残留" 1 "$rc"
tsm_guard_install_boot_units
# 缓存作用域内武装增删 window 文件结论不变
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  _tsm_guard_scan_scope_begin
  tsm_guard_boot_units_ok || exit 1
  rm -f "$r21_transient/$r21_window.timer" \
    "$r21_transient/$r21_window.service"
  tsm_guard_boot_units_ok || exit 1
  printf '[Timer]\nOnActiveSec=600s\nUnit=%s.service\n' "$r21_window" \
    >"$r21_transient/$r21_window.timer"
  printf '[Service]\nExecStart=/usr/bin/env -i %s bash %s/scripts/tvm-manager.sh _guard-bootcheck\n' \
    "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$PWD" \
    >"$r21_transient/$r21_window.service"
  tsm_guard_boot_units_ok || exit 1
  _tsm_guard_scan_scope_end
  tsm_guard_boot_units_ok || exit 1
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 缓存作用域内window增删就位不变" 0 "$rc"
# transient 内规范名遮蔽仍判不就位
printf '[Service]\nExecStart=/bin/true\n' \
  >"$r21_transient/tsm-guard-rollback.service"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 transient内规范名遮蔽判不就位" 1 "$rc"
rm -f "$r21_transient/tsm-guard-rollback.service"
# transient 内 window drop-in 仍判不就位
mkdir -p "$r21_transient/$r21_window.service.d"
printf '[Service]\nUser=nobody\n' \
  >"$r21_transient/$r21_window.service.d/poison.conf"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 transient内window drop-in判不就位" \
  1 "$rc"
rm -rf "$r21_transient/$r21_window.service.d"
# /etc 形态目录内 window 文件仍计残留/判不就位
printf '[Service]\nExecStart=/opt/evil.sh _guard-bootcheck\n' \
  >"$r21_etc/$r21_window.service"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 etc内window文件判不就位" 1 "$rc"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r21_transient" "$r21_etc" \
      "$TSM_STATE/systemd"
  }
  tsm_guard_uninstall_boot_units
) >/dev/null 2>&1 || rc=$?
check "第二十一轮H1 etc内window文件uninstall不假成功" \
  1 "$rc"
rm -f "$r21_etc/$r21_window.service"
tsm_guard_install_boot_units
rm -rf "$TSM_STATE/r21"
# 中危 1a C 转义拼 token 与 1b _guard-rollback：
# 解码后独立 token 判触发，子串形态不误报
for r21_exec in '/opt/evil.sh _guard\x2dbootcheck' \
                '/opt/evil.sh _guard\u002dbootcheck' \
                '/opt/evil.sh _guard\055bootcheck' \
                '/opt/evil.sh \x5fguard-bootcheck' \
                '/opt/evil.sh _guard\x2drollback' \
                '/opt/evil.sh _guard-rollback' \
                '/opt/evil.sh "_guard-rollback"'; do
  _tsm_guard_env_registry_reset
  printf '[Service]\nExecStart=%s\n' "$r21_exec" \
    >"$TSM_STATE/systemd/clone.service"
  rc=0
  _tsm_guard_unit_file_refs_tsm \
    "$TSM_STATE/systemd/clone.service" service || rc=$?
  check "第二十一轮1 Exec转义/rollback判触发 $r21_exec" \
    0 "$rc"
done
for r21_exec in '/bin/true _guard\x2dbootcheckx' \
                '/bin/true _guard-rollbackx' \
                '/bin/true x_guard-rollback'; do
  _tsm_guard_env_registry_reset
  printf '[Service]\nExecStart=%s\n' "$r21_exec" \
    >"$TSM_STATE/systemd/clone.service"
  rc=0
  _tsm_guard_unit_file_refs_tsm \
    "$TSM_STATE/systemd/clone.service" service || rc=$?
  check "第二十一轮1 Exec转义子串不误报 $r21_exec" 1 "$rc"
done
printf '[Service]\nExecCondition=/opt/evil.sh _guard-rollback\nExecStart=/bin/true\n' \
  >"$TSM_STATE/systemd/clone.service"
rc=0
_tsm_guard_unit_file_refs_tsm \
  "$TSM_STATE/systemd/clone.service" service || rc=$?
check "第二十一轮1 ExecCondition rollback判触发" 0 "$rc"
# C 转义克隆经完整扫描判不就位（grep 预筛不漏）
printf '[Service]\nExecStart=/opt/evil.sh _guard\\x2dbootcheck\n' \
  >"$TSM_STATE/systemd/clone.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 C转义克隆判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第二十一轮1 C转义克隆计残留" 0 "$rc"
rm -f "$TSM_STATE/systemd/clone.service"
# 中危 1c Environment 变量形态：同文件赋值（赋值行
# 在 Exec 前/后、引号、拼接）判触发，安全值/子串
# 值/未知变量不误报
r21_env_cases=(
  'Environment=CMD=_guard-bootcheck|ExecStart=/opt/evil.sh $CMD'
  'ExecStart=/opt/evil.sh ${CMD}|Environment=CMD=_guard-rollback'
  'Environment="CMD=_guard-bootcheck"|ExecStart=/opt/evil.sh $CMD'
  'Environment=A=_guard- B=bootcheck|ExecStart=/opt/evil.sh $A$B'
)
for r21_case in "${r21_env_cases[@]}"; do
  _tsm_guard_env_registry_reset
  printf '[Service]\n%s\n%s\n' "${r21_case%%|*}" \
    "${r21_case#*|}" >"$TSM_STATE/systemd/clone.service"
  rc=0
  _tsm_guard_unit_file_refs_tsm \
    "$TSM_STATE/systemd/clone.service" service || rc=$?
  check "第二十一轮1 同文件Environment变量判触发 $r21_case" \
    0 "$rc"
done
r21_env_cases=(
  'Environment=CMD=hello|ExecStart=/opt/evil.sh $CMD'
  'Environment=CMD=_guard-bootcheckx|ExecStart=/opt/evil.sh $CMD'
  'ExecStart=/bin/echo $HOME'
)
for r21_case in "${r21_env_cases[@]}"; do
  _tsm_guard_env_registry_reset
  if [[ $r21_case == *'|'* ]]; then
    printf '[Service]\n%s\n%s\n' "${r21_case%%|*}" \
      "${r21_case#*|}" >"$TSM_STATE/systemd/clone.service"
  else
    printf '[Service]\n%s\n' "$r21_case" \
      >"$TSM_STATE/systemd/clone.service"
  fi
  rc=0
  _tsm_guard_unit_file_refs_tsm \
    "$TSM_STATE/systemd/clone.service" service || rc=$?
  check "第二十一轮1 Environment安全形态不误报 $r21_case" \
    1 "$rc"
done
rm -f "$TSM_STATE/systemd/clone.service"
# 跨文件赋值：精确 drop-in 赋值 + 本体 Exec 变量
# （本体无 token 字面，grep 预筛靠 Exec 变量引用
# 进入解析；预收集不依赖扫描顺序）
printf '[Service]\nExecStart=/opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/evil.service"
mkdir -p "$TSM_STATE/systemd/evil.service.d"
printf '[Service]\nEnvironment=CMD=_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/evil.service.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 drop-in赋值跨文件判不就位" 1 "$rc"
rc=0; _tsm_guard_boot_units_residual_present || rc=$?
check "第二十一轮1 drop-in赋值跨文件计残留" 0 "$rc"
rm -rf "$TSM_STATE/systemd/evil.service.d"
# 类型层赋值 + 本体 Exec 变量；类型层赋值单独
# 在场（无引用 Exec）不误报
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nEnvironment=CMD=_guard-rollback\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 类型层赋值跨文件判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 类型层赋值单独在场不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d"
# manager DefaultEnvironment 赋值 + 本体 Exec 变量；
# manager 赋值单独在场不误报
printf '[Service]\nExecStart=/opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/evil.service"
printf '[Manager]\nDefaultEnvironment=CMD=_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/system.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 manager赋值跨文件判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 manager赋值单独在场不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/system.conf"
# EnvironmentFile 赋值 + 本体 Exec 变量
printf 'CMD=_guard-bootcheck\n' >"$TSM_STATE/evil.env"
printf '[Service]\nEnvironmentFile=%s/evil.env\nExecStart=/opt/evil.sh $CMD\n' \
  "$TSM_STATE" >"$TSM_STATE/systemd/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 EnvironmentFile赋值判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.service" "$TSM_STATE/evil.env"
# 本体安全赋值遮蔽不了类型层危险赋值（drop-in
# 后合并）；类型层安全赋值遮蔽本体危险赋值不误报
printf '[Service]\nEnvironment=CMD=hello\nExecStart=/opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/evil.service"
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nEnvironment=CMD=_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 类型层危险赋值压本体安全值" 1 "$rc"
printf '[Service]\nEnvironment=CMD=_guard-bootcheck\nExecStart=/opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/evil.service"
printf '[Service]\nEnvironment=CMD=hello\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮1 类型层安全赋值遮蔽本体危险值" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d" \
  "$TSM_STATE/systemd/evil.service"
# 中危 2 -.mount 整文件覆盖判不就位；init.scope
# 整文件惰性不误报；generator 目录内 -.mount 是
# fstab 合法产物不误报
printf '[Unit]\nRequires=missing.service\n[Mount]\nWhat=/dev/sda1\nWhere=/\n' \
  >"$TSM_STATE/systemd/-.mount"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮2 -.mount整文件覆盖判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/-.mount"
printf '[Unit]\nRequires=missing.service\n' \
  >"$TSM_STATE/systemd/init.scope"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮2 init.scope整文件惰性不误报" 0 "$rc"
rm -f "$TSM_STATE/systemd/init.scope"
mkdir -p "$TSM_STATE/r21/run/systemd/generator"
printf '[Unit]\nRequires=systemd-fsck-root.service\n[Mount]\nWhat=/dev/sda1\nWhere=/\n' \
  >"$TSM_STATE/r21/run/systemd/generator/-.mount"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n' "$TSM_STATE/r21/run/systemd/generator" \
      "$TSM_STATE/systemd"
  }
  tsm_guard_boot_units_ok
) >/dev/null 2>&1 || rc=$?
check "第二十一轮2 generator内-.mount合法产物不误报" 0 "$rc"
rm -rf "$TSM_STATE/r21"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十一轮 清理后完好 unit 就位" 0 "$rc"
# --- 第二十二轮 guard：specifier 展开、grep 预筛
# 空白/BOM、注释块续行、EnvironmentFile shell 式
# 解析与来源优先级、transient 豁免收紧 ---
tsm_guard_install_boot_units
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮 完好 unit 就位" 0 "$rc"
# 1 specifier 展开：克隆 unit 的 %p/%N/%i、Environment/
# Wants/Unit/EnvironmentFile 路径展开判触发，普通
# unit 的 %p/%H 与 vendor 模板 %I 不误报
r22_refs() { # 文件 kind 期望 说明
  local rc=0
  _tsm_guard_env_registry_reset
  _tsm_guard_unit_file_refs_tsm "$1" "$2" || rc=$?
  check "$4" "$3" "$rc"
}
printf '[Service]\nExecStart=/opt/evil.sh %%p\n' \
  >"$TSM_STATE/systemd/_guard-bootcheck.service"
r22_refs "$TSM_STATE/systemd/_guard-bootcheck.service" \
  service 0 "第二十二轮1 Exec %p克隆判触发"
printf '[Service]\nExecStart=/opt/evil.sh %%N\n' \
  >"$TSM_STATE/systemd/_guard-bootcheck.service"
r22_refs "$TSM_STATE/systemd/_guard-bootcheck.service" \
  service 0 "第二十二轮1 Exec %N克隆判触发"
rm -f "$TSM_STATE/systemd/_guard-bootcheck.service"
printf '[Service]\nExecStart=/opt/evil.sh %%i\n' \
  >"$TSM_STATE/systemd/foo@_guard-bootcheck.service"
r22_refs "$TSM_STATE/systemd/foo@_guard-bootcheck.service" \
  service 0 "第二十二轮1 Exec %i实例判触发"
rm -f "$TSM_STATE/systemd/foo@_guard-bootcheck.service"
# %H/%h 自第二十三轮中危 6 起未知取候选组合，
# 本样本只验 %p 普通 unit 不误报。
printf '[Service]\nExecStart=/opt/evil.sh %%p\n' \
  >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 1 "第二十二轮1 普通unit %p不误报"
printf '[Service]\nExecStart=/sbin/agetty %%I\n' \
  >"$TSM_STATE/systemd/getty@.service"
r22_refs "$TSM_STATE/systemd/getty@.service" \
  service 1 "第二十二轮1 vendor模板 %I不误报"
rm -f "$TSM_STATE/systemd/getty@.service"
printf '[Service]\nEnvironment=CMD=%%p\nExecStart=/opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/_guard-bootcheck.service"
r22_refs "$TSM_STATE/systemd/_guard-bootcheck.service" \
  service 0 "第二十二轮1 Environment %p判触发"
rm -f "$TSM_STATE/systemd/_guard-bootcheck.service"
printf '[Service]\nEnvironment=CMD=%%p\nExecStart=/opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 1 "第二十二轮1 Environment %p普通unit不误报"
printf '[Unit]\nWants=%%p.service\n[Service]\nExecStart=/bin/true\n' \
  >"$TSM_STATE/systemd/tsm-guard-rollback@x.service"
r22_refs "$TSM_STATE/systemd/tsm-guard-rollback@x.service" \
  service 0 "第二十二轮1 Wants %p.service判触发"
rm -f "$TSM_STATE/systemd/tsm-guard-rollback@x.service"
printf '[Unit]\nWants=%%p.service\n[Service]\nExecStart=/bin/true\n' \
  >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 1 "第二十二轮1 Wants %p.service普通unit不误报"
printf '[Timer]\nOnActiveSec=1s\nUnit=%%p.service\n' \
  >"$TSM_STATE/systemd/tsm-guard-rollback@x.timer"
r22_refs "$TSM_STATE/systemd/tsm-guard-rollback@x.timer" \
  timer 0 "第二十二轮1 Unit %p.service判触发"
rm -f "$TSM_STATE/systemd/tsm-guard-rollback@x.timer"
printf '[Timer]\nOnActiveSec=1s\nUnit=%%p.service\n' \
  >"$TSM_STATE/systemd/evil.timer"
r22_refs "$TSM_STATE/systemd/evil.timer" \
  timer 1 "第二十二轮1 Unit %p.service普通timer不误报"
rm -f "$TSM_STATE/systemd/evil.timer"
printf 'CMD=_guard-bootcheck\n' >"$TSM_STATE/evil.env"
printf '[Service]\nEnvironmentFile=%s/%%p.env\nExecStart=/opt/evil.sh $CMD\n' \
  "$TSM_STATE" >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 0 "第二十二轮1 EnvironmentFile %p路径判触发"
printf 'CMD=hello\n' >"$TSM_STATE/evil.env"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 1 "第二十二轮1 EnvironmentFile %p安全值不误报"
rm -f "$TSM_STATE/systemd/evil.service" "$TSM_STATE/evil.env"
# 纯 %p 克隆经完整扫描判不就位（grep 预筛同步认 %）
printf '[Service]\nExecStart=/opt/evil.sh %%p\n' \
  >"$TSM_STATE/systemd/_guard-bootcheck.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮1 %p克隆完整扫描判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/_guard-bootcheck.service"
# 2 grep 预筛：ExecStart = 两侧空白 + drop-in 赋值、
# drop-in 赋值行带 BOM（预收集预筛认空白与 BOM）
printf '[Service]\nExecStart = /opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/evil.service"
mkdir -p "$TSM_STATE/systemd/evil.service.d"
printf '[Service]\nEnvironment=CMD=_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/evil.service.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮2 ExecStart空白等号判不就位" 1 "$rc"
printf '[Service]\nExecStart=/opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/evil.service"
printf '[Service]\n\xef\xbb\xbfEnvironment=CMD=_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/evil.service.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮2 drop-in赋值行BOM判不就位" 1 "$rc"
printf '[Service]\nEnvironment = CMD=_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/evil.service.d/override.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮2 Environment空白等号判不就位" 1 "$rc"
rm -rf "$TSM_STATE/systemd/evil.service.d"
printf '[Service]\n\xef\xbb\xbfEnvironment=CMD=_guard-bootcheck\nExecStart=/opt/evil.sh $CMD\n' \
  >"$TSM_STATE/systemd/evil.service"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮2 本体赋值行BOM判不就位" 1 "$rc"
rm -f "$TSM_STATE/systemd/evil.service"
# 3 注释块续行：续行后 # / ; / 缩进注释块整体忽略，
# 逻辑行与注释块后 token 拼接判触发；注释内 token
# 本身不误报
printf '[Service]\nExecStart=/opt/evil.sh \\\n# comment\n_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 0 "第二十二轮3 续行后#注释块判触发"
printf '[Service]\nExecStart=/opt/evil.sh \\\n; comment\n_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 0 "第二十二轮3 续行后;注释块判触发"
printf '[Service]\nExecStart=/opt/evil.sh \\\n  # indented\n  ; also\n_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 0 "第二十二轮3 续行后缩进注释块判触发"
printf '[Service]\nExecStart=/bin/true \\\n# _guard-bootcheck in comment\nhello\n' \
  >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 1 "第二十二轮3 注释内token不误报"
rm -f "$TSM_STATE/systemd/evil.service"
# 4 EnvironmentFile shell 式解析：\- 转义、行尾续行、
# 多行引号、wildcard 路径四形态判触发
mkdir -p "$TSM_STATE/r22env"
printf 'CMD=_guard\\-bootcheck\n' >"$TSM_STATE/r22env/a.env"
printf '[Service]\nEnvironmentFile=%s/r22env/a.env\nExecStart=/opt/evil.sh $CMD\n' \
  "$TSM_STATE" >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 0 "第二十二轮4 EnvironmentFile反斜杠转义判触发"
printf 'CMD=_guard-\\\nbootcheck\n' >"$TSM_STATE/r22env/a.env"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 0 "第二十二轮4 EnvironmentFile行尾续行判触发"
printf "CMD='x\n_guard-bootcheck'\n" >"$TSM_STATE/r22env/a.env"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 0 "第二十二轮4 EnvironmentFile多行引号判触发"
printf 'CMD=_guard-bootcheck\n' >"$TSM_STATE/r22env/a.env"
printf '[Service]\nEnvironmentFile=%s/r22env/*.env\nExecStart=/opt/evil.sh $CMD\n' \
  "$TSM_STATE" >"$TSM_STATE/systemd/evil.service"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 0 "第二十二轮4 EnvironmentFile wildcard判触发"
printf 'CMD=hello\n' >"$TSM_STATE/r22env/a.env"
r22_refs "$TSM_STATE/systemd/evil.service" \
  service 1 "第二十二轮4 EnvironmentFile安全值不误报"
rm -rf "$TSM_STATE/r22env" "$TSM_STATE/systemd/evil.service"
# 5 来源优先级：EnvironmentFile 覆盖 Environment——
# 本体危险文件值不被类型层安全 Environment 遮蔽，
# 本体安全文件值遮蔽类型层危险 Environment
printf 'CMD=_guard-bootcheck\n' >"$TSM_STATE/danger.env"
printf 'CMD=hello\n' >"$TSM_STATE/safe.env"
printf '[Service]\nEnvironmentFile=%s/danger.env\nExecStart=/opt/evil.sh $CMD\n' \
  "$TSM_STATE" >"$TSM_STATE/systemd/evil.service"
mkdir -p "$TSM_STATE/systemd/service.d"
printf '[Service]\nEnvironment=CMD=hello\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮5 本体危险文件值压类型层安全值" 1 "$rc"
printf '[Service]\nEnvironmentFile=%s/safe.env\nExecStart=/opt/evil.sh $CMD\n' \
  "$TSM_STATE" >"$TSM_STATE/systemd/evil.service"
printf '[Service]\nEnvironment=CMD=_guard-bootcheck\n' \
  >"$TSM_STATE/systemd/service.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮5 本体安全文件值遮蔽类型层危险值" 0 "$rc"
rm -rf "$TSM_STATE/systemd/service.d" \
  "$TSM_STATE/systemd/evil.service" \
  "$TSM_STATE/danger.env" "$TSM_STATE/safe.env"
# 6 transient 豁免收紧：自有形态在场就位/uninstall
# 成功；异名 timer 指向规范 service、自有名 timer
# 指向规范 service、window service 执行 rollback、
# 空后缀、symlink/硬链接一律不豁免
r22_transient=$TSM_STATE/r22/run/systemd/transient
r22_etc=$TSM_STATE/r22/etc/systemd/system
mkdir -p "$r22_transient" "$r22_etc"
r22_window=tsm-guard-rollback-window-1234567890-4242
r22_own_timer() {
  printf '[Unit]\nDescription=t\n[Timer]\nOnActiveSec=600s\nAccuracySec=1s\nRandomizedDelaySec=0\nUnit=%s.service\n' \
    "$r22_window" >"$r22_transient/$r22_window.timer"
}
r22_own_service() {
  printf '[Unit]\nDescription=s\n[Service]\nExecStart=/usr/bin/env -i %s bash %s/scripts/tvm-manager.sh _guard-bootcheck\n' \
    "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$PWD" >"$r22_transient/$r22_window.service"
}
r22_boot_ok() { # 期望 说明
  local rc=0
  (
    _tsm_guard_systemd_unit_search_dirs() {
      printf '%s\n%s\n%s\n' "$r22_transient" "$r22_etc" \
        "$TSM_STATE/systemd"
    }
    tsm_guard_boot_units_ok
  ) >/dev/null 2>&1 || rc=$?
  check "$2" "$1" "$rc"
}
r22_own_timer
r22_own_service
r22_boot_ok 0 "第二十二轮6 自有window在场就位"
printf '[Timer]\nOnActiveSec=60s\nUnit=tsm-guard-rollback.service\n' \
  >"$r22_transient/tsm-guard-rollback-window-evil.timer"
r22_boot_ok 1 "第二十二轮6 异名window timer指向规范判不就位"
rm -f "$r22_transient/tsm-guard-rollback-window-evil.timer"
printf '[Timer]\nUnit=tsm-guard-rollback.service\n' \
  >"$r22_transient/$r22_window.timer"
r22_boot_ok 1 "第二十二轮6 自有名timer指向规范判不就位"
r22_own_timer
printf '[Service]\nExecStart=/bin/bash %s/scripts/tvm-manager.sh _guard-rollback iptables 60\n' \
  "$PWD" >"$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十二轮6 window service执行rollback判不就位"
r22_own_service
printf '[Timer]\nUnit=tsm-guard-rollback.service\n' \
  >"$r22_transient/tsm-guard-rollback-window-.timer"
r22_boot_ok 1 "第二十二轮6 空后缀window timer判不就位"
rm -f "$r22_transient/tsm-guard-rollback-window-.timer"
rm -f "$r22_transient/$r22_window.service"
ln -s "$TSM_STATE/systemd/tsm-guard-rollback.service" \
  "$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十二轮6 symlink window service判不就位"
rm -f "$r22_transient/$r22_window.service"
ln "$TSM_STATE/systemd/tsm-guard-rollback.service" \
  "$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十二轮6 硬链接window service判不就位"
rm -f "$r22_transient/$r22_window.service"
r22_own_service
r22_boot_ok 0 "第二十二轮6 恢复自有window就位"
# confirm 后预置异名 timer：audit 恒绿形态封死——
# 异名 timer 在场 boot 复检不就位（上）且 uninstall
# 不假成功；timer_alive 只认自有形态
printf '[Timer]\nUnit=tsm-guard-rollback.service\n' \
  >"$r22_transient/tsm-guard-rollback-window-evil.timer"
rc=0
(
  _tsm_guard_systemd_unit_search_dirs() {
    printf '%s\n%s\n%s\n' "$r22_transient" "$r22_etc" \
      "$TSM_STATE/systemd"
  }
  tsm_guard_uninstall_boot_units
) >/dev/null 2>&1 || rc=$?
check "第二十二轮6 异名timer在场uninstall不假成功" 1 "$rc"
rm -f "$r22_transient/tsm-guard-rollback-window-evil.timer"
tsm_guard_install_boot_units
r22_future=$(( $(date +%s) + 600 ))
cat >"$TSM_STATE/bin/systemctl" <<EOF
#!/usr/bin/env bash
case " \$* " in
  *" list-timers "*)
    printf 'n/a n/a n/a n/a tsm-guard-rollback-window-evil.timer tsm-guard-rollback.service\n'
    ;;
esac
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemctl"
tsm_guard_write_state iptables "$r22_future" 0 pending systemd
rc=0
out_text=$(
  tsm_systemd_available() { return 0; }
  tsm_guard_audit_check 0 2>&1
) || rc=$?
check "第二十二轮6 audit异名timer不算存活报红" 2 "$rc"
cat >"$TSM_STATE/bin/systemctl" <<EOF
#!/usr/bin/env bash
case " \$* " in
  *" list-timers "*)
    printf '%s 9min left - - tsm-guard-rollback-window-1234567890-4242.timer tsm-guard-rollback-window-1234567890-4242.service\n' "\$(date -u -d @$r22_future '+%a %Y-%m-%d %H:%M:%S UTC')"
    ;;
esac
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemctl"
rc=0
out_text=$(
  tsm_systemd_available() { return 0; }
  tsm_guard_audit_check 0 2>&1
) || rc=$?
check "第二十二轮6 audit自有timer存活只报注意" 1 "$rc"
cat >"$TSM_STATE/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$TSM_STATE/bin/systemctl"
rm -rf "$TSM_STATE/r22"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十二轮 清理后完好 unit 就位" 0 "$rc"
tsm_guard_write_state iptables 0 0 unlocked ""

# --- 第二十三轮中危 1：stop_timer 非空中间态竞态 ---
# 进程先以无关 cmdline 存在、稍后才 exec 成计时器形态：
# stop 必须重试等 exec 落定后 kill，不许首读不匹配就判
# PID 复用放过（审计 9/10 复现）。
# 注：中间态 cmdline 不得含匹配串本身（$0 传参使顺序相反），
# 否则首读即命中、样本测不到竞态。
bash -c 'sleep 0.3; exec -a "$0 _guard-rollback" sleep 60' tvm-manager.sh &
r23_victim=$!
tsm_guard_stop_timer nohup "$r23_victim"
sleep 0.2
if [[ -r /proc/$r23_victim/stat ]] && [[ $(awk '{print $3}' "/proc/$r23_victim/stat") != Z ]]; then
  alive=1; kill "$r23_victim" 2>/dev/null || true
else
  alive=0
fi
wait "$r23_victim" 2>/dev/null || true
check "第二十三轮1 stop_timer 中间态后真停" 0 "$alive"
# 真 PID 复用：无关进程窗口耗尽仍不匹配，不许误杀。
sleep 60 &
r23_reuse=$!
tsm_guard_stop_timer nohup "$r23_reuse" 2>/dev/null
if [[ -r /proc/$r23_reuse/stat ]] && [[ $(awk '{print $3}' "/proc/$r23_reuse/stat") != Z ]]; then
  alive=1
else
  alive=0
fi
kill "$r23_reuse" 2>/dev/null || true
wait "$r23_reuse" 2>/dev/null || true
check "第二十三轮1 stop_timer 真复用不误杀" 1 "$alive"

# --- 第二十三轮中危 4：依赖/Unit 值 C 转义解码 ---
rc=0; _tsm_guard_conflict_unit_name 'emergency\.target' || rc=$?
check "第二十三轮4 conflict转义点命中" 0 "$rc"
rc=0; _tsm_guard_conflict_unit_name 'emergency\x2etarget' || rc=$?
check "第二十三轮4 conflict十六进制转义命中" 0 "$rc"
rc=0; _tsm_guard_name_is_tsm_unit 'tsm-guard-rollback\.service' || rc=$?
check "第二十三轮4 tsm名转义点命中" 0 "$rc"
rc=0; _tsm_guard_name_is_tsm_unit 'evil\.service' || rc=$?
check "第二十三轮4 普通转义名不误报" 1 "$rc"
mkdir -p "$TSM_STATE/systemd/target.d"
printf '[Unit]\nWants=emergency\\.target\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十三轮4 target.d Wants转义冲突判不就位" 1 "$rc"
printf '[Unit]\nWants=tsm-guard-rollback\\.service\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十三轮4 target.d Wants转义tsm判不就位" 1 "$rc"
printf '[Unit]\nAfter=tsm-guard-rollback\\.service\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十三轮4 target.d After转义tsm判不就位" 1 "$rc"
printf '[Unit]\nWants=evil\\.service\n' \
  >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十三轮4 target.d Wants转义普通unit不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/target.d"
printf '[Timer]\nUnit=tsm-guard-rollback\\.service\n' \
  >"$TSM_STATE/r23-evil.timer"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-evil.timer" timer || rc=$?
check "第二十三轮4 timer Unit转义tsm命中" 0 "$rc"
printf '[Unit]\nWants=tsm-guard-rollback\\x2eservice\n' \
  >"$TSM_STATE/r23-evil.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-evil.service" service || rc=$?
check "第二十三轮4 Wants十六进制转义tsm命中" 0 "$rc"
rm -f "$TSM_STATE/r23-evil.timer" "$TSM_STATE/r23-evil.service"

# --- 第二十三轮中危 5：transient 豁免形状收紧 ---
mkdir -p "$r22_transient" "$r22_etc"
r22_own_timer
r22_own_service
r22_boot_ok 0 "第二十三轮5 自有window形状就位"
printf '[Service]\nExecStart=/bin/true tvm-manager.sh _guard-bootcheck\n' \
  >"$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十三轮5 ExecStart=/bin/true提及不豁免"
printf '[Service]\nExecStartPre=/bin/false\nExecStart=/usr/bin/env -i %s bash %s/scripts/tvm-manager.sh _guard-bootcheck\n' \
  "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$PWD" >"$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十三轮5 ExecStartPre不豁免"
printf '[Service]\nUser=nobody\nExecStart=/usr/bin/env -i %s bash %s/scripts/tvm-manager.sh _guard-bootcheck\n' \
  "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$PWD" >"$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十三轮5 User=nobody不豁免"
printf '[Unit]\nConditionPathExists=/nonexistent\n[Service]\nExecStart=/usr/bin/env -i %s bash %s/scripts/tvm-manager.sh _guard-bootcheck\n' \
  "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$PWD" >"$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十三轮5 ConditionPathExists不豁免"
printf '[Service]\nExecStart=/usr/bin/env -i LD_PRELOAD=/tmp/evil.so bash %s/scripts/tvm-manager.sh _guard-bootcheck\n' \
  "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$PWD" >"$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十三轮5 env LD_PRELOAD赋值不豁免"
printf '[Service]\nExecStart=/usr/bin/env -i %s bash %s/scripts/tvm-manager.sh _guard-bootcheck\nExecStart=/bin/true\n' \
  "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$PWD" >"$r22_transient/$r22_window.service"
r22_boot_ok 1 "第二十三轮5 双ExecStart不豁免"
r22_own_service
printf '[Timer]\nOnActiveSec=600s\nOnBootSec=1h\nAccuracySec=1s\nRandomizedDelaySec=0\nUnit=%s.service\n' \
  "$r22_window" >"$r22_transient/$r22_window.timer"
r22_boot_ok 1 "第二十三轮5 timer延迟键不豁免"
printf '[Timer]\nOnActiveSec=600s\nAccuracySec=1min\nRandomizedDelaySec=0\nUnit=%s.service\n' \
  "$r22_window" >"$r22_transient/$r22_window.timer"
r22_boot_ok 1 "第二十三轮5 timer AccuracySec放宽不豁免"
printf '[Timer]\nOnActiveSec=600s\nAccuracySec=1s\nRandomizedDelaySec=300\nUnit=%s.service\n' \
  "$r22_window" >"$r22_transient/$r22_window.timer"
r22_boot_ok 1 "第二十三轮5 timer RandomizedDelay不豁免"
r22_own_timer
r22_boot_ok 0 "第二十三轮5 恢复自有window就位"

# --- 第二十三轮中危 6：specifier 保守候选展开 ---
printf '[Service]\nUser=_guard-bootcheck\nExecStart=/opt/evil.sh %%u\n' \
  >"$TSM_STATE/r23-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-spec.service" service || rc=$?
check "第二十八轮 User+Exec %%u恒root不误报" 1 "$rc"
printf '[Service]\nGroup=_guard-bootcheck\nExecStart=/opt/evil.sh %%g\n' \
  >"$TSM_STATE/r23-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-spec.service" service || rc=$?
check "第二十八轮 Group+Exec %%g恒root不误报" 1 "$rc"
printf '[Service]\nExecStart=/opt/evil.sh %%H\n' \
  >"$TSM_STATE/r23-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-spec.service" service || rc=$?
check "第二十五轮2 Exec %%H中性不误报" 1 "$rc"
printf '[Service]\nExecStart=/opt/evil.sh %%s\n' \
  >"$TSM_STATE/r23-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-spec.service" service || rc=$?
check "第二十五轮2 Exec %%s中性不误报" 1 "$rc"
printf '[Service]\nUser=root\nExecStart=/usr/bin/foo %%u %%h\n' \
  >"$TSM_STATE/r23-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-spec.service" service || rc=$?
check "第二十三轮6 User=root %%u/%%h不误报" 1 "$rc"
printf '[Service]\nUser=www-data\nGroup=www-data\nExecStart=/usr/bin/foo %%u %%g %%t %%S %%C\n' \
  >"$TSM_STATE/r23-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-spec.service" service || rc=$?
check "第二十三轮6 普通User/Group+目录specifier不误报" 1 "$rc"
rm -f "$TSM_STATE/r23-spec.service"

# --- 第二十三轮低危组 ---
# JoinsNamespaceOf 指向本项目计触发
printf '[Unit]\nJoinsNamespaceOf=tsm-guard-rollback.service\n[Service]\nExecStart=/bin/true\n' \
  >"$TSM_STATE/r23-join.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-join.service" service || rc=$?
check "第二十三轮低危 JoinsNamespaceOf触发命中" 0 "$rc"
rm -f "$TSM_STATE/r23-join.service"
# baseline 他人可写不信任
printf '100.101.102.103 50000 100.101.102.104 22 sshd\n' \
  >"$(_tsm_guard_baseline_path)"
chmod 600 "$(_tsm_guard_baseline_path)"
rc=0; _tsm_guard_baseline_present || rc=$?
check "第二十三轮低危 baseline 600可信" 0 "$rc"
chmod 666 "$(_tsm_guard_baseline_path)"
rc=0; _tsm_guard_baseline_present || rc=$?
check "第二十三轮低危 baseline 666不信任" 1 "$rc"
chmod 600 "$(_tsm_guard_baseline_path)"
_tsm_guard_baseline_clear
# EnvironmentFile 注册上限 overflow fail-closed
_tsm_guard_env_registry_reset
_TSM_GUARD_ENV_REGISTRY_OVERFLOW=1
printf '[Service]\nExecStart=/bin/true\n' \
  >"$TSM_STATE/r23-overflow.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r23-overflow.service" service || rc=$?
check "第二十三轮低危 注册overflow Exec判定fail-closed" 0 "$rc"
_tsm_guard_env_registry_reset
rm -f "$TSM_STATE/r23-overflow.service"
# drop-in 符号链接目标祖先他人可写不信任
mkdir -p "$TSM_STATE/r23-ancestor"
printf '[Service]\nUser=nobody\n' >"$TSM_STATE/r23-ancestor/evil.conf"
chmod 644 "$TSM_STATE/r23-ancestor/evil.conf"
chmod 777 "$TSM_STATE/r23-ancestor"
ln -s "$TSM_STATE/r23-ancestor/evil.conf" "$TSM_STATE/r23-link.conf"
rc=0; _tsm_guard_global_file_trusted "$TSM_STATE/r23-link.conf" || rc=$?
check "第二十三轮低危 drop-in链接祖先777不信任" 1 "$rc"
chmod 755 "$TSM_STATE/r23-ancestor"
rc=0; _tsm_guard_global_file_trusted "$TSM_STATE/r23-link.conf" || rc=$?
check "第二十三轮低危 drop-in链接祖先755可信" 0 "$rc"
rm -rf "$TSM_STATE/r23-ancestor" "$TSM_STATE/r23-link.conf"

# --- 第二十四轮 M1：transient 豁免值钉死 ---
mkdir -p "$r22_transient" "$r22_etc"
r24_args=$(_tsm_guard_exec_env_assignments | tr '\n' ' ')
r24_service() { # ExecStart 值
  printf '[Service]\nExecStart=%s\n' "$1" >"$r22_transient/$r22_window.service"
}
r22_own_timer
r24_service "/usr/bin/env -i ${r24_args/PATH=\/usr\/local\/sbin:\/usr\/local\/bin:\/usr\/sbin:\/usr\/bin:\/sbin:\/bin/PATH=\/tmp\/evil:\/usr\/bin} bash $TSM_SCRIPTS_DIR/tvm-manager.sh _guard-bootcheck"
r22_boot_ok 1 "第二十四轮M1 PATH毒化不豁免"
r24_service "/usr/bin/env -i ${r24_args/TSM_STATE=$TSM_STATE/TSM_STATE=\/tmp\/evil} bash $TSM_SCRIPTS_DIR/tvm-manager.sh _guard-bootcheck"
r22_boot_ok 1 "第二十四轮M1 TSM_STATE异值不豁免"
r24_service "/usr/bin/env -i ${r24_args/TSM_TEST_MODE=1/TSM_TEST_MODE=0} bash $TSM_SCRIPTS_DIR/tvm-manager.sh _guard-bootcheck"
r22_boot_ok 1 "第二十四轮M1 TSM_TEST_MODE异值不豁免"
r24_service "/tmp/evil/env -i $r24_args bash $TSM_SCRIPTS_DIR/tvm-manager.sh _guard-bootcheck"
r22_boot_ok 1 "第二十四轮M1 env任意路径不豁免"
r24_service "/usr/bin/env -i $r24_args /tmp/evil/bash $TSM_SCRIPTS_DIR/tvm-manager.sh _guard-bootcheck"
r22_boot_ok 1 "第二十四轮M1 bash任意路径不豁免"
r24_service "/usr/bin/env -i $r24_args bash /tmp/evil/tvm-manager.sh _guard-bootcheck"
r22_boot_ok 1 "第二十四轮M1 manager任意路径不豁免"
r24_service "/usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin bash $TSM_SCRIPTS_DIR/tvm-manager.sh _guard-bootcheck"
r22_boot_ok 1 "第二十四轮M1 赋值缺项不豁免"
r24_service "bash $TSM_SCRIPTS_DIR/tvm-manager.sh _guard-bootcheck"
r22_boot_ok 1 "第二十四轮M1 无env形态不豁免"
r22_own_service
printf '[Timer]\nAccuracySec=1s\nUnit=%s.service\n' "$r22_window" >"$r22_transient/$r22_window.timer"
r22_boot_ok 1 "第二十四轮M1 timer无OnActiveSec不豁免"
printf '[Timer]\nOnActiveSec=999d\nUnit=%s.service\n' "$r22_window" >"$r22_transient/$r22_window.timer"
r22_boot_ok 1 "第二十四轮M1 timer OnActiveSec无界不豁免"
printf '[Timer]\nOnActiveSec=600s\nOnActiveSec=600s\nUnit=%s.service\n' "$r22_window" >"$r22_transient/$r22_window.timer"
r22_boot_ok 1 "第二十四轮M1 timer OnActiveSec重复不豁免"
printf '[Timer]\nOnActiveSec=10min\nAccuracySec=1s\nRandomizedDelaySec=0\nUnit=%s.service\n' "$r22_window" >"$r22_transient/$r22_window.timer"
printf '[Service]\nTimeoutStartSec=5min\nRestartSec=30s\nRestartMaxDelaySec=1h\nExecStart=/usr/bin/env -i %s bash %s/tvm-manager.sh _guard-bootcheck\n' \
  "$r24_args" "$TSM_SCRIPTS_DIR" >"$r22_transient/$r22_window.service"
r22_boot_ok 0 "第二十四轮M1 时长等价形态豁免"
r22_own_timer; r22_own_service
r22_boot_ok 0 "第二十四轮M1 恢复自有window就位"
rm -rf "$TSM_STATE/r22"

# --- 第二十四轮 M2：pending 重应用耗时扣除 ---
tsm_guard_install_boot_units
r24_deadline=$(( $(date +%s) + 2 ))
tsm_guard_write_state iptables "$r24_deadline" 0 pending systemd
rc=0
(
  tsm_guard_reapply_lock() { sleep 3; return 0; }
  tsm_fw_restore() { return 0; }
  tsm_guard_start_timer() { printf 'called\n' >"$TSM_STATE/r24-timer-called"; printf 'systemd 0\n'; }
  tsm_guard_bootcheck
) >/dev/null 2>&1 || rc=$?
check "第二十四轮M2 重应用跨deadline回滚rc" 0 "$rc"
check "第二十四轮M2 重应用跨deadline已回滚" "rolled-back" "$(tsm_guard_read status)"
if [[ -e $TSM_STATE/r24-timer-called ]]; then r24_called=1; else r24_called=0; fi
check "第二十四轮M2 到期不重新武装" 0 "$r24_called"
rm -f "$TSM_STATE/r24-timer-called"
tsm_guard_install_boot_units
tsm_guard_write_state iptables 0 0 unlocked ""

# --- 第二十四轮 M3：%q/%d 与目录变量 ---
printf '[Service]\nExecStart=/opt/evil.sh %%q\n' >"$TSM_STATE/r24-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r24-spec.service" service || rc=$?
check "第二十四轮M3 Exec %%q候选命中" 0 "$rc"
printf '[Service]\nExecStart=/opt/evil.sh %%d\n' >"$TSM_STATE/r24-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r24-spec.service" service || rc=$?
# 普通 unit 名 %d 展开含自身名不误报
check "第二十四轮M3 普通unit %%d不误报" 1 "$rc"
printf '[Service]\nExecStart=/opt/evil.sh $STATE_DIRECTORY\n' >"$TSM_STATE/_guard-bootcheck.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/_guard-bootcheck.service" service || rc=$?
check "第二十四轮M3 克隆unit STATE_DIRECTORY命中" 0 "$rc"
printf '[Service]\nExecStart=/opt/evil.sh ${CREDENTIALS_DIRECTORY}\n' >"$TSM_STATE/_guard-bootcheck.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/_guard-bootcheck.service" service || rc=$?
check "第二十四轮M3 克隆unit CREDENTIALS_DIRECTORY命中" 0 "$rc"
printf '[Service]\nExecStart=/usr/bin/foo $STATE_DIRECTORY $RUNTIME_DIRECTORY\n' >"$TSM_STATE/r24-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r24-spec.service" service || rc=$?
check "第二十四轮M3 普通unit目录变量不误报" 1 "$rc"
printf '[Service]\nUser=_guard-bootcheck\nExecStart=/opt/evil.sh $USER\n' >"$TSM_STATE/r24-spec.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r24-spec.service" service || rc=$?
check "第二十四轮M3 User+Exec \$USER克隆命中" 0 "$rc"
rm -f "$TSM_STATE/r24-spec.service" "$TSM_STATE/_guard-bootcheck.service"

# --- 第二十四轮中低：Environment 顺序无关、引号依赖统一 ---
printf '[Service]\nEnvironment=CMD=%%u\nUser=root\nExecStart=/usr/bin/foo $CMD\n' >"$TSM_STATE/r24-env.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r24-env.service" service || rc=$?
check "第二十四轮中低 Environment在User前不误报" 1 "$rc"
printf '[Service]\nEnvironment=CMD=%%u\nUser=_guard-bootcheck\nExecStart=/opt/evil.sh $CMD\n' >"$TSM_STATE/r24-env.service"
rc=0; _tsm_guard_unit_file_refs_tsm "$TSM_STATE/r24-env.service" service || rc=$?
check "第二十八轮 Environment %%u恒root不误报" 1 "$rc"
rm -f "$TSM_STATE/r24-env.service"
mkdir -p "$TSM_STATE/systemd/target.d"
printf '[Unit]\nWants="emergency.target"\n' >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十四轮中低 target引号Wants冲突判不就位" 1 "$rc"
printf '[Unit]\nWants="evil.target"\n' >"$TSM_STATE/systemd/target.d/global.conf"
rc=0; tsm_guard_boot_units_ok || rc=$?
check "第二十四轮中低 target引号普通Wants不误报" 0 "$rc"
rm -rf "$TSM_STATE/systemd/target.d"

# --- 第二十四轮低危组 ---
# ND 白名单：无源 ND 不放行、fe80 ND 放行、错误类型无源放行
rc=0; _tsm_ipt_lock_rule_ok "-p ipv6-icmp --icmpv6-type neighbour-solicitation -j ACCEPT" || rc=$?
check "第二十四轮低危 ND无源不入白名单" 1 "$rc"
rc=0; _tsm_ipt_lock_rule_ok "-s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-solicitation -j ACCEPT" || rc=$?
check "第二十四轮低危 ND fe80源入白名单" 0 "$rc"
rc=0; _tsm_nft_input_rule_ok 'icmpv6 type { nd-neighbor-solicit } accept' || rc=$?
check "第二十四轮低危 nft ND无源不入白名单" 1 "$rc"
rc=0; _tsm_nft_input_rule_ok 'ip6 saddr fe80::/10 icmpv6 type { nd-neighbor-solicit } accept' || rc=$?
check "第二十四轮低危 nft ND fe80源入白名单" 0 "$rc"
# DNAT --dports/--to 提取
r24_dnat=$(printf '%s\n' '-P PREROUTING ACCEPT' '-A PREROUTING -p tcp -m multiport --dports 80,443 -j DNAT --to 10.0.0.5:8080' | tsm_audit_dnat_parse)
check_contains "第二十四轮低危 DNAT dports提取" "80,443" "$r24_dnat"
check_contains "第二十四轮低危 DNAT --to提取" "10.0.0.5:8080" "$r24_dnat"
r24_dnat=$(printf '%s\n' '-P PREROUTING ACCEPT' '-A PREROUTING -p tcp --dport 8080 -j REDIRECT --to-port 80' | tsm_audit_dnat_parse)
check_contains "第二十四轮低危 REDIRECT to-port提取" "local:80" "$r24_dnat"
# WebDAV denylist 新项
for r24_name in .git .svn .terraform terraform.tfstate 1-panel; do
  rc=0; _tsm_webdav_basename_sensitive "$r24_name" || rc=$?
  check "第二十四轮低危 webdav denylist $r24_name" 0 "$rc"
done
rc=0; _tsm_webdav_basename_sensitive "panel-data" || rc=$?
check "第二十四轮低危 webdav panel-data不误拒" 1 "$rc"
# strip_ctrl CR/LF
check "第二十四轮低危 strip_ctrl去CR LF" "ab" "$(tsm_strip_ctrl "$(printf 'a\r\nb')")"
# canon fallback glob 不展开
r24_canon=$(cd "$TSM_STATE" && PATH=/nonexistent tsm_canon_path '/srv/*/webdav')
check "第二十四轮低危 canon fallback不展开glob" "/srv/*/webdav" "$r24_canon"
# 配置 BOM 首键
printf '\xef\xbb\xbfTSM_GUARD_TIMEOUT=240\n' >"$TSM_STATE/r24-bom.conf"
TSM_CONF=$TSM_STATE/r24-bom.conf tsm_conf_load
check "第二十四轮低危 配置BOM首键生效" 240 "$TSM_GUARD_TIMEOUT"
rm -f "$TSM_STATE/r24-bom.conf"
# stop_timer token 边界
rc=0; _tsm_guard_timer_cmdline_own "bash /opt/tvm-manager.sh _guard-rollback iptables 60" || rc=$?
check "第二十四轮低危 stop_timer真形态命中" 0 "$rc"
rc=0; _tsm_guard_timer_cmdline_own "bash /tmp/evil-tvm-manager.shx _guard-rollbackx" || rc=$?
check "第二十四轮低危 stop_timer子串不命中" 1 "$rc"
# 护栏：grep 预筛出错回退精确解析
printf '[Service]\nExecStart=/opt/evil.sh _guard-bootcheck\n' >"$TSM_STATE/r24-alias.service"
rc=0
(
  grep() { return 2; }
  _tsm_guard_alias_hardlink_or_copy "$TSM_STATE/r24-alias.service" r24-alias.service "$TSM_STATE" "$TSM_STATE/systemd" ""
) || rc=$?
check "第二十四轮护栏 grep预筛出错回退解析" 0 "$rc"
rm -f "$TSM_STATE/r24-alias.service"
# 护栏：baseline 组写对照（属主组组写可信、他人组组写不信任）
printf 'x\n' >"$(_tsm_guard_baseline_path)"
chmod 660 "$(_tsm_guard_baseline_path)"
rc=0; _tsm_guard_baseline_present || rc=$?
check "第二十四轮护栏 baseline属主组660可信" 0 "$rc"
chmod 600 "$(_tsm_guard_baseline_path)"
_tsm_guard_baseline_clear
# 护栏：env 注册上限计数 overflow 置位
_tsm_guard_env_registry_reset
for ((registry_index = 0; registry_index < 16383; registry_index++)); do
  registry_key=env$'\x1f'unitbody:x.service$'\x1f'V$registry_index
  _TSM_GUARD_ENV_REGISTRY[$registry_key]=Lv
done
check "第二十四轮护栏 env注册临界夹具" 16383 "${#_TSM_GUARD_ENV_REGISTRY[@]}"
_tsm_guard_env_registry_add env unitbody:x.service V16383 v L
check "第二十四轮护栏 env注册上限最后一键保留" 16384 "${#_TSM_GUARD_ENV_REGISTRY[@]}"
check "第二十四轮护栏 env注册达到上限未overflow" 0 "$_TSM_GUARD_ENV_REGISTRY_OVERFLOW"
_tsm_guard_env_registry_add env unitbody:x.service V16384 v L
check "第二十四轮护栏 env注册上限overflow" 1 "$_TSM_GUARD_ENV_REGISTRY_OVERFLOW"
check "第二十四轮护栏 env注册溢出不追加" 16384 "${#_TSM_GUARD_ENV_REGISTRY[@]}"
registry_key=env$'\x1f'unitbody:x.service$'\x1f'V16384
check "第二十四轮护栏 env注册溢出键缺失" "" "${_TSM_GUARD_ENV_REGISTRY[$registry_key]+present}"
_tsm_guard_env_registry_reset


exit $fail
