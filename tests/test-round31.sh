#!/usr/bin/env bash
# 第三十一轮回归：unit 状态 fail-closed、ssh.socket
# 目录清单单数据源、audit/bootcheck 证据绑定、CI
# 签名门禁检查顺序、规则集必需集齐全（ipt v4/v6、
# nft、hold 双后端）、中英升级验签/救援旅程、维护者
# 首发清单与推送顺序。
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

# --- A1 unit 状态判定 fail-open ---
# 生产路径注入假 systemctl：is-active 输出/退出码与
# is-enabled 输出由环境变量控制。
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
r31_unit_state() { # is-active输出 is-active退出码 is-enabled输出
  (
    printf '%s' "$1" >"$TSM_STATE/fake-active"
    printf '%s' "$2" >"$TSM_STATE/fake-active-rc"
    printf '%s' "$3" >"$TSM_STATE/fake-enabled"
    rm -f "$TSM_STATE/fake-enabled-rc"
    tsm_test_mode() { return 1; }
    tsm_have() { [[ $1 == systemctl ]]; }
    tsm_timeout() { shift; "$@"; }
    _tsm_unit_state ssh.socket
  )
}
check "A1 active即使disabled算运行" active \
  "$(r31_unit_state active 0 disabled)"
check "A1 inactive+disabled判停用" disabled \
  "$(r31_unit_state inactive 3 disabled)"
check "A1 failed+masked判停用" disabled \
  "$(r31_unit_state failed 3 masked)"
check "A1 inactive+enabled判启用" enabled \
  "$(r31_unit_state inactive 3 enabled)"
check "A1 inactive+static判启用" enabled \
  "$(r31_unit_state inactive 3 static)"
check "A1 inactive+not-found" not-found \
  "$(r31_unit_state inactive 3 not-found)"
for r31_st in activating deactivating reloading unknown \
              maintenance garbage; do
  check "A1 $r31_st+disabled不判停用" unknown \
    "$(r31_unit_state "$r31_st" 3 disabled)"
  check "A1 $r31_st+masked不判停用" unknown \
    "$(r31_unit_state "$r31_st" 3 masked)"
done
check "A1 空输出+disabled不判停用" unknown \
  "$(r31_unit_state "" 1 disabled)"
check "A1 硬报错+disabled不判停用" unknown \
  "$(r31_unit_state "" 1 disabled)"
check "A1 超时(124空输出)+masked不判停用" unknown \
  "$(r31_unit_state "" 124 masked)"
check "A1 activating+enabled不判启用" unknown \
  "$(r31_unit_state activating 3 enabled)"
check "A1 多行输出不判停用" unknown \
  "$(r31_unit_state $'inactive\ndisabled' 3 disabled)"
# 消费端：activating+disabled 时共存判定按在场计，
# ssh.socket 声明不被忽略（unknown 走解析声明）。
printf 'activating' >"$TSM_STATE/fake-active"
printf '3' >"$TSM_STATE/fake-active-rc"
printf 'disabled' >"$TSM_STATE/fake-enabled"
rm -f "$TSM_STATE/fake-enabled-rc"
r31_consumer=$(
  tsm_test_mode() { return 1; }
  tsm_have() { return 0; }
  tsm_timeout() { shift; "$@"; }
  if _tsm_foreign_manager_present ufw ufw.service; then
    echo present
  else
    echo absent
  fi
)
check "A1 共存判定activating按在场" present "$r31_consumer"

# --- A2 ssh.socket 目录清单单数据源 ---
r31_prod_dirs=$(TSM_TEST_MODE=0 _tsm_guard_systemd_prod_search_dirs)
r31_sock_dirs=$(TSM_TEST_MODE=0 _tsm_ssh_socket_dirs)
check "A2 ssh.socket目录与guard清单一致" \
  "$(printf '%s' "$r31_prod_dirs" | tr '\n' ':'):" \
  "${r31_sock_dirs}:"
for r31_d in /etc/systemd/system.control \
             /run/systemd/system.control \
             /run/systemd/transient \
             /run/systemd/generator.early \
             /etc/systemd/system \
             /etc/systemd/system.attached \
             /run/systemd/system \
             /run/systemd/system.attached \
             /run/systemd/generator \
             /usr/local/lib/systemd/system \
             /usr/lib/systemd/system \
             /lib/systemd/system \
             /run/systemd/generator.late; do
  check_contains "A2 清单含 $r31_d" ":$r31_d:" \
    ":$r31_sock_dirs:"
done
# 结构断言防分叉：vhm-link 不再自带字面清单，
# guard 清单函数委托 common 单一数据源。
check_not_contains "A2 vhm-link无字面目录清单" \
  "/etc/systemd/system:/run/systemd/system" \
  "$(cat scripts/lib/vhm-link.sh)"
check_contains "A2 guard委托common清单" \
  "_tsm_systemd_prod_search_dirs" \
  "$(cat scripts/lib/guard.sh)"
# 功能样本：按生产清单顺序映射到 fixture 目录，
# control/transient/generator/attached/usr-local
# 各层 drop-in 公网改绑都须被看见。
r31_layers="control transient generator attached usrlocal"
for r31_layer in $r31_layers; do
  r31_root=$TSM_STATE/a2-$r31_layer
  mkdir -p "$r31_root/base" "$r31_root/$r31_layer/ssh.socket.d"
  printf '[Socket]\nListenStream=100.101.102.103:22\n' \
    >"$r31_root/base/ssh.socket"
  printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n' \
    >"$r31_root/$r31_layer/ssh.socket.d/rebind.conf"
  rc=0
  out_text=$(TSM_SSH_SOCKET_DIRS="$r31_root/$r31_layer:$r31_root/base" \
    TSM_TEST_UNIT_STATES="ssh.socket=enabled" \
    _tsm_ssh_socket_endpoints) || rc=$?
  check "A2 $r31_layer层drop-in公网改绑被看见" \
    "0.0.0.0|22" "$out_text"
done
# control 层本体遮蔽低层 tailnet 本体同样被看见。
r31_root=$TSM_STATE/a2-shadow
mkdir -p "$r31_root/control" "$r31_root/base"
printf '[Socket]\nListenStream=0.0.0.0:22\n' \
  >"$r31_root/control/ssh.socket"
printf '[Socket]\nListenStream=100.101.102.103:22\n' \
  >"$r31_root/base/ssh.socket"
out_text=$(TSM_SSH_SOCKET_DIRS="$r31_root/control:$r31_root/base" \
  TSM_TEST_UNIT_STATES="ssh.socket=enabled" \
  _tsm_ssh_socket_endpoints)
check "A2 control本体遮蔽被看见" "0.0.0.0|22" "$out_text"

# --- A3 audit/bootcheck 证据绑定 ---
r31_snap() { # generation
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
r31_confirmed_evidence() { # generation
  r31_snap "$1"
  local h
  h=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
  tsm_guard_write_state iptables 0 0 confirmed "" \
    0 0 0 "$1" "$h" ""
}
tsm_guard_install_boot_units >/dev/null 2>&1
r31_audit() {
  (
    tsm_systemd_available() { return 0; }
    tsm_guard_audit_check 0
  )
}
r31_bootcheck() {
  (
    tsm_guard_lock_intact() { return 0; }
    tsm_fw_foreign_goto_present() { return 1; }
    tsm_guard_bootcheck
  )
}
# 证据完好：audit 绿、bootcheck 0 且重应用路径走通。
r31_confirmed_evidence gen-31-a
rc=0; out_text=$(r31_audit 2>&1) || rc=$?
check "A3 证据完好audit绿" 0 "$rc"
rc=0; out_text=$(r31_bootcheck 2>&1) || rc=$?
check "A3 证据完好bootcheck绿" 0 "$rc"
# 四种形态：快照缺失/代次不符/哈希不符/字段全剥。
for r31_form in missing gen hash stripped; do
  r31_confirmed_evidence gen-31-a
  case $r31_form in
    missing) rm -f "$TSM_FW_SNAPSHOT" ;;
    gen) r31_snap gen-OLD
         # 代次不符但哈希按新快照重算，隔离代次维度
         h=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
         sed -i "s/^snapshot_sha256=.*/snapshot_sha256=$h/" \
           "$TSM_GUARD_STATE" ;;
    hash) printf '# tamper\n' >>"$TSM_FW_SNAPSHOT" ;;
    stripped)
      # tailnet_ports 空字段在场（第四十五轮追加2
      # 绑定字段；第四十六轮痕迹集含快照 generation，
      # 字段缺失的已锁状态直写 pending 会被防降级
      # 拒绝，夹具按现行口径带字段、只剥证据字段）
      printf 'backend=iptables\ndeadline_epoch=0\ntimer_pid=0\ntimer_kind=\nstatus=confirmed\ntailnet_ports=\n' \
        >"$TSM_GUARD_STATE"
      r31_snap ""
      sed -i '/^# generation=$/d' "$TSM_FW_SNAPSHOT" ;;
  esac
  rc=0; out_text=$(r31_audit 2>&1) || rc=$?
  check "A3 audit $r31_form rc2" 2 "$rc"
  check_contains "A3 audit $r31_form 有输出" "证据" "$out_text"
  rc=0; out_text=$(r31_bootcheck 2>&1) || rc=$?
  check "A3 bootcheck $r31_form 非零" 2 "$rc"
  check_contains "A3 bootcheck $r31_form 红字证据" \
    "证据" "$out_text"
  check_contains "A3 bootcheck $r31_form 仍重应用" \
    "锁定规则已完整存在" "$out_text"
done
# pending 证据内容不符 audit 同样 rc2（基线哈希）。
r31_snap gen-31-p
printf '' >"$TSM_GUARD_STATE.baseline"
chmod 600 "$TSM_GUARD_STATE.baseline"
r31_sh=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
r31_bh=$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")
r31_future=$(( $(date +%s) + 600 ))
sleep 30 &
r31_pid=$!
tsm_guard_write_state iptables "$r31_future" "$r31_pid" \
  pending test 1000000000 1000000000 100 gen-31-p \
  "$r31_sh" "$r31_bh"
rc=0; out_text=$(r31_audit 2>&1) || rc=$?
check "A3 pending证据完好audit只注意" 1 "$rc"
printf '100.64.0.2 50000 100.101.102.103 22 sshd\n' \
  >>"$TSM_GUARD_STATE.baseline"
rc=0; out_text=$(r31_audit 2>&1) || rc=$?
check "A3 pending基线哈希不符audit红" 2 "$rc"
kill "$r31_pid" 2>/dev/null || true
wait "$r31_pid" 2>/dev/null || true
tsm_guard_write_state iptables 0 0 unlocked "" >/dev/null 2>&1 || true

# --- A4 CI 签名门禁检查顺序 ---
r31_gate_repo=$TSM_STATE/a4-repo
mkdir -p "$r31_gate_repo/docs" "$r31_gate_repo/.github/scripts"
cp .github/scripts/verify-main-signatures.sh \
  "$r31_gate_repo/.github/scripts/"
(
  cd "$r31_gate_repo" || exit 1
  git init -q -b main
  git config user.name "Gate Test"
  git config user.email "gate@localhost"
  ssh-keygen -q -t ed25519 -N "" -f "$TSM_STATE/a4-key" \
    -C "gate-test"
  printf 'gate-test %s\n' "$(cat "$TSM_STATE/a4-key.pub")" \
    >docs/maintainer-allowed-signers
  echo base >f.txt
  git add f.txt
  git -c gpg.format=ssh -c user.signingkey="$TSM_STATE/a4-key" \
    -c commit.gpgsign=true commit -qm base
  git rev-parse HEAD >"$TSM_STATE/a4-base"
  echo next >>f.txt
  git add f.txt
  git -c gpg.format=ssh -c user.signingkey="$TSM_STATE/a4-key" \
    -c commit.gpgsign=true commit -qm next
  git rev-parse HEAD >"$TSM_STATE/a4-head"
)
r31_base=$(cat "$TSM_STATE/a4-base")
r31_head=$(cat "$TSM_STATE/a4-head")
r31_gate() { # BEFORE
  (cd "$r31_gate_repo" && BEFORE=$1 \
    bash .github/scripts/verify-main-signatures.sh \
    >/dev/null 2>&1)
}
rc=0; r31_gate "$r31_base" || rc=$?
check "A4 正常区间验签通过" 0 "$rc"
rc=0; r31_gate 0000000000000000000000000000000000000000 || rc=$?
check "A4 首推验HEAD通过" 0 "$rc"
rc=0; r31_gate deadbeefdeadbeefdeadbeefdeadbeefdeadbeef || rc=$?
check "A4 BEFORE不可fetch失败" 1 "$rc"
rc=0; r31_gate not-a-sha || rc=$?
check "A4 BEFORE畸形失败" 1 "$rc"
# 历史从未有 signers 的仓库：删 signers 形态与
# BEFORE 异常组合不得警告放行。
r31_nosign=$TSM_STATE/a4-nosign
mkdir -p "$r31_nosign/.github/scripts"
cp .github/scripts/verify-main-signatures.sh \
  "$r31_nosign/.github/scripts/"
(
  cd "$r31_nosign" || exit 1
  git init -q -b main
  git config user.name "Gate Test"
  git config user.email "gate@localhost"
  echo base >f.txt
  git add f.txt
  git commit -qm base
  git rev-parse HEAD >"$TSM_STATE/a4-nosign-base"
  echo next >>f.txt
  git add f.txt
  git commit -qm next
)
r31_ns_base=$(cat "$TSM_STATE/a4-nosign-base")
rc=0
(cd "$r31_nosign" && BEFORE=deadbeefdeadbeefdeadbeefdeadbeefdeadbeef \
  bash .github/scripts/verify-main-signatures.sh \
  >/dev/null 2>&1) || rc=$?
check "A4 无signers+BEFORE不可fetch失败" 1 "$rc"
rc=0
(cd "$r31_nosign" && BEFORE=not-a-sha \
  bash .github/scripts/verify-main-signatures.sh \
  >/dev/null 2>&1) || rc=$?
check "A4 无signers+BEFORE畸形失败" 1 "$rc"
rc=0
(cd "$r31_nosign" && BEFORE=$r31_ns_base \
  bash .github/scripts/verify-main-signatures.sh \
  >/dev/null 2>&1) || rc=$?
check "A4 无signers+正常BEFORE警告跳过不误杀" 0 "$rc"
# 首次引入 signers：BEFORE 树无、当前树有，引入
# 提交本身签名，合法路径不误杀。
(
  cd "$r31_nosign" || exit 1
  mkdir -p docs
  printf 'gate-test %s\n' "$(cat "$TSM_STATE/a4-key.pub")" \
    >docs/maintainer-allowed-signers
  git add docs/maintainer-allowed-signers
  git -c gpg.format=ssh -c user.signingkey="$TSM_STATE/a4-key" \
    -c commit.gpgsign=true commit -qm "introduce signers"
  git rev-parse HEAD~1 >"$TSM_STATE/a4-intro-before"
)
rc=0
(cd "$r31_nosign" && \
  BEFORE=$(cat "$TSM_STATE/a4-intro-before") \
  bash .github/scripts/verify-main-signatures.sh \
  >/dev/null 2>&1) || rc=$?
check "A4 首次引入signers合法通过" 0 "$rc"
# 未签名提交进区间仍失败（门禁本体不被顺序改动削弱）。
(
  cd "$r31_gate_repo" || exit 1
  echo unsigned >>f.txt
  git add f.txt
  git commit -qm unsigned
)
rc=0; r31_gate "$r31_head" || rc=$?
check "A4 未签名提交区间失败" 1 "$rc"

# --- B1 规则集必需集齐全 ---
r31_ipt_v4='-P INPUT DROP
-P FORWARD DROP
-N TSM-LOCK
-N TSM-FWD
-N DOCKER-USER
-A INPUT -j TSM-LOCK
-A FORWARD -j DOCKER-USER
-A TSM-LOCK -i lo -j ACCEPT
-A TSM-LOCK -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-LOCK -i tailscale0 -j ACCEPT
-A TSM-LOCK -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A TSM-LOCK -j DROP
-A DOCKER-USER -j TSM-FWD
-A TSM-FWD -i lo -j ACCEPT
-A TSM-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-FWD -i tailscale0 -j ACCEPT
-A TSM-FWD -i docker0 -j RETURN
-A TSM-FWD -i br-0123456789ab -j RETURN
-A TSM-FWD -j DROP'
r31_ipt_v6='-P INPUT DROP
-P FORWARD DROP
-N TSM-LOCK
-N TSM-FWD
-N DOCKER-USER
-A INPUT -j TSM-LOCK
-A FORWARD -j DOCKER-USER
-A TSM-LOCK -i lo -j ACCEPT
-A TSM-LOCK -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-LOCK -i tailscale0 -j ACCEPT
-A TSM-LOCK -p udp -m udp --sport 547 --dport 546 -j ACCEPT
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
-A TSM-FWD -j DROP'
r31_ipt_check() { # 规则文本 地址族
  local rc=0
  printf '%s\n' "$1" | tsm_audit_fw_rules_check \
    "br-0123456789ab" "$2" >/dev/null 2>&1 || rc=$?
  printf '%s' "$rc"
}
check "B1 ipt v4完整集通过" 0 "$(r31_ipt_check "$r31_ipt_v4" v4)"
check "B1 ipt v6完整集通过" 0 "$(r31_ipt_check "$r31_ipt_v6" v6)"
check "B1 ipt v4集按v6判不完整" 2 "$(r31_ipt_check "$r31_ipt_v4" v6)"
check "B1 ipt v6集按v4判不完整" 2 "$(r31_ipt_check "$r31_ipt_v6" v4)"
# 逐条删除必需规则（v4/v6、LOCK/FWD 两链）。
r31_del() { # 文本 删除模式
  printf '%s\n' "$1" | grep -v -- "$2"
}
for r31_pat in 'TSM-LOCK -i lo' 'TSM-LOCK -m conntrack' \
               'sport 67' 'TSM-FWD -i lo' \
               'TSM-FWD -m conntrack'; do
  check "B1 v4删[$r31_pat]不完整" 2 \
    "$(r31_ipt_check "$(r31_del "$r31_ipt_v4" "$r31_pat")" v4)"
done
for r31_pat in 'TSM-LOCK -i lo' 'TSM-LOCK -m conntrack' \
               'sport 547' 'destination-unreachable' \
               'packet-too-big' 'time-exceeded' \
               'parameter-problem' 'router-advertisement' \
               'neighbour-solicitation' \
               'neighbour-advertisement' \
               'TSM-FWD -i lo' 'TSM-FWD -m conntrack'; do
  check "B1 v6删[$r31_pat]不完整" 2 \
    "$(r31_ipt_check "$(r31_del "$r31_ipt_v6" "$r31_pat")" v6)"
done
# 合法变体不误拒：state 模块/顺序互换、数字 icmp 类型、
# ND 英式拼写变体。
r31_variant=$(printf '%s\n' "$r31_ipt_v6" | \
  sed 's/-m conntrack --ctstate ESTABLISHED,RELATED/-m state --state RELATED,ESTABLISHED/g; s/--icmpv6-type destination-unreachable/--icmpv6-type 1/; s/neighbour-solicitation/neighbor-solicitation/')
check "B1 v6合法变体不误拒" 0 "$(r31_ipt_check "$r31_variant" v6)"
# 无地址族参数（纯样本口径）：完整 v4/v6 均可，
# 两族必需集都不齐判不完整。
rc=0; printf '%s\n' "$r31_ipt_v4" | \
  tsm_audit_fw_rules_check "br-0123456789ab" >/dev/null 2>&1 || rc=$?
check "B1 无族参v4完整通过" 0 "$rc"
rc=0; printf '%s\n' "$r31_ipt_v6" | \
  tsm_audit_fw_rules_check "br-0123456789ab" >/dev/null 2>&1 || rc=$?
check "B1 无族参v6完整通过" 0 "$rc"
rc=0; printf '%s\n' "$(r31_del "$r31_ipt_v4" 'sport 67')" | \
  tsm_audit_fw_rules_check "br-0123456789ab" >/dev/null 2>&1 || rc=$?
check "B1 无族参缺DHCP不完整" 2 "$rc"

r31_nft='table inet tsm {
	chain input {
		type filter hook input priority -10; policy drop;
		iifname "lo" accept
		ct state established,related accept
		iifname "tailscale0" accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
		ip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "lo" return
		ct state established,related return
		iifname "tailscale0" accept
		iifname "docker0" return
		iifname "br-0123456789ab" return
		drop
	}
}'
r31_nft_check() {
  local rc=0
  printf '%s\n' "$1" | tsm_audit_nft_rules_check \
    "br-0123456789ab" >/dev/null 2>&1 || rc=$?
  printf '%s' "$rc"
}
check "B1 nft完整集通过" 0 "$(r31_nft_check "$r31_nft")"
for r31_pat in 'iifname "lo" accept' \
               'ct state established,related accept' \
               'udp sport 67' 'udp sport 547' \
               'destination-unreachable' 'nd-router-advert' \
               'iifname "lo" return' \
               'ct state established,related return'; do
  check "B1 nft删[$r31_pat]不完整" 2 \
    "$(r31_nft_check "$(r31_del "$r31_nft" "$r31_pat")")"
done
# icmpv6 类型拆多条/单类型逐条同样齐全不误拒；
# ND 类型缺一（集合内删一项）判不完整。
r31_nft_split=$(printf '%s\n' "$r31_nft" | \
  sed 's/meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept/meta l4proto ipv6-icmp icmpv6 type destination-unreachable accept\n\t\tmeta l4proto ipv6-icmp icmpv6 type { packet-too-big, time-exceeded, parameter-problem } accept/')
check "B1 nft icmp拆条不误拒" 0 "$(r31_nft_check "$r31_nft_split")"
r31_nft_nd_short=$(printf '%s\n' "$r31_nft" | \
  sed 's/nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert/nd-router-advert, nd-neighbor-solicit/')
check "B1 nft ND缺一类不完整" 2 "$(r31_nft_check "$r31_nft_nd_short")"
r31_nft_err_short=$(printf '%s\n' "$r31_nft" | \
  sed 's/destination-unreachable, packet-too-big, time-exceeded, parameter-problem/destination-unreachable, packet-too-big, time-exceeded/')
check "B1 nft icmp错误类缺一不完整" 2 \
  "$(r31_nft_check "$r31_nft_err_short")"

# hold 双后端同口径：nft hold 逐条删除判无效。
r31_hold='table inet tsmhold {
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
	chain forward {
		type filter hook forward priority -20; policy drop;
		iifname "lo" accept
		ct state established,related accept
		iifname "tailscale0" accept
		iifname "docker0" accept
		iifname "br-0123456789ab" accept
	}
}'
rc=0; printf '%s\n' "$r31_hold" | \
  tsm_nft_hold_valid "docker0 br-0123456789ab" || rc=$?
check "B1 nft hold完整集有效" 0 "$rc"
for r31_pat in 'udp sport 67' 'udp sport 547' \
               'destination-unreachable' 'nd-router-advert'; do
  rc=0; printf '%s\n' "$(r31_del "$r31_hold" "$r31_pat")" | \
    tsm_nft_hold_valid "docker0 br-0123456789ab" || rc=$?
  check "B1 nft hold删[$r31_pat]无效" 1 "$rc"
done
# input/forward 各删 lo/established 一处（首处）。
for r31_pat in 'iifname "lo" accept' \
               'ct state established,related accept'; do
  r31_short=$(printf '%s\n' "$r31_hold" | \
    awk -v p="$r31_pat" '!done && index($0,p) {done=1; next} {print}')
  rc=0; printf '%s\n' "$r31_short" | \
    tsm_nft_hold_valid "docker0 br-0123456789ab" || rc=$?
  check "B1 nft hold删首处[$r31_pat]无效" 1 "$rc"
done
# iptables hold 复用条件功能样本：假 iptables 记录
# 调用，完整 hold 复用（无 -F 重建），缺必需规则重建。
mkdir -p "$TSM_STATE/fakebin"
r31_fake_ipt=$TSM_STATE/fakebin/iptables
cat >"$r31_fake_ipt" <<'EOF2'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_IPT_LOG"
# 参数形如 -w 5 -S CHAIN / -w 5 -F CHAIN ...
shift 2
case $1 in
  -S)
    case $2 in
      INPUT|FORWARD) printf -- '-P %s DROP\n-A %s -j %s\n' \
        "$2" "$2" "$FAKE_HOLD_CHAIN" ;;
      *) cat "$FAKE_HOLD_FILE" ;;
    esac
    ;;
  -C) exit 1 ;;
esac
exit 0
EOF2
chmod +x "$r31_fake_ipt"
cp "$r31_fake_ipt" "$TSM_STATE/fakebin/ip6tables"
r31_hold_ipt_v4='-N TSM-HOLD
-A TSM-HOLD -i lo -j ACCEPT
-A TSM-HOLD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-HOLD -i tailscale0 -j ACCEPT
-A TSM-HOLD -p udp --sport 67 --dport 68 -j ACCEPT
-A TSM-HOLD -j DROP'
r31_hold_rebuilds() { # ipt名 父链 hold链 extras 内容
  local line
  line=$(_tsm_fw_hold_line "$1" "$2" "$3" "$4")
  printf '%s\n' "$5" >"$TSM_STATE/hold-content.txt"
  : >"$TSM_STATE/fake-ipt.log"
  FAKE_IPT_LOG=$TSM_STATE/fake-ipt.log \
  FAKE_HOLD_CHAIN=$3 \
  FAKE_HOLD_FILE=$TSM_STATE/hold-content.txt \
  PATH="$TSM_STATE/fakebin:$PATH" \
    bash -c "$line" >/dev/null 2>&1
  if grep -q -- '-F ' "$TSM_STATE/fake-ipt.log"; then
    echo rebuild
  else
    echo reuse
  fi
}
check "B1 ipt hold v4完整复用" reuse \
  "$(r31_hold_rebuilds iptables INPUT TSM-HOLD \
     '-p udp --sport 67 --dport 68 -j ACCEPT' \
     "$r31_hold_ipt_v4")"
check "B1 ipt hold v4缺lo重建" rebuild \
  "$(r31_hold_rebuilds iptables INPUT TSM-HOLD \
     '-p udp --sport 67 --dport 68 -j ACCEPT' \
     "$(r31_del "$r31_hold_ipt_v4" '-i lo')")"
check "B1 ipt hold v4缺DHCP重建" rebuild \
  "$(r31_hold_rebuilds iptables INPUT TSM-HOLD \
     '-p udp --sport 67 --dport 68 -j ACCEPT' \
     "$(r31_del "$r31_hold_ipt_v4" 'sport 67')")"
check "B1 ipt hold v4缺established重建" rebuild \
  "$(r31_hold_rebuilds iptables INPUT TSM-HOLD \
     '-p udp --sport 67 --dport 68 -j ACCEPT' \
     "$(r31_del "$r31_hold_ipt_v4" 'conntrack')")"
r31_hold_ipt_v6='-N TSM-HOLD
-A TSM-HOLD -i lo -j ACCEPT
-A TSM-HOLD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-HOLD -i tailscale0 -j ACCEPT
-A TSM-HOLD -p udp --sport 547 --dport 546 -j ACCEPT
-A TSM-HOLD -p ipv6-icmp --icmpv6-type destination-unreachable -j ACCEPT
-A TSM-HOLD -p ipv6-icmp --icmpv6-type packet-too-big -j ACCEPT
-A TSM-HOLD -p ipv6-icmp --icmpv6-type time-exceeded -j ACCEPT
-A TSM-HOLD -p ipv6-icmp --icmpv6-type parameter-problem -j ACCEPT
-A TSM-HOLD -s fe80::/10 -p ipv6-icmp --icmpv6-type router-advertisement -j ACCEPT
-A TSM-HOLD -s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-solicitation -j ACCEPT
-A TSM-HOLD -s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-advertisement -j ACCEPT
-A TSM-HOLD -j DROP'
r31_v6_extras='-s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-advertisement -j ACCEPT|-s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-solicitation -j ACCEPT|-s fe80::/10 -p ipv6-icmp --icmpv6-type router-advertisement -j ACCEPT|-p ipv6-icmp --icmpv6-type parameter-problem -j ACCEPT|-p ipv6-icmp --icmpv6-type time-exceeded -j ACCEPT|-p ipv6-icmp --icmpv6-type packet-too-big -j ACCEPT|-p ipv6-icmp --icmpv6-type destination-unreachable -j ACCEPT|-p udp --sport 547 --dport 546 -j ACCEPT'
check "B1 ipt hold v6完整复用" reuse \
  "$(r31_hold_rebuilds ip6tables INPUT TSM-HOLD \
     "$r31_v6_extras" "$r31_hold_ipt_v6")"
check "B1 ipt hold v6缺ND重建" rebuild \
  "$(r31_hold_rebuilds ip6tables INPUT TSM-HOLD \
     "$r31_v6_extras" \
     "$(r31_del "$r31_hold_ipt_v6" 'router-advertisement')")"
check "B1 ipt hold v6缺DHCPv6重建" rebuild \
  "$(r31_hold_rebuilds ip6tables INPUT TSM-HOLD \
     "$r31_v6_extras" \
     "$(r31_del "$r31_hold_ipt_v6" 'sport 547')")"
r31_hold_fwd='-N TSM-HOLD-FWD
-A TSM-HOLD-FWD -i lo -j ACCEPT
-A TSM-HOLD-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-HOLD-FWD -i tailscale0 -j ACCEPT
-A TSM-HOLD-FWD -i docker0 -j ACCEPT
-A TSM-HOLD-FWD -i br-0123456789ab -j ACCEPT
-A TSM-HOLD-FWD -j DROP'
check "B1 ipt hold-fwd完整复用" reuse \
  "$(r31_hold_rebuilds iptables FORWARD TSM-HOLD-FWD \
     '-i br-0123456789ab -j ACCEPT|-i docker0 -j ACCEPT' \
     "$r31_hold_fwd")"
check "B1 ipt hold-fwd缺established重建" rebuild \
  "$(r31_hold_rebuilds iptables FORWARD TSM-HOLD-FWD \
     '-i br-0123456789ab -j ACCEPT|-i docker0 -j ACCEPT' \
     "$(r31_del "$r31_hold_fwd" 'conntrack')")"

# --- C1 升级验签旅程与英文救援/升级 ---
# v0.3.1 起，旧安装经独立暂存目录验签后调用新安装器，
# 不再执行旧的原目录 Git 切换或覆盖安装侧信任文件。
r31_signer=$(cat docs/maintainer-allowed-signers)
r31_fingerprint=$(ssh-keygen -lf docs/maintainer-signing.pub | awk '{print $2}')
for r31_readme_path in README.md README.en.md; do
  r31_readme=$(cat "$r31_readme_path")
  if [[ $r31_readme_path == README.md ]]; then
    r31_lang=中文
    r31_install=$(awk '/^### 第 2 步：/,/^### 第 3 步：/' "$r31_readme_path")
    r31_upgrade=$(awk '/^## 升级/,/^## 卸载/' "$r31_readme_path")
  else
    r31_lang=英文
    r31_install=$(awk '/^## Install /,/^### Step 1 alternative:/' "$r31_readme_path")
    r31_upgrade=$(awk '/^## Upgrade/,/^## Support matrix/' "$r31_readme_path")
  fi
  check_contains "C1 ${r31_lang}升级使用独立安装器" \
    'install /opt/tailscale-vps-manager' "$r31_upgrade"
  check_contains "C1 ${r31_lang}升级链接完整迁移旅程" \
    'docs/程序安装与更新.md' "$r31_upgrade"
  check_contains "C1 ${r31_lang}公开指纹与公钥一致" "$r31_fingerprint" "$r31_readme"
  check_contains "C1 ${r31_lang}安装固定维护者公钥" "$r31_signer" "$r31_install"
  check_contains "C1 ${r31_lang}使用root私有暂存目录" \
    'STAGE=$(sudo mktemp -d /opt/.tvm-source.XXXXXXXX)' "$r31_install"
  check_contains "C1 ${r31_lang}暂存信任文件权限600" \
    'sudo chmod 600 "$STAGE/allowed_signers"' "$r31_install"
  check_contains "C1 ${r31_lang}用源码树外的公钥验签" \
    'gpg.ssh.allowedSignersFile="$STAGE/allowed_signers"' "$r31_install"
  check_contains "C1 ${r31_lang}独立源码安装到已有目录" \
    'sudo bash "$STAGE/source/run.sh" install /opt/tailscale-vps-manager' "$r31_install"
  r31_vpos=$(printf '%s\n' "$r31_install" | \
    grep -nF 'verify-tag "$TAG" &&' | head -1 | cut -d: -f1)
  r31_ipos=$(printf '%s\n' "$r31_install" | \
    grep -nF 'sudo bash "$STAGE/source/run.sh" install ' | head -1 | cut -d: -f1)
  if [[ -n $r31_vpos && -n $r31_ipos ]] && ((r31_vpos < r31_ipos)); then
    echo "ok - C1 ${r31_lang}先验签后执行安装器"
  else
    echo "FAIL - C1 ${r31_lang}先验签后执行安装器: verify=$r31_vpos install=$r31_ipos"
    fail=1
  fi
done
r31_program_doc=$(cat docs/程序安装与更新.md)
check_contains "C1 安装侧信任文件位于源码树外" \
  '/etc/tailscale-vps-manager/allowed_signers' "$r31_program_doc"
check_contains "C1 迁移不替换已有信任文件" \
  '不会自动替换已有信任文件' "$r31_program_doc"
check_contains "C1 英文救援含手动iptables恢复" \
  "iptables -P INPUT ACCEPT" "$(cat README.en.md)"
check_contains "C1 英文救援含ip6tables同口径" \
  "ip6tables -P INPUT ACCEPT" "$(cat README.en.md)"
check_contains "C1 英文救援含nft删表" \
  "nft delete table inet tsm" "$(cat README.en.md)"
check_contains "C1 英文救援含停用boot unit" \
  "systemctl disable --now tsm-guard-rollback" \
  "$(cat README.en.md)"

# --- C2 维护者首发清单与推送顺序 ---
r31_maint=$(cat docs/维护者签名.md)
for r31_kw in 作者改写 topics 真机 TSM_UPDATE_IMPLEMENTED \
              分段推送 逐提交签名 Private\ vulnerability \
              分支保护; do
  check_contains "C2 清单含[$r31_kw]" "$r31_kw" "$r31_maint"
done
check_contains "C2 数字对账命令" "git rev-list --count" \
  "$r31_maint"
check_contains "C2 占位作者时点数字" "88" "$r31_maint"
check_contains "C2 开关名与代码一致" \
  "TSM_UPDATE_IMPLEMENTED=1" "$(cat scripts/lib/update.sh)"
# allowed-signers 尚不存在的声明与仓库现状一致。
if [[ ! -e docs/maintainer-allowed-signers ]]; then
  check_contains "C2 signers未落盘声明" "尚无维护者签名钥匙" \
    "$r31_maint"
else
  echo "ok - C2 signers已落盘（声明随之更新）"
fi

# --- 第32轮小修：31轮复审残留4点 ---
# A3 pending bootcheck 证据绑定：未到期 pending 重
# 应用方向不变（仍重应用+重新武装、不回滚不砖），
# 但证据全剥/快照缺失/代次哈希双不符须红字非零，
# 不再 rc=0 报干净。证据完好 pending 不误报。
r32_pending_evidence() { # generation
  r31_snap "$1"
  printf '' >"$TSM_GUARD_STATE.baseline"
  chmod 600 "$TSM_GUARD_STATE.baseline"
  local sh bh future
  sh=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
  bh=$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")
  future=$(( $(date +%s) + 600 ))
  tsm_guard_write_state iptables "$future" 0 pending \
    test 1000000000 1000000000 100 "$1" "$sh" "$bh"
}
r32_bootcheck_pending() {
  (
    tsm_guard_lock_intact() { return 0; }
    tsm_fw_foreign_goto_present() { return 1; }
    tsm_confirm_ss_established() {
      printf 'Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n'
    }
    export TSM_GUARD_TIMER_CMD=$TSM_STATE/r32-timer
    tsm_guard_bootcheck
  )
}
printf '#!/usr/bin/env bash\nsleep 30\n' >"$TSM_STATE/r32-timer"
chmod +x "$TSM_STATE/r32-timer"
r32_pending_evidence gen-32-p
rc=0; out_text=$(r32_bootcheck_pending 2>&1) || rc=$?
check "32 A3 pending证据完好bootcheck绿" 0 "$rc"
check "32 A3 pending证据完好仍pending" pending \
  "$(tsm_guard_read status)"
for r32_form in missing stripped double; do
  r32_pending_evidence gen-32-p
  case $r32_form in
    missing) rm -f "$TSM_FW_SNAPSHOT" ;;
    stripped)
      printf 'backend=iptables\ndeadline_epoch=%s\ntimer_pid=0\ntimer_kind=test\nstatus=pending\n' \
        "$(( $(date +%s) + 600 ))" >"$TSM_GUARD_STATE"
      r31_snap ""
      sed -i '/^# generation=$/d' "$TSM_FW_SNAPSHOT" ;;
    double)
      # 代次与哈希双不符：换快照代次且不更新记录哈希
      r31_snap gen-OLD ;;
  esac
  rc=0; out_text=$(r32_bootcheck_pending 2>&1) || rc=$?
  check "32 A3 pending bootcheck $r32_form 非零" 2 "$rc"
  check_contains "32 A3 pending bootcheck $r32_form 红字证据" \
    "证据" "$out_text"
  check_contains "32 A3 pending bootcheck $r32_form 仍重应用" \
    "重新武装" "$out_text"
  check "32 A3 pending bootcheck $r32_form 不砖仍pending" \
    pending "$(tsm_guard_read status)"
done
tsm_guard_write_state iptables 0 0 unlocked "" >/dev/null 2>&1 || true

# B1 nft forward 必需规则位置：drop 之后的必需/
# tailnet/网桥规则永不生效，不计数判不完整，与
# iptables TSM-FWD 对称；drop 前齐全不误拒。
r32_nft_after_drop=$(printf '%s\n' "$r31_nft" | awk '
  /iifname "lo" return/ { lo=$0; next }
  /ct state established,related return/ { est=$0; next }
  /^\t\tdrop$/ { print; print lo; print est; print; next }
  { print }')
check "32 B1 nft forward必需在drop后不完整" 2 \
  "$(r31_nft_check "$r32_nft_after_drop")"
r32_nft_ts_after=$(printf '%s\n' "$r31_nft" | awk '
  /chain forward/ { fwd=1 }
  fwd && /iifname "tailscale0" accept/ { ts=$0; next }
  /^\t\tdrop$/ { print; print ts; print; next }
  { print }')
check "32 B1 nft forward tailnet在drop后不完整" 2 \
  "$(r31_nft_check "$r32_nft_ts_after")"
r32_nft_br_after=$(printf '%s\n' "$r31_nft" | awk '
  /iifname "br-0123456789ab" return/ { br=$0; next }
  /^\t\tdrop$/ { print; print br; print; next }
  { print }')
check "32 B1 nft forward网桥在drop后不完整" 2 \
  "$(r31_nft_check "$r32_nft_br_after")"
# input 链同类：裸 drop 之后的必需规则同样不计数。
r32_nft_in_after=$(printf '%s\n' "$r31_nft" | awk '
  /chain input/ { inp=1 }
  /chain forward/ { inp=0 }
  inp && /iifname "lo" accept/ && !done { lo=$0; done=1; print "\t\tdrop"; next }
  inp && /^\t\}$/ && !ins { print lo; print; ins=1; next }
  { print }')
check "32 B1 nft input必需在drop后不完整" 2 \
  "$(r31_nft_check "$r32_nft_in_after")"
check "32 B1 nft完整集位置正常不误拒" 0 \
  "$(r31_nft_check "$r31_nft")"
# hold 双后端同口径：nft hold 含裸 drop 判无效
# （必需规则在 drop 后不复用），ipt hold 必需在
# DROP 后（双 DROP/链尾非 DROP）走重建。
r32_hold_drop=$(printf '%s\n' "$r31_hold" | awk '
  /iifname "lo" accept/ && ++n==2 { print "\t\tdrop" }
  { print }')
rc=0; printf '%s\n' "$r32_hold_drop" | \
  tsm_nft_hold_valid "docker0 br-0123456789ab" || rc=$?
check "32 B1 nft hold含drop无效" 1 "$rc"
r32_hold_fwd_after='-N TSM-HOLD-FWD
-A TSM-HOLD-FWD -j DROP
-A TSM-HOLD-FWD -i lo -j ACCEPT
-A TSM-HOLD-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A TSM-HOLD-FWD -i tailscale0 -j ACCEPT
-A TSM-HOLD-FWD -i docker0 -j ACCEPT
-A TSM-HOLD-FWD -i br-0123456789ab -j ACCEPT
-A TSM-HOLD-FWD -j DROP'
check "32 B1 ipt hold-fwd必需在DROP后重建" rebuild \
  "$(r31_hold_rebuilds iptables FORWARD TSM-HOLD-FWD \
     '-i br-0123456789ab -j ACCEPT|-i docker0 -j ACCEPT' \
     "$r32_hold_fwd_after")"

# A1 nftables.service 共存认 unknown：activating/
# 超时等 unknown 状态 + enabled 须发共存警告，
# 不再只认 active|enabled；明确 disabled 不警告。
r32_nftsvc() { # unit状态
  (
    tsm_have() { return 1; }
    _tsm_unit_state() {
      if [[ $1 == nftables.service ]]; then
        printf '%s' "$R32_UNIT_STATE"
      else
        printf 'disabled'
      fi
    }
    export R32_UNIT_STATE=$1
    _tsm_foreign_fw_managers
  )
}
check_contains "32 A1 nftables unknown共存警告" \
  "nftables.service" "$(r32_nftsvc unknown)"
check_contains "32 A1 nftables enabled共存警告" \
  "nftables.service" "$(r32_nftsvc enabled)"
check_contains "32 A1 nftables active共存警告" \
  "nftables.service" "$(r32_nftsvc active)"
check_not_contains "32 A1 nftables disabled不警告" \
  "nftables.service" "$(r32_nftsvc disabled)"
check_not_contains "32 A1 nftables not-found不警告" \
  "nftables.service" "$(r32_nftsvc not-found)"

# A4 空/未设置 BEFORE fail-closed：首推口径只认
# 全零 SHA，空值不得当首推只验 HEAD 放行。
rc=0
(cd "$r31_nosign" && BEFORE="" \
  bash .github/scripts/verify-main-signatures.sh \
  >/dev/null 2>&1) || rc=$?
check "32 A4 空BEFORE失败" 1 "$rc"
rc=0
(cd "$r31_nosign" && env -u BEFORE \
  bash .github/scripts/verify-main-signatures.sh \
  >/dev/null 2>&1) || rc=$?
check "32 A4 未设置BEFORE失败" 1 "$rc"
rc=0
(cd "$r31_nosign" && \
  BEFORE=0000000000000000000000000000000000000000 \
  bash .github/scripts/verify-main-signatures.sh \
  >/dev/null 2>&1) || rc=$?
check "32 A4 全零BEFORE首推口径不误杀" 0 "$rc"
rc=0; r31_gate 0000000000000000000000000000000000000000 || rc=$?
check "32 A4 全零BEFORE未签名HEAD仍失败" 1 "$rc"

rm -rf "$TSM_STATE"
if ((fail)); then
  echo "test-round31: 有失败断言"
  exit 1
fi
echo "test-round31: 全部通过"
