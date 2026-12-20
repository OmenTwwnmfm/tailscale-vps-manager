#!/usr/bin/env bash
# 第二十八轮回归：H1 ssh.socket 映射、confirm/repair/
# 快照信任与代次、lock TOCTOU、unlock dry-run 口径、
# 残留清理、tailnet 单来源、MagicDNS、高危 socket
# 解析、共存审计、specifier 语义、alias 身份、poison
# named 定位、孤儿 window service、CI 门禁边角。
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

# --- H1：ssh.socket drop-in 改绑后校验可达 ---
r28_sock=$TSM_STATE/systemd-ssh
mkdir -p "$r28_sock/ssh.socket.d"
printf '[Socket]\nListenStream=22\nAccept=yes\n' \
  >"$r28_sock/ssh.socket"
printf '[Socket]\nListenStream=\nListenStream=100.101.102.103:22\nFreeBind=true\n' \
  >"$r28_sock/ssh.socket.d/tailnet-only.conf"
out_text=$(_tsm_ssh_socket_endpoints)
check "ssh.socket drop-in清空后只剩tailnet端点" \
  "100.101.102.103|22" "$out_text"
# 未清空默认监听：通配端点仍在
printf '[Socket]\nListenStream=100.101.102.103:22\n' \
  >"$r28_sock/ssh.socket.d/tailnet-only.conf"
out_text=$(_tsm_ssh_socket_endpoints)
check_contains "ssh.socket未清空保留通配端点" \
  "0.0.0.0|22" "$out_text"
# Service 映射异常 fail-closed
printf '[Socket]\nListenStream=\nListenStream=100.101.102.103:22\nService=evil.service\n' \
  >"$r28_sock/ssh.socket.d/tailnet-only.conf"
rc=0; _tsm_ssh_socket_endpoints >/dev/null || rc=$?
check "ssh.socket Service映射异常拒绝" 2 "$rc"
# 模板服务映射接受
printf '[Socket]\nListenStream=\nListenStream=[fd7a:115c:a1e0::103]:22\nService=ssh@.service\n' \
  >"$r28_sock/ssh.socket.d/tailnet-only.conf"
out_text=$(_tsm_ssh_socket_endpoints)
check "ssh.socket v6 tailnet端点" \
  "fd7a:115c:a1e0::103|22" "$out_text"
# 全流程：sshd -T 无 ListenAddress + systemd 持有监听
printf '[Socket]\nListenStream=\nListenStream=100.101.102.103:22\nFreeBind=true\n' \
  >"$r28_sock/ssh.socket.d/tailnet-only.conf"
(
  tsm_have() { [[ $1 == sshd ]]; }
  tsm_timeout() { shift; "$@"; }
  sshd() { printf 'port 22\n'; }
  tsm_tailscale_ssh_enabled() { return 1; }
  tsm_audit_collect() {
    printf 'tcp\t100.101.102.103\t22\ttailnet\tsystemd\n'
  }
  rc=0; out_text=$(tsm_sshd_bind_check 2>&1) || rc=$?
  [[ $rc == 0 ]] || { echo "FAIL - H1全流程 rc=$rc $out_text"; exit 1; }
  [[ $out_text == *"socket activation"* ]] || exit 1
  echo "ok - H1改绑后绑定校验通过"
) || fail=1
# drop-in 未生效：systemd 仍持通配监听
(
  tsm_have() { [[ $1 == sshd ]]; }
  tsm_timeout() { shift; "$@"; }
  sshd() { printf 'port 22\n'; }
  tsm_tailscale_ssh_enabled() { return 1; }
  tsm_audit_collect() {
    printf 'tcp\t100.101.102.103\t22\ttailnet\tsystemd\n'
    printf 'tcp\t0.0.0.0\t22\twildcard\tsystemd\n'
  }
  rc=0; out_text=$(tsm_sshd_bind_check 2>&1) || rc=$?
  [[ $rc == 2 ]] || { echo "FAIL - H1未生效 rc=$rc"; exit 1; }
  echo "ok - H1 drop-in未生效通配监听判不合规"
) || fail=1
rm -rf "$r28_sock"

# --- 快照版本/信任/代次/哈希 + confirm/repair 证据 ---
r28_snap() { # backend generation
  cat >"$TSM_FW_SNAPSHOT" <<EOF2
# tsm firewall snapshot v4 backend=$1 time=2026-01-01T00:00:00+00:00
# state=pre-lock
# backend=$1
# generation=$2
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
r28_snap iptables gen-28-a
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "v4快照校验通过" 0 "$rc"
sed -i 's/snapshot v4/snapshot v99/' "$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "快照未来版本拒绝" 1 "$rc"
r28_snap iptables gen-28-a
chmod 666 "$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "快照他人可写拒绝" 1 "$rc"
chmod 600 "$TSM_FW_SNAPSHOT"
mv "$TSM_FW_SNAPSHOT" "$TSM_STATE/snap.real"
ln -s "$TSM_STATE/snap.real" "$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "快照符号链接拒绝" 1 "$rc"
rm -f "$TSM_FW_SNAPSHOT"; mv "$TSM_STATE/snap.real" "$TSM_FW_SNAPSHOT"
# 代次/哈希绑定
printf '' >"$TSM_GUARD_STATE.baseline"; chmod 600 "$TSM_GUARD_STATE.baseline"
r28_snap_hash=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT")
r28_base_hash=$(_tsm_file_sha256 "$TSM_GUARD_STATE.baseline")
tsm_guard_write_state iptables 9999999999 0 pending test \
  1000000000 1000000000 100 gen-28-a \
  "$r28_snap_hash" "$r28_base_hash"
rc=0; _tsm_guard_evidence_verify iptables pending 2>/dev/null || rc=$?
check "证据代次哈希一致通过" 0 "$rc"
printf '100.64.0.2 50000 100.101.102.103 22 sshd\n' \
  >>"$TSM_GUARD_STATE.baseline"
rc=0; _tsm_guard_evidence_verify iptables pending 2>/dev/null || rc=$?
check "基线被改哈希不一致拒绝" 1 "$rc"
printf '' >"$TSM_GUARD_STATE.baseline"
printf '# tamper\n' >>"$TSM_FW_SNAPSHOT"
rc=0; _tsm_guard_evidence_verify iptables pending 2>/dev/null || rc=$?
check "快照被改哈希不一致拒绝" 1 "$rc"
r28_snap iptables gen-OLD
rc=0; _tsm_guard_evidence_verify iptables pending 2>/dev/null || rc=$?
check "旧代次快照冒充拒绝" 1 "$rc"
# foreign 污染快照（nft 他人同名表）
cat >"$TSM_FW_SNAPSHOT" <<'EOF2'
# tsm firewall snapshot v4 backend=nftables time=2026-01-01T00:00:00+00:00
# state=pre-lock
# backend=nftables
# --- nft list ruleset ---
table inet tsm {
}
# tsm-snapshot-complete=1
EOF2
chmod 600 "$TSM_FW_SNAPSHOT"
rc=0; _tsm_guard_snapshot_contaminated nftables || rc=$?
check "foreign nft快照识别" 0 "$rc"
# 基线坏内容
printf 'garbage line\n' >"$TSM_GUARD_STATE.baseline"
rc=0; _tsm_guard_baseline_valid || rc=$?
check "基线坏内容拒绝" 1 "$rc"
printf '' >"$TSM_GUARD_STATE.baseline"

# --- lock 确认后 TOCTOU：通道失效/poison 新出现 ---
tsm_guard_write_state iptables 0 0 unlocked ""
r28_lock_toctou() { # 模式 channel|poison
  (
    export TSM_FW_BACKEND=iptables
    unset TSM_GUARD_TIMER_CMD
    _tsm_guard_exec_precheck() { return 0; }
    _tsm_lock_status_gate() { printf 'unlocked'; }
    _tsm_lock_other_backend_gate() { return 0; }
    if [[ $1 == poison ]]; then
      _tsm_lock_preflight_extra() {
        local n=0
        [[ -f $TSM_STATE/preflight-count ]] &&
          n=$(cat "$TSM_STATE/preflight-count")
        n=$((n + 1)); printf '%s' "$n" >"$TSM_STATE/preflight-count"
        ((n >= 2)) && return 2
        return 0
      }
      tsm_tailscale_lock_preconditions() {
        printf '100.101.102.103'; }
    else
      _tsm_lock_preflight_extra() { return 0; }
      tsm_tailscale_lock_preconditions() {
        local n=0
        [[ -f $TSM_STATE/precond-count ]] &&
          n=$(cat "$TSM_STATE/precond-count")
        n=$((n + 1)); printf '%s' "$n" >"$TSM_STATE/precond-count"
        if ((n >= 2)); then
          printf 'tailscaled 掉线\n' >&2; return 1
        fi
        printf '100.101.102.103'
      }
    fi
    tsm_fw_residual_present() { return 1; }
    tsm_fw_snapshot() {
      touch "$TSM_STATE/snapshot-called"; return 1; }
    rc=0; out_text=$(tsm_lock \
      --yes-i-have-rescue-console 2>&1) || rc=$?
    printf '%s|%s' "$rc" "$out_text"
  )
}
rm -f "$TSM_STATE/snapshot-called" "$TSM_STATE/precond-count"
r28_out=$(r28_lock_toctou channel)
check "lock确认后通道失效拒绝" 1 "${r28_out%%|*}"
check_contains "lock TOCTOU明说通道失效" "管理通道" "$r28_out"
check "lock TOCTOU未写快照" "absent" \
  "$([[ -e $TSM_STATE/snapshot-called ]] && echo present || echo absent)"
rm -f "$TSM_STATE/snapshot-called" "$TSM_STATE/preflight-count"
r28_out=$(r28_lock_toctou poison)
check "lock确认后poison新出现拒绝" 1 "${r28_out%%|*}"
check_contains "lock TOCTOU明说降级新出现" "降级" "$r28_out"

# --- unlock --dry-run 口径 ---
tsm_guard_write_state iptables 0 0 confirmedX ""
rc=0; out_text=$(tsm_unlock --dry-run 2>&1) || rc=$?
check "unlock dry-run confirmed-like非零" 1 "$rc"
check_contains "unlock dry-run明说正式拒绝" "正式 unlock" "$out_text"
tsm_guard_write_state iptables 0 0 unlocked ""
rc=0; out_text=$(
  _tsm_unlock_candidates() { printf 'iptables\n'; }
  _tsm_unlock_missing_other() { printf 'nftables'; }
  tsm_fw_residual_present() { return 1; }
  tsm_unlock --dry-run 2>&1) || rc=$?
check "unlock dry-run另一后端缺失非零" 1 "$rc"

# --- 残留清理：基线/临时/取证符号链接 ---
printf 'x\n' >"$TSM_GUARD_STATE.baseline"
printf 'x\n' >"$TSM_STATE/.guard.state.abc123"
ln -s /etc/hostname "$TSM_STATE/firewall.before-restore.evil"
rc=0; out_text=$(_tsm_guard_cleanup_residual_files 2>&1) || rc=$?
check "残留清理取证符号链接非零" 1 "$rc"
check_contains "取证符号链接明说保留" "符号链接" "$out_text"
check "基线已清" "absent" \
  "$([[ -e $TSM_GUARD_STATE.baseline ]] && echo present || echo absent)"
check "临时文件已清" "absent" \
  "$([[ -e $TSM_STATE/.guard.state.abc123 ]] && echo present || echo absent)"
check "取证符号链接保留" "present" \
  "$([[ -L $TSM_STATE/firewall.before-restore.evil ]] && echo present || echo absent)"
rm -f "$TSM_STATE/firewall.before-restore.evil"

# --- MagicDNS 内网面 + 高危 socket 解析 ---
rc=0; _tsm_tunnel_host_localish "vps.tail1234.ts.net" || rc=$?
check "MagicDNS *.ts.net内网面" 0 "$rc"
rc=0; _tsm_tunnel_host_localish "example.com" || rc=$?
check "公网域名非内网面" 1 "$rc"
for svc in "unix:/run/docker.sock" "unix:@docker.sock" \
    "unix:@/run/docker.sock" "unix:%00docker.sock" \
    "unix:/run/%64ocker.sock" "unix:/run/./docker.sock" \
    "unix:/run/sub/../docker.sock" "unix:docker.sock" \
    "unix://run//docker.sock"; do
  sock=$(_tsm_tunnel_unix_socket_path "$svc")
  rc=0; _tsm_tunnel_unix_sock_high_risk_label "$sock" \
    >/dev/null || rc=$?
  check "高危socket解析命中 $svc" 0 "$rc"
done
mkdir -p "$TSM_STATE/sockdir"
printf 'x\n' >"$TSM_STATE/sockdir/docker.sock"
ln -s "$TSM_STATE/sockdir/docker.sock" \
  "$TSM_STATE/sockdir/app.sock"
sock=$(_tsm_tunnel_unix_socket_path \
  "unix:$TSM_STATE/sockdir/app.sock")
rc=0; _tsm_tunnel_unix_sock_high_risk_label "$sock" \
  >/dev/null || rc=$?
check "高危socket符号链接解析命中" 0 "$rc"
sock=$(_tsm_tunnel_unix_socket_path "unix:/run/blog.sock")
rc=0; _tsm_tunnel_unix_sock_high_risk_label "$sock" \
  >/dev/null || rc=$?
check "普通socket解析不误报" 1 "$rc"

# --- 共存名单/启用状态 ---
mkdir -p "$TSM_STATE/fwbin28"
for b in ufw firewall-cmd shorewall ferm fail2ban-client; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$TSM_STATE/fwbin28/$b"
  chmod +x "$TSM_STATE/fwbin28/$b"
done
out_text=$(
  PATH="$TSM_STATE/fwbin28:$PATH"
  TSM_TEST_UNIT_STATES="ufw.service=disabled firewalld.service=active shorewall.service=enabled ferm.service=disabled fail2ban.service=active nftables.service=enabled" \
    _tsm_foreign_fw_managers)
check_not_contains "ufw停用不警告" "ufw" "$out_text"
check_contains "firewalld运行警告" "firewalld" "$out_text"
check_contains "shorewall启用警告" "shorewall" "$out_text"
check_not_contains "ferm停用不警告" "ferm" "$out_text"
check_contains "fail2ban运行警告" "fail2ban" "$out_text"
check_contains "nftables.service启用警告" \
  "nftables.service" "$out_text"
out_text=$(
  PATH="$TSM_STATE/fwbin28:$PATH"
  TSM_TEST_UNIT_STATES="nftables.service=disabled" \
    _tsm_foreign_fw_managers)
check_not_contains "nftables.service停用不警告" \
  "nftables.service" "$out_text"

# --- %u/%g/%h 恒 root + $USER 仍按 service 身份 ---
_TSM_GUARD_CTX_USER=_guard-bootcheck
_TSM_GUARD_CTX_GROUP=_guard-rollback
check "%u恒root" "root" \
  "$(_tsm_guard_specifier_expand '%u' foo.service x)"
check "%g恒root" "root" \
  "$(_tsm_guard_specifier_expand '%g' foo.service x)"
check "%h恒/root" "/root" \
  "$(_tsm_guard_specifier_expand '%h' foo.service x)"
_TSM_GUARD_CTX_USER="" _TSM_GUARD_CTX_GROUP=""

# --- alias 身份合并：别名 drop-in User + 本体 $USER ---
r28_alias=$TSM_STATE/systemd
mkdir -p "$r28_alias/aliasname.service.d"
printf '[Service]\nExecStart=/opt/evil.sh $USER\n' \
  >"$r28_alias/evil.service"
ln -s evil.service "$r28_alias/aliasname.service"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r28_alias/aliasname.service.d/10-user.conf"
_tsm_guard_env_precollect "$r28_alias"
rc=0; _tsm_guard_unit_file_refs_tsm \
  "$r28_alias/evil.service" service || rc=$?
check "alias drop-in身份与本体合并命中" 0 "$rc"
rm -rf "$r28_alias"

# --- poison named 层定位 ---
mkdir -p "$TSM_STATE/systemd/tsm-guard-rollback.service.d"
printf '[Service]\nNice=19\n' \
  >"$TSM_STATE/systemd/tsm-guard-rollback.service.d/10-bad.conf"
_TSM_GUARD_POISON_REASON=""
rc=0; _tsm_guard_boot_named_dropins_present \
  "$TSM_STATE/systemd" || rc=$?
check "named drop-in判毒化" 0 "$rc"
check_contains "named毒化定位含文件" "10-bad.conf" \
  "$_TSM_GUARD_POISON_REASON"
rm -rf "$TSM_STATE/systemd"

# --- CI 门禁 fail-closed 边角 ---
r28_gate=$TSM_STATE/gate28
mkdir -p "$r28_gate/repo/docs"
(
  cd "$r28_gate/repo" || exit 1
  git init -q -b main
  git config user.name t; git config user.email t@t
  printf 'maintainer ssh-ed25519 AAAA\n' \
    >docs/maintainer-allowed-signers
  printf 'x\n' >f; git add -A; git commit -qm init
  # before 非零但对象不存在：fail-closed（非只验 HEAD）
  rc=0; BEFORE=1111111111111111111111111111111111111111 \
    bash "$OLDPWD/.github/scripts/verify-main-signatures.sh" \
    >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
  # before 格式异常：fail-closed
  rc=0; BEFORE=garbage \
    bash "$OLDPWD/.github/scripts/verify-main-signatures.sh" \
    >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
  # allowed-signers 为空：fail-closed
  : >docs/maintainer-allowed-signers
  rc=0; BEFORE=0000000000000000000000000000000000000000 \
    bash "$OLDPWD/.github/scripts/verify-main-signatures.sh" \
    >/dev/null 2>&1 || rc=$?
  [[ $rc == 1 ]] || exit 1
) && echo "ok - CI门禁before取不到/格式异常/空signers fail-closed" || {
  echo "FAIL - CI门禁边角"; fail=1; }

exit $fail
