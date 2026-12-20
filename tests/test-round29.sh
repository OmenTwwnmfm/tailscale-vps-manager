#!/usr/bin/env bash
# 第二十九轮回归：停用 ssh.socket、别名优先级、
# systemd 全端口、证据标记、单来源降级、大写百分号、
# 共存边界、alias winner、named 多报、孤儿 SUB、
# 版本/experimental、附件校验行、签名门禁删文件。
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

# --- H1 停用 ssh.socket ---
r29_sock=$TSM_STATE/systemd-ssh
mkdir -p "$r29_sock"
printf '[Socket]\nListenStream=22\n' >"$r29_sock/ssh.socket"
rc=0
out_text=$(TSM_TEST_UNIT_STATES="ssh.socket=disabled" \
  _tsm_ssh_socket_endpoints) || rc=$?
check "停用ssh.socket声明忽略rc" 3 "$rc"
check "停用ssh.socket无端点输出" "" "$out_text"
rc=0
out_text=$(TSM_TEST_UNIT_STATES="ssh.socket=enabled" \
  _tsm_ssh_socket_endpoints) || rc=$?
check "启用未启动按声明判" "0.0.0.0|22" "$out_text"
# 停用 + sshd tailnet ListenAddress 全流程通过
(
  export TSM_TEST_UNIT_STATES="ssh.socket=disabled"
  tsm_have() { [[ $1 == sshd ]]; }
  tsm_timeout() { shift; "$@"; }
  sshd() { printf 'listenaddress 100.101.102.103:22\n'; }
  tsm_tailscale_ssh_enabled() { return 1; }
  tsm_audit_collect() {
    printf 'tcp\t100.101.102.103\t22\ttailnet\tsshd\n'
  }
  rc=0; out_text=$(tsm_sshd_bind_check 2>&1) || rc=$?
  [[ $rc == 0 ]] || { echo "FAIL - 停用socket走sshd_config rc=$rc $out_text"; exit 1; }
  echo "ok - 停用socket走sshd_config出路可达"
) || fail=1
# 停用 + tailnet drop-in + 无 ListenAddress 不合规
mkdir -p "$r29_sock/ssh.socket.d"
printf '[Socket]\nListenStream=\nListenStream=100.101.102.103:22\n' \
  >"$r29_sock/ssh.socket.d/tailnet-only.conf"
(
  export TSM_TEST_UNIT_STATES="ssh.socket=disabled"
  tsm_have() { [[ $1 == sshd ]]; }
  tsm_timeout() { shift; "$@"; }
  sshd() { printf 'port 22\n'; }
  tsm_tailscale_ssh_enabled() { return 1; }
  tsm_audit_collect() {
    printf 'tcp\t100.101.102.103\t22\ttailnet\tsystemd\n'
  }
  rc=0; tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
  [[ $rc == 2 ]] || { echo "FAIL - 停用socket改绑不满足合规 rc=$rc"; exit 1; }
  echo "ok - 停用socket改绑不满足合规"
) || fail=1
rm -rf "$r29_sock"

# --- 别名目录优先级 ---
r29_high=$TSM_STATE/high r29_low=$TSM_STATE/low
mkdir -p "$r29_high" "$r29_low"
printf '[Socket]\nListenStream=100.101.102.103:22\n' \
  >"$r29_high/sshd.socket"
printf '[Socket]\nListenStream=22\n' >"$r29_low/ssh.socket"
out_text=$(TSM_SSH_SOCKET_DIRS="$r29_high:$r29_low" \
  TSM_TEST_UNIT_STATES="sshd.socket=enabled ssh.socket=disabled" \
  _tsm_ssh_socket_endpoints)
check "别名高优先级本体胜出" "100.101.102.103|22" "$out_text"
# 两名不同文件都启用：合并判公网
out_text=$(TSM_SSH_SOCKET_DIRS="$r29_high:$r29_low" \
  TSM_TEST_UNIT_STATES="sshd.socket=enabled ssh.socket=enabled" \
  _tsm_ssh_socket_endpoints)
check_contains "两名不同文件合并端点" "0.0.0.0|22" "$out_text"
check_contains "两名不同文件合并tailnet" \
  "100.101.102.103|22" "$out_text"
rm -rf "$r29_high" "$r29_low"

# --- systemd 全端口核对 ---
r29_sock=$TSM_STATE/systemd-ssh
mkdir -p "$r29_sock/ssh.socket.d"
printf '[Socket]\nListenStream=22\n' >"$r29_sock/ssh.socket"
printf '[Socket]\nListenStream=\nListenStream=100.101.102.103:22\n' \
  >"$r29_sock/ssh.socket.d/tailnet-only.conf"
(
  tsm_have() { [[ $1 == sshd ]]; }
  tsm_timeout() { shift; "$@"; }
  sshd() { printf 'port 22\n'; }
  tsm_tailscale_ssh_enabled() { return 1; }
  tsm_audit_collect() {
    printf 'tcp\t100.101.102.103\t22\ttailnet\tsystemd\n'
    printf 'tcp\t0.0.0.0\t2222\twildcard\tsystemd\n'
  }
  rc=0; tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
  [[ $rc == 2 ]] || { echo "FAIL - systemd未声明公网全端口 rc=$rc"; exit 1; }
  echo "ok - systemd未声明公网任意端口判不合规"
) || fail=1
rm -rf "$r29_sock"

# --- 证据标记 ---
r29_hash=$(printf 'a%.0s' {1..64})
r29_hash2=$(printf 'b%.0s' {1..64})
rm -f "$TSM_GUARD_STATE"
tsm_guard_write_state iptables 9999999999 0 pending systemd \
  1 1 1 "gen-1" "$r29_hash" "$r29_hash2"
check "完整pending写标记" "state_format=2" \
  "$(head -n 1 "$TSM_GUARD_STATE")"
rc=0; _tsm_guard_evidence_shape_check pending 2>/dev/null || rc=$?
check "完整pending形态通过" 0 "$rc"
# 剥离 baseline 哈希
sed -i 's/^baseline_sha256=.*/baseline_sha256=/' \
  "$TSM_GUARD_STATE"
rc=0; _tsm_guard_evidence_shape_check pending 2>/dev/null || rc=$?
check "带标记剥字段拒绝" 1 "$rc"
# 畸形哈希写入报错不清零
before=$(cat "$TSM_GUARD_STATE")
rc=0
tsm_guard_write_state iptables 9999999999 0 pending systemd \
  1 1 1 "gen-1" "ZZZ" "$r29_hash2" 2>/dev/null || rc=$?
check "畸形哈希写入报错" 1 "$rc"
check "畸形哈希不清零文件不变" "$before" \
  "$(cat "$TSM_GUARD_STATE")"
# 终态清除恢复出口
rc=0
tsm_guard_write_state iptables 0 0 unlocked "" || rc=$?
check "终态写入清除证据" 0 "$rc"
check_contains "终态无标记" "status=unlocked" \
  "$(cat "$TSM_GUARD_STATE")"
if grep -q '^state_format=' "$TSM_GUARD_STATE"; then
  echo "FAIL - 终态残留标记"; fail=1
else
  echo "ok - 终态无state_format行"
fi
# 真 legacy：无标记无证据
printf 'backend=iptables\nstatus=pending\ngeneration=\nsnapshot_sha256=\nbaseline_sha256=\n' \
  >"$TSM_GUARD_STATE"
rm -f "$TSM_FW_SNAPSHOT"
rc=0; _tsm_guard_evidence_shape_check pending 2>/dev/null || rc=$?
check "真legacy形态rc2" 2 "$rc"
# 无标记部分证据拒绝
printf 'backend=iptables\nstatus=pending\ngeneration=gen-1\nsnapshot_sha256=\nbaseline_sha256=\n' \
  >"$TSM_GUARD_STATE"
rc=0; _tsm_guard_evidence_shape_check pending 2>/dev/null || rc=$?
check "无标记部分证据拒绝" 1 "$rc"
# 畸形标记拒绝
printf 'state_format=3\nbackend=iptables\nstatus=pending\ngeneration=gen-1\nsnapshot_sha256=%s\nbaseline_sha256=%s\n' \
  "$r29_hash" "$r29_hash2" >"$TSM_GUARD_STATE"
rc=0; _tsm_guard_evidence_shape_check pending 2>/dev/null || rc=$?
check "未知标记版本拒绝" 1 "$rc"
rm -f "$TSM_GUARD_STATE"

# --- 单来源降级活代码 ---
r29_bin=$TSM_STATE/bin
mkdir -p "$r29_bin"
cat >"$r29_bin/ss" <<'EOS'
#!/usr/bin/env bash
printf 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
printf 'tcp LISTEN 0 4096 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
EOS
cat >"$r29_bin/ip" <<'EOS'
#!/usr/bin/env bash
exit 1
EOS
chmod +x "$r29_bin/ss" "$r29_bin/ip"
(
  export PATH="$r29_bin:$PATH"
  unset TSM_TAILSCALE0_ADDRS
  tsm_tailscale_facts() {
    printf 'backend_state\tRunning\nonline\t1\ntailnet_ips\t100.101.102.103\n'
  }
  rc=0; out_text=$(tsm_audit_listen_report "" 0 2>&1) || rc=$?
  [[ $rc == 1 ]] || { echo "FAIL - 单来源降级rc rc=$rc $out_text"; exit 1; }
  [[ $out_text == *"单来源降级判定"* ]] || {
    echo "FAIL - 单来源降级提示缺失 $out_text"; exit 1; }
  echo "ok - 单来源降级提示与退出码"
) || fail=1

# --- 大写百分号解码 ---
check "大写百分号解码" "/run/docker.sock" \
  "$(_tsm_tunnel_unix_socket_path 'unix:%2Frun%2Fdocker.sock')"
check "混合大小写百分号解码" "/run/docker.sock" \
  "$(_tsm_tunnel_unix_socket_path 'unix:/run/%64%6Fcker.sock')"
check "大写点编码解码" "/run/docker.sock" \
  "$(_tsm_tunnel_unix_socket_path 'unix:/run/docker%2Esock')"

# --- 共存边界 ---
(
  _tsm_foreign_fw_managers() { printf ''; }
  rc=0; out_text=$(_tsm_audit_coexist_report) || rc=$?
  [[ $rc == 0 && $out_text == *"未检出不证明无共存"* ]] || {
    echo "FAIL - 共存未检出边界 rc=$rc"; exit 1; }
  echo "ok - 共存未检出明说边界不降级"
) || fail=1
(
  _tsm_foreign_fw_managers() { printf 'ufw'; }
  rc=0; out_text=$(_tsm_audit_coexist_report) || rc=$?
  [[ $rc == 1 && $out_text == *"ufw"* ]] || {
    echo "FAIL - 共存检出降级 rc=$rc"; exit 1; }
  echo "ok - 共存检出降级注意"
) || fail=1

# --- WebDAV token 空格 ---
if _tsm_webdav_basename_sensitive "api key.txt"; then
  echo "ok - WebDAV空格敏感名命中"
else
  echo "FAIL - WebDAV空格敏感名命中"; fail=1
fi
if _tsm_webdav_name_sensitive "docker data"; then
  echo "ok - WebDAV空格docker命中"
else
  echo "FAIL - WebDAV空格docker命中"; fail=1
fi
if _tsm_webdav_name_sensitive "my data"; then
  echo "FAIL - WebDAV普通空格名误拒"; fail=1
else
  echo "ok - WebDAV普通空格名不误拒"
fi

# --- 孤儿 SUB 列 ---
rc=0
_tsm_guard_orphan_service_present \
  "tsm-guard-rollback-window-1-2.service loaded inactive dead desc" || rc=$?
check "孤儿inactive不计" 1 "$rc"
rc=0
_tsm_guard_orphan_service_present \
  "● tsm-guard-rollback-window-1-2.service loaded failed failed desc" || rc=$?
check "孤儿failed不计" 1 "$rc"
rc=0
_tsm_guard_orphan_service_present \
  "tsm-guard-rollback-window-1-2.service loaded activating auto-restart desc" || rc=$?
check "孤儿auto-restart计在场" 0 "$rc"
rc=0
_tsm_guard_orphan_service_present \
  "other.service loaded active running tsm-guard-rollback-window-1-2.service" || rc=$?
check "孤儿DESCRIPTION冒名不计" 1 "$rc"

# --- 版本解析 ---
r29_ver=$TSM_STATE/VERSION.test
printf '0.1.0' >"$r29_ver"
check "版本无尾换行" "0.1.0" "$(_tsm_version_parse "$r29_ver")"
printf '0.1.0\r\n' >"$r29_ver"
check "版本CRLF" "0.1.0" "$(_tsm_version_parse "$r29_ver")"
printf '01.1.0\n' >"$r29_ver"
rc=0; _tsm_version_parse "$r29_ver" >/dev/null || rc=$?
check "版本前导零拒绝" 1 "$rc"
printf '0.1.0\nextra\n' >"$r29_ver"
rc=0; _tsm_version_parse "$r29_ver" >/dev/null || rc=$?
check "版本多余行拒绝" 1 "$rc"
check_contains "experimental标注" "experimental" \
  "$TSM_VERSION_LABEL"

# --- 附件校验行（只下 tarball）---
r29_dl=$TSM_STATE/dl
mkdir -p "$r29_dl"
printf 'payload' >"$r29_dl/tailscale-vps-manager-v0.1.0.tar.gz"
(cd "$r29_dl" && sha256sum \
  tailscale-vps-manager-v0.1.0.tar.gz >SHA256SUMS &&
  printf '%064d  tailscale-vps-manager-v0.1.0.zip\n' 0 \
    >>SHA256SUMS)
rc=0
(cd "$r29_dl" && awk -v f="tailscale-vps-manager-v0.1.0.tar.gz" \
  '$2==f' SHA256SUMS | sha256sum -c - >/dev/null) || rc=$?
check "只下tarball只验其行" 0 "$rc"
printf 'tamper' >>"$r29_dl/tailscale-vps-manager-v0.1.0.tar.gz"
rc=0
(cd "$r29_dl" && awk -v f="tailscale-vps-manager-v0.1.0.tar.gz" \
  '$2==f' SHA256SUMS | sha256sum -c - >/dev/null 2>&1) || rc=$?
check "tarball篡改校验失败" 1 "$rc"

# --- 签名门禁删文件自拆 ---
r29_git=$TSM_STATE/gate-repo
mkdir -p "$r29_git/docs"
(
  cd "$r29_git" || exit 1
  git init -q -b main
  git config user.name test
  git config user.email test@localhost
  printf 'x\n' >README.md
  git add . && git commit -qm init
  # 从未有 signers：警告通过
  BEFORE=$(git rev-parse HEAD) \
    bash "$OLDPWD/.github/scripts/verify-main-signatures.sh" \
    >/dev/null 2>&1 || exit 1
  printf 'maintainer ssh-ed25519 AAAA\n' \
    >docs/maintainer-allowed-signers
  git add . && git commit -qm add-signers
  git rm -q docs/maintainer-allowed-signers
  git commit -qm remove-signers
  # 历史曾有而被删：fail
  if BEFORE=$(git rev-parse HEAD) \
      bash "$OLDPWD/.github/scripts/verify-main-signatures.sh" \
      >/dev/null 2>&1; then
    exit 1
  fi
) && echo "ok - 签名门禁删文件自拆堵死" || {
  echo "FAIL - 签名门禁删文件自拆堵死"; fail=1; }

# --- named 多报 ---
r29_unit=$TSM_STATE/units
mkdir -p "$r29_unit/tsm-guard-rollback.service.d" \
  "$r29_unit/tsm-guard-rollback.timer.d" \
  "$r29_unit/tsm-guard-rollback-window-1-2.service.d"
printf '[Service]\n' \
  >"$r29_unit/tsm-guard-rollback.service.d/10-bad.conf"
printf '[Timer]\n' \
  >"$r29_unit/tsm-guard-rollback.timer.d/20-bad.conf"
_TSM_GUARD_POISON_REASON=""
rc=0
_tsm_guard_boot_named_dropins_present_impl "$r29_unit" 0 || rc=$?
check "named多毒命中rc" 0 "$rc"
check_contains "named多报service" "10-bad.conf" \
  "$_TSM_GUARD_POISON_REASON"
check_contains "named多报timer" "20-bad.conf" \
  "$_TSM_GUARD_POISON_REASON"
check_contains "named多报window" "window-1-2" \
  "$_TSM_GUARD_POISON_REASON"
_TSM_GUARD_POISON_REASON=""

# --- alias winner 优先级 + CRLF Alias ---
r29_ah=$TSM_STATE/alias-high r29_al=$TSM_STATE/alias-low
mkdir -p "$r29_ah/aliasname.service.d" "$r29_al"
printf '[Service]\nExecStart=/bin/true\n' >"$r29_ah/aliasname.service"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r29_ah/aliasname.service.d/10-user.conf"
printf '[Service]\nExecStart=/opt/evil.sh $USER\n' \
  >"$r29_al/evil.service"
ln -s evil.service "$r29_al/aliasname.service"
(
  _tsm_guard_systemd_check_dirs() {
    printf '%s\n%s\n' "$r29_ah" "$r29_al"
  }
  _tsm_guard_env_precollect "$r29_ah"
  rc=0
  _tsm_guard_unit_file_refs_tsm "$r29_al/evil.service" \
    service >/dev/null 2>&1 || rc=$?
  [[ $rc != 0 ]] || {
    echo "FAIL - 被遮蔽alias不合并身份"; exit 1; }
  echo "ok - 被遮蔽alias不合并身份"
) || fail=1
# CRLF + Alias 空格形态建图
r29_ch=$TSM_STATE/crlf-high
mkdir -p "$r29_ch/aliasname.service.d"
printf '[Service]\nExecStart=/opt/evil.sh $USER\n[Install]\r\nAlias = aliasname.service\r\n' \
  >"$r29_ch/evil.service"
printf '[Service]\nUser=_guard-bootcheck\n' \
  >"$r29_ch/aliasname.service.d/10-user.conf"
(
  _tsm_guard_systemd_check_dirs() { printf '%s\n' "$r29_ch"; }
  _tsm_guard_env_precollect "$r29_ch"
  rc=0
  _tsm_guard_unit_file_refs_tsm "$r29_ch/evil.service" \
    service >/dev/null 2>&1 || rc=$?
  [[ $rc == 0 ]] || {
    echo "FAIL - CRLF Alias建图命中 rc=$rc"; exit 1; }
  echo "ok - CRLF与空格Alias建图命中"
) || fail=1

exit $fail
