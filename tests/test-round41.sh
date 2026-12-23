#!/usr/bin/env bash
# 第四十一轮回归：0.2.0 定版 + tailnet 端口白名单。
# 默认空=旧形态（tailnet 全端口）迁移兼容；白名单
# 须含 SSH 端口；计划/审计判定同口径；旧 guard 状态
# 无 tailnet_ports 字段按空迁移；ACL 模板生成。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE
export TSM_CONF=$TSM_STATE/tvm.conf
export TSM_GUARD_STATE=$TSM_STATE/guard.state
export TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot
export TSM_LOG=$TSM_STATE/manager.log
export TSM_LOCK=$TSM_STATE/manager.lock
export TSM_SETUP_PANEL_PATHS=$TSM_STATE/no-panel
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/no-panel.yaml
export TSM_SSH_SOCKET_DIRS=$TSM_STATE/no-socket
export TSM_TEST_UNIT_STATES='ssh.socket=inactive sshd.socket=inactive'
export TSM_SSHD_CMD=$TSM_STATE/bin/sshd
mkdir -p "$TSM_STATE/bin" || exit 1
cat >"$TSM_SSHD_CMD" <<'EOF'
#!/usr/bin/env bash
[[ $1 == -T ]] && printf 'port 22\nlistenaddress 100.101.102.103:22\n'
EOF
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
echo 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
echo 'tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
EOF
chmod +x "$TSM_SSHD_CMD" "$TSM_STATE/bin/ss" || exit 1
export PATH="$TSM_STATE/bin:$PATH"
fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
has() { case $2 in *"$3"*) check "$1" 1 1 ;; *) check "$1" 1 0 ;; esac; }
hasnt() { case $2 in *"$3"*) check "$1" 1 0 ;; *) check "$1" 1 1 ;; esac; }

# 版本 0.2.0 单一来源
release_version=$(cat VERSION)
version_rc=0
[[ $release_version =~ ^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]] || version_rc=1
check "白名单41 VERSION格式" 0 "$version_rc"
tout=$(bash scripts/tvm-manager.sh version 2>&1)
has "白名单41 version输出" "$tout" "tailscale-vps-manager $release_version"
has "白名单41 README版本" "$(cat README.md)" "v$release_version experimental"
has "白名单41 CHANGELOG版本" "$(cat CHANGELOG.md)" "## v$release_version"

# shellcheck disable=SC1091
source scripts/tvm-common.sh
for module in status audit firewall guard vhm-link tunnel webdav update setup; do
  tsm_load_lib "$module"
done

# 配置校验：白名单不含 SSH 端口拒绝；含则通过；畸形拒绝
printf 'TSM_TAILNET_PORTS=9999 8081\n' >"$TSM_CONF"
rc=0; tsm_conf_load >/dev/null 2>&1 || rc=$?
check "白名单41 不含SSH拒绝" 1 "$((rc != 0))"
printf 'TSM_TAILNET_PORTS=22 9999\nTSM_SSH_PORT=22\n' >"$TSM_CONF"
rc=0; tsm_conf_load >/dev/null 2>&1 || rc=$?
check "白名单41 含SSH通过" 0 "$rc"
check "白名单41 配置值" "22 9999" "$TSM_TAILNET_PORTS"
printf 'TSM_TAILNET_PORTS=22 abc\n' >"$TSM_CONF"
rc=0; tsm_conf_load >/dev/null 2>&1 || rc=$?
check "白名单41 畸形端口拒绝" 1 "$((rc != 0))"
printf 'TSM_TAILNET_PORTS=2222 9999\nTSM_SSH_PORT=2222\n' >"$TSM_CONF"
rc=0; tsm_conf_load >/dev/null 2>&1 || rc=$?
check "白名单41 自定义SSH端口通过" 0 "$rc"
# 恢复默认口径供后续样本
TSM_SSH_PORT=22

# 计划生成：空=旧形态；白名单=逐端口 TCP
TSM_TAILNET_PORTS=""
plan=$(tsm_fw_plan iptables)
has "白名单41 空白名单旧形态" "$plan" \
  "iptables -w 5 -A TSM-LOCK -i tailscale0 -j ACCEPT"
TSM_TAILNET_PORTS="22 9999"
plan=$(tsm_fw_plan iptables)
has "白名单41 ipt SSH端口规则" "$plan" \
  "-A TSM-LOCK -i tailscale0 -p tcp --dport 22 -j ACCEPT"
has "白名单41 ipt 面板端口规则" "$plan" \
  "-A TSM-LOCK -i tailscale0 -p tcp --dport 9999 -j ACCEPT"
hasnt "白名单41 ipt 无全端口放行" "$plan" \
  "-A TSM-LOCK -i tailscale0 -j ACCEPT"
has "白名单41 ipt 转发白名单" "$plan" \
  "-A TSM-FWD -i tailscale0 -p tcp --dport 22 -j ACCEPT"
plan=$(tsm_fw_plan nftables)
has "白名单41 nft SSH端口规则" "$plan" \
  'iifname "tailscale0" tcp dport 22 accept'
hasnt "白名单41 nft 无全端口放行" "$plan" \
  'input iifname "tailscale0" accept'

# 审计判定：白名单形态完整；混合全端口判 BAD；
# 缺 SSH 端口判 BAD；与配置集不一致判 BAD
ipt_rules() { # tailnet 规则行（可多行）
  cat <<EOF
-P INPUT DROP
-P FORWARD DROP
-N TSM-LOCK
-A INPUT -j TSM-LOCK
-A TSM-LOCK -i lo -j ACCEPT
-A TSM-LOCK -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
$1
-A TSM-LOCK -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A TSM-LOCK -j DROP
-N DOCKER-USER
-A FORWARD -j DOCKER-USER
-N TSM-FWD
-A DOCKER-USER -j TSM-FWD
-A TSM-FWD -i lo -j ACCEPT
-A TSM-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
$2
-A TSM-FWD -i docker0 -j RETURN
-A TSM-FWD -j DROP
EOF
}
TSM_TAILNET_PORTS="22 9999"
tout=$(ipt_rules \
  '-A TSM-LOCK -i tailscale0 -p tcp -m tcp --dport 22 -j ACCEPT
-A TSM-LOCK -i tailscale0 -p tcp -m tcp --dport 9999 -j ACCEPT' \
  '-A TSM-FWD -i tailscale0 -p tcp -m tcp --dport 22 -j ACCEPT
-A TSM-FWD -i tailscale0 -p tcp -m tcp --dport 9999 -j ACCEPT' |
  tsm_audit_fw_rules_check "docker0" v4); rc=$?
check "白名单41 审计白名单完整rc0" 0 "$rc"
hasnt "白名单41 审计白名单无BAD" "$tout" "BAD"
tout=$(ipt_rules \
  '-A TSM-LOCK -i tailscale0 -j ACCEPT
-A TSM-LOCK -i tailscale0 -p tcp -m tcp --dport 22 -j ACCEPT' \
  '-A TSM-FWD -i tailscale0 -j ACCEPT' |
  tsm_audit_fw_rules_check "docker0" v4); rc=$?
check "白名单41 审计混合形态BAD" 2 "$rc"
tout=$(ipt_rules \
  '-A TSM-LOCK -i tailscale0 -p tcp -m tcp --dport 9999 -j ACCEPT' \
  '-A TSM-FWD -i tailscale0 -p tcp -m tcp --dport 9999 -j ACCEPT' |
  tsm_audit_fw_rules_check "docker0" v4); rc=$?
check "白名单41 审计缺SSH端口BAD" 2 "$rc"
has "白名单41 审计缺SSH明说" "$tout" "SSH"
tout=$(ipt_rules \
  '-A TSM-LOCK -i tailscale0 -p tcp -m tcp --dport 22 -j ACCEPT' \
  '-A TSM-FWD -i tailscale0 -p tcp -m tcp --dport 22 -j ACCEPT' |
  tsm_audit_fw_rules_check "docker0" v4); rc=$?
check "白名单41 审计与配置集不一致BAD" 2 "$rc"
# 空白名单旧形态仍完整（迁移）
TSM_TAILNET_PORTS=""
tout=$(ipt_rules \
  '-A TSM-LOCK -i tailscale0 -j ACCEPT' \
  '-A TSM-FWD -i tailscale0 -j ACCEPT' |
  tsm_audit_fw_rules_check "docker0" v4); rc=$?
check "白名单41 审计旧形态完整rc0" 0 "$rc"

# nft 判定白名单形态
nft_rules() {
  cat <<EOF
table inet tsm {
	chain input {
		type filter hook input priority -10; policy drop;
		iifname "lo" accept
		ct state established,related accept
$1
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
		ip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "lo" return
		ct state established,related return
$2
		iifname "docker0" return
		drop
	}
}
EOF
}
TSM_TAILNET_PORTS="22 9999"
tout=$(nft_rules \
  '		iifname "tailscale0" tcp dport 22 accept
		iifname "tailscale0" tcp dport 9999 accept' \
  '		iifname "tailscale0" tcp dport 22 accept
		iifname "tailscale0" tcp dport 9999 accept' |
  tsm_audit_nft_rules_check "docker0" 2>&1); rc=$?
check "白名单41 nft审计白名单rc0" 0 "$rc"
tout=$(nft_rules \
  '		iifname "tailscale0" tcp dport 9999 accept' \
  '		iifname "tailscale0" tcp dport 9999 accept' |
  tsm_audit_nft_rules_check "docker0" 2>&1); rc=$?
check "白名单41 nft审计缺SSHBAD" 2 "$rc"

# 旧 guard 状态迁移：无 tailnet_ports 字段写入后
# 按配置落盘；confirmed 保留；unlock 清除
TSM_TAILNET_PORTS="22 9999"
printf 'status=unlocked\nbackend=iptables\n' >"$TSM_GUARD_STATE"
tsm_guard_write_state iptables 9999999999 0 pending systemd \
  0 0 0 gen1 "$(printf 'a%.0s' {1..64})" "$(printf 'b%.0s' {1..64})"
has "白名单41 pending落盘白名单" "$(cat "$TSM_GUARD_STATE")" \
  "tailnet_ports=22 9999"
TSM_TAILNET_PORTS="22 8081"
tsm_guard_write_state iptables 0 0 confirmed ""
has "白名单41 confirmed保留原白名单" "$(cat "$TSM_GUARD_STATE")" \
  "tailnet_ports=22 9999"
check "白名单41 生效白名单以状态为准" "22 9999" \
  "$(tsm_tailnet_ports_effective)"
tsm_guard_write_state iptables 0 0 unlocked ""
hasnt "白名单41 unlock清除白名单" "$(cat "$TSM_GUARD_STATE")" \
  "tailnet_ports=22"

# ACL 模板：标签/端口最小权限，不持凭据引导
tout=$(tsm_setup_acl_template "22 9999")
has "白名单41 ACL含tag" "$tout" "tag:vps"
has "白名单41 ACL含SSH端口" "$tout" '"22"'
has "白名单41 ACL含面板端口" "$tout" '"9999"'
has "白名单41 ACL粘贴引导" "$tout" "Access Controls"

# 向导白名单步：写配置（含 SSH 校验）+ ACL 模板
printf 'TSM_FW_BACKEND=auto\n' >"$TSM_CONF"
tout=$(printf '22 9999\nyes\n' | bash scripts/tvm-manager.sh setup whitelist 2>&1)
rc=$?
check "白名单41 向导步rc0" 0 "$rc"
has "白名单41 向导写配置" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS=22 9999"
has "白名单41 向导出ACL" "$tout" "tag:vps"
tout=$(printf '9999\nyes\n' | bash scripts/tvm-manager.sh setup whitelist 2>&1)
rc=$?
check "白名单41 向导缺SSH拒绝" 1 "$((rc != 0))"

# 串联向导含白名单步（状态可见）
tout=$(bash scripts/tvm-manager.sh setup status 2>&1)
has "白名单41 setup状态含whitelist" "$tout" "whitelist"

exit $fail
