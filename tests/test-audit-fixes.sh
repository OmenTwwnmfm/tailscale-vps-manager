#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE TSM_CONF=$TSM_STATE/none.conf
trap 'rm -f "$TSM_STATE/bin/tailscale" "$TSM_STATE/bin/sshd" "$TSM_STATE/bin/ss" "$TSM_STATE/bin/ip"; rmdir "$TSM_STATE/bin" "$TSM_STATE"' EXIT
# shellcheck source=../scripts/tvm-common.sh
source scripts/tvm-common.sh
for module in status audit vhm-link; do tsm_load_lib "$module"; done

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
mkdir "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  'status --json') printf '%s\n' "$FAKE_TS_JSON" ;;
  'debug prefs') printf '{"RunSSH":%s}\n' "${FAKE_RUNSSH:-false}" ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/sshd" <<'EOF'
#!/usr/bin/env bash
printf 'listenaddress %s\n' "${FAKE_SSHD_ADDR:-100.101.102.104:22}"
exit "${FAKE_SSHD_RC:-0}"
EOF
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_SS:-Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process}"
exit "${FAKE_SS_RC:-0}"
EOF
# 接口地址也须使用样本，避免宿主已登录的 tailscale0 改变归属判断。
cat >"$TSM_STATE/bin/ip" <<'EOF'
#!/usr/bin/env bash
[[ $* == '-o addr show dev tailscale0' ]] || exit 1
printf '3: tailscale0 inet %s/32 scope global tailscale0\n' "${FAKE_IFACE_ADDR:-100.101.102.104}"
printf '3: tailscale0 inet6 fd7a:115c:a1e0::104/128 scope global\n'
EOF
chmod +x "$TSM_STATE/bin/tailscale" "$TSM_STATE/bin/sshd" "$TSM_STATE/bin/ss" "$TSM_STATE/bin/ip"
export PATH="$TSM_STATE/bin:$PATH"
export FAKE_RUNSSH=false
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.104:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))'
tsm_tailscale0_exists() { return 0; }

export FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"DNSName":"vps.test.ts.net.","TailscaleIPs":["100.101.102.104"]}}'
facts=$(tsm_tailscale_facts)
check "上游省略 KeyExpiry 归一化为已关闭" '0001-01-01T00:00:00Z' "$(tsm_fact_get key_expiry <<<"$facts")"
rc=0; tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "上游省略 KeyExpiry 在线节点可以锁网" 0 "$rc"
rc=0; FAKE_IFACE_ADDR=100.101.102.105 tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "接口与自报地址不一致仍拒绝锁网" 1 "$rc"
rc=0; tsm_tailscale_report >/dev/null 2>&1 || rc=$?
check "上游省略 KeyExpiry 在线节点体检健康" 0 "$rc"
# 显式 null 与省略同义（第二十三轮低危）
FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"TailscaleIPs":["100.101.102.104"],"KeyExpiry":null}}'
rc=0; tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "KeyExpiry 显式 null 与省略一致可锁网" 0 "$rc"
for value in '""' false 0 '"2030-01-01T00:00:00Z"'; do
  FAKE_TS_JSON="{\"BackendState\":\"Running\",\"Self\":{\"Online\":true,\"TailscaleIPs\":[\"100.101.102.104\"],\"KeyExpiry\":$value}}"
  rc=0; tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
  check "KeyExpiry 显式异常或有限时间 $value 拒绝锁网" 1 "$rc"
done
for FAKE_TS_JSON in \
  '{}' \
  '{"BackendState":"Running","Self":{}}' \
  '{"BackendState":"Running","Self":{"Online":true}}' \
  '{"BackendState":"Running","Self":{"Online":true,"TailscaleIPs":["203.0.113.7"]}}' \
  '{"BackendState":"Running","Self":{"Online":true,"TailscaleIPs":["fd7a:115c:a1e0::invalid"]}}' \
  '{"BackendState":"Running","Self":{"Online":false,"TailscaleIPs":["100.101.102.104"]}}' \
  '{"BackendState":"NeedsLogin","Self":{"Online":true,"TailscaleIPs":["100.101.102.104"]}}'; do
  rc=0; tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
  check "缺失过期字段但状态无效仍拒绝 $FAKE_TS_JSON" 1 "$rc"
  rc=0; tsm_tailscale_report >/dev/null 2>&1 || rc=$?
  check "缺失过期字段但状态无效体检不健康 $FAKE_TS_JSON" 1 "$rc"
done
FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"TailscaleIPs":["100.101.102.104","fd7a:115c:a1e0::104"]}}'
rc=0; tsm_tailscale_report >/dev/null 2>&1 || rc=$?
check "IPv6 上游省略 KeyExpiry 体检健康" 0 "$rc"

for action in 'fwd to "eth1"' 'dup to "eth1"' 'dup to "eth1" dnat to 172.17.0.2:80'; do
  ruleset="table netdev mirror {
 chain ingress {
  type filter hook ingress device \"eth0\" priority 0; policy accept;
  tcp dport 8080 $action
 }
}"
  for label in 'nft ' '另一后端（nftables）'; do
    rc=0; output=$(_tsm_audit_nft_dnat_report "$ruleset" 0 "$label") || rc=$?
    check "完整锁定仍报告 ingress $action 暴露 ($label)" 2 "$rc"
    check "ingress 转发不再宣称已阻断 $action ($label)" 0 "$(printf '%s\n' "$output" | grep -c '当前被转发锁定挡住' || true)"
  done
done
ruleset='table netdev mirror {
 chain ingress {
  type filter hook ingress device "eth0" priority 0; policy accept;
  jump publish
 }
 chain publish {
  tcp dport 8080 fwd to "eth1"
 }
}'
rc=0; _tsm_audit_nft_dnat_report "$ruleset" 0 >/dev/null || rc=$?
check "ingress 间接跳转转发仍报告暴露" 2 "$rc"
ruleset='table netdev mirror {
 chain ingress {
  type filter hook ingress device "tailscale0" priority 0; policy accept;
  iifname "tailscale0" fwd to "eth1"
 }
}'
rc=0; _tsm_audit_nft_dnat_report "$ruleset" 0 >/dev/null || rc=$?
check "tailnet 专用转发仍为正常" 0 "$rc"
ruleset='table ip nat {
 chain prerouting {
  type nat hook prerouting priority dstnat; policy accept;
  comment "unfinished
 }
}'
rc=0; output=$(_tsm_audit_nft_dnat_report "$ruleset" 0) || rc=$?
check "无法解析的发布规则保留无法判定" 1 "$rc"
check "无法解析的发布规则不宣称已阻断" 0 "$(printf '%s\n' "$output" | grep -c '当前被转发锁定挡住' || true)"
ruleset='table ip nat {
 chain prerouting {
  type nat hook prerouting priority dstnat; policy accept;
  tcp dport 8080 dnat to 172.17.0.2:80
  tcp dport 8081 dnat to 172.17.0.2:81
 }
}'
rc=0; output=$(_tsm_audit_nft_dnat_report "$ruleset" 0) || rc=$?
check "普通 Docker DNAT 完整锁定仍为注意" 1 "$rc"
check "普通 Docker DNAT 两条均提示解锁暴露" 2 "$(printf '%s\n' "$output" | grep -c '解锁即暴露')"

rc=0; tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "SSH 配置与运行中地址端口进程一致通过" 0 "$rc"
for FAKE_SS in \
  'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process' \
  'tcp LISTEN 0 128 100.101.102.104:2222 0.0.0.0:* users:(("sshd",pid=100,fd=3))' \
  'tcp LISTEN 0 128 100.101.102.104:22 0.0.0.0:* users:(("node",pid=100,fd=3))' \
  'tcp LISTEN 0 128 100.101.102.104:22 0.0.0.0:*' \
  'tcp LISTEN 0 128 100.101.102.104:22 0.0.0.0:* users:(("systemd",pid=1,fd=3))' \
  'udp UNCONN 0 0 100.101.102.104:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))'; do
  rc=0; output=$(tsm_sshd_bind_check) || rc=$?
  check "SSH 缺少匹配 TCP sshd 实际监听拒绝 $FAKE_SS" 1 "$rc"
  check "未核实监听不宣称监听实存 $FAKE_SS" 0 "$(printf '%s\n' "$output" | grep -c '监听实存' || true)"
done
# 非归属 100.64 地址监听（第二十五轮归属校验）：不算
# tailnet，按公网暴露 rc=2，不再是缺失匹配 rc=1。
FAKE_SS='tcp LISTEN 0 128 100.101.102.105:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))'
rc=0; tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "SSH 非归属 CGNAT 地址监听判公网暴露" 2 "$rc"
for FAKE_SS in \
  'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))' \
  'tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=100,fd=3))'; do
  rc=0; tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
  check "SSH 未重载仍公网监听判不合规 $FAKE_SS" 2 "$rc"
done
FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.104:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))
tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=101,fd=3))'
rc=0; tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "SSH 匹配监听与额外公网监听并存仍不合规" 2 "$rc"
rc=0; FAKE_RUNSSH=true tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "Tailscale SSH 不掩盖 sshd 实际公网监听" 2 "$rc"
FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"TailscaleIPs":["100.101.102.104","fd7a:115c:a1e0::104"]}}'
rc=0; tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "上游正常节点但 sshd 未运行仍拒绝锁网" 1 "$rc"
FAKE_SS='LISTEN 0 128 [fd7a:115c:a1e0::104]:2222 [::]:* users:(("sshd-session",pid=100,fd=3))'
rc=0; FAKE_SSHD_ADDR='[fd7a:115c:a1e0::104]:2222' tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "SSH IPv6 非默认端口及无 Netid 采集形态通过" 0 "$rc"
rc=0; FAKE_SS_RC=1 tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "SSH 监听采集失败拒绝" 1 "$rc"
rc=0; FAKE_SSHD_RC=1 tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "SSH 配置检查失败但有部分输出仍拒绝" 1 "$rc"
FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
rc=0; FAKE_RUNSSH=true tsm_sshd_bind_check >/dev/null 2>&1 || rc=$?
check "Tailscale SSH 可替代未运行 sshd" 0 "$rc"
exit "$fail"
