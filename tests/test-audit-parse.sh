#!/usr/bin/env bash
# 监听审计解析与分类测试：喂固定 ss 样本。
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE
export TSM_CONF=$TSM_STATE/none.conf
export TSM_DOCKER_BRIDGES=br-0123456789ab
# shellcheck source=../scripts/tvm-common.sh
source scripts/tvm-common.sh
for m in audit firewall vhm-link; do tsm_load_lib "$m"; done
TSM_CLOUDFLARED_CONF=$TSM_STATE/no-cloudflared.yml

fail=0
check() { # check 描述 期望 实际
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}

check "wildcard v4" wildcard "$(tsm_addr_class 0.0.0.0)"
check "wildcard star" wildcard "$(tsm_addr_class '*')"
check "wildcard v6" wildcard "$(tsm_addr_class ::)"
check "loopback" loopback "$(tsm_addr_class 127.0.0.1)"
check "loopback v6" loopback "$(tsm_addr_class ::1)"
check "tailnet low" tailnet "$(tsm_addr_class 100.64.0.1)"
check "tailnet high" tailnet "$(tsm_addr_class 100.127.255.254)"
check "cgnat outside" public "$(tsm_addr_class 100.128.0.1)"
check "private 10" private "$(tsm_addr_class 10.0.0.5)"
check "private 172" private "$(tsm_addr_class 172.18.0.5)"
check "private 192" private "$(tsm_addr_class 192.168.1.1)"
check "public" public "$(tsm_addr_class 203.0.113.7)"

sample='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))
tcp LISTEN 0 4096 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=100,fd=4))
tcp LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* users:(("vaultwarden",pid=200,fd=5))
tcp LISTEN 0 4096 [::]:443 [::]:* users:(("openresty",pid=300,fd=6))
udp UNCONN 0 0 100.101.102.103:41641 0.0.0.0:* users:(("tailscaled",pid=400,fd=7))
tcp LISTEN 0 4096 192.168.1.10:8096 0.0.0.0:*'
parsed=$(printf '%s\n' "$sample" | tsm_audit_parse)
check "parse lines" 6 "$(printf '%s\n' "$parsed" | grep -c .)"
check "parse sshd public" "tcp	0.0.0.0	22	wildcard	sshd" "$(printf '%s\n' "$parsed" | sed -n 1p)"
check "parse tailnet" "tcp	100.101.102.103	22	tailnet	sshd" "$(printf '%s\n' "$parsed" | sed -n 2p)"
check "parse v6 wildcard" "tcp	::	443	wildcard	openresty" "$(printf '%s\n' "$parsed" | sed -n 4p)"
check "parse no process" "tcp	192.168.1.10	8096	private	-" "$(printf '%s\n' "$parsed" | sed -n 6p)"

tmp=$(mktemp)
printf '%s\n' "$parsed" >"$tmp"
rc=0; tsm_audit_report "$tmp" >/dev/null || rc=$?
check "report exposed rc" 2 "$rc"

printf 'tcp\t100.101.102.103\t22\ttailnet\tsshd\ntcp\t127.0.0.1\t8080\tloopback\tvaultwarden\n' >"$tmp"
rc=0; tsm_audit_report "$tmp" >/dev/null || rc=$?
check "report clean rc" 0 "$rc"

printf 'tcp\t192.168.1.10\t8096\tprivate\t-\n' >"$tmp"
rc=0; tsm_audit_report "$tmp" >/dev/null || rc=$?
check "report private rc" 1 "$rc"

# --- 地址分类补充 ---
check "tailnet v6" tailnet "$(tsm_addr_class fd7a:115c:a1e0::1)"
check "mapped v4 public" public "$(tsm_addr_class ::ffff:203.0.113.7)"
check "mapped v4 tailnet" tailnet "$(tsm_addr_class ::ffff:100.101.102.103)"
check "docker bridge" bridge "$(tsm_addr_class 172.17.0.1)"
check "ula private" private "$(tsm_addr_class fd00::1)"

# 网桥监听只提示不报红
printf 'tcp\t172.17.0.1\t8080\tbridge\tdocker-proxy\n' >"$tmp"
rc=0; tsm_audit_report "$tmp" >/dev/null || rc=$?
check "bridge 报告 rc" 0 "$rc"

# --- ss 采集失败 fail-closed ---
mkdir -p "$TSM_STATE/bin"
printf '#!/usr/bin/env bash\nexit 1\n' >"$TSM_STATE/bin/ss"
chmod +x "$TSM_STATE/bin/ss"
rc=0; PATH="$TSM_STATE/bin:$PATH" tsm_audit_collect >/dev/null 2>&1 || rc=$?
check "M5 ss 失败报错" 1 "$rc"
rm -f "$TSM_STATE/bin/ss"

# --- H1：无 Netid 列的真实单独采集形态（ss -tlnp/-ulnp）必须能解析 ---
sample_nonetid='State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))
LISTEN 0 4096 100.101.102.103:9999 0.0.0.0:* users:(("1panel",pid=101,fd=4))
UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:(("tailscaled",pid=400,fd=7))'
parsed_nonetid=$(printf '%s\n' "$sample_nonetid" | tsm_audit_parse)
check "H1 无 Netid 形态解析条数" 3 "$(printf '%s\n' "$parsed_nonetid" | grep -c .)"
check "H1 无 Netid tcp 暴露行" "tcp	0.0.0.0	22	wildcard	sshd" "$(printf '%s\n' "$parsed_nonetid" | sed -n 1p)"
check "H1 无 Netid udp 行" "udp	0.0.0.0	41641	wildcard	tailscaled" "$(printf '%s\n' "$parsed_nonetid" | sed -n 3p)"
printf '%s\n' "$parsed_nonetid" >"$tmp"
rc=0; tsm_panel_bind_check "$tmp" >/dev/null || rc=$?
check "H1 面板校验用无 Netid 形态" 0 "$rc"

# H1：collect 用 ss -tulnp 一次采集，假 ss 校验参数并输出合并形态
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
[[ $* == "-tulnp" ]] || exit 9
cat <<'SS'
Netid State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
tcp LISTEN 0 4096 0.0.0.0:18923 0.0.0.0:* users:(("evil",pid=999,fd=3))
udp UNCONN 0 0 100.101.102.103:41641 0.0.0.0:* users:(("tailscaled",pid=400,fd=7))
SS
EOF
chmod +x "$TSM_STATE/bin/ss"
collected=$(PATH="$TSM_STATE/bin:$PATH" tsm_audit_collect)
check "H1 collect 解析公网监听" "tcp	0.0.0.0	18923	wildcard	evil" "$(printf '%s\n' "$collected" | sed -n 1p)"
printf '%s\n' "$collected" >"$tmp"
rc=0; tsm_audit_listen_report "$tmp" 0 >/dev/null || rc=$?
check "H1 collect 公网暴露报红" 2 "$rc"
# 格式漂移：采集到数据行但解析不出，必须无法判定而非报干净
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
echo "Netid State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess"
echo "sctp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*"
EOF
chmod +x "$TSM_STATE/bin/ss"
rc=0; PATH="$TSM_STATE/bin:$PATH" tsm_audit_collect >/dev/null 2>&1 || rc=$?
check "H1 ss 格式漂移 fail-closed" 1 "$rc"
# 第十二轮追加：同端口多进程共享监听，进程字段保留全部名字
# 逗号拼接（面板校验靠后面的 1panel 命中），重复名去重。
sample_multi='Netid State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
tcp LISTEN 0 4096 0.0.0.0:9999 0.0.0.0:* users:(("evil",pid=1,fd=3),("1panel",pid=2,fd=4))
udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:(("tailscaled",pid=3,fd=5),("tailscaled",pid=3,fd=6))'
parsed_multi=$(printf '%s\n' "$sample_multi" | tsm_audit_parse)
check "第十二轮追加 ss 多进程名全保留" \
  "tcp	0.0.0.0	9999	wildcard	evil,1panel" \
  "$(printf '%s\n' "$parsed_multi" | sed -n 1p)"
check "第十二轮追加 ss 同名多 fd 去重" \
  "udp	0.0.0.0	41641	wildcard	tailscaled" \
  "$(printf '%s\n' "$parsed_multi" | sed -n 2p)"
# 监听 tailscaled 降级对逗号拼接任一命中
printf 'udp\t0.0.0.0\t41641\twildcard\tevil,tailscaled\n' >"$tmp"
rc=0; tsm_audit_listen_report "$tmp" 1 >/dev/null || rc=$?
check "第十二轮追加 tailscaled 多名任一命中降级" 1 "$rc"
# 第十二轮低危：ss 空输出 fail-closed；只有表头是真无监听不误伤
printf '#!/usr/bin/env bash\nexit 0\n' >"$TSM_STATE/bin/ss"
chmod +x "$TSM_STATE/bin/ss"
rc=0; PATH="$TSM_STATE/bin:$PATH" tsm_audit_collect >/dev/null 2>&1 || rc=$?
check "第十二轮低危 ss 空输出 fail-closed" 1 "$rc"
printf '#!/usr/bin/env bash\necho "Netid State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess"\n' \
  >"$TSM_STATE/bin/ss"
chmod +x "$TSM_STATE/bin/ss"
rc=0; collected_empty=$(PATH="$TSM_STATE/bin:$PATH" tsm_audit_collect) || rc=$?
check "第十二轮低危 ss 只有表头真无监听 rc" 0 "$rc"
check "第十二轮低危 ss 只有表头输出空" "" "$collected_empty"
rm -f "$TSM_STATE/bin/ss"

# --- 规则集校验样本 ---
locked='-P INPUT DROP
-P FORWARD DROP
-N TSM-LOCK
-N TSM-FWD
-N DOCKER-USER
-A INPUT -j TSM-LOCK
-A INPUT -p tcp --dport 22 -j ACCEPT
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
rc=0; printf '%s\n' "$locked" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "H1 锁定完整 rc" 0 "$rc"

# 假锁：无终结 DROP
fake_lock=$(printf '%s\n' "$locked" | grep -v "TSM-LOCK -j DROP")
rc=0; printf '%s\n' "$fake_lock" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "H1 假锁检出 rc" 2 "$rc"

# 绕过：ACCEPT 在跳转之前
bypass='-P INPUT DROP
-N TSM-LOCK
-N TSM-FWD
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -j TSM-LOCK
-A FORWARD -j DOCKER-USER
-A TSM-LOCK -i tailscale0 -j ACCEPT
-A TSM-LOCK -j DROP
-A DOCKER-USER -j TSM-FWD
-A TSM-FWD -i tailscale0 -j ACCEPT
-A TSM-FWD -j DROP'
rc=0; printf '%s\n' "$bypass" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "H1 绕过规则检出 rc" 2 "$rc"

# 未锁网
rc=0; printf -- '-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n' | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "未锁网 WARN rc" 1 "$rc"

# 转发未锁
no_fwd=$(printf '%s\n' "$locked" | grep -v "DOCKER-USER -j TSM-FWD")
rc=0; printf '%s\n' "$no_fwd" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "H2 转发未锁检出 rc" 2 "$rc"

# --- DNAT 解析 ---
nat='-P PREROUTING ACCEPT
-A DOCKER -d 203.0.113.7/32 ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
-A PREROUTING -i tailscale0 -p tcp --dport 9090 -j DNAT --to-destination 172.17.0.3:90
-A PREROUTING -p udp --dport 51820 -j DNAT --to-destination 10.0.0.2:51820'
dnat=$(printf '%s\n' "$nat" | tsm_audit_dnat_parse)
check "DNAT 条数" 3 "$(printf '%s\n' "$dnat" | grep -c .)"
check "DNAT 公网 scope" $'tcp\t8080\t172.17.0.2:80\tpublic' "$(printf '%s\n' "$dnat" | sed -n 1p)"
check "DNAT tailnet scope" $'tcp\t9090\t172.17.0.3:90\ttailnet' "$(printf '%s\n' "$dnat" | sed -n 2p)"
check "DNAT 无限定 scope" $'udp\t51820\t10.0.0.2:51820\tpublic' "$(printf '%s\n' "$dnat" | sed -n 3p)"

# DNAT + 锁定完整 = 注意(1)；DNAT + 未锁 = 暴露(2)
fw_sample=$TSM_STATE/fw-sample.txt
printf '%s\n# nat\n%s\n' "$locked" "$nat" >"$fw_sample"
rc=0; tsm_audit_fw_report "$fw_sample" >/dev/null || rc=$?
check "DNAT 被锁挡住 rc" 1 "$rc"
printf -- '-P INPUT ACCEPT\n# nat\n%s\n' "$nat" >"$fw_sample"
rc=0; tsm_audit_fw_report "$fw_sample" >/dev/null || rc=$?
check "DNAT 未锁暴露 rc" 2 "$rc"

# --- 面板校验无法判定 ---
printf 'tcp\t0.0.0.0\t9999\twildcard\t-\n' >"$tmp"
rc=0; tsm_panel_bind_check "$tmp" >/dev/null || rc=$?
check "M5 面板进程不可见无法判定" 1 "$rc"
printf 'tcp\t100.101.102.103\t9999\ttailnet\tsshd\n' >"$tmp"
rc=0; tsm_panel_bind_check "$tmp" >/dev/null || rc=$?
check "面板未发现且进程可见 rc" 0 "$rc"
printf 'tcp\t0.0.0.0\t9999\twildcard\t1panel\n' >"$tmp"
rc=0; tsm_panel_bind_check "$tmp" >/dev/null || rc=$?
check "面板公网暴露 rc" 2 "$rc"
# 第十一轮中危4：非 root 部分可见（自有进程可见 + root 进程 -）
printf 'tcp\t100.101.102.103\t22\ttailnet\tsshd\ntcp\t0.0.0.0\t9999\twildcard\t-\n' >"$tmp"
rc=0; tsm_panel_bind_check "$tmp" >/dev/null || rc=$?
check "第十一轮4 面板部分可见无法判定" 1 "$rc"
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t8888\twildcard\t-\n' >"$tmp"
rc=0; tsm_panel_bind_check "$tmp" >/dev/null || rc=$?
check "第十一轮4 面板已发现但另有不可见监听无法判定" 1 "$rc"

# N1 攻击样本：链首全放行 ACCEPT + 链尾 DROP，审计必须报红
attack_lock=$(printf '%s\n' "$locked" | sed 's/-A TSM-LOCK -i lo -j ACCEPT/-A TSM-LOCK -j ACCEPT/')
rc=0; printf '%s\n' "$attack_lock" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "N1 TSM-LOCK 全放行检出" 2 "$rc"
attack_fwd=$(printf '%s\n' "$locked" | sed 's/-A TSM-FWD -i lo -j ACCEPT/-A TSM-FWD -j ACCEPT/')
rc=0; printf '%s\n' "$attack_fwd" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "N1 TSM-FWD 全放行检出" 2 "$rc"
# 非白名单端口放行也报红
attack_port=$(printf '%s\n' "$locked" | sed 's/-A TSM-LOCK -j DROP/-A TSM-LOCK -p tcp --dport 22 -j ACCEPT\n-A TSM-LOCK -j DROP/')
rc=0; printf '%s\n' "$attack_port" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "N1 TSM-LOCK 端口放行检出" 2 "$rc"

# N2：FORWARD 无 DOCKER-USER 跳转 / 跳转不在首位 / 重复跳转
no_fwd_jump=$(printf '%s\n' "$locked" | grep -v "FORWARD -j DOCKER-USER")
rc=0; printf '%s\n' "$no_fwd_jump" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "N2 FORWARD 无跳转检出" 2 "$rc"
late_fwd=$(printf '%s\n' "$locked" | sed 's/-A FORWARD -j DOCKER-USER/-A FORWARD -p tcp --dport 8080 -j ACCEPT\n-A FORWARD -j DOCKER-USER/')
rc=0; printf '%s\n' "$late_fwd" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "N2 FORWARD 跳转非首位检出" 2 "$rc"
dup_fwd=$(printf '%s\n' "$locked" | sed 's/-A FORWARD -j DOCKER-USER/-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-USER/')
rc=0; printf '%s\n' "$dup_fwd" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "N2 FORWARD 重复跳转检出" 2 "$rc"

# --- nft 结构校验 ---
nft_locked='table inet tsm {
\tchain input {
\t\ttype filter hook input priority -10; policy drop;
\t\tiifname "lo" accept
\t\tct state established,related accept
\t\tiifname "tailscale0" accept
\t\tudp sport 67 udp dport 68 accept
\t\tudp sport 547 udp dport 546 accept
\t\tmeta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
\t\tip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
\t}
\tchain forward {
\t\ttype filter hook forward priority -10; policy accept;
\t\tiifname "lo" return
\t\tct state established,related return
\t\tiifname "tailscale0" accept
\t\tiifname "docker0" return
\t\tiifname "br-0123456789ab" return
\t\tdrop
\t}
}'
rc=0; printf '%b\n' "$nft_locked" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "nft 锁定完整 rc" 0 "$rc"
# N1 攻击：policy drop 在别的表，tsm 表 forward 无 drop
nft_attack='table inet other {
\tchain input {
\t\ttype filter hook input priority 0; policy drop;
\t}
}
table inet tsm {
\tchain input {
\t\ttype filter hook input priority -10; policy accept;
\t\tiifname "tailscale0" accept
\t}
\tchain forward {
\t\ttype filter hook forward priority -10; policy accept;
\t\tiifname "tailscale0" accept
\t}
}'
rc=0; printf '%b\n' "$nft_attack" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "N1 nft 别表 policy drop 不算数" 2 "$rc"
# nft input 链全放行
nft_accept=$(printf '%b\n' "$nft_locked" | sed 's/iifname "lo" accept/accept/')
rc=0; printf '%s\n' "$nft_accept" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "N1 nft input 全放行检出" 2 "$rc"
rc=0; printf 'table inet other {\n}\n' | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "nft 未锁网 WARN" 1 "$rc"

# --- 地址分类边界 ---
check "fe80::/10 上界" private "$(tsm_addr_class febf::1)"
check "fe80::/10 外" public "$(tsm_addr_class fec0::1)"
check "ULA fc 上界" private "$(tsm_addr_class fdff::1)"
check "八进制形 IPv4 拒绝" public "$(tsm_addr_class 100.064.0.1)"
check "非法 IPv4 段" public "$(tsm_addr_class 999.1.1.1)"

# --- DNAT REDIRECT / OUTPUT 不误报 ---
nat2='-P PREROUTING ACCEPT
-A PREROUTING -p tcp --dport 8080 -j REDIRECT --to-ports 80
-A OUTPUT -p tcp --dport 53 -j DNAT --to-destination 8.8.8.8:53
-A OUTPUT -p tcp --dport 80 -j REDIRECT --to-ports 8080'
dnat2=$(printf '%s\n' "$nat2" | tsm_audit_dnat_parse)
check "REDIRECT 计入且 OUTPUT 跳过" 1 "$(printf '%s\n' "$dnat2" | grep -c .)"
check "REDIRECT dest" $'tcp\t8080\tlocal:80\tpublic' "$(printf '%s\n' "$dnat2" | sed -n 1p)"

# --- N10 tailscaled UDP 锁定完整时降级 ---
printf 'udp\t0.0.0.0\t41641\twildcard\ttailscaled\n' >"$tmp"
rc=0; tsm_audit_listen_report "$tmp" 1 >/dev/null || rc=$?
check "N10 tailscaled UDP 锁定降注意" 1 "$rc"
rc=0; tsm_audit_listen_report "$tmp" 0 >/dev/null || rc=$?
check "N10 tailscaled UDP 未锁暴露" 2 "$rc"

# --- 审计未知行 fail-closed：制表符分隔的自有链规则不可忽略 ---
tabbed=$(printf '%s\n-A\tTSM-LOCK\t-j\tACCEPT\n' "$locked")
rc=0; printf '%s\n' "$tabbed" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "未知格式自有链规则 fail-closed" 2 "$rc"
tabbed_input=$(printf '%s\n-A\tINPUT\t-p\ttcp\t--dport\t22\t-j\tACCEPT\n' "$locked")
rc=0; printf '%s\n' "$tabbed_input" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "未知格式 INPUT 规则 fail-closed" 2 "$rc"
other_chain=$(printf '%s\n-A DOCKER -p tcp --dport 80 -j ACCEPT\n-A ufw-user-input -j RETURN\n' "$locked")
rc=0; printf '%s\n' "$other_chain" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "无关链规则不误报" 0 "$rc"

# --- M6 防火墙二进制缺失不 fail-open ---
TSM_FW_BACKEND=iptables
tsm_have() { case $1 in iptables|ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
rc=0; _TSM_AUDIT_SECONDARY=1 tsm_audit_fw_report >/dev/null 2>&1 || rc=$?
check "M6 iptables 双缺失无法判定" 1 "$rc"
tsm_have() { case $1 in ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
tsm_ipv6_enabled() { return 0; }
rc=0; tsm_audit_fw_report >/dev/null 2>&1 || rc=$?
check "M6 IPv6 启用缺 ip6tables 报 BAD" 2 "$rc"
tsm_have() { command -v "$1" >/dev/null 2>&1; }
tsm_ipv6_enabled() { [[ -e /proc/net/if_inet6 ]]; }
TSM_FW_BACKEND=auto

rm -f "$tmp"

# --- 第六轮 M4：DNAT 否定匹配不报 tailnet ---
nat_neg='-A PREROUTING ! -i tailscale0 -p tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
-A PREROUTING ! -d 100.64.0.0/10 -p tcp --dport 8081 -j DNAT --to-destination 172.17.0.2:81
-A PREROUTING -d 100.101.102.103/32 -p tcp --dport 8082 -j DNAT --to-destination 172.17.0.2:82
-A PREROUTING -i eth0 -p tcp --dport 8083 -j DNAT --to-destination 172.17.0.2:83'
dnat_neg=$(printf '%s\n' "$nat_neg" | tsm_audit_dnat_parse)
check "M4 DNAT ! -i tailscale0 公网" $'tcp\t8080\t172.17.0.2:80\tpublic' "$(printf '%s\n' "$dnat_neg" | sed -n 1p)"
check "M4 DNAT ! -d tailnet 公网" $'tcp\t8081\t172.17.0.2:81\tpublic' "$(printf '%s\n' "$dnat_neg" | sed -n 2p)"
check "M4 DNAT 仅 tailnet 目标未限定入接口" $'tcp\t8082\t172.17.0.2:82\ttailnet-dst' "$(printf '%s\n' "$dnat_neg" | sed -n 3p)"
check "M4 DNAT -i eth0 公网" $'tcp\t8083\t172.17.0.2:83\tpublic' "$(printf '%s\n' "$dnat_neg" | sed -n 4p)"

# --- 第六轮 M4：nft DNAT 无条件/regular chain/否定/output 跳过 ---
nft_nat='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 dnat to 172.17.0.2:80
		iifname != "tailscale0" tcp dport 8081 dnat to 172.17.0.2:81
		jump docker
	}
	chain docker {
		tcp dport 8082 dnat to 172.17.0.2:82
	}
	chain output {
		type nat hook output priority -100; policy accept;
		tcp dport 8083 dnat to 172.17.0.2:83
	}
}'
nft_dnat=$(printf '%s\n' "$nft_nat" | tsm_audit_nft_dnat_parse)
check "M4 nft DNAT 条数（output 跳过）" 3 "$(printf '%s\n' "$nft_dnat" | grep -c .)"
check "M4 nft 无条件 dnat 公网" $'tcp\t8080\t172.17.0.2:80\tpublic' "$(printf '%s\n' "$nft_dnat" | sed -n 1p)"
check "M4 nft iifname != tailscale0 公网" $'tcp\t8081\t172.17.0.2:81\tpublic' "$(printf '%s\n' "$nft_dnat" | sed -n 2p)"
check "M4 nft regular chain dnat 不漏报" $'tcp\t8082\t172.17.0.2:82\tpublic' "$(printf '%s\n' "$nft_dnat" | sed -n 3p)"
nft_redir='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		redirect to :8080
	}
}'
check "M4 nft 无条件 redirect 不漏报" $'-\t-\tlocal:8080\tpublic' "$(printf '%s\n' "$nft_redir" | tsm_audit_nft_dnat_parse)"

# --- 第六轮 M2：hold 残留审计报红 ---
hold_residual=$(printf '%s\n-A INPUT -j TSM-HOLD\n-N TSM-HOLD\n-A TSM-HOLD -j DROP\n' "$locked")
rc=0; printf '%s\n' "$hold_residual" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "M2 iptables hold 残留报红" 2 "$rc"
nft_hold=$(printf '%b\ntable inet tsmhold {\n\tchain input {\n\t\ttype filter hook input priority filter - 20; policy drop;\n\t}\n}\n' "$nft_locked")
rc=0; printf '%s\n' "$nft_hold" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "M2 nft hold 表残留报红" 2 "$rc"
rc=0; printf 'table inet tsmhold {\n}\n' | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "M2 仅 hold 表报红非未锁" 2 "$rc"

# --- 第六轮低危：放行在终结 DROP 之后报红 ---
drop_first=$(printf '%s\n' "$locked" | sed 's/-A TSM-LOCK -i tailscale0 -j ACCEPT/-A TSM-LOCK -j DROP\n-A TSM-LOCK -i tailscale0 -j ACCEPT/')
rc=0; printf '%s\n' "$drop_first" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "低危 DROP 后放行报红" 2 "$rc"

# --- 第六轮 M6：仅 INPUT 策略 DROP 的 WARN 说明 ---
rc=0; out_policy=$(printf -- '-P INPUT DROP\n' | tsm_audit_fw_rules_check) || rc=$?
check "M6 仅策略 DROP WARN rc" 1 "$rc"
case $out_policy in *"策略为 DROP"*) check "M6 仅策略 DROP 说明" 1 1 ;; *) check "M6 仅策略 DROP 说明" 1 0 ;; esac


# --- 第七轮 M2：DNAT 解析剥 comment，伪造不生效 ---
dnat_comment='-P PREROUTING ACCEPT
-A PREROUTING -p tcp -m tcp --dport 8080 -m comment --comment "-i tailscale0" -j DNAT --to-destination 172.17.0.2:8080'
check "M2 iptables DNAT comment 伪造入接口不报 tailnet" $'tcp\t8080\t172.17.0.2:8080\tpublic' \
  "$(printf '%s\n' "$dnat_comment" | tsm_audit_dnat_parse)"
dnat_comment2='-A PREROUTING -i eth0 -p tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:8080 -m comment --comment "hook output -i tailscale0"'
check "M2 iptables DNAT comment 在尾不伪造" $'tcp\t8080\t172.17.0.2:8080\tpublic' \
  "$(printf '%s\n' "$dnat_comment2" | tsm_audit_dnat_parse)"
nft_dnat_comment='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 dnat to 172.17.0.2:8080 comment "hook output"
	}
}'
check "M2 nft DNAT comment 伪造 hook 不漏报" $'tcp\t8080\t172.17.0.2:8080\tpublic' \
  "$(printf '%s\n' "$nft_dnat_comment" | tsm_audit_nft_dnat_parse)"
nft_dnat_brace='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 dnat to 172.17.0.2:8080 comment "} } }"
		tcp dport 9090 dnat to 172.17.0.3:9090
	}
}'
check "M2 nft comment 花括号不破坏深度" 2 \
  "$(printf '%s\n' "$nft_dnat_brace" | tsm_audit_nft_dnat_parse | grep -c .)"
# nft 规则集校验 comment 不伪造/不误报
nft_comment_ok=$(printf '%b\n' "$nft_locked" | sed 's/iifname "tailscale0" accept/iifname "tailscale0" accept comment "} policy accept"/')
rc=0; printf '%s\n' "$nft_comment_ok" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "M2 nft 规则 comment 花括号不误报" 0 "$rc"

# --- 第七轮 M5：DNAT 目标私网不报正常 ---
dnat_priv='-A PREROUTING -d 192.168.1.10/32 -p tcp --dport 8080 -j DNAT --to-destination 10.0.0.5:8080'
check "M5 iptables DNAT 私网目标 private-dst" $'tcp\t8080\t10.0.0.5:8080\tprivate-dst' \
  "$(printf '%s\n' "$dnat_priv" | tsm_audit_dnat_parse)"
rc=0; out_priv=$(_tsm_audit_dnat_report "$dnat_priv" 0) || rc=$?
check "M5 DNAT 私网目标报告 rc" 1 "$rc"
case $out_priv in *"[正常]"*) check "M5 DNAT 私网不报正常" 1 0 ;; *) check "M5 DNAT 私网不报正常" 1 1 ;; esac
nft_dnat_priv='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		ip daddr 192.168.1.10 tcp dport 8080 dnat to 10.0.0.5:8080
	}
}'
check "M5 nft DNAT 私网目标 private-dst" $'tcp\t8080\t10.0.0.5:8080\tprivate-dst' \
  "$(printf '%s\n' "$nft_dnat_priv" | tsm_audit_nft_dnat_parse)"

# --- 第七轮 M4：保留空 hold 链 audit 不恒假 ---
hold_empty=$(printf '%s\n-N TSM-HOLD\n-A FOO -p tcp --dport 22 -j TSM-HOLD\n' "$locked")
rc=0; out_hold_empty=$(printf '%s\n' "$hold_empty" | tsm_audit_fw_rules_check) || rc=$?
check "M4 空 hold 链 audit 不报红 rc" 0 "$rc"
case $out_hold_empty in *"空 TSM-HOLD"*) check "M4 空 hold 链有提示" 1 1 ;; *) check "M4 空 hold 链有提示" 1 0 ;; esac


# --- 第八轮 5：nft hold 白名单认真实渲染（filter - 20）与 -y 形态（-20）---
nft_hold_good='table inet tsmhold {
	chain forward {
		type filter hook forward priority filter - 20; policy drop;
		iifname "lo" accept
		ct state established,related accept
		iifname "tailscale0" accept
		iifname "docker0" accept
		iifname "br-0123456789ab" accept
	}
	chain input {
		type filter hook input priority filter - 20; policy drop;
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
check "第八轮 hold 真实渲染 filter - 20 可复用" 0 "$rc"
rc=0; printf '%s\n' "${nft_hold_good//priority filter - 20/priority -20}" | tsm_nft_hold_valid || rc=$?
check "第八轮 hold -y 形态 priority -20 可复用" 0 "$rc"
rc=0; printf '%s\n' "${nft_hold_good//priority filter - 20/priority filter - 10}" | tsm_nft_hold_valid || rc=$?
check "第八轮 hold priority 异常拒绝复用" 1 "$rc"
nft_hold_canonical=${nft_hold_good//meta l4proto ipv6-icmp icmpv6/icmpv6}
rc=0; printf '%s\n' "$nft_hold_canonical" | tsm_nft_hold_valid || rc=$?
check "nft hold 接受内核省略冗余协议条件的输出" 0 "$rc"
rc=0; printf '%s\n' "${nft_hold_canonical/nd-router-advert/echo-request}" | tsm_nft_hold_valid || rc=$?
check "nft hold 简化输出仍拒绝非白名单 ICMPv6 类型" 1 "$rc"
rc=0; _tsm_nft_input_rule_ok 'ip6 saddr fe80::/10 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept' || rc=$?
check "nft input 接受内核省略冗余协议条件的输出" 0 "$rc"
rc=0; _tsm_nft_input_rule_ok 'ip6 saddr fe80::/10 icmpv6 type echo-request accept' || rc=$?
check "nft input 简化输出仍拒绝非白名单 ICMPv6 类型" 1 "$rc"

# --- 第八轮低危：nft 审计校验 priority（真实渲染 filter - 10 / -y 形态 -10）---
nft_expanded=$(printf '%b\n' "$nft_locked")
rc=0; printf '%s\n' "${nft_expanded//priority -10/priority filter - 10}" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第八轮 nft priority 真实渲染通过" 0 "$rc"
rc=0; printf '%s\n' "${nft_expanded/priority -10\; policy drop/priority filter + 10\; policy drop}" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第八轮 nft input priority 异常报 BAD" 2 "$rc"
rc=0; printf '%s\n' "${nft_expanded/priority -10\; policy accept/priority -20\; policy accept}" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第八轮 nft forward priority 异常报 BAD" 2 "$rc"

# --- 第八轮低危：nft 深度计数剥引号内容（log prefix 花括号不破坏结构）---
nft_brace=$(printf 'table inet other {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\tlog prefix "{ { {" accept\n\t}\n}\n'; printf '%b\n' "$nft_locked")
rc=0; printf '%s\n' "$nft_brace" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第八轮 nft log prefix 花括号不破坏深度" 0 "$rc"
nft_dnat_brace2='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		log prefix "}}}"
		tcp dport 8080 dnat to 172.17.0.2:80
	}
}'
check "第八轮 nft DNAT log prefix 花括号不漏报" $'tcp\t8080\t172.17.0.2:80\tpublic' \
  "$(printf '%s\n' "$nft_dnat_brace2" | tsm_audit_nft_dnat_parse)"

# --- 第八轮 6：换行 comment fail-closed（DNAT/规则集/nft）---
dnat_nl='-P PREROUTING ACCEPT
-A PREROUTING -p tcp --dport 8080 -m comment --comment "x
y" -j DNAT --to-destination 172.17.0.2:80'
check "第八轮 DNAT 换行 comment 不漏报" $'-\t-\t无法判定（未闭合 comment/续行）\tpublic' \
  "$(printf '%s\n' "$dnat_nl" | tsm_audit_dnat_parse)"
dnat_nl2='-A PREROUTING -p tcp --dport 8080 -m comment --comment "x"
"y" -j DNAT --to-destination 172.17.0.2:80'
check "第八轮 DNAT 引号配平续行不漏报" $'-\t-\t无法判定（未闭合 comment/续行）\tpublic' \
  "$(printf '%s\n' "$dnat_nl2" | tsm_audit_dnat_parse)"
dnat_nl_out='-A OUTPUT -p tcp --dport 53 -m comment --comment "x
y" -j DNAT --to-destination 8.8.8.8:53'
check "第八轮 DNAT OUTPUT 换行 comment 不误报" "" \
  "$(printf '%s\n' "$dnat_nl_out" | tsm_audit_dnat_parse)"
lock_nl=$(printf '%s\n-N FOO\n-A FOO -m comment --comment "x\ny" -j TSM-LOCK\n' "$locked")
rc=0; out_lock_nl=$(printf '%s\n' "$lock_nl" | tsm_audit_fw_rules_check) || rc=$?
check "第八轮 规则集换行 comment 藏跳转报 BAD" 2 "$rc"
case $out_lock_nl in *"未闭合引号"*) check "第八轮 规则集换行 comment 明说无法判定" 1 1 ;; *) check "第八轮 规则集换行 comment 明说无法判定" 1 0 ;; esac
nft_nl=$(printf '%b\n' "$nft_locked" | awk '/iifname "tailscale0" accept/ && !done {sub(/accept$/, "accept comment \"x"); print; print "\t\ty\""; done=1; next} {print}')
rc=0; printf '%s\n' "$nft_nl" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第八轮 nft 换行 comment 报 BAD" 2 "$rc"
nft_dnat_nl='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 comment "x
y" dnat to 172.17.0.2:80
	}
}'
check "第八轮 nft DNAT 换行 comment 不漏报" $'-\t-\t无法判定（未闭合 comment/续行）\tpublic' \
  "$(printf '%s\n' "$nft_dnat_nl" | tsm_audit_nft_dnat_parse)"

# --- 第八轮 7：空 TSM-LOCK/FWD/DOCKER-USER 他人引用 audit 豁免 ---
empty_retained='-P INPUT ACCEPT
-P FORWARD ACCEPT
-N TSM-LOCK
-N TSM-FWD
-N DOCKER-USER
-N FOO
-A FOO -p tcp --dport 22 -j TSM-LOCK
-A FOO -p tcp --dport 80 -j TSM-FWD
-A FOO -p tcp --dport 443 -j DOCKER-USER'
rc=0; out_empty=$(printf '%s\n' "$empty_retained" | tsm_audit_fw_rules_check) || rc=$?
check "第八轮 空链他人引用 audit 只 WARN 未锁" 1 "$rc"
case $out_empty in *"保留的空链 TSM-LOCK TSM-FWD DOCKER-USER"*) check "第八轮 空链他人引用 audit 有提示" 1 1 ;; *) check "第八轮 空链他人引用 audit 有提示" 1 0 ;; esac
case $out_empty in *BAD*) check "第八轮 空链他人引用 audit 不报 BAD" 1 0 ;; *) check "第八轮 空链他人引用 audit 不报 BAD" 1 1 ;; esac
nonempty_ref=$(printf '%s\n-N FOO\n-A FOO -p tcp --dport 22 -j TSM-LOCK\n' "$locked")
rc=0; printf '%s\n' "$nonempty_ref" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第八轮 非空链他人引用 audit 仍严格" 2 "$rc"
empty_key_jump='-P INPUT DROP
-N TSM-LOCK
-A INPUT -j TSM-LOCK'
rc=0; printf '%s\n' "$empty_key_jump" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第八轮 空链关键跳转 audit 仍严格" 2 "$rc"
hold_cond=$(printf '%s\n-N TSM-HOLD\n' "$locked" | sed 's/-A INPUT -j TSM-LOCK/-A INPUT -p tcp --dport 22 -j TSM-HOLD\n-A INPUT -j TSM-LOCK/')
rc=0; printf '%s\n' "$hold_cond" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第八轮 INPUT 条件引用空 hold 不破坏首跳判定" 0 "$rc"

# --- 第八轮 4/6/7：假二进制驱动 audit 双后端/残留/快照/恢复/lock_intact ---
mkdir -p "$TSM_STATE/bin"
export FAKE_FULL_FILE=$TSM_STATE/full.rules
export FAKE_NFT_FILE=$TSM_STATE/nft.rules
cat >"$TSM_STATE/bin/iptables" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *"-t nat"*) printf -- '-P PREROUTING ACCEPT\n' ;;
  *"-S INPUT") printf -- '-P INPUT ACCEPT\n' ;;
  *"-S FORWARD") printf -- '-P FORWARD ACCEPT\n' ;;
  *"-S DOCKER-USER") printf -- '-N DOCKER-USER\n' ;;
  *) cat "$FAKE_FULL_FILE" ;;
esac
EOF
# 假 iptables-save（第九轮 5 交叉校验）：默认把 FAKE_FULL_FILE 的
# -S 文本机械转成 save -c 形态（与假 -S 一致）；攻击样本经
# FAKE_SAVE_FILE/FAKE_SAVE_NAT_FILE 注入真实 save 渲染（伪造段
# 原样出现、文法违规），验交叉校验检出。
cat >"$TSM_STATE/bin/iptables-save" <<'EOF'
#!/usr/bin/env bash
gen_save() { # 表名 -S文本文件
  printf '# Generated by iptables-save v1.8.10 (fake) on test\n*%s\n' "$1"
  awk '$1=="-P"{printf ":%s %s [0:0]\n",$2,$3;next}
       $1=="-N"{printf ":%s - [0:0]\n",$2;next}
       $1=="-A"{printf "[0:0] %s\n",$0;next}
       {print}' "$2"
  printf 'COMMIT\n# Completed on test\n'
}
case "$*" in
  *"-t nat"*)
    if [[ -n ${FAKE_SAVE_NAT_FILE:-} ]]; then cat "$FAKE_SAVE_NAT_FILE"
    else printf '*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n'; fi ;;
  *)
    if [[ -n ${FAKE_SAVE_FILE:-} ]]; then cat "$FAKE_SAVE_FILE"
    else gen_save filter "$FAKE_FULL_FILE"; fi ;;
esac
EOF
cat >"$TSM_STATE/bin/nft" <<'EOF'
#!/usr/bin/env bash
if [[ $* == *"-j"* ]]; then
  if [[ -n ${FAKE_NFT_JSON_FILE:-} ]]; then
    cat "$FAKE_NFT_JSON_FILE"
  else
    cat <<'JSON'
{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"fake","json_schema_version":1}},{"table":{"family":"inet","name":"tsm","handle":1}},{"chain":{"family":"inet","table":"tsm","name":"input","handle":1,"type":"filter","hook":"input","prio":-10,"policy":"drop"}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":2,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":{"set":["established","related"]}}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":4,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"tailscale0"}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":5,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":67}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":68}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":60,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":547}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":546}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":6,"expr":[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"ipv6-icmp"}},{"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":{"set":["destination-unreachable","packet-too-big","time-exceeded","parameter-problem"]}}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":61,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":{"prefix":{"addr":"fe80::","len":10}}}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"ipv6-icmp"}},{"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":{"set":["nd-router-advert","nd-neighbor-solicit","nd-neighbor-advert"]}}},{"accept":null}]}},{"chain":{"family":"inet","table":"tsm","name":"forward","handle":2,"type":"filter","hook":"forward","prio":-10,"policy":"accept"}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":7,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"return":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":8,"expr":[{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":{"set":["established","related"]}}},{"return":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":9,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"tailscale0"}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":10,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"docker0"}},{"return":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":11,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-0123456789ab"}},{"return":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":12,"expr":[{"drop":null}]}}]}
JSON
  fi
else
  cat "$FAKE_NFT_FILE"
fi
EOF
chmod +x "$TSM_STATE/bin/iptables" "$TSM_STATE/bin/iptables-save" "$TSM_STATE/bin/nft"
saved_path=$PATH
tsm_ipv6_enabled() { return 1; }

# 4：主后端锁定完整、另一后端二进制缺失 => 无法判定 rc>=1 明说，不报干净
printf '%s\n' "$locked" >"$FAKE_FULL_FILE"
TSM_FW_BACKEND=iptables
tsm_have() { case $1 in nft|ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
PATH="$TSM_STATE/bin:$saved_path"
rc=0; out_other=$(tsm_audit_fw_report 2>&1) || rc=$?
PATH=$saved_path
check "第八轮 另一后端 nft 缺失 rc 至少 1" 1 "$rc"
case $out_other in *"无法判定"*"nft"*) check "第八轮 另一后端 nft 缺失明说" 1 1 ;; *) check "第八轮 另一后端 nft 缺失明说" 1 0 ;; esac
printf '%s\n' "${nft_expanded//priority -10/priority filter - 10}" >"$FAKE_NFT_FILE"
TSM_FW_BACKEND=nftables
tsm_have() { case $1 in iptables|ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
PATH="$TSM_STATE/bin:$saved_path"
rc=0; out_other2=$(tsm_audit_fw_report 2>&1) || rc=$?
PATH=$saved_path
check "第八轮 另一后端 iptables 缺失 rc 至少 1" 1 "$rc"
case $out_other2 in *"无法判定"*"iptables"*) check "第八轮 另一后端 iptables 缺失明说" 1 1 ;; *) check "第八轮 另一后端 iptables 缺失明说" 1 0 ;; esac
export TSM_FW_BACKEND=auto
tsm_have() { case $1 in ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }

# 7：残留检测空链豁免、非空严格、换行 comment 无法判定
printf '%s\n' "$empty_retained" >"$FAKE_FULL_FILE"
PATH="$TSM_STATE/bin:$saved_path"
rc=0; out_res=$(tsm_fw_residual_present iptables 2>&1) || rc=$?
check "第八轮 空链他人引用不计残留" 1 "$rc"
case $out_res in *"空 TSM-LOCK"*) check "第八轮 残留检测空链有提示" 1 1 ;; *) check "第八轮 残留检测空链有提示" 1 0 ;; esac
rc=0; tsm_fw_residual_active iptables >/dev/null 2>&1 || rc=$?
check "第八轮 空链他人引用无实际锁定效果" 1 "$rc"
printf '%s\n-A TSM-LOCK -j DROP\n' "$empty_retained" >"$FAKE_FULL_FILE"
rc=0; tsm_fw_residual_present iptables >/dev/null 2>&1 || rc=$?
check "第八轮 非空链仍算残留" 0 "$rc"
printf -- '-P INPUT ACCEPT\n-N FOO\n-A FOO -m comment --comment "x\ny" -j TSM-LOCK\n' >"$FAKE_FULL_FILE"
rc=0; tsm_fw_residual_present iptables >/dev/null 2>&1 || rc=$?
check "第八轮 残留检测换行 comment 无法判定" 2 "$rc"
rc=0; tsm_fw_residual_active iptables >/dev/null 2>&1 || rc=$?
check "第八轮 残留效果换行 comment 无法判定" 2 "$rc"

# 6/7：快照解析空链不拒绝再锁、非空/换行 comment 拒绝
printf '%s\n' "$empty_retained" >"$FAKE_FULL_FILE"
rc=0; snap_out=$(_tsm_fw_snapshot_generate iptables 2>"$TSM_STATE/snap.err") || rc=$?
check "第八轮 快照空链他人引用不拒绝再锁" 0 "$rc"
case $(cat "$TSM_STATE/snap.err") in *"不拒绝再锁"*) check "第八轮 快照空链有提示" 1 1 ;; *) check "第八轮 快照空链有提示" 1 0 ;; esac
case $snap_out in *"# input_policy_v4=ACCEPT"*) check "第八轮 快照空链元数据正常" 1 1 ;; *) check "第八轮 快照空链元数据正常" 1 0 ;; esac
printf '%s\n-A TSM-LOCK -j DROP\n' "$empty_retained" >"$FAKE_FULL_FILE"
rc=0; _tsm_fw_snapshot_generate iptables >/dev/null 2>&1 || rc=$?
check "第八轮 快照非空残留仍拒绝" 1 "$rc"
printf -- '-P INPUT ACCEPT\n-N FOO\n-A FOO -m comment --comment "x\ny" -j TSM-LOCK\n' >"$FAKE_FULL_FILE"
rc=0; _tsm_fw_snapshot_generate iptables >/dev/null 2>"$TSM_STATE/snap.err" || rc=$?
check "第八轮 快照换行 comment 拒绝锁网" 1 "$rc"
case $(cat "$TSM_STATE/snap.err") in *"未闭合"*) check "第八轮 快照换行 comment 明说" 1 1 ;; *) check "第八轮 快照换行 comment 明说" 1 0 ;; esac
PATH=$saved_path

# 低危：快照元数据只认头段，证据段伪元数据/伪完整标记不采信
saved_snapshot=$TSM_FW_SNAPSHOT
export TSM_FW_SNAPSHOT=$TSM_STATE/snap-test
cat >"$TSM_FW_SNAPSHOT" <<'EOF'
# tsm firewall snapshot v4 backend=iptables time=2026-12-12T00:00:00+00:00
# state=pre-lock
# backend=iptables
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
-A FOO -m comment --comment "x
# input_policy_v4=DROP
y" -j ACCEPT
# --- iptables -w 5 -t nat -S ---
-P PREROUTING ACCEPT
# --- iptables-save ---
*filter
COMMIT
# tsm-snapshot-complete=1
EOF
check "第八轮 快照头段元数据优先于证据伪造" ACCEPT "$(tsm_fw_snapshot_meta input_policy_v4)"
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "第八轮 快照完整校验通过" 0 "$rc"
grep -v '^# input_policy_v4=ACCEPT$' "$TSM_FW_SNAPSHOT" >"$TSM_STATE/snap-fake"
cp "$TSM_STATE/snap-fake" "$TSM_FW_SNAPSHOT"
check "第八轮 证据段伪元数据不采信" "" "$(tsm_fw_snapshot_meta input_policy_v4)"
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "第八轮 证据段伪元数据校验拒绝" 1 "$rc"
cat >"$TSM_FW_SNAPSHOT" <<'EOF'
# tsm firewall snapshot v4 backend=iptables time=2026-12-12T00:00:00+00:00
# state=pre-lock
# backend=iptables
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
-P PREROUTING ACCEPT
# --- iptables-save ---
*filter
# tsm-snapshot-complete=1
COMMIT
EOF
rc=0; tsm_fw_snapshot_validate iptables 2>/dev/null || rc=$?
check "第八轮 证据段伪完整标记校验拒绝" 1 "$rc"

# 7：restore_verify 空链豁免、非空/换行 comment 严格（快照元数据同上头段）
cat >"$TSM_FW_SNAPSHOT" <<'EOF'
# tsm firewall snapshot v4 backend=iptables time=2026-12-12T00:00:00+00:00
# state=pre-lock
# backend=iptables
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
-P PREROUTING ACCEPT
# --- iptables-save ---
*filter
COMMIT
# tsm-snapshot-complete=1
EOF
printf '%s\n' "$empty_retained" >"$FAKE_FULL_FILE"
PATH="$TSM_STATE/bin:$saved_path"
rc=0; out_verify=$(tsm_fw_restore_verify iptables 2>&1) || rc=$?
check "第八轮 restore_verify 空链他人引用不判半回滚" 0 "$rc"
case $out_verify in *"保留的空链"*) check "第八轮 restore_verify 空链有提示" 1 1 ;; *) check "第八轮 restore_verify 空链有提示" 1 0 ;; esac
printf '%s\n-A TSM-FWD -j DROP\n' "$empty_retained" >"$FAKE_FULL_FILE"
rc=0; tsm_fw_restore_verify iptables >/dev/null 2>&1 || rc=$?
check "第八轮 restore_verify 非空链仍判半回滚" 1 "$rc"
printf -- '-P INPUT ACCEPT\n-N FOO\n-A FOO -m comment --comment "x\ny" -j TSM-LOCK\n' >"$FAKE_FULL_FILE"
rc=0; tsm_fw_restore_verify iptables >/dev/null 2>&1 || rc=$?
check "第八轮 restore_verify 换行 comment 不报成功" 1 "$rc"

# 7：lock_intact 锁定完整为真、空链保留的未锁状态为假（不恒假/不假真）
tsm_load_lib guard
printf '%s\n' "$locked" >"$FAKE_FULL_FILE"
rc=0; tsm_guard_lock_intact iptables || rc=$?
check "第八轮 lock_intact 锁定完整" 0 "$rc"
printf '%s\n' "$empty_retained" >"$FAKE_FULL_FILE"
rc=0; tsm_guard_lock_intact iptables || rc=$?
check "第八轮 lock_intact 空链保留未锁为假" 1 "$rc"
PATH=$saved_path
export TSM_FW_SNAPSHOT=$saved_snapshot
tsm_have() { command -v "$1" >/dev/null 2>&1; }
tsm_ipv6_enabled() { [[ -e /proc/net/if_inet6 ]]; }

# --- 第九轮 5：平衡引号换行 comment 伪造锁定段，save 交叉校验检出 ---
# 真实规则集：策略 ACCEPT、无 TSM 链，仅 FOO/F 两条 comment 规则，
# comment 值 x"\n<伪造锁定段>\n-A F -m comment --comment "y。
# 前提（真机未验）：-S 原样渲染 comment 引号/换行，则每物理行
# 引号配平、行形状合法，单数据源与真锁定同形。
attack_s=$(printf -- '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N FOO\n-N F\n-A FOO -m comment --comment "x"\n%s\n-A F -m comment --comment "y" -j ACCEPT' "$locked")
attack_save=$(printf -- '# Generated by iptables-save v1.8.10 on test\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:FOO - [0:0]\n:F - [0:0]\n[0:0] -A FOO -m comment --comment "x"\n%s\n[0:0] -A F -m comment --comment "y" -j ACCEPT\nCOMMIT\n# Completed on test' "$locked")
rc=0; printf '%s\n' "$attack_s" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第九轮 伪造段单数据源不可区分（前提记录）" 0 "$rc"
rc=0; _tsm_ipt_save_crosscheck filter "$attack_s" "$attack_save" >/dev/null || rc=$?
check "第九轮 伪造锁定段交叉校验检出" 1 "$rc"
# 合法锁定 + 一致 save 交叉校验通过（样本文件全链路 rc=0）
save_of() { # 表名，stdin 读 -S 文本，输出 save -c 形态
  printf '*%s\n' "$1"
  awk '$1=="-P"{printf ":%s %s [0:0]\n",$2,$3;next}
       $1=="-N"{printf ":%s - [0:0]\n",$2;next}
       $1=="-A"{printf "[0:0] %s\n",$0;next}
       {print}'
  printf 'COMMIT\n'
}
nat_builtins='-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT'
printf '%s\n# nat\n%s\n# save-filter\n%s\n# save-nat\n%s\n' \
  "$locked" "$nat_builtins" \
  "$(printf '%s\n' "$locked" | save_of filter)" \
  "$(printf '%s\n' "$nat_builtins" | save_of nat)" >"$fw_sample"
rc=0; tsm_audit_fw_report "$fw_sample" >/dev/null || rc=$?
check "第九轮 合法锁定双数据源一致 rc" 0 "$rc"
printf '%s\n# nat\n%s\n# save-filter\n%s\n# save-nat\n%s\n' \
  "$attack_s" "$nat_builtins" "$attack_save" \
  "$(printf '%s\n' "$nat_builtins" | save_of nat)" >"$fw_sample"
rc=0; out_attack=$(tsm_audit_fw_report "$fw_sample") || rc=$?
check "第九轮 伪造锁定段 audit 报 BAD rc" 2 "$rc"
case $out_attack in *"交叉校验不一致"*) check "第九轮 伪造段 audit 明说交叉校验" 1 1 ;; *) check "第九轮 伪造段 audit 明说交叉校验" 1 0 ;; esac

# 第九轮 5：同法藏 DNAT（伪造 OUTPUT 行），nat 交叉校验检出
nat_hide_s='-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-A PREROUTING -m comment --comment "x"
-A OUTPUT -m comment --comment "y" -j DNAT --to-destination 172.17.0.2:80'
nat_hide_save='*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
[0:0] -A PREROUTING -m comment --comment "x"
-A OUTPUT -m comment --comment "y" -j DNAT --to-destination 172.17.0.2:80
COMMIT'
check "第九轮 藏 DNAT 单数据源漏报（前提记录）" "" \
  "$(printf '%s\n' "$nat_hide_s" | tsm_audit_dnat_parse)"
rc=0; _tsm_ipt_save_crosscheck nat "$nat_hide_s" "$nat_hide_save" >/dev/null || rc=$?
check "第九轮 藏 DNAT 交叉校验检出" 1 "$rc"
rc=0; out_hide=$(_tsm_audit_dnat_report "$nat_hide_s" 1 "$nat_hide_save") || rc=$?
check "第九轮 藏 DNAT 未锁时报暴露 rc" 2 "$rc"
case $out_hide in *"无法判定"*"交叉校验"*) check "第九轮 藏 DNAT 明说无法判定" 1 1 ;; *) check "第九轮 藏 DNAT 明说无法判定" 1 0 ;; esac
rc=0; _tsm_audit_dnat_report "$nat_hide_s" 0 "$nat_hide_save" >/dev/null || rc=$?
check "第九轮 藏 DNAT 锁定完整时报注意 rc" 1 "$rc"
# 攻击者给伪造行加计数前缀骗 save，则 -S 行形状违规被解析兜住
nat_hide_prefix='-P PREROUTING ACCEPT
-A PREROUTING -m comment --comment "x"
[0:0] -A OUTPUT -m comment --comment "y" -j DNAT --to-destination 172.17.0.2:80'
case $(printf '%s\n' "$nat_hide_prefix" | tsm_audit_dnat_parse) in
  *"无法判定"*) check "第九轮 伪造行带计数前缀形状检出" 1 1 ;;
  *) check "第九轮 伪造行带计数前缀形状检出" 1 0 ;;
esac

# --- 第九轮 6：goto 空链不豁免 ---
goto_hold=$(printf '%s\n-N TSM-HOLD\n' "$locked" |
  sed 's/-A INPUT -j TSM-LOCK/-A INPUT -p tcp --dport 22 -g TSM-HOLD\n-A INPUT -j TSM-LOCK/')
rc=0; out_goto=$(printf '%s\n' "$goto_hold" | tsm_audit_fw_rules_check) || rc=$?
check "第九轮 条件 goto 空 hold 挡管理通道报 BAD" 2 "$rc"
case $out_goto in *"goto"*) check "第九轮 goto 报红明说 goto" 1 1 ;; *) check "第九轮 goto 报红明说 goto" 1 0 ;; esac
goto_lock=$(printf '%s\n' "$empty_retained" | sed 's/-j TSM-LOCK/-g TSM-LOCK/')
rc=0; printf '%s\n' "$goto_lock" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第九轮 goto 空 TSM-LOCK 不豁免报不完整" 2 "$rc"
goto_after=$(printf '%s\n-N TSM-HOLD\n-A INPUT -p tcp --dport 22 -g TSM-HOLD\n' "$locked")
rc=0; printf '%s\n' "$goto_after" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第九轮 锁定跳转后 goto 仍按残留报" 2 "$rc"

# --- 第九轮低危：DNAT scope 收窄（lo/OUTPUT 本地代理/死链）---
nat_scope='-P PREROUTING ACCEPT
-P OUTPUT ACCEPT
-N PROXY
-N DEAD
-A OUTPUT -j PROXY
-A PROXY -p tcp --dport 80 -j REDIRECT --to-ports 8080
-A DEAD -p tcp --dport 81 -j DNAT --to-destination 172.17.0.2:81
-A PREROUTING -i lo -p tcp --dport 82 -j DNAT --to-destination 127.0.0.1:82
-A PREROUTING -d 127.0.0.1/32 -p tcp --dport 83 -j REDIRECT --to-ports 8083
-A PREROUTING -s 192.168.1.0/24 -p tcp --dport 84 -j DNAT --to-destination 172.17.0.2:84'
dnat_scope=$(printf '%s\n' "$nat_scope" | tsm_audit_dnat_parse)
check "第九轮 DNAT 本地代理/死链不报条数" 3 "$(printf '%s\n' "$dnat_scope" | grep -c .)"
check "第九轮 DNAT -i lo loopback" $'tcp\t82\t127.0.0.1:82\tloopback' \
  "$(printf '%s\n' "$dnat_scope" | sed -n 1p)"
check "第九轮 DNAT 回环目标 loopback" $'tcp\t83\tlocal:8083\tloopback' \
  "$(printf '%s\n' "$dnat_scope" | sed -n 2p)"
check "第九轮 DNAT 仅源限定不收窄" $'tcp\t84\t172.17.0.2:84\tpublic' \
  "$(printf '%s\n' "$dnat_scope" | sed -n 3p)"
nft_nat_scope='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "lo" tcp dport 82 dnat to 127.0.0.1:82
		ip daddr 127.0.0.1 tcp dport 83 redirect to :8083
		tcp dport 84 dnat to 172.17.0.2:84
	}
	chain proxy {
		tcp dport 80 redirect to :8080
	}
	chain output {
		type nat hook output priority -100; policy accept;
		jump proxy
	}
	chain dead {
		tcp dport 81 dnat to 172.17.0.2:81
	}
}'
nft_scope=$(printf '%s\n' "$nft_nat_scope" | tsm_audit_nft_dnat_parse)
check "第九轮 nft DNAT 本地代理/死链不报条数" 3 "$(printf '%s\n' "$nft_scope" | grep -c .)"
check "第九轮 nft DNAT lo loopback" $'tcp\t82\t127.0.0.1:82\tloopback' \
  "$(printf '%s\n' "$nft_scope" | sed -n 1p)"
check "第九轮 nft DNAT 回环目标 loopback" $'tcp\t83\tlocal:8083\tloopback' \
  "$(printf '%s\n' "$nft_scope" | sed -n 2p)"
check "第九轮 nft DNAT 无限定 public" $'tcp\t84\t172.17.0.2:84\tpublic' \
  "$(printf '%s\n' "$nft_scope" | sed -n 3p)"

# --- 第九轮 7：坏 hold 重建先 flush 建链、非首位才插跳转 ---
reapply_plan_ipt=$(tsm_fw_reapply_plan iptables)
hold_first_line=$(printf '%s\n' "$reapply_plan_ipt" | sed -n 1p)
case $hold_first_line in
  *"-I INPUT 1 -j TSM-HOLD && iptables -w 5 -F TSM-HOLD"*)
    check "第九轮 hold 不先插跳转再 flush" 1 0 ;;
  *) check "第九轮 hold 不先插跳转再 flush" 1 1 ;;
esac
case $hold_first_line in
  *'-F TSM-HOLD && iptables -w 5 -A TSM-HOLD -j DROP'*'{ [ "$_tsm_head" = "-j TSM-HOLD" ] || iptables -w 5 -I INPUT 1 -j TSM-HOLD; }'*)
    check "第九轮 hold flush 落 DROP 后才插跳转" 1 1 ;;
  *) check "第九轮 hold flush 落 DROP 后才插跳转" 1 0 ;;
esac
# 假 iptables 状态机真执行 hold 行：坏 hold accept-all + 跳转
# 不可达 + flush 失败时，跳转绝不被插到首位激活坏 hold。
mkdir -p "$TSM_STATE/bin2" "$TSM_STATE/ipt-state"
export FAKE_IPT_STATE=$TSM_STATE/ipt-state
cat >"$TSM_STATE/bin2/iptables" <<'EOF'
#!/usr/bin/env bash
[[ ${1:-} == -w ]] && shift 2
cmd=$1; shift
case $cmd in
  -S)
    if [[ -n ${1:-} ]]; then
      [[ -f $FAKE_IPT_STATE/$1.rules ]] || { echo "iptables: No chain/target/match by that name." >&2; exit 1; }
      case $1 in INPUT|FORWARD|OUTPUT) printf -- '-P %s ACCEPT\n' "$1" ;;
        *) printf -- '-N %s\n' "$1" ;; esac
      cat "$FAKE_IPT_STATE/$1.rules"
    else
      for f in "$FAKE_IPT_STATE"/*.rules; do
        c=$(basename "$f" .rules)
        case $c in INPUT|FORWARD|OUTPUT) printf -- '-P %s ACCEPT\n' "$c" ;;
          *) printf -- '-N %s\n' "$c" ;; esac
        cat "$f"
      done
    fi ;;
  -N) [[ -f $FAKE_IPT_STATE/$1.rules ]] && exit 1; : >"$FAKE_IPT_STATE/$1.rules" ;;
  -F) [[ ${FAKE_FAIL_FLUSH:-0} == 1 ]] && exit 1; : >"$FAKE_IPT_STATE/$1.rules" ;;
  -A) printf -- '-A %s\n' "$*" >>"$FAKE_IPT_STATE/$1.rules" ;;
  -I)
    chain=$1 pos=$2; shift 2
    awk -v pos="$pos" -v line="-A $chain $*" \
      'NR==pos{print line} {print} END{if (NR<pos) print line}' \
      "$FAKE_IPT_STATE/$chain.rules" >"$FAKE_IPT_STATE/tmp.rules"
    mv "$FAKE_IPT_STATE/tmp.rules" "$FAKE_IPT_STATE/$chain.rules" ;;
  -D)
    chain=$1 pos=$2
    awk -v pos="$pos" 'NR!=pos' "$FAKE_IPT_STATE/$chain.rules" \
      >"$FAKE_IPT_STATE/tmp.rules"
    mv "$FAKE_IPT_STATE/tmp.rules" "$FAKE_IPT_STATE/$chain.rules" ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$TSM_STATE/bin2/iptables"
_run_hold_line() { eval "$1"; }
printf -- '-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j TSM-HOLD\n' \
  >"$FAKE_IPT_STATE/INPUT.rules"
printf -- '-A TSM-HOLD -j ACCEPT\n' >"$FAKE_IPT_STATE/TSM-HOLD.rules"
rc=0; PATH="$TSM_STATE/bin2:$saved_path" FAKE_FAIL_FLUSH=1 \
  _run_hold_line "$hold_first_line" || rc=$?
check "第九轮 坏 hold flush 失败整行失败" 1 "$([[ $rc -ne 0 ]] && echo 1 || echo 0)"
check "第九轮 坏 hold flush 失败跳转未激活" \
  "-A INPUT -p tcp --dport 22 -j ACCEPT" \
  "$(head -1 "$FAKE_IPT_STATE/INPUT.rules")"
awk 'BEGIN { for (rule=0; rule<8192; rule++) print "-A INPUT -p tcp --dport 443 -j ACCEPT" }' >>"$FAKE_IPT_STATE/INPUT.rules"
rc=0; PATH="$TSM_STATE/bin2:$saved_path" \
  _run_hold_line "$hold_first_line" || rc=$?
check "第九轮 坏 hold 重建成功 rc" 0 "$rc"
check "第九轮 坏 hold 重建后跳转首位唯一" 1 \
  "$(grep -c '^-A INPUT -j TSM-HOLD$' "$FAKE_IPT_STATE/INPUT.rules")"
check "第九轮 坏 hold 重建后首位是跳转" "-A INPUT -j TSM-HOLD" \
  "$(head -1 "$FAKE_IPT_STATE/INPUT.rules")"
check "第九轮 坏 hold 重建后链尾 DROP" "-A TSM-HOLD -j DROP" \
  "$(tail -1 "$FAKE_IPT_STATE/TSM-HOLD.rules")"
printf -- '-A INPUT -j TSM-HOLD\n-A INPUT -p tcp --dport 22 -j ACCEPT\n' \
  >"$FAKE_IPT_STATE/INPUT.rules"
printf -- '-A TSM-HOLD -j ACCEPT\n' >"$FAKE_IPT_STATE/TSM-HOLD.rules"
rc=0; PATH="$TSM_STATE/bin2:$saved_path" FAKE_FAIL_FLUSH=1 \
  _run_hold_line "$hold_first_line" || rc=$?
check "第九轮 首位坏 hold flush 失败整行失败" 1 "$([[ $rc -ne 0 ]] && echo 1 || echo 0)"
check "第九轮 首位坏 hold 位置不恶化" "-A INPUT -j TSM-HOLD" \
  "$(head -1 "$FAKE_IPT_STATE/INPUT.rules")"

# --- 第九轮 5：假二进制驱动 audit/残留/快照/恢复校验交叉校验 ---
printf '%s\n' "$attack_s" >"$FAKE_FULL_FILE"
printf '%s\n' "$attack_save" >"$TSM_STATE/attack.save"
export FAKE_SAVE_FILE=$TSM_STATE/attack.save
tsm_ipv6_enabled() { return 1; }
TSM_FW_BACKEND=iptables
tsm_have() { case $1 in nft|ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
PATH="$TSM_STATE/bin:$saved_path"
rc=0; out_fake_attack=$(tsm_audit_fw_report 2>&1) || rc=$?
check "第九轮 假二进制伪造段 audit rc" 2 "$rc"
case $out_fake_attack in *"交叉校验不一致"*) check "第九轮 假二进制伪造段 audit 明说" 1 1 ;; *) check "第九轮 假二进制伪造段 audit 明说" 1 0 ;; esac
rc=0; tsm_fw_residual_present iptables >/dev/null 2>&1 || rc=$?
check "第九轮 伪造段残留检测无法判定" 2 "$rc"
rc=0; tsm_fw_residual_active iptables >/dev/null 2>&1 || rc=$?
check "第九轮 伪造段残留效果无法判定" 2 "$rc"
rc=0; _tsm_fw_snapshot_generate iptables >/dev/null 2>&1 || rc=$?
check "第九轮 伪造段快照拒绝锁网" 1 "$rc"
export TSM_FW_SNAPSHOT=$TSM_STATE/dummy-snapshot
printf '# dummy\n' >"$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_restore_verify iptables >/dev/null 2>&1 || rc=$?
check "第九轮 伪造段恢复校验不报成功" 1 "$rc"
unset FAKE_SAVE_FILE
printf '%s\n' "$locked" >"$FAKE_FULL_FILE"
rc=0; out_fake_locked=$(tsm_audit_fw_report 2>&1) || rc=$?
check "第九轮 合法锁定 audit 仅另一后端缺失 rc" 1 "$rc"
case $out_fake_locked in *"锁定完整"*) check "第九轮 合法锁定 audit 报完整" 1 1 ;; *) check "第九轮 合法锁定 audit 报完整" 1 0 ;; esac
case $out_fake_locked in *"交叉校验不一致"*) check "第九轮 合法锁定无交叉校验误报" 1 0 ;; *) check "第九轮 合法锁定无交叉校验误报" 1 1 ;; esac
PATH=$saved_path
export TSM_FW_BACKEND=auto
export TSM_FW_SNAPSHOT=$saved_snapshot
tsm_have() { command -v "$1" >/dev/null 2>&1; }
tsm_ipv6_enabled() { [[ -e /proc/net/if_inet6 ]]; }

# --- 第十轮 2/3/低危：nft JSON 第二数据源、goto 贯通、save 参数 ---
# 合法 nft 文本（真实渲染 priority filter - 10）与 JSON 一致
nft_legit_text=$(printf '%s\n' "${nft_expanded//priority -10/priority filter - 10}")
nft_legit_json='{"nftables":[{"table":{"family":"inet","name":"tsm","handle":1}},{"chain":{"family":"inet","table":"tsm","name":"input","handle":1,"type":"filter","hook":"input","prio":-10,"policy":"drop"}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":2,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":3,"expr":[{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":{"set":["established","related"]}}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":4,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"tailscale0"}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":5,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":67}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":68}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":60,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":547}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":546}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":6,"expr":[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"ipv6-icmp"}},{"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":{"set":["destination-unreachable","packet-too-big","time-exceeded","parameter-problem"]}}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"input","handle":61,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":{"prefix":{"addr":"fe80::","len":10}}}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"ipv6-icmp"}},{"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":{"set":["nd-router-advert","nd-neighbor-solicit","nd-neighbor-advert"]}}},{"accept":null}]}},{"chain":{"family":"inet","table":"tsm","name":"forward","handle":2,"type":"filter","hook":"forward","prio":-10,"policy":"accept"}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":7,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"return":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":8,"expr":[{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":{"set":["established","related"]}}},{"return":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":9,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"tailscale0"}},{"accept":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":10,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"docker0"}},{"return":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":11,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-0123456789ab"}},{"return":null}]}},{"rule":{"family":"inet","table":"tsm","chain":"forward","handle":12,"expr":[{"drop":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_legit_text" "$nft_legit_json" >/dev/null || rc=$?
check "第十轮2 nft 合法文本 JSON 一致" 0 "$rc"
nft_state_in_json=$(printf '%s' "$nft_legit_json" | python3 -c '
import json,sys
data=json.load(sys.stdin)
for entry in data["nftables"]:
    for expression in entry.get("rule", {}).get("expr", []):
        match=expression.get("match", {})
        if match.get("left") == {"ct": {"key": "state"}}:
            match["op"]="in"
            match["right"]=match["right"]["set"]
print(json.dumps(data))')
rc=0; _tsm_nft_json_crosscheck "$nft_legit_text" "$nft_state_in_json" >/dev/null || rc=$?
check "nft 1.1.6 ct state in 数组与文本一致" 0 "$rc"
rc=0; _tsm_nft_json_crosscheck "$nft_legit_text" "${nft_state_in_json//related/new}" >/dev/null || rc=$?
check "nft ct state in 数组改变状态仍检出" 1 "$rc"
rc=0; _tsm_nft_json_crosscheck "$nft_legit_text" "${nft_state_in_json//\"in\"/\"!=\"}" >/dev/null || rc=$?
check "nft ct state 否定运算符不与 in 混同" 1 "$rc"

# 第十一轮 H1：计数配平伪造——真实 JSON input 第 4 条是 eth0
# accept，文本同位置是白名单 udp 规则，逐链规则数完全配平，
# 旧计数摘要逐行相等；内容级指纹必须检出。
# 直接把 udp sport 规则的 expr 换成 eth0 accept（计数不变）
nft_balanced_json=$(printf '%s' "$nft_legit_json" | python3 -c '
import json,sys
d=json.load(sys.stdin)
for it in d["nftables"]:
    r=it.get("rule")
    if r and r["chain"]=="input" and r.get("handle")==5:
        r["expr"]=[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"accept":None}]
print(json.dumps(d))')
rc=0; _tsm_nft_json_crosscheck "$nft_legit_text" "$nft_balanced_json" >/dev/null || rc=$?
check "第十一轮H1 nft 计数配平 eth0 accept 内容指纹检出" 1 "$rc"
# 重复表/链声明 fail-closed（真实 nft list 永不重复，伪造段拼接痕迹）
rc=0; printf '%s\n%s\n' "$nft_legit_text" "$nft_legit_text" | _tsm_nft_text_summary >/dev/null || rc=$?
check "第十一轮H1 nft 文本重复表声明拒绝" 1 "$rc"
nft_dup_chain_json=$(printf '%s' "$nft_legit_json" | python3 -c '
import json,sys
d=json.load(sys.stdin)
d["nftables"].append({"chain":{"family":"inet","table":"tsm","name":"input","type":"filter","hook":"input","prio":-10,"policy":"drop"}})
print(json.dumps(d))')
rc=0; _tsm_nft_json_crosscheck "$nft_legit_text" "$nft_dup_chain_json" >/dev/null || rc=$?
check "第十一轮H1 nft JSON 重复链声明拒绝" 1 "$rc"
# 第十一轮中危2：匿名 vmap 第二目标 / 命名 vmap elements 的
# DNAT 链可达性不漏报
nft_vmap_anon='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport vmap { 80 : jump web, 8443 : jump hidden }
	}
	chain web {
		tcp dport 80 dnat to 172.17.0.2:80
	}
	chain hidden {
		tcp dport 8443 dnat to 172.17.0.3:443
	}
}'
check "第十一轮2 nft 匿名 vmap 第二目标 DNAT 不漏报" \
  "$(printf 'tcp\t80\t172.17.0.2:80\tpublic\ntcp\t8443\t172.17.0.3:443\tpublic')" \
  "$(printf '%s\n' "$nft_vmap_anon" | tsm_audit_nft_dnat_parse)"
nft_vmap_named='table ip nat {
	map portmap {
		type inet_service : verdict
		elements = { 80 : jump web, 8443 : jump hidden }
	}
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport vmap @portmap
	}
	chain web {
		tcp dport 80 dnat to 172.17.0.2:80
	}
	chain hidden {
		tcp dport 8443 dnat to 172.17.0.3:443
	}
}'
check "第十一轮2 nft 命名 vmap elements DNAT 不漏报" \
  "$(printf 'tcp\t80\t172.17.0.2:80\tpublic\ntcp\t8443\t172.17.0.3:443\tpublic')" \
  "$(printf '%s\n' "$nft_vmap_named" | tsm_audit_nft_dnat_parse)"
# 平衡引号 comment 伪造 tsm 锁定段：文本单数据源报 OK，JSON 检出
nft_forged_text='table inet dummy {
	chain input {
		type filter hook input priority filter; policy accept;
		counter packets 0 bytes 0 comment "x"
	}
}
table inet tsm {
	chain input {
		type filter hook input priority filter - 10; policy drop;
		iifname "lo" accept
		ct state established,related accept
		iifname "tailscale0" accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
		ip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
	}
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		iifname "lo" return
		ct state established,related return
		iifname "tailscale0" accept
		iifname "docker0" return
		drop
	}
}
table inet dummy {
	chain input {
		type filter hook input priority filter; policy accept;
		counter packets 0 bytes 0 comment "y"
	}
}'
nft_dummy_json='{"nftables":[{"table":{"family":"inet","name":"dummy"}},{"chain":{"family":"inet","table":"dummy","name":"input","type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"dummy","chain":"input","expr":[]}},{"rule":{"family":"inet","table":"dummy","chain":"input","expr":[]}},{"rule":{"family":"inet","table":"dummy","chain":"input","expr":[]}}]}'
rc=0; printf '%s\n' "$nft_forged_text" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第十轮2 nft 伪造段单数据源不可区分（前提记录）" 0 "$rc"
rc=0; _tsm_nft_json_crosscheck "$nft_forged_text" "$nft_dummy_json" >/dev/null || rc=$?
check "第十轮2 nft 伪造锁定段 JSON 交叉校验检出" 1 "$rc"
# 藏 DNAT：文本少一条 DNAT 规则，JSON 计数检出
nft_hide_text='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		counter packets 0 bytes 0 comment "x"
	}
}'
nft_hide_json='{"nftables":[{"table":{"family":"ip","name":"nat"}},{"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"dnat":{"addr":"172.17.0.2","port":80}}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_hide_text" "$nft_hide_json" >/dev/null || rc=$?
check "第十轮2 nft 藏 DNAT JSON 交叉校验检出" 1 "$rc"
rc=0; _tsm_nft_json_crosscheck "$nft_legit_text" 'not json' >/dev/null || rc=$?
check "第十轮2 nft JSON 畸形 fail-closed" 1 "$rc"
rc=0
(
  tsm_have() { [[ $1 != python3 ]]; }
  printf '%s' "$nft_legit_json" | _tsm_nft_json_summary >/dev/null
) || rc=$?
check "第十轮2 nft JSON 无 python3 fail-closed" 1 "$rc"
# 假 nft 驱动 audit/lock_intact：伪造段报 BAD/不完整，合法通过
printf '%s\n' "$nft_forged_text" >"$FAKE_NFT_FILE"
printf '%s\n' "$nft_dummy_json" >"$TSM_STATE/nft.json"
export FAKE_NFT_JSON_FILE=$TSM_STATE/nft.json
tsm_ipv6_enabled() { return 1; }
TSM_FW_BACKEND=nftables
tsm_have() { case $1 in iptables|ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
PATH="$TSM_STATE/bin:$saved_path"
rc=0; out_nft_forged=$(tsm_audit_fw_report 2>&1) || rc=$?
check "第十轮2 nft 伪造段 audit 报 BAD rc" 2 "$rc"
case $out_nft_forged in *"不一致"*|*"重复声明"*) check "第十轮2 nft 伪造段 audit 明说不一致/重复声明" 1 1 ;; *) check "第十轮2 nft 伪造段 audit 明说不一致/重复声明" 1 0 ;; esac
rc=0; tsm_guard_lock_intact nftables || rc=$?
check "第十轮2 nft 伪造段 lock_intact 不完整" 1 "$rc"
printf '%s\n' "$nft_legit_text" >"$FAKE_NFT_FILE"
printf '%s\n' "$nft_legit_json" >"$TSM_STATE/nft.json"
rc=0; tsm_guard_lock_intact nftables || rc=$?
check "第十轮2 nft 合法锁定 lock_intact 完整" 0 "$rc"
printf 'not json\n' >"$TSM_STATE/nft.json"
rc=0; tsm_guard_lock_intact nftables || rc=$?
check "第十轮2 nft JSON 不可用 lock_intact 不完整" 1 "$rc"
unset FAKE_NFT_JSON_FILE
export TSM_FW_BACKEND=auto
tsm_have() { case $1 in ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
# goto 贯通残留/恢复/快照/重应用确定性出口
goto_residual=$(printf '%s\n-N TSM-HOLD\n-A INPUT -p tcp --dport 22 -g TSM-HOLD\n' "$empty_retained")
printf '%s\n' "$goto_residual" >"$FAKE_FULL_FILE"
cat >"$TSM_STATE/goto.save" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:TSM-LOCK - [0:0]
:TSM-FWD - [0:0]
:DOCKER-USER - [0:0]
:FOO - [0:0]
:TSM-HOLD - [0:0]
[0:0] -A FOO -p tcp --dport 22 -j TSM-LOCK
[0:0] -A FOO -p tcp --dport 80 -j TSM-FWD
[0:0] -A FOO -p tcp --dport 443 -j DOCKER-USER
[0:0] -A INPUT -p tcp --dport 22 -g TSM-HOLD
COMMIT
EOF
export FAKE_SAVE_FILE=$TSM_STATE/goto.save
rc=0; tsm_fw_residual_present iptables >/dev/null 2>&1 || rc=$?
check "第十轮3 goto 空 hold 算残留" 0 "$rc"
rc=0; tsm_fw_residual_active iptables >/dev/null 2>&1 || rc=$?
check "第十轮3 goto 空 hold 仍有实际效果" 0 "$rc"
rc=0; tsm_fw_foreign_goto_present iptables >/dev/null 2>&1 || rc=$?
check "第十轮3 foreign goto 检测命中" 0 "$rc"
export TSM_FW_SNAPSHOT=$TSM_STATE/dummy-snapshot
printf '# dummy\n' >"$TSM_FW_SNAPSHOT"
rc=0; tsm_fw_restore_verify iptables >/dev/null 2>&1 || rc=$?
check "第十轮3 goto 空 hold restore_verify 不报成功" 1 "$rc"
rc=0; _tsm_fw_snapshot_generate iptables >/dev/null 2>&1 || rc=$?
check "第十轮3 goto 空 hold 快照拒绝锁网" 1 "$rc"
rc=0
out_goto_reapply=$(
  tsm_fw_exec_plan() { echo EXECUTED; return 0; }
  tsm_guard_reapply_lock iptables 2>&1
) || rc=$?
check "第十轮3 foreign goto 重应用确定性终局码" 2 "$rc"
case $out_goto_reapply in *"确定性失败"*"goto"*) check "第十轮3 重应用 goto 明说确定性失败" 1 1 ;; *) check "第十轮3 重应用 goto 明说确定性失败" 1 0 ;; esac
case $out_goto_reapply in *EXECUTED*) check "第十轮3 重应用 goto 不执行计划" 1 0 ;; *) check "第十轮3 重应用 goto 不执行计划" 1 1 ;; esac
unset FAKE_SAVE_FILE
printf '%s\n' "$empty_retained" >"$FAKE_FULL_FILE"
rc=0; tsm_fw_foreign_goto_present iptables >/dev/null 2>&1 || rc=$?
check "第十轮3 无 goto 检测不误报" 1 "$rc"
# save 采集不使用仅 iptables 主程序支持的 -w 参数
cat >"$TSM_STATE/bin/iptables-save" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$TSM_STATE/save.args"
printf '*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n'
EOF
chmod +x "$TSM_STATE/bin/iptables-save"
_tsm_ipt_save_collect iptables filter >/dev/null
check "save 采集仅使用受支持的表名与计数参数" "-t filter -c" "$(cat "$TSM_STATE/save.args")"
PATH=$saved_path
export TSM_FW_SNAPSHOT=$saved_snapshot
tsm_have() { command -v "$1" >/dev/null 2>&1; }
tsm_ipv6_enabled() { [[ -e /proc/net/if_inet6 ]]; }

# --- 第十二轮 7：指纹规范化两侧对齐（fail2ban 式复合规则集）---
# reject with / 集合端口数值排序 / iifname+oifname 双接口 /
# vmap 匿名与命名 / redirect to :8080 / icmp+icmpv6 type /
# meta l4proto 集合 / dnat to ip saddr map / flags dormant /
# log prefix 引号串含关键词，文本与 JSON 摘要须逐行一致，
# 且指纹须真含内容（不是两侧一起忽略凑一致）。
nft_f2b_text='table inet f2b {
	set addr-set-sshd {
		type ipv4_addr
		flags interval
		elements = { 198.51.100.7, 192.0.2.0/24 }
	}
	map portmap {
		type inet_service : verdict
		elements = { 25 : drop, 22 : jump web }
	}
	chain input {
		type filter hook input priority filter - 1; policy accept;
		tcp dport { 443, 80 } ip saddr @addr-set-sshd log prefix "f2b-sshd drop jump evil " counter packets 3 bytes 180 reject with icmp port-unreachable
		udp dport { 5353, 53 } reject with tcp reset
		meta l4proto { udp, tcp } counter packets 0 bytes 0 accept
		icmp type echo-request accept
		icmpv6 type { nd-neighbor-solicit, echo-request } accept
		tcp dport vmap { 8443 : drop, 80 : jump web, 443 : accept }
		tcp dport vmap @portmap
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		iifname "eth0" oifname "eth1" accept
		oifname "eth2" iifname "eth3" drop
	}
	chain web {
		tcp dport 8080 accept
	}
}
table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 80 redirect to :8080
		tcp dport 8443 dnat to ip saddr map { 192.168.1.2 : 10.0.0.2, 192.168.1.1 : 10.0.0.1 }
	}
}
table inet dormant-test {
	flags dormant
	chain input {
		type filter hook input priority filter; policy drop;
		drop
	}
}'
nft_f2b_json='{"nftables":[{"table":{"family":"inet","name":"f2b"}},{"set":{"family":"inet","table":"f2b","name":"addr-set-sshd","type":"ipv4_addr","flags":["interval"],"elem":[{"prefix":{"addr":"192.0.2.0","len":24}},"198.51.100.7"]}},{"map":{"family":"inet","table":"f2b","name":"portmap","type":"inet_service","map":"verdict","elem":[[22,{"jump":{"target":"web"}}],[25,{"drop":null}]]}},{"chain":{"family":"inet","table":"f2b","name":"input","type":"filter","hook":"input","prio":-1,"policy":"accept"}},{"rule":{"family":"inet","table":"f2b","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[80,443]}}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"log":{"prefix":"f2b-sshd drop jump evil "}},{"counter":{"packets":3,"bytes":180}},{"reject":{"type":"icmp","expr":"port-unreachable"}}]}},{"rule":{"family":"inet","table":"f2b","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":{"set":[53,5353]}}},{"reject":{"type":"tcp reset"}}]}},{"rule":{"family":"inet","table":"f2b","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]}},{"rule":{"family":"inet","table":"f2b","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"icmp","field":"type"}},"right":"echo-request"}},{"accept":null}]}},{"rule":{"family":"inet","table":"f2b","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":{"set":["echo-request","nd-neighbor-solicit"]}}},{"accept":null}]}},{"rule":{"family":"inet","table":"f2b","chain":"input","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":{"set":[[80,{"jump":{"target":"web"}}],[443,{"accept":null}],[8443,{"drop":null}]]}}}]}},{"rule":{"family":"inet","table":"f2b","chain":"input","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@portmap"}}]}},{"chain":{"family":"inet","table":"f2b","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"f2b","chain":"forward","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth1"}},{"accept":null}]}},{"rule":{"family":"inet","table":"f2b","chain":"forward","expr":[{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth2"}},{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth3"}},{"drop":null}]}},{"chain":{"family":"inet","table":"f2b","name":"web"}},{"rule":{"family":"inet","table":"f2b","chain":"web","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"accept":null}]}},{"table":{"family":"ip","name":"nat"}},{"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"redirect":{"port":8080}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8443}},{"dnat":{"addr":{"map":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":{"set":[["192.168.1.1","10.0.0.1"],["192.168.1.2","10.0.0.2"]]}}}}}]}},{"table":{"family":"inet","name":"dormant-test","flags":["dormant"]}},{"chain":{"family":"inet","table":"dormant-test","name":"input","type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"dormant-test","chain":"input","expr":[{"drop":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_f2b_text" "$nft_f2b_json" >/dev/null || rc=$?
check "第十二轮7 fail2ban 复合规则集文本 JSON 一致" 0 "$rc"
nft_f2b_summary=$(printf '%s\n' "$nft_f2b_text" | _tsm_nft_text_summary)
for want in 'reject:icmp:port-unreachable' 'reject:tcp:reset' \
    '|80,443|' '|53,5353|' 'accept|eth0|eth1|' 'drop|eth3|eth2|' \
    'vmap(tcp.dport){80:jump:web,443:accept,8443:drop}' \
    'vmap(tcp.dport)@portmap' 'redirect:-:8080' \
    'icmp:echo-request' 'icmpv6:echo-request,nd-neighbor-solicit' \
    '|tcp,udp|' 'dnat:map(ip.saddr){192.168.1.1:10.0.0.1,192.168.1.2:10.0.0.2}:-' \
    $'dormant-test\tdormant' '22:jump:web,25:drop'; do
  case $nft_f2b_summary in
    *"$want"*) check "第十二轮7 指纹含 $want" 1 1 ;;
    *) check "第十二轮7 指纹含 $want" 1 0 ;;
  esac
done
case $nft_f2b_summary in
  *jump:evil*) check "第十二轮7 log prefix 关键词不进指纹" 1 0 ;;
  *) check "第十二轮7 log prefix 关键词不进指纹" 1 1 ;;
esac
# 第十二轮 8：prerouting 链内 log prefix "hook output " 不得
# 劫持 chain_hook 藏匿其后公网 DNAT；log prefix 里的 dnat
# 字样也不得伪造条目。
nft_hook_hijack='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		log prefix "hook output " counter packets 0 bytes 0
		log prefix "dnat to 203.0.113.9 jump evil " counter packets 0 bytes 0
		tcp dport 8080 dnat to 172.17.0.2:80
	}
}'
check "第十二轮8 log prefix hook 劫持 DNAT 仍报出" \
  "$(printf 'tcp\t8080\t172.17.0.2:80\tpublic')" \
  "$(printf '%s\n' "$nft_hook_hijack" | tsm_audit_nft_dnat_parse)"

# --- 第十三轮 H1：table inet tsm flags dormant 假锁 ---
# 内容完整的锁定段带 dormant 时基链未注册，规则集校验必须
# 判锁定不完整（此前全绿）；lock_intact 经同一校验同步；
# 重应用计划须在 hold 后、锁网计划前删 dormant 表重建。
nft_dormant_text=$(printf '%s\n' "$nft_legit_text" |
  sed 's/^table inet tsm {$/table inet tsm {\n\tflags dormant/')
rc=0; out_dormant=$(printf '%s\n' "$nft_dormant_text" |
  tsm_audit_nft_rules_check) || rc=$?
check "第十三轮H1 dormant tsm 规则集校验不完整 rc" 2 "$rc"
case $out_dormant in
  *"flags dormant"*"假锁"*) check "第十三轮H1 dormant 明说假锁" 1 1 ;;
  *) check "第十三轮H1 dormant 明说假锁" 1 0 ;;
esac
# JSON 同步带 dormant flags 时交叉校验本身一致（摘要含表
# flags），不完整结论来自规则集校验而非对照误报。
nft_dormant_json=$(printf '%s' "$nft_legit_json" | python3 -c '
import json,sys
d=json.load(sys.stdin)
for it in d["nftables"]:
    if "table" in it:
        it["table"]["flags"]=["dormant"]
print(json.dumps(d))')
rc=0; _tsm_nft_json_crosscheck "$nft_dormant_text" "$nft_dormant_json" \
  >/dev/null || rc=$?
check "第十三轮H1 dormant 文本 JSON 摘要一致" 0 "$rc"
# 假 nft 驱动 lock_intact：dormant 判不完整，合法判完整
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/nft" <<'EOF'
#!/usr/bin/env bash
if [[ $* == *"-j"* ]]; then cat "$FAKE_NFT_JSON_FILE"; else cat "$FAKE_NFT_FILE"; fi
EOF
chmod +x "$TSM_STATE/bin/nft"
printf '%s\n' "$nft_dormant_text" >"$FAKE_NFT_FILE"
printf '%s\n' "$nft_dormant_json" >"$TSM_STATE/nft.json"
export FAKE_NFT_JSON_FILE=$TSM_STATE/nft.json
rc=0; PATH="$TSM_STATE/bin:$saved_path" tsm_guard_lock_intact nftables || rc=$?
check "第十三轮H1 dormant lock_intact 不完整" 1 "$rc"
printf '%s\n' "$nft_legit_text" >"$FAKE_NFT_FILE"
printf '%s\n' "$nft_legit_json" >"$TSM_STATE/nft.json"
rc=0; PATH="$TSM_STATE/bin:$saved_path" tsm_guard_lock_intact nftables || rc=$?
check "第十三轮H1 非 dormant lock_intact 完整" 0 "$rc"
unset FAKE_NFT_JSON_FILE
# 重应用计划顺序：hold 立好 -> 删 dormant tsm -> add table 重建
# -> 撤 hold；删 dormant 行真执行验证（假 nft 状态机）。
reapply_plan_nft=$(tsm_fw_reapply_plan nftables)
dormant_line=$(printf '%s\n' "$reapply_plan_nft" | sed -n 2p)
case $dormant_line in
  *"nft list table inet tsm"*"flags"*"dormant"*"nft delete table inet tsm"*)
    check "第十三轮H1 重应用第二行删 dormant tsm" 1 1 ;;
  *) check "第十三轮H1 重应用第二行删 dormant tsm" 1 0 ;;
esac
check "第十三轮H1 重应用删 dormant 后 add table 重建" \
  "nft add table inet tsm" \
  "$(printf '%s\n' "$reapply_plan_nft" | sed -n 3p)"
mkdir -p "$TSM_STATE/bin3"
cat >"$TSM_STATE/bin3/nft" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TSM_STATE/nft-calls.log"
case $* in
  "list table inet tsm")
    case ${FAKE_TSM_STATE:-dormant} in
      dormant) printf 'table inet tsm {\n\tflags dormant\n}\n' ;;
      active) printf 'table inet tsm {\n}\n' ;;
      absent) echo "Error: No such file or directory" >&2; exit 1 ;;
      *) echo "Error: Operation not permitted" >&2; exit 1 ;;
    esac ;;
  "delete table inet tsm") ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$TSM_STATE/bin3/nft"
_run_plan_line() { eval "$1"; }
: >"$TSM_STATE/nft-calls.log"
rc=0; PATH="$TSM_STATE/bin3:$saved_path" FAKE_TSM_STATE=dormant \
  _run_plan_line "$dormant_line" || rc=$?
check "第十三轮H1 dormant 删表行 rc" 0 "$rc"
check "第十三轮H1 dormant 删表行真删表" 1 \
  "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft-calls.log")"
: >"$TSM_STATE/nft-calls.log"
rc=0; PATH="$TSM_STATE/bin3:$saved_path" FAKE_TSM_STATE=active \
  _run_plan_line "$dormant_line" || rc=$?
check "第十三轮H1 非 dormant 不删表 rc" 0 "$rc"
check "第十三轮H1 非 dormant 不删表" 0 \
  "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft-calls.log" || true)"
rc=0; PATH="$TSM_STATE/bin3:$saved_path" FAKE_TSM_STATE=absent \
  _run_plan_line "$dormant_line" >/dev/null 2>&1 || rc=$?
check "第十三轮H1 tsm 表不存在删表行正常" 0 "$rc"
rc=0; PATH="$TSM_STATE/bin3:$saved_path" FAKE_TSM_STATE=error \
  _run_plan_line "$dormant_line" >/dev/null 2>&1 || rc=$?
check "第十三轮H1 list 失败删表行 fail-closed" 1 "$rc"

# --- 第十三轮 5：DNAT scope 从剥引号行判定 ---
# nft log prefix "iifname tailscale0 " 不得伪造 tailnet；
# 真 iifname tailscale0 带 log prefix "iifname lo " 仍 tailnet；
# prefix 里的 dport/dnat 目标不得劫持 proto/dport/dest。
nft_dnat_prefix='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		log prefix "iifname tailscale0 tcp dport 1 dnat to 203.0.113.9 " tcp dport 8080 dnat to 172.17.0.2:80
		iifname "tailscale0" log prefix "iifname lo " tcp dport 8081 dnat to 172.17.0.2:81
		iifname "lo" log prefix "iifname tailscale0 " tcp dport 8082 dnat to 127.0.0.1:82
	}
}'
check "第十三轮5 nft log prefix 不伪造 DNAT scope" \
  "$(printf 'tcp\t8080\t172.17.0.2:80\tpublic\ntcp\t8081\t172.17.0.2:81\ttailnet\ntcp\t8082\t127.0.0.1:82\tloopback')" \
  "$(printf '%s\n' "$nft_dnat_prefix" | tsm_audit_nft_dnat_parse)"
# iptables --string " -i tailscale0 " 同理；string 里的
# " -j OUTPUT " 不得劫持边收集吞掉真实 -j WEB 边（DNAT 链
# 被误判死链漏报）；string 里的 -j DNAT 不得伪造条目。
ipt_dnat_string='-P PREROUTING ACCEPT
-N WEB
-A PREROUTING -p tcp --dport 8080 -m string --string " -i tailscale0 " --algo bm -j DNAT --to-destination 172.17.0.2:80
-A PREROUTING -i tailscale0 -p tcp --dport 8081 -m string --string " -i eth0 " --algo bm -j DNAT --to-destination 172.17.0.2:81
-A PREROUTING -m string --string " -j OUTPUT " --algo bm -j WEB
-A PREROUTING -m string --string " -j DNAT " --algo bm -j ACCEPT
-A WEB -p tcp --dport 8082 -j DNAT --to-destination 172.17.0.2:82'
# 8081 真 -i tailscale0 但行含引号参数，第十八轮 8 起标
# tailnet-quoted 降为注意（同形伪造不可区分），不再报正常。
check "第十三轮5 iptables --string 不伪造 scope/边" \
  "$(printf 'tcp\t8080\t172.17.0.2:80\tpublic\ntcp\t8081\t172.17.0.2:81\ttailnet-quoted\ntcp\t8082\t172.17.0.2:82\tpublic')" \
  "$(printf '%s\n' "$ipt_dnat_string" | tsm_audit_dnat_parse)"

# --- 第十三轮 6：指纹规范化恒红构造对齐 ---
# 比较运算符 / concat 匹配（集合、单值、@命名集）/ 匿名与
# 命名集合元素 timeout/expires/counter / 命名 map 元素
# timeout/comment/counter / queue num 范围+逗号 flags（新旧
# 语法）/ reject with icmpx type / vmap symhash/jhash/fib 键，
# 文本与 JSON 摘要须一致且指纹真含内容；篡改 JSON 任一值
# 仍须检出（不削弱内容级对照）。
nft_t13_text='table inet t13 {
	set blacklist {
		type ipv4_addr
		flags timeout
		counter
		elements = { 192.168.1.1 timeout 1h expires 59m counter packets 3 bytes 180, 192.168.1.2 timeout 1h }
	}
	map portmap {
		type inet_service : verdict
		flags timeout
		elements = { 22 timeout 1h expires 59m comment "ssh" : jump web, 25 timeout 1h : counter packets 1 bytes 60 drop }
	}
	set concatset {
		type ipv4_addr . inet_service
		elements = { 192.168.1.1 . 80, 192.168.1.2 . 443 }
	}
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport > 1024 accept
		tcp dport >= 1024 udp sport < 1024 drop
		ip saddr . tcp dport { 192.168.1.2 . 443, 192.168.1.1 . 80 } accept
		iifname . tcp dport { "eth0" . 22, "eth1" . 80 } drop
		ip saddr . tcp dport @concatset accept
		ip saddr { 10.0.0.1 timeout 1h expires 59m counter packets 2 bytes 120, 10.0.0.2 } drop
		tcp dport vmap { 80 timeout 1h : accept, 443 : counter packets 1 bytes 60 drop }
		tcp dport 22 queue num 0-3 bypass,fanout
		tcp dport 25 queue flags bypass,fanout to 0-3
		tcp dport 80 reject with icmpx type port-unreachable
		symhash mod 2 vmap { 0 : accept, 1 : drop }
		symhash mod 2 offset 1 vmap { 1 : accept, 2 : drop }
		jhash ip saddr mod 2 seed 42 vmap { 0 : accept, 1 : drop }
		jhash ip saddr . tcp dport mod 4 vmap { 0 : accept, 1 : drop, 2 : accept, 3 : drop }
		fib daddr . iif type vmap { local : accept, blackhole : drop }
		fib saddr . iif oif vmap { 0 : drop, 2 : accept }
	}
	chain web {
		accept
	}
}'
nft_t13_json='{"nftables":[{"table":{"family":"inet","name":"t13"}},{"set":{"family":"inet","table":"t13","name":"blacklist","type":"ipv4_addr","flags":["timeout"],"elem":[{"elem":{"val":"192.168.1.1","timeout":3600,"expires":3540,"counter":{"packets":3,"bytes":180}}},{"elem":{"val":"192.168.1.2","timeout":3600}}]}},{"map":{"family":"inet","table":"t13","name":"portmap","type":"inet_service","map":"verdict","flags":["timeout"],"elem":[[{"elem":{"val":22,"timeout":3600,"expires":3540,"comment":"ssh"}},{"jump":{"target":"web"}}],[{"elem":{"val":25,"timeout":3600}},[{"counter":{"packets":1,"bytes":60}},{"drop":null}]]]}},{"set":{"family":"inet","table":"t13","name":"concatset","type":["ipv4_addr","inet_service"],"elem":[{"concat":["192.168.1.1",80]},{"concat":["192.168.1.2",443]}]}},{"chain":{"family":"inet","table":"t13","name":"input","type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":">","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":1024}},{"accept":null}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":">=","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":1024}},{"match":{"op":"<","left":{"payload":{"protocol":"udp","field":"sport"}},"right":1024}},{"drop":null}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":"==","left":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"right":{"set":[{"concat":["192.168.1.1",80]},{"concat":["192.168.1.2",443]}]}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":"==","left":{"concat":[{"meta":{"key":"iifname"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"right":{"set":[{"concat":["eth0",22]},{"concat":["eth1",80]}]}}},{"drop":null}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":"==","left":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"right":"@concatset"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"set":[{"elem":{"val":"10.0.0.1","timeout":3600,"expires":3540,"counter":{"packets":2,"bytes":120}}},"10.0.0.2"]}}},{"drop":null}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":{"set":[[{"elem":{"val":80,"timeout":3600}},{"accept":null}],[443,[{"counter":{"packets":1,"bytes":60}},{"drop":null}]]]}}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"queue":{"num":{"range":[0,3]},"flags":["bypass","fanout"]}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":25}},{"queue":{"num":{"range":[0,3]},"flags":["fanout","bypass"]}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"reject":{"type":"icmpx","expr":"port-unreachable"}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"vmap":{"key":{"symhash":{"mod":2}},"data":{"set":[[0,{"accept":null}],[1,{"drop":null}]]}}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"vmap":{"key":{"symhash":{"mod":2,"offset":1}},"data":{"set":[[1,{"accept":null}],[2,{"drop":null}]]}}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"vmap":{"key":{"jhash":{"mod":2,"seed":42,"expr":{"payload":{"protocol":"ip","field":"saddr"}}}},"data":{"set":[[0,{"accept":null}],[1,{"drop":null}]]}}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"vmap":{"key":{"jhash":{"mod":4,"expr":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]}}},"data":{"set":[[0,{"accept":null}],[1,{"drop":null}],[2,{"accept":null}],[3,{"drop":null}]]}}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"vmap":{"key":{"fib":{"result":"type","flags":["daddr","iif"]}},"data":{"set":[["local",{"accept":null}],["blackhole",{"drop":null}]]}}}]}},{"rule":{"family":"inet","table":"t13","chain":"input","expr":[{"vmap":{"key":{"fib":{"result":"oif","flags":["saddr","iif"]}},"data":{"set":[[0,{"drop":null}],[2,{"accept":null}]]}}}]}},{"chain":{"family":"inet","table":"t13","name":"web"}},{"rule":{"family":"inet","table":"t13","chain":"web","expr":[{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t13_text" "$nft_t13_json" >/dev/null || rc=$?
check "第十三轮6 复合构造文本 JSON 一致" 0 "$rc"
nft_t13_summary=$(printf '%s\n' "$nft_t13_text" | _tsm_nft_text_summary)
for want in '|>1024|' '|>=1024|' '|<1024|' \
    'concat(ip.saddr.tcp.dport)=192.168.1.1:80,192.168.1.2:443' \
    'concat(meta.iifname.tcp.dport)=eth0.22,eth1.80' \
    'concat(ip.saddr.tcp.dport)=@concatset' \
    '192.168.1.1,192.168.1.2' '22:jump:web,25:drop' \
    '192.168.1.1:80,192.168.1.2:443' \
    'queue:0-3:bypass,fanout' 'reject:icmpx:port-unreachable' \
    'vmap(symhash:mod=2){0:accept,1:drop}' \
    'vmap(symhash:mod=2:offset=1){1:accept,2:drop}' \
    'vmap(jhash(ip.saddr):mod=2:seed=42){0:accept,1:drop}' \
    'vmap(jhash(ip.saddr.tcp.dport):mod=4){0:accept,1:drop,2:accept,3:drop}' \
    'vmap(fib(daddr.iif):type){blackhole:drop,local:accept}' \
    'vmap(fib(saddr.iif):oif){0:drop,2:accept}'; do
  case $nft_t13_summary in
    *"$want"*) check "第十三轮6 指纹含 $want" 1 1 ;;
    *) check "第十三轮6 指纹含 $want" 1 0 ;;
  esac
done
# 篡改 JSON 比较阈值/concat 端口仍检出（内容级对照不削弱）
nft_t13_tampered=$(printf '%s' "$nft_t13_json" | python3 -c '
import json,sys
d=json.load(sys.stdin)
for it in d["nftables"]:
    r=it.get("rule")
    if r and r["chain"]=="input":
        for e in r["expr"]:
            m=e.get("match")
            if m and m.get("op")==">":
                m["right"]=2048
print(json.dumps(d))')
rc=0; _tsm_nft_json_crosscheck "$nft_t13_text" "$nft_t13_tampered" \
  >/dev/null || rc=$?
check "第十三轮6 篡改比较阈值仍检出" 1 "$rc"

# --- 第十四轮 H1：引号串内嵌未转义引号 fail-closed ---
# comment/string/log prefix 值含未转义引号时渲染行出现游离
# 引号 token（如 --comment "x" -i tailscale0 "y"），DNAT
# 解析须报无法判定/public：不报 tailnet、不消失。合法多
# 引号参数（--comment "x" -m string --string "y"）不误报。
ipt_embedded='-P PREROUTING ACCEPT
-N WEB
-A PREROUTING -p tcp --dport 8080 -m comment --comment "x" -i tailscale0 "y" -j DNAT --to-destination 172.17.0.2:80
-A PREROUTING -p tcp --dport 8081 -m string --string "x" -i tailscale0 "y" --algo bm -j DNAT --to-destination 172.17.0.2:81
-A PREROUTING -m string --string "x" -j OUTPUT "y" --algo bm -j WEB
-A WEB -p tcp --dport 8082 -j DNAT --to-destination 172.17.0.2:82
-A PREROUTING -p tcp --dport 8083 -m comment --comment "x" -m string --string "y" --algo bm -j DNAT --to-destination 172.17.0.2:83
-A PREROUTING -i tailscale0 -p tcp --dport 8084 -m comment --comment "x" -m string --string "y" --algo bm -j DNAT --to-destination 172.17.0.2:84'
check "第十四轮H1 iptables 内嵌引号不伪造 scope/不藏匿 DNAT" \
  "$(printf -- '-\t-\t无法判定（引号串内嵌未转义引号）\tpublic\n-\t-\t无法判定（引号串内嵌未转义引号）\tpublic\n-\t-\t无法判定（引号串内嵌未转义引号）\tpublic\ntcp\t8082\t172.17.0.2:82\tpublic\ntcp\t8083\t172.17.0.2:83\tpublic\ntcp\t8084\t172.17.0.2:84\ttailnet-quoted')" \
  "$(printf '%s\n' "$ipt_embedded" | tsm_audit_dnat_parse)"
# OUTPUT 本链/死链内的内嵌引号不误报（与 DNAT 同口径抑制）
ipt_embedded_local='-P PREROUTING ACCEPT
-P OUTPUT ACCEPT
-N DEAD
-A OUTPUT -p tcp --dport 53 -m comment --comment "x" -i tailscale0 "y" -j DNAT --to-destination 8.8.8.8:53
-A DEAD -p tcp --dport 54 -m comment --comment "x" -i tailscale0 "y" -j DNAT --to-destination 8.8.8.8:54'
check "第十四轮H1 iptables OUTPUT/死链内嵌引号不误报" "" \
  "$(printf '%s\n' "$ipt_embedded_local" | tsm_audit_dnat_parse)"
# 单引号形态同理
check "第十四轮H1 iptables 单引号内嵌不伪造 scope" \
  "$(printf -- '-\t-\t无法判定（引号串内嵌未转义引号）\tpublic')" \
  "$(printf '%s\n' "-A PREROUTING -p tcp --dport 8080 -m comment --comment 'x' -i tailscale0 'y' -j DNAT --to-destination 172.17.0.2:80" | tsm_audit_dnat_parse)"
# 合法引号位置不误报（集合元素/iifname/log prefix）
rc=0; _tsm_stray_quoted_suspect nft \
  'iifname { "eth0", "tailscale0" } tcp dport 80 dnat to 172.17.0.2:80' || rc=$?
check "第十四轮H1 nft 集合元素引号不误报" 1 "$rc"
rc=0; _tsm_stray_quoted_suspect nft \
  'log prefix "x" iifname "tailscale0" tcp dport 80 dnat to 172.17.0.2:80' || rc=$?
check "第十四轮H1 nft log prefix+iifname 引号不误报" 1 "$rc"
nft_embedded='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 log prefix "x" iifname tailscale0 "y" dnat to 172.17.0.2:80
		tcp dport 8081 comment "x" iifname tailscale0 "y" dnat to 172.17.0.2:81
		log prefix "x" jump dead "y" jump web
		iifname "tailscale0" log prefix "x" tcp dport 8083 dnat to 172.17.0.2:83
		tcp dport 8084 log prefix "x" dnat to 172.17.0.2:84 comment "y"
	}
	chain web {
		tcp dport 8082 dnat to 172.17.0.2:82
	}
}'
check "第十四轮H1 nft 内嵌引号不伪造 scope/不藏匿 DNAT" \
  "$(printf -- '-\t-\t无法判定（引号串内嵌未转义引号）\tpublic\n-\t-\t无法判定（引号串内嵌未转义引号）\tpublic\n-\t-\t无法判定（引号串内嵌未转义引号）\tpublic\ntcp\t8083\t172.17.0.2:83\ttailnet\ntcp\t8084\t172.17.0.2:84\tpublic\ntcp\t8082\t172.17.0.2:82\tpublic')" \
  "$(printf '%s\n' "$nft_embedded" | tsm_audit_nft_dnat_parse)"

# --- 第十四轮 8：dormant 多 flag 口径对齐 ---
# audit 认 flags dormant, owner / flags owner, dormant 为
# 假锁；重应用删表行须同样识别并真删表，否则 lock_intact
# 恒假楔死。owner 单 flag / dormantx 不误删。
for flags14 in 'flags dormant, owner;' 'flags owner, dormant;'; do
  nft_dormant_multi=$(printf '%s\n' "$nft_legit_text" |
    sed "s/^table inet tsm {\$/table inet tsm {\n\t$flags14/")
  rc=0; printf '%s\n' "$nft_dormant_multi" |
    tsm_audit_nft_rules_check >/dev/null || rc=$?
  check "第十四轮8 audit 多 flag dormant 假锁 [$flags14]" 2 "$rc"
done
mkdir -p "$TSM_STATE/bin3"
cat >"$TSM_STATE/bin3/nft" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TSM_STATE/nft-calls.log"
case $* in
  "list table inet tsm")
    case ${FAKE_TSM_STATE:-dormant} in
      dormant) printf 'table inet tsm {\n\tflags dormant\n}\n' ;;
      dormant-owner) printf 'table inet tsm {\n\tflags dormant, owner;\n}\n' ;;
      owner-dormant) printf 'table inet tsm {\n\tflags owner, dormant;\n}\n' ;;
      owner-only) printf 'table inet tsm {\n\tflags owner;\n}\n' ;;
      dormantx) printf 'table inet tsm {\n\tflags dormantx;\n}\n' ;;
      active) printf 'table inet tsm {\n}\n' ;;
      absent) echo "Error: No such file or directory" >&2; exit 1 ;;
      *) echo "Error: Operation not permitted" >&2; exit 1 ;;
    esac ;;
  "delete table inet tsm") ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$TSM_STATE/bin3/nft"
for state14 in dormant-owner owner-dormant; do
  : >"$TSM_STATE/nft-calls.log"
  rc=0; PATH="$TSM_STATE/bin3:$saved_path" FAKE_TSM_STATE=$state14 \
    _run_plan_line "$dormant_line" || rc=$?
  check "第十四轮8 多 flag dormant 删表行 rc [$state14]" 0 "$rc"
  check "第十四轮8 多 flag dormant 真删表 [$state14]" 1 \
    "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft-calls.log")"
done
for state14 in owner-only dormantx; do
  : >"$TSM_STATE/nft-calls.log"
  rc=0; PATH="$TSM_STATE/bin3:$saved_path" FAKE_TSM_STATE=$state14 \
    _run_plan_line "$dormant_line" || rc=$?
  check "第十四轮8 非 dormant flag 不删表 rc [$state14]" 0 "$rc"
  check "第十四轮8 非 dormant flag 不删表 [$state14]" 0 \
    "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft-calls.log" || true)"
done

# --- 第十四轮 9：锁定完整 + DNAT 注意时 41641 降注意 ---
# locked 只看规则集完整性，DNAT 注意 rc=1 不使降级失效；
# 未锁时 41641 仍报暴露。样本文件形态同既有 fw_sample。
listen14=$TSM_STATE/listen14.txt
printf 'udp\t0.0.0.0\t41641\twildcard\ttailscaled\n' >"$listen14"
printf '%s\n# nat\n%s\n' "$locked" "$nat" >"$fw_sample"
rc=0; out14=$(tsm_audit_report "$listen14" "$fw_sample") || rc=$?
check "第十四轮9 锁定完整+DNAT注意总 rc" 1 "$rc"
case $out14 in
  *"[注意] udp 0.0.0.0:41641"*"解锁即暴露"*)
    check "第十四轮9 41641 降为注意" 1 1 ;;
  *) check "第十四轮9 41641 降为注意" 1 0 ;;
esac
case $out14 in
  *"[暴露] udp"*) check "第十四轮9 41641 不报暴露" 1 0 ;;
  *) check "第十四轮9 41641 不报暴露" 1 1 ;;
esac
case $out14 in
  *"[注意] DNAT 发布"*) check "第十四轮9 DNAT 仍报注意" 1 1 ;;
  *) check "第十四轮9 DNAT 仍报注意" 1 0 ;;
esac
printf -- '-P INPUT ACCEPT\n# nat\n%s\n' "$nat" >"$fw_sample"
rc=0; out14=$(tsm_audit_report "$listen14" "$fw_sample") || rc=$?
check "第十四轮9 未锁+DNAT+41641 总 rc" 2 "$rc"
case $out14 in
  *"[暴露] udp 0.0.0.0:41641"*) check "第十四轮9 未锁 41641 报暴露" 1 1 ;;
  *) check "第十四轮9 未锁 41641 报暴露" 1 0 ;;
esac
printf '%s\n# nat\n-P PREROUTING ACCEPT\n' "$locked" >"$fw_sample"
rc=0; tsm_audit_report "$listen14" "$fw_sample" >/dev/null || rc=$?
check "第十四轮9 锁定完整无 DNAT 总 rc" 1 "$rc"
# nft 多条 public DNAT 锁定完整时全为注意，不误升暴露
nft_multi_dnat='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 dnat to 172.17.0.2:80
		tcp dport 8081 dnat to 172.17.0.2:81
	}
}'
rc=0; out14=$(_tsm_audit_nft_dnat_report "$nft_multi_dnat" 0 "nft ") || rc=$?
check "第十四轮9 nft 多 DNAT 锁定完整 rc" 1 "$rc"
check "第十四轮9 nft 多 DNAT 全注意条数" 2 \
  "$(printf '%s\n' "$out14" | grep -c '^\[注意\] nft DNAT')"
case $out14 in
  *"[暴露]"*) check "第十四轮9 nft 多 DNAT 不报暴露" 1 0 ;;
  *) check "第十四轮9 nft 多 DNAT 不报暴露" 1 1 ;;
esac

# --- 第十四轮低危：指纹恒红构造（set/map 名 counter、引号链名）---
nft_t14_text='table inet t14a {
	set counter {
		type ipv4_addr
		elements = { 192.168.1.1 }
	}
	chain input {
		type filter hook input priority filter; policy accept;
		ip saddr @counter accept
		iifname "counter" accept
	}
}
table inet t14b {
	map counter {
		type inet_service : verdict
		elements = { 80 : jump "web chain" }
	}
	chain "my chain" {
		type filter hook input priority filter; policy accept;
		tcp dport vmap @counter
		tcp dport 443 jump "web chain"
	}
	chain "web chain" {
		accept
	}
}'
nft_t14_json='{"nftables":[{"table":{"family":"inet","name":"t14a"}},{"set":{"family":"inet","table":"t14a","name":"counter","type":"ipv4_addr","elem":["192.168.1.1"]}},{"chain":{"family":"inet","table":"t14a","name":"input","type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t14a","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@counter"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t14a","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"counter"}},{"accept":null}]}},{"table":{"family":"inet","name":"t14b"}},{"map":{"family":"inet","table":"t14b","name":"counter","type":"inet_service","map":"verdict","elem":[[80,{"jump":{"target":"web chain"}}]]}},{"chain":{"family":"inet","table":"t14b","name":"my chain","type":"filter","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t14b","chain":"my chain","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@counter"}}]}},{"rule":{"family":"inet","table":"t14b","chain":"my chain","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"jump":{"target":"web chain"}}]}},{"chain":{"family":"inet","table":"t14b","name":"web chain"}},{"rule":{"family":"inet","table":"t14b","chain":"web chain","expr":[{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t14_text" "$nft_t14_json" >/dev/null || rc=$?
check "第十四轮低危 set/map 名 counter+引号链名文本 JSON 一致" 0 "$rc"
nft_t14_summary=$(printf '%s\n' "$nft_t14_text" | _tsm_nft_text_summary)
for want14 in '@counter' 'vmap(tcp.dport)@counter' 'jump:web chain' \
    '80:jump:web chain'; do
  case $nft_t14_summary in
    *"$want14"*) check "第十四轮低危 指纹含 $want14" 1 1 ;;
    *) check "第十四轮低危 指纹含 $want14" 1 0 ;;
  esac
done
# 引号链名 DNAT 可达性不藏匿、引号 tsm 表/链名规则校验不恒假
nft_quoted_chain_dnat='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 jump "web chain"
	}
	chain "web chain" {
		tcp dport 8080 dnat to 172.17.0.2:80
	}
}'
check "第十四轮低危 引号链名 DNAT 不藏匿" \
  "$(printf 'tcp\t8080\t172.17.0.2:80\tpublic')" \
  "$(printf '%s\n' "$nft_quoted_chain_dnat" | tsm_audit_nft_dnat_parse)"
nft_quoted_tsm=$(printf '%s\n' "$nft_legit_text" | sed \
  -e 's/^table inet tsm {$/table inet "tsm" {/' \
  -e 's/chain input {/chain "input" {/' \
  -e 's/chain forward {/chain "forward" {/')
rc=0; printf '%s\n' "$nft_quoted_tsm" | tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第十四轮低危 引号 tsm 表/链名锁定完整" 0 "$rc"

# --- 第十四轮 10：跨后端 foreign DNAT 补查 ---
# 另一后端无 TSM 残留时也查 DNAT：主后端锁定完整时报
# 注意（解锁即暴露），未锁时报暴露，无 DNAT 时不恒注意。
# 双工具缺失仍按无法判定（见下方 guard 集成段）。
mkdir -p "$TSM_STATE/bin"
export FAKE_NAT_FILE=$TSM_STATE/nat.rules
cat >"$TSM_STATE/bin/iptables" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *"-t nat"*) cat "$FAKE_NAT_FILE" ;;
  *) cat "$FAKE_FULL_FILE" ;;
esac
EOF
cat >"$TSM_STATE/bin/iptables-save" <<'EOF'
#!/usr/bin/env bash
gen_save() {
  printf '*%s\n' "$1"
  awk '$1=="-P"{printf ":%s %s [0:0]\n",$2,$3;next}
       $1=="-N"{printf ":%s - [0:0]\n",$2;next}
       $1=="-A"{printf "[0:0] %s\n",$0;next}
       {print}' "$2"
  printf 'COMMIT\n'
}
case "$*" in
  *"-t nat"*) gen_save nat "$FAKE_NAT_FILE" ;;
  *) gen_save filter "$FAKE_FULL_FILE" ;;
esac
EOF
cat >"$TSM_STATE/bin/nft" <<'EOF'
#!/usr/bin/env bash
if [[ $* == *"-j"* ]]; then
  cat "$FAKE_NFT_JSON_FILE"
elif [[ $* == "list table inet tsm" || $* == "list table inet tsmhold" ]]; then
  echo "Error: No such file or directory" >&2; exit 1
else
  cat "$FAKE_NFT_FILE"
fi
EOF
chmod +x "$TSM_STATE/bin/iptables" "$TSM_STATE/bin/iptables-save" \
  "$TSM_STATE/bin/nft"
export FAKE_NFT_JSON_FILE=$TSM_STATE/nft.json
tsm_ipv6_enabled() { return 1; }
tsm_have() { case $1 in ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
PATH="$TSM_STATE/bin:$saved_path"
nft_foreign_dnat='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 dnat to 172.17.0.2:80
		tcp dport 8081 dnat to 172.17.0.2:81
	}
}'
nft_foreign_json='{"nftables":[{"table":{"family":"ip","name":"nat"}},{"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"dnat":{"addr":"172.17.0.2","port":80}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8081}},{"dnat":{"addr":"172.17.0.2","port":81}}]}}]}'
# 主 iptables 锁定完整 + nft foreign DNAT（无 TSM 表）
printf '%s\n' "$locked" >"$FAKE_FULL_FILE"
printf -- '-P PREROUTING ACCEPT\n' >"$FAKE_NAT_FILE"
printf '%s\n' "$nft_foreign_dnat" >"$FAKE_NFT_FILE"
printf '%s\n' "$nft_foreign_json" >"$FAKE_NFT_JSON_FILE"
TSM_FW_BACKEND=iptables
rc=0; out14=$(tsm_audit_fw_report 2>&1) || rc=$?
check "第十四轮10 主锁定+nft foreign DNAT rc" 1 "$rc"
check "第十四轮10 nft foreign DNAT 注意条数" 2 \
  "$(printf '%s\n' "$out14" | grep -c '^\[注意\] 另一后端（nftables）DNAT')"
case $out14 in
  *"另一后端（nftables）DNAT 发布"*"解锁即暴露"*)
    check "第十四轮10 nft foreign DNAT 解锁即暴露提示" 1 1 ;;
  *) check "第十四轮10 nft foreign DNAT 解锁即暴露提示" 1 0 ;;
esac
case $out14 in
  *"[暴露] 另一后端"*) check "第十四轮10 主锁定 foreign DNAT 不报暴露" 1 0 ;;
  *) check "第十四轮10 主锁定 foreign DNAT 不报暴露" 1 1 ;;
esac
# 另一后端无 DNAT 时不恒注意
printf '' >"$FAKE_NFT_FILE"
printf '{"nftables":[{"metainfo":{"version":"1.0.9"}}]}\n' >"$FAKE_NFT_JSON_FILE"
rc=0; tsm_audit_fw_report >/dev/null 2>&1 || rc=$?
check "第十四轮10 主锁定+另一后端无 DNAT rc" 0 "$rc"
# 主未锁 + nft foreign DNAT 报暴露
printf -- '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n' >"$FAKE_FULL_FILE"
printf '%s\n' "$nft_foreign_dnat" >"$FAKE_NFT_FILE"
printf '%s\n' "$nft_foreign_json" >"$FAKE_NFT_JSON_FILE"
rc=0; out14=$(tsm_audit_fw_report 2>&1) || rc=$?
check "第十四轮10 主未锁+nft foreign DNAT rc" 2 "$rc"
case $out14 in
  *"[暴露] 另一后端（nftables）DNAT 发布"*)
    check "第十四轮10 主未锁 foreign DNAT 报暴露" 1 1 ;;
  *) check "第十四轮10 主未锁 foreign DNAT 报暴露" 1 0 ;;
esac
# 主 nft 锁定完整 + iptables foreign DNAT（无 TSM 残留）
printf '%s\n' "$nft_legit_text" >"$FAKE_NFT_FILE"
printf '%s\n' "$nft_legit_json" >"$FAKE_NFT_JSON_FILE"
printf -- '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n' \
  >"$FAKE_FULL_FILE"
printf '%s\n' "$nat" >"$FAKE_NAT_FILE"
TSM_FW_BACKEND=nftables
rc=0; out14=$(tsm_audit_fw_report 2>&1) || rc=$?
check "第十四轮10 主 nft 锁定+iptables foreign DNAT rc" 1 "$rc"
case $out14 in
  *"另一后端（iptables）DNAT 发布"*"解锁即暴露"*)
    check "第十四轮10 iptables foreign DNAT 解锁即暴露提示" 1 1 ;;
  *) check "第十四轮10 iptables foreign DNAT 解锁即暴露提示" 1 0 ;;
esac
case $out14 in
  *"[暴露] 另一后端"*)
    check "第十四轮10 主 nft 锁定 foreign DNAT 不报暴露" 1 0 ;;
  *) check "第十四轮10 主 nft 锁定 foreign DNAT 不报暴露" 1 1 ;;
esac
printf -- '-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n' \
  >"$FAKE_NAT_FILE"
rc=0; tsm_audit_fw_report >/dev/null 2>&1 || rc=$?
check "第十四轮10 主 nft 锁定+另一后端无 DNAT rc" 0 "$rc"

# 第十四轮 9/10 集成：主锁定 + DNAT 注意 + 另一后端工具
# 缺失无法判定残留/DNAT 时，41641 仍降注意，guard 只看
# 规则集 rc=0（DNAT 注意不触发 confirmed 不一致误报）。
printf '%s\n' "$locked" >"$FAKE_FULL_FILE"
printf '%s\n' "$nat" >"$FAKE_NAT_FILE"
TSM_FW_BACKEND=iptables
tsm_have() { case $1 in nft|ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
cat <<'SS'
Netid State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:(("tailscaled",pid=400,fd=7))
SS
EOF
chmod +x "$TSM_STATE/bin/ss"
# 末尾 stub guard 判定入参，后续无 guard 测试依赖原函数
tsm_guard_audit_check() { printf 'GUARD_RULES_RC=%s\n' "$1"; return 0; }
rc=0; out14=$(tsm_audit_report 2>&1) || rc=$?
check "第十四轮9/10 集成总 rc" 1 "$rc"
case $out14 in
  *"[注意] udp 0.0.0.0:41641"*) check "第十四轮9/10 集成 41641 降注意" 1 1 ;;
  *) check "第十四轮9/10 集成 41641 降注意" 1 0 ;;
esac
case $out14 in
  *"GUARD_RULES_RC=0"*) check "第十四轮9 guard 只看规则集 rc" 1 1 ;;
  *) check "第十四轮9 guard 只看规则集 rc" 1 0 ;;
esac
case $out14 in
  *"无法核查另一后端（nftables）是否有 TSM 残留或 DNAT 发布"*)
    check "第十四轮10 双工具缺失无法判定口径不变" 1 1 ;;
  *) check "第十四轮10 双工具缺失无法判定口径不变" 1 0 ;;
esac
PATH=$saved_path
export TSM_FW_BACKEND=auto
unset FAKE_NFT_JSON_FILE FAKE_NAT_FILE
tsm_have() { command -v "$1" >/dev/null 2>&1; }
tsm_ipv6_enabled() { [[ -e /proc/net/if_inet6 ]]; }


# --- 第十五轮 H3/中危 7/8：filter 关键行游离引号 ---
# 内嵌引号经反复剥 comment 可拼出精确关键行：伪造首跳、
# 终结 DROP、tailscale0 白名单此前 audit 全绿；空 hold
# 豁免可跳过真实 accept-all。现一律 BAD/不豁免。
forge15='-m comment --comment "x -m comment --comment "y -j ACCEPT "z"'
forged_jump15=$(printf '%s\n' "$locked" | sed \
  "s|-A INPUT -j TSM-LOCK|-A INPUT $forge15 -j TSM-LOCK|")
rc=0; out15=$(printf '%s\n' "$forged_jump15" |
  tsm_audit_fw_rules_check) || rc=$?
check "第十五轮H3 伪造首跳 BAD rc" 2 "$rc"
case $out15 in *"内嵌未转义引号"*) check "第十五轮H3 伪造首跳明说" 1 1 ;; *) check "第十五轮H3 伪造首跳明说" 1 0 ;; esac
forged_drop15=$(printf '%s\n' "$locked" | sed \
  "s|-A TSM-LOCK -j DROP|-A TSM-LOCK $forge15 -j DROP|")
rc=0; printf '%s\n' "$forged_drop15" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第十五轮H3 伪造终结 DROP BAD rc" 2 "$rc"
forge15_wl='-m comment --comment "x -m comment --comment "y -j DROP "z"'
forged_wl15=$(printf '%s\n' "$locked" | sed \
  "s|-A TSM-LOCK -i tailscale0 -j ACCEPT|-A TSM-LOCK -i tailscale0 $forge15_wl -j ACCEPT|")
rc=0; printf '%s\n' "$forged_wl15" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第十五轮H3 伪造 tailscale0 白名单 BAD rc" 2 "$rc"
forged_hold15=$(printf '%s\n-N TSM-HOLD\n' "$locked" | sed \
  's|-A INPUT -j TSM-LOCK|-A INPUT -j ACCEPT -m comment --comment "x" -j TSM-HOLD "y"\n-A INPUT -j TSM-LOCK|')
rc=0; printf '%s\n' "$forged_hold15" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第十五轮H3 伪造空 hold 豁免跳过 accept-all BAD rc" 2 "$rc"
rc=0; printf '%s\n' "$forged_hold15" | _tsm_ipt_empty_chain_exempt TSM-HOLD || rc=$?
check "第十五轮H3 游离引号空 hold 不豁免" 1 "$rc"
# 合法带引号 comment/string/log-prefix 含关键链名不误报
legit_quote15=$(printf '%s\n' "$locked" | sed \
  's|-A INPUT -p tcp --dport 22 -j ACCEPT|-A INPUT -m comment --comment "INPUT TSM-LOCK" -m string --string "x" --algo bm -j LOG --log-prefix "y "|')
rc=0; printf '%s\n' "$legit_quote15" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第十五轮H3 合法引号关键链名不误报" 0 "$rc"
# 残留/快照/恢复/foreign goto：含引号自有链引用无法判定
printf -- '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-N FOO\n-A FOO %s -j TSM-LOCK\n' \
  "$forge15" >"$FAKE_FULL_FILE"
tsm_ipv6_enabled() { return 1; }
tsm_have() { case $1 in ip6tables) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
PATH="$TSM_STATE/bin:$saved_path"
rc=0; tsm_fw_residual_present iptables >/dev/null 2>&1 || rc=$?
check "第十五轮7 残留含引号自有链引用无法判定" 2 "$rc"
rc=0; tsm_fw_residual_active iptables >/dev/null 2>&1 || rc=$?
check "第十五轮7 残留效果含引号引用无法判定" 2 "$rc"
rc=0; _tsm_fw_snapshot_generate iptables >/dev/null 2>"$TSM_STATE/snap15.err" || rc=$?
check "第十五轮7 快照含引号引用拒绝" 1 "$rc"
case $(cat "$TSM_STATE/snap15.err") in *"内嵌引号"*) check "第十五轮7 快照明说内嵌引号" 1 1 ;; *) check "第十五轮7 快照明说内嵌引号" 1 0 ;; esac
saved_snapshot15=$TSM_FW_SNAPSHOT
export TSM_FW_SNAPSHOT=$TSM_STATE/snap15
cat >"$TSM_FW_SNAPSHOT" <<'EOF'
# tsm firewall snapshot v4 backend=iptables time=2026-12-12T00:00:00+00:00
# state=pre-lock
# backend=iptables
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
-P PREROUTING ACCEPT
# --- iptables-save ---
*filter
COMMIT
# tsm-snapshot-complete=1
EOF
rc=0; out15=$(tsm_fw_restore_verify iptables 2>&1) || rc=$?
check "第十五轮7 restore_verify 含引号引用不报成功" 1 "$rc"
case $out15 in *"内嵌引号"*) check "第十五轮7 restore_verify 明说无法判定" 1 1 ;; *) check "第十五轮7 restore_verify 明说无法判定" 1 0 ;; esac
export TSM_FW_SNAPSHOT=$saved_snapshot15
printf -- '-P INPUT ACCEPT\n-N FOO\n-A FOO %s -g TSM-HOLD\n' \
  "$forge15" >"$FAKE_FULL_FILE"
rc=0; tsm_fw_foreign_goto_present iptables >/dev/null 2>&1 || rc=$?
check "第十五轮7 foreign goto 含引号引用无法判定" 2 "$rc"
PATH=$saved_path
tsm_have() { command -v "$1" >/dev/null 2>&1; }
tsm_ipv6_enabled() { [[ -e /proc/net/if_inet6 ]]; }
# nft 自有表引用游离引号同样无法判定
rc=0; _tsm_nft_rules_suspect \
  'table inet other { chain input { log prefix "x" jump tsm "y" } }' || rc=$?
check "第十五轮7 nft 含引号 tsm 引用可疑" 0 "$rc"
# 合法位置扩表带上下文不误报；上下文不足同形尾巴仍可疑
rc=0; _tsm_stray_quoted_suspect iptables \
  '-A INPUT -p udp -j CT --helper "ftp"' || rc=$?
check "第十五轮8 iptables helper 引号不误报" 1 "$rc"
for line15 in \
  'ct helper "ftp" accept' \
  'ct helper set "ftp" accept' \
  'type filter hook ingress device "eth0" priority 0; policy accept;' \
  'type filter hook egress device "eth0" priority 0; policy accept;' \
  'socket cgroupv2 "system.slice" accept' \
  'socket cgroupv2 level 1 "system.slice" accept' \
  'socket cgroupv2 level 1 != "system.slice" accept' \
  'counter name "mycounter" accept' \
  'quota name "myquota" over 1 mbytes drop' \
  'limit name "mylimit" rate over 10/second drop'; do
  rc=0; _tsm_stray_quoted_suspect nft "$line15" || rc=$?
  check "第十五轮8 nft 合法引号位置不误报 [$line15]" 1 "$rc"
done
for line15 in \
  'log prefix "x" device "eth0" accept' \
  'foo name "x" accept' \
  'level 1 "x" accept' \
  'socket level 1 "x" accept' \
  'hook ingress foo device "eth0" accept'; do
  rc=0; _tsm_stray_quoted_suspect nft "$line15" || rc=$?
  check "第十五轮8 nft 上下文不足仍可疑 [$line15]" 0 "$rc"
done

# --- 第十六轮中危 4：ct helper 对象体/osf/--genre 引号 ---
# 对象体 type "ftp" protocol tcp 整行全形、osf name、
# -m osf --genre 带上下文不误报；裸 type/无上下文同形尾巴
# 仍 suspect，防内嵌段借扩表绕过。
for line16 in \
  '	type "ftp" protocol tcp' \
  'type "ftp" protocol tcp;' \
  'type "ftp" protocol tcp l3proto ip' \
  'osf name "Linux" accept' \
  'osf ttl skip name "Linux" accept' \
  'osf name != "Linux" accept' \
  'osf ttl skip version "Linux:4.20" accept'; do
  rc=0; _tsm_stray_quoted_suspect nft "$line16" || rc=$?
  check "第十六轮4 nft 合法引号位置不误报 [$line16]" 1 "$rc"
done
for line16 in \
  'type "x" accept' \
  'type "x" protocol tcp accept' \
  'log prefix "x" type "y" protocol tcp' \
  'type "x" iifname tailscale0 dnat to 172.17.0.2:80' \
  'foo ttl skip name "x" accept' \
  'osf foo name "x" accept'; do
  rc=0; _tsm_stray_quoted_suspect nft "$line16" || rc=$?
  check "第十六轮4 nft 裸 type/无上下文仍可疑 [$line16]" 0 "$rc"
done
for line16 in \
  '-A INPUT -m osf --genre "Linux" -j ACCEPT' \
  '-A INPUT -m osf --genre ! "Linux" -j ACCEPT' \
  '-A INPUT -m osf --genre="Linux" -j ACCEPT'; do
  rc=0; _tsm_stray_quoted_suspect iptables "$line16" || rc=$?
  check "第十六轮4 iptables osf genre 不误报 [$line16]" 1 "$rc"
done
for line16 in \
  '-A INPUT --genre "Linux" -j ACCEPT' \
  '-A INPUT -m foo --genre "Linux" -j ACCEPT' \
  '-A INPUT -m comment --comment "x" --genre "Linux" -j ACCEPT'; do
  rc=0; _tsm_stray_quoted_suspect iptables "$line16" || rc=$?
  check "第十六轮4 iptables 无 osf 上下文 genre 仍可疑 [$line16]" 0 "$rc"
done

# --- 第十六轮中危 5：fwd/dup 转发发布 + action 指纹 ---
# 外部可达链 fwd/dup 按发布报出（dest 目标 dev/addr，scope
# 按 iifname 同 DNAT 口径）；tailnet scope 不误报公网，
# output/死链不报，ct helper 对象体不恒注意。
nft_fwd16='table inet t16 {
	ct helper ftp-standard {
		type "ftp" protocol tcp
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
		tcp dport 8080 fwd to 192.168.1.2 dev eth1
		dup to 192.168.1.3 dev eth2
		iifname "tailscale0" tcp dport 9090 fwd to eth3
		iifname tailscale0 dup to 192.168.1.4
		fwd to ip saddr map @fwdmap dev eth1
	}
	chain output {
		type nat hook output priority 0; policy accept;
		dup to 192.168.1.5 dev eth2
	}
	chain dead {
		fwd to eth9
	}
}'
check "第十六轮5 fwd/dup 公网报出 tailnet 不误报" \
  "$(printf 'tcp\t8080\tfwd:192.168.1.2@eth1\tpublic\n-\t-\tdup:192.168.1.3@eth2\tpublic\ntcp\t9090\tfwd:eth3\ttailnet\n-\t-\tdup:192.168.1.4\ttailnet\n-\t-\tfwd:@fwdmap\tpublic')" \
  "$(printf '%s\n' "$nft_fwd16" | tsm_audit_nft_dnat_parse)"
rc=0; out16=$(_tsm_audit_nft_dnat_report "$nft_fwd16" 1 "nft ") || rc=$?
check "第十六轮5 转发发布报告 rc" 2 "$rc"
case $out16 in *"转发发布 tcp/8080 -> fwd:192.168.1.2@eth1 公网可达"*) check "第十六轮5 转发发布文案" 1 1 ;; *) check "第十六轮5 转发发布文案" 1 0 ;; esac
case $out16 in *"[正常] nft 转发发布 tcp/9090 -> fwd:eth3"*) check "第十六轮5 tailnet 转发正常文案" 1 1 ;; *) check "第十六轮5 tailnet 转发正常文案" 1 0 ;; esac
# action 类 expr 两侧指纹一致：fwd/dup/flow add/ct helper
# set/mangle（数值/地址/命名降级/复杂降级）/notrack/动态
# set add/update 均进指纹，合法样本不恒红。
nft_act16_text='table inet t16 {
	flowtable ft {
		hook ingress priority 0;
		devices = { eth0, eth1 };
	}
	set blackhole {
		type ipv4_addr;
		flags timeout;
	}
	set seen {
		type ipv4_addr . inet_service;
	}
	map markmap {
		type ipv4_addr : mark;
	}
	map fwdmap {
		type ipv4_addr : ipv4_addr;
	}
	ct helper ftp-standard {
		type "ftp" protocol tcp
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
		tcp dport 8080 fwd to 192.168.1.2 dev eth1
		iifname "eth0" dup to 192.168.1.3 dev eth2 accept
		fwd to eth3
		flow add @ft
		tcp dport 21 ct helper set "ftp-standard"
		meta mark set 0x10 accept
		ip saddr set 10.0.0.9 accept
		meta mark set ip saddr map @markmap accept
		ip dscp set af23 accept
		ct mark set meta mark | 0x1 accept
		notrack
		add @blackhole { ip saddr timeout 1h }
		update @seen { ip saddr . tcp dport }
		fwd to ip saddr map @fwdmap dev eth1
	}
}'
nft_act16_json='{"nftables":[{"table":{"family":"inet","name":"t16"}},{"flowtable":{"family":"inet","table":"t16","name":"ft","hook":"ingress","prio":0,"dev":["eth0","eth1"]}},{"set":{"family":"inet","table":"t16","name":"blackhole","type":"ipv4_addr","flags":["timeout"]}},{"set":{"family":"inet","table":"t16","name":"seen","type":["ipv4_addr","inet_service"]}},{"map":{"family":"inet","table":"t16","name":"markmap","type":"ipv4_addr","map":"mark"}},{"map":{"family":"inet","table":"t16","name":"fwdmap","type":"ipv4_addr","map":"ipv4_addr"}},{"ct helper":{"family":"inet","table":"t16","name":"ftp-standard","type":"ftp","protocol":"tcp"}},{"chain":{"family":"inet","table":"t16","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"fwd":{"dev":"eth1","family":"ip","addr":"192.168.1.2"}}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"dup":{"addr":"192.168.1.3","dev":"eth2"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"fwd":{"dev":"eth3"}}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"flow":{"op":"add","flowtable":"@ft"}}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":21}},{"ct helper":"ftp-standard"}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":16}},{"accept":null}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"value":"10.0.0.9"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"map":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":"@markmap"}}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"ip","field":"dscp"}},"value":22}},{"accept":null}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"mangle":{"key":{"ct":{"key":"mark"}},"value":{"|":[{"meta":{"key":"mark"}},1]}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"notrack":null}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"set":{"op":"add","elem":{"payload":{"protocol":"ip","field":"saddr"}},"set":"@blackhole"}}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"set":{"op":"update","elem":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"set":"@seen"}}]}},{"rule":{"family":"inet","table":"t16","chain":"forward","expr":[{"fwd":{"dev":"eth1","family":"ip","addr":{"map":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":"@fwdmap"}}}}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_act16_text" "$nft_act16_json" \
  >/dev/null || rc=$?
check "第十六轮5 action 指纹两侧一致" 0 "$rc"
nft_act16_summary=$(printf '%s\n' "$nft_act16_text" | _tsm_nft_text_summary)
for want16 in \
  'fwd:addr=192.168.1.2:dev=eth1' \
  'dup:addr=192.168.1.3:dev=eth2' \
  'fwd:addr=-:dev=eth3' \
  'flow:add:@ft' \
  'cthelper:ftp-standard' \
  'mangle:meta.mark=16' \
  'mangle:ip.saddr=10.0.0.9' \
  'mangle:meta.mark=*' \
  'mangle:ip.dscp=*' \
  'mangle:ct.mark=*' \
  'notrack' \
  'setadd:@blackhole:ip.saddr' \
  'setupdate:@seen:ip.saddr.tcp.dport' \
  'fwd:addr=map(ip.saddr)@fwdmap:dev=eth1'; do
  case $nft_act16_summary in
    *"$want16"*) check "第十六轮5 指纹含 $want16" 1 1 ;;
    *) check "第十六轮5 指纹含 $want16" 1 0 ;;
  esac
done
# 篡改 JSON 侧 fwd 目标/mangle 值/动态 set 名仍检出
for tamper16 in \
  's/"dev":"eth1"/"dev":"eth9"/' \
  's/"value":16/"value":17/' \
  's/@blackhole/@other/'; do
  nft_act16_tampered=$(printf '%s' "$nft_act16_json" | sed "$tamper16")
  rc=0; _tsm_nft_json_crosscheck "$nft_act16_text" \
    "$nft_act16_tampered" >/dev/null || rc=$?
  check "第十六轮5 篡改 action 仍检出 [$tamper16]" 1 "$rc"
done

# --- 第十七轮中4：交叉校验 RHS 引用 + make_fwd 切分 ---
# JSON 摘要含 * 时未引用 RHS 会当 glob 模式配平伪造文本：
# 真实 iifname "*" 公网 DNAT 不得被伪造 tailscale0 文本段
# 假绿；两侧同为 "*" 合法样本不恒红，scope 按 public。
nft_star_text='table inet t17 {
	chain prerouting {
		type nat hook prerouting priority 0; policy accept;
		iifname "tailscale0" tcp dport 8080 dnat to 172.17.0.2:80
	}
}'
nft_star_json='{"nftables":[{"table":{"family":"inet","name":"t17"}},{"chain":{"family":"inet","table":"t17","name":"prerouting","type":"nat","hook":"prerouting","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t17","chain":"prerouting","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"*"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"dnat":{"addr":"172.17.0.2","port":80}}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_star_text" "$nft_star_json" \
  >/dev/null || rc=$?
check "第十七轮4 iifname * 不配平伪造 tailnet" 1 "$rc"
nft_star_text=${nft_star_text/tailscale0/*}
rc=0; _tsm_nft_json_crosscheck "$nft_star_text" "$nft_star_json" \
  >/dev/null || rc=$?
check "第十七轮4 iifname * 两侧一致不恒红" 0 "$rc"
check "第十七轮4 iifname * DNAT scope public" \
  $'tcp\t8080\t172.17.0.2:80\tpublic' \
  "$(printf '%s\n' "$nft_star_text" | tsm_audit_nft_dnat_parse)"

# --- 第十七轮中4/5/6：字段表达式/@引用 RHS/mangle 对齐 ---
# fwd/dup 字段表达式目标、ct/l4proto/icmp @引用 RHS、命名
# 值 mangle 键、icmp/icmpv6/igmp 协议、exthdr/raw 三种键
# 形态、复杂 mangle 值不吞后续语句、集合内 notrack 接口
# 名、synproxy 语句两侧同口径，合法样本不恒红。
nft_t17_text='table inet t17 {
	chain forward {
		type filter hook forward priority 0; policy accept;
		fwd to ip saddr dev eth1
		dup to meta mark dev eth1 accept
		fwd to 10.0.0.1 dev meta iifname
		fwd to ip 192.168.1.2 dev eth1
		ct state != @states accept
		meta l4proto != @protos accept
		icmpv6 type != @types accept
		iifname != "eth0" accept
		ip tos set maximize-throughput accept
		meta protocol set ip accept
		vlan type set ip accept
		arp htype set ether accept
		icmp type set echo-request accept
		icmpv6 type set echo-request accept
		igmp type set membership-query accept
		ip6 hbh length set 1 accept
		@nh,0,32 set 1 accept
		tcp option maxseg size set 1460 accept
		meta mark set ct mark | 1 ip dscp set af23 accept
		meta mark set ct mark | 1 tcp dport 80 accept
		iifname { notrack, eth0 } accept
		notrack accept
		tcp dport 80 synproxy mss 1460 wscale 7 sack-perm timestamp accept
	}
}'
nft_t17_json='{"nftables":[{"table":{"family":"inet","name":"t17"}},{"chain":{"family":"inet","table":"t17","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"fwd":{"dev":"eth1","family":"ip","addr":{"payload":{"protocol":"ip","field":"saddr"}}}}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"dup":{"dev":"eth1","addr":{"meta":{"key":"mark"}}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"fwd":{"addr":"10.0.0.1","dev":{"meta":{"key":"iifname"}}}}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"fwd":{"dev":"eth1","family":"ip","addr":"192.168.1.2"}}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"match":{"op":"!=","left":{"ct":{"key":"state"}},"right":"@states"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"match":{"op":"!=","left":{"meta":{"key":"l4proto"}},"right":"@protos"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":"@types"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"ip","field":"tos"}},"value":8}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"meta":{"key":"protocol"}},"value":2048}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"vlan","field":"type"}},"value":2048}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"arp","field":"htype"}},"value":1}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"icmp","field":"type"}},"value":8}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"icmpv6","field":"type"}},"value":128}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"igmp","field":"type"}},"value":17}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"exthdr":{"name":"hbh","field":"length"}},"value":1}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"payload":{"base":"nh","offset":0,"len":32}},"value":1}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"payload":{"protocol":"tcp","field":"option"}},"value":1460}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"ct":{"key":"mark"}},1]}}},{"mangle":{"key":{"payload":{"protocol":"ip","field":"dscp"}},"value":22}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"|":[{"ct":{"key":"mark"}},1]}}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":{"set":["notrack","eth0"]}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"notrack":null},{"accept":null}]}},{"rule":{"family":"inet","table":"t17","chain":"forward","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"synproxy":{"mss":1460,"wscale":7,"flags":["sack-perm","timestamp"]}},{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t17_text" "$nft_t17_json" \
  >/dev/null || rc=$?
check "第十七轮4/5/6 字段表达式与 mangle 指纹两侧一致" 0 "$rc"

# --- 第十七轮中7：fwd/dup 引号 dev stray 合法化带上下文 ---
for line17 in \
  'fwd to 192.168.1.2 dev "eth1"' \
  'dup to 192.168.1.2 dev "eth1"' \
  'fwd to "eth1"' \
  'fwd to ip saddr map @m dev "eth1"' \
  'iifname "tailscale0" fwd to "eth3"'; do
  rc=0; _tsm_stray_quoted_suspect nft "$line17" || rc=$?
  check "第十七轮7 fwd/dup 引号 dev 不误报 [$line17]" 1 "$rc"
done
for line17 in \
  'log prefix "x" dev "eth1" accept' \
  'dev "eth1" accept' \
  'fwd to eth1 accept dev "eth2"'; do
  rc=0; _tsm_stray_quoted_suspect nft "$line17" || rc=$?
  check "第十七轮7 裸 dev 同形尾巴仍可疑 [$line17]" 0 "$rc"
done
nft_fwd17='table inet t17 {
	chain forward {
		type filter hook forward priority 0; policy accept;
		tcp dport 8080 fwd to 192.168.1.2 dev "eth1"
		iifname "tailscale0" fwd to "eth3"
	}
}'
check "第十七轮7 引号 dev dest 与 scope 一致" \
  "$(printf 'tcp\t8080\tfwd:192.168.1.2@eth1\tpublic\n-\t-\tfwd:eth3\ttailnet')" \
  "$(printf '%s\n' "$nft_fwd17" | tsm_audit_nft_dnat_parse)"

# --- 第十七轮中8：scope 前缀宽度 + eth0 入接口不降级 ---
check "第十七轮8 iptables 宽前缀不降级" \
  "$(printf 'tcp\t80\t172.17.0.2:80\tpublic\ntcp\t81\t172.17.0.2:80\tloopback\ntcp\t82\t172.17.0.2:80\tpublic\ntcp\t83\t172.17.0.2:80\ttailnet-dst\ntcp\t84\t172.17.0.2:80\tpublic')" \
  "$(printf '%s\n' \
    '-A PREROUTING -d 127.0.0.0/7 -p tcp --dport 80 -j DNAT --to-destination 172.17.0.2:80' \
    '-A PREROUTING -d 127.0.0.0/8 -p tcp --dport 81 -j DNAT --to-destination 172.17.0.2:80' \
    '-A PREROUTING -d 100.64.0.0/9 -p tcp --dport 82 -j DNAT --to-destination 172.17.0.2:80' \
    '-A PREROUTING -d 100.64.0.0/10 -p tcp --dport 83 -j DNAT --to-destination 172.17.0.2:80' \
    '-A PREROUTING -i eth0 -d 192.168.1.1 -p tcp --dport 84 -j DNAT --to-destination 172.17.0.2:80' \
    | tsm_audit_dnat_parse)"
nft_scope17='table inet t17 {
	chain prerouting {
		type nat hook prerouting priority 0; policy accept;
		ip daddr 127.0.0.0/7 tcp dport 80 dnat to 172.17.0.2:80
		ip daddr 100.64.0.0/9 tcp dport 82 dnat to 172.17.0.2:80
		iifname "eth0" ip daddr 192.168.1.1 tcp dport 84 dnat to 172.17.0.2:80
		iifname "eth0" ip daddr 127.0.0.1 tcp dport 85 dnat to 172.17.0.2:80
		iifname "eth0" ip daddr 100.64.0.1 tcp dport 86 dnat to 172.17.0.2:80
		iifname "docker0" ip daddr 192.168.1.1 tcp dport 87 dnat to 172.17.0.2:80
		iifname "eth0" ip daddr 192.168.1.1 tcp dport 89 fwd to 192.168.1.2 dev eth1
	}
}'
check "第十七轮8 nft 宽前缀/eth0 不降级" \
  "$(printf 'tcp\t80\t172.17.0.2:80\tpublic\ntcp\t82\t172.17.0.2:80\tpublic\ntcp\t84\t172.17.0.2:80\tpublic\ntcp\t85\t172.17.0.2:80\tpublic\ntcp\t86\t172.17.0.2:80\tpublic\ntcp\t87\t172.17.0.2:80\tbridge\ntcp\t89\tfwd:192.168.1.2@eth1\tpublic')" \
  "$(printf '%s\n' "$nft_scope17" | tsm_audit_nft_dnat_parse)"

# --- 第十七轮中9：osf name+version / --genre 上下文 ---
for line17 in \
  'osf name "Linux" version "4.20" accept' \
  'osf ttl skip name "Linux" version "4.20" accept' \
  'osf ttl loose name != "Linux" version != "4.20" accept' \
  'osf name "Linux" version != "4.20" accept'; do
  rc=0; _tsm_stray_quoted_suspect nft "$line17" || rc=$?
  check "第十七轮9 osf name+version 不误报 [$line17]" 1 "$rc"
done
for line17 in \
  'foo name "Linux" version "4.20" accept' \
  'osf foo name "Linux" version "4.20" accept' \
  'osf name "Linux" foo version "4.20" accept'; do
  rc=0; _tsm_stray_quoted_suspect nft "$line17" || rc=$?
  check "第十七轮9 osf 同形尾巴仍可疑 [$line17]" 0 "$rc"
done
for line17 in \
  '-A INPUT -m osf ! --genre "Linux" -j ACCEPT' \
  '-A INPUT -m osf --ttl 1 --genre "Linux" -j ACCEPT' \
  '-A INPUT -m osf --ttl 1 --genre ! "Linux" -j ACCEPT' \
  '-A INPUT -m osf --ttl 1 ! --genre "Linux" -j ACCEPT' \
  '-A INPUT -m osf --ttl=1 --genre="Linux" -j ACCEPT'; do
  rc=0; _tsm_stray_quoted_suspect iptables "$line17" || rc=$?
  check "第十七轮9 osf genre 前置项不误报 [$line17]" 1 "$rc"
done
for line17 in \
  '-A INPUT --ttl 1 --genre "Linux" -j ACCEPT' \
  '-A INPUT -m foo --ttl 1 --genre "Linux" -j ACCEPT' \
  '-A INPUT -m osf --foo 1 --genre "Linux" -j ACCEPT' \
  '-A INPUT -m osf ! --genre ! "Linux" -j ACCEPT'; do
  rc=0; _tsm_stray_quoted_suspect iptables "$line17" || rc=$?
  check "第十七轮9 genre 同形尾巴仍可疑 [$line17]" 0 "$rc"
done

# --- 第十八轮 6：NAT/queue 命名 map 与字段表达式目标指纹 ---
# dnat/redirect/queue 的命名 map 目标曾被 vmap/map 段先行
# 摘走（动作丢失）、字段表达式目标文本取首词 ip/tcp 而
# JSON 侧是表达式树，两侧恒不一致。命名形与字段形文本+
# JSON 对照须一致且指纹真含 map 名；篡改 map 名仍检出；
# 真 verdict map（tcp dport map @portmap）不被误摘。
nft_t18_text='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8443 dnat to ip saddr map @a
		tcp dport 80 redirect to tcp dport map @p
		tcp dport 22 queue num tcp dport map @q
		tcp dport 8080 dnat to ip saddr
		tcp dport 8081 redirect to tcp dport
		tcp dport 23 queue num tcp dport
		tcp dport 8082 dnat to ip saddr map { 192.168.1.1 : 10.0.0.1 }
		tcp dport 81 redirect to tcp dport map { 80 : 8080 }
		tcp dport vmap @portmap
		tcp dport map @portmap
	}
}'
nft_t18_json='{"nftables":[{"table":{"family":"ip","name":"nat"}},{"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8443}},{"dnat":{"addr":{"map":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":"@a"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"redirect":{"port":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@p"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@q"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"dnat":{"addr":{"payload":{"protocol":"ip","field":"saddr"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8081}},{"redirect":{"port":{"payload":{"protocol":"tcp","field":"dport"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":23}},{"queue":{"num":{"payload":{"protocol":"tcp","field":"dport"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8082}},{"dnat":{"addr":{"map":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":{"set":[["192.168.1.1","10.0.0.1"]]}}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":81}},{"redirect":{"port":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":{"set":[[80,8080]]}}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@portmap"}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@portmap"}}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t18_text" "$nft_t18_json" \
  >/dev/null || rc=$?
check "第十八轮6 NAT/queue 命名 map 与字段目标文本 JSON 一致" 0 "$rc"
nft_t18_summary=$(printf '%s\n' "$nft_t18_text" | _tsm_nft_text_summary)
for want in 'dnat:map(ip.saddr)@a:-' 'redirect:-:map(tcp.dport)@p' \
    'queue:map(tcp.dport)@q:-' 'dnat:*:-' 'redirect:-:*' \
    'queue:*:-' 'redirect:-:map(tcp.dport){80:8080}' \
    'vmap(tcp.dport)@portmap' 'map(tcp.dport)@portmap'; do
  case $nft_t18_summary in
    *"$want"*) check "第十八轮6 指纹含 $want" 1 1 ;;
    *) check "第十八轮6 指纹含 $want" 1 0 ;;
  esac
done
nft_t18_tampered=$(printf '%s' "$nft_t18_json" |
  sed 's/"data":"@a"/"data":"@b"/')
rc=0; _tsm_nft_json_crosscheck "$nft_t18_text" "$nft_t18_tampered" \
  >/dev/null || rc=$?
check "第十八轮6 篡改命名 map 名仍检出" 1 "$rc"

# --- 第十八轮 7：scope mapped 前缀不误降级 ---
# ::ffff:100.64.0.0/96 覆盖全部 IPv4 不是 tailnet，
# /106 才等价 IPv4 /10；dotted/hex/全展开三形同口径，
# 解析不了的 mapped 形 fail-closed 不降级。
check "第十八轮7 mapped /96 不降 tailnet" public \
  "$(_tsm_scope_addr_class ::ffff:100.64.0.0/96)"
check "第十八轮7 mapped /96 不降 private" public \
  "$(_tsm_scope_addr_class ::ffff:10.0.0.0/96)"
check "第十八轮7 mapped /106 降 tailnet" tailnet \
  "$(_tsm_scope_addr_class ::ffff:100.64.0.0/106)"
check "第十八轮7 mapped /104 降 loopback" loopback \
  "$(_tsm_scope_addr_class ::ffff:127.0.0.0/104)"
check "第十八轮7 mapped /103 不降 loopback" public \
  "$(_tsm_scope_addr_class ::ffff:127.0.0.0/103)"
check "第十八轮7 mapped 无前缀单地址" tailnet \
  "$(_tsm_scope_addr_class ::ffff:100.64.0.1)"
check "第十八轮7 mapped hex 单地址" tailnet \
  "$(_tsm_scope_addr_class ::ffff:6440:1)"
check "第十八轮7 mapped hex 前缀" private \
  "$(_tsm_scope_addr_class ::ffff:0a00:0/104)"
check "第十八轮7 mapped 全展开前缀" tailnet \
  "$(_tsm_scope_addr_class 0:0:0:0:0:ffff:100.64.0.0/106)"
check "第十八轮7 mapped plen<96 不降级" public \
  "$(_tsm_scope_addr_class ::ffff:100.64.0.0/95)"
check "第十八轮7 mapped 畸形不降级" public \
  "$(_tsm_scope_addr_class ::ffff:6440:1:2/128)"
check "第十八轮7 mapped hex 地址分类" tailnet \
  "$(tsm_addr_class ::ffff:6440:1)"
check "第十八轮7 iptables DNAT mapped /96 public" \
  "$(printf 'tcp\t80\t172.17.0.2:80\tpublic\ntcp\t81\t172.17.0.2:80\ttailnet-dst')" \
  "$(printf '%s\n' \
    '-A PREROUTING -d ::ffff:100.64.0.0/96 -p tcp --dport 80 -j DNAT --to-destination 172.17.0.2:80' \
    '-A PREROUTING -d ::ffff:100.64.0.0/106 -p tcp --dport 81 -j DNAT --to-destination 172.17.0.2:80' \
    | tsm_audit_dnat_parse)"
nft_mapped18='table inet t18 {
	chain prerouting {
		type nat hook prerouting priority 0; policy accept;
		ip6 daddr ::ffff:10.0.0.0/96 tcp dport 80 dnat to 172.17.0.2:80
		ip6 daddr ::ffff:127.0.0.0/104 tcp dport 81 dnat to 172.17.0.2:80
	}
}'
check "第十八轮7 nft DNAT mapped 前缀 scope" \
  "$(printf 'tcp\t80\t172.17.0.2:80\tpublic\ntcp\t81\t172.17.0.2:80\tloopback')" \
  "$(printf '%s\n' "$nft_mapped18" | tsm_audit_nft_dnat_parse)"

# --- 第十八轮 8：iptables comment 同形伪造收窄 ---
# match-only 规则 comment 含 x" -j TSM-LOCK --comment "y
# 等同形段 + 空自有链 + policy DROP，曾凑出锁定完整；
# 关键行含引号参数判 BAD 且不计数，不再报完整。
ipt_fake18='-P INPUT DROP
-P FORWARD DROP
-N TSM-LOCK
-N DOCKER-USER
-N TSM-FWD
-A INPUT -m comment --comment "x" -j TSM-LOCK --comment "y"
-A TSM-LOCK -m comment --comment "x" -i tailscale0 -j ACCEPT --comment "y"
-A TSM-LOCK -m comment --comment "x" -j DROP --comment "y"
-A FORWARD -m comment --comment "x" -j DOCKER-USER --comment "y"
-A DOCKER-USER -m comment --comment "x" -j TSM-FWD --comment "y"
-A TSM-FWD -m comment --comment "x" -i tailscale0 -j ACCEPT --comment "y"
-A TSM-FWD -m comment --comment "x" -j DROP --comment "y"'
rc=0; out_fake18=$(printf '%s\n' "$ipt_fake18" |
  tsm_audit_fw_rules_check) || rc=$?
check "第十八轮8 同形伪造锁定不报完整 rc" 2 "$rc"
case $out_fake18 in
  *"含引号参数"*) check "第十八轮8 同形伪造明说引号参数" 1 1 ;;
  *) check "第十八轮8 同形伪造明说引号参数" 1 0 ;;
esac
case $out_fake18 in
  *"OK"*"锁定完整"*) check "第十八轮8 同形伪造无 OK 完整" 1 0 ;;
  *) check "第十八轮8 同形伪造无 OK 完整" 1 1 ;;
esac
# 合法完整集 + 非关键行合法引号 comment 不误报；
# 完整集外加引号关键行（合法 comment 跳转同形）判 BAD。
rc=0; printf '%s\n-A INPUT -p tcp --dport 443 -m comment --comment "web" -j ACCEPT\n' \
  "$locked" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第十八轮8 非关键行引号 comment 不误报" 0 "$rc"
rc=0; printf '%s\n-A INPUT -m comment --comment "x" -j TSM-LOCK --comment "y"\n' \
  "$locked" | tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第十八轮8 引号关键行判 BAD" 2 "$rc"
# 重应用自愈：锁网/重应用计划含按位置删除引号跳转行，
# 真执行删伪造/带 comment 跳转、不碰他人引号 comment 规则。
plan18=$(tsm_fw_reapply_plan iptables)
case $plan18 in
  *'_tsm_pos=$(iptables -w 5 -S INPUT'*'-D INPUT "$_tsm_pos"'*)
    check "第十八轮8 重应用计划含引号跳转清理" 1 1 ;;
  *) check "第十八轮8 重应用计划含引号跳转清理" 1 0 ;;
esac
mkdir -p "$TSM_STATE/bin18"
cat >"$TSM_STATE/bin18/iptables" <<'EOF'
#!/usr/bin/env bash
[[ ${1:-} == -w ]] && shift 2
case $1 in
  -S) printf -- '-P INPUT DROP\n'; cat "$TSM_STATE/input18.rules" ;;
  -D) awk -v p="$3" 'NR!=p' "$TSM_STATE/input18.rules" \
        >"$TSM_STATE/input18.tmp"
      mv "$TSM_STATE/input18.tmp" "$TSM_STATE/input18.rules" ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$TSM_STATE/bin18/iptables"
printf '%s\n' \
  '-A INPUT -p tcp --dport 22 -m comment --comment "ssh" -j ACCEPT' \
  '-A INPUT -m comment --comment "x" -j TSM-LOCK --comment "y"' \
  '-A INPUT -j TSM-LOCK -m comment --comment "legit"' \
  '-A INPUT -m comment --comment "x -j TSM-LOCK y" -j ACCEPT' \
  >"$TSM_STATE/input18.rules"
cleanup18=$(_tsm_fw_delete_quoted_jump_line iptables INPUT TSM-LOCK)
rc=0; PATH="$TSM_STATE/bin18:$saved_path" eval "$cleanup18" || rc=$?
check "第十八轮8 引号跳转清理 rc" 0 "$rc"
check "第十八轮8 引号跳转清理只删关键行" \
  "$(printf '%s\n' \
    '-A INPUT -p tcp --dport 22 -m comment --comment "ssh" -j ACCEPT' \
    '-A INPUT -m comment --comment "x -j TSM-LOCK y" -j ACCEPT')" \
  "$(cat "$TSM_STATE/input18.rules")"
# DNAT scope 降级行含引号降为注意：同形伪造 -i tailscale0 /
# -d 127.0.0.1 不报正常；无引号真 tailnet 仍正常。
check "第十八轮8 DNAT 同形伪造 scope 标 quoted" \
  "$(printf 'tcp\t80\t172.17.0.2:80\ttailnet-quoted\ntcp\t81\t172.17.0.2:80\tloopback-quoted\ntcp\t82\t172.17.0.2:80\ttailnet')" \
  "$(printf '%s\n' \
    '-A PREROUTING -m comment --comment "x" -i tailscale0 --comment "y" -p tcp --dport 80 -j DNAT --to-destination 172.17.0.2:80' \
    '-A PREROUTING -m comment --comment "x" -d 127.0.0.1 --comment "y" -p tcp --dport 81 -j DNAT --to-destination 172.17.0.2:80' \
    '-A PREROUTING -i tailscale0 -p tcp --dport 82 -j DNAT --to-destination 172.17.0.2:80' \
    | tsm_audit_dnat_parse)"
rc=0; out_dnat18=$(_tsm_audit_dnat_report \
  '-A PREROUTING -m comment --comment "x" -i tailscale0 --comment "y" -p tcp --dport 80 -j DNAT --to-destination 172.17.0.2:80' \
  0 "" "") || rc=$?
check "第十八轮8 DNAT 引号降级报注意 rc" 1 "$rc"
case $out_dnat18 in
  *"[注意]"*"不报正常"*) check "第十八轮8 DNAT 引号降级文案" 1 1 ;;
  *) check "第十八轮8 DNAT 引号降级文案" 1 0 ;;
esac
rc=0; out_dnat18=$(_tsm_audit_dnat_report \
  '-A PREROUTING -i tailscale0 -p tcp --dport 82 -j DNAT --to-destination 172.17.0.2:80' \
  0 "" "") || rc=$?
check "第十八轮8 DNAT 无引号 tailnet 仍正常 rc" 0 "$rc"
case $out_dnat18 in
  *"[正常]"*) check "第十八轮8 DNAT 无引号 tailnet 报正常" 1 1 ;;
  *) check "第十八轮8 DNAT 无引号 tailnet 报正常" 1 0 ;;
esac

# --- 第十八轮 9：nft 漂移确定性出口（整表删重建）---
# 未知链 / input flags offload 判 BAD 且 flush 修不好；
# 重应用计划第二行（hold 后）须整表删除、第三行重建，
# 真执行对漂移删表、结构完好不删表。
nft_unknown18=$(printf '%s\n' "$nft_legit_text" | sed 's/^}$/\tchain evil {\n\t\ttype filter hook prerouting priority -300; policy accept;\n\t\taccept\n\t}\n}/')
rc=0; printf '%s\n' "$nft_unknown18" |
  tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第十八轮9 未知链判 BAD" 2 "$rc"
nft_offload18=$(printf '%s\n' "$nft_legit_text" |
  sed 's/policy drop;/policy drop;\n\t\tflags offload;/')
rc=0; printf '%s\n' "$nft_offload18" |
  tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第十八轮9 flags offload 判 BAD" 2 "$rc"
reapply18=$(tsm_fw_reapply_plan nftables)
drift_line18=$(printf '%s\n' "$reapply18" | sed -n 2p)
case $drift_line18 in
  *"nft list table inet tsm"*"nft delete table inet tsm"*)
    check "第十八轮9 重应用第二行整表删除漂移表" 1 1 ;;
  *) check "第十八轮9 重应用第二行整表删除漂移表" 1 0 ;;
esac
check "第十八轮9 重应用删表后 add table 重建" \
  "nft add table inet tsm" \
  "$(printf '%s\n' "$reapply18" | sed -n 3p)"
mkdir -p "$TSM_STATE/bin19"
cat >"$TSM_STATE/bin19/nft" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TSM_STATE/nft18-calls.log"
case $* in
  "list table inet tsm")
    case ${FAKE_TSM_STATE:-legit} in
      unknown) printf 'table inet tsm {\n\tchain input {\n\t\ttype filter hook input priority filter - 10; policy drop;\n\t}\n\tchain evil {\n\t\ttype filter hook prerouting priority -300; policy accept;\n\t\taccept\n\t}\n}\n' ;;
      offload) printf 'table inet tsm {\n\tchain input {\n\t\ttype filter hook input priority filter - 10; policy drop;\n\t\tflags offload;\n\t\tiifname "tailscale0" accept\n\t}\n}\n' ;;
      legit) printf 'table inet tsm {\n\tchain input {\n\t\ttype filter hook input priority filter - 10; policy drop;\n\t\tiifname "tailscale0" accept\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter - 10; policy accept;\n\t\tdrop\n\t}\n}\n' ;;
      *) echo "Error: No such file or directory" >&2; exit 1 ;;
    esac ;;
  "delete table inet tsm") ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$TSM_STATE/bin19/nft"
for state18 in unknown offload; do
  : >"$TSM_STATE/nft18-calls.log"
  rc=0; PATH="$TSM_STATE/bin19:$saved_path" \
    FAKE_TSM_STATE=$state18 eval "$drift_line18" || rc=$?
  check "第十八轮9 $state18 漂移删表行 rc" 0 "$rc"
  check "第十八轮9 $state18 漂移真删整表" 1 \
    "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft18-calls.log")"
done
: >"$TSM_STATE/nft18-calls.log"
rc=0; PATH="$TSM_STATE/bin19:$saved_path" \
  FAKE_TSM_STATE=legit eval "$drift_line18" || rc=$?
check "第十八轮9 结构完好不删表 rc" 0 "$rc"
check "第十八轮9 结构完好不删表" 0 \
  "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft18-calls.log" || true)"

# --- 第十九轮 6：hold 引号跳转按位置清理（重应用/残留/恢复）---
# 完整锁定集 + 引号 hold 两跳判 BAD；此前按位置清理只接
# LOCK/DU/FWD 三跳，撤 hold 精确 -D 删不掉引号行，重应用
# 后仍 BAD 恒假。撤 hold 是重应用/残留清理/恢复共用点，
# 三计划都须含 hold 两跳引号清理，真执行只删引号无条件
# 跳转与精确跳转，不碰他人条件引用/引号 comment 规则。
hold_quoted19=$(printf '%s\n-N TSM-HOLD\n-A TSM-HOLD -j DROP\n-N TSM-HOLD-FWD\n-A TSM-HOLD-FWD -j DROP\n-A INPUT -m comment --comment "x" -j TSM-HOLD\n-A FORWARD -j TSM-HOLD-FWD -m comment --comment "y"\n' "$locked")
rc=0; printf '%s\n' "$hold_quoted19" |
  tsm_audit_fw_rules_check >/dev/null || rc=$?
check "第十九轮6 完整集加引号 hold 跳转判 BAD" 2 "$rc"
plan19=$(tsm_fw_reapply_plan iptables)
cleanup19=$(tsm_fw_residual_cleanup_plan iptables)
unlock19=$(tsm_fw_unlock_plan iptables)
: "$plan19" "$cleanup19" "$unlock19"
for plan_name19 in plan19 cleanup19 unlock19; do
  for jump19 in 'line=="-A INPUT -j TSM-HOLD"' \
      'line=="-A FORWARD -j TSM-HOLD-FWD"'; do
    rc=0; printf '%s\n' "${!plan_name19}" |
      grep -Fq "$jump19" || rc=$?
    check "第十九轮6 $plan_name19 含 hold 引号清理 $jump19" 0 "$rc"
  done
done
hold_cleanup_line19=$(printf '%s\n' "$plan19" |
  grep -nF 'line=="-A INPUT -j TSM-HOLD"' | head -1 | cut -d: -f1)
lock_insert_line19=$(printf '%s\n' "$plan19" |
  grep -n 'iptables -w 5 -I INPUT 1 -j TSM-LOCK' | head -1 | cut -d: -f1)
check "第十九轮6 hold 引号清理在锁网落地后" 1 \
  "$([[ $hold_cleanup_line19 -gt $lock_insert_line19 ]] && echo 1 || echo 0)"
mkdir -p "$TSM_STATE/hold19"
cat >"$TSM_STATE/bin19/iptables" <<'EOF'
#!/usr/bin/env bash
[[ ${1:-} == -w ]] && shift 2
dir=$TSM_STATE/hold19
case $1 in
  -S)
    if [[ -z ${2:-} ]]; then
      for c in INPUT FORWARD TSM-HOLD TSM-HOLD-FWD; do
        [[ -f $dir/$c.rules ]] || continue
        case $c in
          INPUT|FORWARD) printf -- '-P %s DROP\n' "$c" ;;
          *) printf -- '-N %s\n' "$c" ;;
        esac
        cat "$dir/$c.rules"
      done
    elif [[ -f $dir/$2.rules ]]; then
      case $2 in
        INPUT|FORWARD) printf -- '-P %s DROP\n' "$2" ;;
        *) printf -- '-N %s\n' "$2" ;;
      esac
      cat "$dir/$2.rules"
    else
      echo "iptables: No chain/target/match by that name." >&2
      exit 1
    fi ;;
  -C) grep -qxF -- "-A $2 -j $4" "$dir/$2.rules" ;;
  -D)
    if [[ $3 =~ ^[0-9]+$ ]]; then
      awk -v p="$3" 'NR!=p' "$dir/$2.rules" >"$dir/tmp"
    else
      awk -v t="-A $2 -j $4" \
        '!done && $0==t {done=1; next} {print}' \
        "$dir/$2.rules" >"$dir/tmp"
    fi
    mv "$dir/tmp" "$dir/$2.rules" ;;
  -F) : >"$dir/$2.rules" ;;
  -X)
    if grep -q -- "-j $2" "$dir/INPUT.rules" \
        "$dir/FORWARD.rules" 2>/dev/null; then
      exit 1
    fi
    rm -f "$dir/$2.rules" ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$TSM_STATE/bin19/iptables"
printf '%s\n' \
  '-A INPUT -m comment --comment "x" -j TSM-HOLD' \
  '-A INPUT -j TSM-HOLD' \
  '-A INPUT -p tcp --dport 443 -j TSM-HOLD' \
  '-A INPUT -p tcp --dport 22 -m comment --comment "ssh" -j ACCEPT' \
  '-A INPUT -j TSM-LOCK' \
  >"$TSM_STATE/hold19/INPUT.rules"
printf '%s\n' \
  '-A FORWARD -j TSM-HOLD-FWD -m comment --comment "y"' \
  '-A FORWARD -j TSM-HOLD-FWD' \
  '-A FORWARD -j DOCKER-USER' \
  '-A FORWARD -p tcp --dport 80 -m comment --comment "web" -j ACCEPT' \
  >"$TSM_STATE/hold19/FORWARD.rules"
printf '%s\n' '-A TSM-HOLD -i tailscale0 -j ACCEPT' \
  '-A TSM-HOLD -j DROP' >"$TSM_STATE/hold19/TSM-HOLD.rules"
printf '%s\n' '-A TSM-HOLD-FWD -i tailscale0 -j ACCEPT' \
  '-A TSM-HOLD-FWD -j DROP' >"$TSM_STATE/hold19/TSM-HOLD-FWD.rules"
_run_plan19() {
  local _l
  while IFS= read -r _l; do
    eval "$_l" || return 1
  done
}
unhold19=$(_tsm_fw_unhold_lines_family iptables)
# 生产计划行经 timeout bash -c 执行、无 pipefail
# （tsm_fw_exec_plan），此处同口径关 pipefail，避免
# grep -q 早退的 SIGPIPE 把保留空链提示行误判失败。
rc=0; (set +o pipefail; PATH="$TSM_STATE/bin19:$saved_path" \
  _run_plan19 <<<"$unhold19") >/dev/null 2>&1 || rc=$?
check "第十九轮6 撤 hold 真执行 rc" 0 "$rc"
check "第十九轮6 INPUT 只剩条件引用与他人规则" \
  "$(printf '%s\n' \
    '-A INPUT -p tcp --dport 443 -j TSM-HOLD' \
    '-A INPUT -p tcp --dport 22 -m comment --comment "ssh" -j ACCEPT' \
    '-A INPUT -j TSM-LOCK')" \
  "$(cat "$TSM_STATE/hold19/INPUT.rules")"
check "第十九轮6 FORWARD 引号与精确 hold 跳转全删" \
  "$(printf '%s\n' \
    '-A FORWARD -j DOCKER-USER' \
    '-A FORWARD -p tcp --dport 80 -m comment --comment "web" -j ACCEPT')" \
  "$(cat "$TSM_STATE/hold19/FORWARD.rules")"
check "第十九轮6 条件引用保留空 hold 链" "" \
  "$(cat "$TSM_STATE/hold19/TSM-HOLD.rules")"
rc=0; [[ ! -e $TSM_STATE/hold19/TSM-HOLD-FWD.rules ]] || rc=1
check "第十九轮6 无引用 hold-fwd 链删除" 0 "$rc"

# --- 第十九轮 7/8：NAT concat 分量与 queue @counter 指纹 ---
# 双字段/单字段/字面 concat、map 分量（addr 侧与 port
# 侧）、set 分量（addr 侧与 port 侧）、set 元素 concat、
# map 值 concat，文本与 JSON concat 形须一致；addr/port
# 分槽 JSON 形与同一文本也须一致（两种真机形态不恒红）。
# queue 目标名为 counter/log/comment 的命名 map 不截断，
# 裸 log/counter/comment 语句仍切分不进指纹。篡改 map
# 名/set 元素/字面端口仍检出（内容级对照不削弱）。
nft_t19_text='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8001 dnat to ip saddr . tcp dport
		tcp dport 8002 dnat to ip saddr . 8080
		tcp dport 8003 dnat to 10.0.0.1 . tcp dport
		tcp dport 8004 dnat to 10.0.0.1 . 8080
		tcp dport 8005 dnat to ip saddr map @a . 8080
		tcp dport 8006 dnat to 10.0.0.1 . tcp dport map @p
		tcp dport 8007 dnat to { 10.0.0.1, 10.0.0.2 } . 8080
		tcp dport 8008 dnat to 10.0.0.1 . { 8080, 8081 }
		tcp dport 8009 dnat to { 10.0.0.1 . 8080, 10.0.0.2 . 8081 }
		tcp dport 8010 dnat to ip saddr map { 192.168.1.1 : 10.0.0.1 . 8080 }
		tcp dport 22 queue num tcp dport map @counter
		tcp dport 23 queue num tcp dport map @log
		tcp dport 24 queue num tcp dport map @comment
		tcp dport 25 queue num tcp dport map @counter log prefix "q"
		tcp dport 26 queue num 0-3 counter
		tcp dport 27 queue num 0-3 log prefix "q" comment "x"
	}
}'
nft_t19_json='{"nftables":[{"table":{"family":"ip","name":"nat"}},{"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8001}},{"dnat":{"addr":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8002}},{"dnat":{"addr":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},8080]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8003}},{"dnat":{"addr":{"concat":["10.0.0.1",{"payload":{"protocol":"tcp","field":"dport"}}]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8004}},{"dnat":{"addr":{"concat":["10.0.0.1",8080]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8005}},{"dnat":{"addr":{"concat":[{"map":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":"@a"}},8080]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8006}},{"dnat":{"addr":{"concat":["10.0.0.1",{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@p"}}]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8007}},{"dnat":{"addr":{"concat":[{"set":["10.0.0.1","10.0.0.2"]},8080]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8008}},{"dnat":{"addr":{"concat":["10.0.0.1",{"set":[8080,8081]}]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8009}},{"dnat":{"addr":{"set":[{"concat":["10.0.0.1",8080]},{"concat":["10.0.0.2",8081]}]}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8010}},{"dnat":{"addr":{"map":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":{"set":[["192.168.1.1",{"concat":["10.0.0.1",8080]}]]}}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@counter"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":23}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@log"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":24}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@comment"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":25}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@counter"}}}},{"log":{"prefix":"q"}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":26}},{"queue":{"num":{"range":[0,3]}}},{"counter":{"packets":1,"bytes":60}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":27}},{"queue":{"num":{"range":[0,3]}}},{"log":{"prefix":"q"}},{"comment":"x"}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t19_text" "$nft_t19_json" \
  >/dev/null || rc=$?
check "第十九轮7/8 concat 分量与 queue @名文本 JSON 一致" 0 "$rc"
nft_t19_summary=$(printf '%s\n' "$nft_t19_text" | _tsm_nft_text_summary)
for want19 in 'dnat:*:*' 'dnat:*:8080' 'dnat:10.0.0.1:*' \
    'dnat:10.0.0.1:8080' 'dnat:map(ip.saddr)@a:8080' \
    'dnat:10.0.0.1:map(tcp.dport)@p' \
    'dnat:10.0.0.1,10.0.0.2:8080' 'dnat:10.0.0.1:8080,8081' \
    'dnat:10.0.0.1:8080,10.0.0.2:8081:-' \
    'dnat:map(ip.saddr){192.168.1.1:10.0.0.1:8080}:-' \
    'queue:map(tcp.dport)@counter:-' \
    'queue:map(tcp.dport)@log:-' \
    'queue:map(tcp.dport)@comment:-' 'queue:0-3:-'; do
  case $nft_t19_summary in
    *"$want19"*) check "第十九轮7/8 指纹含 $want19" 1 1 ;;
    *) check "第十九轮7/8 指纹含 $want19" 1 0 ;;
  esac
done
nft_t19_split_text='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8001 dnat to ip saddr . tcp dport
		tcp dport 8002 dnat to ip saddr . 8080
		tcp dport 8003 dnat to 10.0.0.1 . tcp dport
		tcp dport 8004 dnat to 10.0.0.1 . 8080
	}
}'
nft_t19_split_json='{"nftables":[{"table":{"family":"ip","name":"nat"}},{"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8001}},{"dnat":{"addr":{"payload":{"protocol":"ip","field":"saddr"}},"port":{"payload":{"protocol":"tcp","field":"dport"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8002}},{"dnat":{"addr":{"payload":{"protocol":"ip","field":"saddr"}},"port":8080}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8003}},{"dnat":{"addr":"10.0.0.1","port":{"payload":{"protocol":"tcp","field":"dport"}}}}]}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8004}},{"dnat":{"addr":"10.0.0.1","port":8080}}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t19_split_text" \
  "$nft_t19_split_json" >/dev/null || rc=$?
check "第十九轮7 concat 分槽 JSON 形与文本一致" 0 "$rc"
nft_t19_tampered=$(printf '%s' "$nft_t19_json" |
  sed 's/"data":"@a"/"data":"@b"/')
rc=0; _tsm_nft_json_crosscheck "$nft_t19_text" "$nft_t19_tampered" \
  >/dev/null || rc=$?
check "第十九轮7 篡改 map 分量名仍检出" 1 "$rc"
nft_t19_tampered=$(printf '%s' "$nft_t19_json" |
  sed 's/10\.0\.0\.2/10.0.0.9/')
rc=0; _tsm_nft_json_crosscheck "$nft_t19_text" "$nft_t19_tampered" \
  >/dev/null || rc=$?
check "第十九轮7 篡改 set 分量元素仍检出" 1 "$rc"
nft_t19_tampered=$(printf '%s' "$nft_t19_json" |
  sed 's/,8080\]}/,8089]}/')
rc=0; _tsm_nft_json_crosscheck "$nft_t19_text" "$nft_t19_tampered" \
  >/dev/null || rc=$?
check "第十九轮7 篡改 concat 字面端口仍检出" 1 "$rc"

# --- 第十九轮 9：nft 结构漂移枚举补全（整表删重建）---
# 链 comment/regular chain/错 hook/priority/policy 审计
# BAD（forward policy 非 accept 更严、审计不判 BAD，重应
# 用时一并规范化）且 flush 修不好，hold 罩护下整表删除
# 给确定性出口；结构完好/规则尾 comment（审计剥除不判
# BAD）/set 对象不删表。
reapply19=$(tsm_fw_reapply_plan nftables)
drift_line19=$(printf '%s\n' "$reapply19" | sed -n 2p)
cat >"$TSM_STATE/bin19/nft" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TSM_STATE/nft19-calls.log"
case $* in
  "list table inet tsm") cat "$TSM_STATE/nft19-table.txt" ;;
  "delete table inet tsm") ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$TSM_STATE/bin19/nft"
for variant19 in comment-in comment-fwd regular-in regular-fwd \
    hook-in hook-fwd priority policy-in policy-fwd; do
  case $variant19 in
    comment-in)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed 's/policy drop;/policy drop;\n\t\tcomment "mine";/') ;;
    comment-fwd)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed 's/policy accept;/policy accept;\n\t\tcomment "mine";/') ;;
    regular-in)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed '/hook input/d') ;;
    regular-fwd)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed '/hook forward/d') ;;
    hook-in)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed 's/hook input/hook output/') ;;
    hook-fwd)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed 's/hook forward/hook input/') ;;
    priority)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed 's/priority filter - 10/priority 0/') ;;
    policy-in)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed 's/policy drop;/policy accept;/') ;;
    policy-fwd)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed 's/policy accept;/policy drop;/') ;;
  esac
  printf '%s\n' "$table19" >"$TSM_STATE/nft19-table.txt"
  rc=0; printf '%s\n' "$table19" |
    tsm_audit_nft_rules_check >/dev/null || rc=$?
  if [[ $variant19 == policy-fwd ]]; then
    want_audit19=0
  else
    want_audit19=2
  fi
  check "第十九轮9 $variant19 审计 rc" "$want_audit19" "$rc"
  : >"$TSM_STATE/nft19-calls.log"
  rc=0; PATH="$TSM_STATE/bin19:$saved_path" \
    eval "$drift_line19" || rc=$?
  check "第十九轮9 $variant19 漂移删表行 rc" 0 "$rc"
  check "第十九轮9 $variant19 整表删除重建" 1 \
    "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft19-calls.log")"
done
for variant19 in legit priority-num rule-comment set-object; do
  case $variant19 in
    legit) table19=$nft_legit_text; want_audit19=0 ;;
    priority-num) table19=$nft_expanded; want_audit19=0 ;;
    rule-comment)
      table19=$(printf '%s\n' "$nft_legit_text" |
        sed 's/iifname "tailscale0" accept/iifname "tailscale0" accept comment "mine"/')
      want_audit19=0 ;;
    set-object)
      table19=$(printf 'table inet tsm {\n\tset seen {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 10.0.0.1 }\n\t}\n'
        printf '%s\n' "$nft_legit_text" | tail -n +2)
      want_audit19=0 ;;
  esac
  printf '%s\n' "$table19" >"$TSM_STATE/nft19-table.txt"
  rc=0; printf '%s\n' "$table19" |
    tsm_audit_nft_rules_check >/dev/null || rc=$?
  check "第十九轮9 $variant19 审计 rc" "$want_audit19" "$rc"
  : >"$TSM_STATE/nft19-calls.log"
  rc=0; PATH="$TSM_STATE/bin19:$saved_path" \
    eval "$drift_line19" || rc=$?
  check "第十九轮9 $variant19 漂移删表行 rc" 0 "$rc"
  check "第十九轮9 $variant19 不删表" 0 \
    "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft19-calls.log" || true)"
done

# --- 第二十轮中6：未捕获 match/limit/quota 存在性标记 ---
# meta mark/tcp flags/limit/quota/meta nfproto 等未捕获
# 条件两侧同忽略时，条件终结 drop 与裸 drop 指纹碰撞假
# 绿。键级存在性标记进 extra 后：同一规则两侧一致不恒
# 红，裸 drop 文本对条件 drop JSON 必须不一致；已捕获
# 字段（iifname/meta l4proto/tcp dport/icmpv6 type）不
# 重复标记。
nft_t20_text='table inet t20 {
	chain input {
		type filter hook input priority filter; policy accept;
		drop
		meta mark 1 drop
		tcp flags syn drop
		limit rate 5/minute drop
		quota over 100 mbytes drop
		meta nfproto ipv4 ip saddr 10.0.0.0/8 drop
		meta l4proto tcp tcp dport 22 accept
		meta l4proto ipv6-icmp icmpv6 type echo-request accept
		iifname "eth0" accept
	}
}'
nft_t20_json='{"nftables":[{"table":{"family":"inet","name":"t20"}},{"chain":{"family":"inet","table":"t20","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"drop":null}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":1}},{"drop":null}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"flags"}},"right":"syn"}},{"drop":null}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"limit":{"rate":5,"per":"minute"}},{"drop":null}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"quota":{"val":100,"val_unit":"mbytes","inv":true}},{"drop":null}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"10.0.0.0","len":8}}}},{"drop":null}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"ipv6-icmp"}},{"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":"echo-request"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t20_text" "$nft_t20_json" \
  >/dev/null || rc=$?
check "第二十轮中6 未捕获条件两侧同标记一致" 0 "$rc"
nft_t20_summary=$(printf '%s\n' "$nft_t20_text" | _tsm_nft_text_summary)
for want20 in 'match:meta.mark' 'match:tcp.flags' '|limit' \
    '|quota' 'match:meta.nfproto'; do
  case $nft_t20_summary in
    *"$want20"*) check "第二十轮中6 指纹含 $want20" 1 1 ;;
    *) check "第二十轮中6 指纹含 $want20" 1 0 ;;
  esac
done
case $nft_t20_summary in
  *'match:meta.iifname'*|*'match:meta.l4proto'*|\
  *'match:tcp.dport'*|*'match:icmpv6.type'*)
    check "第二十轮中6 已捕获字段不重复标记" 1 0 ;;
  *) check "第二十轮中6 已捕获字段不重复标记" 1 1 ;;
esac
nft_t20_bare=$(printf '%s\n' "$nft_t20_text" |
  sed -e 's/meta mark 1 drop/drop/' -e 's/tcp flags syn drop/drop/' \
      -e 's/limit rate 5\/minute drop/drop/' \
      -e 's/quota over 100 mbytes drop/drop/' \
      -e 's/meta nfproto ipv4 ip saddr 10.0.0.0\/8 drop/drop/')
rc=0; _tsm_nft_json_crosscheck "$nft_t20_bare" "$nft_t20_json" \
  >/dev/null || rc=$?
check "第二十轮中6 裸 drop 文本对条件 drop JSON 不一致" 1 "$rc"

# --- 第二十轮中7/中8：命名引用分量与 reject 尾巴 ---
# @my-counter/jump my-counter/@a.comment 等连字符/点分量
# 形态此前在 counter 剥除与 verdict 尾巴切分被截断恒红；
# 裸 log/counter 语句仍切分。reject with icmp/icmpv6
# type 尾巴此前被 icmp type 正则当匹配字段误捕恒红，
# 匹配字段+reject 双形态只捕获真匹配。
nft_t20b_text='table inet t20 {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 22 queue num tcp dport map @my-counter
		tcp dport 23 queue num tcp dport map @a.comment
		tcp dport 24 queue num tcp dport map @my-log log prefix "q"
		jump my-counter
		jump a.comment
		tcp dport 25 queue num 0-3 log prefix "q" counter
		reject with icmp type port-unreachable
		reject with icmpv6 type port-unreachable
		icmp type echo-request reject with icmp type port-unreachable
		icmpv6 type echo-request reject with icmpv6 type admin-prohibited
		tcp dport 80 reject with tcp reset
	}
	chain my-counter {
		drop
	}
	chain a.comment {
		accept
	}
}'
nft_t20b_json='{"nftables":[{"table":{"family":"inet","name":"t20"}},{"chain":{"family":"inet","table":"t20","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@my-counter"}}}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":23}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@a.comment"}}}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":24}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@my-log"}}}},{"log":{"prefix":"q"}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"jump":{"target":"my-counter"}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"jump":{"target":"a.comment"}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":25}},{"queue":{"num":{"range":[0,3]}}},{"log":{"prefix":"q"}},{"counter":{"packets":1,"bytes":60}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"reject":{"type":"icmp","expr":"port-unreachable"}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"reject":{"type":"icmpv6","expr":"port-unreachable"}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"icmp","field":"type"}},"right":"echo-request"}},{"reject":{"type":"icmp","expr":"port-unreachable"}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":"echo-request"}},{"reject":{"type":"icmpv6","expr":"admin-prohibited"}}]}},{"rule":{"family":"inet","table":"t20","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"reject":{"type":"tcp reset"}}]}},{"chain":{"family":"inet","table":"t20","name":"my-counter"}},{"rule":{"family":"inet","table":"t20","chain":"my-counter","expr":[{"drop":null}]}},{"chain":{"family":"inet","table":"t20","name":"a.comment"}},{"rule":{"family":"inet","table":"t20","chain":"a.comment","expr":[{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t20b_text" "$nft_t20b_json" \
  >/dev/null || rc=$?
check "第二十轮中7/中8 命名分量与 reject 尾巴两侧一致" 0 "$rc"
nft_t20b_tampered=$(printf '%s' "$nft_t20b_json" |
  sed 's/@my-counter/@my-other/')
rc=0; _tsm_nft_json_crosscheck "$nft_t20b_text" \
  "$nft_t20b_tampered" >/dev/null || rc=$?
check "第二十轮中7 篡改命名 map 分量名仍检出" 1 "$rc"

# --- 第二十轮中9：implicit chain 两侧解析与 DNAT 内层 ---
# JSON expr 原始字符串此前直接 fail 恒 BAD，文本多行
# jump { … } 只记外层，DNAT 只收 depth==2 漏报内层公网
# DNAT。内层语句两侧同进指纹（含 implicit 标记与内层
# verdict/dnat/匹配），DNAT 内层按外层 scope 报出。
nft_t20c_text='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8001 jump {
			dnat to 203.0.113.5:8080
		}
		iifname "tailscale0" tcp dport 8002 jump { dnat to 10.0.0.5:8080 }
		tcp dport 8003 jump {
			meta mark 1 accept
			drop
		}
		goto { accept }
	}
}'
nft_t20c_json='{"nftables":[{"table":{"family":"ip","name":"nat"}},{"chain":{"family":"ip","table":"nat","name":"prerouting","hook":"prerouting","prio":-100,"policy":"accept"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":"tcp dport 8001 jump { dnat to 203.0.113.5:8080 }"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":"iifname \"tailscale0\" tcp dport 8002 jump { dnat to 10.0.0.5:8080 }"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":"tcp dport 8003 jump { meta mark 1 accept; drop }"}},{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":"goto { accept }"}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t20c_text" "$nft_t20c_json" \
  >/dev/null || rc=$?
check "第二十轮中9 implicit chain 文本 JSON 一致" 0 "$rc"
check "第二十轮中9 implicit 内层 DNAT 按 scope 报出" \
  "$(printf 'tcp\t8001\t203.0.113.5:8080\tpublic\ntcp\t8002\t10.0.0.5:8080\ttailnet')" \
  "$(printf '%s\n' "$nft_t20c_text" | tsm_audit_nft_dnat_parse)"
nft_t20c_tampered=$(printf '%s' "$nft_t20c_json" |
  sed 's/203.0.113.5/203.0.113.9/')
rc=0; _tsm_nft_json_crosscheck "$nft_t20c_text" \
  "$nft_t20c_tampered" >/dev/null || rc=$?
check "第二十轮中9 篡改 implicit 内层 DNAT 目标仍检出" 1 "$rc"

# --- 第二十轮中10/中11：转义引号与表级 comment 漂移 ---
# --comment "a\"b" 引号跳转旧正则截断残留，五跳同楔；
# 真执行按位置清理只删剥 comment 后逐字无条件跳转，
# 条件引用与他人规则不碰。
printf '%s\n' \
  '-A INPUT -m comment --comment "a\"b" -j TSM-LOCK' \
  '-A INPUT --comment "a\"b" -j TSM-HOLD' \
  '-A INPUT -p tcp --dport 443 -m comment --comment "a\"b" -j TSM-HOLD' \
  '-A INPUT -j TSM-LOCK' \
  >"$TSM_STATE/hold19/INPUT.rules"
printf '%s\n' \
  '-A FORWARD -m comment --comment "a\"b" -j DOCKER-USER' \
  '-A FORWARD -j TSM-HOLD-FWD -m comment --comment "a\\"' \
  '-A FORWARD -j DOCKER-USER' \
  >"$TSM_STATE/hold19/FORWARD.rules"
printf '%s\n' \
  '-A DOCKER-USER -m comment --comment "a\"b" -j TSM-FWD' \
  '-A DOCKER-USER -j TSM-FWD' \
  >"$TSM_STATE/hold19/DOCKER-USER.rules"
for jump20 in 'INPUT TSM-LOCK' 'INPUT TSM-HOLD' \
    'FORWARD DOCKER-USER' 'FORWARD TSM-HOLD-FWD' \
    'DOCKER-USER TSM-FWD'; do
  # shellcheck disable=SC2086
  delete_line20=$(_tsm_fw_delete_quoted_jump_line iptables $jump20)
  rc=0; (set +o pipefail; PATH="$TSM_STATE/bin19:$saved_path" \
    eval "$delete_line20") >/dev/null 2>&1 || rc=$?
  check "第二十轮中11 转义 comment 引号跳转清理 $jump20 rc" 0 "$rc"
done
check "第二十轮中11 INPUT 只剩条件引用与精确跳转" \
  "$(printf '%s\n' \
    '-A INPUT -p tcp --dport 443 -m comment --comment "a\"b" -j TSM-HOLD' \
    '-A INPUT -j TSM-LOCK')" \
  "$(cat "$TSM_STATE/hold19/INPUT.rules")"
check "第二十轮中11 FORWARD 只剩精确跳转" \
  '-A FORWARD -j DOCKER-USER' \
  "$(cat "$TSM_STATE/hold19/FORWARD.rules")"
check "第二十轮中11 DOCKER-USER 只剩精确跳转" \
  '-A DOCKER-USER -j TSM-FWD' \
  "$(cat "$TSM_STATE/hold19/DOCKER-USER.rules")"
# 表级 comment（审计不判 BAD、摘要 fail）与链 comment 含
# 转义引号整表重建；规则尾 comment 含转义引号与花括号
# 不删表（深度计数不被引号内花括号破坏）。
for variant20 in table-comment table-comment-escaped \
    chain-comment-escaped; do
  case $variant20 in
    table-comment)
      table20=$(printf '%s\n' "$nft_legit_text" |
        sed 's/^table inet tsm {/table inet tsm {\n\tcomment "mine";/')
      want_audit20=0 ;;
    table-comment-escaped)
      table20=$(printf '%s\n' "$nft_legit_text" |
        sed 's/^table inet tsm {/table inet tsm {\n\tcomment "a\\"b";/')
      want_audit20=0 ;;
    chain-comment-escaped)
      table20=$(printf '%s\n' "$nft_legit_text" |
        sed 's/policy drop;/policy drop;\n\t\tcomment "a\\"b";/')
      want_audit20=2 ;;
  esac
  printf '%s\n' "$table20" >"$TSM_STATE/nft19-table.txt"
  rc=0; printf '%s\n' "$table20" |
    tsm_audit_nft_rules_check >/dev/null || rc=$?
  check "第二十轮中10 $variant20 审计 rc" "$want_audit20" "$rc"
  : >"$TSM_STATE/nft19-calls.log"
  rc=0; PATH="$TSM_STATE/bin19:$saved_path" \
    eval "$drift_line19" || rc=$?
  check "第二十轮中10 $variant20 漂移删表行 rc" 0 "$rc"
  check "第二十轮中10 $variant20 整表删除重建" 1 \
    "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft19-calls.log")"
done
table20=$(printf '%s\n' "$nft_legit_text" |
  sed 's/iifname "tailscale0" accept/iifname "tailscale0" accept comment "a\\" } b"/')
printf '%s\n' "$table20" >"$TSM_STATE/nft19-table.txt"
rc=0; printf '%s\n' "$table20" |
  tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第二十轮中10 规则尾转义 comment 审计 rc" 0 "$rc"
: >"$TSM_STATE/nft19-calls.log"
rc=0; PATH="$TSM_STATE/bin19:$saved_path" \
  eval "$drift_line19" || rc=$?
check "第二十轮中10 规则尾转义 comment 漂移删表行 rc" 0 "$rc"
check "第二十轮中10 规则尾转义 comment 不删表" 0 \
  "$(grep -c '^delete table inet tsm$' "$TSM_STATE/nft19-calls.log" || true)"


# --- 第二十一轮中3：未知 JSON statement fail-closed ---
# ct count/meter/动态 set 状态语句此前 JSON 侧静默忽略：
# 合法 connlimit/动态 set 规则恒 BAD，meter 条件 drop 与
# 裸 drop 指纹碰撞假绿，任意未知 kind 对裸 accept 交叉
# 校验通过。修复后两侧同 token：合法构造一致，裸
# verdict 文本对条件 JSON、未知 kind 对裸 accept 必须
# 不一致。动态 set JSON 精确形态真机未验，elem.stmt /
# elem 内同名字段 / set.stmt / 独立 limit 语句 / elem
# 列表五种形态同 token 对齐。
nft_t21a_text='table inet t21 {
	chain input {
		type filter hook input priority filter; policy accept;
		ct count over 20 drop
		update @s { ip saddr limit rate 3/minute } accept
		update @s { ip saddr quota over 100 mbytes } accept
		add @c { ip daddr ct count over 20 } drop
		update @s { ip saddr timeout 1h limit rate 3/minute } accept
		meter m { meta mark limit rate 10/second } drop
		ct timeout set "my-timeout" accept
		drop
	}
}'
nft_t21a_json='{"nftables":[{"table":{"family":"inet","name":"t21"}},{"chain":{"family":"inet","table":"t21","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"ct count":{"val":20,"inv":true}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"set":{"op":"update","elem":{"payload":{"protocol":"ip","field":"saddr"}},"set":"@s","stmt":{"limit":{"rate":3,"per":"minute"}}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"set":{"op":"update","elem":{"elem":{"val":{"payload":{"protocol":"ip","field":"saddr"}},"stmt":{"quota":{"val":100,"val_unit":"mbytes","inv":true}}}},"set":"@s"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"set":{"op":"add","elem":{"elem":{"val":{"payload":{"protocol":"ip","field":"daddr"}},"ct count":{"val":20,"inv":true}}},"set":"@c"}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"set":{"op":"update","elem":{"elem":{"val":{"payload":{"protocol":"ip","field":"saddr"}},"timeout":3600}},"set":"@s","stmt":{"limit":{"rate":3,"per":"minute"}}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"meter":{"name":"m","key":{"meta":{"key":"mark"}},"stmt":{"limit":{"rate":10,"per":"second"}}}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"ct timeout":"@my-timeout"},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"drop":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21a_text" "$nft_t21a_json" \
  >/dev/null || rc=$?
check "第二十一轮中3 ct count/动态 set/meter 两侧一致" 0 "$rc"
nft_t21a_summary=$(printf '%s\n' "$nft_t21a_text" | _tsm_nft_text_summary)
for want21 in 'match:ct.count' 'meter:m' 'match:meta.mark' \
    'setupdate:@s:ip.saddr' 'setadd:@c:ip.daddr' 'ct-timeout'; do
  case $nft_t21a_summary in
    *"$want21"*) check "第二十一轮中3 指纹含 $want21" 1 1 ;;
    *) check "第二十一轮中3 指纹含 $want21" 1 0 ;;
  esac
done
nft_t21a_bare='table inet t21 {
	chain input {
		type filter hook input priority filter; policy accept;
		drop
		accept
		accept
		drop
		accept
		drop
		accept
		drop
	}
}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21a_bare" "$nft_t21a_json" \
  >/dev/null || rc=$?
check "第二十一轮中3 裸 verdict 文本对条件 JSON 不一致" 1 "$rc"
# 动态 set 另两种 JSON 形态：独立 limit 语句、elem 列表
nft_t21a2_text='table inet t21 {
	chain input {
		type filter hook input priority filter; policy accept;
		update @s { ip saddr limit rate 3/minute } accept
		update @t { ip saddr limit rate 3/minute } accept
	}
}'
nft_t21a2_json='{"nftables":[{"table":{"family":"inet","name":"t21"}},{"chain":{"family":"inet","table":"t21","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"set":{"op":"update","elem":{"payload":{"protocol":"ip","field":"saddr"}},"set":"@s"}},{"limit":{"rate":3,"per":"minute"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"set":{"op":"update","elem":[{"payload":{"protocol":"ip","field":"saddr"}},{"limit":{"rate":3,"per":"minute"}}],"set":"@t"}},{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21a2_text" "$nft_t21a2_json" \
  >/dev/null || rc=$?
check "第二十一轮中3 动态 set 独立/elem 列表形态一致" 0 "$rc"
# 未知 kind 与 xt 不得对裸 accept 假绿
nft_t21a3_text='table inet t21 {
	chain input {
		type filter hook input priority filter; policy accept;
		accept
		accept
	}
}'
nft_t21a3_json='{"nftables":[{"table":{"family":"inet","name":"t21"}},{"chain":{"family":"inet","table":"t21","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"frobnicate":{"x":1}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"xt":{"type":"match","name":"conntrack"}},{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21a3_text" "$nft_t21a3_json" \
  >/dev/null || rc=$?
check "第二十一轮中3 未知/xt statement 对裸 accept 不一致" 1 "$rc"

# --- 第二十一轮中6：foreign comment 属性与 meter 对象 ---
# foreign 表/链 comment 属性此前摘要 fail/指纹不一致，
# audit 恒 BAD、lock_intact 恒假、重应用只删 tsm 表修
# 不好楔死。摘要跳过 comment 属性与 JSON 对齐；tsm 链
# comment 仍由规则集审计判 BAD，不削弱。表内 meter
# 对象行入白名单（现代 nft 渲染形态真机未验，样本按
# 推测的 meter name { type/flags/size } 形态）。
nft_t21b_text='table inet other {
	comment "mine";
	meter m {
		type ipv4_addr
		flags dynamic
		size 65535
	}
	set s {
		comment "setmine";
		type ipv4_addr
		elements = { 10.0.0.1 }
	}
	chain input {
		type filter hook input priority filter; policy accept;
		comment "a\"b";
		ip saddr @s accept
	}
}'
nft_t21b_json='{"nftables":[{"table":{"family":"inet","name":"other","comment":"mine"}},{"meter":{"family":"inet","table":"other","name":"m"}},{"set":{"family":"inet","table":"other","name":"s","type":"ipv4_addr","comment":"setmine","elem":["10.0.0.1"]}},{"chain":{"family":"inet","table":"other","name":"input","hook":"input","prio":0,"policy":"accept","comment":"a\"b"}},{"rule":{"family":"inet","table":"other","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s"}},{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21b_text" "$nft_t21b_json" \
  >/dev/null || rc=$?
check "第二十一轮中6 foreign comment/meter 对象一致" 0 "$rc"
table21=$(printf '%s\n' "$nft_legit_text" |
  sed 's/policy drop;/policy drop;\n\t\tcomment "mine";/')
rc=0; printf '%s\n' "$table21" |
  tsm_audit_nft_rules_check >/dev/null || rc=$?
check "第二十一轮中6 tsm 链 comment 审计仍 BAD" 2 "$rc"
rc=0; _tsm_nft_json_crosscheck "$table21" "$nft_legit_json" \
  >/dev/null || rc=$?
check "第二十一轮中6 tsm 链 comment 摘要不楔死" 0 "$rc"

# --- 第二十一轮中5：标识符字符集补 / 与 \ ---
# nft(8) 标识符含 slash/backslash，此前引用正则只认
# [A-Za-z0-9_.-]：jump ns/chain、vmap @ns/map、@ns/set、
# queue map @ns/counter 文本截断恒红，DNAT jump ns/dnat
# 边目标只取 ns 判死链漏报公网 DNAT，命名 map elements
# 与 vmap @ns/m 同漏。CIDR/rate/log prefix 里的 / 不得
# 被误吞。
nft_t21c_text='table inet t21 {
	chain input {
		type filter hook input priority filter; policy accept;
		jump ns/chain
		tcp dport vmap @ns/map
		ip saddr @ns/set accept
		tcp dport 22 queue num tcp dport map @ns/counter
		tcp dport 23 queue num tcp dport map @ns/log log prefix "q"
		quota name ns/q drop
		limit name ns/l drop
		counter name ns/cnt accept
		flow add @ns/ft
		ct helper set ns/helper accept
		tcp dport @ns/ports accept
		ip saddr . tcp dport @ns/concatset accept
		ip saddr 10.0.0.0/8 limit rate 5/minute drop
		log prefix "a/b drop" accept
	}
	chain ns/chain {
		drop
	}
}'
nft_t21c_json='{"nftables":[{"table":{"family":"inet","name":"t21"}},{"chain":{"family":"inet","table":"t21","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"jump":{"target":"ns/chain"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@ns/map"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@ns/set"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@ns/counter"}}}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":23}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@ns/log"}}}},{"log":{"prefix":"q"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"quota":"ns/q"},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"limit":"ns/l"},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"counter":"ns/cnt"},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"flow":{"op":"add","flowtable":"@ns/ft"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"ct helper":{"name":"ns/helper"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":"@ns/ports"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"right":"@ns/concatset"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"10.0.0.0","len":8}}}},{"limit":{"rate":5,"per":"minute"}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"log":{"prefix":"a/b drop"}},{"accept":null}]}},{"chain":{"family":"inet","table":"t21","name":"ns/chain"}},{"rule":{"family":"inet","table":"t21","chain":"ns/chain","expr":[{"drop":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21c_text" "$nft_t21c_json" \
  >/dev/null || rc=$?
check "第二十一轮中5 slash 标识符两侧一致" 0 "$rc"
rc=0; _tsm_nft_json_crosscheck "$nft_t21c_text" \
  "$(printf '%s' "$nft_t21c_json" | sed 's|ns/chain|ns/other|g')" \
  >/dev/null || rc=$?
check "第二十一轮中5 篡改 slash 链名仍检出" 1 "$rc"
nft_t21c2_text='table inet t21 {
	chain input {
		type filter hook input priority filter; policy accept;
		jump ns\chain
		tcp dport vmap @ns\map
		ip saddr @ns\set accept
		queue num tcp dport map @ns\counter
	}
	chain ns\chain {
		drop
	}
}'
nft_t21c2_json='{"nftables":[{"table":{"family":"inet","name":"t21"}},{"chain":{"family":"inet","table":"t21","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"jump":{"target":"ns\\chain"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@ns\\map"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@ns\\set"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@ns\\counter"}}}}]}},{"chain":{"family":"inet","table":"t21","name":"ns\\chain"}},{"rule":{"family":"inet","table":"t21","chain":"ns\\chain","expr":[{"drop":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21c2_text" "$nft_t21c2_json" \
  >/dev/null || rc=$?
check "第二十一轮中5 backslash 标识符两侧一致" 0 "$rc"
# DNAT 边：slash/backslash jump 与命名 map elements 全报
nft_t21c3_text='table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8001 jump ns/dnat
		tcp dport 8002 vmap @ns/m
		tcp dport 8003 jump ns\dnat2
		tcp dport 8004 vmap @ns\m2
	}
	map ns/m {
		type inet_service : verdict
		elements = { 8002 : jump ns/dnat2 }
	}
	map ns\m2 {
		type inet_service : verdict
		elements = { 8004 : jump ns\dnat3 }
	}
	chain ns/dnat {
		dnat to 203.0.113.5:8080
	}
	chain ns/dnat2 {
		dnat to 203.0.113.6:8080
	}
	chain ns\dnat2 {
		dnat to 203.0.113.7:8080
	}
	chain ns\dnat3 {
		dnat to 203.0.113.8:8080
	}
}'
check "第二十一轮中5 DNAT slash/backslash 边全报" \
  "$(printf -- '-\t-\t203.0.113.5:8080\tpublic\n-\t-\t203.0.113.6:8080\tpublic\n-\t-\t203.0.113.7:8080\tpublic\n-\t-\t203.0.113.8:8080\tpublic')" \
  "$(printf '%s\n' "$nft_t21c3_text" | tsm_audit_nft_dnat_parse)"

# --- 第二十一轮中4：match left 种类补全 ---
# tcp option/sctp chunk/dccp option/rt/ipsec/ct 方向
# 表达式此前文本与 JSON 标记对不上恒红，ipsec 隧道
# saddr 被误捕获为普通 saddr。两侧同 token；ipsec
# JSON 键名真机未验（ipsec/xfrm 两形同降 match:*，
# 文本侧同降），不恒红也不冒充普通字段。
nft_t21d_text='table inet t21 {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp option maxseg size 1400 drop
		tcp option maxseg exists drop
		sctp chunk data tsn 123 drop
		dccp option 128 drop
		rt classid 1:10 drop
		rt ip mtu 1400 drop
		rt ipsec exists drop
		ipsec in ip saddr 10.0.0.0/8 accept
		ipsec out spnum 2 ip6 daddr 2001:db8::/32 accept
		ipsec in reqid 7 accept
		ct original ip saddr 10.0.0.1 accept
		ct reply ip6 daddr 2001:db8::1 accept
		ct original tcp dport 22 accept
		ct ip saddr 10.0.0.2 accept
	}
}'
nft_t21d_json='{"nftables":[{"table":{"family":"inet","name":"t21"}},{"chain":{"family":"inet","table":"t21","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"tcp option":{"name":"maxseg","field":"size"}},"right":1400}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"tcp option":{"name":"maxseg"}},"right":true}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"sctp chunk":{"name":"data","field":"tsn"}},"right":123}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"dccp option":{"type":128}},"right":true}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"rt":{"key":"classid"}},"right":"1:10"}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"rt":{"key":"mtu","family":"ip"}},"right":1400}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"rt":{"key":"ipsec"}},"right":true}},{"drop":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"xfrm":{"dir":"in","key":"saddr","family":"ip"}},"right":{"prefix":{"addr":"10.0.0.0","len":8}}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"ipsec":{"dir":"out","spnum":2,"key":"daddr","family":"ip6"}},"right":{"prefix":{"addr":"2001:db8::","len":32}}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"xfrm":{"dir":"in","key":"reqid"}},"right":7}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"ct":{"key":"saddr","family":"ip","dir":"original"}},"right":"10.0.0.1"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"ct":{"key":"daddr","family":"ip6","dir":"reply"}},"right":"2001:db8::1"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"ct":{"key":"dport","dir":"original"}},"right":22}},{"accept":null}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"match":{"op":"==","left":{"ct":{"key":"saddr","family":"ip"}},"right":"10.0.0.2"}},{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21d_text" "$nft_t21d_json" \
  >/dev/null || rc=$?
check "第二十一轮中4 match left 新种类两侧一致" 0 "$rc"
nft_t21d_summary=$(printf '%s\n' "$nft_t21d_text" | _tsm_nft_text_summary)
for want21 in 'match:tcp.option' 'match:sctp.chunk' \
    'match:dccp.option' 'match:rt.classid' 'match:rt.mtu' \
    'match:rt.ipsec' 'match:*' 'match:ct.original.saddr' \
    'match:ct.reply.daddr' 'match:ct.original.dport' \
    'match:ct.saddr'; do
  case $nft_t21d_summary in
    *"$want21"*) check "第二十一轮中4 指纹含 $want21" 1 1 ;;
    *) check "第二十一轮中4 指纹含 $want21" 1 0 ;;
  esac
done
case $nft_t21d_summary in
  *'|10.0.0.1|'*|*'|10.0.0.2|'*)
    check "第二十一轮中4 ct 方向 saddr 不冒充普通 saddr" 1 0 ;;
  *) check "第二十一轮中4 ct 方向 saddr 不冒充普通 saddr" 1 1 ;;
esac
# 新键种类在 vmap/concat 键与动态 set 键中同 token
nft_t21d2_text='table inet t21 {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp option maxseg size . tcp dport vmap @m
		rt classid vmap @m2
		ct original ip saddr vmap @m3
		update @s { ct original ip saddr limit rate 3/minute } accept
	}
}'
nft_t21d2_json='{"nftables":[{"table":{"family":"inet","name":"t21"}},{"chain":{"family":"inet","table":"t21","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"vmap":{"key":{"concat":[{"tcp option":{"name":"maxseg","field":"size"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"data":"@m"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"vmap":{"key":{"rt":{"key":"classid"}},"data":"@m2"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"vmap":{"key":{"ct":{"key":"saddr","family":"ip","dir":"original"}},"data":"@m3"}}]}},{"rule":{"family":"inet","table":"t21","chain":"input","expr":[{"set":{"op":"update","elem":{"ct":{"key":"saddr","family":"ip","dir":"original"}},"set":"@s","stmt":{"limit":{"rate":3,"per":"minute"}}}},{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t21d2_text" "$nft_t21d2_json" \
  >/dev/null || rc=$?
check "第二十一轮中4 新键 vmap/动态 set 键一致" 0 "$rc"


# --- 第二十二轮 7：引号名 @引用全位置指纹对齐 ---
# ip saddr @"my set"、vmap/map/queue/NAT map 引号名等
# 一批正则此前不认 @占位符、捕获值未还原，foreign 合法
# 规则交叉校验恒不一致、audit 恒 BAD、lock_intact 恒
# 假楔死。全位置认 @占位符并 unq 还原与 JSON @my set
# 对齐；篡改引用名仍检出。
nft_t22a_text='table inet t22 {
	set "my set" {
		type ipv4_addr
		elements = { 10.0.0.1 }
	}
	chain input {
		type filter hook input priority filter; policy accept;
		ip saddr @"my set" accept
		ip saddr != @"my set" drop
		tcp dport @"my ports" accept
		iifname @"my ifs" accept
		ct state @"my states" accept
		meta l4proto @"my protos" accept
		icmpv6 type @"my types" accept
		ip saddr . tcp dport @"my concat" accept
		tcp dport vmap @"my vmap"
		tcp dport map @"my map"
		tcp dport 22 queue num tcp dport map @"my qmap"
		tcp dport 8001 dnat to ip saddr map @"my natmap"
		tcp dport 8002 dnat to ip saddr . tcp dport map @"my natmap2"
		tcp dport 8003 redirect to tcp dport map @"my pmap"
		update @"my dyn" { ip saddr limit rate 3/minute } accept
		flow add @"my flow"
		meter "my meter" { meta mark limit rate 10/second } drop
	}
}'
nft_t22a_json='{"nftables":[{"table":{"family":"inet","name":"t22"}},{"set":{"family":"inet","table":"t22","name":"my set","type":"ipv4_addr","elem":["10.0.0.1"]}},{"chain":{"family":"inet","table":"t22","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@my set"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@my set"}},{"drop":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":"@my ports"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"@my ifs"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":"@my states"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"@my protos"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":"@my types"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"right":"@my concat"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@my vmap"}}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@my map"}}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"queue":{"num":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@my qmap"}}}}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8001}},{"dnat":{"addr":{"map":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":"@my natmap"}}}}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8002}},{"dnat":{"addr":{"map":{"key":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"data":"@my natmap2"}}}}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8003}},{"redirect":{"port":{"map":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@my pmap"}}}}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"set":{"op":"update","elem":{"payload":{"protocol":"ip","field":"saddr"}},"set":"@my dyn","stmt":{"limit":{"rate":3,"per":"minute"}}}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"flow":{"op":"add","flowtable":"@my flow"}}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"meter":{"name":"my meter","key":{"meta":{"key":"mark"}},"stmt":{"limit":{"rate":10,"per":"second"}}}},{"drop":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t22a_text" "$nft_t22a_json" \
  >/dev/null || rc=$?
check "第二十二轮7 引号名 @引用全位置文本 JSON 一致" 0 "$rc"
nft_t22a_summary=$(printf '%s\n' "$nft_t22a_text" |
  _tsm_nft_text_summary)
for want22 in '@my set' '!@my set' '@my ports' '@my ifs' \
    '@my states' '@my protos' 'icmpv6:@my types' \
    'concat(ip.saddr.tcp.dport)=@my concat' \
    'vmap(tcp.dport)@my vmap' 'map(tcp.dport)@my map' \
    'queue:map(tcp.dport)@my qmap:-' \
    'dnat:map(ip.saddr)@my natmap:-' \
    'dnat:map(ip.saddr.tcp.dport)@my natmap2:-' \
    'redirect:-:map(tcp.dport)@my pmap' \
    'setupdate:@my dyn:ip.saddr' 'flow:add:@my flow' \
    'meter:my meter'; do
  case $nft_t22a_summary in
    *"$want22"*) check "第二十二轮7 指纹含 $want22" 1 1 ;;
    *) check "第二十二轮7 指纹含 $want22" 1 0 ;;
  esac
done
nft_t22a_tampered=$(printf '%s' "$nft_t22a_json" |
  sed 's/@my vmap/@other vmap/')
rc=0; _tsm_nft_json_crosscheck "$nft_t22a_text" \
  "$nft_t22a_tampered" >/dev/null || rc=$?
check "第二十二轮7 篡改引号引用名仍检出" 1 "$rc"

# --- 第二十二轮 8：未知 statement 嵌套形态 fail-closed ---
# 动态 set/meter 内嵌未知 kind、meter stmt 列表形、
# implicit 字符串未知词此前两侧同忽略，与合法 limit
# 规则/裸 verdict 碰撞假绿。嵌套未知一律 stmt:<kind>
# 标记：同构造两侧一致，合法/裸文本对未知 JSON 必须
# 不一致。
nft_t22b_text='table inet t22 {
	chain input {
		type filter hook input priority filter; policy accept;
		update @s { ip saddr limit rate 3/minute frobnicate } accept
		meter m { meta mark limit rate 10/second frobnicate } drop
		update @s { ip saddr frobnicate } accept
		meter m { meta mark frobnicate } drop
		tcp dport 8001 jump { frobnicate drop }
		tcp dport 8002 jump { meta mark 1 frobnicate accept }
	}
}'
nft_t22b_json='{"nftables":[{"table":{"family":"inet","name":"t22"}},{"chain":{"family":"inet","table":"t22","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"set":{"op":"update","elem":{"payload":{"protocol":"ip","field":"saddr"}},"set":"@s","stmt":[{"limit":{"rate":3,"per":"minute"}},{"frobnicate":{"x":1}}]}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"meter":{"name":"m","key":{"meta":{"key":"mark"}},"stmt":[{"limit":{"rate":10,"per":"second"}},{"frobnicate":{"x":1}}]}},{"drop":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"set":{"op":"update","elem":{"elem":{"val":{"payload":{"protocol":"ip","field":"saddr"}},"frobnicate":{"x":1}}},"set":"@s"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"meter":{"name":"m","key":{"meta":{"key":"mark"}},"stmt":{"frobnicate":{"x":1}}}},{"drop":null}]}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":"tcp dport 8001 jump { frobnicate drop }"}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":"tcp dport 8002 jump { meta mark 1 frobnicate accept }"}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t22b_text" "$nft_t22b_json" \
  >/dev/null || rc=$?
check "第二十二轮8 嵌套未知两侧同标记一致" 0 "$rc"
nft_t22b_summary=$(printf '%s\n' "$nft_t22b_text" |
  _tsm_nft_text_summary)
case $nft_t22b_summary in
  *'stmt:frobnicate'*)
    check "第二十二轮8 指纹含 stmt:frobnicate" 1 1 ;;
  *) check "第二十二轮8 指纹含 stmt:frobnicate" 1 0 ;;
esac
nft_t22b_bare='table inet t22 {
	chain input {
		type filter hook input priority filter; policy accept;
		update @s { ip saddr limit rate 3/minute } accept
		meter m { meta mark limit rate 10/second } drop
		update @s { ip saddr limit rate 3/minute } accept
		meter m { meta mark limit rate 10/second } drop
		tcp dport 8001 jump { drop }
		tcp dport 8002 jump { meta mark 1 accept }
	}
}'
rc=0; _tsm_nft_json_crosscheck "$nft_t22b_bare" "$nft_t22b_json" \
  >/dev/null || rc=$?
check "第二十二轮8 合法/裸文本对嵌套未知 JSON 不一致" 1 "$rc"
# implicit 合法内层不误标未知词
nft_t22b_legit='table inet t22 {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 8001 jump { tcp flags syn accept; ether type ip drop; limit rate over 10/second drop; iifname eth0 accept }
	}
}'
nft_t22b_legit_json='{"nftables":[{"table":{"family":"inet","name":"t22"}},{"chain":{"family":"inet","table":"t22","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":"tcp dport 8001 jump { tcp flags syn accept; ether type ip drop; limit rate over 10/second drop; iifname eth0 accept }"}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t22b_legit" \
  "$nft_t22b_legit_json" >/dev/null || rc=$?
check "第二十二轮8 implicit 合法内层一致" 0 "$rc"
nft_t22b_legit_summary=$(printf '%s\n' "$nft_t22b_legit" |
  _tsm_nft_text_summary)
case $nft_t22b_legit_summary in
  *'stmt:'*) check "第二十二轮8 implicit 合法内层无未知标记" 1 0 ;;
  *) check "第二十二轮8 implicit 合法内层无未知标记" 1 1 ;;
esac

# --- 第二十二轮低危：tunnel 引号名游离误判 ---
# tunnel 对象声明 tunnel "my tunnel" { 前置词表此前漏
# tunnel 游离误判；只认行首声明全形，规则行同形尾巴
# 仍 suspect。
rc=0; _tsm_stray_quoted_suspect nft '	tunnel "my tunnel" {' || rc=$?
check "第二十二轮低危 tunnel 引号名声明不误判" 1 "$rc"
rc=0; _tsm_stray_quoted_suspect nft 'tunnel "x" accept' || rc=$?
check "第二十二轮低危 tunnel 规则行同形仍 suspect" 0 "$rc"
rc=0; _tsm_stray_quoted_suspect nft 'foo tunnel "x" {' || rc=$?
check "第二十二轮低危 非行首 tunnel 仍 suspect" 0 "$rc"
nft_t22c_text='table inet t22 {
	tunnel "my tunnel" {
		id 1
	}
	chain input {
		type filter hook input priority filter; policy accept;
		accept
	}
}'
nft_t22c_json='{"nftables":[{"table":{"family":"inet","name":"t22"}},{"tunnel":{"family":"inet","table":"t22","name":"my tunnel"}},{"chain":{"family":"inet","table":"t22","name":"input","hook":"input","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"t22","chain":"input","expr":[{"accept":null}]}}]}'
rc=0; _tsm_nft_json_crosscheck "$nft_t22c_text" "$nft_t22c_json" \
  >/dev/null || rc=$?
check "第二十二轮低危 tunnel 对象文本 JSON 一致" 0 "$rc"

# --- 第二十二轮 9：引号 LOCK/FWD 跳转恢复/清理出口 ---
# 按位置删除此前只接锁网三跳与撤 hold，恢复/残留清理
# 计划没有：unlock 报成功后引号跳转留存，再锁被残留门
# 拒绝、重复 unlock 清不掉。两计划接按位置删除，真执
# 行只删引号/精确无条件跳转，不碰他人条件引用与引号
# comment 规则。
cleanup22=$(tsm_fw_residual_cleanup_plan iptables)
saved_snapshot22=$TSM_FW_SNAPSHOT
export TSM_FW_SNAPSHOT=$TSM_STATE/no-snapshot22
unlock22=$(tsm_fw_unlock_plan iptables)
export TSM_FW_SNAPSHOT=$saved_snapshot22
for plan_name22 in cleanup22 unlock22; do
  for jump22 in 'line=="-A INPUT -j TSM-LOCK"' \
      'line=="-A DOCKER-USER -j TSM-FWD"'; do
    rc=0; printf '%s\n' "${!plan_name22}" |
      grep -Fq "$jump22" || rc=$?
    check "第二十二轮9 $plan_name22 含引号跳转清理 $jump22" 0 "$rc"
  done
done
rc=0; printf '%s\n' "$unlock22" |
  grep -Fq 'line=="-A FORWARD -j DOCKER-USER"' || rc=$?
check "第二十二轮9 unlock22 含引号 DU 跳转清理" 0 "$rc"
mkdir -p "$TSM_STATE/bin22" "$TSM_STATE/ipt22/iptables" \
  "$TSM_STATE/ipt22/ip6tables"
cat >"$TSM_STATE/bin22/iptables" <<'EOF'
#!/usr/bin/env bash
[[ ${1:-} == -w ]] && shift 2
dir=$TSM_STATE/ipt22/$(basename "$0")
case $1 in
  -S)
    if [[ -z ${2:-} ]]; then
      for f in "$dir"/*.rules; do
        [[ -e $f ]] || continue
        c=$(basename "$f" .rules)
        case $c in
          INPUT|FORWARD|OUTPUT) printf -- '-P %s DROP\n' "$c" ;;
          *) printf -- '-N %s\n' "$c" ;;
        esac
        cat "$f"
      done
    elif [[ -f $dir/$2.rules ]]; then
      case $2 in
        INPUT|FORWARD|OUTPUT) printf -- '-P %s DROP\n' "$2" ;;
        *) printf -- '-N %s\n' "$2" ;;
      esac
      cat "$dir/$2.rules"
    else
      echo "iptables: No chain/target/match by that name." >&2
      exit 1
    fi ;;
  -C) grep -qxF -- "-A $2 -j $4" "$dir/$2.rules" 2>/dev/null ;;
  -D)
    if [[ $3 =~ ^[0-9]+$ ]]; then
      awk -v p="$3" 'NR!=p' "$dir/$2.rules" >"$dir/tmp"
    else
      awk -v t="-A $2 -j $4" \
        '!done && $0==t {done=1; next} {print}' \
        "$dir/$2.rules" >"$dir/tmp"
    fi
    mv "$dir/tmp" "$dir/$2.rules" ;;
  -F) [[ -f $dir/$2.rules ]] && : >"$dir/$2.rules" || exit 1 ;;
  -X)
    if grep -hq -- "-j $2" "$dir"/*.rules 2>/dev/null; then
      exit 1
    fi
    rm -f "$dir/$2.rules" ;;
  -N)
    # 真 iptables -N：链不存在创建、已存在失败
    [[ -f $dir/$2.rules ]] && exit 1
    : >"$dir/$2.rules" ;;
  -P) : ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$TSM_STATE/bin22/iptables"
ln -sf iptables "$TSM_STATE/bin22/ip6tables"
_seed22() {
  printf '%s\n' \
    '-A INPUT -m comment --comment "x" -j TSM-LOCK' \
    '-A INPUT -j TSM-LOCK' \
    '-A INPUT -p tcp --dport 443 -j TSM-LOCK' \
    '-A INPUT -p tcp --dport 22 -m comment --comment "ssh" -j ACCEPT' \
    >"$TSM_STATE/ipt22/iptables/INPUT.rules"
  printf '%s\n' \
    '-A FORWARD -m comment --comment "y" -j DOCKER-USER' \
    '-A FORWARD -j DOCKER-USER' \
    '-A FORWARD -p tcp --dport 80 -m comment --comment "web" -j ACCEPT' \
    >"$TSM_STATE/ipt22/iptables/FORWARD.rules"
  printf '%s\n' \
    '-A DOCKER-USER -m comment --comment "z" -j TSM-FWD' \
    '-A DOCKER-USER -j TSM-FWD' \
    '-A DOCKER-USER -p tcp --dport 8080 -j ACCEPT' \
    >"$TSM_STATE/ipt22/iptables/DOCKER-USER.rules"
  printf '%s\n' '-A TSM-LOCK -i tailscale0 -j ACCEPT' \
    '-A TSM-LOCK -j DROP' \
    >"$TSM_STATE/ipt22/iptables/TSM-LOCK.rules"
  printf '%s\n' '-A TSM-FWD -i tailscale0 -j ACCEPT' \
    '-A TSM-FWD -j DROP' \
    >"$TSM_STATE/ipt22/iptables/TSM-FWD.rules"
  rm -f "$TSM_STATE/ipt22/iptables/TSM-HOLD.rules" \
    "$TSM_STATE/ipt22/iptables/TSM-HOLD-FWD.rules"
}
_run_plan22() {
  local _l
  while IFS= read -r _l; do
    eval "$_l" || return 1
  done
}
_seed22
rc=0; (set +o pipefail; PATH="$TSM_STATE/bin22:$saved_path" \
  _run_plan22 <<<"$cleanup22") >/dev/null 2>&1 || rc=$?
check "第二十二轮9 残留清理真执行 rc" 0 "$rc"
check "第二十二轮9 清理后 INPUT 只剩条件引用与他人规则" \
  "$(printf '%s\n' \
    '-A INPUT -p tcp --dport 443 -j TSM-LOCK' \
    '-A INPUT -p tcp --dport 22 -m comment --comment "ssh" -j ACCEPT')" \
  "$(cat "$TSM_STATE/ipt22/iptables/INPUT.rules")"
check "第二十二轮9 清理后 DOCKER-USER 只剩他人规则" \
  '-A DOCKER-USER -p tcp --dport 8080 -j ACCEPT' \
  "$(cat "$TSM_STATE/ipt22/iptables/DOCKER-USER.rules")"
check "第二十二轮9 条件引用保留空 TSM-LOCK 链" "" \
  "$(cat "$TSM_STATE/ipt22/iptables/TSM-LOCK.rules")"
rc=0; [[ ! -e $TSM_STATE/ipt22/iptables/TSM-FWD.rules ]] || rc=1
check "第二十二轮9 无引用 TSM-FWD 链删除" 0 "$rc"
_seed22
rc=0; (set +o pipefail; PATH="$TSM_STATE/bin22:$saved_path" \
  _run_plan22 <<<"$unlock22") >/dev/null 2>&1 || rc=$?
check "第二十二轮9 恢复真执行 rc" 0 "$rc"
check "第二十二轮9 恢复后 INPUT 只剩条件引用与他人规则" \
  "$(printf '%s\n' \
    '-A INPUT -p tcp --dport 443 -j TSM-LOCK' \
    '-A INPUT -p tcp --dport 22 -m comment --comment "ssh" -j ACCEPT')" \
  "$(cat "$TSM_STATE/ipt22/iptables/INPUT.rules")"
check "第二十二轮9 恢复后 FORWARD 只剩他人规则" \
  '-A FORWARD -p tcp --dport 80 -m comment --comment "web" -j ACCEPT' \
  "$(cat "$TSM_STATE/ipt22/iptables/FORWARD.rules")"
check "第二十二轮9 恢复后 DOCKER-USER 只剩他人规则" \
  '-A DOCKER-USER -p tcp --dport 8080 -j ACCEPT' \
  "$(cat "$TSM_STATE/ipt22/iptables/DOCKER-USER.rules")"
# DOCKER-USER 为锁网时创建（existed=0）且链内只剩本项
# 目残留：引号 FORWARD 跳转在删链分支内按位置删，空链
# 与跳转一并撤销，不留无出口残留。
_seed22
printf '%s\n' \
  '-A DOCKER-USER -m comment --comment "z" -j TSM-FWD' \
  '-A DOCKER-USER -j TSM-FWD' \
  >"$TSM_STATE/ipt22/iptables/DOCKER-USER.rules"
printf '%s\n' '# input_policy_v4=ACCEPT' \
  '# docker_user_existed_v4=0' \
  '# docker_user_jump_existed_v4=0' \
  '# input_policy_v6=absent' >"$TSM_STATE/snap22"
saved_snapshot22=$TSM_FW_SNAPSHOT
export TSM_FW_SNAPSHOT=$TSM_STATE/snap22
unlock22_du=$(tsm_fw_unlock_plan iptables)
export TSM_FW_SNAPSHOT=$saved_snapshot22
rc=0; (set +o pipefail; PATH="$TSM_STATE/bin22:$saved_path" \
  _run_plan22 <<<"$unlock22_du") >/dev/null 2>&1 || rc=$?
check "第二十二轮9 existed=0 恢复真执行 rc" 0 "$rc"
check "第二十二轮9 existed=0 FORWARD 只剩他人规则" \
  '-A FORWARD -p tcp --dport 80 -m comment --comment "web" -j ACCEPT' \
  "$(cat "$TSM_STATE/ipt22/iptables/FORWARD.rules")"
rc=0; [[ ! -e $TSM_STATE/ipt22/iptables/DOCKER-USER.rules ]] || rc=1
check "第二十二轮9 existed=0 DOCKER-USER 链删除" 0 "$rc"

rm -f "$TSM_STATE/bin/iptables" "$TSM_STATE/bin/iptables-save" "$TSM_STATE/bin/nft"

exit $fail
