#!/usr/bin/env bash
# 第四十五轮回归：第44轮再审计5条中危残余
# （面板配置端口可信口径、ingress改写不对称、
# whitelist回读、ssh.socket rc=2、cloudflared
# HOME）+ 顺带低危 + 第43轮追加项1/2/4/7/9与
# 低危顺手。全部 stub fixture，不碰真机。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE
export TSM_CONF=$TSM_STATE/tvm.conf
export TSM_TAILSCALE0_ADDRS='100.101.102.103'
export TSM_GUARD_STATE=$TSM_STATE/guard.state
export TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot
export TSM_LOG=$TSM_STATE/manager.log
export TSM_LOCK=$TSM_STATE/manager.lock
export TSM_SETUP_POLL_TRIES=5 TSM_SETUP_POLL_INTERVAL=0
mkdir -p "$TSM_STATE/bin" "$TSM_STATE/cf" "$TSM_STATE/ssh" \
  "$TSM_STATE/cloudflared" "$TSM_STATE/panel" \
  "$TSM_STATE/panel-install" "$TSM_STATE/tmpdir"
export TSM_TAILSCALE_CMD=$TSM_STATE/bin/tailscale
export TSM_CLOUDFLARED_CMD=$TSM_STATE/bin/cloudflared
export TSM_SYSTEMCTL_CMD=$TSM_STATE/bin/systemctl
export TSM_APT_GET_CMD=$TSM_STATE/bin/apt-get
export TSM_DNF_CMD=$TSM_STATE/bin/dnf
export TSM_CURL_CMD=$TSM_STATE/bin/curl
export TSM_SSHD_CMD=$TSM_STATE/bin/sshd
export TSM_SETUP_OS_RELEASE=$TSM_STATE/os-release
export TSM_SETUP_SSHD_DROPIN=$TSM_STATE/ssh/sshd-dropin.conf
export TSM_SETUP_SSH_SOCKET_DROPIN=$TSM_STATE/ssh/socket-dropin.conf
export TSM_CLOUDFLARED_CONF=$TSM_STATE/cloudflared/config.yml
export TSM_SETUP_CF_CERT=$TSM_STATE/cf/cert.pem
export TSM_SETUP_CF_CRED_DIR=$TSM_STATE/cf
export TSM_SETUP_PANEL_PATHS=$TSM_STATE/no-panel-here
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/app.yaml
printf 'ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n' \
  >"$TSM_SETUP_OS_RELEASE"
printf 'stub-cert\n' >"$TSM_SETUP_CF_CERT"
: >"$TSM_STATE/calls.log"

cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
echo "tailscale $*" >>"$TSM_STATE/calls.log"
case "$1" in
  version) echo '1.86.0' ;;
  status)
    if [[ -e $TSM_STATE/ts-int-wait-status &&
          -e $TSM_STATE/ts-up-started ]]; then
      : >"$TSM_STATE/ts-status-started"
      sleep 2
    fi
    if [[ -e $TSM_STATE/ts-offline ]]; then
      printf '{"BackendState":"NeedsLogin","Self":{"Online":false,"DNSName":"","TailscaleIPs":[],"KeyExpiry":"0001-01-01T00:00:00Z"}}\n'
    else
      printf '{"BackendState":"Running","MagicDNSSuffix":"tail1234.ts.net","Self":{"Online":true,"DNSName":"vps.tail1234.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[],"KeyExpiry":"0001-01-01T00:00:00Z"}}\n'
    fi ;;
  debug)
    printf '{"Hostname":"vps","RouteAll":false,"CorpDNS":true,"ShieldsUp":false,"RunSSH":false}\n' ;;
  up)
    echo 'https://login.tailscale.com/a/stubauthlink'
    : >"$TSM_STATE/ts-up-started"
    sleep 5 ;;
  ip) echo '100.101.102.103' ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/cloudflared" <<'EOF'
#!/usr/bin/env bash
echo "cloudflared $* HOME=$HOME" >>"$TSM_STATE/calls.log"
printf '%s' "$HOME" >"$TSM_STATE/cf-home.txt"
case "$*" in
  --version) echo 'cloudflared version 2025.1.0 (stub)' ;;
  *'ingress validate'*) echo OK ;;
  'tunnel route dns '*) echo 'Added CNAME stub' ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >>"$TSM_STATE/calls.log"
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo ok ;;
esac
EOF
cat >"$TSM_STATE/bin/apt-get" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$TSM_STATE/bin/dnf" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$TSM_STATE/bin/curl" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
cat >"$TSM_STATE/bin/sshd" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  -T) cat "$TSM_STATE/sshd-T.txt" ;;
  -t) exit 0 ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_SS:-Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process}"
EOF
# 回执用例只要求最终审计失败后列出未完成项，不能读取宿主规则集。
# 测试机真实 iptables/nft 查询可能等待锁或遍历大量规则，使外层
# 20 秒上限先触发；显式采集失败仍走真实 audit 的 fail-closed 路径。
for command in iptables ip6tables iptables-save ip6tables-save nft; do
  cat >"$TSM_STATE/bin/$command" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
done
chmod +x "$TSM_STATE/bin/"*
# 第四十七轮 env -i 白名单不传 TSM_STATE，stub 内写死状态路径
sed -i "s|\$TSM_STATE|$TSM_STATE|g" "$TSM_STATE/bin/"*
export PATH="$TSM_STATE/bin:$PATH"

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
has() { case $2 in *"$3"*) check "$1" 1 1 ;; *) check "$1" 1 0 ;; esac; }
hasnt() { case $2 in *"$3"*) check "$1" 1 0 ;; *) check "$1" 1 1 ;; esac; }
run() { local input=$1; shift
  printf '%s' "$input" | timeout 20 bash scripts/tvm-manager.sh "$@" 2>&1; }

reset_base() {
  printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
  TSM_SSH_PORT=22 TSM_TAILNET_PORTS="" TSM_VW_PORTS=""
  printf 'port 22\nlistenaddress 100.101.102.103:22\n' \
    >"$TSM_STATE/sshd-T.txt"
  export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:9999 0.0.0.0:* users:(("1panel",pid=2,fd=3))
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
  export TSM_SETUP_PANEL_PATHS=$TSM_STATE/no-panel-here
  rm -f "$TSM_STATE/panel/app.yaml" "$TSM_GUARD_STATE" \
    "$TSM_STATE/ts-offline" "$TSM_STATE/ts-up-started"
  unset TSM_SSH_SOCKET_DIRS TSM_TEST_UNIT_STATES
  rm -rf "$TSM_STATE/systemd-ssh"
  cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - service: http_status:404
EOF
}
reset_base

# shellcheck disable=SC1091
source scripts/tvm-common.sh
for _m in status audit firewall guard vhm-link tunnel webdav update setup; do
  tsm_load_lib "$_m"
done
blocked_rc() { tsm_cf_ingress_blocked "$1" "$2" >/dev/null 2>&1; echo $?; }
panel_stopped() {
  export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
  export TSM_SETUP_PANEL_PATHS=$TSM_STATE/panel-install
}

# --- M1′ 面板配置端口可信口径 ---
panel_stopped
cat >"$TSM_STATE/panel/app.yaml" <<'EOF'
database:
  port: 3306
server:
  support: 3000
  transport: 3001
  export_port: 3002
  tls:
    port: 8443
  port: '18080'
other:
  server_port: 4000
EOF
check "M1′ 只认server段直属port单引号" 18080 \
  "$(tsm_setup_panel_config_ports)"
check "M1′ support杂端口不拦截" 1 "$(blocked_rc app.example.com 3000)"
check "M1′ 数据库端口不拦截" 1 "$(blocked_rc app.example.com 3306)"
check "M1′ server端口拦截" 0 "$(blocked_rc app.example.com 18080)"
check "M1′ 可信known后常见端口不误拦" 1 \
  "$(blocked_rc app.example.com 10086)"
cat >"$TSM_STATE/panel/app.yaml" <<'EOF'
server:
  "port": "18081"
  'server_port': '18082'
EOF
check "M1′ 双引号键值与server_port" "18081 18082" \
  "$(tsm_setup_panel_config_ports)"
printf "server: {port: '18083', support: 3000}\n" \
  >"$TSM_STATE/panel/app.yaml"
check "M1′ flow server段" 18083 "$(tsm_setup_panel_config_ports)"
printf 'port: 12345\nsupport: 3000\n' >"$TSM_STATE/panel/app.yaml"
check "M1′ 顶层port不可信" "" "$(tsm_setup_panel_config_ports)"
# 杂端口不关常见端口 fail-closed、不进白名单默认集
cat >"$TSM_STATE/panel/app.yaml" <<'EOF'
server:
  support: 3000
database:
  port: 3306
EOF
check "M1′ 杂端口known为空" "" "$(tsm_setup_panel_known_ports)"
check "M1′ 杂端口不关常见fail-closed" 0 \
  "$(blocked_rc app.example.com 10086)"
tout=$(run $'\nyes\n' setup whitelist); rc=$?
check "M1′ 白名单默认rc0" 0 "$rc"
has "M1′ 白名单默认不含杂端口" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS=22"
hasnt "M1′ 白名单默认无3000" "$(cat "$TSM_CONF")" "3000"
has "M1′ 面板端口未核实明说" "$tout" "未核实"
printf "server:\n  port: '18080'\n  support: 3000\n" \
  >"$TSM_STATE/panel/app.yaml"
tout=$(run $'\nyes\n' setup whitelist); rc=$?
check "M1′ 白名单可信默认rc0" 0 "$rc"
has "M1′ 白名单默认含可信面板端口" "$(cat "$TSM_CONF")" "18080"
hasnt "M1′ 白名单可信默认无杂端口" "$(cat "$TSM_CONF")" "3000"
reset_base

# --- M2′ ingress 改写不对称 ---
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - Hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
tout=$(run $'yes\n' tunnel ingress-remove blog.example.com); rc=$?
check "M2′ remove同查unparsable拒绝" 1 "$((rc != 0))"
has "M2′ remove 白名单明说" "$tout" "白名单"
has "M2′ remove拒绝配置不变" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "blog.example.com"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    path: /api
    service: http://localhost:3000
  - service: http_status:404
EOF
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
# 白名单口径：path 无损保留，add 可行
check "M2′ path字段无损改写" 0 "$rc"
has "M2′ path保留" "$(cat "$TSM_CLOUDFLARED_CONF")" "path: /api"
has "M2′ path add已加shop" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "shop.example.com"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    service: https://localhost:3000
    originRequest:
      noTLSVerify: true
  - service: http_status:404
EOF
tout=$(run $'yes\n' tunnel ingress-remove blog.example.com); rc=$?
# 白名单口径：originRequest 条目 remove 可行，
# 随条目一并删除、catch-all 保留
check "M2′ originRequest无损改写remove" 0 "$rc"
hasnt "M2′ originRequest随条目删除" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" "noTLSVerify"
has "M2′ originRequest remove后catch-all保留" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" "http_status:404"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: unix:/run/1panel.sock
EOF
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M2′ orphan面板unix拒绝add" 1 "$((rc != 0))"
has "M2′ orphan面板unix白名单明说" "$tout" "白名单"
has "M2′ orphan面板unix未静默删除" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "1panel.sock"
tout=$(run $'yes\n' tunnel ingress-remove blog.example.com); rc=$?
check "M2′ orphan面板unix拒绝remove他项" 1 "$((rc != 0))"
has "M2′ orphan面板unix remove后仍在" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" "1panel.sock"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - service: http://localhost:3000
EOF
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M2′ orphan catch-all拒绝改写" 1 "$((rc != 0))"
has "M2′ orphan catch-all明说" "$tout" "catch-all"
has "M2′ orphan catch-all未静默删除" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" "localhost:3000"
reset_base

# --- M3′ whitelist 回读与已锁不一致 ---
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=22 9999\n' \
  >"$TSM_GUARD_STATE"
printf 'TSM_SSH_PORT=22\nTSM_TAILNET_PORTS=22 8081\n' >"$TSM_CONF"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "M3′ 已锁conf与effective不一致重做" 1 "$((rc != 0))"
printf 'TSM_SSH_PORT=22\nTSM_TAILNET_PORTS=22 9999\n' >"$TSM_CONF"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "M3′ 已锁conf与effective一致通过" 0 "$rc"
printf 'status=pending\nbackend=iptables\ntailnet_ports=22 9999\n' \
  >"$TSM_GUARD_STATE"
printf 'TSM_SSH_PORT=22\nTSM_TAILNET_PORTS=22 8081\n' >"$TSM_CONF"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "M3′ pending不一致重做" 1 "$((rc != 0))"
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=22 9999\n' \
  >"$TSM_GUARD_STATE"
tout=$(run $'22 8081\nyes\n' setup whitelist); rc=$?
check "M3′ 已锁改白名单不假完成rc非零" 1 "$((rc != 0))"
has "M3′ 明说须unlock到lock" "$tout" "unlock"
has "M3′ 明说未生效" "$tout" "未生效"
tout=$(run $'22 9999\nyes\n' setup whitelist); rc=$?
check "M3′ 已锁同集rc0" 0 "$rc"
reset_base

# --- M4′ ssh.socket rc=2 未核实 ---
mkdir -p "$TSM_STATE/systemd-ssh"
printf '[Socket]\nListenStream=/run/ssh.sock\nService=ssh.service\n' \
  >"$TSM_STATE/systemd-ssh/ssh.socket"
export TSM_SSH_SOCKET_DIRS=$TSM_STATE/systemd-ssh
export TSM_TEST_UNIT_STATES='ssh.socket=active'
bout=$(tsm_cf_ingress_blocked app.example.com 3000 2>&1); rc=$?
check "M4′ socket未核实ingress fail-closed" 0 "$rc"
has "M4′ ingress明说未核实" "$bout" "未核实"
tsm_setup_whitelist_covers_actual "22 9999" >/dev/null 2>&1; rc=$?
check "M4′ covers_actual未核实不通过" 1 "$((rc != 0))"
lout=$(tsm_setup_lock_whitelist_check "22 9999" 2>&1); rc=$?
check "M4′ lock前置未核实拒绝" 1 "$((rc != 0))"
has "M4′ lock明说ssh.socket" "$lout" "ssh.socket"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(run $'\nyes\n' setup whitelist); rc=$?
check "M4′ whitelist未核实拒绝写入" 1 "$((rc != 0))"
has "M4′ whitelist明说未核实" "$tout" "未核实"
hasnt "M4′ whitelist拒绝未写配置" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS"
reset_base

# --- L4′ cloudflared HOME 统一 ---
rm -f "$TSM_STATE/cf-home.txt"
( unset TSM_CLOUDFLARED_CMD; TSM_TEST_MODE=0 HOME=/tmp/evil-home \
    tsm_cmd cloudflared --version >/dev/null 2>&1 )
check "L4′ 生产cloudflared HOME=/root" /root \
  "$(cat "$TSM_STATE/cf-home.txt" 2>/dev/null)"
rm -f "$TSM_STATE/cf-home.txt"
( HOME=/tmp/test-home tsm_cmd cloudflared --version >/dev/null 2>&1 )
check "L4′ 测试模式保留HOME覆盖" /tmp/test-home \
  "$(cat "$TSM_STATE/cf-home.txt" 2>/dev/null)"

# --- 低危：域名数字后缀 ---
for h in panel1.example.com admin2.example.com my-panel1.example.com \
    console2.example.com ssh2.example.com manage3.example.com; do
  check "低危 域名数字后缀拦截 $h" 0 "$(blocked_rc "$h" 3000)"
done
check "低危 administrator不误拦" 1 \
  "$(blocked_rc administrator.example.com 3000)"
check "低危 panelist1不误拦" 1 "$(blocked_rc panelist1.example.com 3000)"

# --- 低危：app/cloudflared 回读加深 ---
printf 'stub-cred\n' >"$TSM_STATE/cf/cred.json"
cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: $TSM_STATE/cf/cred.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
tsm_setup_step_verified cloudflared 'done' >/dev/null 2>&1; rc=$?
check "低危 cloudflared凭据存在回读通过" 0 "$rc"
rm -f "$TSM_STATE/cf/cred.json"
tsm_setup_step_verified cloudflared 'done' >/dev/null 2>&1; rc=$?
check "低危 cloudflared凭据缺失回读不通过" 1 "$((rc != 0))"
tsm_setup_step_verified app 'done' >/dev/null 2>&1; rc=$?
check "低危 app正常路由回读通过" 0 "$rc"
cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: $TSM_STATE/cf/cred.json
ingress:
  - hostname: my-panel.example.com
    service: http://localhost:9999
  - service: http_status:404
EOF
tsm_setup_step_verified app 'done' >/dev/null 2>&1; rc=$?
check "低危 app危险路由回读不通过" 1 "$((rc != 0))"
reset_base

# --- 低危：已确认不需要 vs 未完成；空格输入 ---
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - service: http_status:404
EOF
tsm_setup_state_set app not-needed; rc=$?
check "低危 not-needed可落盘" 0 "$rc"
tsm_setup_step_verified app not-needed >/dev/null 2>&1; rc=$?
check "低危 app无路由not-needed核实" 0 "$rc"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
tsm_setup_step_verified app not-needed >/dev/null 2>&1; rc=$?
check "低危 app有路由not-needed不核实" 1 "$((rc != 0))"
reset_base
printf 'stub-cred\n' >"$TSM_STATE/cf/cred.json"
cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: $TSM_STATE/cf/cred.json
ingress:
  - service: http_status:404
EOF
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=22 9999\n' \
  >"$TSM_GUARD_STATE"
printf 'TSM_SSH_PORT=22\nTSM_TAILNET_PORTS=22 9999\n' >"$TSM_CONF"
printf 'tailscale=done\nlogin=done\nsshd=done\npanel=done\nwhitelist=done\nlock=done\ncloudflared=done\napp=not-needed\naudit=done\n' \
  >"$TSM_STATE/setup.state"
tout=$(run $'s\n' setup all); rc=$?
check "低危 回执审计失败退出码" 1 "$rc"
if [[ $tout != *'未完成项：audit'* || $tout != *'已确认不需要'* ]]; then
  printf '回执诊断（rc=%s）：%s\n' "$rc" "$tout"
fi
has "低危 回执未完成只列audit" "$tout" "未完成项：audit"
hasnt "低危 not-needed不列未完成" "$tout" "未完成项：app"
has "低危 明说已确认不需要" "$tout" "已确认不需要"
printf 'tailscale=done\nlogin=done\nsshd=done\npanel=done\nwhitelist=done\nlock=done\ncloudflared=done\n' \
  >"$TSM_STATE/setup.state"
tout=$(run $'n\ns\n' setup all); rc=$?
check "低危 可选步确认后审计失败退出码" 1 "$rc"
has "低危 步提示n落盘not-needed" "$(cat "$TSM_STATE/setup.state")" \
  "app=not-needed"
hasnt "低危 n不列未完成app" "$tout" "未完成项：app"
printf 'tailscale=done\nlogin=done\nsshd=done\npanel=done\nwhitelist=done\nlock=done\ncloudflared=done\n' \
  >"$TSM_STATE/setup.state"
tout=$(run $' \ns\ns\n' setup all); rc=$?
check "低危 重选后审计失败退出码" 1 "$rc"
has "低危 空格不等同回车重选" "$tout" "重新选择"
hasnt "低危 空格未执行app步" "$tout" "公开应用域名"
reset_base

# --- 追加1：白名单读路径校验 ---
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=22 abc\n' \
  >"$TSM_GUARD_STATE"
eout=$(tsm_tailnet_ports_effective 2>/dev/null); rc=$?
check "追加1 伪造集effective拒绝" 1 "$((rc != 0))"
check "追加1 伪造集effective无输出" "" "$eout"
plan=$(tsm_fw_plan iptables 2>/dev/null); rc=$?
check "追加1 伪造集计划生成拒绝" 1 "$((rc != 0))"
hasnt "追加1 伪造token不进计划" "$plan" "abc"
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=22;touch${IFS}/tmp/pwned\n' \
  >"$TSM_GUARD_STATE"
plan=$(tsm_fw_plan iptables 2>/dev/null); rc=$?
check "追加1 注入集计划拒绝" 1 "$((rc != 0))"
hasnt "追加1 注入token不进计划" "$plan" "touch"
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=9999 abc\n' \
  >"$TSM_GUARD_STATE"
sout=$(_tsm_tailnet_set_check TSM-LOCK 0 "9999" 2>&1); rc=$?
check "追加1 审计伪造集BAD" 1 "$((rc != 0))"
has "追加1 审计伪造集明说" "$sout" "BAD"
reset_base
TSM_TAILNET_PORTS="9999"
eout=$(tsm_tailnet_ports_effective 2>/dev/null); rc=$?
check "追加1 配置集缺SSH effective拒绝" 1 "$((rc != 0))"
reset_base

# --- 追加2：tailnet_ports 纳入证据完整性 ---
gen64=$(printf 'a%.0s' {1..64})
printf 'state_format=2\nbackend=iptables\nstatus=confirmed\ngeneration=gen1\nsnapshot_sha256=%s\nbaseline_sha256=\ntailnet_ports=22 9999\n' \
  "$gen64" >"$TSM_GUARD_STATE"
_tsm_guard_evidence_shape_check confirmed >/dev/null 2>&1; rc=$?
check "追加2 字段齐全证据形态通过" 0 "$rc"
printf 'state_format=2\nbackend=iptables\nstatus=confirmed\ngeneration=gen1\nsnapshot_sha256=%s\nbaseline_sha256=\n' \
  "$gen64" >"$TSM_GUARD_STATE"
sout=$(_tsm_guard_evidence_shape_check confirmed 2>&1); rc=$?
check "追加2 剥tailnet_ports证据不足" 1 "$rc"
has "追加2 剥字段明说tailnet_ports" "$sout" "tailnet_ports"
tsm_guard_write_state iptables 0 0 confirmed "" >/dev/null 2>&1; rc=$?
check "追加2 剥字段拒绝降级写入" 1 "$((rc != 0))"
hasnt "追加2 拒绝写入未洗白" "$(cat "$TSM_GUARD_STATE")" \
  "tailnet_ports="
printf 'state_format=2\nbackend=iptables\nstatus=confirmed\ngeneration=gen1\nsnapshot_sha256=%s\nbaseline_sha256=\ntailnet_ports=22 abc\n' \
  "$gen64" >"$TSM_GUARD_STATE"
_tsm_guard_evidence_shape_check confirmed >/dev/null 2>&1; rc=$?
check "追加2 畸形tailnet_ports证据不足" 1 "$rc"
reset_base

# --- 追加4：SSH 端口变更不砖旧集 ---
printf 'port 2222\nlistenaddress 100.101.102.103:2222\n' \
  >"$TSM_STATE/sshd-T.txt"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
printf 'state_format=2\nbackend=iptables\nstatus=pending\ngeneration=gen1\nsnapshot_sha256=%s\nbaseline_sha256=%s\ntailnet_ports=2222 9999\n' \
  "$gen64" "$(printf 'b%.0s' {1..64})" >"$TSM_GUARD_STATE"
TSM_SSH_PORT=22
tsm_guard_write_state iptables 0 0 confirmed "" >/dev/null 2>&1; rc=$?
check "追加4 配置端口变更confirm写盘不砖" 0 "$rc"
has "追加4 旧集保留" "$(cat "$TSM_GUARD_STATE")" \
  "tailnet_ports=2222 9999"
check "追加4 effective以状态集为准" "2222 9999" \
  "$(tsm_tailnet_ports_effective)"
sout=$(_tsm_tailnet_set_check TSM-LOCK 0 "2222 9999" 2>&1); rc=$?
check "追加4 审计旧集与实际一致不BAD" 0 "$rc"
reset_base

# --- 追加7：Ctrl-C trap 回滚/清理 ---
rm -f "$TSM_SETUP_SSHD_DROPIN" "$TSM_SETUP_SSHD_DROPIN.bak-tvm" \
  "$TSM_SETUP_SSHD_DROPIN.bak-tvm.absent"
( printf 'yes\nyes\n'; sleep 5 ) | timeout 15 \
  bash scripts/tvm-manager.sh setup sshd \
  >"$TSM_STATE/sshd-int.out" 2>&1 &
int_pid=$!
for _i in $(seq 1 50); do
  [[ -f $TSM_SETUP_SSHD_DROPIN ]] && break
  sleep 0.1
done
check "追加7 sshd改绑已落盘待确认" 1 \
  "$([[ -f $TSM_SETUP_SSHD_DROPIN ]] && echo 1 || echo 0)"
kill -INT "$int_pid" 2>/dev/null
wait "$int_pid"; rc=$?
check "追加7 sshd中断退出码130" 130 "$rc"
check "追加7 sshd中断已回滚drop-in" 0 \
  "$([[ -f $TSM_SETUP_SSHD_DROPIN ]] && echo 1 || echo 0)"
has "追加7 sshd中断明说回滚" "$(cat "$TSM_STATE/sshd-int.out")" "回滚"
: >"$TSM_STATE/ts-offline"
: >"$TSM_STATE/ts-int-wait-status"
rm -f "$TSM_STATE/ts-up-started"
rm -rf "$TSM_STATE/tmpdir"; mkdir -p "$TSM_STATE/tmpdir"
printf 'yes\n' >"$TSM_STATE/ts-int.in"
TMPDIR=$TSM_STATE/tmpdir \
  TSM_SETUP_POLL_TRIES=100 TSM_SETUP_POLL_INTERVAL=1 python3 - <<'PY'
import os
from pathlib import Path
import signal
import subprocess
import time

state = Path(os.environ["TSM_STATE"])
signal.signal(signal.SIGINT, signal.SIG_DFL)
with (state / "ts-int.in").open("rb") as input_file, \
     (state / "ts-int.out").open("wb") as output_file:
    child = subprocess.Popen(
        ["bash", "scripts/tvm-manager.sh", "tailscale", "login"],
        stdin=input_file, stdout=output_file, stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 30
        while not (state / "ts-status-started").exists():
            if child.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("tailscale stub did not become ready")
            time.sleep(0.05)
        child.send_signal(signal.SIGINT)
        result = child.wait(timeout=15)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
raise SystemExit(result if result >= 0 else 128 - result)
PY
rc=$?
check "追加7 tailscale已启动待中断" 1 \
  "$([[ -e $TSM_STATE/ts-up-started ]] && echo 1 || echo 0)"
check "追加7 tailscale中断退出码130" 130 "$rc"
check "追加7 tailscale临时文件已清理" "" \
  "$(ls -A "$TSM_STATE/tmpdir" 2>/dev/null)"
has "追加7 tailscale中断明说清理" "$(cat "$TSM_STATE/ts-int.out")" \
  "清理"
if [[ ! -e $TSM_STATE/ts-up-started || $rc != 130 ]] ||
   ! grep -q '清理' "$TSM_STATE/ts-int.out"; then
  cat "$TSM_STATE/ts-int.out" >&2
fi
reset_base

# --- 追加9：normalize 变量改名后行为不变 ---
check "追加9 normalize去重保序" "22 9999" \
  "$(tsm_tailnet_ports_normalize '22 9999 22')"

# --- 低危顺手：非法输入/子提示0与EOF/状态目录700 ---
mv "$TSM_TAILSCALE_CMD" "$TSM_STATE/tailscale.bak"
tout=$(run $'x\n0\n' tailscale install); rc=$?
check "顺手 安装非法输入后0取消" 1 "$((rc != 0))"
has "顺手 安装非法输入重选" "$tout" "重新选择"
mv "$TSM_STATE/tailscale.bak" "$TSM_TAILSCALE_CMD"
tout=$(run $'3\n0\n0\n' setup cloudflared); rc=$?
check "顺手 子提示0返回菜单rc0" 0 "$rc"
hasnt "顺手 子提示0不当隧道名" "$tout" "隧道名非法"
tout=$(run $'3\n' setup cloudflared); rc=$?
check "顺手 子提示EOF退出向导rc0" 0 "$rc"
tout=$(run $' \n0\n' menu); rc=$?
has "顺手 主菜单空格无效重选" "$tout" "无效选择"
chmod 755 "$TSM_STATE"
tsm_setup_state_set tailscale 'done' >/dev/null 2>&1; rc=$?
check "顺手 状态目录700" 700 "$(stat -c '%a' "$TSM_STATE")"

# 文档同步
has "文档45 README条目" "$(cat README.md)" "第四十五轮"
has "文档45 CHANGELOG条目" "$(cat CHANGELOG.md)" "第四十五轮"
has "文档45 check登记" "$(cat tests/check.sh)" "test-round45.sh"

exit $fail
