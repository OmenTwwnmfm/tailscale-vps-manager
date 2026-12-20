#!/usr/bin/env bash
# 第四十六轮回归：第45轮再审计4条中危
# （curl .curlrc/环境改向、ingress 顶层键形态、
# http_status 非404、面板配置非法 YAML 采信）
# + 低危顺手。全部 stub fixture，不碰真机。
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
case "$1" in
  version) echo '1.86.0' ;;
  status)
    printf '{"BackendState":"Running","MagicDNSSuffix":"tail1234.ts.net","Self":{"Online":true,"DNSName":"vps.tail1234.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[],"KeyExpiry":"0001-01-01T00:00:00Z"}}\n' ;;
  debug)
    printf '{"Hostname":"vps","RouteAll":false,"CorpDNS":true,"ShieldsUp":false,"RunSSH":false}\n' ;;
  ip) echo '100.101.102.103' ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/cloudflared" <<'EOF'
#!/usr/bin/env bash
{
  echo "cloudflared $* HOME=$HOME"
  env | grep -E '^TUNNEL_' || true
} >>"$TSM_STATE/calls.log"
case "$*" in
  --version) echo 'cloudflared version 2025.1.0 (stub)' ;;
  *'ingress validate'*) echo OK ;;
  'tunnel route dns '*) echo 'Added CNAME stub' ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo ok ;;
esac
EOF
cat >"$TSM_STATE/bin/apt-get" <<'EOF'
#!/usr/bin/env bash
echo "apt-get $* APT_CONFIG=${APT_CONFIG:-}" >>"$TSM_STATE/calls.log"
exit 0
EOF
cat >"$TSM_STATE/bin/dnf" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$TSM_STATE/bin/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >>"$TSM_STATE/calls.log"
printf '%s\n' "$*" >"$TSM_STATE/curl-args.txt"
exit 0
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
    "$TSM_FW_SNAPSHOT" "$TSM_STATE/cf/cred.json"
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
ingress_count() {
  grep -cE '^[[:space:]]*["'"'"']?ingress["'"'"']?[[:space:]]*:' \
    "$TSM_CLOUDFLARED_CONF" || true
}

# --- M-A curl .curlrc / 环境改向 ---
: >"$TSM_STATE/calls.log"
HOME=$TSM_STATE tsm_setup_curl https://example.com/x -o "$TSM_STATE/x" \
  >/dev/null 2>&1
check "M-A curl 首参 -q 禁 .curlrc" "-q " \
  "$(cut -c1-3 "$TSM_STATE/curl-args.txt")"
has "M-A curl 仍 https-only" "$(cat "$TSM_STATE/curl-args.txt")" \
  "--proto =https"
: >"$TSM_STATE/calls.log"
( unset TSM_APT_GET_CMD; TSM_TEST_MODE=0 APT_CONFIG=/tmp/evil-apt.conf \
    tsm_cmd apt-get update >/dev/null 2>&1 )
has "M-A 生产 apt-get 中和 APT_CONFIG" "$(cat "$TSM_STATE/calls.log")" \
  "apt-get update APT_CONFIG="
hasnt "M-A 生产 apt-get 无 evil APT_CONFIG" \
  "$(cat "$TSM_STATE/calls.log")" "evil-apt"
: >"$TSM_STATE/calls.log"
( unset TSM_CLOUDFLARED_CMD; TSM_TEST_MODE=0 HOME=/tmp/evil-home \
    TUNNEL_TOKEN=evil TUNNEL_URL=http://127.0.0.1:9999 \
    TUNNEL_HOSTNAME=panel.example.com TUNNEL_BASTION=true \
    tsm_cmd cloudflared --version >/dev/null 2>&1 )
has "M-A 生产 cloudflared HOME=/root" "$(cat "$TSM_STATE/calls.log")" \
  "HOME=/root"
hasnt "M-A 生产 cloudflared 无 TUNNEL_TOKEN" \
  "$(cat "$TSM_STATE/calls.log")" "TUNNEL_TOKEN"
hasnt "M-A 生产 cloudflared 无 TUNNEL_URL" \
  "$(cat "$TSM_STATE/calls.log")" "TUNNEL_URL"
hasnt "M-A 生产 cloudflared 无 TUNNEL_HOSTNAME" \
  "$(cat "$TSM_STATE/calls.log")" "TUNNEL_HOSTNAME"
hasnt "M-A 生产 cloudflared 无 TUNNEL_BASTION" \
  "$(cat "$TSM_STATE/calls.log")" "TUNNEL_BASTION"
: >"$TSM_STATE/calls.log"
APT_CONFIG=/tmp/test-apt.conf tsm_cmd apt-get update >/dev/null 2>&1
has "M-A 测试模式保留 APT_CONFIG 覆盖" "$(cat "$TSM_STATE/calls.log")" \
  "APT_CONFIG=/tmp/test-apt.conf"

# --- M-B ingress 顶层键形态三门 ---
for form in '"ingress":' "'ingress':" 'ingress :' '"ingress" :'; do
  reset_base
  cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
$form
  - hostname: blog.example.com
    path: /api
    service: http://localhost:3000
  - service: http_status:404
EOF
  tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
  check "M-B add 拒绝顶层键形态 $form" 1 "$((rc != 0))"
  has "M-B add 明说 ingress 顶层键 $form" "$tout" "ingress"
  check "M-B add 不产重复顶层键 $form" 1 "$(ingress_count)"
  hasnt "M-B add 配置未加 shop $form" "$(cat "$TSM_CLOUDFLARED_CONF")" \
    "shop.example.com"
  tout=$(run $'yes\n' tunnel ingress-remove blog.example.com); rc=$?
  check "M-B remove 拒绝顶层键形态 $form" 1 "$((rc != 0))"
  check "M-B remove 不产重复顶层键 $form" 1 "$(ingress_count)"
  has "M-B remove 配置不变 $form" "$(cat "$TSM_CLOUDFLARED_CONF")" \
    "blog.example.com"
  tsm_cf_ingress_unparsable_gate "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-B unparsable 门识别 $form" 1 "$((rc != 0))"
  tsm_cf_ingress_unsupported_gate "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-B unsupported 门识别 $form" 1 "$((rc != 0))"
done
# dangerous 门：引号键下危险路由不得漏检
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
"ingress":
  - hostname: blog.example.com
    service: http://localhost:9999
  - service: http_status:404
EOF
dout=$(tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" 2>&1); rc=$?
check "M-B dangerous 门识别引号键危险路由" 0 "$rc"
has "M-B dangerous 列出 blog" "$dout" "blog.example.com"
# 重复顶层 ingress 键拒绝
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
ingress:
  - service: http_status:404
EOF
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M-B 重复 ingress 顶层键拒绝" 1 "$((rc != 0))"
check "M-B 重复键配置不变" 2 "$(ingress_count)"
reset_base

# --- M-C http_status 非404 ---
for svc in http_status:200 http_status:503 http_status:4040; do
  reset_base
  cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: $svc
EOF
  tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
  check "M-C add 拒绝丢弃 $svc" 1 "$((rc != 0))"
  # 白名单口径：非 404 orphan 在入口拒绝并指出行号
  has "M-C add 明说白名单 $svc" "$tout" "白名单"
  has "M-C add 明说无hostname $svc" "$tout" "无 hostname"
  has "M-C add 配置保留 $svc" "$(cat "$TSM_CLOUDFLARED_CONF")" "$svc"
  tout=$(run $'yes\n' tunnel ingress-remove blog.example.com); rc=$?
  check "M-C remove 拒绝丢弃 $svc" 1 "$((rc != 0))"
  has "M-C remove 配置保留 $svc" "$(cat "$TSM_CLOUDFLARED_CONF")" "$svc"
  cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - service: $svc
EOF
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "M-C $svc 计公开路由" 1 "$((rc != 0))"
  tsm_setup_step_verified app not-needed >/dev/null 2>&1; rc=$?
  check "M-C app not-needed 不核实 $svc" 1 "$((rc != 0))"
  tsm_setup_step_verified cloudflared not-needed >/dev/null 2>&1; rc=$?
  check "M-C cloudflared not-needed 不核实 $svc" 1 "$((rc != 0))"
done
reset_base
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "M-C http_status:404 无公开路由" 0 "$rc"
tsm_setup_step_verified app not-needed >/dev/null 2>&1; rc=$?
check "M-C 404 not-needed 核实" 0 "$rc"
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M-C 404 可正常 add" 0 "$rc"
has "M-C add 后仍 404 收尾" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "http_status:404"
reset_base

# --- M-D 面板配置非法/不认形态 ---
panel_stopped
printf 'server:\n\tport: 18080\n' >"$TSM_STATE/panel/app.yaml"
check "M-D tab 缩进不采信" "" "$(tsm_setup_panel_config_ports)"
check "M-D tab known 为空" "" "$(tsm_setup_panel_known_ports)"
check "M-D tab 常见端口 fail-closed" 0 \
  "$(blocked_rc app.example.com 10086)"
has "M-D tab 明说只认生成器形态" \
  "$(tsm_setup_panel_config_unrecognized 2>/dev/null)" "只认生成器形态"
printf "server: {port=18080}\n" >"$TSM_STATE/panel/app.yaml"
check "M-D flow port= 不采信" "" "$(tsm_setup_panel_config_ports)"
check "M-D flow port= 常见 fail-closed" 0 \
  "$(blocked_rc app.example.com 10086)"
printf -- '- foo\nserver:\n  port: 18080\n' >"$TSM_STATE/panel/app.yaml"
check "M-D 顶层序列后 server 不采信" "" \
  "$(tsm_setup_panel_config_ports)"
printf 'server:\n  port: 18080\n- foo\n' >"$TSM_STATE/panel/app.yaml"
check "M-D 映射后顶层序列不采信" "" \
  "$(tsm_setup_panel_config_ports)"
printf 'server: &a\n  port: 18080\n' >"$TSM_STATE/panel/app.yaml"
check "M-D server 锚点形态不采信" "" \
  "$(tsm_setup_panel_config_ports)"
has "M-D 锚点明说只认生成器形态" \
  "$(tsm_setup_panel_config_unrecognized 2>/dev/null)" "只认生成器形态"
printf 'server:\n  port: !!int 18080\n' >"$TSM_STATE/panel/app.yaml"
check "M-D port 标签值不采信" "" "$(tsm_setup_panel_config_ports)"
printf 'server:\n  port: 18080\n  port: 18081\n' \
  >"$TSM_STATE/panel/app.yaml"
check "M-D 重复 port 键不采信" "" "$(tsm_setup_panel_config_ports)"
printf 'server:\n  port: 18080\nserver:\n  port: 18081\n' \
  >"$TSM_STATE/panel/app.yaml"
check "M-D 重复 server 段不采信" "" \
  "$(tsm_setup_panel_config_ports)"
printf '? server\n: \n  port: 18080\n' >"$TSM_STATE/panel/app.yaml"
check "M-D 显式键 server 不采信" "" \
  "$(tsm_setup_panel_config_ports)"
printf "server: {port: '18083', support: 3000}\n" \
  >"$TSM_STATE/panel/app.yaml"
check "M-D 合法 flow 仍采信" 18083 "$(tsm_setup_panel_config_ports)"
printf "server:\n  port: '18080'\n" >"$TSM_STATE/panel/app.yaml"
check "M-D 生成器形态仍采信" 18080 "$(tsm_setup_panel_config_ports)"
check "M-D 生成器形态无不认说明" "" \
  "$(tsm_setup_panel_config_unrecognized 2>/dev/null)"
printf 'server:\n\tport: 18080\n' >"$TSM_STATE/panel/app.yaml"
tout=$(run $'\nyes\n' setup whitelist); rc=$?
check "M-D whitelist tab 默认 rc0" 0 "$rc"
has "M-D whitelist 明说只认生成器形态" "$tout" "只认生成器形态"
hasnt "M-D whitelist 默认不含 tab 端口" "$(cat "$TSM_CONF")" "18080"
reset_base

# --- 低危：域名大小写/尾点判重归一 ---
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: Blog.Example.COM.
    service: http://localhost:3000
  - service: http_status:404
EOF
tout=$(run $'yes\nno\n' tunnel ingress-add blog.example.com 3001); rc=$?
check "低危 大小写尾点判重拒绝 add" 1 "$((rc != 0))"
has "低危 判重明说已有域名" "$tout" "已有域名"
tout=$(run $'yes\n' tunnel ingress-remove BLOG.example.com.); rc=$?
check "低危 大小写尾点 remove 命中" 0 "$rc"
hasnt "低危 remove 后 blog 消失" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "Blog.Example"
reset_base
tout=$(run $'yes\nno\n' tunnel ingress-add Shop.Example.COM. 3001); rc=$?
check "低危 add 归一域名 rc0" 0 "$rc"
has "低危 add 落盘小写无尾点" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "hostname: shop.example.com"
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - hostname: BLOG.example.com.
    service: http://localhost:3001
  - service: http_status:404
EOF
tsm_cf_ingress_unsupported_gate "$TSM_CLOUDFLARED_CONF" \
  >/dev/null 2>&1; rc=$?
check "低危 同域名大小写变体 unsupported" 1 "$((rc != 0))"
reset_base

# --- 低危：whitelist 回读与配置加载器口径 ---
printf 'TSM_SSH_PORT=22\n  TSM_TAILNET_PORTS = "22 9999" # 注释\n' \
  >"$TSM_CONF"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "低危 whitelist 回读认空格/引号/注释" 0 "$rc"
printf "TSM_SSH_PORT=22\nTSM_TAILNET_PORTS='22 9999'\n" >"$TSM_CONF"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "低危 whitelist 回读认单引号" 0 "$rc"
printf 'TSM_SSH_PORT=22\nTSM_TAILNET_PORTS=22 8081\nTSM_TAILNET_PORTS=22 9999\n' \
  >"$TSM_CONF"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "低危 whitelist 回读末行胜同加载器" 0 "$rc"
printf '\xef\xbb\xbfTSM_TAILNET_PORTS=22 9999\nTSM_SSH_PORT=22\n' \
  >"$TSM_CONF"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "低危 whitelist 回读认 BOM 首键" 0 "$rc"
reset_base

# --- 低危：effective 失败展示不吞错 ---
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=22 abc\n' \
  >"$TSM_GUARD_STATE"
tout=$(run $'' setup whitelist); rc=$?
check "低危 effective 畸形 whitelist 非零" 1 "$((rc != 0))"
has "低危 effective 畸形明说原因" "$tout" "tailnet_ports 畸形"
hasnt "低危 effective 畸形不冒充全端口" "$tout" "当前生效集：空（全端口）"
aout=$(tsm_setup_acl_template 2>&1); rc=$?
check "低危 effective 畸形 ACL 非零" 1 "$((rc != 0))"
has "低危 ACL 明说 effective 原因" "$aout" "tailnet_ports 畸形"
sout=$(_tsm_tailnet_set_check TSM-LOCK 0 "22" 2>&1); rc=$?
check "低危 effective 畸形审计 BAD" 1 "$((rc != 0))"
has "低危 审计 BAD 带具体原因" "$sout" "abc"
reset_base

# --- 低危：credentials-file 解析形态 ---
printf 'stub-cred\n' >"$TSM_STATE/cf/cred.json"
# 白名单口径：引号键/冒号前空格拒绝回读，
# 裸键+简单引号值仍可回读
for cred_line in \
  "credentials-file: '$TSM_STATE/cf/cred.json'" \
  "credentials-file: \"$TSM_STATE/cf/cred.json\" # 注释"; do
  cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
$cred_line
ingress:
  - service: http_status:404
EOF
  check "低危 credentials-file 形态 $cred_line" \
    "$TSM_STATE/cf/cred.json" "$(tsm_cf_credentials_file)"
  tsm_setup_step_verified cloudflared 'done' >/dev/null 2>&1; rc=$?
  check "低危 credentials-file 回读 $cred_line" 0 "$rc"
done
for cred_line in \
  "\"credentials-file\": '$TSM_STATE/cf/cred.json'" \
  "credentials-file : \"$TSM_STATE/cf/cred.json\" # 注释" \
  "'credentials-file': $TSM_STATE/cf/cred.json"; do
  cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
$cred_line
ingress:
  - service: http_status:404
EOF
  tsm_cf_credentials_file >/dev/null 2>&1; rc=$?
  check "白名单 credentials-file 引号键/空格拒绝 $cred_line" \
    1 "$((rc != 0))"
done
cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: $TSM_STATE/cf/cred.json
credentials-file: /tmp/other.json
ingress:
  - service: http_status:404
EOF
tsm_cf_credentials_file >/dev/null 2>&1; rc=$?
check "低危 credentials-file 重复键拒绝" 1 "$((rc != 0))"
reset_base

# --- 低危：trap 回滚失败不假宣称 + 备份原子性 ---
mkdir -p "$TSM_STATE/bak"
printf 'orig\n' >"$TSM_STATE/bak/f.conf"
tsm_setup_backup_file "$TSM_STATE/bak/f.conf"; rc=$?
check "低危 备份 rc0" 0 "$rc"
check "低危 备份内容" orig "$(cat "$TSM_STATE/bak/f.conf.bak-tvm")"
check "低危 备份无临时残留" "" \
  "$(find "$TSM_STATE/bak" -maxdepth 1 -name '.tvm-bak.*' -print)"
printf 'changed\n' >"$TSM_STATE/bak/f.conf"
tsm_setup_restore_file "$TSM_STATE/bak/f.conf"; rc=$?
check "低危 恢复 rc0" 0 "$rc"
check "低危 恢复内容" orig "$(cat "$TSM_STATE/bak/f.conf")"
# 恢复失败：备份是目录时不得报成功
rm -f "$TSM_STATE/bak/f.conf.bak-tvm"
mkdir -p "$TSM_STATE/bak/f.conf.bak-tvm"
tsm_setup_restore_file "$TSM_STATE/bak/f.conf" >/dev/null 2>&1; rc=$?
check "低危 恢复失败非零" 1 "$((rc != 0))"
# trap：回滚失败明说未回滚成功，不假宣称已回滚
tout=$(
  exec 2>&1
  # shellcheck disable=SC2034 # trap 处理函数读全局
  TSM_SETUP_SSHD_TRAP_TARGET=$TSM_STATE/bak/f.conf
  # shellcheck disable=SC2034 # trap 处理函数读全局
  TSM_SETUP_SSHD_TRAP_MODE=standalone
  _tsm_setup_sshd_signal INT
  echo "exit=$?"
)
has "低危 trap 回滚失败明说" "$tout" "回滚失败"
hasnt "低危 trap 不假宣称已回滚" "$tout" "已回滚（原配置恢复并重载）"
reset_base

# --- 低危：证据痕迹集一致 ---
# 状态字段全剥但快照 generation 痕迹在：写盘不得洗白
printf 'backend=iptables\nstatus=confirmed\ntailnet_ports=22 9999\n' \
  >"$TSM_GUARD_STATE"
printf '# generation=gen1\n# backend=iptables\n' \
  >"$TSM_FW_SNAPSHOT"
# 快照 meta 形态以实现为准：先探针确认 fixture 可读
snap_gen=$(tsm_fw_snapshot_meta generation 2>/dev/null || true)
if [[ -n $snap_gen ]]; then
  _tsm_guard_evidence_shape_check confirmed >/dev/null 2>&1; rc=$?
  check "低危 快照痕迹 shape 要求完整" 1 "$rc"
  tsm_guard_write_state iptables 0 0 confirmed "" >/dev/null 2>&1; rc=$?
  check "低危 快照痕迹写盘不洗白" 1 "$((rc != 0))"
else
  check "低危 快照痕迹 fixture 可读" 1 0
  check "低危 快照痕迹写盘不洗白" 1 0
fi
reset_base

# --- 低危：socket rc=2 whitelist all 与 lock 一致 ---
mkdir -p "$TSM_STATE/systemd-ssh"
printf '[Socket]\nListenStream=/run/ssh.sock\nService=ssh.service\n' \
  >"$TSM_STATE/systemd-ssh/ssh.socket"
export TSM_SSH_SOCKET_DIRS=$TSM_STATE/systemd-ssh
export TSM_TEST_UNIT_STATES='ssh.socket=active'
lout=$(tsm_setup_lock_whitelist_check "" 2>&1); rc=$?
check "低危 socket rc2 lock 空集警告放行" 0 "$rc"
has "低危 socket rc2 lock 空集明说未核实" "$lout" "未核实"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(run $'all\nyes\n' setup whitelist); rc=$?
check "低危 socket rc2 whitelist all 放行" 0 "$rc"
has "低危 socket rc2 whitelist all 明说未核实" "$tout" "未核实"
has "低危 whitelist all 落空集" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS="
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(run $'22 9999\nyes\n' setup whitelist); rc=$?
check "低危 socket rc2 whitelist 非空拒绝" 1 "$((rc != 0))"
hasnt "低危 socket rc2 非空未写配置" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS"
reset_base

# 文档同步
has "文档46 README条目" "$(cat README.md)" "第四十六轮"
has "文档46 CHANGELOG条目" "$(cat CHANGELOG.md)" "第四十六轮"
has "文档46 check登记" "$(cat tests/check.sh)" "test-round46.sh"
# 第四十八轮登记后文件数下限 28→29，此断言随之更新
has "文档46 check文件数42" "$(cat tests/check.sh)" "file_count < 42"

exit $fail
