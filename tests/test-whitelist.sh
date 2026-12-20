#!/usr/bin/env bash
# 白名单文法回归（OT 拍板取代逐形态枚举修复）。全部 stub。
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
  "$TSM_STATE/panel-install"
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

make_stub() {
  cat >"$TSM_STATE/bin/$1" <<EOF
#!/usr/bin/env bash
{
  echo "CMD $1 \$*"
  env | sort
  echo "ENDCMD"
} >>"$TSM_STATE/calls.log"
$2
EOF
  chmod +x "$TSM_STATE/bin/$1"
}
make_stub tailscale '
case "$1" in
  version) echo "1.86.0" ;;
  status)
    printf "{\"BackendState\":\"Running\",\"MagicDNSSuffix\":\"tail1234.ts.net\",\"Self\":{\"Online\":true,\"DNSName\":\"vps.tail1234.ts.net.\",\"TailscaleIPs\":[\"100.101.102.103\"],\"Tags\":[],\"KeyExpiry\":\"0001-01-01T00:00:00Z\"}}\n" ;;
  debug)
    printf "{\"Hostname\":\"vps\",\"RouteAll\":false,\"CorpDNS\":true,\"ShieldsUp\":false,\"RunSSH\":false}\n" ;;
  ip) echo "100.101.102.103" ;;
  *) exit 0 ;;
esac'
make_stub cloudflared '
case "$*" in
  --version) echo "cloudflared version 2025.1.0 (stub)" ;;
  *"ingress validate"*) echo OK ;;
  "tunnel route dns "*) echo "Added CNAME stub" ;;
  "tunnel create "*) echo "Created tunnel 11111111-2222-3333-4444-555555555555" ;;
  *) exit 0 ;;
esac'
make_stub systemctl '
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo ok ;;
esac'
make_stub apt-get 'exit 0'
make_stub dnf 'exit 0'
make_stub curl 'exit 0'
make_stub sshd '
case "$1" in
  -T) cat "'"$TSM_STATE"'/sshd-T.txt" ;;
  -t) exit 0 ;;
  *) exit 0 ;;
esac'
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_SS:-Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process}"
EOF
chmod +x "$TSM_STATE/bin/ss"
export PATH="$TSM_STATE/bin:$PATH"

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
has() { case $2 in *"$3"*) check "$1" 1 1 ;; *) check "$1" 1 0 ;; esac; }
reset_base() {
  printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
  TSM_SSH_PORT=22 TSM_TAILNET_PORTS="" TSM_VW_PORTS=""
  printf 'port 22\nlistenaddress 100.101.102.103:22\n' \
    >"$TSM_STATE/sshd-T.txt"
  export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:9999 0.0.0.0:* users:(("1panel",pid=2,fd=3))
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
  export TSM_SETUP_PANEL_PATHS=$TSM_STATE/no-panel-here
  export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/app.yaml
  export TSM_CLOUDFLARED_CONF=$TSM_STATE/cloudflared/config.yml
  rm -rf "$TSM_STATE/panel/app.yaml" "$TSM_CLOUDFLARED_CONF"
  rm -f "$TSM_GUARD_STATE" "$TSM_FW_SNAPSHOT" \
    "$TSM_STATE/cf/cred.json"
  unset TSM_SSH_SOCKET_DIRS TSM_TEST_UNIT_STATES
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

# --- 白名单文法回归（OT 拍板取代逐形态枚举）---
# 白名单内：tvm 生成形态 + CF 文档标准形态解析
# 正确、add/remove 无损可行；白名单外整类全门
# （分类器/no_public/危险/unsupported/面板交叉/
# add/remove）拒绝+行号提示+文件不变；管理路由
# 与模式硬拦截保持。全部 stub。
P='tunnel: 1111\ncredentials-file: /tmp/x.json\n'
ING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
TAIL='  - service: http_status:404\n'

clean_form() { # $1=标签
  check "$1 白名单干净" "" \
    "$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")"
  check "$1 分类器干净" "" \
    "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")"
  check "$1 top_keys干净" "" \
    "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "$1 面板可核实" 1 "$rc"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 危险门干净" 1 "$rc"
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 unsupported干净" 1 "$rc"
}
run_clean() { # $1=标签 其余=形态
  local label=$1 form form_no=0
  shift
  for form in "$@"; do
    form_no=$((form_no + 1))
    reset_base
    printf '%b' "$form" >"$TSM_CLOUDFLARED_CONF"
    clean_form "$label$form_no"
  done
  reset_base
}

# 白名单内标准形态
run_clean "白名单内" \
  "${P}${ING}${TAIL}" \
  "${P}ingress:\n  - service: http_status:404\n" \
  "# 注释\n${P}# 路由\ningress: # routes\n  - hostname: blog.example.com # 博客\n    service: http://localhost:3000\n${TAIL}" \
  "${P}originRequest:\n  connectTimeout: 30s\n  tlsTimeout: 10s\n  tcpKeepAlive: 30s\n  noHappyEyeballs: true\n  keepAliveConnections: 100\n  keepAliveTimeout: 90s\n  httpHostHeader: example.com\n  originServerName: example.com\n  caPool: /tmp/ca.pem\n  noTLSVerify: false\n  disableChunkedEncoding: true\n  bastionMode: false\n  proxyAddress: 127.0.0.1\n  proxyPort: 8080\n  proxyType: \"\"\n  http2Origin: true\n${ING}${TAIL}" \
  "${P}warp-routing:\n  enabled: false\n${ING}${TAIL}" \
  "${P}ingress:\n  - hostname: \"*.example.com\"\n    path: /api/\n    service: https://localhost:8443\n    originRequest:\n      httpHostHeader: example.com\n      noTLSVerify: true\n${TAIL}" \
  "${P}ingress:\n  - hostname: 'blog.example.com'\n    service: 'http://localhost:3000'\n${TAIL}" \
  "${P}ingress:\n  - hostname: blog.example.com\n    path: /api/\n    service: http://localhost:3000\n  - hostname: blog.example.com\n    path: /web/\n    service: http://localhost:3001\n${TAIL}" \
  "${ING}${TAIL}" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: unix:/run/app.sock\n${TAIL}"

# M1 matchSNItoHost：顶层/条目内 true/false 干净
run_clean "matchSNItoHost" \
  "${P}originRequest:\n  matchSNItoHost: true\n${ING}${TAIL}" \
  "${P}originRequest:\n  matchSNItoHost: false\n${ING}${TAIL}" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: https://localhost:8443\n    originRequest:\n      matchSNItoHost: true\n${TAIL}" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: https://localhost:8443\n    originRequest:\n      matchSNItoHost: false\n${TAIL}"

# 解析正确：引号/wildcard/path/origin 不串路由
reset_base
printf '%b' "${P}ingress:\n  - hostname: \"*.example.com\"\n    path: /api/\n    service: https://localhost:8443\n    originRequest:\n      httpHostHeader: example.com\n  - hostname: blog.example.com\n    service: http://localhost:3000\n${TAIL}" \
  >"$TSM_CLOUDFLARED_CONF"
check "白名单解析 routes" \
  "$(printf '*.example.com\thttps://localhost:8443\nblog.example.com\thttp://localhost:3000')" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
check "白名单解析 orphans" \
  "$(printf 'http_status:404\t')" \
  "$(tsm_tunnel_ingress_orphans "$TSM_CLOUDFLARED_CONF")"
check "白名单 list" \
  "$(printf '*.example.com -> https://localhost:8443\nblog.example.com -> http://localhost:3000')" \
  "$(tsm_cf_ingress_list)"
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "白名单有公开路由 no_public拒绝" 1 "$((rc != 0))"
printf '%b' "${P}ingress:\n  - service: http_status:404\n" \
  >"$TSM_CLOUDFLARED_CONF"
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "白名单仅catch-all no_public干净" 0 "$rc"
reset_base

# add/remove 无损：path/originRequest/顶层块保留
reset_base
printf '%b' "${P}originRequest:\n  connectTimeout: 30s\nwarp-routing:\n  enabled: false\ningress:\n  - hostname: blog.example.com\n    path: /api/\n    service: http://localhost:3000\n    originRequest:\n      httpHostHeader: example.com\n      noTLSVerify: true\n  - hostname: blog.example.com\n    path: /web/\n    service: http://localhost:3001\n${TAIL}" \
  >"$TSM_CLOUDFLARED_CONF"
printf 'yes\nno\n' | tsm_cf_ingress_add shop.example.com 3002 \
  >/dev/null 2>&1; rc=$?
check "白名单 add可行" 0 "$rc"
after=$(cat "$TSM_CLOUDFLARED_CONF")
has "白名单 add保留path" "$after" "path: /api/"
has "白名单 add保留origin子键" "$after" "httpHostHeader: example.com"
has "白名单 add保留顶层origin" "$after" "connectTimeout: 30s"
has "白名单 add保留warp" "$after" "enabled: false"
has "白名单 add新路由" "$after" "hostname: shop.example.com"
check "白名单 add后仍白名单内" "" \
  "$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")"
check "白名单 add后catch-all末项" \
  "  - service: http_status:404" "$(tail -1 "$TSM_CLOUDFLARED_CONF")"
printf 'yes\n' | tsm_cf_ingress_remove shop.example.com \
  >/dev/null 2>&1; rc=$?
check "白名单 remove可行" 0 "$rc"
after=$(cat "$TSM_CLOUDFLARED_CONF")
case $after in *shop.example.com*) check "白名单 remove已删" 1 0 ;;
  *) check "白名单 remove已删" 1 1 ;; esac
has "白名单 remove保留path条目" "$after" "path: /web/"
printf 'yes\n' | tsm_cf_ingress_remove blog.example.com \
  >/dev/null 2>&1; rc=$?
check "白名单 remove同域名多path" 0 "$rc"
after=$(cat "$TSM_CLOUDFLARED_CONF")
case $after in *blog.example.com*) check "白名单 remove同域名全删" 1 0 ;;
  *) check "白名单 remove同域名全删" 1 1 ;; esac
check "白名单 remove后仍白名单内" "" \
  "$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")"
reset_base

# 无 ingress 段（仅 tunnel/credentials）add 追加段
printf '%b' "$P" >"$TSM_CLOUDFLARED_CONF"
check "白名单无ingress段 白名单干净" "" \
  "$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")"
check "白名单无ingress段 分类器干净" "" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")"
tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
  >/dev/null 2>&1; rc=$?
check "白名单无ingress段 unsupported干净" 1 "$rc"
printf 'yes\nno\n' | tsm_cf_ingress_add shop.example.com 3002 \
  >/dev/null 2>&1; rc=$?
check "白名单无ingress段 add可行" 0 "$rc"
has "白名单无ingress段 add落盘" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" "hostname: shop.example.com"
reset_base

# 状态审计：白名单内正常、白名单外无法判定+行号
printf '%b' "${P}${ING}${TAIL}" >"$TSM_CLOUDFLARED_CONF"
report_out=$(tsm_tunnel_report 2>&1); rc=$?
has "白名单 report正常行" "$report_out" "[正常] blog.example.com"
printf '%b' "${P}logfile: /var/log/cf.log\n${ING}${TAIL}" \
  >"$TSM_CLOUDFLARED_CONF"
report_out=$(tsm_tunnel_report 2>&1); rc=$?
check "白名单外 report拒绝干净" 1 "$((rc != 0))"
has "白名单外 report行号" "$report_out" "第 3 行"
has "白名单外 report白名单字样" "$report_out" "白名单"
case $report_out in *"[正常] blog"*)
  check "白名单外 report不标正常" 1 0 ;;
  *) check "白名单外 report不标正常" 1 1 ;; esac
list_out=$(tsm_cf_ingress_list 2>&1); rc=$?
check "白名单外 list拒绝" 1 "$((rc != 0))"
has "白名单外 list行号" "$list_out" "第 3 行"
reset_base

# 模式硬拦截保持（白名单内解析后判定）
mode_form() { # $1=标签 $2=形态
  reset_base
  printf '%b' "$2" >"$TSM_CLOUDFLARED_CONF"
  check "$1 白名单内" "" \
    "$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")"
  check "$1 分类器干净" "" \
    "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")"
  check "$1 top_keys模式存在" 1 \
    "$([[ -n $(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF") ]] && echo 1 || echo 0)"
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "$1 no_public拒绝" 1 "$((rc != 0))"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 危险门拒绝" 0 "$rc"
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 unsupported拒绝" 0 "$rc"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "$1 面板交叉无法判定" 2 "$rc"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  printf 'yes\nno\n' | tsm_cf_ingress_add shop.example.com 3002 \
    >/dev/null 2>&1; rc=$?
  check "$1 add拒绝" 1 "$((rc != 0))"
  check "$1 add文件不变" "$before" "$(cat "$TSM_CLOUDFLARED_CONF")"
}
mode_form "模式 warp-enabled-true" \
  "${P}warp-routing:\n  enabled: true\n${ING}${TAIL}"
mode_form "模式 顶层bastionMode" \
  "${P}originRequest:\n  bastionMode: true\n${ING}${TAIL}"
mode_form "模式 顶层proxyType-socks" \
  "${P}originRequest:\n  proxyType: socks\n${ING}${TAIL}"
mode_form "模式 条目bastionMode" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n      bastionMode: true\n${TAIL}"
mode_form "模式 条目proxyType-socks" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n      proxyType: socks\n${TAIL}"
mode_form "模式 service-bastion" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: bastion\n${TAIL}"
mode_form "模式 service-socks-proxy" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: socks-proxy\n${TAIL}"
reset_base

# 管理路由硬拦截保持（白名单内）
mgmt_form() { # $1=标签 $2=形态
  reset_base
  printf '%b' "$2" >"$TSM_CLOUDFLARED_CONF"
  check "$1 白名单内" "" \
    "$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 危险门拒绝" 0 "$rc"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  printf 'yes\nno\n' | tsm_cf_ingress_add shop.example.com 3002 \
    >/dev/null 2>&1; rc=$?
  check "$1 add拒绝" 1 "$((rc != 0))"
  check "$1 add文件不变" "$before" "$(cat "$TSM_CLOUDFLARED_CONF")"
}
mgmt_form "管理 面板端口" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: http://localhost:9999\n${TAIL}"
mgmt_form "管理 SSH端口" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: http://localhost:22\n${TAIL}"
mgmt_form "管理 面板域名" \
  "${P}ingress:\n  - hostname: panel.example.com\n    service: http://localhost:3000\n${TAIL}"
mgmt_form "管理 Vaultwarden域名" \
  "${P}ingress:\n  - hostname: vault.example.com\n    service: http://localhost:3000\n${TAIL}"
reset_base
printf '%b' "${P}ingress:\n  - hostname: blog.example.com\n    service: http://localhost:9999\n${TAIL}" \
  >"$TSM_CLOUDFLARED_CONF"
tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
  >/dev/null 2>&1; rc=$?
check "管理 面板交叉命中" 0 "$rc"
reset_base

# M2 report 管理路由不假干净（与危险门同口径）
report_mgmt_form() { # $1=标签 $2=形态 $3=域名
  reset_base
  printf '%b' "$2" >"$TSM_CLOUDFLARED_CONF"
  report_out=$(tsm_tunnel_report 2>&1); rc=$?
  check "$1 report rc非零" 1 "$((rc != 0))"
  has "$1 report警告" "$report_out" "[警告] $3"
  case $report_out in *"[正常] $3"*)
    check "$1 report不标正常" 1 0 ;;
    *) check "$1 report不标正常" 1 1 ;; esac
}
report_mgmt_form "report 面板端口" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: http://127.1:9999\n${TAIL}" \
  "blog.example.com"
report_mgmt_form "report SSH端口" \
  "${P}ingress:\n  - hostname: ssh.example.com\n    service: tcp://localhost:22\n${TAIL}" \
  "ssh.example.com"
report_mgmt_form "report panel域名" \
  "${P}ingress:\n  - hostname: panel.example.com\n    service: http://localhost:3000\n${TAIL}" \
  "panel.example.com"
report_mgmt_form "report ssh域名" \
  "${P}ingress:\n  - hostname: ssh.example.com\n    service: http://localhost:3000\n${TAIL}" \
  "ssh.example.com"
# 普通公开路由对照：仍正常 rc=0
reset_base
printf '%b' "${P}${ING}${TAIL}" >"$TSM_CLOUDFLARED_CONF"
report_out=$(tsm_tunnel_report 2>&1); rc=$?
check "report 普通路由rc0" 0 "$rc"
has "report 普通路由正常" "$report_out" \
  "[正常] blog.example.com -> http://localhost:3000"
reset_base

# 白名单外整类：全门拒绝+行号提示+文件不变
reject_form() { # $1=标签 $2=期望行号字样 $3=形态
  reset_base
  printf '%b' "$3" >"$TSM_CLOUDFLARED_CONF"
  wl=$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")
  has "$1 白名单行号" "$wl" "$2"
  case $wl in *"请"*) check "$1 白名单改法提示" 1 1 ;;
    *) check "$1 白名单改法提示" 1 0 ;; esac
  cls=$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")
  has "$1 分类器白名单" "$cls" "白名单外形态"
  has "$1 分类器行号" "$cls" "$2"
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "$1 no_public拒绝" 1 "$((rc != 0))"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 危险门拒绝" 0 "$rc"
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 unsupported拒绝" 0 "$rc"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "$1 面板交叉不干净" 1 "$((rc != 1))"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  add_out=$(printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3002 2>&1); rc=$?
  check "$1 add拒绝" 1 "$((rc != 0))"
  has "$1 add行号提示" "$add_out" "$2"
  check "$1 add文件不变" "$before" "$(cat "$TSM_CLOUDFLARED_CONF")"
  printf 'yes\n' | tsm_cf_ingress_remove blog.example.com \
    >/dev/null 2>&1; rc=$?
  check "$1 remove拒绝" 1 "$((rc != 0))"
  check "$1 remove文件不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
}

reject_form "flow顶层" "第 1 行" \
  "{tunnel: 1111, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n"
reject_form "flow-ingress" "第 3 行" \
  "${P}ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n"
reject_form "flow条目" "第 4 行" \
  "${P}ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000}\n${TAIL}"
reject_form "flow-origin" "第 3 行" \
  "${P}originRequest: {connectTimeout: 30s}\n${ING}${TAIL}"
reject_form "flow字段值" "第 5 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: {url: http://localhost:3000}\n${TAIL}"
reject_form "锚点值" "第 1 行" \
  "tunnel: &a 1111\ncredentials-file: /tmp/x.json\n${ING}${TAIL}"
reject_form "锚点键" "第 4 行" \
  "${P}ingress:\n  - &a hostname: blog.example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "别名值" "第 5 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: *svc\n${TAIL}"
reject_form "别名条目" "第 4 行" \
  "${P}ingress:\n  - *route\n${TAIL}"
reject_form "标签值" "第 5 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: !!str http://localhost:3000\n${TAIL}"
reject_form "verbatim标签" "第 3 行" \
  "${P}originRequest: !<tag:x> {connectTimeout: 30s}\n${ING}${TAIL}"
reject_form "合并键顶层" "第 3 行" \
  "${P}<<: *base\n${ING}${TAIL}"
reject_form "合并键origin" "第 4 行" \
  "${P}originRequest:\n  <<: *base\n${ING}${TAIL}"
reject_form "显式键顶层" "第 3 行" \
  "${P}? ingress\n: []\n"
reject_form "显式键条目" "第 4 行" \
  "${P}ingress:\n  - ? hostname\n    : blog.example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "block-hostname" "第 4 行" \
  "${P}ingress:\n  - hostname: >-\n      blog.example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "block-service" "第 5 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: |\n      http://localhost:3000\n${TAIL}"
reject_form "block-note" "第 4 行" \
  "${P}originRequest:\n  note: |\n    proxyType: socks\n${ING}${TAIL}"
reject_form "引号键顶层" "第 3 行" \
  "${P}\"ingress\":\n  - service: http_status:404\n"
reject_form "引号键条目" "第 4 行" \
  "${P}ingress:\n  - 'hostname': blog.example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "转义键" "第 4 行" \
  "${P}ingress:\n  - \"host\\\\u006eame\": blog.example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "转义值" "第 4 行" \
  "${P}ingress:\n  - hostname: \"blog\\\\u002eexample.com\"\n    service: http://localhost:3000\n${TAIL}"
reject_form "单引号双写" "第 4 行" \
  "${P}ingress:\n  - hostname: 'blog''s.example.com'\n    service: http://localhost:3000\n${TAIL}"
reject_form "重复顶层键" "第 2 行" \
  "tunnel: 1111\ntunnel: 2222\n${ING}${TAIL}"
reject_form "重复ingress键" "第 5 行" \
  "${P}ingress:\n  - service: http_status:404\ningress:\n  - service: http_status:404\n"
reject_form "重复字段" "第 6 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    service: http://localhost:3001\n${TAIL}"
reject_form "重复origin子键" "第 5 行" \
  "${P}originRequest:\n  connectTimeout: 30s\n  connectTimeout: 10s\n${ING}${TAIL}"
reject_form "重复hostname-path" "第 7 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n    path: /api/\n    service: http://localhost:3000\n  - hostname: blog.example.com\n    path: /api/\n    service: http://localhost:3001\n${TAIL}"
reject_form "tab缩进" "第 4 行" \
  "${P}ingress:\n\t- service: http_status:404\n"
reject_form "未知顶层logfile" "第 3 行" \
  "${P}logfile: /var/log/cf.log\n${ING}${TAIL}"
reject_form "未知顶层url" "第 3 行" \
  "${P}url: http://localhost:3000\n${ING}${TAIL}"
reject_form "未知条目字段" "第 6 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: hello\n${TAIL}"
reject_form "未知origin子键" "第 4 行" \
  "${P}originRequest:\n  note: hello\n${ING}${TAIL}"
reject_form "origin-access嵌套" "第 4 行" \
  "${P}originRequest:\n  access:\n    required: true\n${ING}${TAIL}"
reject_form "未知warp子键" "第 4 行" \
  "${P}warp-routing:\n  foo: true\n${ING}${TAIL}"
reject_form "多行平标量" "第 5 行" \
  "${P}ingress:\n  - hostname: blog\n      .example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "多行引号" "第 4 行" \
  "${P}ingress:\n  - hostname: \"blog\n      .example.com\"\n    service: http://localhost:3000\n${TAIL}"
reject_form "无缩进序列" "第 4 行" \
  "${P}ingress:\n- hostname: blog.example.com\n  service: http://localhost:3000\n- service: http_status:404\n"
reject_form "条目4空格缩进" "第 4 行" \
  "${P}ingress:\n    - hostname: blog.example.com\n      service: http://localhost:3000\n    - service: http_status:404\n"
reject_form "字段缩进不一致" "第 5 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n   service: http://localhost:3000\n${TAIL}"
reject_form "origin子键缩进不一致" "第 4 行" \
  "${P}originRequest:\n   connectTimeout: 30s\n${ING}${TAIL}"
reject_form "中间列头" "第 5 行" \
  "${P}originRequest:\n  connectTimeout: 30s\n other: |\n    proxyType: socks\n${ING}${TAIL}"
reject_form "文档标记" "第 1 行" \
  "---\n${P}${ING}${TAIL}"
reject_form "多文档" "第 7 行" \
  "${P}${ING}${TAIL}---\ntunnel: 2222\n"
reject_form "尾随垃圾引号后" "第 4 行" \
  "${P}ingress:\n  - hostname: \"blog.example.com\" garbage\n    service: http://localhost:3000\n${TAIL}"
reject_form "冒号前空格" "第 3 行" \
  "${P}ingress :\n  - service: http_status:404\n"
reject_form "冒号后无空格" "第 4 行" \
  "${P}ingress:\n  - hostname:blog.example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "冒号后双空格" "第 4 行" \
  "${P}ingress:\n  - hostname:  blog.example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "行尾空格" "第 4 行" \
  "${P}ingress:\n  - hostname: blog.example.com \n    service: http://localhost:3000\n${TAIL}"
reject_form "缺catch-all" "第 5 行" \
  "${P}${ING}"
reject_form "catch-all非末项" "第 5 行" \
  "${P}ingress:\n  - service: http_status:404\n  - hostname: blog.example.com\n    service: http://localhost:3000\n"
reject_form "catch-all额外字段" "第 5 行" \
  "${P}ingress:\n  - service: http_status:404\n    path: /api/\n"
reject_form "orphan200" "第 4 行" \
  "${P}ingress:\n  - service: http_status:200\n"
reject_form "orphan本地服务" "第 4 行" \
  "${P}ingress:\n  - service: http://localhost:3000\n"
reject_form "path-only条目" "第 4 行" \
  "${P}ingress:\n  - path: /api/\n    service: http://localhost:3000\n${TAIL}"
reject_form "条目缺service" "第 4 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n${TAIL}"
reject_form "hostname非首字段" "第 4 行" \
  "${P}ingress:\n  - service: http://localhost:3000\n    hostname: blog.example.com\n${TAIL}"
reject_form "大小写Ingress" "第 3 行" \
  "${P}Ingress:\n  - service: http_status:404\n"
reject_form "大小写Hostname" "第 4 行" \
  "${P}ingress:\n  - Hostname: blog.example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "warp-enabled-yes" "第 4 行" \
  "${P}warp-routing:\n  enabled: yes\n${ING}${TAIL}"
reject_form "bastionMode-yes" "第 4 行" \
  "${P}originRequest:\n  bastionMode: yes\n${ING}${TAIL}"
reject_form "matchSNItoHost引号" "第 4 行" \
  "${P}originRequest:\n  matchSNItoHost: \"true\"\n${ING}${TAIL}"
reject_form "matchSNItoHost-yes" "第 4 行" \
  "${P}originRequest:\n  matchSNItoHost: yes\n${ING}${TAIL}"
reject_form "matchSNItoHost-True条目" "第 7 行" \
  "${P}ingress:\n  - hostname: blog.example.com\n    service: https://localhost:8443\n    originRequest:\n      matchSNItoHost: True\n${TAIL}"
reject_form "proxyPort非整数" "第 4 行" \
  "${P}originRequest:\n  proxyPort: abc\n${ING}${TAIL}"
reject_form "connectTimeout非法" "第 4 行" \
  "${P}originRequest:\n  connectTimeout: soon\n${ING}${TAIL}"
reject_form "hostname非法" "第 4 行" \
  "${P}ingress:\n  - hostname: blog_example.com\n    service: http://localhost:3000\n${TAIL}"
reject_form "ingress标量值" "第 3 行" \
  "${P}ingress: blog.example.com\n"
reject_form "warp标量值" "第 3 行" \
  "${P}warp-routing: true\n${ING}${TAIL}"
reject_form "嵌套序列" "第 4 行" \
  "${P}ingress:\n  - - hostname: blog.example.com\n${TAIL}"
reject_form "标量条目" "第 4 行" \
  "${P}ingress:\n  - blog.example.com\n${TAIL}"
reject_form "裸null-hostname" "第 4 行" \
  "${P}ingress:\n  - hostname: null\n    service: http://localhost:3000\n${TAIL}"
reject_form "裸null-proxyType" "第 4 行" \
  "${P}originRequest:\n  proxyType: null\n${ING}${TAIL}"
reject_form "空文件" "第 1 行" ""
reject_form "只有注释" "第 1 行" "# hello\n# world\n"
reject_form "CRLF" "第 1 行" \
  "tunnel: 1111\r\ncredentials-file: /tmp/x.json\r\ningress:\r\n  - service: http_status:404\r\n"

# BOM / token 值不泄漏
reset_base
printf '\xef\xbb\xbftunnel: 1111\ningress:\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
wl=$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")
has "BOM 白名单行号" "$wl" "第 1 行"
reset_base
printf '%b' "${P}token: SECRET-TOKEN-VALUE\n${ING}${TAIL}" \
  >"$TSM_CLOUDFLARED_CONF"
wl=$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")
has "token未知顶层行号" "$wl" "第 3 行"
case $wl in *SECRET-TOKEN-VALUE*)
  check "token值不泄漏" 1 0 ;; *) check "token值不泄漏" 1 1 ;; esac
cls=$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")
case $cls in *SECRET-TOKEN-VALUE*)
  check "token分类器不泄漏" 1 0 ;; *) check "token分类器不泄漏" 1 1 ;; esac
reset_base

# 文档登记（白名单口径进 README/CHANGELOG/check）
has "文档 README白名单" "$(cat README.md)" "白名单文法"
has "文档 README.en whitelist" "$(cat README.en.md)" "whitelist grammar"
has "文档 CHANGELOG白名单" "$(cat CHANGELOG.md)" "白名单文法"
has "文档 安全说明白名单" \
  "$(cat docs/安全与影响说明.md)" "白名单文法"
has "文档 check登记" "$(cat tests/check.sh)" "test-whitelist.sh"

exit $fail
