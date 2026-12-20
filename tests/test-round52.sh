#!/usr/bin/env bash
# 第五十二轮回归：第51轮再审计1条中危+
# 低危（originRequest 间接形态：别名/
# 锚点+别名、子树合并键、proxyType 值
# 空/前缀单独跨行/别名；面板文件 YAML
# 不可打印控制字符整文件作废；顶层
# originRequest 未闭合/粘连 flow 标记）。
# 全部 stub fixture，不碰真机。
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
blocked_rc() { tsm_cf_ingress_blocked "$1" "$2" >/dev/null 2>&1; echo $?; }
panel_stopped() {
  export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
  export TSM_SETUP_PANEL_PATHS=$TSM_STATE/panel-install
}
# 四门同检：分类器/no_public/危险/unsupported/
# 面板交叉/add 不越预检文件不变。$1=标签
four_gates_reject() {
  check "$1 分类器无法判定" 1 \
    "$([[ -n $(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF") ]] && echo 1 || echo 0)"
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
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "$1 add不越预检拒绝" 1 "$((rc != 0))"
  check "$1 add文件不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
}

# 间接形态四门：分类器无法判定或模式键
# 存在任一成立，且四门同拒绝、add 不变。
four_gates_reject_indirect() {
  local cls keys
  cls=$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")
  keys=$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")
  check "$1 无法判定或模式存在" 1 \
    "$([[ -n $cls || -n $keys ]] && echo 1 || echo 0)"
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
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "$1 add不越预检拒绝" 1 "$((rc != 0))"
  check "$1 add文件不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
}
run_forms() { # $1=标签 $2=前缀 其余=形态
  local label=$1 prefix=$2 form form_no=0
  shift 2
  for form in "$@"; do
    form_no=$((form_no + 1))
    reset_base
    printf '%b%b' "$prefix" "$form" >"$TSM_CLOUDFLARED_CONF"
    four_gates_reject_indirect "$label$form_no"
  done
  reset_base
}
ING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
TAIL='  - service: http_status:404\n'

# --- M 条目块式 originRequest 别名/合并 ---
entry_block_forms=(
  "$ING    originRequest: *a\n$TAIL"
  "$ING    originRequest: &x *a\n$TAIL"
  "$ING    originRequest: !tag *a\n$TAIL"
  "$ING    originRequest: &x !tag *a\n$TAIL"
  "$ING    originRequest: !tag &x *a\n$TAIL"
  "$ING    originRequest: !<tag:example.com,2020:foo> *a\n$TAIL"
  "$ING    originRequest:\n      *a\n$TAIL"
  "$ING    originRequest: &x\n      *a\n$TAIL"
  "$ING    \"originRequest\": &x *a\n$TAIL"
  "$ING    ORIGINREQUEST: *a\n$TAIL"
  'ingress:\n  - originRequest: &x *a\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  "$ING    originRequest:\n      <<: *a\n$TAIL"
  "$ING    originRequest:\n      <<: [*a, *b]\n$TAIL"
  "$ING    originRequest:\n      <<:\n        noTLSVerify: true\n$TAIL"
  "$ING    originRequest:\n      tls:\n        <<: *a\n$TAIL"
  "$ING    originRequest:\n      tls: {<<: *a}\n$TAIL"
  "$ING    originRequest: {<<: *a}\n$TAIL"
  "$ING    originRequest: {tls: {<<: *a}, noTLSVerify: true}\n$TAIL"
  "$ING    originRequest: {<<: [*a]}\n$TAIL"
  "$ING    originRequest:\n      &x <<: *a\n$TAIL"
  "$ING    originRequest:\n      list:\n        - {<<: *a}\n$TAIL"
  "$ING    originRequest: &x {<<: *a}\n$TAIL"
)
run_forms "M 条目块式" 'tunnel: 1111\n' "${entry_block_forms[@]}"

# --- M 顶层 originRequest 别名/合并 ---
top_forms=(
  "originRequest: *a\n$ING$TAIL"
  "originRequest: &x *a\n$ING$TAIL"
  "originRequest: !tag *a\n$ING$TAIL"
  "originRequest: &x !tag *a\n$ING$TAIL"
  "originRequest: !<tag:example.com,2020:foo> *a\n$ING$TAIL"
  "originRequest:\n  *a\n$ING$TAIL"
  "originRequest: &x\n  *a\n$ING$TAIL"
  "\"originRequest\": &x *a\n$ING$TAIL"
  "ORIGINREQUEST: *a\n$ING$TAIL"
  "originRequest:\n  <<: *a\n$ING$TAIL"
  "originRequest:\n  <<: [*a, *b]\n$ING$TAIL"
  "originRequest:\n  tls:\n    <<: *a\n$ING$TAIL"
  "originRequest:\n  tls: {<<: *a}\n$ING$TAIL"
  "originRequest: {<<: *a}\n$ING$TAIL"
  "originRequest: {tls: {<<: *a}}\n$ING$TAIL"
  "originRequest: &x\n  {<<: *a}\n$ING$TAIL"
  "$ING$TAIL"'originRequest: &x *a\n'
  "originRequest: &x *a\ningress:\n  - service: http_status:404\n"
  "originRequest:\n  <<: *a\ningress:\n  - service: http_status:404\n"
)
run_forms "M 顶层" 'tunnel: 1111\n' "${top_forms[@]}"

# --- M flow 条目 / ingress flow ---
flow_entry_forms=(
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, originRequest: *a}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, originRequest: &x *a}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, originRequest: {<<: *a}}\n  - service: http_status:404\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: *a}, {service: http_status:404}]\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: &x !tag *a}, {service: http_status:404}]\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {tls: {<<: *a}}}, {service: http_status:404}]\n'
  'ingress: [\n  {hostname: blog.example.com, service: http://localhost:3000, originRequest: &x *a},\n  {service: http_status:404}]\n'
  'ingress:\n  - {originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
)
run_forms "M flow条目" 'tunnel: 1111\n' "${flow_entry_forms[@]}"

# --- M flow 根顶层/条目 ---
flow_root_forms=(
  '{originRequest: *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: &x *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {<<: *a}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: *a}, {service: http_status:404}]}\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {<<: *a}}], originRequest: {noTLSVerify: true}}\n'
  '{originRequest: &x *a,\n  ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {<<: *a},\n  ingress: [{service: http_status:404}]}\n'
)
run_forms "M flow根" '' "${flow_root_forms[@]}"

# --- M proxyType 值空/前缀单独/别名 ---
# 条目块式子树
proxy_entry_forms=(
  "$ING    originRequest:\n      proxyType:\n$TAIL"
  "$ING    originRequest:\n      proxyType:\n        socks\n$TAIL"
  "$ING    originRequest:\n      proxyType: &x\n        socks\n$TAIL"
  "$ING    originRequest:\n      proxyType: !tag\n        socks\n$TAIL"
  "$ING    originRequest:\n      proxyType: &x !tag\n        socks\n$TAIL"
  "$ING    originRequest:\n      proxyType: !<tag:example.com,2020:foo>\n        socks\n$TAIL"
  "$ING    originRequest:\n      proxyType: &x # comment\n        socks\n$TAIL"
  "$ING    originRequest:\n      proxyType: *a\n$TAIL"
  "$ING    originRequest:\n      proxyType: &x *a\n$TAIL"
  "$ING    originRequest:\n      proxyType: !tag *a\n$TAIL"
  "$ING    originRequest: {proxyType:}\n$TAIL"
  "$ING    originRequest: {proxyType: *a}\n$TAIL"
  "$ING    originRequest: {proxyType: &x}\n$TAIL"
  "$ING    originRequest: {proxyType: &x *a}\n$TAIL"
  "$ING    originRequest: {proxyType:, noTLSVerify: true}\n$TAIL"
)
run_forms "M proxy条目" 'tunnel: 1111\n' "${proxy_entry_forms[@]}"
# 顶层块式/flow 子树
proxy_top_forms=(
  "originRequest:\n  proxyType:\n$ING$TAIL"
  "originRequest:\n  proxyType:\n    socks\n$ING$TAIL"
  "originRequest:\n  proxyType: &x\n    socks\n$ING$TAIL"
  "originRequest:\n  proxyType: &x !tag\n    socks\n$ING$TAIL"
  "originRequest:\n  proxyType: *a\n$ING$TAIL"
  "originRequest:\n  proxyType: &x *a\n$ING$TAIL"
  "originRequest: {proxyType:}\n$ING$TAIL"
  "originRequest: {proxyType: *a}\n$ING$TAIL"
  "originRequest: {proxyType: &x}\n$ING$TAIL"
  "originRequest: {proxyType: &x\n  socks}\n$ING$TAIL"
  "originRequest:\n  proxyType:\ningress:\n  - service: http_status:404\n"
)
run_forms "M proxy顶层" 'tunnel: 1111\n' "${proxy_top_forms[@]}"
# flow 条目 / ingress flow / flow 根
proxy_flow_forms=(
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, originRequest: {proxyType: *a}}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, originRequest: {proxyType:}}\n  - service: http_status:404\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {proxyType: &x *a}}, {service: http_status:404}]\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {proxyType: &x}}, {service: http_status:404}]\n'
)
run_forms "M proxyflow" 'tunnel: 1111\n' "${proxy_flow_forms[@]}"
proxy_root_forms=(
  '{originRequest: {proxyType: *a}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {proxyType:}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {proxyType: *a}}, {service: http_status:404}]}\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {proxyType: &x}}], tunnel: "1111"}\n'
)
run_forms "M proxyflow根" '' "${proxy_root_forms[@]}"
# proxy 间接形态须模式存在（socks-proxy）
# 或分类器无法判定，逐一明说不假干净已由
# 上四门覆盖；此处钉模式检出口径。
reset_base
printf 'tunnel: 1111\noriginRequest:\n  proxyType: *a\n%b%b' \
  "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
has "M proxy别名模式检出" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")" \
  "socks-proxy"
reset_base

# --- M 正向：锚点定义可见子树/引号字面/
# 注释/block scalar 内合并字样不误杀 ---
positive_forms=(
  "$ING    originRequest: &x {noTLSVerify: true}\n$TAIL"
  "$ING    originRequest: &x\n      noTLSVerify: true\n$TAIL"
  "$ING    originRequest:\n      note: \"<<: *a\"\n$TAIL"
  "$ING    originRequest:\n      note: test # <<: *a\n$TAIL"
  "$ING    originRequest:\n      note: |\n        <<: *a\n$TAIL"
  "$ING    originRequest: {note: \"<<: *a\"}\n$TAIL"
  "originRequest: &x {noTLSVerify: true}\n$ING$TAIL"
  "originRequest:\n  note: |\n    <<: *a\n$ING$TAIL"
  'other:\n  originRequest: *a\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'other:\n  originRequest:\n    <<: *a\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
)
form_no=0
for form in "${positive_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  # 白名单口径：锚点/flow/note/block/他段形态
  # 整类拒绝；top_keys 惰性不误报纵深不变
  has "M 正向$form_no 白名单拒绝" \
    "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
    "白名单外形态"
  check "M 正向$form_no top_keys干净" "" \
    "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "M 正向$form_no 面板白名单无法判定" 2 "$rc"
done
# proxyType 显式非 socks 值不误报模式
proxy_good_forms=(
  "originRequest:\n  proxyType: \"\"\n$ING$TAIL"
  "originRequest:\n  proxyType: null\n$ING$TAIL"
  "originRequest:\n  proxyType: http\n$ING$TAIL"
  "originRequest: {proxyType: \"*a\"}\n$ING$TAIL"
  "$ING    originRequest:\n      proxyType: \"\"\n$TAIL"
)
form_no=0
for form in "${proxy_good_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  check "M proxy正向$form_no top_keys干净" "" \
    "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  # 白名单口径：null/flow 形态面板无法判定，
  # 标准平标量/空引号仍可核实
  if _tsm_tunnel_whitelist_problem \
      "$TSM_CLOUDFLARED_CONF" >/dev/null; then
    check "M proxy正向$form_no 面板白名单无法判定" 2 "$rc"
  else
    check "M proxy正向$form_no 面板可核实" 1 "$rc"
  fi
done
reset_base

# --- 低危 面板文件不可打印控制字符 ---
# VT/FF/\x01 等 YAML 不可打印字符无论在
# 平标量/引号/注释/block scalar/flow/键
# 侧/行首，整文件作废不采信端口，known
# 为空常见端口 fail-closed 不关。
panel_ctrl_bad=(
  'note: a\013b\nserver:\n  port: 18080\n'
  'note: a\014b\nserver:\n  port: 18080\n'
  'note: a\001b\nserver:\n  port: 18080\n'
  'note: a\007b\nserver:\n  port: 18080\n'
  'note: a\010b\nserver:\n  port: 18080\n'
  'note: a\016b\nserver:\n  port: 18080\n'
  'note: a\037b\nserver:\n  port: 18080\n'
  'note: a\177b\nserver:\n  port: 18080\n'
  'note: "a\013b"\nserver:\n  port: 18080\n'
  "note: 'a\\014b'\nserver:\n  port: 18080\n"
  '# a\001b\nserver:\n  port: 18080\n'
  'note: test # a\013b\nserver:\n  port: 18080\n'
  'note: |\n  a\014b\nserver:\n  port: 18080\n'
  'note: |\n  a\001b\nserver:\n  port: 18080\n'
  'server: {note: "a\013b", port: 18080}\n'
  'server:\n  port: 18080 # a\037b\n'
  '\013server:\n  port: 18080\n'
  '\014\nserver:\n  port: 18080\n'
  'server:\n  port: 18080\nnote: a\000b\n'
  'no\001te: test\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_ctrl_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "低危 控制字符$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "低危 控制字符$form_no reason只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
  check "低危 控制字符$form_no known为空" "" \
    "$(tsm_setup_panel_known_ports)"
  check "低危 控制字符$form_no 常见端口fail-closed" 0 \
    "$(blocked_rc app.example.com 10086)"
done
# 正向：UTF-8 中文/CRLF/tab 引号注释不误杀
panel_ctrl_good=(
  '# 中文注释\nserver:\n  port: 18080\n'
  'note: "中文"\nserver:\n  port: 18080\n'
  'server:\r\n  port: 18080\r\n'
  'note: "a\tb"\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_ctrl_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "低危 控制正向$form_no 仍采信" 18080 \
    "$(tsm_setup_panel_config_ports)"
  check "低危 控制正向$form_no 无reason" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
reset_base

# --- 低危 顶层 originRequest 未闭合/粘连 ---
# 未闭合 flow（EOF/吞 ingress/嵌套/引号/
# 前缀）与粘连 flow（前缀粘连/尾随垃圾/
# 冒号粘连/flow 根）打标记分类器无法
# 判定，四门同拒绝 add 文件不变。
top_unclosed_forms=(
  "$ING$TAIL"'originRequest: {noTLSVerify: true\n'
  "originRequest: {noTLSVerify: true\n$ING$TAIL"
  "originRequest: {tls: {x: 1}\n$ING$TAIL"
  "originRequest: {list: [1, 2}\n$ING$TAIL"
  'originRequest: {note: "x}\n'
  "originRequest: &x {noTLSVerify: true\n$ING$TAIL"
  "originRequest: &x !tag {noTLSVerify: true\n$ING$TAIL"
  "originRequest: !<tag:example.com,2020:foo> {noTLSVerify: true\n$ING$TAIL"
  "originRequest: &x{noTLSVerify: true}\n$ING$TAIL"
  "originRequest: !tag{noTLSVerify: true}\n$ING$TAIL"
  "originRequest: !<tag:example.com,2020:foo>{noTLSVerify: true}\n$ING$TAIL"
  "originRequest: &x !tag{noTLSVerify: true}\n$ING$TAIL"
  "originRequest: {noTLSVerify: true}garbage\n$ING$TAIL"
  "originRequest: {noTLSVerify: true} {bastionMode: true}\n$ING$TAIL"
  "originRequest: {noTLSVerify: true},\n$ING$TAIL"
  "originRequest:{noTLSVerify: true}\n$ING$TAIL"
)
form_no=0
for form in "${top_unclosed_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  four_gates_reject "低危 顶层未闭合粘连$form_no"
done
flow_root_unclosed_forms=(
  '{originRequest: &x{noTLSVerify: true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {noTLSVerify: true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n'
  '{originRequest: {noTLSVerify: true}garbage, ingress: [{service: http_status:404}]}\n'
)
form_no=0
for form in "${flow_root_unclosed_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf '%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  four_gates_reject "低危 flow根未闭合粘连$form_no"
done
# 正向：顶层跨行闭合 flow 无模式键不误报，
# 尾随注释/空格合法。
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
originRequest: {noTLSVerify: true,
  connectTimeout: 30s} # comment
ingress:
  - service: http_status:404
EOF
has "低危 顶层跨行flow白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
check "低危 正向顶层跨行闭合top_keys干净" "" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
# 注：顶层跨行 flow 改写门既有口径仍拒绝
# （只认生成器形态），此处只钉分类器/模式/
# 面板不误报，不放宽改写门。
tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
  >/dev/null 2>&1; rc=$?
check "低危 顶层跨行flow面板白名单无法判定" 2 "$rc"
reset_base

# 文档同步
has "文档52 README条目" "$(cat README.md)" "第五十二轮"
has "文档52 README.en条目" "$(cat README.en.md)" "Round 52"
has "文档52 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十二轮"
has "文档52 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十二轮"
has "文档52 check登记" "$(cat tests/check.sh)" "test-round52.sh"
has "文档52 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
