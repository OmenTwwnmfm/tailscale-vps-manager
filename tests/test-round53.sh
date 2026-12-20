#!/usr/bin/env bash
# 第五十三轮回归：第52轮复审0高2中2低
# （flow 条目显式键 originRequest/合并键；
# origin 子树模式键显式键分行与转义键；
# 面板 C1/U+FFFE/U+FFFF/无效 UTF-8 整
# 文件作废；非法锚点名/序列显式合并分行/
# flow 闭合尾随垃圾 fail-closed）。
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

clean_form() { # 白名单口径：内干净、外全门拒绝
  local wl cls
  wl=$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")
  cls=$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")
  if [[ -n $wl ]]; then
    check "$1 白名单外分类器拒绝" 1 \
      "$([[ $cls == *白名单外形态* ]] && echo 1 || echo 0)"
    check "$1 白名单外行号提示" 1 \
      "$([[ $wl == 第*行* ]] && echo 1 || echo 0)"
    tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
      >/dev/null 2>&1; rc=$?
    check "$1 白名单外面板不干净" 1 "$((rc != 1))"
    tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
      >/dev/null 2>&1; rc=$?
    check "$1 白名单外危险门拒绝" 0 "$rc"
    tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
      >/dev/null 2>&1; rc=$?
    check "$1 白名单外unsupported拒绝" 0 "$rc"
  else
    check "$1 分类器干净" "" "$cls"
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
  fi
}
unsupported_rc() {
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; echo $?
}

# --- M-1 flow 条目显式键 originRequest/合并 ---
m1_forms=(
  'ingress:\n  - {? originRequest : *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {? << : *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress: [{? originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n'
  'ingress: [{? <<: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n'
  'ingress:\n  - {?originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {?<<: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, ? originRequest: *a}\n  - service: http_status:404\n'
  'ingress:\n  - {? originRequest: {<<: *a}, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {? originRequest: {proxyType: socks}, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {? originRequest: {bastionMode: true}, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {? &b originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
)
run_forms "M-1 flow条目显式" 'tunnel: 1111\n' "${m1_forms[@]}"
m1_root_forms=(
  '{ingress: [{? originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ingress: [{? <<: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  # 对照已挡：flow 根显式键 originRequest
  '{? originRequest : *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1 flow根显式" '' "${m1_root_forms[@]}"
# 对照已挡：块式条目显式键分行、flow 条目
# 锚点/标签键 originRequest
m1_blocked_forms=(
  "$ING    ? originRequest\n    : *a\n$TAIL"
  'ingress:\n  - {&b originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {!tag originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
)
run_forms "M-1 对照已挡" 'tunnel: 1111\n' "${m1_blocked_forms[@]}"
# 显式键 path/可见 originRequest：unsupported
# 认显式键形态拒绝，分类器/面板不误报
reset_base
printf 'tunnel: 1111\ningress:\n  - {? path: /x, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1 显式path unsupported拒绝" 0 "$(unsupported_rc)"
clean_form "M-1 显式path"
reset_base
printf 'tunnel: 1111\ningress:\n  - {? originRequest: {noTLSVerify: true}, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1 显式origin可见 unsupported拒绝" 0 "$(unsupported_rc)"
clean_form "M-1 显式origin可见"
reset_base
printf 'tunnel: 1111\ningress: [{?path: /x, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1 显式path无空格 unsupported拒绝" 0 "$(unsupported_rc)"
clean_form "M-1 显式path无空格"
# 正向：值含 ?（URL query/引号）不误剥误杀；
# 显式键 hostname/service 正常解析
m1_good_forms=(
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000/?x=1&y=2}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000/path?next=/a?b\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: "blog.example.com", service: "http://localhost:3000/?a=b"}\n  - service: http_status:404\n'
  'ingress:\n  - {? hostname: blog.example.com, ? service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: "blog?.example.com", service: http://localhost:3000}\n  - service: http_status:404\n'
)
form_no=0
for form in "${m1_good_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-1 正向$form_no"
  # 白名单口径：flow/显式键形态 unsupported 拒绝，
  # 标准块式（query 值）干净
  if _tsm_tunnel_whitelist_problem \
      "$TSM_CLOUDFLARED_CONF" >/dev/null; then
    check "M-1 正向$form_no unsupported白名单拒绝" 0 \
      "$(unsupported_rc)"
  else
    check "M-1 正向$form_no unsupported干净" 1 \
      "$(unsupported_rc)"
  fi
done
reset_base
printf 'tunnel: 1111\ningress:\n  - {? hostname: blog.example.com, ? service: http://localhost:3000/?x=1}\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
has "M-1 显式键路由解析" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")" \
  "blog.example.com"
reset_base

# --- M-2 origin 子树显式键分行（模式键） ---
m2_entry_split=(
  "$ING    originRequest:\n      ? proxyType\n      : socks\n$TAIL"
  "$ING    originRequest:\n      ? proxyType\n      : *a\n$TAIL"
  "$ING    originRequest:\n      ? proxyType\n      :\n$TAIL"
  "$ING    originRequest:\n      ? bastionMode\n      : true\n$TAIL"
  "$ING    originRequest:\n      ? bastionMode\n      : *a\n$TAIL"
  "$ING    originRequest:\n      ? bastionMode\n      :\n$TAIL"
)
run_forms "M-2 条目显式分行" 'tunnel: 1111\n' "${m2_entry_split[@]}"
m2_top_split=(
  "originRequest:\n  ? proxyType\n  : socks\n$ING$TAIL"
  "originRequest:\n  ? proxyType\n  :\n$ING$TAIL"
  "originRequest:\n  ? bastionMode\n  : true\n$ING$TAIL"
  "originRequest:\n  ? bastionMode\n  : *a\n$ING$TAIL"
  "originRequest: {? proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {\n  ? bastionMode\n  : true}\n$ING$TAIL"
  "$ING    originRequest:\n      list:\n        - ? proxyType\n          : socks\n$TAIL"
)
run_forms "M-2 顶层显式分行" 'tunnel: 1111\n' "${m2_top_split[@]}"
m2_root_split=(
  '{originRequest: {? proxyType\n  : socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-2 flow根显式分行" '' "${m2_root_split[@]}"
# --- M-2 origin 子树转义键（模式键） ---
# 注意：printf %b 会把 \u0054 展开成 T，须
# 双写反斜杠让文件里留下字面转义序列。
m2_entry_esc=(
  "$ING"'    originRequest:\n      "proxy\\u0054ype": socks\n'"$TAIL"
  "$ING"'    originRequest:\n      "proxy\\u0054ype": *a\n'"$TAIL"
  "$ING"'    originRequest:\n      "bastion\\u004dode": true\n'"$TAIL"
  "$ING"'    originRequest: {"proxy\\u0054ype": socks}\n'"$TAIL"
  "$ING"'    originRequest: {"bastion\\u004dode": true}\n'"$TAIL"
  "$ING"'    originRequest:\n      tls:\n        "proxy\\u0054ype": socks\n'"$TAIL"
)
run_forms "M-2 条目转义键" 'tunnel: 1111\n' "${m2_entry_esc[@]}"
m2_top_esc=(
  'originRequest:\n  "proxy\\u0054ype": socks\n'"$ING$TAIL"
  'originRequest:\n  "proxy\\u0054ype": *a\n'"$ING$TAIL"
  'originRequest:\n  "bastion\\u004dode": true\n'"$ING$TAIL"
  'originRequest: {"proxy\\u0054ype": socks}\n'"$ING$TAIL"
  'originRequest: {"bastion\\u004dode": true}\n'"$ING$TAIL"
  'originRequest:\n  "proxy\\x54ype": socks\n'"$ING$TAIL"
)
run_forms "M-2 顶层转义键" 'tunnel: 1111\n' "${m2_top_esc[@]}"
m2_flow_esc=(
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, originRequest: {"proxy\\u0054ype": socks}}\n  - service: http_status:404\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {"bastion\\u004dode": true}}, {service: http_status:404}]\n'
)
run_forms "M-2 flow转义键" 'tunnel: 1111\n' "${m2_flow_esc[@]}"
m2_root_esc=(
  '{originRequest: {"proxy\\u0054ype": socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {"proxy\\u0054ype": socks}}, {service: http_status:404}]}\n'
)
run_forms "M-2 flow根转义键" '' "${m2_root_esc[@]}"
# 对照已挡：显式键同行、引号键、锚点键空值
# 跨行、转义 originRequest 键本身
m2_blocked=(
  "$ING    originRequest:\n      ? proxyType : *a\n$TAIL"
  "$ING    originRequest:\n      \"proxyType\": *a\n$TAIL"
  "$ING    originRequest:\n      &x proxyType:\n        socks\n$TAIL"
  "$ING"'    "origin\\u0052equest": *a\n'"$TAIL"
  'originRequest:\n  ? bastionMode : true\n'"$ING$TAIL"
  '"origin\\u0052equest": *a\n'"$ING$TAIL"
)
run_forms "M-2 对照已挡" 'tunnel: 1111\n' "${m2_blocked[@]}"
# 正向：正常 origin 子树不打标记
m2_good=(
  "$ING    originRequest:\n      proxyType: \"\"\n      connectTimeout: 30s\n      noTLSVerify: true\n$TAIL"
  "originRequest:\n  proxyType: http\n  connectTimeout: 30s\n$ING$TAIL"
  "$ING    originRequest: {connectTimeout: 30s, noTLSVerify: true}\n$TAIL"
  "originRequest: {proxyType: \"\", bastionMode: false}\n$ING$TAIL"
  "$ING    originRequest:\n      note: \"proxyType: socks\"\n$TAIL"
  "originRequest:\n  bastionMode: false\n  connectTimeout: 30s\n$ING$TAIL"
)
form_no=0
for form in "${m2_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-2 正向$form_no"
done
reset_base

# --- L-1 面板 C1/非字符/无效 UTF-8 ---
# 真实字节构造（printf 八进制转义）：C1
# U+0080/U+0085(NEL)/U+009F、U+FFFE/
# U+FFFF、LS/PS、\xff、裸续字节、overlong、
# 代理区编码、超范围、截断序列，整文件
# 作废+reason，known 为空 fail-closed 不关。
panel_utf8_bad=(
  'note: a\302\200b\nserver:\n  port: 18080\n'
  'note: a\302\205b\nserver:\n  port: 18080\n'
  'note: a\302\237b\nserver:\n  port: 18080\n'
  '# a\302\205b\nserver:\n  port: 18080\n'
  'note: "a\302\237b"\nserver:\n  port: 18080\n'
  'note: |\n  a\302\200b\nserver:\n  port: 18080\n'
  'note: a\357\277\276b\nserver:\n  port: 18080\n'
  'note: a\357\277\277b\nserver:\n  port: 18080\n'
  'note: a\342\200\250b\nserver:\n  port: 18080\n'
  'note: a\342\200\251b\nserver:\n  port: 18080\n'
  'note: a\377b\nserver:\n  port: 18080\n'
  'note: a\200b\nserver:\n  port: 18080\n'
  'note: a\300\257b\nserver:\n  port: 18080\n'
  'note: a\301\277b\nserver:\n  port: 18080\n'
  'note: a\340\200\257b\nserver:\n  port: 18080\n'
  'note: a\355\240\200b\nserver:\n  port: 18080\n'
  'note: a\364\220\200\200b\nserver:\n  port: 18080\n'
  'note: a\365\200\200\200b\nserver:\n  port: 18080\n'
  'note: a\344\270\nserver:\n  port: 18080\n'
  'server:\n  port: 18080\nnote: a\344'
  'server:\n  port: 18080 # a\377b\n'
  'server: {note: "a\302\205b", port: 18080}\n'
)
form_no=0
for form in "${panel_utf8_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "L-1 坏字节$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "L-1 坏字节$form_no reason只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
  check "L-1 坏字节$form_no known为空" "" \
    "$(tsm_setup_panel_known_ports)"
  check "L-1 坏字节$form_no 常见端口fail-closed" 0 \
    "$(blocked_rc app.example.com 10086)"
done
# 多文件任一坏整集作废（两序）
reset_base; panel_stopped
printf 'server:\n  port: 18080\n' >"$TSM_STATE/panel/good.yaml"
printf 'note: a\302\205b\nserver:\n  port: 18081\n' \
  >"$TSM_STATE/panel/bad.yaml"
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/good.yaml:$TSM_STATE/panel/bad.yaml
check "L-1 多文件好坏整集作废" "" "$(tsm_setup_panel_config_ports)"
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/bad.yaml:$TSM_STATE/panel/good.yaml
check "L-1 多文件坏好整集作废" "" "$(tsm_setup_panel_config_ports)"
rm -f "$TSM_STATE/panel/good.yaml" "$TSM_STATE/panel/bad.yaml"
# 正向：中文/emoji/NBSP/U+FFFD/省略号/
# 文件头与中间 BOM/CRLF 不误杀
panel_utf8_good=(
  '# 中文注释\nserver:\n  port: 18080\n'
  'note: "中文 \360\237\230\200"\nserver:\n  port: 18080\n'
  'note: "a\302\240b"\nserver:\n  port: 18080\n'
  'note: "a\357\277\275b"\nserver:\n  port: 18080\n'
  'note: "a\342\200\246b"\nserver:\n  port: 18080\n'
  '\357\273\277server:\n  port: 18080\n'
  'note: a\357\273\277b\nserver:\n  port: 18080\n'
  'note: test\n\357\273\277server:\n  port: 18080\n'
  'server:\r\n  port: 18080\r\n'
)
form_no=0
for form in "${panel_utf8_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "L-1 正向$form_no 仍采信" 18080 \
    "$(tsm_setup_panel_config_ports)"
  check "L-1 正向$form_no 无reason" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
reset_base

# --- L-2 非法锚点名（origin 相关形态） ---
l2_anchor_forms=(
  "originRequest: &b.x *a\n$ING$TAIL"
  "$ING    originRequest: &b.x *a\n$TAIL"
  "originRequest: &b.x\n  proxyType: socks\n$ING$TAIL"
  "$ING    originRequest: &b.x\n      proxyType: socks\n$TAIL"
  "originRequest: &b.x\n  noTLSVerify: true\n$ING$TAIL"
  "$ING    originRequest:\n      &b.x <<: *a\n$TAIL"
  "originRequest:\n  &b.x <<: *a\n$ING$TAIL"
  'ingress:\n  - {&b.x originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress: [{&b.x originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n'
  "originRequest: &b*x *a\n$ING$TAIL"
  "originRequest: !tag &b.x *a\n$ING$TAIL"
  "originRequest: &b.x !tag *a\n$ING$TAIL"
  "$ING    originRequest:\n      &b.x proxyType: socks\n$TAIL"
  "&b.x originRequest: *a\n$ING$TAIL"
  "$ING    originRequest: &b.x {noTLSVerify: true}\n$TAIL"
)
run_forms "L-2 非法锚点" 'tunnel: 1111\n' "${l2_anchor_forms[@]}"
# 非 ASCII 锚点名（go-yaml 只许 [A-Za-z0-9_-]）
reset_base
printf 'tunnel: 1111\noriginRequest: &锚点 *a\n%b%b' \
  "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
four_gates_reject_indirect "L-2 非ASCII锚点"
l2_root_anchor=(
  '{&b.x originRequest: *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{&b.x originRequest: {noTLSVerify: true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "L-2 flow根非法锚点" '' "${l2_root_anchor[@]}"
# --- L-2 origin 子树序列显式合并 ---
l2_seq_merge=(
  "$ING    originRequest:\n      list:\n        - ? <<\n          : *a\n$TAIL"
  "$ING    originRequest:\n      list:\n        - ? <<: *a\n$TAIL"
  "originRequest:\n  list:\n    - ? <<\n      : *a\n$ING$TAIL"
)
run_forms "L-2 序列显式合并" 'tunnel: 1111\n' "${l2_seq_merge[@]}"
# --- L-2 flow 闭合后尾随垃圾 ---
l2_trailing_root=(
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}garbage\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]} garbage\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}]}garbage\n'
  '&a {ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}garbage\n'
)
run_forms "L-2 flow根尾随" '' "${l2_trailing_root[@]}"
l2_trailing_forms=(
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]garbage\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000}garbage\n  - service: http_status:404\n'
)
run_forms "L-2 flow尾随" 'tunnel: 1111\n' "${l2_trailing_forms[@]}"
# 正向：合法锚点名/尾随注释不误杀
l2_good=(
  "$ING    originRequest: &b {noTLSVerify: true}\n$TAIL"
  "originRequest: &my-anchor_1\n  connectTimeout: 30s\n$ING$TAIL"
  "$ING    originRequest: &my-anchor_1\n      connectTimeout: 30s\n$TAIL"
  "$ING    originRequest:\n      note: &b hello\n$TAIL"
)
form_no=0
for form in "${l2_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  clean_form "L-2 正向$form_no"
done
reset_base
printf '{ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]} # comment\n' \
  >"$TSM_CLOUDFLARED_CONF"
clean_form "L-2 flow根尾随注释"
reset_base
printf 'tunnel: 1111\ningress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}] # comment\n' \
  >"$TSM_CLOUDFLARED_CONF"
clean_form "L-2 ingress flow尾随注释"
check "L-2 ingress flow尾随注释 unsupported白名单拒绝" 0 \
  "$(unsupported_rc)"
reset_base

# 文档同步
has "文档53 README条目" "$(cat README.md)" "第五十三轮"
has "文档53 README.en条目" "$(cat README.en.md)" "Round 53"
has "文档53 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十三轮"
has "文档53 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十三轮"
has "文档53 check登记" "$(cat tests/check.sh)" "test-round53.sh"
has "文档53 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
