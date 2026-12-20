#!/usr/bin/env bash
# 第五十六轮回归：第55轮复审0高3中
# （注释/引号状态机整类：跨行引号闭合行
# # 吞模式键、注释-only 值误杀、平标量
# 中段指示符误开引号）。全部 stub fixture，
# 不碰真机。
# stub fixture，不碰真机。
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

clean_form() { # $1=标签：分类器/top_keys干净、面板可核实
  check "$1 分类器干净" "" \
    "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")"
  check "$1 top_keys干净" "" \
    "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "$1 面板可核实" 1 "$rc"
}
unsupported_rc() {
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; echo $?
}

run_clean() { # $1=标签 $2=前缀 其余=形态
  local label=$1 prefix=$2 form form_no=0
  shift 2
  for form in "$@"; do
    form_no=$((form_no + 1))
    reset_base
    printf '%b%b' "$prefix" "$form" >"$TSM_CLOUDFLARED_CONF"
    clean_form "$label$form_no"
  done
  reset_base
}
DEF='defaults: &a {proxyType: socks}\n'

# 干净形态加强：危险门亦须干净（rc=1）。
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
panel_hit_form() { # $1=标签：面板命中 rc=0 且危险门拒绝
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "$1 面板命中" 0 "$rc"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 危险门拒绝" 0 "$rc"
}

# --- M-1 跨行引号闭合行 # 吞模式键 ---
# 子键层级（tls/caPool/任意嵌套/直属）×
# 引号类型 × 闭合行形态（# 后模式键/合并
# 键/转义键/普通键后模式键/显式键/引号键）
# × 模式键位置（闭合行后/前/同行）× 位置
# （顶层块子树/顶层 flow/条目块子树/flow
# 条目/ingress flow 数组/flow 根）。
m1_forms=(
  "originRequest:\n  tls: {note: \"a\n # b\", proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\", bastionMode: true\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: 'a\n # b', proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  caPool: {note: \"a\n # b\", proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  x: {y: {note: \"a\n # b\", proxyType: socks\n  }}\n$ING$TAIL"
  "originRequest: {note: \"a\n # b\", proxyType: socks\n}\n$ING$TAIL"
  "originRequest: {note: 'a\n # b', bastionMode: true\n}\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\", connectTimeout: 30s, proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {proxyType: socks, note: \"a\n # b\"\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\", proxyType: socks, x: \"c\n # d\"\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\", ? proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\", \"proxyType\": socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a \\\" # b\n # c\", proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: 'a '' # b\n # c', bastionMode: true\n  }\n$ING$TAIL"
  "$ING    originRequest:\n      tls: {note: \"a\n # b\", proxyType: socks\n      }\n$TAIL"
  "$ING    originRequest: {note: \"a\n # b\", bastionMode: true\n    }\n$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {tls: {note: "a\n # b", proxyType: socks\n}}}, {service: http_status:404}]\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {note: "a\n # b", proxyType: socks\n}}, {service: http_status:404}]\n'
)
run_forms "M-1 跨行引号闭合" 'tunnel: 1111\n' \
  "${m1_forms[@]}"
m1_indirect_forms=(
  "originRequest:\n  tls: {note: \"a\n # b\", <<: *a\n  }\n$ING$TAIL"
  'originRequest:\n  tls: {note: "a\n # b", "proxy\\u0054ype": socks\n  }\n'"$ING$TAIL"
)
run_forms "M-1 闭合行合并转义" "tunnel: 1111\n$DEF" \
  "${m1_indirect_forms[@]}"
m1_root_forms=(
  '{originRequest: {note: "a\n # b", proxyType: socks\n}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {tls: {note: "a\n # b", bastionMode: true\n}}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {note: "a\n # b", proxyType: socks\n}}, {service: http_status:404}]}\n'
)
run_forms "M-1 flow根跨行引号" '' "${m1_root_forms[@]}"

# M-1 防误杀：跨行引号 note 含 # 与模式
# 字样但无真模式键、block scalar 内字样
# 惰性、闭合行只有普通键，均干净。
m1_good_forms=(
  "originRequest:\n  tls: {note: \"a\n # proxyType: socks bastionMode: true\", connectTimeout: 30s\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: 'a\n # proxyType: socks', connectTimeout: 30s\n  }\n$ING$TAIL"
  "originRequest: {note: \"a\n # b\", connectTimeout: 30s\n}\n$ING$TAIL"
  "originRequest:\n  note: |\n    # proxyType: socks\n    bastionMode: true\n  connectTimeout: 30s\n$ING$TAIL"
  "$ING    originRequest:\n      note: |\n        # proxyType: socks\n      connectTimeout: 30s\n$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\"\n  }\n$ING$TAIL"
  "note: \"a\n # b\"\n$ING$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}]\n'
)
run_clean "M-1正向" 'tunnel: 1111\n' "${m1_good_forms[@]}"
m1_good_root=(
  '{originRequest: {note: "a\n # proxyType: socks", connectTimeout: 30s\n}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_clean "M-1正向 flow根" '' "${m1_good_root[@]}"

# --- M-2 注释-only 值误杀残余 ---
# 顶层各键/条目 - 后/条目字段值后/flow 内
# 逗号后注释行，注释-only 按空处理。
m2_good_forms=(
  "ingress: # routes\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "ingress: #routes\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - # route\n    service: http_status:404\n"
  "ingress:\n  - # route\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "ingress: # routes\n  - # first\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - # last\n    service: http_status:404\n"
  "tunnel: # c\ncredentials-file: # c\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "warp-routing: # c\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "originRequest: # c\n  connectTimeout: 30s\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: # c\n    originRequest: # c\n      connectTimeout: # c\n      noTLSVerify: true\n  - service: http_status:404\n"
  "originRequest: {connectTimeout: 30s, # c\n  noTLSVerify: true}\n$ING$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000}, # c\n  {service: http_status:404}]\n'
)
run_clean "M-2正向" 'tunnel: 1111\n' "${m2_good_forms[@]}"
m2_good_root=(
  '{tunnel: x, # c\n  ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {connectTimeout: 30s, # c\n  noTLSVerify: true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_clean "M-2正向 flow根" '' "${m2_good_root[@]}"
# ingress 注释-only 段 unsupported 亦干净
reset_base
printf 'tunnel: 1111\ningress: # routes\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-2 ingress注释 unsupported干净" 1 "$(unsupported_rc)"
reset_base
printf 'tunnel: 1111\ningress:\n  - # route\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-2 条目注释 unsupported白名单拒绝" 0 "$(unsupported_rc)"
reset_base

# M-2 防漏：注释-only 后真危险内容仍检出
reset_base
printf 'tunnel: 1111\ningress: # c\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-2 ingress注释后管理路由"
reset_base
printf 'tunnel: 1111\ningress:\n  - # route\n    hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-2 条目注释后管理路由"
reset_base
m2_reject_forms=(
  "ingress: # c\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n      proxyType: socks\n  - service: http_status:404\n"
  "warp-routing: # c\n  enabled: true\n$ING$TAIL"
  "url: # c\n  http://localhost:3000\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s, # c\n  proxyType: socks}\n$ING$TAIL"
  "ingress:\n  - # route\n    hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: # c\n      bastionMode: true\n  - service: http_status:404\n"
)
run_forms "M-2防漏" 'tunnel: 1111\n' "${m2_reject_forms[@]}"

# --- M-3 平标量中段指示符误开引号 ---
# 指示符 × 位置（块式平标量中段/flow 内
# 中段/顶层值/条目 origin）× 引号类型：
# 中段引号是字面，# 后模式字样在注释内，
# 不误报。块式变体整类枚举。
m3_block_notes=(
  'a- "b' 'a{ "b' 'a[ "b' 'a, "b' 'a? "b'
  'hello - "x' 'a-"b' 'a:"b' '?foo "b' '-foo "b'
  'a} "b' 'a] "b' 'a& "b' 'a! "b' 'a* "b'
  "a- 'b" "a{ 'b" "hello - 'x" "a:'b"
)
m3_good_forms=()
for _n in "${m3_block_notes[@]}"; do
  m3_good_forms+=("originRequest:\n  note: $_n # , proxyType: socks\n  connectTimeout: 30s\n$ING$TAIL")
done
m3_good_forms+=(
  "originRequest: {note: a- \"b # , proxyType: socks\n}\n$ING$TAIL"
  "originRequest: {note: a:\"b # , proxyType: socks\n}\n$ING$TAIL"
  "originRequest: {note: hello - \"x # , bastionMode: true\n}\n$ING$TAIL"
  "originRequest: {note: a-\"b # , proxyType: socks\n}\n$ING$TAIL"
  "originRequest: {note: a- 'b # , proxyType: socks\n}\n$ING$TAIL"
  "$ING    originRequest:\n      note: a- \"b # , proxyType: socks\n      connectTimeout: 30s\n$TAIL"
  "originRequest: {note: a- \"b # , <<: *a\n}\n$ING$TAIL"
  "$ING    originRequest:\n      note: a- \"b # , <<: *a\n      connectTimeout: 30s\n$TAIL"
  "note: a{ \"b # c\n$ING$TAIL"
  "note: a[ \"b # c\n$ING$TAIL"
  "note: a- \"b # , url: http://localhost:3000\n$ING$TAIL"
)
run_clean "M-3正向" 'tunnel: 1111\n' "${m3_good_forms[@]}"
m3_good_root=(
  '{note: a- "b # , url: http://localhost:3000\n, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{note: a:"b # , token: x\n, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{note: hello - "x # , warp-routing: true\n, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_clean "M-3正向 flow根" '' "${m3_good_root[@]}"
# 顶层平标量中段 { 不吞后续管理路由
reset_base
printf 'tunnel: 1111\nnote: a{ "b # c\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-3 顶层中段括号后管理路由"
reset_base

# M-3 防反向藏匿：真标量起始引号内 # 不
# 剥、注释外真模式键/顶层键仍检出、引号
# 反转藏匿保持拒绝。
m3_reject_forms=(
  'originRequest: {note: "a # b", proxyType: socks}\n'"$ING$TAIL"
  "originRequest: {note: 'a # b', bastionMode: true}\n$ING$TAIL"
  'originRequest: {note: &a "x # y", proxyType: socks}\n'"$ING$TAIL"
  'originRequest: {note: !mytag "x # y", proxyType: socks}\n'"$ING$TAIL"
  "originRequest:\n  note: a- \"b # c\n  proxyType: socks\n$ING$TAIL"
  'originRequest: {note: a- "b", proxyType: socks}\n'"$ING$TAIL"
  "originRequest:\n  - {note: \"a # b\", proxyType: socks}\n$ING$TAIL"
  'originRequest: {? "proxyType": socks}\n'"$ING$TAIL"
  'originRequest: {note: "a, proxyType: socks, b: "c"}\n'"$ING$TAIL"
  "$ING    originRequest: &a{noTLSVerify: true,\n      bastionMode: true}\n$TAIL"
  "$ING    originRequest: !tag{noTLSVerify: true,\n      bastionMode: true}\n$TAIL"
  "$ING    originRequest: !<tag:example.com,2020:foo>{noTLSVerify: true,\n      bastionMode: true}\n$TAIL"
)
run_forms "M-3防藏匿" 'tunnel: 1111\n' \
  "${m3_reject_forms[@]}"
m3_reject_root=(
  '{note: a"b, url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{note: "a # b", url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{a: b"c, url: http://localhost:3000, d: e"f, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  "{a: b'c, token: y, d: e'f, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n"
)
run_forms "M-3防藏匿 flow根" '' "${m3_reject_root[@]}"

# --- 低危：originRequest flow 闭合+注释后
# 缩进 garbage 尾随（非法配置）fail-closed
low_forms=(
  "originRequest: {connectTimeout: 30s} # c\n  garbage\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s}\n  garbage\n$ING$TAIL"
  "originRequest: {\n  connectTimeout: 30s} # c\n  garbage\n$ING$TAIL"
  "$ING    originRequest: {connectTimeout: 30s} # c\n      garbage\n$TAIL"
  "originRequest:\n  tls: {connectTimeout: 30s} # c\n    garbage\n$ING$TAIL"
)
run_forms "低危 flow闭合尾随" 'tunnel: 1111\n' \
  "${low_forms[@]}"
low_good_forms=(
  "originRequest: {connectTimeout: 30s} # c\n$ING$TAIL"
  "originRequest:\n  tls: {connectTimeout: 30s} # c\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: hello\n    world\n  connectTimeout: 30s\n$ING$TAIL"
)
run_clean "低危正向" 'tunnel: 1111\n' "${low_good_forms[@]}"

# 文档同步
has "文档56 README条目" "$(cat README.md)" "第五十六轮"
has "文档56 README.en条目" "$(cat README.en.md)" "Round 56"
has "文档56 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十六轮"
has "文档56 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十六轮"
has "文档56 check登记" "$(cat tests/check.sh)" "test-round56.sh"
has "文档56 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
