#!/usr/bin/env bash
# 第五十五轮回归：第54轮复审0高2中
# （跨行 flow 缓冲注释处理同根：合并键/
# 显式键分行/转义键 token 间注释漏检，
# 引号内 # 被行式剥离截断同类）。全部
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

# --- M-1′′ 合并键注释形 ---
# ?/修饰/<< 与冒号之间注释（? 后、修饰后、
# 修饰间、<< 后、冒号前独立行、值前、闭合
# 前）× 注释形态（# 后无空格/制表符/CRLF/
# 含引号括号冒号字样）：顶层 origin 跨行
# flow、嵌套 tls、第二字段、块式子树 tls、
# 条目内、flow 条目、flow 根同口径拒绝。
m1_forms=(
  "originRequest: {?<< # c\n  : *a}\n$ING$TAIL"
  "originRequest: {? << # c\n  : *a}\n$ING$TAIL"
  "originRequest: {? &b << # c\n  : *a}\n$ING$TAIL"
  "originRequest: {? !mytag << # c\n  : *a}\n$ING$TAIL"
  "originRequest: {?<<\n  # c\n  : *a}\n$ING$TAIL"
  "originRequest: {? # c\n  <<: *a}\n$ING$TAIL"
  "originRequest: {? &b # c\n  <<: *a}\n$ING$TAIL"
  "originRequest: {? &b # c\n  !mytag << # c\n  : *a}\n$ING$TAIL"
  "originRequest: {?<< #c\n  : *a}\n$ING$TAIL"
  "originRequest: {?<< #\tc\n  : *a}\n$ING$TAIL"
  "originRequest: {?<< # c\r\n  : *a}\n$ING$TAIL"
  'originRequest: {?<< # " } : proxyType: socks\n  : *a}\n'"$ING$TAIL"
  "originRequest: {?<<: # c\n  *a}\n$ING$TAIL"
  "originRequest: {?<<: *a # c\n  }\n$ING$TAIL"
  "originRequest: {tls: {?<< # c\n    : *a}}\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s, x: {?<< # c\n    : *a}}\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s, ?<< # c\n    : *a}\n$ING$TAIL"
  "originRequest:\n  tls: {?<< # c\n    : *a}\n$ING$TAIL"
  "originRequest:\n  tls: # c\n    {?<< # c\n      : *a}\n$ING$TAIL"
  "$ING    originRequest: {?<< # c\n      : *a}\n$TAIL"
  "$ING    originRequest:\n      tls: {?<< # c\n        : *a}\n$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {?<< # c\n    : *a}}, {service: http_status:404}]\n'
  "originRequest:\n  ? << # c\n  : *a\n$ING$TAIL"
)
run_forms "M-1′′ 合并注释" "tunnel: 1111\n$DEF" \
  "${m1_forms[@]}"
m1_root_forms=(
  '{originRequest: {?<< # c\n    : *a}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{defaults: &a {proxyType: socks}, ?<< # c\n    : *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ # c\n  originRequest: {?<< # c\n    : *a}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1′′ flow根合并注释" '' "${m1_root_forms[@]}"

# --- M-2′′ 显式键分行注释形 ---
# ?/修饰与键之间、键与冒号之间注释 ×
# proxyType/bastionMode/普通字段/转义键，
# 顶层/嵌套/第二字段/块式子树/条目/flow
# 条目/flow 根同口径整段无法判定。
m2_forms=(
  "originRequest: {? # c\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? &b # c\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? !mytag # c\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? &b # c\n  !mytag proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? !mytag # c\n  &b bastionMode\n  : true}\n$ING$TAIL"
  "originRequest: {? # c\n  bastionMode\n  : true}\n$ING$TAIL"
  "originRequest: {? # c\n  connectTimeout\n  : 30s}\n$ING$TAIL"
  "originRequest: {? proxyType\n  # c\n  : socks}\n$ING$TAIL"
  "originRequest: {? proxyType # c\n  : socks}\n$ING$TAIL"
  'originRequest: {? "proxy\\u0054ype" # c\n  : socks}\n'"$ING$TAIL"
  'originRequest: {? # c\n  "proxy\\u0054ype": socks}\n'"$ING$TAIL"
  'originRequest: {? &b # c\n  "proxy\\u0054ype"\n  : socks}\n'"$ING$TAIL"
  "originRequest: {?#c\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? #\tc\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? # c\r\n  proxyType\r\n  : socks}\n$ING$TAIL"
  'originRequest: {? # " } : bastionMode: true\n  proxyType\n  : socks}\n'"$ING$TAIL"
  "originRequest: {connectTimeout: 30s, ? # c\n    proxyType\n    : socks}\n$ING$TAIL"
  "originRequest: {tls: {? # c\n    proxyType\n    : socks}}\n$ING$TAIL"
  "originRequest:\n  tls: {? # c\n    bastionMode\n    : true}\n$ING$TAIL"
  "$ING    originRequest: {? # c\n      proxyType\n      : socks}\n$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {? # c\n    proxyType\n    : socks}}, {service: http_status:404}]\n'
  "originRequest: {proxyType: # c\n  socks}\n$ING$TAIL"
  "originRequest: {bastionMode: # c\n  true}\n$ING$TAIL"
  "originRequest: {? proxyType: socks # c\n  }\n$ING$TAIL"
)
run_forms "M-2′′ 分行注释" 'tunnel: 1111\n' \
  "${m2_forms[@]}"
m2_root_forms=(
  '{originRequest: {? # c\n    proxyType\n    : socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{? # c\n  originRequest\n  : {proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-2′′ flow根分行注释" '' "${m2_root_forms[@]}"
# originRequest 键本身值前注释：值在续行
# （flow/块式/别名），顶层与条目同口径。
m2_value_forms=(
  "originRequest: # c\n  {proxyType: socks}\n$ING$TAIL"
  "originRequest: #c\n  proxyType: socks\n$ING$TAIL"
  "originRequest: # c\n  *a\n$ING$TAIL"
  "$ING    originRequest: # c\n      {proxyType: socks}\n$TAIL"
  "$ING    originRequest: # c\n      proxyType: socks\n$TAIL"
)
run_forms "M-2′′ origin值前注释" "tunnel: 1111\n$DEF" \
  "${m2_value_forms[@]}"

# --- 同根：引号内 # 不得截断后续检测 ---
# note 引号值含 " # " 后跟模式键/顶层键，
# 行式注释剥离引号感知后仍检出拒绝。
hash_quote_forms=(
  'originRequest: {note: "a # b", proxyType: socks}\n'"$ING$TAIL"
  "originRequest: {note: 'a # b', bastionMode: true}\n$ING$TAIL"
  'originRequest: {note: "a \\" # b", proxyType: socks}\n'"$ING$TAIL"
  "originRequest: {note: 'a '' # b', proxyType: socks}\n$ING$TAIL"
  'originRequest:\n  note: "a # b"\n  proxyType: socks\n'"$ING$TAIL"
)
run_forms "同根 引号#后模式" 'tunnel: 1111\n' \
  "${hash_quote_forms[@]}"
hash_root_forms=(
  '{note: "a # b", url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{note: "a # b", originRequest: {proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "同根 flow根引号#" '' "${hash_root_forms[@]}"

# --- 低危顺手：修饰+? 非法形 ---
low_forms=(
  "originRequest:\n  &b ? <<: *a\n$ING$TAIL"
  "originRequest:\n  !mytag ? <<: *a\n$ING$TAIL"
  "&b ? originRequest: {proxyType: socks}\n$ING$TAIL"
  "!mytag ? originRequest: {proxyType: socks}\n$ING$TAIL"
  "&b ? <<: *a\n$ING$TAIL"
  "$ING    originRequest:\n      &b ? <<: *a\n$TAIL"
)
run_forms "低危 修饰问号" "tunnel: 1111\n$DEF" \
  "${low_forms[@]}"

# --- 防误杀对照 ---
# 引号值含 #、平标量 URL fragment、正常
# 跨行 origin 带行尾/整行注释、注释内模式
# 字样、平标量撇号+注释，均干净可核实。
good_forms=(
  'originRequest: {note: "a # b", proxyType: direct}\n'"$ING$TAIL"
  "originRequest: {note: 'a # b', connectTimeout: 30s}\n$ING$TAIL"
  'ingress:\n  - {hostname: "blog # x.example.com", service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: "http://localhost:3000/ #frag"}\n  - service: http_status:404\n'
  "ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000/#frag}\n  - service: http_status:404\n"
  "ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000/path#frag}\n  - service: http_status:404\n"
  "originRequest: {note: http://example.com/#frag, connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: {\n  connectTimeout: 30s # timeout\n  }\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s, # timeout\n  noTLSVerify: true}\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s # timeout\n  , noTLSVerify: true}\n$ING$TAIL"
  "originRequest:\n  connectTimeout: 30s # timeout\n$ING$TAIL"
  "originRequest: {\n  # proxyType: socks\n  connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s # proxyType: socks\n  }\n$ING$TAIL"
  'originRequest: {note: "proxyType: socks # x", connectTimeout: 30s}\n'"$ING$TAIL"
  "originRequest: {note: don't # comment\n  , connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: # c\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest: {tls: {connectTimeout: 30s # timeout\n    }}\n$ING$TAIL"
)
run_clean "正向" 'tunnel: 1111\n' "${good_forms[@]}"
good_root_forms=(
  '{note: "a # b", ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ # comment, } "\n  ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_clean "正向 flow根" '' "${good_root_forms[@]}"

# 文档同步
has "文档55 README条目" "$(cat README.md)" "第五十五轮"
has "文档55 README.en条目" "$(cat README.en.md)" "Round 55"
has "文档55 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十五轮"
has "文档55 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十五轮"
has "文档55 check登记" "$(cat tests/check.sh)" "test-round55.sh"
has "文档55 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
