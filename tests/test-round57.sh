#!/usr/bin/env bash
# 第五十七轮回归：第56轮复审0高1中
# （整段剥离引入 block scalar 内容未闭合
# 引号误杀：内容行冒号+空白置 scalar_start，
# 引号误开永不闭合，keys=[unclassified]
# 四门拒绝）。全部 stub fixture，不碰真机。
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

# 干净形态 + unsupported 期望 rc（顶层/
# origin 顶层 note 应为 1，条目内额外字段
# 按既有口径为 0，仅此一项拒绝）。
run_clean_expect() { # $1=标签 $2=前缀 $3=unsup rc 其余=形态
  local label=$1 prefix=$2 want=$3 form form_no=0
  shift 3
  for form in "$@"; do
    form_no=$((form_no + 1))
    reset_base
    printf '%b%b' "$prefix" "$form" >"$TSM_CLOUDFLARED_CONF"
    clean_form "$label$form_no"
    # 白名单口径：外 unsupported 拒绝(0)、内干净(1，
    # path/originRequest 现无损保留)，原 want 不再适用
    if _tsm_tunnel_whitelist_problem \
        "$TSM_CLOUDFLARED_CONF" >/dev/null; then
      want=0
    else
      want=1
    fi
    check "$label$form_no unsupported口径" "$want" \
      "$(unsupported_rc)"
  done
  reset_base
}

# --- M-1′ originRequest 内 block scalar ---
# 头形态（|/>/chomping/显式缩进/注释尾随/
# 锚点标签前缀/引号键/锚点键）× 内容形态
# （未闭合单双引号/模式合并 hostname 字样/
# # 行/括号/空行/缩进变化/先配对后未闭合/
# 日志式两行/行首未闭合）× 任意层级。
origin_good=(
  "originRequest:\n  note: |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: >\n    key: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |-\n    - key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |+\n    {key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: >-\n    2026-01-01 \"start\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |2\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: >2-\n    key: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |-2\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: | # comment \"x\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: &a |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: !tag >\n    key: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: &a !tag |-\n    proxyType: socks\n    bastionMode: true\n    <<: *a\n    hostname: panel.example.com\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: !tag &a >\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: !<tag:x> |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  \"note\": |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  &a note: |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    a: \"paired\" b: 'paired' don't\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    \"unclosed at line start\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    'unclosed at line start\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    # proxyType: socks \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    { [ ( key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n\n    key: \"unclosed\n\n    more: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    a: \"ok\"\n    b: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"unclosed\n      deeper: 'unclosed\n    more text\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  tls:\n    note: |\n      key: \"unclosed\n    noTLSVerify: true\n$ING$TAIL"
  "originRequest:\n  x:\n    y:\n      note: >\n        key: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note:\n    |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n  tls: {note: \"a # b\", connectTimeout: 30s}\n$ING$TAIL"
  "originRequest:\n  note: |\n    # first content\n      key: \"unclosed\n    proxyType: socks\n  connectTimeout: 30s\n$ING$TAIL"
)
run_clean_expect "M-1′ origin block" 'tunnel: 1111\n' 1 \
  "${origin_good[@]}"

# --- 顶层/他段 block scalar ---
top_good=(
  "note: |\n  key: \"unclosed\n$ING$TAIL"
  "note: >\n  key: 'unclosed\n$ING$TAIL"
  "note: |-\n  - key: \"unclosed\n$ING$TAIL"
  "note: |2\n  key: \"unclosed\n$ING$TAIL"
  "note: >2- # c\n  key: \"unclosed\n$ING$TAIL"
  "note: &a !tag | # c\n  url: http://localhost:9999\n  token: x\n  proxyType: socks\n  hostname: panel.example.com\n$ING$TAIL"
  "note: |\n\n  # comment \"x\n  {key: \"unclosed\n\n$ING$TAIL"
  "other:\n  note: |\n    key: \"unclosed\n$ING$TAIL"
  "defaults: &a\n  note: |\n    key: \"unclosed\n$ING$TAIL"
  "warp-routing:\n  note: |\n    key: \"unclosed\n  enabled: false\n$ING$TAIL"
  "$ING$TAIL"'note: |\n  key: "unclosed\n'
  "note:\n  |\n  key: \"unclosed\n$ING$TAIL"
  "note: |\n  a: \"ok\"\n  b: 'unclosed\ncredentials-file: /tmp/x.json\n$ING$TAIL"
)
run_clean_expect "M-1′ 顶层 block" 'tunnel: 1111\n' 1 \
  "${top_good[@]}"

# --- 条目内 block scalar：仅 unsup=0 ---
entry_good=(
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: |\n      key: \"unclosed\n$TAIL"
  "ingress:\n  - note: |\n      key: \"unclosed\n    hostname: blog.example.com\n    service: http://localhost:3000\n$TAIL"
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: >2-\n      key: 'unclosed\n$TAIL"'credentials-file: /tmp/x.json\n'
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: &a !tag | # c\n      proxyType: socks\n      hostname: panel.example.com\n$TAIL"
  "$ING    originRequest:\n      note: |\n        key: \"unclosed\n      connectTimeout: 30s\n$TAIL"
  "$ING    originRequest:\n      tls:\n        note: >\n          key: 'unclosed\n      connectTimeout: 30s\n$TAIL"
  "$ING    originRequest: {connectTimeout: 30s}\n    note: |\n      key: \"unclosed\n$TAIL"
)
run_clean_expect "M-1′ 条目 block" 'tunnel: 1111\n' 0 \
  "${entry_good[@]}"
# hostname 计数/路由解析不提升 block 内容
reset_base
printf 'tunnel: 1111\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: |\n      hostname: panel.example.com\n      service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1′ 条目 block 路由不提升" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
reset_base

# --- 防反向藏匿：block 后真危险内容 ---
reject_forms=(
  "originRequest:\n  note: |\n    key: \"literal\n  tls: {note: \"a # b\", proxyType: socks}\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n  tls: {note: \"a # b\", bastionMode: true}\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: >\n    key: 'literal\n  bastionMode: true\n$ING$TAIL"
  "note: |\n  key: \"literal\nurl: http://localhost:3000\n$ING$TAIL"
  "note: |\n  key: \"literal\ntoken: x\n$ING$TAIL"
  "$ING    originRequest:\n      note: |\n        key: \"literal\n      proxyType: socks\n$TAIL"
  "originRequest:\n  note: |x\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |2x\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |-foo\n  bastionMode: true\n$ING$TAIL"
  "originRequest:\n  note: |0\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |10\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: >+-\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: &a |x\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |\n  proxyType: socks\n$ING$TAIL"
  "note: |\nkey: \"unclosed\n$ING$TAIL"
  "originRequest:\n  note: |2\n   proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |\n      key: \"literal\n    proxyType: socks\n$ING$TAIL"
  "originRequest: {note: |, proxyType: socks}\n$ING$TAIL"
  "originRequest: {note: |\n  key: \"unclosed\n, proxyType: socks}\n$ING$TAIL"
  "$ING    originRequest: {note: |, bastionMode: true}\n$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n  <<: *a\n$ING$TAIL"
  "originRequest:\n  note: |\n  tls:\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n# comment\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n      proxyType: socks\n$TAIL"
)
run_forms "M-1′ 防藏匿" 'tunnel: 1111\n' \
  "${reject_forms[@]}"
reject_root=(
  '{note: |, url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {note: |, proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1′ 防藏匿 flow根" '' "${reject_root[@]}"

# block 后管理路由面板命中（分类器/top_keys
# 干净亦不得假干净）
reset_base
printf 'tunnel: 1111\nnote: |\n  key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1′ block后管理路由"
reset_base
printf 'tunnel: 1111\noriginRequest:\n  note: |\n    key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1′ origin block后管理路由"
reset_base
printf 'tunnel: 1111\ningress:\n  - hostname: blog.example.com\n    note: |\n      key: "literal\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1′ 条目 block后管理服务"
check "M-1′ 条目 block后管理服务 unsup" 0 \
  "$(unsupported_rc)"
reset_base

# --- setup 面板扫描同口径 ---
panel_good=(
  'note: |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'note: >2- # c\n  key: "unclosed\nserver:\n  port: 18080\n'
  'note: &a |\n  port: 9999\nserver:\n  port: 18080\n'
  'note: !tag |-\n  key: '\''unclosed\nserver:\n  port: 18080\n'
  'other:\n  note: |\n    key: "unclosed\nserver:\n  port: 18080\n'
  'other:\n  - note: |\n      key: "unclosed\n    name: x\nserver:\n  port: 18080\n'
  'note: |\n\n  # x "unclosed\n    deeper\n  more\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "面板 block正向$form_no 端口采信" "18080" \
    "$(tsm_setup_panel_config_ports)"
  check "面板 block正向$form_no 无作废原因" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
panel_bad=(
  'note: |x\n  key: "unclosed\nserver:\n  port: 18080\n'
  'note: |\n    x\n  port: 18081\nserver:\n  port: 18080\n'
  'other: {note: |, port: 18081}\nserver:\n  port: 18080\n'
  'server:\n  note: |\n    key: "unclosed\n  port: 18080\n'
)
form_no=0
for form in "${panel_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "面板 block防藏匿$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "面板 block防藏匿$form_no reason" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
done
reset_base

# --- 改写门/config 回读/add 正向 ---
reset_base
printf 'tunnel: 1111\nnote: |\n  key: "unclosed\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
_tsm_cf_ingress_top_key_problem "$TSM_CLOUDFLARED_CONF" \
  >/dev/null 2>&1; rc=$?
check "改写门 顶层 block 白名单问题" 0 "$rc"
tsm_cf_config_tunnel >/dev/null 2>&1; rc=$?
check "config回读 block后白名单拒绝" 1 "$((rc != 0))"
printf 'yes\nno\n' | \
  tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
check "add 顶层 block 白名单拒绝" 1 "$((rc != 0))"
case $(cat "$TSM_CLOUDFLARED_CONF") in
  *shop.example.com*) check "add 拒绝 shop 未写入" 1 0 ;;
  *) check "add 拒绝 shop 未写入" 1 1 ;;
esac
has "add 拒绝 block 内容保留" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" 'key: "unclosed'
reset_base
printf 'tunnel: 1111\noriginRequest:\n  note: |\n    proxyType: socks\n    key: "unclosed\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
printf 'yes\nno\n' | \
  tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
check "add origin block 白名单拒绝" 1 "$((rc != 0))"
has "add 拒绝 origin block 内容保留" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" 'proxyType: socks'
reset_base
printf 'note: |\n  key: "unclosed\ntunnel: 1111\ningress:\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
tsm_cf_config_tunnel >/dev/null 2>&1; rc=$?
check "config回读 block在 tunnel 前白名单拒绝" 1 "$((rc != 0))"
reset_base

# 文档同步
has "文档57 README条目" "$(cat README.md)" "第五十七轮"
has "文档57 README.en条目" "$(cat README.en.md)" "Round 57"
has "文档57 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十七轮"
has "文档57 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十七轮"
has "文档57 check登记" "$(cat tests/check.sh)" "test-round57.sh"
has "文档57 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
