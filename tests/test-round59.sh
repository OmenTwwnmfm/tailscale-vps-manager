#!/usr/bin/env bash
# 第五十九轮回归：第58轮复审0高2中，
# 同根于 block 武装上下文判定——M-1 裸头
# 与 prev-key 同列合法形态误杀；M-2 非空
# 标量后更深缩进头形无上下文守卫假干净
# +add 可写；联动 A15 伪空值键同列裸头、
# 低危双锚点独占行后裸头。全部 stub。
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

# 干净形态 + unsupported 期望 rc（顶层
# origin 应为 1，条目 originRequest 字段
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

# 内容字样束：模式/合并/hostname 字样同在
# block 内容内，任一泄漏进 origin 段集即
# 误报 socks-proxy/bastion/合并无法判定。
C2='  proxyType: socks\n  bastionMode: true\n  <<: *a\n  hostname: panel.example.com\n'
C3='   proxyType: socks\n   bastionMode: true\n   <<: *a\n   hostname: panel.example.com\n'
C4='    proxyType: socks\n    bastionMode: true\n    <<: *a\n    hostname: panel.example.com\n'
C5='     proxyType: socks\n     bastionMode: true\n     <<: *a\n     hostname: panel.example.com\n'
C6='      proxyType: socks\n      bastionMode: true\n      <<: *a\n      hostname: panel.example.com\n'
C7='       proxyType: socks\n       bastionMode: true\n       <<: *a\n       hostname: panel.example.com\n'
C8='        proxyType: socks\n        bastionMode: true\n        <<: *a\n        hostname: panel.example.com\n'
C10='          proxyType: socks\n          bastionMode: true\n          <<: *a\n          hostname: panel.example.com\n'
C12='            proxyType: socks\n            bastionMode: true\n            <<: *a\n            hostname: panel.example.com\n'

EING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n'

# --- M-1 顶层 origin：裸头与 prev-key 同列 ---
m1_top_good=(
  "originRequest:\n  note:\n  |\n$C4  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note:\n  |1\n$C3$ING$TAIL"
  "originRequest:\n  note:\n  |2\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  >-\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  &a |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  !tag |\n$C4$ING$TAIL"
  "originRequest:\n  note: # comment\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  # comment\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n\n  |\n$C4$ING$TAIL"
  # seqkey 空值后同列裸头（键列 6）
  "originRequest:\n  notes:\n    - note:\n      |2\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n      |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n      |1\n$C7$ING$TAIL"
  # - 独占行后同列裸头（dash 列 4）
  "originRequest:\n  notes:\n    -\n    |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    -\n    |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - &a\n    |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - -\n      |2\n$C8$ING$TAIL"
  # 锚点/标签独占行后同列裸头
  "originRequest:\n  note:\n    &a\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    !tag\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    &a !tag\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    !tag &a\n  |1\n$C3$ING$TAIL"
  "originRequest:\n  note: &a\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note: &a !tag\n  |\n$C4$ING$TAIL"
  # tls 嵌套同列
  "originRequest:\n  tls:\n    note:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    note:\n    |1\n$C5$ING$TAIL"
)
run_clean_expect "M-1 顶层origin同列裸头" 'tunnel: 1111\n' 1 \
  "${m1_top_good[@]}"
# originRequest 值本身同列裸头（列 0 裸头
# unsupported 按非生成器顶层形态拒绝）
m1_top_good2=(
  "originRequest:\n|\n$C2$ING$TAIL"
  "originRequest:\n|2\n$C2$ING$TAIL"
)
run_clean_expect "M-1 origin同列裸头列0" 'tunnel: 1111\n' 0 \
  "${m1_top_good2[@]}"

# --- M-1 条目 origin：同列裸头（unsup=0 既有） ---
m1_entry_good=(
  "${EING}      note:\n      |\n$C8$TAIL"
  "${EING}      note:\n      |1\n$C7$TAIL"
  "${EING}      note:\n      |2\n$C8$TAIL"
  "${EING}      notes:\n        - note:\n          |2\n$C12$TAIL"
  "${EING}      notes:\n        -\n        |2\n$C10$TAIL"
  "${EING}      note:\n        &a\n      |\n$C8$TAIL"
  "${EING}      note: &a\n      |\n$C8$TAIL"
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n    |\n$C6$TAIL"
  "${EING}      tls:\n        note:\n        |\n$C10$TAIL"
)
run_clean_expect "M-1 条目origin同列裸头" 'tunnel: 1111\n' 0 \
  "${m1_entry_good[@]}"

# --- M-1 顶层非 origin：同列裸头未闭合引号 ---
m1_top_key_good=(
  "notes:\n  - note:\n    |2\n      key: \"unclosed\n$ING$TAIL"
  "notes:\n  -\n  |2\n    key: \"unclosed\n$ING$TAIL"
)
run_clean_expect "M-1 顶层非origin同列裸头" 'tunnel: 1111\n' 1 \
  "${m1_top_key_good[@]}"
m1_top_key_good2=(
  "note:\n|\n  key: \"unclosed\n$ING$TAIL"
  "note:\n|1\n key: \"unclosed\n$ING$TAIL"
  "note:\n|2\n  key: \"unclosed\n$ING$TAIL"
  "note:\n  &a\n|\n  key: \"unclosed\n$ING$TAIL"
)
run_clean_expect "M-1 顶层非origin同列裸头列0" 'tunnel: 1111\n' 0 \
  "${m1_top_key_good2[@]}"

# 同列武装后真兄弟键/中间列键仍检出
m1_reject=(
  "originRequest:\n  note:\n  |\n$C4  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n  |2\n$C4   proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n  |1\n$C3  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n      |2\n$C8      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    -\n    |2\n$C6  proxyType: socks\n$ING$TAIL"
  "${EING}      note:\n      |\n$C8      proxyType: socks\n$TAIL"
  "originRequest:\n  note:\n  |\n$C4  <<: *a\n$ING$TAIL"
)
run_forms "M-1 同列后真键" 'tunnel: 1111\n' "${m1_reject[@]}"

# 同列裸头 block 后管理路由面板命中
reset_base
printf 'tunnel: 1111\noriginRequest:\n  note:\n  |\n    key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1 同列裸头block后管理路由"
reset_base

# --- M-2 顶层 origin：非空 plain 后更深头形整类 ---
m2_heads=(
  "originRequest:\n  note: foo\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    my note: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    my.note: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    \"my note\": |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    'my note': |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    a:b: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    &a other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - note: |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n    - my note: |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - &a |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - !tag >-\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - - |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n    : |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    ? other: |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n      other: |2\n$C8$ING$TAIL"
)
run_forms "M-2 plain后更深头" 'tunnel: 1111\n' "${m2_heads[@]}"

# --- M-2 上下文整类 × 键头/dash 头 ---
m2_ctx=(
  "originRequest:\n  note: \"foo\"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: \"foo\"\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  note: 'foo'\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b}\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b}\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  note: [a, b]\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: *a\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: &a foo\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: !tag foo\n    - note: |\n$C8$ING$TAIL"
  "originRequest:\n  note: ~\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: 123\n    my note: |\n$C6$ING$TAIL"
  # 序列非空项 / seqkey 非空
  "originRequest:\n  notes:\n    - foo\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n      - |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n      - note: |\n$C10$ING$TAIL"
  "originRequest:\n  notes:\n    - \"foo\"\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n        other: |\n$C10$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n      - |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n     other: |\n$C8$ING$TAIL"
  # 裸标量节点后同列/更深头
  "originRequest:\n  note:\n    foo\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    \"foo\"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    {a: b}\n    other: |\n$C6$ING$TAIL"
  # plain/引号/flow 多行续行后更深头
  "originRequest:\n  note: foo\n    continuation text\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    continuation text\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  note: \"foo\n    bar\"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b,\n    c: d}\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b} # comment\n    other: |\n$C6$ING$TAIL"
  # block 头后中间列头（内容缩进更深）
  "originRequest:\n  note: |\n      text\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |\n          text\n        other: |\n$C10$ING$TAIL"
)
run_forms "M-2 上下文" 'tunnel: 1111\n' "${m2_ctx[@]}"

# --- M-2 条目 origin / 顶层非 origin / 条目字段 ---
m2_pos=(
  "${EING}      note: foo\n        other: |\n$C10$TAIL"
  "${EING}      note: foo\n        my note: |\n$C10$TAIL"
  "${EING}      note: \"foo\"\n        - |\n$C10$TAIL"
  "${EING}      notes:\n        - foo\n          other: |\n$C12$TAIL"
  "note: foo\n  other: |\n$C4$ING$TAIL"
  "note: foo\n  my note: |\n$C4$ING$TAIL"
  "note: \"foo\"\n  - |\n$C4$ING$TAIL"
  "note: {a: b}\n  other: |\n    key: \"unclosed\n$ING$TAIL"
  "ingress:\n  - hostname: blog.example.com\n      note: |\n$C8    service: http://localhost:3000\n$TAIL"
  "ingress:\n  - hostname: blog.example.com\n    note: foo\n      other: |\n$C8    service: http://localhost:3000\n$TAIL"
)
run_forms "M-2 位置" 'tunnel: 1111\n' "${m2_pos[@]}"

# --- 联动 A15：伪空值键后同列裸头不武装 ---
a15_forms=(
  "originRequest:\n  note: foo\n    bar:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    bar:\n    |2\n$C6$ING$TAIL"
  "originRequest:\n  note: \"foo\"\n    bar:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b}\n    bar:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    continuation\n    bar:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - bar:\n      |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n    -\n    |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n      bar:\n      |\n$C8$ING$TAIL"
  "${EING}      note: foo\n        bar:\n        |\n$C10$TAIL"
  "note: foo\n  bar:\n  |\n$C4$ING$TAIL"
)
run_forms "A15 伪空值同列裸头" 'tunnel: 1111\n' "${a15_forms[@]}"

# --- 低危：双锚点/双标签独占与前缀 ---
dup_forms=(
  "originRequest:\n  note:\n    &a &b\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    &a &b\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    !a !b\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: &a &b\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: &a &b foo\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  &a &b other: |\n$C4$ING$TAIL"
  "originRequest:\n  other: &a &b |\n$C4$ING$TAIL"
  "${EING}      note:\n        &a &b\n        |\n$C10$TAIL"
  "note:\n  &a &b\n  |\n    key: \"unclosed\n$ING$TAIL"
)
run_forms "低危双属性" 'tunnel: 1111\n' "${dup_forms[@]}"

# --- 合法同形不误杀：兄弟同列/空值嵌套/序列兄弟 ---
legal_top=(
  "originRequest:\n  note: foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: \"foo\"\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: {a: b}\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: {a: b} # comment\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    - note: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n    - other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n        other: |\n$C10$ING$TAIL"
  # plain/引号/flow 多行续行后兄弟头；引号内头形字样
  "originRequest:\n  note: foo\n    continuation text\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: \"foo\n    other: |\n    bar\"\n  x: |\n$C4$ING$TAIL"
  "originRequest:\n  note: {a: b,\n    c: d}\n  x: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    foo\n    bar\n  other: |\n$C4$ING$TAIL"
  # dedent 头 / block 后兄弟头 / 显式键 / 锚点映射
  "originRequest:\n  tls:\n    note: foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: |\n$C4  other: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - |\n$C6    - |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n  &a !tag other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: &a\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: http://localhost:3000/path\n  other: |\n$C4$ING$TAIL"
)
run_clean_expect "M-2 合法同形顶层origin" 'tunnel: 1111\n' 1 \
  "${legal_top[@]}"

legal_entry=(
  "${EING}      note: foo\n      other: |\n$C8$TAIL"
  "${EING}      notes:\n        - foo\n        - |\n$C10$TAIL"
  "${EING}      note:\n        other: |\n$C10$TAIL"
)
run_clean_expect "M-2 合法同形条目origin" 'tunnel: 1111\n' 0 \
  "${legal_entry[@]}"

legal_top_key=(
  "note: foo\nother: |\n  key: \"unclosed\n$ING$TAIL"
  "note: &a\n  other: |\n    key: \"unclosed\n$ING$TAIL"
  "note: !tag foo\nother: |\n  key: \"unclosed\n$ING$TAIL"
  "note:\n  other: |\n    key: \"unclosed\n$ING$TAIL"
)
run_clean_expect "M-2 合法同形顶层非origin" 'tunnel: 1111\n' 1 \
  "${legal_top_key[@]}"
# 同列序列值后顶层键头合法（unsupported 按
# 既有非生成器顶层形态口径拒绝，仅此一项）
legal_top_key2=(
  "notes:\n- note: foo\nother: |\n  key: \"unclosed\n$ING$TAIL"
  "notes:\n- foo\nother: |\n  key: \"unclosed\n$ING$TAIL"
)
run_clean_expect "M-2 合法同列序列" 'tunnel: 1111\n' 0 \
  "${legal_top_key2[@]}"

# --- add 正向：同列裸头 / 标量后兄弟头 ---
for form in \
  'originRequest:\n  note:\n  |\n    proxyType: socks\n' \
  'originRequest:\n  note: foo\n  other: |\n    proxyType: socks\n' \
  'originRequest:\n  notes:\n    - note:\n      |2\n        proxyType: socks\n'; do
  reset_base
  printf 'tunnel: 1111\n%bingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "add 第59轮头形白名单拒绝[$form]" 1 "$((rc != 0))"
  case $(cat "$TSM_CLOUDFLARED_CONF") in
    *shop.example.com*)
      check "add 第59轮头形拒绝未写入[$form]" 1 0 ;;
    *) check "add 第59轮头形拒绝未写入[$form]" 1 1 ;;
  esac
  has "add 第59轮头形拒绝内容保留[$form]" \
    "$(cat "$TSM_CLOUDFLARED_CONF")" 'proxyType: socks'
done
reset_base

# 文档同步
has "文档59 README条目" "$(cat README.md)" "第五十九轮"
has "文档59 README.en条目" "$(cat README.en.md)" "Round 59"
has "文档59 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十九轮"
has "文档59 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十九轮"
has "文档59 check登记" "$(cat tests/check.sh)" "test-round59.sh"
has "文档59 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
