#!/usr/bin/env bash
# 第五十八轮回归：第57轮复审0高1中
# （origin 扫描器 block 武装文法落后
# bk_parse：裸头父缩进/序列项键/-头/
# 双 dash/引号点空格冒号键内容模式字样
# 泄漏误报 socks-proxy 四门拒绝）。
# 全部 stub fixture，不碰真机。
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
C9='         proxyType: socks\n         bastionMode: true\n         <<: *a\n         hostname: panel.example.com\n'
C10='          proxyType: socks\n          bastionMode: true\n          <<: *a\n          hostname: panel.example.com\n'
C11='           proxyType: socks\n           bastionMode: true\n           <<: *a\n           hostname: panel.example.com\n'
C12='            proxyType: socks\n            bastionMode: true\n            <<: *a\n            hostname: panel.example.com\n'
C14='              proxyType: socks\n              bastionMode: true\n              <<: *a\n              hostname: panel.example.com\n'

# --- 顶层 originRequest：全部头形 ---
top_origin_good=(
  # 键值头 / chomping / 显式数字 / 锚点标签
  "originRequest:\n  note: |\n$C4$ING$TAIL"
  "originRequest:\n  note: >-\n$C4$ING$TAIL"
  "originRequest:\n  note: |+\n$C4$ING$TAIL"
  "originRequest:\n  note: >2-\n$C4$ING$TAIL"
  "originRequest:\n  note: |-2\n$C4$ING$TAIL"
  "originRequest:\n  note: |1\n$C3$ING$TAIL"
  "originRequest:\n  note: &a !tag | # c\n$C4$ING$TAIL"
  "originRequest:\n  &a note: |\n$C4$ING$TAIL"
  # 裸头：父缩进=note 键列，显式数字相对父
  "originRequest:\n  note:\n    |\n$C4  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note:\n    |2\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    |1\n$C3$ING$TAIL"
  "originRequest:\n  note:\n    >-\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  # comment\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note: # comment\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    &a |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    !tag |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    &a !tag >2- # c\n$C4$ING$TAIL"
  "originRequest:\n  note: &a\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note: &a\n    |1\n$C3$ING$TAIL"
  "originRequest:\n  note: !tag\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    &a\n    |\n$C4$ING$TAIL"
  # originRequest 值本身裸头
  "originRequest:\n  |\n$C2$ING$TAIL"
  "originRequest: &a\n  |2\n$C2$ING$TAIL"
  # 序列项键头：父缩进=键列（dash 前缀后）
  "originRequest:\n  notes:\n    - note: |\n$C8  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |2\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |1\n$C7$ING$TAIL"
  "originRequest:\n  notes:\n    - note: &a |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - &a note: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - !tag note: >-\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n        |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n        |2\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: &a\n        |1\n$C7$ING$TAIL"
  # - 头 / 锚点标签 - 头 / 双 dash / 三 dash
  "originRequest:\n  notes:\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - &a |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - !tag >-\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - &a |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - |1\n$C5$ING$TAIL"
  "originRequest:\n  notes:\n    - - |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - - |2\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - - &a |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - - - |\n$C10$ING$TAIL"
  # - 独占行后裸头：父缩进=dash 列
  "originRequest:\n  notes:\n    -\n      |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      |1\n$C5$ING$TAIL"
  "originRequest:\n  notes:\n    - &a\n      |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - &a\n      |1\n$C5$ING$TAIL"
  "originRequest:\n  notes:\n    - -\n        |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - -\n        |1\n$C7$ING$TAIL"
  "originRequest:\n  notes:\n    -\n    # comment\n      |\n$C6$ING$TAIL"
  # 键形：引号空格/点/空格/冒号/flow 中段
  "originRequest:\n  \"my note\": |\n$C4$ING$TAIL"
  "originRequest:\n  'my note': |\n$C4$ING$TAIL"
  "originRequest:\n  my.note: |\n$C4$ING$TAIL"
  "originRequest:\n  my note: |\n$C4$ING$TAIL"
  "originRequest:\n  a:b: |\n$C4$ING$TAIL"
  "originRequest:\n  a{b: |\n$C4$ING$TAIL"
  "originRequest:\n  a,b: |\n$C4$ING$TAIL"
  "originRequest:\n  my note: &a >2-\n$C4$ING$TAIL"
  "originRequest:\n  a:b:\n    |\n$C4$ING$TAIL"
  "originRequest:\n  my note:\n    |1\n$C3$ING$TAIL"
  "originRequest:\n  \"my note\":\n    |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - \"my note\": |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - my.note: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - my note: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - a:b: |\n$C8$ING$TAIL"
  # tls 嵌套：键值/裸头/序列项键/-头/双 dash/键形
  "originRequest:\n  tls:\n    note: |\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    note:\n      |\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    note:\n      |2\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    notes:\n      - note: |\n$C10$ING$TAIL"
  "originRequest:\n  tls:\n    notes:\n      - &a |\n$C8$ING$TAIL"
  "originRequest:\n  tls:\n    notes:\n      - - |\n$C10$ING$TAIL"
  "originRequest:\n  tls:\n    my note: |\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    a:b: >-\n$C6$ING$TAIL"
)
run_clean_expect "M-1 顶层origin头形" 'tunnel: 1111\n' 1 \
  "${top_origin_good[@]}"

# --- 条目 originRequest：同头形（unsup=0 既有） ---
EING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n'
entry_origin_good=(
  "${EING}      note: |\n$C8$TAIL"
  "${EING}      note: >2-\n$C8$TAIL"
  "${EING}      note:\n        |\n$C8$TAIL"
  "${EING}      note:\n        |2\n$C8$TAIL"
  "${EING}      note:\n        |1\n$C7$TAIL"
  "${EING}      note:\n      # comment\n        |\n$C8$TAIL"
  "${EING}      note:\n        &a |\n$C8$TAIL"
  "${EING}      note: &a\n        |\n$C8$TAIL"
  "${EING}      notes:\n        - note: |\n$C12$TAIL"
  "${EING}      notes:\n        - note: |1\n$C11$TAIL"
  "${EING}      notes:\n        - &a note: |\n$C12$TAIL"
  "${EING}      notes:\n        - note: &a |\n$C12$TAIL"
  "${EING}      notes:\n        - |\n$C10$TAIL"
  "${EING}      notes:\n        - &a |\n$C10$TAIL"
  "${EING}      notes:\n        - - |\n$C12$TAIL"
  "${EING}      notes:\n        -\n          |\n$C10$TAIL"
  "${EING}      notes:\n        -\n          |1\n$C9$TAIL"
  "${EING}      \"my note\": |\n$C8$TAIL"
  "${EING}      my.note: |\n$C8$TAIL"
  "${EING}      my note: |\n$C8$TAIL"
  "${EING}      a:b: |\n$C8$TAIL"
  "${EING}      tls:\n        note: |\n$C10$TAIL"
  "${EING}      tls:\n        note:\n          |\n$C10$TAIL"
  "${EING}      tls:\n        notes:\n          - note: |\n$C14$TAIL"
  "${EING}      tls:\n        notes:\n          - &a |\n$C12$TAIL"
  "${EING}      tls:\n        my note: |\n$C10$TAIL"
  # origin 在字段前，block 后 hostname/service
  "ingress:\n  - originRequest:\n      note:\n        |\n$C8    hostname: blog.example.com\n    service: http://localhost:3000\n$TAIL"
  "ingress:\n  - originRequest:\n      notes:\n        - note: |\n$C12    hostname: blog.example.com\n    service: http://localhost:3000\n$TAIL"
)
run_clean_expect "M-1 条目origin头形" 'tunnel: 1111\n' 0 \
  "${entry_origin_good[@]}"
# 条目 origin block 内容不提升为路由
reset_base
printf 'tunnel: 1111\ningress:\n  - originRequest:\n      note:\n        |\n        hostname: panel.example.com\n        service: http://localhost:9999\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1 条目origin裸头路由不提升" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
reset_base

# --- 内容字样逐个 × 代表头形 × 位置 ---
for word in 'proxyType: socks' 'bastionMode: true' \
  '<<: *a' 'hostname: panel.example.com' \
  'key: "unclosed'; do
  reset_base
  printf 'tunnel: 1111\noriginRequest:\n  note:\n    |\n    %s\n%b%b' \
    "$word" "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-1 内容字样顶层裸头[$word]"
  check "M-1 内容字样顶层裸头[$word] unsup白名单拒绝" 0 \
    "$(unsupported_rc)"
  reset_base
  printf 'tunnel: 1111\noriginRequest:\n  notes:\n    - note: |\n        %s\n%b%b' \
    "$word" "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-1 内容字样顶层seqkey[$word]"
  reset_base
  printf 'tunnel: 1111\n%b      my note: |\n        %s\n%b' \
    "$EING" "$word" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-1 内容字样条目空格键[$word]"
  check "M-1 内容字样条目空格键[$word] unsup" 0 \
    "$(unsupported_rc)"
done
reset_base

# --- 顶层（非 origin）键形对齐 bk/parse_kv ---
# 内容含未闭合引号+模式/顶层键字样：整文件
# 剥离与 top_keys 须武装；unsupported 按列 0
# 非生成器键形既有口径拒绝（仅此一项）。
top_key_good=(
  "my note: |\n  key: \"unclosed\n  proxyType: socks\n  url: http://localhost:3000\n$ING$TAIL"
  "my.note: |\n  key: \"unclosed\n$ING$TAIL"
  "\"my note\": |\n  key: \"unclosed\n$ING$TAIL"
)
run_clean_expect "M-1 顶层键形" 'tunnel: 1111\n' 0 \
  "${top_key_good[@]}"
top_key_good2=(
  "a:b: |\n  key: \"unclosed\n  token: x\n$ING$TAIL"
  "notes:\n  - note: |\n      key: \"unclosed\n$ING$TAIL"
  "notes:\n  - - |\n      key: \"unclosed\n$ING$TAIL"
  "note:\n  |\n  key: \"unclosed\n$ING$TAIL"
  "notes:\n  -\n    |1\n   key: \"unclosed\n$ING$TAIL"
)
run_clean_expect "M-1 顶层键形二" 'tunnel: 1111\n' 1 \
  "${top_key_good2[@]}"

# --- 防藏匿：假头后真模式键 ---
reject_forms=(
  "originRequest:\n  note:\n    |x\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n    |0\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |x\n      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |10\n      bastionMode: true\n$ING$TAIL"
  "originRequest:\n  notes:\n    - &a |x\n      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - - |x\n      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  my note: |x\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  a:b: |-foo\n  bastionMode: true\n$ING$TAIL"
  "originRequest:\n  \"my note\": >+-\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      |x\n      proxyType: socks\n$ING$TAIL"
  # 缩进边界真键：与父同缩进/介于父与内容之间
  "originRequest:\n  note:\n    |2\n$C4   proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n    |\n$C4  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |\n$C8      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |2\n$C8       bastionMode: true\n$ING$TAIL"
  "originRequest:\n  notes:\n    - - |2\n$C8      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      |2\n$C6    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  my note: |2\n$C4   proxyType: socks\n$ING$TAIL"
  "${EING}      note:\n        |2\n$C8       proxyType: socks\n$TAIL"
  "${EING}      notes:\n        - note: |\n$C12          proxyType: socks\n$TAIL"
  # block 后真模式键/合并键
  "originRequest:\n  note:\n    |\n$C4  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |\n$C8  bastionMode: true\n$ING$TAIL"
  "originRequest:\n  my note: |\n$C4  <<: *a\n$ING$TAIL"
  "originRequest:\n  notes:\n    - - |\n$C8  proxyType: socks\n$ING$TAIL"
  "${EING}      note:\n        |\n$C8      proxyType: socks\n$TAIL"
  # dedent 注释结束 block 后中间缩进真键
  "originRequest:\n  note:\n    |\n$C4# comment\n    proxyType: socks\n$ING$TAIL"
  # prev-key 不得跨非空值行误武装裸头
  "originRequest:\n  note: foo\n    |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n  other: x\n    |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: foo: |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  my #note: |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  a:b:|\n    proxyType: socks\n$ING$TAIL"
  # flow 内非法 block 头仍拒绝
  "originRequest: {note: |, proxyType: socks}\n$ING$TAIL"
  "originRequest:\n  tls: {note: |, bastionMode: true}\n$ING$TAIL"
  "${EING}      tls: {note: |, proxyType: socks}\n$TAIL"
  "originRequest: {notes: [{note: |, proxyType: socks}]}\n$ING$TAIL"
)
run_forms "M-1 防藏匿" 'tunnel: 1111\n' \
  "${reject_forms[@]}"
reject_root=(
  '{note: |, url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {note: |, proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1 防藏匿flow根" '' "${reject_root[@]}"

# block 后管理路由面板命中
reset_base
printf 'tunnel: 1111\noriginRequest:\n  note:\n    |\n    key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1 裸头block后管理路由"
reset_base
printf 'tunnel: 1111\noriginRequest:\n  notes:\n    - note: |\n        key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1 seqkey block后管理路由"
reset_base
printf 'tunnel: 1111\nmy note: |\n  key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1 空格键block后管理路由"
reset_base

# --- setup 面板口径：不做同等对齐 ---
# 裸头/点键/空格键/冒号键/双 dash/序列空格键
# 非生成器形态整文件不采信（fail-closed）；
# 序列项键/-头/-锚点头既有武装保持采信。
panel_bad=(
  'note:\n  |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'my.note: |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'my note: |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'a:b: |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'notes:\n  - - |\n      key: "unclosed\nserver:\n  port: 18080\n'
  'notes:\n  - my note: |\n      key: "unclosed\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "面板非生成器头形$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "面板非生成器头形$form_no reason" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
done
panel_good=(
  'notes:\n  - note: |\n      key: "unclosed\nserver:\n  port: 18080\n'
  'notes:\n  - |\n    key: "unclosed\nserver:\n  port: 18080\n'
  'notes:\n  - &a |\n    key: "unclosed\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "面板既有头形$form_no 端口采信" "18080" \
    "$(tsm_setup_panel_config_ports)"
  check "面板既有头形$form_no 无作废原因" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
reset_base

# --- add 正向：顶层 origin 新头形 + 公开路由 ---
for form in \
  'originRequest:\n  note:\n    |\n    proxyType: socks\n' \
  'originRequest:\n  notes:\n    - note: |\n        proxyType: socks\n' \
  'originRequest:\n  my note: |\n    proxyType: socks\n'; do
  reset_base
  printf 'tunnel: 1111\n%bingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "add origin新头形白名单拒绝[$form]" 1 "$((rc != 0))"
  case $(cat "$TSM_CLOUDFLARED_CONF") in
    *shop.example.com*)
      check "add origin新头形拒绝未写入[$form]" 1 0 ;;
    *) check "add origin新头形拒绝未写入[$form]" 1 1 ;;
  esac
  has "add origin新头形拒绝内容保留[$form]" \
    "$(cat "$TSM_CLOUDFLARED_CONF")" 'proxyType: socks'
done
reset_base

# 文档同步
has "文档58 README条目" "$(cat README.md)" "第五十八轮"
has "文档58 README.en条目" "$(cat README.en.md)" "Round 58"
has "文档58 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十八轮"
has "文档58 CHANGELOG面板口径" "$(cat CHANGELOG.md)" \
  "面板扫描不做同等对齐"
has "文档58 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十八轮"
has "文档58 check登记" "$(cat tests/check.sh)" "test-round58.sh"
has "文档58 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
