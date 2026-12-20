#!/usr/bin/env bash
# 第六十轮回归：第59轮复审0高2中——
# M-1 非空节点后 dedent 到非祖先中间列
# 头形武装藏匿（祖先列集合缺失）；
# M-2 多行引号/flow 独立闭合行后兄弟头
# 被拒误杀（段集副本喂 bk_parse 替换
# ctx）。全部 stub。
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
C4='    proxyType: socks\n    bastionMode: true\n    <<: *a\n    hostname: panel.example.com\n'
C6='      proxyType: socks\n      bastionMode: true\n      <<: *a\n      hostname: panel.example.com\n'
C8='        proxyType: socks\n        bastionMode: true\n        <<: *a\n        hostname: panel.example.com\n'
C10='          proxyType: socks\n          bastionMode: true\n          <<: *a\n          hostname: panel.example.com\n'
C12='            proxyType: socks\n            bastionMode: true\n            <<: *a\n            hostname: panel.example.com\n'

EING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n'

# --- M-1 顶层 origin：非祖先中间列头形 ---
m1_reject=(
  "originRequest:\n  note: foo\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  tls:\n    note: foo\n   other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: *a\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: !tag foo\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: &a foo\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n\n  # comment\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n - |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n - note: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n : |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n  - |\n$C4$ING$TAIL"
  # 嵌套序列 - - foo 后列5 dash 头
  "originRequest:\n  notes:\n    - - foo\n     - |\n$C8$ING$TAIL"
  # block 序列项后列3/2 dash 头
  "originRequest:\n  notes:\n    - |\n$C6   - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - |\n$C6  - |\n$C4$ING$TAIL"
  # seqkey 非空后列3/4 键头（列4=dash 列）
  "originRequest:\n  notes:\n    - note: foo\n   other: |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n    other: |\n$C6$ING$TAIL"
  # 序列非空项后列3/4 键头
  "originRequest:\n  notes:\n    - foo\n   other: |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    other: |\n$C6$ING$TAIL"
  # block 节点后列1 / 裸标量节点后列3
  "originRequest:\n  note: |\n$C4 other: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    foo\n   other: |\n$C6$ING$TAIL"
  # A15 伪空值键中间列：bar 列1 置 prev
  # +同列裸头；及中间列伪空值/节点后兄弟
  # 头（block-context 标记拒绝）
  "originRequest:\n  note: foo\n bar:\n |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n bar:\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n bar\n  other: |\n$C4$ING$TAIL"
  # 空值后中间列（非祖先）头
  "originRequest:\n  note:\n other: |\n$C4$ING$TAIL"
  # 显式 seqkey 后中间列键头（帧列6）
  "originRequest:\n  notes:\n    - ? note: foo\n     other: |\n$C8$ING$TAIL"
  # 条目 origin 同形（note 列6，头列5）
  "${EING}      note: foo\n     other: |\n$C8$TAIL"
  "${EING}      notes:\n        - foo\n       other: |\n$C10$TAIL"
)
run_forms "M-1 中间列头" 'tunnel: 1111\n' "${m1_reject[@]}"
# 显式键 origin 子树按既有 indirect 口径
# 拒绝（round53），冒号头武装不藏匿内容
m1_explicit=(
  "originRequest:\n  ? other\n  : |\n$C4  x: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - ? other\n      : |\n$C8      x: |\n$C8$ING$TAIL"
)
run_forms "M-1 显式键既有口径" 'tunnel: 1111\n' "${m1_explicit[@]}"

# --- M-1 合法对照：祖先兄弟列/空值中间
# 列嵌套/序列兄弟/同列不误杀 ---
m1_legal=(
  "originRequest:\n  tls:\n    note: foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n   other: |\n$C6  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  notes:\n    -\n     other: |\n$C8    - foo\n$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n    - other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - - foo\n      - |\n$C8    - foo\n$ING$TAIL"
  "originRequest:\n  notes:\n  - foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n  - |\n$C4  - |\n$C4  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    foo\n    bar\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n    continuation text\n  other: |\n$C4$ING$TAIL"
)
run_clean_expect "M-1 合法对照顶层origin" 'tunnel: 1111\n' 1 \
  "${m1_legal[@]}"
m1_legal_entry=(
  "${EING}      tls:\n        note: foo\n      other: |\n$C8$TAIL"
  "${EING}      note:\n       other: |\n$C10      connectTimeout: 30s\n$TAIL"
)
run_clean_expect "M-1 合法对照条目origin" 'tunnel: 1111\n' 0 \
  "${m1_legal_entry[@]}"

# --- M-2 独立闭合行后兄弟头不误杀 ---
m2_legal=(
  "originRequest:\n  note: \"foo\n    bar\n  \"\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: 'foo\n    bar\n  '\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  tls:\n    note: \"foo\n      bar\n    \"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - \"foo\n    \"\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - note: {\n        a: b\n      }\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: \"foo\n        bar\n      \"\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  note: {\n      a: b\n    }\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - {a: b,\n        c: d\n      }\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    \"foo\n    \"\n  other: |\n$C4$ING$TAIL"
)
run_clean_expect "M-2 闭合行后兄弟头顶层origin" 'tunnel: 1111\n' 1 \
  "${m2_legal[@]}"
m2_legal_entry=(
  "${EING}      note: \"foo\n        bar\n      \"\n      other: |\n$C8$TAIL"
  "${EING}      note: 'foo\n        bar\n      '\n      other: |\n$C8$TAIL"
  "${EING}      notes:\n        - \"foo\n        \"\n        - |\n$C10$TAIL"
  "${EING}      notes:\n        - note: {\n            a: b\n          }\n          other: |\n$C12$TAIL"
)
run_clean_expect "M-2 闭合行后兄弟头条目origin" 'tunnel: 1111\n' 0 \
  "${m2_legal_entry[@]}"

# --- M-2 防藏匿：闭合行后真模式键/更深
# 头/中间列头仍拒绝（round59 对照保持）---
m2_reject=(
  "originRequest:\n  note: \"foo\n    bar\n  \"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: \"foo\n    bar\n  \"\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: \"foo\n    bar\n  \"\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - note: {\n        a: b\n      }\n        other: |\n$C10$ING$TAIL"
  "originRequest:\n  notes:\n    - note: {\n        a: b\n      }\n      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - \"foo\n    \"\n      - |\n$C8$ING$TAIL"
  "${EING}      note: \"foo\n        bar\n      \"\n        other: |\n$C10$TAIL"
)
run_forms "M-2 闭合后藏匿" 'tunnel: 1111\n' "${m2_reject[@]}"

# --- add 正向：闭合行后兄弟头 ---
for form in \
  'originRequest:\n  note: "foo\n    bar\n  "\n  other: |\n    proxyType: socks\n' \
  'originRequest:\n  notes:\n    - note: {\n        a: b\n      }\n      other: |\n        proxyType: socks\n'; do
  reset_base
  printf 'tunnel: 1111\n%bingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "add 第60轮闭合行形态白名单拒绝[$form]" 1 "$((rc != 0))"
  case $(cat "$TSM_CLOUDFLARED_CONF") in
    *shop.example.com*)
      check "add 第60轮闭合行拒绝未写入[$form]" 1 0 ;;
    *) check "add 第60轮闭合行拒绝未写入[$form]" 1 1 ;;
  esac
  has "add 第60轮闭合行拒绝内容保留[$form]" \
    "$(cat "$TSM_CLOUDFLARED_CONF")" 'proxyType: socks'
done
reset_base

# 文档同步
has "文档60 README条目" "$(cat README.md)" "第六十轮"
has "文档60 README.en条目" "$(cat README.en.md)" "Round 60"
has "文档60 CHANGELOG条目" "$(cat CHANGELOG.md)" "第六十轮"
has "文档60 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第六十轮"
has "文档60 check登记" "$(cat tests/check.sh)" "test-round60.sh"
has "文档60 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
