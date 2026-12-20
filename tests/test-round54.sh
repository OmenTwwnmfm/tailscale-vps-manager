#!/usr/bin/env bash
# 第五十四轮回归：第53轮复审0高3中+低危
# （合并键显式键粘连 ?<<: 在 origin flow
# 子树漏检；origin flow 显式键分行带锚点/
# 标签修饰/键后注释漏检；proxyType 值转义
# 字符串漏检；跨行 ingress flow 闭合尾随
# 垃圾 fail-closed）。全部 stub fixture，
# 不碰真机。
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

# --- M-1′ 合并键显式键粘连 ?<<: ---
# PyYAML 合法：flow 内 ? 与键粘连仍是显式
# 键，合并展开 proxyType: socks。顶层/条目
# origin flow 子树、嵌套 flow、flow 根、
# ingress flow 条目同口径四门拒绝。
DEF='defaults: &a {proxyType: socks}\n'
m1_merge_forms=(
  "originRequest: {?<<: *a}\n$ING$TAIL"
  "originRequest: {?<< : *a}\n$ING$TAIL"
  "originRequest: {?<<\n  : *a}\n$ING$TAIL"
  "$ING    originRequest: {?<<: *a}\n$TAIL"
  "$ING    originRequest: {?<<\n      : *a}\n$TAIL"
  "originRequest: {tls: {?<<: *a}}\n$ING$TAIL"
  "originRequest:\n  tls: {?<<: *a}\n$ING$TAIL"
  "$ING    originRequest:\n      tls: {?<<: *a}\n$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {?<<: *a}}, {service: http_status:404}]\n'
  "originRequest: {?<<: *a, connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: {?&b <<: *a}\n$ING$TAIL"
  "originRequest: {&b ?<<: *a}\n$ING$TAIL"
)
run_forms "M-1′ origin合并粘连" "tunnel: 1111\n$DEF" \
  "${m1_merge_forms[@]}"
m1_root_forms=(
  '{?<<: *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{defaults: &a {proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {?<<: *a}}, {service: http_status:404}]}\n'
  '{?originRequest: {proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{?originRequest: *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1′ flow根粘连" '' "${m1_root_forms[@]}"
# 粘连显式键整类枚举其余位置：顶层块式/
# 条目块式 ?originRequest:、origin 块式子
# 树 ?<<:（块式粘连为字面键或显式键口径
# 不一，fail-closed 不假干净）、origin
# flow ?proxyType/?bastionMode 粘连。
m1_glued_forms=(
  "?originRequest: {proxyType: socks}\n$ING$TAIL"
  "?<<: *a\n$ING$TAIL"
  "$ING    ?originRequest: {proxyType: socks}\n$TAIL"
  "originRequest:\n  ?<<: *a\n$ING$TAIL"
  "$ING    originRequest:\n      ?<<: *a\n$TAIL"
  "originRequest: {?proxyType: socks}\n$ING$TAIL"
  "originRequest: {?bastionMode: true}\n$ING$TAIL"
  "$ING    originRequest: {?proxyType: socks}\n$TAIL"
  "$ING    originRequest: {?bastionMode: true}\n$TAIL"
)
run_forms "M-1′ 粘连枚举" "tunnel: 1111\n$DEF" \
  "${m1_glued_forms[@]}"
# 正向：值内 ?<< 字面（引号 hostname/
# service/origin note、URL query 平标量）
# 与普通标量 ? 开头值不误伤，仍可核实；
# ?hostname/?service flow 条目正确解析。
m1_good_forms=(
  'ingress:\n  - {hostname: "blog?<<.example.com", service: http://localhost:3000}\n  - service: http_status:404\n'
  "ingress:\n  - {hostname: blog.example.com, service: 'http://localhost:3000/?<<:x'}\n  - service: http_status:404\n"
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000/?<<:x}\n  - service: http_status:404\n'
  'originRequest: {note: "?<<: *a", connectTimeout: 30s}\n'"$ING$TAIL"
  "originRequest: {note: '?<<: *a'}\n$ING$TAIL"
  "$ING    originRequest:\n      note: ?foo\n$TAIL"
  'ingress:\n  - {?hostname: blog.example.com, ?service: http://localhost:3000}\n  - service: http_status:404\n'
)
form_no=0
for form in "${m1_good_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-1′ 正向$form_no"
done
reset_base
printf 'tunnel: 1111\ningress:\n  - {?path: /x, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1′ ?path unsupported拒绝" 0 "$(unsupported_rc)"
clean_form "M-1′ ?path"
reset_base
printf 'tunnel: 1111\ningress:\n  - {?hostname: blog.example.com, ?service: http://localhost:3000}\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
has "M-1′ ?hostname路由解析" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")" \
  "blog.example.com"
check "M-1′ ?hostname unsupported白名单拒绝" 0 "$(unsupported_rc)"
reset_base

# --- M-2′ origin flow 显式键分行带修饰 ---
# ? 与键之间锚点/标签任意组合顺序、键后
# 注释，冒号在下一行：模式键/普通字段、
# 顶层/flow 根/条目 origin 子树同口径
# fail-closed（普通字段显式分行与第53轮
# 无修饰形态同口径整段无法判定）。
m2_split_forms=(
  "originRequest: {? &b proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? &b bastionMode\n  : true}\n$ING$TAIL"
  "originRequest: {? &b connectTimeout\n  : 30s}\n$ING$TAIL"
  "originRequest: {? !mytag proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? !mytag bastionMode\n  : true}\n$ING$TAIL"
  "originRequest: {? !mytag connectTimeout\n  : 30s}\n$ING$TAIL"
  "originRequest: {? &b !mytag proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? !mytag &b proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? &b !mytag bastionMode\n  : true}\n$ING$TAIL"
  "originRequest: {? !mytag &b connectTimeout\n  : 30s}\n$ING$TAIL"
  "originRequest: {? proxyType # comment\n  : socks}\n$ING$TAIL"
  "originRequest: {? bastionMode # comment\n  : true}\n$ING$TAIL"
  "originRequest: {? &b proxyType # comment\n  : socks}\n$ING$TAIL"
  'originRequest: {? &b "proxyType"\n  : socks}\n'"$ING$TAIL"
  "originRequest: {? !<tag:example.com,2026:x> proxyType\n  : socks}\n$ING$TAIL"
  "$ING    originRequest: {? &b proxyType\n      : socks}\n$TAIL"
  "$ING    originRequest: {? !mytag bastionMode\n      : true}\n$TAIL"
)
run_forms "M-2′ 修饰分行" 'tunnel: 1111\n' \
  "${m2_split_forms[@]}"
m2_root_split=(
  '{originRequest: {? &b proxyType\n  : socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {? !mytag bastionMode\n  : true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-2′ flow根修饰分行" '' "${m2_root_split[@]}"
# 正向：正常 origin 子树不误杀——同行显
# 式键普通字段、锚点键同行、跨行 flow 正
# 常键值（冒号同行、值续行）。
m2_good_forms=(
  "originRequest: {connectTimeout: 30s, noTLSVerify: true}\n$ING$TAIL"
  "originRequest: {? connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: {? &b connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: {&b connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: {\n  connectTimeout: 30s,\n  noTLSVerify: true}\n$ING$TAIL"
  "originRequest: {connectTimeout:\n  30s}\n$ING$TAIL"
  "$ING    originRequest:\n      connectTimeout: 30s\n      noTLSVerify: true\n$TAIL"
)
form_no=0
for form in "${m2_good_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-2′ 正向$form_no"
done
reset_base

# --- M-3′ proxyType 值转义字符串 ---
# 双引号值含反斜杠转义 fail-closed 按模式
# 存在计（不做转义解码：转义 direct 同拒
# 绝，口径披露）；\u/\x/\U、锚点/标签前
# 缀、flow/块式/条目/flow 根同口径。
# 注意 printf %b 双写反斜杠留字面转义。
m3_esc_forms=(
  'originRequest: {proxyType: "soc\\u006bs"}\n'"$ING$TAIL"
  'originRequest: {proxyType: "\\u0073ocks"}\n'"$ING$TAIL"
  'originRequest:\n  proxyType: "soc\\x6bs"\n'"$ING$TAIL"
  'originRequest:\n  proxyType: "soc\\U0000006bs"\n'"$ING$TAIL"
  'originRequest:\n  proxyType: &b "soc\\u006bs"\n'"$ING$TAIL"
  'originRequest:\n  proxyType: !mytag "soc\\u006bs"\n'"$ING$TAIL"
  'originRequest:\n  proxyType: &b !mytag "soc\\u006bs"\n'"$ING$TAIL"
  "$ING"'    originRequest:\n      proxyType: "soc\\u006bs"\n'"$TAIL"
  "$ING"'    originRequest: {proxyType: "soc\\u006bs"}\n'"$TAIL"
  'originRequest:\n  proxyType: "direc\\u0074"\n'"$ING$TAIL"
  'originRequest:\n  bastionMode: "tr\\u0075e"\n'"$ING$TAIL"
  'originRequest:\n  bastionMode: &b "tr\\u0075e"\n'"$ING$TAIL"
  # bastionMode 非 false 值一律按模式存在
  # （既有口径）：单引号双写解码 tr'ue 非
  # false，fail-closed 拒绝不假干净
  "originRequest:\n  bastionMode: 'tr''ue'\n$ING$TAIL"
)
run_forms "M-3′ 转义值" 'tunnel: 1111\n' "${m3_esc_forms[@]}"
m3_root_esc=(
  '{originRequest: {proxyType: "soc\\u006bs"}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-3′ flow根转义值" '' "${m3_root_esc[@]}"
# 单引号 'socks' 检出（对照已挡）
reset_base
printf "tunnel: 1111\noriginRequest:\n  proxyType: 'socks'\n%b%b" \
  "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
four_gates_reject_indirect "M-3′ 单引号socks"
# 正向：可见非 socks 值不误杀——""/direct
# （双/单引号/平标量/锚点）、单引号双写
# '' 解码后非 socks（'soc''ks'=soc'ks）、
# bastionMode 'false'/"false"、note 引号
# 内模式字样带转义。
m3_good_forms=(
  'originRequest:\n  proxyType: ""\n'"$ING$TAIL"
  'originRequest:\n  proxyType: "direct"\n'"$ING$TAIL"
  "originRequest:\n  proxyType: 'direct'\n$ING$TAIL"
  "originRequest:\n  proxyType: direct\n$ING$TAIL"
  'originRequest:\n  proxyType: &b "direct"\n'"$ING$TAIL"
  "originRequest:\n  proxyType: 'soc''ks'\n$ING$TAIL"
  "originRequest: {proxyType: 'soc''ks'}\n$ING$TAIL"
  "originRequest:\n  bastionMode: 'false'\n$ING$TAIL"
  'originRequest:\n  bastionMode: "false"\n'"$ING$TAIL"
  'originRequest: {note: "proxyType: \\"soc\\u006bs\\""}\n'"$ING$TAIL"
)
form_no=0
for form in "${m3_good_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-3′ 正向$form_no"
done
reset_base

# --- 低危：跨行 ingress flow 尾随垃圾 ---
low_trailing_forms=(
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}]garbage\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}] garbage\n'
  'ingress:\n  - {hostname: blog.example.com,\n     service: http://localhost:3000}garbage\n  - service: http_status:404\n'
)
run_forms "低危 跨行尾随" 'tunnel: 1111\n' \
  "${low_trailing_forms[@]}"
# 正向：跨行 ingress flow 正常闭合/尾随
# 注释不误杀。
low_good_forms=(
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}]\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}] # comment\n'
)
form_no=0
for form in "${low_good_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  clean_form "低危 跨行正向$form_no"
  # 跨行 ingress flow 改写不支持是既有口径
  # （顶层键形态门），只要求分类/面板干净
  check "低危 跨行正向$form_no unsupported既有拒绝" 0 \
    "$(unsupported_rc)"
done
reset_base
# 低危顺手：YAML 非法形态 origin 相关同
# fail-closed（flow 内 &b ? 键、无 ? 分行
# 引号/平标量/锚点键），配置本不可解析。
low_illegal_forms=(
  "originRequest: {&b ? proxyType: socks}\n$ING$TAIL"
  'originRequest: {"proxyType"\n  : socks}\n'"$ING$TAIL"
  "originRequest: {proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {&b proxyType\n  : socks}\n$ING$TAIL"
)
run_forms "低危 非法形态" 'tunnel: 1111\n' \
  "${low_illegal_forms[@]}"
# 口径对照：他段普通值非法锚点已判定低
# 危不修（CHANGELOG 注明），不扩范围——
# note 段不进 origin/ingress 判定仍干净。
reset_base
printf 'tunnel: 1111\nnote: &b.x foo\n%b%b' \
  "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
clean_form "低危 他段非法锚点口径"
reset_base

# 文档同步
has "文档54 README条目" "$(cat README.md)" "第五十四轮"
has "文档54 README.en条目" "$(cat README.en.md)" "Round 54"
has "文档54 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十四轮"
has "文档54 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十四轮"
has "文档54 check登记" "$(cat tests/check.sh)" "test-round54.sh"
has "文档54 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
