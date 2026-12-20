#!/usr/bin/env bash
# 第五十轮回归：第49轮再审计2条中危
# （面板冒号后正则 \t 字面 t、ingress 块式
# 跨行 flow 条目四门假干净）+ 低危顺手
# （shebang 缩短 PATH 兼收 LD_DEBUG、
# OriginRequest 大小写、面板平标量中段 tab、
# create 父目录符号链接口径）。全部 stub
# fixture，不碰真机。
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
  "$TSM_STATE/panel-install" "$TSM_STATE/evilbin"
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
hasnt() { case $2 in *"$3"*) check "$1" 1 0 ;; *) check "$1" 1 1 ;; esac; }
run() { local input=$1; shift
  printf '%s' "$input" | timeout 20 bash scripts/tvm-manager.sh "$@" 2>&1; }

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

# --- M-1 面板冒号后 \t 字面 t bug ---
# 正则 [^\ \t] 在 bash ERE 里 \t 是字面 t：t 开头
# 合法值被误拒整文件作废，空格后 tab 反被采信。
# 三调用点（块式键行/序列项/flow 段）同矩阵：
# t 开头合法采信，tab 分隔（紧跟冒号/空格后）
# 一律不采信，冒号粘连仍不采信。
panel_good50=(
  'note: test\nserver:\n  port: 18080\n'
  'note: t\nserver:\n  port: 18080\n'
  'note: true\nserver:\n  port: 18080\n'
  'note:   test value\nserver:\n  port: 18080\n'
  'server:\n  note: test\n  port: 18080\n'
  'other:\n  - name: test\nserver:\n  port: 18080\n'
  'other:\n  - name: t123\nserver:\n  port: 18080\n'
  'other: {name: test, x: 1}\nserver:\n  port: 18080\n'
  'other: {name: t}\nserver:\n  port: 18080\n'
  'other: {"name": test}\nserver:\n  port: 18080\n'
  'other: {"name":test}\nserver:\n  port: 18080\n'
  "other: {'name': test}\nserver:\n  port: 18080\n"
  'server: {port: 18080, note: test}\n'
  'server: {note: test, port: 18080}\n'
  'server: {"port": 18080, "note": test}\n'
  'note:\nserver:\n  port: 18080\n'
  'note: # comment\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_good50[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "M-1 正向$form_no t开头仍采信" 18080 \
    "$(tsm_setup_panel_config_ports)"
  check "M-1 正向$form_no 无reason" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
panel_bad50=(
  'note:\ttest\nserver:\n  port: 18080\n'
  'note: \ttest\nserver:\n  port: 18080\n'
  'note:  \ttest\nserver:\n  port: 18080\n'
  'note:\t test\nserver:\n  port: 18080\n'
  'server:\n  note: \ttest\n  port: 18080\n'
  'other:\n  - name:\ttest\nserver:\n  port: 18080\n'
  'other:\n  - name: \ttest\nserver:\n  port: 18080\n'
  'other: {name:\ttest}\nserver:\n  port: 18080\n'
  'other: {name: \ttest}\nserver:\n  port: 18080\n'
  'other: {"name":\ttest}\nserver:\n  port: 18080\n'
  'other: {"name": \ttest}\nserver:\n  port: 18080\n'
  'note:test\nserver:\n  port: 18080\n'
  'other: {name:test}\nserver:\n  port: 18080\n'
  'server: {note: \ttest, port: 18080}\n'
)
form_no=0
for form in "${panel_bad50[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "M-1 tab形态$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "M-1 tab形态$form_no reason只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
  check "M-1 tab形态$form_no known为空" "" \
    "$(tsm_setup_panel_known_ports)"
  check "M-1 tab形态$form_no 常见端口fail-closed" 0 \
    "$(blocked_rc app.example.com 10086)"
done
reset_base

# --- 低危：面板平标量中段 tab ---
# 平标量内含 tab（中段/空格后/尾随）面板自身
# 不可解析整文件作废；引号/block scalar/注释
# 内 tab 合法不误杀。
panel_tab_bad=(
  'note: foo\tbar\nserver:\n  port: 18080\n'
  'note: foo \tbar\nserver:\n  port: 18080\n'
  'note: foo\t\nserver:\n  port: 18080\n'
  'other: {name: foo\tbar}\nserver:\n  port: 18080\n'
  'other:\n  - foo\tbar\nserver:\n  port: 18080\n'
  'other:\n  - name: foo\tbar\nserver:\n  port: 18080\n'
  'other: [foo\tbar]\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_tab_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "低危 平标量tab$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "低危 平标量tab$form_no reason只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
done
panel_tab_good=(
  'note: "foo\tbar"\nserver:\n  port: 18080\n'
  "note: 'foo\\tbar'\nserver:\n  port: 18080\n"
  'other: {name: "a \tb"}\nserver:\n  port: 18080\n'
  'note: |\n  foo\tbar\nserver:\n  port: 18080\n'
  'note: foo # a\tb\nserver:\n  port: 18080\n'
  'note: foo bar\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_tab_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "低危 引号tab正向$form_no 仍采信" 18080 \
    "$(tsm_setup_panel_config_ports)"
  check "低危 引号tab正向$form_no 无reason" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
reset_base

# --- M-2 ingress 块式跨行 flow 条目 ---
# item_skip_depth 跳过段此前不打分类器标记：
# 跨行 flow 条目被静默跳过，no_public/危险门/
# unsupported/面板交叉四门假干净，add 改写
# 静默丢条目。跨行 flow 条目（含 originRequest
# 跨行）一律无法判定 fail-closed 同口径。
crossline_forms=(
  'ingress:\n  - {hostname: blog.example.com,\n      service: http://localhost:9999}\n  - service: http_status:404\n'
  'ingress:\n  - {service: http://localhost:9999,\n      hostname: blog.example.com}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000,\n      originRequest: {bastionMode: true}}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, originRequest: {noTLSVerify: true,\n      bastionMode: true}}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: {noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: {noTLSVerify: true,\n      proxyType: socks}\n  - service: http_status:404\n'
  'ingress:\n  - originRequest: {noTLSVerify: true,\n      bastionMode: true}\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com,\n      service: http://localhost:3000,\n      path: /api}\n  - service: http_status:404\n'
  'ingress:\n  - {service: http_status:200,\n      hostname: blog.example.com}\n'
  'ingress:\n  - {hostname: blog.example.com,\n      service: http://localhost:9999}\n'
)
form_no=0
for form in "${crossline_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 11111111-2222-3333-4444-555555555555\ncredentials-file: /tmp/x.json\n%b' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  check "M-2 跨行$form_no 分类器无法判定" 1 \
    "$([[ -n $(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF") ]] && echo 1 || echo 0)"
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "M-2 跨行$form_no no_public拒绝" 1 "$((rc != 0))"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-2 跨行$form_no 危险门拒绝" 0 "$rc"
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-2 跨行$form_no unsupported拒绝" 0 "$rc"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "M-2 跨行$form_no 面板交叉无法判定" 2 "$rc"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  tout=$(printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 2>&1); rc=$?
  check "M-2 跨行$form_no add不越预检拒绝" 1 "$((rc != 0))"
  check "M-2 跨行$form_no add不丢条目文件不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
done
# 未闭合 flow 条目 EOF（无续行）同样无法判定
reset_base
printf 'tunnel: 1111\ningress:\n  - {hostname: blog.example.com,\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-2 未闭合EOF分类器无法判定" 1 \
  "$([[ -n $(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF") ]] && echo 1 || echo 0)"
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "M-2 未闭合EOF no_public拒绝" 1 "$((rc != 0))"
# 正向对照：单行 flow 条目、他段跨行 flow 惰性、
# 块式 originRequest 正常形态不误报分类器
reset_base
printf 'tunnel: 1111\ningress:\n  - {service: http_status:404}\n' \
  >"$TSM_CLOUDFLARED_CONF"
has "M-2 单行flow白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "M-2 单行flow no_public白名单拒绝" 1 "$((rc != 0))"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
other:
  nested: {hostname: inert.example.com,
    service: http://localhost:9999}
ingress:
  - service: http_status:404
EOF
has "M-2 他段未知键白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "M-2 他段跨行flow no_public白名单拒绝" 1 "$((rc != 0))"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
    originRequest:
      noTLSVerify: true
  - service: http_status:404
EOF
check "M-2 正向块originRequest分类器干净" "" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")"
reset_base

# --- 低危：shebang 缩短 PATH 兼收 LD_DEBUG ---
# shebang PATH 缩短为系统四目录（入口判定段只
# 用绝对路径命令，env -i 白名单 PATH 仍全集），
# 长度内同时 -u LD_DEBUG 与 LD_TRACE 护住 bash
# 本体；wrapper 生成/guard 卸载识别同步。
SHORT_PATH=/usr/sbin:/usr/bin:/sbin:/bin
for f in scripts/tvm-manager.sh scripts/tsm-manager.sh run.sh; do
  shebang=$(head -1 "$f")
  has "低危 $f shebang剥LD_DEBUG" "$shebang" "-u LD_DEBUG"
  has "低危 $f shebang剥LD_TRACE" "$shebang" \
    "-u LD_TRACE_LOADED_OBJECTS"
  has "低危 $f shebang短PATH" "$shebang" "PATH=$SHORT_PATH "
  check "低危 $f shebang长度内" 1 \
    "$(( ${#shebang} <= 255 ))"
done
has "低危 wrapper生成剥LD_DEBUG" "$(cat run.sh)" "-u LD_DEBUG"
has "低危 wrapper生成短PATH" "$(cat run.sh)" \
  "PATH=$SHORT_PATH /bin/bash"
has "低危 guard认新wrapper" "$(cat scripts/lib/guard.sh)" \
  "LD_DEBUG"
has "低危 guard认round49旧wrapper" \
  "$(cat scripts/lib/guard.sh)" \
  "LD_TRACE_LOADED_OBJECTS -u PYTHONPATH"
# 功能：经 shebang 执行时 LD_DEBUG 已在 bash
# 启动前剥离，ld.so 调试输出只剩解释器本体
# env 一个进程（解释器进程边界，env 本体调
# 试不在剥离范围）；未剥离时 env+bash 两进程。
reset_base
tout=$(LD_DEBUG=all ./scripts/tvm-manager.sh version 2>&1); rc=$?
check "低危 LD_DEBUG shebang执行成功" 0 "$rc"
ld_pids=$(printf '%s\n' "$tout" |
  grep -aoE '^[[:space:]]*[0-9]+:' | tr -d ' :' |
  sort -u | wc -l)
check "低危 LD_DEBUG仅env本体调试" 1 "$ld_pids"
has "低危 LD_DEBUG版本输出正常" "$tout" "0.2.0"
reset_base

# --- 低危：OriginRequest 大小写 ---
# cloudflared YAML 键大小写不敏感匹配 struct
# 字段，OriginRequest/ORIGINREQUEST 等变体下
# bastionMode/proxyType 同样生效，模式键检测
# 须同口径认，不假干净；他段惰性不误报。
origin_case_forms=(
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    OriginRequest:\n      bastionMode: true\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    ORIGINREQUEST:\n      proxyType: socks\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originrequest: {bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, OriginRequest: {bastionMode: true}}\n  - service: http_status:404\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, ORIGINREQUEST: {proxyType: socks}}, {service: http_status:404}]\n'
  'ingress:\n  - OriginRequest:\n      bastionMode: true\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
)
form_no=0
for form in "${origin_case_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\n%b' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  check "低危 OriginRequest大小写$form_no 模式键检出" 1 \
    "$([[ -n $(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF") ]] && echo 1 || echo 0)"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "低危 OriginRequest大小写$form_no 面板交叉无法判定" 2 "$rc"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "低危 OriginRequest大小写$form_no 危险门拒绝" 0 "$rc"
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "低危 OriginRequest大小写$form_no unsupported拒绝" 0 "$rc"
done
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
other:
  OriginRequest:
    bastionMode: true
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
check "低危 他段OriginRequest惰性不误报" "" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
reset_base

# --- 低危：create 父目录符号链接口径 ---
# 相对路径祖先符号链接与绝对路径同口径拒绝
# （此前 comp 循环漏查相对路径首组件，create
# 会穿过链接落盘且先执行 tunnel create）。
reset_base
rm -rf "$TSM_STATE/cfreal" "$TSM_STATE/cflink" \
  "$TSM_STATE/cflink2"
mkdir -p "$TSM_STATE/cfreal/sub"
ln -s "$TSM_STATE/cfreal" "$TSM_STATE/cflink"
ln -s "$TSM_STATE/cflink" "$TSM_STATE/cflink2"
for spec in \
  "cflink/sub/config.yml" \
  "cflink/newsub/config.yml" \
  "cflink2/sub/config.yml" \
  "cflink/../cfreal/sub/config.yml"; do
  reset_base
  rm -rf "$TSM_STATE/cfreal/newsub"
  export TSM_CLOUDFLARED_CONF=$spec
  : >"$TSM_STATE/calls.log"
  tout=$(cd "$TSM_STATE" && printf 'yes\n' | \
    tsm_cf_create newname 2>&1); rc=$?
  check "低危 create相对祖先链接拒绝[$spec]" 1 \
    "$((rc != 0))"
  hasnt "低危 create相对祖先链接未执行create[$spec]" \
    "$(cat "$TSM_STATE/calls.log")" "tunnel create"
  has "低危 create相对祖先链接明说父目录[$spec]" \
    "$tout" "父目录"
  check "低危 create相对祖先链接未穿链接建目录[$spec]" 1 \
    "$([[ ! -e $TSM_STATE/cfreal/newsub ]] && echo 1 || echo 0)"
done
# 正向：相对父目录缺失预建、父目录为 . 仍可
reset_base
rm -rf "$TSM_STATE/relnew"
export TSM_CLOUDFLARED_CONF=relnew/sub/config.yml
: >"$TSM_STATE/calls.log"
tout=$(cd "$TSM_STATE" && printf 'yes\n' | \
  tsm_cf_create newname 2>&1); rc=$?
check "低危 create相对父目录缺失成功" 0 "$rc"
has "低危 create相对父目录配置落盘" \
  "$(cat "$TSM_STATE/relnew/sub/config.yml" 2>/dev/null)" \
  "tunnel:"
reset_base
rm -f "$TSM_STATE/config.yml"
export TSM_CLOUDFLARED_CONF=config.yml
tout=$(cd "$TSM_STATE" && printf 'yes\n' | \
  tsm_cf_create newname 2>&1); rc=$?
check "低危 create父目录点成功" 0 "$rc"
has "低危 create父目录点配置落盘" \
  "$(cat "$TSM_STATE/config.yml" 2>/dev/null)" "tunnel:"
reset_base

# 文档同步
has "文档50 README条目" "$(cat README.md)" "第五十轮"
has "文档50 README.en条目" "$(cat README.en.md)" "Round 50"
has "文档50 CHANGELOG条目" "$(cat CHANGELOG.md)" "第五十轮"
has "文档50 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第五十轮"
has "文档50 check登记" "$(cat tests/check.sh)" "test-round50.sh"
has "文档50 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
