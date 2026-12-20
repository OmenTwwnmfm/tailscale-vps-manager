#!/usr/bin/env bash
# 第四十七轮回归：第46轮再审计3组中危
# （环境改向整类、ingress 顶层形态分类、
# 面板子键层）+ 低危顺手。全部 stub fixture，
# 不碰真机。生产模式以 unset 覆盖变量 +
# TSM_TEST_MODE=0 模拟（PATH 仍含 stub 目录，
# 入口 PATH 钉死另以子进程断言）。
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

# stub 把完整环境落 calls.log（状态路径写死进
# 脚本，生产 env -i 不传 TSM_STATE 也能记录）。
make_stub() { # 名字 额外 case 体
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
  rm -rf "$TSM_STATE/panel/app.yaml" "$TSM_STATE/panel/app2.yaml" \
    "$TSM_STATE/panel/real.yaml"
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
PINNED_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# --- M-A′ 生产逐命令白名单环境 ---
evil_env=(
  HOME=/tmp/evil-home
  LD_PRELOAD=/tmp/evil.so LD_LIBRARY_PATH=/tmp/evil
  LD_AUDIT=/tmp/evil.so BASH_ENV=/tmp/evil.sh ENV=/tmp/evil.sh
  CURL_HOME=/tmp/evil CURL_CA_BUNDLE=/tmp/evil-ca.pem
  SSL_CERT_FILE=/tmp/evil-ca.pem SSL_CERT_DIR=/tmp/evil-ca
  SSLKEYLOGFILE=/tmp/evil-keys.log
  http_proxy=http://127.0.0.1:9999 https_proxy=http://127.0.0.1:9999
  HTTP_PROXY=http://127.0.0.1:9999 HTTPS_PROXY=http://127.0.0.1:9999
  all_proxy=socks5://127.0.0.1:9999 ALL_PROXY=socks5://127.0.0.1:9999
  no_proxy=example.com NO_PROXY=example.com
  TUNNEL_TOKEN=evil TUNNEL_URL=http://127.0.0.1:9999
  NO_AUTOUPDATE=false APT_CONFIG=/tmp/evil-apt.conf
  DNF_VAR_releasever=evil DNF0=evil DNF9=evil
  DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/evil-bus
  XDG_RUNTIME_DIR=/tmp/evil-runtime
  SYSTEMD_OFFLINE=1 SYSTEMD_LOG_LEVEL=debug
  PYTHONPATH=/tmp/evil PYTHONHOME=/tmp/evil
  TS_AUTHKEY=evil DEBIAN_FRONTEND=evil
)
for cmd in curl cloudflared apt-get dnf systemctl tailscale sshd; do
  : >"$TSM_STATE/calls.log"
  (
    case $cmd in
      curl) unset TSM_CURL_CMD ;;
      cloudflared) unset TSM_CLOUDFLARED_CMD ;;
      apt-get) unset TSM_APT_GET_CMD ;;
      dnf) unset TSM_DNF_CMD ;;
      systemctl) unset TSM_SYSTEMCTL_CMD ;;
      tailscale) unset TSM_TAILSCALE_CMD ;;
      sshd) unset TSM_SSHD_CMD ;;
    esac
    export "${evil_env[@]}"
    TSM_TEST_MODE=0 tsm_cmd "$cmd" --version >/dev/null 2>&1
  )
  log=$(cat "$TSM_STATE/calls.log")
  has "M-A′ $cmd 生产被调用" "$log" "CMD $cmd"
  has "M-A′ $cmd HOME=/root" "$log" "HOME=/root"
  has "M-A′ $cmd PATH 钉死" "$log" "PATH=$PINNED_PATH"
  evil_present=$(printf '%s\n' "$log" | grep -E \
    '^(LD_|BASH_ENV|ENV|CURL_|SSL|http_proxy|https_proxy|HTTP_PROXY|HTTPS_PROXY|all_proxy|ALL_PROXY|no_proxy|NO_PROXY|TUNNEL_|APT_CONFIG|DNF|DBUS_|XDG_|SYSTEMD_|PYTHON|TS_AUTHKEY)=' \
    || true)
  check "M-A′ $cmd 无改向环境变量" "" "$evil_present"
  hasnt "M-A′ $cmd 无 evil-home" "$log" "evil-home"
done
# 逐命令必要集
: >"$TSM_STATE/calls.log"
( unset TSM_APT_GET_CMD; export "${evil_env[@]}"
  TSM_TEST_MODE=0 tsm_cmd apt-get update >/dev/null 2>&1 )
has "M-A′ apt-get DEBIAN_FRONTEND 白名单值" \
  "$(cat "$TSM_STATE/calls.log")" "DEBIAN_FRONTEND=noninteractive"
: >"$TSM_STATE/calls.log"
( unset TSM_CLOUDFLARED_CMD; export "${evil_env[@]}"
  TSM_TEST_MODE=0 tsm_cmd cloudflared --version >/dev/null 2>&1 )
has "M-A′ cloudflared NO_AUTOUPDATE=true 钉死" \
  "$(cat "$TSM_STATE/calls.log")" "NO_AUTOUPDATE=true"
hasnt "M-A′ cloudflared 无 NO_AUTOUPDATE=false" \
  "$(cat "$TSM_STATE/calls.log")" "NO_AUTOUPDATE=false"
# 测试模式覆盖保留
: >"$TSM_STATE/calls.log"
HOME=/tmp/test-home APT_CONFIG=/tmp/test-apt.conf \
  https_proxy=http://127.0.0.1:8888 \
  tsm_cmd apt-get update >/dev/null 2>&1
log=$(cat "$TSM_STATE/calls.log")
has "M-A′ 测试模式保留 APT_CONFIG" "$log" \
  "APT_CONFIG=/tmp/test-apt.conf"
has "M-A′ 测试模式保留 HOME" "$log" "HOME=/tmp/test-home"
has "M-A′ 测试模式保留 proxy" "$log" \
  "https_proxy=http://127.0.0.1:8888"
# python3 白名单 + 隔离
pyout=$(
  TSM_TEST_MODE=0 PYTHONPATH=/tmp/evil PYTHONHOME=/tmp/evil \
    HOME=/tmp/evil-home LD_PRELOAD=/tmp/evil.so \
    tsm_python3 -c 'import os,sys; print(sorted(os.environ.items())); print(sys.path)' \
    2>/dev/null
)
has "M-A′ python3 封装存在且 HOME=/root" "$pyout" "'HOME', '/root'"
has "M-A′ python3 PATH 钉死" "$pyout" "'PATH', '$PINNED_PATH'"
hasnt "M-A′ python3 无 PYTHONPATH" "$pyout" "PYTHONPATH"
hasnt "M-A′ python3 无 PYTHONHOME" "$pyout" "PYTHONHOME"
hasnt "M-A′ python3 sys.path 无 evil" "$pyout" "/tmp/evil"
pyout=$(PYTHONPATH=/tmp/evil tsm_python3 \
  -c 'import sys; print(sys.path)' 2>/dev/null)
hasnt "M-A′ python3 测试模式 -I 仍隔离 PYTHONPATH" "$pyout" "/tmp/evil"
# 裸 python3 调用点清零（封装定义/注释/tsm_have 除外）
bare_py=$(grep -RInE '(^|[^_[:alnum:]-])python3[[:space:]]+(-|<<)' \
  scripts/ | grep -v 'tsm_python3' || true)
check "M-A′ 无裸 python3 调用点" "" "$bare_py"
# 入口 PATH 钉死：生产模式 fake stat/realpath 不得被调用
for tool in stat realpath; do
  cat >"$TSM_STATE/evilbin/$tool" <<EOF
#!/usr/bin/env bash
echo $tool >>"$TSM_STATE/evil-called.log"
exit 1
EOF
  chmod +x "$TSM_STATE/evilbin/$tool"
done
rm -f "$TSM_STATE/evil-called.log"
( env -u TSM_TEST_MODE TSM_STATE=/var/lib/tailscale-vps-manager \
    PATH="$TSM_STATE/evilbin:$PATH" \
    timeout 10 bash scripts/tvm-manager.sh help >/dev/null 2>&1 )
check "M-A′ 入口生产 PATH 钉死 fake 工具未调用" "" \
  "$(cat "$TSM_STATE/evil-called.log" 2>/dev/null)"
# 导出函数净化：BASH_FUNC stat 不得冒充系统命令
rm -f "$TSM_STATE/evil-called.log"
(
  stat() { echo stat-func >>"$TSM_STATE/evil-called.log"; return 1; }
  export -f stat
  timeout 10 bash scripts/tvm-manager.sh version >/dev/null 2>&1
)
check "M-A′ 入口导出函数净化" "" \
  "$(cat "$TSM_STATE/evil-called.log" 2>/dev/null)"
has "M-A′ run.sh wrapper env 净化" "$(cat run.sh)" "BASH_ENV"
has "M-A′ run.sh wrapper LD 净化" "$(cat run.sh)" "LD_PRELOAD"
has "M-A′ 文档 proxy 取舍" "$(cat README.md)" "代理环境变量不保留"

# --- M-B′ ingress 顶层形态分类 fail-closed ---
ingress_forms=(
  '---\n  tunnel: 1111\n  credentials-file: /tmp/x.json\n  ingress:\n    - hostname: blog.example.com\n      service: http://localhost:3000\n    - service: http_status:404\n'
  '{tunnel: 1111,\n ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '&root {tunnel: 1111, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '!!map {ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}], tunnel: 1111}\n'
  'tunnel: 1111\n&k ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'tunnel: 1111\n!!str ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'tunnel: 1111\ningress: [\n  {hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}\n]\n'
  'tunnel: 1111\nbase: &ing\n  - hostname: blog.example.com\n    service: http://localhost:3000\ningress: *ing\n'
  'tunnel: 1111\ningress: &ing\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'tunnel: 1111\nIngress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'tunnel: 1111\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\nIngress:\n  - service: http_status:404\n'
  'tunnel: 1111\ningress:\n- hostname: blog.example.com\n  service: http://localhost:3000\n- service: http_status:404\n'
  'tunnel: 1111\n? ingress\n:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
  'tunnel: 1111\n"ing\\u0072ess":\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
  'tunnel: 1111\nbase: &b {ingress: [{hostname: blog.example.com, service: http://localhost:3000}]}\n<<: *b\n'
  '{tunnel: 1111, credentials-file: /tmp/x.json}\n'
  '--- {ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  'other: {a: 1,\ningress: [{hostname: blog.example.com, service: http://localhost:3000}]}\ntunnel: 1111\n'
  'tunnel: 1111\ningress: hello\n'
  'tunnel: 1111\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n---\ningress:\n  - service: http_status:404\n'
  'tunnel: 1111\ningress: !!seq\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
  '%YAML 1.2\n---\ntunnel: 1111\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
)
form_no=0
for form in "${ingress_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf '%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  tsm_cf_ingress_unparsable_gate "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-B′ 形态$form_no unparsable 门拒绝" 1 "$((rc != 0))"
  tsm_cf_ingress_unsupported_gate "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-B′ 形态$form_no unsupported 门拒绝" 1 "$((rc != 0))"
  tsm_cf_ingress_rewrite_gate "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-B′ 形态$form_no dangerous/改写门拒绝" 1 "$((rc != 0))"
  tout=$(printf 'yes\nno\n' | tsm_cf_ingress_add shop.example.com 3001 2>&1); rc=$?
  check "M-B′ 形态$form_no add 拒绝" 1 "$((rc != 0))"
  check "M-B′ 形态$form_no add 配置不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
  tout=$(printf 'yes\n' | tsm_cf_ingress_remove blog.example.com 2>&1); rc=$?
  check "M-B′ 形态$form_no remove 拒绝" 1 "$((rc != 0))"
  check "M-B′ 形态$form_no remove 配置不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "M-B′ 形态$form_no 不算无公开路由" 1 "$((rc != 0))"
done
# 正向对照：生成器 / ---列0 / 单行 flow / 无 ingress 段
reset_base
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M-B′ 生成器形态 add 仍可" 0 "$rc"
reset_base
printf -- '---\ntunnel: 1111\ncredentials-file: /tmp/x.json\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M-B′ ---文档标记 add 白名单拒绝" 1 "$((rc != 0))"
has "M-B′ --- add 明说白名单" "$tout" "白名单"
reset_base
printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\ningress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n' \
  >"$TSM_CLOUDFLARED_CONF"
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M-B′ 单行 flow ingress add 白名单拒绝" 1 "$((rc != 0))"
check "M-B′ 单行 flow 不产重复键" 1 \
  "$(grep -cE '^ingress:' "$TSM_CLOUDFLARED_CONF")"
reset_base
printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\n' \
  >"$TSM_CLOUDFLARED_CONF"
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M-B′ 无 ingress 段 add 仍可" 0 "$rc"
reset_base

# --- M-D′ 面板子键层 ---
panel_forms=(
  'server:\n  port: 18080\n  other: &a 1\n'
  'server:\n  port: 18080\n  other: !!str x\n'
  'server:\n  port: 18080\n  <<: *a\n'
  'server:\n  "po\\u0072t": 18081\n  port: 18080\n'
  'server:\n  Port: 18081\n  port: 18080\n'
  'server:\n  Server_Port: 18081\n  port: 18080\n'
  'server:\n  port: 18080\n  - foo\n'
  'server:\n  port: 18080\n  justtext\n'
  'server: {port: 18080, other: &a 1}\n'
  'server: {port: 18080, other: !!str x}\n'
  'server: {<<: *a, port: 18080}\n'
  'server: {Port: 18081, port: 18080}\n'
  'server: {"po\\u0072t": 18081, port: 18080}\n'
  'server: {port: 18080, bogus}\n'
  'server: {other: 1, other: 2, port: 18080}\n'
  'other:\n  a: *undef\nserver:\n  port: 18080\n'
  'other:\n  a: 1\n  a: 2\nserver:\n  port: 18080\n'
  'other: 1\nother: 2\nserver:\n  port: 18080\n'
  'other: {a: 1, a: 2}\nserver:\n  port: 18080\n'
  'other: {a: *undef}\nserver:\n  port: 18080\n'
  'Server:\n  port: 18081\nserver:\n  port: 18080\n'
  'other:\n  sub:\n    a: 1\n    a: 2\nserver:\n  port: 18080\n'
  'other:\n  a: &x 1\n  b: *undef\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "M-D′ 形态$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "M-D′ 形态$form_no reason 只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
  check "M-D′ 形态$form_no known 为空" "" \
    "$(tsm_setup_panel_known_ports)"
  check "M-D′ 形态$form_no 常见端口 fail-closed" 0 \
    "$(blocked_rc app.example.com 10086)"
done
# 正向对照：他段正常嵌套/列表/已定义锚点别名
reset_base; panel_stopped
cat >"$TSM_STATE/panel/app.yaml" <<'EOF'
database:
  host: localhost
  port: 3306
other:
  - a
  - b
anchor-holder:
  a: &x 1
  b: *x
server:
  support: 3000
  port: 18080
EOF
check "M-D′ 他段正常形态仍采信" 18080 \
  "$(tsm_setup_panel_config_ports)"
check "M-D′ 他段正常无 reason" "" \
  "$(tsm_setup_panel_config_unrecognized)"
# 多文件任一不可信不关 fail-closed
reset_base; panel_stopped
printf 'server:\n  port: 18080\n' >"$TSM_STATE/panel/app.yaml"
printf 'server:\n  Port: 18081\n  port: 18082\n' \
  >"$TSM_STATE/panel/app2.yaml"
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/app.yaml:$TSM_STATE/panel/app2.yaml
check "M-D′ 多文件任一不可信 ports 空" "" \
  "$(tsm_setup_panel_config_ports)"
has "M-D′ 多文件任一不可信 reason" \
  "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
check "M-D′ 多文件任一不可信常见 fail-closed" 0 \
  "$(blocked_rc app.example.com 10086)"
tout=$(printf '\nyes\n' | tsm_setup_whitelist 2>&1); rc=$?
has "M-D′ 多文件 whitelist 明说 reason" "$tout" "只认生成器形态"
hasnt "M-D′ 多文件 whitelist 默认不含 18080" \
  "$(cat "$TSM_CONF")" "18080"
# 符号链接配置明说
reset_base; panel_stopped
printf 'server:\n  port: 18080\n' >"$TSM_STATE/panel/real.yaml"
ln -s "$TSM_STATE/panel/real.yaml" "$TSM_STATE/panel/app.yaml"
check "M-D′ 符号链接配置不采信" "" \
  "$(tsm_setup_panel_config_ports)"
has "M-D′ 符号链接配置明说" \
  "$(tsm_setup_panel_config_unrecognized)" "符号链接"
check "M-D′ 符号链接常见 fail-closed" 0 \
  "$(blocked_rc app.example.com 10086)"
printf 'server:\n  port: 18081\n' >"$TSM_STATE/panel/app2.yaml"
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/app.yaml:$TSM_STATE/panel/app2.yaml
check "M-D′ 符号链接+好文件仍不采信" "" \
  "$(tsm_setup_panel_config_ports)"
check "M-D′ 符号链接+好文件常见 fail-closed" 0 \
  "$(blocked_rc app.example.com 10086)"
# 目录形态明说
reset_base; panel_stopped
mkdir -p "$TSM_STATE/panel/app.yaml"
check "M-D′ 目录配置不采信" "" "$(tsm_setup_panel_config_ports)"
has "M-D′ 目录配置明说" \
  "$(tsm_setup_panel_config_unrecognized)" "不是普通文件"
reset_base

# --- 低危：凭据回读形态 ---
printf 'stub-cred\n' >"$TSM_STATE/cf/cred.json"
# 大小写重复键不得采信首个
cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: $TSM_STATE/cf/cred.json
Credentials-File: /tmp/other.json
ingress:
  - service: http_status:404
EOF
tsm_cf_credentials_file >/dev/null 2>&1; rc=$?
check "低危 credentials 大小写重复拒绝" 1 "$((rc != 0))"
# 锚点/别名/block scalar 值不得冒充路径
for cred_line in \
  "credentials-file: &p $TSM_STATE/cf/cred.json" \
  "credentials-file: *p" \
  "credentials-file: >-" \
  "credentials-file: !!str $TSM_STATE/cf/cred.json"; do
  cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
$cred_line
ingress:
  - service: http_status:404
EOF
  tsm_cf_credentials_file >/dev/null 2>&1; rc=$?
  check "低危 credentials 值形态拒绝 $cred_line" 1 "$((rc != 0))"
done
# 白名单口径：单引号双写/双引号反斜杠转义拒绝回读
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: '/tmp/it''s/cred.json'
ingress:
  - service: http_status:404
EOF
tsm_cf_credentials_file >/dev/null 2>&1; rc=$?
check "白名单 credentials 单引号转义拒绝" 1 "$((rc != 0))"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: "/tmp/a\"b\\c/cred.json"
ingress:
  - service: http_status:404
EOF
tsm_cf_credentials_file >/dev/null 2>&1; rc=$?
check "白名单 credentials 双引号转义拒绝" 1 "$((rc != 0))"
# 无法归类根形态下 create 不得覆盖既有配置
printf '{tunnel: 11111111-2222-3333-4444-555555555555, credentials-file: /tmp/x.json, ingress: [{service: http_status:404}]}\n' \
  >"$TSM_CLOUDFLARED_CONF"
before=$(cat "$TSM_CLOUDFLARED_CONF")
tout=$(printf 'yes\n' | tsm_cf_create newname 2>&1); rc=$?
check "低危 flow 根 create 拒绝覆盖" 1 "$((rc != 0))"
check "低危 flow 根 create 配置不变" "$before" \
  "$(cat "$TSM_CLOUDFLARED_CONF")"
has "低危 flow 根 create 明说无法归类" "$tout" "无法归类"
reset_base

# --- 低危：guard 跨状态迁移洗白面 ---
printf '# generation=gen1\n# backend=iptables\n' \
  >"$TSM_FW_SNAPSHOT"
snap_gen=$(tsm_fw_snapshot_meta generation 2>/dev/null || true)
check "低危 guard 快照痕迹 fixture" gen1 "$snap_gen"
for pair in 'confirmed pending' 'pending confirmed' \
    'rollback-failed pending' 'confirmed rollback-failed' \
    'pending rollback-failed'; do
  set -- $pair
  printf 'backend=iptables\nstatus=%s\ntailnet_ports=22 9999\n' \
    "$1" >"$TSM_GUARD_STATE"
  before=$(cat "$TSM_GUARD_STATE")
  tsm_guard_write_state iptables 0 0 "$2" "" \
    >/dev/null 2>&1; rc=$?
  if [[ $2 == rollback-failed ]]; then
    check "低危 guard $1->$2 回滚失败记录不砖" 0 "$rc"
    has "低危 guard $1->$2 保留证据标记防洗白" \
      "$(cat "$TSM_GUARD_STATE")" "state_format=2"
    _tsm_guard_evidence_shape_check "$2" >/dev/null 2>&1; rc=$?
    check "低危 guard $1->$2 形态仍判证据不足" 1 "$rc"
  else
    check "低危 guard $1->$2 核心缺失拒绝洗白" 1 "$((rc != 0))"
    check "低危 guard $1->$2 状态不变" "$before" \
      "$(cat "$TSM_GUARD_STATE")"
  fi
done
# 合法中间态 pending -> rollback-failed 不砖、不强加标记
hash64=$(printf 'a%.0s' {1..64})
printf 'backend=iptables\nstatus=pending\ntailnet_ports=22\ngeneration=gen1\nsnapshot_sha256=%s\nbaseline_sha256=\n' \
  "$hash64" >"$TSM_GUARD_STATE"
tsm_guard_write_state iptables 0 0 rollback-failed "" \
  >/dev/null 2>&1; rc=$?
check "低危 guard 中间态迁移不砖" 0 "$rc"
has "低危 guard 中间态写后完整带标记" \
  "$(cat "$TSM_GUARD_STATE")" "state_format=2"
reset_base

# --- 低危：trap SIGHUP/窗口 ---
mkdir -p "$TSM_STATE/bak"
printf 'orig\n' >"$TSM_STATE/bak/f.conf"
tsm_setup_backup_file "$TSM_STATE/bak/f.conf"
printf 'changed\n' >"$TSM_STATE/bak/f.conf"
tout=$(
  exec 2>&1
  # shellcheck disable=SC2034 # trap 处理函数读全局
  TSM_SETUP_SSHD_TRAP_TARGET=$TSM_STATE/bak/f.conf
  # shellcheck disable=SC2034 # trap 处理函数读全局
  TSM_SETUP_SSHD_TRAP_MODE=standalone
  _tsm_setup_sshd_signal HUP
)
rc=$?
check "低危 trap sshd HUP 退出码 129" 129 "$rc"
check "低危 trap sshd HUP 已回滚" orig \
  "$(cat "$TSM_STATE/bak/f.conf")"
printf 'auth-link\n' >"$TSM_STATE/ts-up.tmp"
tout=$(
  exec 2>&1
  # shellcheck disable=SC2034 # trap 处理函数读全局
  TSM_SETUP_TS_UP_TMP=$TSM_STATE/ts-up.tmp
  # shellcheck disable=SC2034 # trap 处理函数读全局
  TSM_SETUP_TS_UP_PID=""
  _tsm_setup_ts_up_signal HUP
)
rc=$?
check "低危 trap ts-up HUP 退出码 129" 129 "$rc"
check "低危 trap ts-up HUP 清理临时文件" 1 \
  "$([[ ! -e $TSM_STATE/ts-up.tmp ]] && echo 1 || echo 0)"
check "低危 trap HUP 注册两处" 2 \
  "$(grep -c "trap '_tsm_setup_.*_signal HUP' HUP" scripts/lib/setup.sh)"
has "低危 trap 处理中忽略 HUP" "$(cat scripts/lib/setup.sh)" \
  "trap '' INT TERM HUP"
trap_line=$(grep -n "trap '_tsm_setup_ts_up_signal INT' INT" \
  scripts/lib/setup.sh | head -1 | cut -d: -f1)
bg_line=$(grep -n 'tsm_cmd tailscale up' scripts/lib/setup.sh \
  | head -1 | cut -d: -f1)
check "低危 trap ts-up 先装 trap 后起后台" 1 \
  "$([[ $trap_line -lt $bg_line ]] && echo 1 || echo 0)"
reset_base

# --- 低危：whitelist 空格答案 ---
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf ' \nyes\n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist 纯空格拒绝" 1 "$((rc != 0))"
has "低危 whitelist 纯空格明说" "$tout" "空格"
hasnt "低危 whitelist 纯空格未写配置" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf ' all \nyes\n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist 两侧空格 all 接受" 0 "$rc"
has "低危 whitelist all 落空集" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS="
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf ' 22 9999 \nyes\n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist 两侧空格端口接受" 0 "$rc"
has "低危 whitelist 端口落盘" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS=22 9999"
reset_base

# --- 低危：恢复到目录假成功 ---
mkdir -p "$TSM_STATE/bak/target-dir"
printf 'orig\n' >"$TSM_STATE/bak/target-dir.bak-tvm"
tsm_setup_restore_file "$TSM_STATE/bak/target-dir" \
  >/dev/null 2>&1; rc=$?
check "低危 恢复到目录拒绝" 1 "$((rc != 0))"
check "低危 恢复到目录无临时残留" "" \
  "$(find "$TSM_STATE/bak/target-dir" -mindepth 1 -print)"
tsm_setup_write_file "$TSM_STATE/bak/target-dir" "content" \
  >/dev/null 2>&1; rc=$?
check "低危 写文件到目录拒绝" 1 "$((rc != 0))"
check "低危 写文件到目录无残留" "" \
  "$(find "$TSM_STATE/bak/target-dir" -mindepth 1 -print)"
tsm_setup_download https://example.com/x \
  "$TSM_STATE/bak/target-dir" >/dev/null 2>&1; rc=$?
check "低危 下载到目录拒绝" 1 "$((rc != 0))"
check "低危 下载到目录无残留" "" \
  "$(find "$TSM_STATE/bak/target-dir" -mindepth 1 -print)"
reset_base

# 文档同步
has "文档47 README条目" "$(cat README.md)" "第四十七轮"
has "文档47 README.en条目" "$(cat README.en.md)" "Round 47"
has "文档47 CHANGELOG条目" "$(cat CHANGELOG.md)" "第四十七轮"
has "文档47 check登记" "$(cat tests/check.sh)" "test-round47.sh"
has "文档47 check文件数42" "$(cat tests/check.sh)" "file_count < 42"

exit $fail
