#!/usr/bin/env bash
# 第四十九轮回归：第48轮再审计4组中危
# （入口 env 换行死循环、解释器进程 ld.so
# 环境边界、ingress 条目形态、面板形态）
# + 低危顺手。全部 stub fixture，不碰真机。
# 生产入口以 TSM_STATE 落生产路径模拟
# （仓库属主检查拒绝即证明已越过净化到达
# 信任检查，且未死循环：超时 rc=124 即红）。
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
PINNED_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PROD_ENV=(PATH="$PINNED_PATH" HOME=/root LANG=C.UTF-8
  LC_ALL=C.UTF-8 TMPDIR=/tmp
  TSM_STATE=/var/lib/tailscale-vps-manager)

# --- M-A1 入口 env 换行死循环 ---
# 含换行 cwd：PWD 值含换行不得判脏死循环
mkdir -p "$TSM_STATE/cwd/a
b"
tout=$(cd "$TSM_STATE/cwd/a
b" && env -i "${PROD_ENV[@]}" PWD="$PWD" \
  timeout 5 /bin/bash --posix \
  "$OLDPWD/scripts/tvm-manager.sh" version 2>&1); rc=$?
check "M-A1 换行cwd不死循环" 1 "$rc"
has "M-A1 换行cwd到达信任检查" "$tout" "不是 root 所有"
# keep 值含换行/控制字符：SSH/SUDO 非法丢弃不循环
for spec in \
  "SSH_CONNECTION=1.2.3.4 1 5.6.7.8 22
PATH=/evil" \
  "SUDO_USER=alice
PATH=/evil" \
  "SSH_CONNECTION=1.2.3.4	1 5.6.7.8 22"; do
  tout=$(env -i "${PROD_ENV[@]}" "$spec" \
    timeout 5 /bin/bash --posix scripts/tvm-manager.sh \
    version 2>&1); rc=$?
  check "M-A1 keep非法丢弃不循环[${spec%%=*}/$(printf '%s' "$spec" | wc -l)]" \
    1 "$rc"
  has "M-A1 keep非法到达信任检查[${spec%%=*}]" "$tout" \
    "不是 root 所有"
done
# TSM_* 含控制字符：拒绝并明说，不循环不落信任检查
for spec in \
  "TSM_STATE=/var/lib/tailscale-vps-manager
evil" \
  "TSM_CONF=/etc/tvm.conf	evil" \
  "TSM_CLOUDFLARED_CONF=/etc/cf.yml
evil"; do
  tout=$(env -i "${PROD_ENV[@]}" "$spec" \
    timeout 5 /bin/bash --posix scripts/tvm-manager.sh \
    version 2>&1); rc=$?
  check "M-A1 TSM控制字符拒绝[${spec%%=*}]" 1 "$rc"
  has "M-A1 TSM控制字符明说[${spec%%=*}]" "$tout" "控制字符"
done
# 重复 env 条目：execve 重复名歧义消除（判脏重
# exec 折叠为单一白名单，不循环）
cat >"$TSM_STATE/dup_exec.py" <<'PY'
import ctypes, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
argv = (ctypes.c_char_p * 5)(b"bash", b"--posix",
        b"scripts/tvm-manager.sh", b"version", None)
pairs = [a.encode() for a in sys.argv[1:]]
envp = (ctypes.c_char_p * (len(pairs) + 1))(*pairs, None)
libc.execve(b"/bin/bash", argv, envp)
sys.exit(127)
PY
tout=$(timeout 5 python3 "$TSM_STATE/dup_exec.py" \
  "PATH=$PINNED_PATH" "PATH=/evil" "HOME=/root" \
  "LANG=C.UTF-8" "LC_ALL=C.UTF-8" "TMPDIR=/tmp" \
  "SSH_CONNECTION=a" "SSH_CONNECTION=b" \
  "TSM_STATE=/var/lib/tailscale-vps-manager" 2>&1); rc=$?
check "M-A1 重复env不循环" 1 "$rc"
has "M-A1 重复env到达信任检查" "$tout" "不是 root 所有"
tout=$(timeout 5 python3 "$TSM_STATE/dup_exec.py" \
  "PATH=$PINNED_PATH" "HOME=/root" "LANG=C.UTF-8" \
  "LC_ALL=C.UTF-8" "TMPDIR=/tmp" \
  "SSH_CONNECTION=a" "SSH_CONNECTION=x
PATH=/evil" \
  "TSM_STATE=/var/lib/tailscale-vps-manager" 2>&1); rc=$?
check "M-A1 重复SSH换行不循环" 1 "$rc"
has "M-A1 重复SSH换行到达信任检查" "$tout" "不是 root 所有"
tout=$(timeout 5 python3 "$TSM_STATE/dup_exec.py" \
  "PATH=$PINNED_PATH" "HOME=/root" "LANG=C.UTF-8" \
  "LC_ALL=C.UTF-8" "TMPDIR=/tmp" \
  "TSM_STATE=/var/lib/tailscale-vps-manager" \
  "TSM_STATE=/var/lib/x
evil" 2>&1); rc=$?
check "M-A1 重复TSM控制字符拒绝" 1 "$rc"
has "M-A1 重复TSM控制字符明说" "$tout" "控制字符"
# hostile 父进程自杀须 KILL：BASH_ENV 忽略 TERM
# 且 exit 函数返回时父进程不得继续执行脚本
printf '%s\n' \
  "trap '' TERM" \
  "exec() { echo fn-exec >>\"$TSM_STATE/hostile.log\"; }" \
  "exit() { echo fn-exit >>\"$TSM_STATE/hostile.log\"; return 0; }" \
  >"$TSM_STATE/evil-bash-env.sh"
rm -f "$TSM_STATE/hostile.log"
env -i "${PROD_ENV[@]}" \
  BASH_ENV="$TSM_STATE/evil-bash-env.sh" \
  timeout 5 /bin/bash scripts/tvm-manager.sh version \
  >/dev/null 2>&1; rc=$?
check "M-A1 hostile父进程KILL退出码" 137 "$rc"
check "M-A1 hostile冒充函数未调用" "" \
  "$(cat "$TSM_STATE/hostile.log" 2>/dev/null)"
# BASH_FUNC_builtin 冒充同 hostile：判定段 builtin
# read 不得被调用，父进程 KILL
rm -f "$TSM_STATE/hostile.log"
(
  builtin() { echo fn-builtin >>"$TSM_STATE/hostile.log"; return 1; }
  export -f builtin
  env -u TSM_TEST_MODE \
    TSM_STATE=/var/lib/tailscale-vps-manager \
    timeout 5 /bin/bash scripts/tvm-manager.sh version \
    >/dev/null 2>&1
); rc=$?
check "M-A1 builtin冒充父进程KILL" 137 "$rc"
check "M-A1 builtin冒充未调用" "" \
  "$(cat "$TSM_STATE/hostile.log" 2>/dev/null)"
# 入口三文件 NUL 解析形态
for f in scripts/tvm-manager.sh scripts/tsm-manager.sh run.sh; do
  body=$(cat "$f")
  has "M-A1 $f proc environ NUL解析" "$body" "/proc/self/environ"
  has "M-A1 $f read -d NUL" "$body" "read -r -d ''"
  has "M-A1 $f hostile KILL" "$body" "kill -KILL"
  hasnt "M-A1 $f 不再行转储env" "$body" '_tsm_entry_dump=$('
done
reset_base

# --- M-A2 解释器进程 ld.so 环境边界 ---
for f in scripts/tvm-manager.sh scripts/tsm-manager.sh run.sh; do
  shebang=$(head -1 "$f")
  has "M-A2 $f shebang剥LD_TRACE" "$shebang" \
    "-u LD_TRACE_LOADED_OBJECTS"
  check "M-A2 $f shebang长度内" 1 \
    "$(( ${#shebang} <= 255 ))"
done
has "M-A2 wrapper生成剥LD_TRACE" "$(cat run.sh)" \
  "-u LD_TRACE_LOADED_OBJECTS"
has "M-A2 guard认新wrapper" "$(cat scripts/lib/guard.sh)" \
  "LD_TRACE_LOADED_OBJECTS"
has "M-A2 README解释器进程" "$(cat README.md)" "解释器进程"
has "M-A2 README LD_TRACE假成功" "$(cat README.md)" \
  "LD_TRACE_LOADED_OBJECTS"
has "M-A2 README env_delete" "$(cat README.md)" "env_delete"
has "M-A2 README systemd干净环境" "$(cat README.md)" \
  "systemd"
has "M-A2 README.en interpreter" "$(cat README.en.md)" \
  "interpreter process"
has "M-A2 README.en LD_TRACE" "$(cat README.en.md)" \
  "LD_TRACE_LOADED_OBJECTS"
has "M-A2 README.en env_delete" "$(cat README.en.md)" \
  "env_delete"
has "M-A2 CHANGELOG解释器进程" "$(cat CHANGELOG.md)" \
  "解释器进程"
has "M-A2 安全说明解释器进程" \
  "$(cat docs/安全与影响说明.md)" "解释器进程"
has "M-A2 安全说明 env_delete" \
  "$(cat docs/安全与影响说明.md)" "env_delete"

# --- M-B ingress 条目形态 ---
# 别名/锚点/标签/标量/嵌套序列条目一律分类器
# 无法判定；no_public/危险门/unsupported 同
# 口径拒绝；add 不静默丢条目（文件不变）。
ingress_forms=(
  'x: &route {hostname: blog.example.com, service: http://localhost:9999}\ningress:\n  - *route\n  - service: http_status:404\n'
  'ingress:\n  - &a {hostname: blog.example.com, service: http://localhost:9999}\n  - service: http_status:404\n'
  'ingress:\n  - &a\n    hostname: blog.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n'
  'ingress:\n  - !!map {hostname: blog.example.com, service: http://localhost:9999}\n  - service: http_status:404\n'
  'ingress:\n  - !foo {hostname: blog.example.com, service: http://localhost:9999}\n  - service: http_status:404\n'
  'ingress:\n  - justastring\n  - service: http_status:404\n'
  'ingress:\n  - 12345\n  - service: http_status:404\n'
  'ingress:\n  - "quoted-scalar"\n  - service: http_status:404\n'
  'ingress:\n  - - hostname: blog.example.com\n      service: http://localhost:9999\n  - service: http_status:404\n'
  'ingress:\n  - [{hostname: blog.example.com, service: http://localhost:9999}]\n  - service: http_status:404\n'
  'x: &route {hostname: blog.example.com, service: http://localhost:9999}\ningress: [*route, {service: http_status:404}]\n'
  'ingress: [&a {hostname: blog.example.com, service: http://localhost:9999}, {service: http_status:404}]\n'
  'ingress: [!!map {hostname: blog.example.com, service: http://localhost:9999}, {service: http_status:404}]\n'
  'ingress: [justastring, {service: http_status:404}]\n'
  'ingress: [[{hostname: blog.example.com, service: http://localhost:9999}], {service: http_status:404}]\n'
  'ingress: [12345, {service: http_status:404}]\n'
  '{tunnel: 1111, x: &route {hostname: blog.example.com, service: http://localhost:9999}, ingress: [*route, {service: http_status:404}]}\n'
  '{tunnel: 1111, ingress: [&a {hostname: blog.example.com, service: http://localhost:9999}, {service: http_status:404}]}\n'
  '{tunnel: 1111, ingress: [!!map {hostname: blog.example.com, service: http://localhost:9999}, {service: http_status:404}]}\n'
  '{tunnel: 1111, ingress: [justastring, {service: http_status:404}]}\n'
  '{tunnel: 1111, ingress: [[{hostname: blog.example.com, service: http://localhost:9999}], {service: http_status:404}]}\n'
  'Ingress:\n  - hostname: blog.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n'
  'INGRESS: [{hostname: blog.example.com, service: http://localhost:9999}, {service: http_status:404}]\n'
  '{tunnel: 1111, Ingress: [{hostname: blog.example.com, service: http://localhost:9999}, {service: http_status:404}]}\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:9999\ningress:\n  - service: http_status:404\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:9999}]\ningress:\n  - service: http_status:404\n'
  '{tunnel: 1111, ingress: [{hostname: blog.example.com, service: http://localhost:9999}], ingress: [{service: http_status:404}]}\n'
  'Ingress:\n  - service: http_status:404\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:9999\n'
)
form_no=0
for form in "${ingress_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 11111111-2222-3333-4444-555555555555\ncredentials-file: /tmp/x.json\n%b' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  # flow 根形态自带 tunnel 键，避免重复顶层键干扰
  case $form in
    '{'*) printf '%b' "$form" >"$TSM_CLOUDFLARED_CONF" ;;
  esac
  check "M-B 形态$form_no 分类器无法判定" 1 \
    "$([[ -n $(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF") ]] && echo 1 || echo 0)"
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "M-B 形态$form_no no_public拒绝" 1 "$((rc != 0))"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-B 形态$form_no 危险门拒绝" 0 "$rc"
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-B 形态$form_no unsupported拒绝" 0 "$rc"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  tout=$(printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 2>&1); rc=$?
  check "M-B 形态$form_no add拒绝" 1 "$((rc != 0))"
  check "M-B 形态$form_no add不丢条目文件不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
done
# 正向对照：正常三形 + 他段惰性条目形态不误报
reset_base
check "M-B 正向块式分类器干净" "" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")"
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "M-B 正向块式 no_public" 0 "$rc"
printf 'tunnel: 1111\ningress: [{service: http_status:404}]\n' \
  >"$TSM_CLOUDFLARED_CONF"
has "M-B flow白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
printf '{tunnel: 1111, ingress: [{service: http_status:404}]}\n' \
  >"$TSM_CLOUDFLARED_CONF"
has "M-B flow根白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
credentials-file: /tmp/x.json
other: &x {hostname: inert.example.com, service: http://localhost:9999}
other2: [*x, scalar, [nested], !!map {a: 1}]
ingress:
  - service: http_status:404
EOF
has "M-B 他段未知键白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "M-B 他段惰性 no_public白名单拒绝" 1 "$((rc != 0))"
reset_base

# --- M-D 面板形态 ---
panel_forms=(
  'server:\n  nested: {port: 18081}\n  port: 18080\n'
  'server:\n  nested: {port: 18081}\n'
  'server:\n  nested: [{port: 18081}]\n  port: 18080\n'
  'server:\n  port:18080\n'
  'server: {port:18080}\n'
  'server:{port: 18080}\n'
  'other:foo\nserver:\n  port: 18080\n'
  'other:\n  - port:18080\nserver:\n  port: 18080\n'
  'server:\n  "port":18080\n'
  "server:\n  'port':18080\n"
  'other: >-foo\n  x\nserver:\n  port: 18080\n'
  'other: >+-\n  x\nserver:\n  port: 18080\n'
  'other: >0\n  x\nserver:\n  port: 18080\n'
  'other: >10\n  x\nserver:\n  port: 18080\n'
  'other: >--\n  x\nserver:\n  port: 18080\n'
  'other: | -\n  x\nserver:\n  port: 18080\n'
  'other: -\tfoo\nserver:\n  port: 18080\n'
  'other: ?\tfoo\nserver:\n  port: 18080\n'
  'other: :\tfoo\nserver:\n  port: 18080\n'
  'other: foo:\tbar\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "M-D 形态$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "M-D 形态$form_no reason只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
  check "M-D 形态$form_no known为空" "" \
    "$(tsm_setup_panel_known_ports)"
  check "M-D 形态$form_no 常见端口fail-closed" 0 \
    "$(blocked_rc app.example.com 10086)"
done
# 正向对照：引号键 flow 合法、block scalar 合法头、
# 平标量指示符无空白合法、他段撇号不误拒
panel_good=(
  'server: {"port":18080}\n'
  "server: {'port':18080}\n"
  'server:\n  "port": 18080\n'
  'server: {port: 18080}\n'
  'other: >-\n  x\nserver:\n  port: 18080\n'
  'other: |2-\n  x\nserver:\n  port: 18080\n'
  'other: >2-\n  x\nserver:\n  port: 18080\n'
  'other: &a >-\n  x\nserver:\n  port: 18080\n'
  'other: !!str |-\n  x\nserver:\n  port: 18080\n'
  'other: -foo\nserver:\n  port: 18080\n'
  'other: ?foo\nserver:\n  port: 18080\n'
  'other: :foo\nserver:\n  port: 18080\n'
  'other: a:b\nserver:\n  port: 18080\n'
  "other: {note: don't, x: 1}\nserver:\n  port: 18080\n"
  "other: {note: it's fine}\nserver:\n  port: 18080\n"
  "note: it's fine\nserver:\n  port: 18080\n"
  'server:\n  tls:\n    port: 8443\n  port: 18080\n'
  'server:\n  list:\n    - port: 18081\n  port: 18080\n'
)
form_no=0
for form in "${panel_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "M-D 正向$form_no 仍采信" 18080 \
    "$(tsm_setup_panel_config_ports)"
  check "M-D 正向$form_no 无reason" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
reset_base

# --- 低危：他段撇号误拒（ingress add）---
for form in \
  "other: {note: don't}\ningress:\n  - service: http_status:404\n" \
  "other:\n  note: don't\ningress:\n  - service: http_status:404\n"; do
  reset_base
  printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\n%b' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  has "低危 他段未知键白名单拒绝" \
    "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
    "白名单外形态"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  tout=$(printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 2>&1); rc=$?
  check "低危 他段撇号 add白名单拒绝" 1 "$((rc != 0))"
  check "低危 他段撇号 add文件不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
done
reset_base

# --- 低危：惰性模式键误报 ---
inert_mode_forms=(
  'other:\n  originRequest:\n    bastionMode: true\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'other:\n  originRequest:\n    proxyType: socks\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'other: {originRequest: {bastionMode: true}}\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'notes: |\n  bastionMode: true\n  proxyType: socks\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
)
form_no=0
for form in "${inert_mode_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\n%b' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  check "低危 惰性模式键$form_no 不误报" "" \
    "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "低危 惰性模式键$form_no hits白名单无法判定" 2 "$rc"
done
# 正向：真条目 originRequest 模式键仍检出
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
    originRequest:
      bastionMode: true
  - service: http_status:404
EOF
has "低危 真bastionMode仍检出" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")" \
  "bastion"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
    originRequest: {proxyType: socks}
  - service: http_status:404
EOF
has "低危 真proxyType仍检出" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")" \
  "socks-proxy"
reset_base

# --- 低危：guard 重复 status 键 ---
printf '# generation=gen1\n# backend=iptables\n' \
  >"$TSM_FW_SNAPSHOT"
for dup in \
  'status=pending
status=unlocked' \
  'status=unlocked
status=pending' \
  'STATUS=pending
status=pending' \
  'status =pending
status=confirmed'; do
  printf 'backend=iptables\n%s\ntailnet_ports=22 9999\n' \
    "$dup" >"$TSM_GUARD_STATE"
  check "低危 guard重复status判unknown" "unknown" \
    "$(tsm_guard_status)"
  before=$(cat "$TSM_GUARD_STATE")
  tsm_guard_write_state iptables 0 0 confirmed "" \
    >/dev/null 2>&1; rc=$?
  check "低危 guard重复status拒绝洗白" 1 "$((rc != 0))"
  check "低危 guard重复status状态不变" "$before" \
    "$(cat "$TSM_GUARD_STATE")"
done
printf 'backend=iptables\nstatus=pending\nstatus=unlocked\ntailnet_ports=22 9999\n' \
  >"$TSM_GUARD_STATE"
tsm_guard_write_state iptables 0 0 rollback-failed "" \
  >/dev/null 2>&1; rc=$?
check "低危 guard重复status rollback-failed不砖" 0 "$rc"
check "低危 guard重复status写后单一status" 1 \
  "$(grep -ac '^status=' "$TSM_GUARD_STATE")"
printf 'backend=iptables\nstatus=pending\n' >"$TSM_GUARD_STATE"
check "低危 guard单一status仍认" "pending" \
  "$(tsm_guard_status)"
reset_base

# --- 低危：create 父目录预检 ---
for kind in file symlink; do
  reset_base
  rm -rf "$TSM_STATE/cfparent"
  if [[ $kind == file ]]; then
    printf 'x\n' >"$TSM_STATE/cfparent"
  else
    mkdir -p "$TSM_STATE/cfreal"
    ln -s "$TSM_STATE/cfreal" "$TSM_STATE/cfparent"
  fi
  export TSM_CLOUDFLARED_CONF=$TSM_STATE/cfparent/config.yml
  : >"$TSM_STATE/calls.log"
  tout=$(printf 'yes\n' | tsm_cf_create newname 2>&1); rc=$?
  check "低危 create父目录$kind 拒绝" 1 "$((rc != 0))"
  hasnt "低危 create父目录$kind 未执行tunnel create" \
    "$(cat "$TSM_STATE/calls.log")" "tunnel create"
  has "低危 create父目录$kind 明说父目录" "$tout" "父目录"
done
reset_base
rm -rf "$TSM_STATE/cfmissing"
export TSM_CLOUDFLARED_CONF=$TSM_STATE/cfmissing/sub/config.yml
: >"$TSM_STATE/calls.log"
tout=$(printf 'yes\n' | tsm_cf_create newname 2>&1); rc=$?
check "低危 create父目录缺失预建后成功" 0 "$rc"
has "低危 create父目录缺失配置落盘" \
  "$(cat "$TSM_CLOUDFLARED_CONF" 2>/dev/null)" "tunnel:"
reset_base

# --- 低危：whitelist 0 语义 ---
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf '0\n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist 0取消非零" 1 "$((rc != 0))"
has "低危 whitelist 0明说取消" "$tout" "取消"
has "低危 whitelist提示含0取消" "$tout" "0 取消"
hasnt "低危 whitelist 0未写配置" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf '0 22\nall\nyes\n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist含0留步后all接受" 0 "$rc"
has "低危 whitelist含0明说" "$tout" "0"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf 'abc\nall\nyes\n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist非法留步后all接受" 0 "$rc"
reset_base

# 文档同步
has "文档49 README条目" "$(cat README.md)" "第四十九轮"
has "文档49 README.en条目" "$(cat README.en.md)" "Round 49"
has "文档49 CHANGELOG条目" "$(cat CHANGELOG.md)" "第四十九轮"
has "文档49 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第四十九轮"
has "文档49 check登记" "$(cat tests/check.sh)" "test-round49.sh"
has "文档49 check文件数42" "$(cat tests/check.sh)" \
  "file_count < 42"

exit $fail
