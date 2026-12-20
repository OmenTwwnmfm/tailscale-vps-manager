#!/usr/bin/env bash
# 第四十八轮回归：第47轮再审计3组中危
# （入口冒充+直调环境、惰性路由提升、面板
# 非法形态采信）+ 低危顺手。全部 stub fixture，
# 不碰真机。生产入口以 TSM_STATE 落生产路径
# 模拟（仓库属主检查拒绝即证明已越过净化到达
# 信任检查，冒充函数/工具不得被调用）。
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
  "$TSM_STATE/panel-install" "$TSM_STATE/evilbin" \
  "$TSM_STATE/bak"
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
    "$TSM_STATE/panel/real.yaml" "$TSM_CLOUDFLARED_CONF"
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

# --- M-A′ 入口冒充 + 直调环境 ---
# 导出函数冒充 set/builtin/exec/command/unset/
# dirname/stat/cd/pwd + PATH 前置 fake 工具 +
# LD/BASH_ENV/直调改向变量：生产入口一律不得
# 调用冒充物（env -i 自重 exec 一次封死）。
for tool in dirname stat realpath cd pwd set builtin exec; do
  cat >"$TSM_STATE/evilbin/$tool" <<EOF
#!/usr/bin/env bash
echo path-$tool >>"$TSM_STATE/evil-called.log"
exit 1
EOF
  chmod +x "$TSM_STATE/evilbin/$tool"
done
printf 'echo bash-env >>"%s/evil-called.log"\n' "$TSM_STATE" \
  >"$TSM_STATE/evil-bash-env.sh"
rm -f "$TSM_STATE/evil-called.log"
(
  set() { echo fn-set >>"$TSM_STATE/evil-called.log"; }
  builtin() { echo fn-builtin >>"$TSM_STATE/evil-called.log"; }
  exec() { echo fn-exec >>"$TSM_STATE/evil-called.log"; }
  command() { echo fn-command >>"$TSM_STATE/evil-called.log"; }
  unset() { echo fn-unset >>"$TSM_STATE/evil-called.log"; }
  dirname() { echo fn-dirname >>"$TSM_STATE/evil-called.log"; echo /tmp; }
  stat() { echo fn-stat >>"$TSM_STATE/evil-called.log"; return 1; }
  cd() { echo fn-cd >>"$TSM_STATE/evil-called.log"; return 1; }
  pwd() { echo fn-pwd >>"$TSM_STATE/evil-called.log"; echo /tmp; }
  export -f set builtin exec command unset dirname stat cd pwd
  env -u TSM_TEST_MODE \
    TSM_STATE=/var/lib/tailscale-vps-manager \
    PATH="$TSM_STATE/evilbin:$PATH" \
    LD_PRELOAD=/tmp/evil.so LD_LIBRARY_PATH=/tmp/evil \
    BASH_ENV="$TSM_STATE/evil-bash-env.sh" \
    XTABLES_LOCKFILE=/tmp/evil.lock TZ=/tmp/evil-tz \
    GLIBC_TUNABLES=glibc.malloc.check=3 \
    MALLOC_CHECK_=3 OPENSSL_CONF=/tmp/evil.cnf \
    NLSPATH=/tmp/evil/%N LOCPATH=/tmp/evil \
    timeout 10 /bin/bash --posix scripts/tvm-manager.sh version \
    >/dev/null 2>&1
)
# BASH_ENV 在 bash --posix 直调时仍由 bash 先行
# 加载（脚本无从撤销），故此处只断言冒充函数/
# PATH 工具未被调用；BASH_ENV 剥离由 shebang/
# wrapper 文本断言承接（见下）。
evil_log=$(grep -v '^bash-env$' "$TSM_STATE/evil-called.log" 2>/dev/null || true)
check "M-A′ 生产入口冒充函数/PATH工具未调用" "" "$evil_log"
# tsm 转发入口同口径
rm -f "$TSM_STATE/evil-called.log"
(
  set() { echo fn-set >>"$TSM_STATE/evil-called.log"; }
  exec() { echo fn-exec >>"$TSM_STATE/evil-called.log"; }
  dirname() { echo fn-dirname >>"$TSM_STATE/evil-called.log"; echo /tmp; }
  export -f set exec dirname
  env -u TSM_TEST_MODE \
    TSM_STATE=/var/lib/tailscale-vps-manager \
    PATH="$TSM_STATE/evilbin:$PATH" \
    timeout 10 /bin/bash --posix scripts/tsm-manager.sh version \
    >/dev/null 2>&1
)
check "M-A′ tsm入口冒充未调用" "" \
  "$(cat "$TSM_STATE/evil-called.log" 2>/dev/null)"
# run.sh 入口同口径（属主检查拒绝前不得调用冒充物）
rm -f "$TSM_STATE/evil-called.log"
(
  set() { echo fn-set >>"$TSM_STATE/evil-called.log"; }
  exec() { echo fn-exec >>"$TSM_STATE/evil-called.log"; }
  dirname() { echo fn-dirname >>"$TSM_STATE/evil-called.log"; echo /tmp; }
  stat() { echo fn-stat >>"$TSM_STATE/evil-called.log"; return 1; }
  export -f set exec dirname stat
  env -u TSM_TEST_MODE \
    PATH="$TSM_STATE/evilbin:$PATH" \
    timeout 10 /bin/bash --posix run.sh help >/dev/null 2>&1
)
check "M-A′ run.sh入口冒充未调用" "" \
  "$(cat "$TSM_STATE/evil-called.log" 2>/dev/null)"
# shebang：env -S 剥 BASH_ENV/LD_* + 钉 PATH +
# bash --posix（特殊 builtin 不可冒充）
for f in scripts/tvm-manager.sh scripts/tsm-manager.sh run.sh; do
  shebang=$(head -1 "$f")
  has "M-A′ $f shebang env -S" "$shebang" "/usr/bin/env -S"
  has "M-A′ $f shebang 剥 BASH_ENV" "$shebang" "-u BASH_ENV"
  has "M-A′ $f shebang 剥 LD_PRELOAD" "$shebang" "-u LD_PRELOAD"
  has "M-A′ $f shebang 钉短PATH" "$shebang" \
    "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
  hasnt "M-A′ $f shebang非全集PATH" "$shebang" \
    "PATH=$PINNED_PATH"
  has "M-A′ $f shebang bash --posix" "$shebang" "/bin/bash --posix"
done
# 入口 env -i 自重 exec + 白名单全集（含直调
# 命令改向变量整类不在白名单内）
for f in scripts/tvm-manager.sh scripts/tsm-manager.sh run.sh; do
  body=$(cat "$f")
  has "M-A′ $f env -i 自重exec" "$body" 'env" -i'
  has "M-A′ $f 白名单 SSH_CONNECTION" "$body" "SSH_CONNECTION="
  has "M-A′ $f 白名单 TSM_STATE" "$body" "TSM_STATE="
  hasnt "M-A′ $f 不用 dirname 求目录" "$body" 'dirname "${BASH_SOURCE'
done
has "M-A′ common 不用 dirname 求目录" \
  "$(grep -c 'dirname' scripts/tvm-common.sh)" "0"
# wrapper 生成形态：env -i + 钉 PATH + 保留
# SSH_CONNECTION（confirm）+ bash --posix
run_body=$(cat run.sh)
has "M-A′ wrapper env -i" "$run_body" 'env -i'
has "M-A′ wrapper 保留 SSH_CONNECTION" "$run_body" \
  'SSH_CONNECTION=\$SSH_CONNECTION'
has "M-A′ wrapper bash --posix" "$run_body" "/bin/bash --posix"
has "M-A′ guard 卸载认新 wrapper" "$(cat scripts/lib/guard.sh)" \
  "SSH_CONNECTION"
# 直调命令环境：入口全集净化后 systemd-run/
# iptables/nft/ss/ip/awk/grep/date/stat/
# sha256sum/flock/getent 等继承的只有白名单；
# 改向变量名不得出现在白名单构造里。
for v in XTABLES_LOCKFILE GLIBC_TUNABLES MALLOC_ OPENSSL_CONF \
    NLSPATH LOCPATH; do
  hasnt "M-A′ 白名单无 $v" \
    "$(sed -n '1,140p' scripts/tvm-manager.sh)" "$v="
done
has "M-A′ README 全部外部命令 env -i" "$(cat README.md)" \
  "全部外部命令"
has "M-A′ README 直调命令举例" "$(cat README.md)" "XTABLES_LOCKFILE"
has "M-A′ README.en 全部外部命令" "$(cat README.en.md)" \
  "all external commands"
# 测试模式仍保留 stub 覆盖（不自重 exec 洗掉）
tout=$(run '' version); rc=$?
check "M-A′ 测试模式 version 仍可" 0 "$rc"
has "M-A′ 测试模式 version 输出" "$tout" "tailscale-vps-manager"

# --- M-B′ 惰性路由提升 ---
# 他段/嵌套/flow/block scalar/引号字符串内的
# hostname/service 不是 ingress 路由：解析/
# no_public/判重/回读/改写提升一律不得采信。
inert_forms=(
  'other:\n  - hostname: blog.example.com\n    service: http://localhost:9999\ningress:\n  - service: http_status:404\n'
  'ingress:\n  - service: http_status:404\nother:\n  - hostname: blog.example.com\n    service: http://localhost:9999\n'
  'other: {hostname: blog.example.com, service: http://localhost:9999}\ningress:\n  - service: http_status:404\n'
  'other: [{hostname: blog.example.com, service: http://localhost:9999}]\ningress:\n  - service: http_status:404\n'
  'notes: |\n  hostname: blog.example.com\n  service: http://localhost:9999\ningress:\n  - service: http_status:404\n'
  'notes: "{hostname: blog.example.com, service: http://localhost:9999}"\ningress:\n  - service: http_status:404\n'
  "notes: '{hostname: blog.example.com, service: http://localhost:9999}'\ningress:\n  - service: http_status:404\n"
  'hostname: blog.example.com\nservice: http://localhost:9999\ningress:\n  - service: http_status:404\n'
  'other:\n  sub:\n    - hostname: blog.example.com\n      service: http://localhost:9999\ningress:\n  - service: http_status:404\n'
  'other:\n  - service: http_status:200\ningress:\n  - service: http_status:404\n'
  'other:\n  - Hostname: blog.example.com\n    service: >-\n      http://localhost:9999\ningress:\n  - service: http_status:404\n'
  'other: {nested: {hostname: blog.example.com, service: http://localhost:9999}}\ningress:\n  - service: http_status:404\n'
)
form_no=0
for form in "${inert_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 11111111-2222-3333-4444-555555555555\ncredentials-file: /tmp/x.json\n%b' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  check "M-B′ 惰性$form_no 解析无路由" "" \
    "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
  check "M-B′ 惰性$form_no orphan 仅404" \
    "http_status:404" \
    "$(tsm_tunnel_ingress_orphans "$TSM_CLOUDFLARED_CONF" | cut -f1)"
  # 白名单口径：他段/未知顶层键整类拒绝，
  # 惰性路由仍不提升（解析/判重断言不变）
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "M-B′ 惰性$form_no no_public白名单拒绝" 1 \
    "$((rc != 0))"
  has "M-B′ 惰性$form_no 分类器白名单拒绝" \
    "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
    "白名单外形态"
  _tsm_cf_ingress_host_exists "$TSM_CLOUDFLARED_CONF" \
    blog.example.com >/dev/null 2>&1; rc=$?
  check "M-B′ 惰性$form_no 判重不采信" 1 "$rc"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  tout=$(printf 'yes\nno\n' | tsm_cf_ingress_add shop.example.com 3001 2>&1); rc=$?
  check "M-B′ 惰性$form_no add 白名单拒绝" 1 "$((rc != 0))"
  has "M-B′ 惰性$form_no add 明说白名单" "$tout" "白名单"
  check "M-B′ 惰性$form_no add 文件不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
  check "M-B′ 惰性$form_no 改写不提升 blog 路由" "" \
    "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF" |
      grep blog || true)"
  tout=$(printf 'yes\n' | tsm_cf_ingress_remove blog.example.com 2>&1); rc=$?
  check "M-B′ 惰性$form_no remove blog 拒绝" 1 "$((rc != 0))"
done
# 判重：惰性 blog 不提升，白名单外 add 拒绝
reset_base
printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\nother:\n  - hostname: blog.example.com\n    service: http://localhost:9999\ningress:\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
tout=$(printf 'yes\nno\n' | tsm_cf_ingress_add blog.example.com 3001 2>&1); rc=$?
check "M-B′ 惰性同名 add 白名单拒绝" 1 "$((rc != 0))"
check "M-B′ add blog 不提升惰性路由" "" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
# ingress 条目内嵌套 originRequest/note 的
# hostname/service 不覆盖真字段
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
credentials-file: /tmp/x.json
ingress:
  - hostname: app.example.com
    service: http://localhost:3000
    originRequest:
      hostname: blog.example.com
      service: http://localhost:9999
  - service: http_status:404
EOF
check "M-B′ originRequest 嵌套不提升" \
  "app.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
has "M-B′ originRequest 未知子键白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
credentials-file: /tmp/x.json
ingress:
  - {originRequest: {hostname: blog.example.com, service: http://localhost:9999}, hostname: app.example.com, service: http://localhost:3000}
  - service: http_status:404
EOF
check "M-B′ flow 嵌套不提升" \
  "app.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
# 面板交叉：惰性 blog->9999 不算面板命中/未核实
reset_base
printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\nother:\n  - hostname: blog.example.com\n    service: http://localhost:9999\ningress:\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
  >/dev/null 2>&1; rc=$?
check "M-B′ 面板交叉惰性白名单无法判定" 2 "$rc"
tout=$(tsm_tunnel_report "$TSM_CLOUDFLARED_CONF" 2>&1)
hasnt "M-B′ report 不报惰性 blog" "$tout" "blog.example.com"
hasnt "M-B′ report 无 hostname 计数误报" "$tout" "处 hostname"
# 正向对照：真 ingress 各形态仍解析
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
check "M-B′ 真块式路由仍解析" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
printf 'tunnel: 1111\ningress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-B′ 真 flow 路由仍解析" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
printf '{tunnel: 1111, other: {hostname: inert.example.com, service: http://localhost:9999}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-B′ flow 根只认 ingress 段" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
printf '  tunnel: 1111\n  ingress:\n    - hostname: blog.example.com\n      service: http://localhost:3000\n    - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-B′ 统一缩进真路由仍解析" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
printf 'tunnel: 1111\ningress:\n  - "hostname": blog.example.com\n    "service": http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-B′ 引号键真路由仍解析" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
reset_base

# --- M-D′ 面板非法形态采信 ---
panel_forms=(
  'server:\n  "port'"'"': 18081\n  port: 18080\n'
  'server:\n  '"'"'port": 18081\n  port: 18080\n'
  'server:\n  "port: 18081\n  port: 18080\n'
  'server:\n  port": 18081\n  port: 18080\n'
  'server: {"port'"'"': 18081, port: 18080}\n'
  'server:\n  - foo\n  port: 18080\n'
  'server:\n    - foo\n  port: 18080\n'
  'other:\n  - a: 1\n    a: 2\nserver:\n  port: 18080\n'
  'other:\n  - a:\n      x: 1\n    a: 2\nserver:\n  port: 18080\n'
  'other: *undef.name\nserver:\n  port: 18080\n'
  'other:\n  a: &x.y 1\n  b: *x.y\nserver:\n  port: 18080\n'
  'other: {a: *undef.name}\nserver:\n  port: 18080\n'
  'other: foo: bar\nserver:\n  port: 18080\n'
  'other: - foo\nserver:\n  port: 18080\n'
  'other: ? foo\nserver:\n  port: 18080\n'
  'other: @foo\nserver:\n  port: 18080\n'
  'other: `foo\nserver:\n  port: 18080\n'
  'other: %foo\nserver:\n  port: 18080\n'
  'other: ,foo\nserver:\n  port: 18080\n'
  'server: {nested: {port: 18081}, port: 18080}\n'
  'server: {nested: {port: 18081}}\n'
  'server: {list: [{port: 18081}], port: 18080}\n'
  'server: {nested: {server_port: 18081}, port: 18080}\n'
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
# 正向对照：成对引号键/他段序列/已定义别名/
# 平标量 URL/嵌套 flow 无 port 仍采信
reset_base; panel_stopped
cat >"$TSM_STATE/panel/app.yaml" <<'EOF'
other:
  - a: 1
    b: 2
  - a: 3
    b: 4
anchor-holder:
  a: &x 1
  b: *x
url: http://localhost:8080/path
note: hello world
server:
  "port": 18080
EOF
check "M-D′ 正向形态仍采信" 18080 \
  "$(tsm_setup_panel_config_ports)"
check "M-D′ 正向形态无 reason" "" \
  "$(tsm_setup_panel_config_unrecognized)"
reset_base; panel_stopped
printf 'server: {nested: {other: 1}, port: 18080}\n' \
  >"$TSM_STATE/panel/app.yaml"
check "M-D′ 嵌套 flow 无 port 仍采信" 18080 \
  "$(tsm_setup_panel_config_ports)"
reset_base

# --- 低危：trap 入场忽略信号明说 ---
printf 'orig\n' >"$TSM_STATE/bak/f.conf"
tsm_setup_backup_file "$TSM_STATE/bak/f.conf"
printf 'changed\n' >"$TSM_STATE/bak/f.conf"
tout=$(
  exec 2>&1
  # shellcheck disable=SC2034
  TSM_SETUP_SSHD_TRAP_TARGET=$TSM_STATE/bak/f.conf
  # shellcheck disable=SC2034
  TSM_SETUP_SSHD_TRAP_MODE=standalone
  _tsm_setup_sshd_signal INT
)
has "低危 trap sshd 明说忽略再次信号" "$tout" "忽略"
has "低危 trap sshd 明说等待回滚" "$tout" "等待"
printf 'auth-link\n' >"$TSM_STATE/ts-up.tmp"
tout=$(
  exec 2>&1
  # shellcheck disable=SC2034
  TSM_SETUP_TS_UP_TMP=$TSM_STATE/ts-up.tmp
  # shellcheck disable=SC2034
  TSM_SETUP_TS_UP_PID=""
  _tsm_setup_ts_up_signal INT
)
has "低危 trap ts-up 明说忽略再次信号" "$tout" "忽略"
reset_base

# --- 低危：guard 未知旧状态洗白 ---
printf '# generation=gen1\n# backend=iptables\n' \
  >"$TSM_FW_SNAPSHOT"
for old in 'status=weird' 'status=unknown' 'status=' \
    'backend=iptables'; do
  for new in pending confirmed; do
    printf 'backend=iptables\n%s\ntailnet_ports=22 9999\n' \
      "$old" >"$TSM_GUARD_STATE"
    before=$(cat "$TSM_GUARD_STATE")
    tsm_guard_write_state iptables 0 0 "$new" "" \
      >/dev/null 2>&1; rc=$?
    check "低危 guard 未知旧[$old]->$new 拒绝洗白" 1 \
      "$((rc != 0))"
    check "低危 guard 未知旧[$old]->$new 状态不变" \
      "$before" "$(cat "$TSM_GUARD_STATE")"
  done
  printf 'backend=iptables\n%s\ntailnet_ports=22 9999\n' \
    "$old" >"$TSM_GUARD_STATE"
  tsm_guard_write_state iptables 0 0 rollback-failed "" \
    >/dev/null 2>&1; rc=$?
  check "低危 guard 未知旧[$old]->rollback-failed 不砖" 0 "$rc"
  has "低危 guard 未知旧[$old] 保留证据标记" \
    "$(cat "$TSM_GUARD_STATE")" "state_format=2"
done
# 终态旧状态首次 pending 仍可（完整证据）
hash64=$(printf 'a%.0s' {1..64})
printf 'backend=iptables\nstatus=unlocked\n' >"$TSM_GUARD_STATE"
tsm_guard_write_state iptables 9999999999 0 pending timer \
  0 0 0 gen1 "$hash64" "$hash64" "22" >/dev/null 2>&1; rc=$?
check "低危 guard 终态->pending 完整证据仍可" 0 "$rc"
reset_base

# --- 低危：create FIFO/悬空链接预检 ---
for kind in fifo dangling dir; do
  reset_base
  rm -f "$TSM_CLOUDFLARED_CONF"
  case $kind in
    fifo) mkfifo "$TSM_CLOUDFLARED_CONF" ;;
    dangling) ln -s "$TSM_STATE/no-such-target" \
      "$TSM_CLOUDFLARED_CONF" ;;
    dir) mkdir -p "$TSM_CLOUDFLARED_CONF" ;;
  esac
  : >"$TSM_STATE/calls.log"
  tout=$(printf 'yes\n' | tsm_cf_create newname 2>&1); rc=$?
  check "低危 create $kind 拒绝" 1 "$((rc != 0))"
  hasnt "低危 create $kind 未执行 tunnel create" \
    "$(cat "$TSM_STATE/calls.log")" "tunnel create"
  has "低危 create $kind 明说形态" "$tout" "普通文件"
  rm -rf "$TSM_CLOUDFLARED_CONF"
done
reset_base

# --- 低危：whitelist 空格留步 ---
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf ' \nall\nyes\n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist 空格留步后 all 接受" 0 "$rc"
has "低危 whitelist 空格明说" "$tout" "空格"
has "低危 whitelist 留步 all 落空集" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS="
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf ' \n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist 空格后 EOF 拒绝" 1 "$((rc != 0))"
hasnt "低危 whitelist 空格 EOF 未写配置" \
  "$(cat "$TSM_CONF")" "TSM_TAILNET_PORTS"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(printf ' \n 22 9999 \nyes\n' | tsm_setup_whitelist 2>&1); rc=$?
check "低危 whitelist 空格留步后端口接受" 0 "$rc"
has "低危 whitelist 留步端口落盘" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS=22 9999"
reset_base

# --- 低危：恢复竞态残留 ---
mkdir -p "$TSM_STATE/bak2"
printf 'orig\n' >"$TSM_STATE/bak2/f.conf"
tsm_setup_backup_file "$TSM_STATE/bak2/f.conf"
printf 'changed\n' >"$TSM_STATE/bak2/f.conf"
mv() { return 1; }
tsm_setup_restore_file "$TSM_STATE/bak2/f.conf" \
  >/dev/null 2>&1; rc=$?
unset -f mv
check "低危 恢复 mv 失败拒绝" 1 "$((rc != 0))"
check "低危 恢复 mv 失败无临时残留" "" \
  "$(find "$TSM_STATE/bak2" -name '.tvm-bak.*' -print)"
mv() { return 1; }
tsm_setup_write_file "$TSM_STATE/bak2/g.conf" "content" \
  >/dev/null 2>&1; rc=$?
unset -f mv
check "低危 写文件 mv 失败拒绝" 1 "$((rc != 0))"
check "低危 写文件 mv 失败无临时残留" "" \
  "$(find "$TSM_STATE/bak2" -name '.tvm-setup.*' -print)"
has "低危 原子复制 mv -T 防移入目录" \
  "$(cat scripts/lib/setup.sh)" "mv -fT"
reset_base

# 文档同步
has "文档48 README条目" "$(cat README.md)" "第四十八轮"
has "文档48 README.en条目" "$(cat README.en.md)" "Round 48"
has "文档48 CHANGELOG条目" "$(cat CHANGELOG.md)" "第四十八轮"
has "文档48 安全说明条目" \
  "$(cat docs/安全与影响说明.md)" "第四十八轮"
has "文档48 check登记" "$(cat tests/check.sh)" "test-round48.sh"
has "文档48 check文件数42" "$(cat tests/check.sh)" "file_count < 42"

exit $fail
