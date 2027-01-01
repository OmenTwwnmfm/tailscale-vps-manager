#!/usr/bin/env bash
# 第四十四轮回归：ingress 硬拦截扩围/既有危险路由、
# 向导状态回读、SSH 端口口径、安装信任、步提示、
# 全套回执、cert 路径、面板多信号识别。
# 全部 stub fixture，不碰真机。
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
export TSM_TAILSCALE0_ADDRS=100.101.102.103
mkdir -p "$TSM_STATE/bin" "$TSM_STATE/ts" "$TSM_STATE/cf" \
  "$TSM_STATE/ssh" "$TSM_STATE/cloudflared" "$TSM_STATE/panel" \
  "$TSM_STATE/cfbin" "$TSM_STATE/keyrings" "$TSM_STATE/sources"
export TSM_TAILSCALE_CMD=$TSM_STATE/bin/tailscale
export TSM_CLOUDFLARED_CMD=$TSM_STATE/bin/cloudflared
export TSM_SYSTEMCTL_CMD=$TSM_STATE/bin/systemctl
export TSM_APT_GET_CMD=$TSM_STATE/bin/apt-get
export TSM_DNF_CMD=$TSM_STATE/bin/dnf
export TSM_CURL_CMD=$TSM_STATE/bin/curl
export TSM_SSHD_CMD=$TSM_STATE/bin/sshd
export TSM_SETUP_OS_RELEASE=$TSM_STATE/os-release
export TSM_SETUP_KEYRING_DIR=$TSM_STATE/keyrings
export TSM_SETUP_SOURCES_DIR=$TSM_STATE/sources
export TSM_SETUP_SSHD_DROPIN=$TSM_STATE/ssh/sshd-dropin.conf
export TSM_SETUP_SSH_SOCKET_DROPIN=$TSM_STATE/ssh/socket-dropin.conf
export TSM_CLOUDFLARED_CONF=$TSM_STATE/cloudflared/config.yml
export TSM_SETUP_CF_CERT=$TSM_STATE/cf/cert.pem
export TSM_SETUP_CF_CRED_DIR=$TSM_STATE/cf
export TSM_SETUP_CF_BIN=$TSM_STATE/cfbin/cloudflared
export TSM_SETUP_PANEL_PATHS=$TSM_STATE/no-panel-here
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/app.yaml
printf 'ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n' \
  >"$TSM_SETUP_OS_RELEASE"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
printf 'port 22\nlistenaddress 100.101.102.103:22\n' \
  >"$TSM_STATE/sshd-T.txt"
: >"$TSM_STATE/calls.log"
printf 'stub-cert\n' >"$TSM_SETUP_CF_CERT"

cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  version) echo '1.86.0' ;;
  status)
    printf '{"BackendState":"Running","MagicDNSSuffix":"tail1234.ts.net","Self":{"Online":true,"DNSName":"vps.tail1234.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[],"KeyExpiry":"0001-01-01T00:00:00Z"}}\n' ;;
  debug)
    printf '{"Hostname":"vps","RouteAll":false,"CorpDNS":true,"ShieldsUp":false,"RunSSH":false}\n' ;;
  ip) echo '100.101.102.103' ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/cloudflared" <<'EOF'
#!/usr/bin/env bash
echo "cloudflared $*" >>"$TSM_STATE/calls.log"
case "$*" in
  --version) echo 'cloudflared version 2025.1.0 (stub)' ;;
  *'ingress validate'*) echo OK ;;
  'tunnel route dns '*) echo 'Added CNAME stub' ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >>"$TSM_STATE/calls.log"
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo ok ;;
esac
EOF
cat >"$TSM_STATE/bin/apt-get" <<'EOF'
#!/usr/bin/env bash
echo "apt-get $*" >>"$TSM_STATE/calls.log"
exit 0
EOF
cat >"$TSM_STATE/bin/dnf" <<'EOF'
#!/usr/bin/env bash
echo "dnf $*" >>"$TSM_STATE/calls.log"
exit 0
EOF
cat >"$TSM_STATE/bin/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >>"$TSM_STATE/calls.log"
tout='' url=''
while (($#)); do
  case $1 in
    -o) tout=$2; shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
case $url in
  *install.sh*)
    content='printf "installed\\n" >"$TSM_STATE/script-ran"; cp "$TSM_STATE/tailscale.bak" "$TSM_TAILSCALE_CMD"; chmod +x "$TSM_TAILSCALE_CMD"' ;;
  *api.github.com*)
    if [[ -e $TSM_STATE/cf-no-digest ]]; then
      content='{"assets":[]}'
    else
      content="{\"assets\":[{\"name\":\"cloudflared-linux-amd64\",\"digest\":\"sha256:$(cat "$TSM_STATE/cf-digest")\"},{\"name\":\"cloudflared-linux-arm64\",\"digest\":\"sha256:$(cat "$TSM_STATE/cf-digest")\"}]}"
    fi ;;
  *cloudflared-linux-*)
    content='#!/usr/bin/env bash
echo "cloudflared version stub-bin"' ;;
  *) content='stub-download' ;;
esac
if [[ -n $tout ]]; then printf '%s\n' "$content" >"$tout";
else printf '%s\n' "$content"; fi
EOF
cat >"$TSM_STATE/bin/sshd" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  -T) cat "$TSM_STATE/sshd-T.txt" ;;
  -t) exit 0 ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_SS:-Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process}"
EOF
cat >"$TSM_STATE/bin/uname" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == -m ]]; then echo "${FAKE_UNAME:-x86_64}";
else echo Linux; fi
EOF
chmod +x "$TSM_STATE/bin/"*
export PATH="$TSM_STATE/bin:$PATH"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
has() { case $2 in *"$3"*) check "$1" 1 1 ;; *) check "$1" 1 0 ;; esac; }
hasnt() { case $2 in *"$3"*) check "$1" 1 0 ;; *) check "$1" 1 1 ;; esac; }
run() { local input=$1; shift
  printf '%s' "$input" | bash scripts/tvm-manager.sh "$@" 2>&1; }

# 加载库做单元判定（与 manager 同顺序）
# shellcheck disable=SC1091
source scripts/tvm-common.sh
for _m in status audit firewall guard vhm-link tunnel webdav update setup; do
  tsm_load_lib "$_m"
done

blocked_rc() { tsm_cf_ingress_blocked "$1" "$2" >/dev/null 2>&1; echo $?; }

# --- M1 ingress 硬拦截扩围 ---
TSM_SSH_PORT=2222
check "M1 TSM_SSH_PORT拦截" 0 "$(blocked_rc app.example.com 2222)"
TSM_SSH_PORT=22
printf 'port 2200\nlistenaddress 100.101.102.103:2200\n' \
  >"$TSM_STATE/sshd-T.txt"
check "M1 sshd实际端口拦截" 0 "$(blocked_rc app.example.com 2200)"
printf 'port 22\nlistenaddress 100.101.102.103:22\n' \
  >"$TSM_STATE/sshd-T.txt"
# 面板停机：配置可读出端口
mkdir -p "$TSM_STATE/panel-install"
export TSM_SETUP_PANEL_PATHS=$TSM_STATE/panel-install
printf 'server:\n  port: 18080\n' >"$TSM_STATE/panel/app.yaml"
check "M1 面板配置端口拦截" 0 "$(blocked_rc app.example.com 18080)"
# 面板有证据但端口读不到：常见端口 fail-closed
printf 'server:\n' >"$TSM_STATE/panel/app.yaml"
check "M1 面板未知常见端口拦截" 0 "$(blocked_rc app.example.com 10086)"
check "M1 面板未知普通端口放行" 1 "$(blocked_rc app.example.com 3000)"
# 无面板证据：常见端口不拦（普通应用可用）
export TSM_SETUP_PANEL_PATHS=$TSM_STATE/no-panel-here
rm -f "$TSM_STATE/panel/app.yaml"
check "M1 无面板证据不拦10086" 1 "$(blocked_rc app.example.com 10086)"
# 域名 token 扩围
for h in my-panel.example.com manage.example.com console.example.com \
    1-panel.example.com admin-panel.example.com; do
  check "M1 域名token拦截 $h" 0 "$(blocked_rc "$h" 3000)"
done
check "M1 普通域名放行" 1 "$(blocked_rc blog.example.com 3000)"
check "M1 panelist不误拦" 1 "$(blocked_rc panelist.example.com 3000)"

# VW 未配端口：8080 强确认（确认前不写、拒绝不写、双确认才写）
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - service: http_status:404
EOF
TSM_VW_PORTS=""
tout=$(run $'yes\nno\n' tunnel ingress-add app.example.com 8080); rc=$?
check "M1 8080强确认拒绝rc非零" 1 "$((rc != 0))"
has "M1 8080强确认明说Vaultwarden" "$tout" "Vaultwarden"
hasnt "M1 8080拒绝未写入" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "app.example.com"
tout=$(run $'yes\nyes\nno\n' tunnel ingress-add app.example.com 8080); rc=$?
check "M1 8080双确认rc0" 0 "$rc"
has "M1 8080双确认写入" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "app.example.com"

# --- M2 既有危险路由拒绝自动改写 ---
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: my-panel.example.com
    service: http://localhost:9999
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M2 既有危险路由add拒绝" 1 "$((rc != 0))"
has "M2 列出问题路由" "$tout" "my-panel.example.com"
hasnt "M2 拒绝后配置不变" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "shop.example.com"
tout=$(run $'yes\n' tunnel ingress-remove blog.example.com); rc=$?
check "M2 既有危险路由remove他项拒绝" 1 "$((rc != 0))"
has "M2 remove拒绝后blog仍在" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "blog.example.com"
tout=$(run $'yes\n' tunnel ingress-remove my-panel.example.com); rc=$?
check "M2 删除危险路由本身放行" 0 "$rc"
hasnt "M2 危险路由已删" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "my-panel.example.com"
# 高危 unix socket + 顶层模式键
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: sock.example.com
    service: unix:/run/docker.sock
  - service: http_status:404
EOF
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M2 高危unix既有路由拒绝" 1 "$((rc != 0))"
has "M2 高危unix列出" "$tout" "docker.sock"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
token: SECRETTOKENVALUE
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
tout=$(run $'yes\nno\n' tunnel ingress-add shop.example.com 3001); rc=$?
check "M2 顶层token拒绝改写" 1 "$((rc != 0))"
hasnt "M2 不泄漏token值" "$tout" "SECRETTOKENVALUE"
hasnt "M2 token拒绝配置不变" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "shop.example.com"

# --- M3 向导状态回读 ---
printf 'port 22\nlistenaddress 0.0.0.0:22\n' >"$TSM_STATE/sshd-T.txt"
tsm_setup_step_verified sshd 'done' >/dev/null 2>&1; rc=$?
check "M3 sshd公网回读不通过" 1 "$((rc != 0))"
printf 'port 22\nlistenaddress 100.101.102.103:22\n' \
  >"$TSM_STATE/sshd-T.txt"
tsm_setup_step_verified sshd 'done' >/dev/null 2>&1; rc=$?
check "M3 sshd tailnet回读通过" 0 "$rc"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 0.0.0.0:9999 0.0.0.0:* users:(("1panel",pid=2,fd=3))'
tsm_setup_step_verified panel 'done' >/dev/null 2>&1; rc=$?
check "M3 panel公网回读不通过" 1 "$((rc != 0))"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:9999 0.0.0.0:* users:(("1panel",pid=2,fd=3))
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
tsm_setup_step_verified panel 'done' >/dev/null 2>&1; rc=$?
check "M3 panel tailnet回读通过" 0 "$rc"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "M3 whitelist无配置行回读不通过" 1 "$((rc != 0))"
printf 'TSM_SSH_PORT=22\nTSM_TAILNET_PORTS=22 9999\n' >"$TSM_CONF"
TSM_TAILNET_PORTS="22 9999"
tsm_setup_step_verified whitelist 'done' >/dev/null 2>&1; rc=$?
check "M3 whitelist有配置回读通过" 0 "$rc"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - service: http_status:404
EOF
tsm_setup_step_verified app 'done' >/dev/null 2>&1; rc=$?
check "M3 app无路由回读不通过" 1 "$((rc != 0))"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /tmp/x.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
tsm_setup_step_verified app 'done' >/dev/null 2>&1; rc=$?
check "M3 app有路由回读通过" 0 "$rc"
tsm_setup_step_verified audit 'done' >/dev/null 2>&1; rc=$?
check "M3 audit永不凭状态跳过" 1 "$((rc != 0))"

# --- M4 SSH 端口口径 ---
mkdir -p "$TSM_STATE/systemd-ssh"
printf '[Socket]\nListenStream=2222\nService=ssh.service\n' \
  >"$TSM_STATE/systemd-ssh/ssh.socket"
export TSM_SSH_SOCKET_DIRS=$TSM_STATE/systemd-ssh
export TSM_TEST_UNIT_STATES='ssh.socket=active'
tout=$(run $'yes\nyes\nyes\n' setup sshd); rc=$?
check "M4 socket改绑rc0" 0 "$rc"
has "M4 socket保留2222" "$(cat "$TSM_SETUP_SSH_SOCKET_DROPIN")" \
  "ListenStream=100.101.102.103:2222"
grep -qx 'ListenStream=100.101.102.103:22' \
  "$TSM_SETUP_SSH_SOCKET_DROPIN" &&
  check "M4 socket不写死22" 0 1 || check "M4 socket不写死22" 0 0
unset TSM_SSH_SOCKET_DIRS TSM_TEST_UNIT_STATES
rm -rf "$TSM_STATE/systemd-ssh"
# 白名单与实际 sshd 端口交叉核对
printf 'port 2222\nlistenaddress 100.101.102.103:2222\n' \
  >"$TSM_STATE/sshd-T.txt"
printf 'TSM_SSH_PORT=22\n' >"$TSM_CONF"
tout=$(run $'22 9999\nyes\n' setup whitelist); rc=$?
check "M4 白名单缺实际SSH端口拒绝" 1 "$((rc != 0))"
has "M4 白名单拒绝明说2222" "$tout" "2222"
tout=$(run $'\nyes\n' setup whitelist); rc=$?
check "M4 白名单默认rc0" 0 "$rc"
has "M4 白名单默认含实际端口" "$(cat "$TSM_CONF")" "2222"
# lock 前置核对函数
lout=$(tsm_setup_lock_whitelist_check "22 9999" 2>&1); rc=$?
check "M4 lock前置缺实际SSH拒绝" 1 "$((rc != 0))"
lout=$(tsm_setup_lock_whitelist_check "22 2222" 2>&1); rc=$?
check "M4 lock前置含实际SSH通过" 0 "$rc"
has "M4 lock前置面板明说" "$lout" "1Panel"
has "M4 guard调用lock前置" "$(cat scripts/lib/guard.sh)" \
  "tsm_setup_lock_whitelist_check"
printf 'port 22\nlistenaddress 100.101.102.103:22\n' \
  >"$TSM_STATE/sshd-T.txt"
printf 'TSM_SSH_PORT=22\nTSM_TAILNET_PORTS=22 9999\n' >"$TSM_CONF"

# --- L1 安装信任 ---
# install.sh 哈希后二次确认
rm -f "$TSM_STATE/script-ran"
mv "$TSM_TAILSCALE_CMD" "$TSM_STATE/tailscale.bak"
tout=$(run $'2\nyes\nno\n' tailscale install); rc=$?
check "L1 install.sh二次确认拒绝rc非零" 1 "$((rc != 0))"
has "L1 install.sh打印哈希" "$tout" "sha256"
[[ -e $TSM_STATE/script-ran ]] && check "L1 二次拒绝未执行" 0 1 ||
  check "L1 二次拒绝未执行" 0 0
tout=$(run $'2\nyes\nyes\n' tailscale install); rc=$?
check "L1 install.sh双确认rc0" 0 "$rc"
[[ -e $TSM_STATE/script-ran ]] && check "L1 双确认已执行" 1 1 ||
  check "L1 双确认已执行" 1 0
mv "$TSM_STATE/tailscale.bak" "$TSM_TAILSCALE_CMD"
has "L1 curl proto限制" "$(cat "$TSM_STATE/calls.log")" \
  "--proto =https"
has "L1 curl proto-redir限制" "$(cat "$TSM_STATE/calls.log")" \
  "--proto-redir =https"
# 下载落盘拒符号链接
printf 'victim\n' >"$TSM_STATE/victim"
ln -sf "$TSM_STATE/victim" \
  "$TSM_SETUP_KEYRING_DIR/tailscale-archive-keyring.gpg"
mv "$TSM_TAILSCALE_CMD" "$TSM_STATE/tailscale.bak"
tout=$(run $'1\nyes\n' tailscale install); rc=$?
check "L1 符号链接落盘拒绝" 1 "$((rc != 0))"
check "L1 符号链接目标未改" victim "$(cat "$TSM_STATE/victim")"
mv "$TSM_STATE/tailscale.bak" "$TSM_TAILSCALE_CMD"
rm -f "$TSM_SETUP_KEYRING_DIR/tailscale-archive-keyring.gpg"
# cloudflared 二进制：架构选包 + checksum 校验
printf '#!/usr/bin/env bash\necho "cloudflared version stub-bin"\n' |
  sha256sum | awk '{print $1}' >"$TSM_STATE/cf-digest"
export TSM_CLOUDFLARED_CMD=$TSM_STATE/cfbin/cloudflared
rm -f "$TSM_STATE/cfbin/cloudflared"
export FAKE_UNAME=aarch64
: >"$TSM_STATE/calls.log"
tout=$(run $'2\nyes\n' tunnel install); rc=$?
check "L1 cloudflared二进制rc0" 0 "$rc"
has "L1 cloudflared按架构选包" "$(cat "$TSM_STATE/calls.log")" \
  "cloudflared-linux-arm64"
has "L1 cloudflared checksum校验明说" "$tout" "sha256"
unset FAKE_UNAME
rm -f "$TSM_STATE/cfbin/cloudflared"
printf '0000000000000000000000000000000000000000000000000000000000000000\n' \
  >"$TSM_STATE/cf-digest"
tout=$(run $'2\nyes\n' tunnel install); rc=$?
check "L1 checksum不符拒绝" 1 "$((rc != 0))"
[[ -e $TSM_STATE/cfbin/cloudflared ]] &&
  check "L1 checksum不符未落盘" 0 1 || check "L1 checksum不符未落盘" 0 0
: >"$TSM_STATE/cf-no-digest"
tout=$(run $'2\nyes\n' tunnel install); rc=$?
check "L1 取不到checksum拒绝二进制" 1 "$((rc != 0))"
rm -f "$TSM_STATE/cf-no-digest"
export TSM_CLOUDFLARED_CMD=$TSM_STATE/bin/cloudflared

# --- L5 面板多信号 ---
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
export TSM_SETUP_PANEL_PATHS=$TSM_STATE/panel-install
tout=$(run '' setup panel); rc=$?
check "L5 仅安装路径证据未核实rc非零" 1 "$((rc != 0))"
has "L5 未核实明说" "$tout" "未核实"
export TSM_SETUP_PANEL_PATHS=$TSM_STATE/no-panel-here
tout=$(run '' setup panel); rc=$?
check "L5 无证据跳过rc0" 0 "$rc"
has "L5 无证据明说跳过" "$tout" "未检测到 1Panel"

# --- L4 cert 路径 ---
lout=$(TSM_TEST_MODE=0 HOME=/tmp/evil-home tsm_cf_cert_path)
check "L4 生产cert固定/root" /root/.cloudflared/cert.pem "$lout"
lout=$(HOME=/tmp/evil-home tsm_cf_cert_path)
check "L4 测试模式保留覆盖" "$TSM_SETUP_CF_CERT" "$lout"

# --- L2/L3 步提示与全套回执 ---
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=22 9999\n' \
  >"$TSM_GUARD_STATE"
printf 'TSM_SSH_PORT=22\nTSM_TAILNET_PORTS=22 9999\n' >"$TSM_CONF"
mkdir -p "$TSM_STATE/cf"
printf 'stub-cred\n' >"$TSM_STATE/cf/cred.json"
cat >"$TSM_CLOUDFLARED_CONF" <<EOF
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: $TSM_STATE/cf/cred.json
ingress:
  - service: http_status:404
EOF
printf 'tailscale=done\nlogin=done\nsshd=done\npanel=done\nwhitelist=done\nlock=done\ncloudflared=done\napp=skipped\naudit=done\n' \
  >"$TSM_STATE/setup.state"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:9999 0.0.0.0:* users:(("1panel",pid=2,fd=3))
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
tout=$(run $'s\n' setup all); rc=$?
check "L3 有skipped退出码非零" 1 "$((rc != 0))"
has "L3 回执列未完成app" "$tout" "未完成"
has "L3 回执含app" "$tout" "app"
has "M3 audit步重跑不跳过" "$tout" "最终审计"
# 步提示非法输入重选不执行
printf 'tailscale=done\nlogin=done\nsshd=done\npanel=done\nwhitelist=done\nlock=done\ncloudflared=done\n' \
  >"$TSM_STATE/setup.state"
tout=$(run $'x\ns\ns\n' setup all); rc=$?
check "L2 非法输入后可跳过rc非零" 1 "$((rc != 0))"
has "L2 非法输入提示重选" "$tout" "重新选择"
hasnt "L2 非法输入未执行app步" "$tout" "公开应用域名"

# 文档同步
has "文档44 README硬拦截扩围" "$(cat README.md)" "第四十四轮"
has "文档44 CHANGELOG条目" "$(cat CHANGELOG.md)" "第四十四轮"
has "文档44 check登记" "$(cat tests/check.sh)" "test-round44.sh"

exit $fail
