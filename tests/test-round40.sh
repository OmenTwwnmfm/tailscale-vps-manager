#!/usr/bin/env bash
# 第四十轮回归：Tailscale 安装/配置向导 + 零入站全套
# 配置（sshd/1Panel 绑定、cloudflared/公开应用、
# 串联续跑）。全部外部命令 stub fixture，不碰真机；
# 确认门走 stdin（测试模式），生产仍须交互终端 yes。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE
export TSM_CONF=$TSM_STATE/none.conf
export TSM_GUARD_STATE=$TSM_STATE/guard.state
export TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot
export TSM_LOG=$TSM_STATE/manager.log
export TSM_LOCK=$TSM_STATE/manager.lock
export TSM_SETUP_PANEL_PATHS=$TSM_STATE/no-panel
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/no-panel.yaml
export TSM_SETUP_POLL_TRIES=5 TSM_SETUP_POLL_INTERVAL=0
mkdir -p "$TSM_STATE/bin" "$TSM_STATE/ts" "$TSM_STATE/cf" \
  "$TSM_STATE/ssh" "$TSM_STATE/cloudflared"
export TSM_TAILSCALE_CMD=$TSM_STATE/bin/tailscale
export TSM_CLOUDFLARED_CMD=$TSM_STATE/bin/cloudflared
export TSM_SYSTEMCTL_CMD=$TSM_STATE/bin/systemctl
export TSM_APT_GET_CMD=$TSM_STATE/bin/apt-get
export TSM_DNF_CMD=$TSM_STATE/bin/dnf
export TSM_CURL_CMD=$TSM_STATE/bin/curl
export TSM_SSHD_CMD=$TSM_STATE/bin/sshd
export TSM_SETUP_OS_RELEASE=$TSM_STATE/os-release
export TSM_SETUP_KEYRING_DIR=$TSM_STATE/keyrings
export TSM_SETUP_SOURCES_DIR=$TSM_STATE/sources.list.d
export TSM_SETUP_SSHD_DROPIN=$TSM_STATE/ssh/sshd_config.d/10-tvm-tailnet.conf
export TSM_SETUP_SSH_SOCKET_DROPIN=$TSM_STATE/ssh/ssh.socket.d/10-tvm-tailnet.conf
export TSM_CLOUDFLARED_CONF=$TSM_STATE/cloudflared/config.yml
export TSM_SETUP_CF_CERT=$TSM_STATE/cf/cert.pem
export TSM_SETUP_CF_CRED_DIR=$TSM_STATE/cf
export TSM_TEST_TS_TEMPLATE=$TSM_STATE/tailscale-template
export TSM_TEST_CF_TEMPLATE=$TSM_STATE/cloudflared-template
printf 'ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n' \
  >"$TSM_SETUP_OS_RELEASE"
printf 'NeedsLogin\n' >"$TSM_STATE/ts/state"
printf 'oldhost\n' >"$TSM_STATE/ts/hostname"
printf '2030-01-01T00:00:00Z\n' >"$TSM_STATE/ts/expiry"
printf 'false\n' >"$TSM_STATE/ts/RouteAll"
printf 'true\n' >"$TSM_STATE/ts/CorpDNS"
printf 'false\n' >"$TSM_STATE/ts/ShieldsUp"
: >"$TSM_STATE/calls.log"

cat >"$TSM_TEST_TS_TEMPLATE" <<'EOF'
#!/usr/bin/env bash
echo "tailscale $*" >>"$TSM_STATE/calls.log"
st=$(cat "$TSM_STATE/ts/state" 2>/dev/null || echo NeedsLogin)
case "$1" in
  version) printf '1.86.0\n  tailscale commit: stub\n' ;;
  status)
    online=false; ip='[]'; dns=''
    if [[ $st == Running ]]; then
      online=true; ip='["100.101.102.103"]'
      dns="$(cat "$TSM_STATE/ts/hostname").tail1234.ts.net."
    fi
    printf '{"BackendState":"%s","MagicDNSSuffix":"tail1234.ts.net","Self":{"Online":%s,"DNSName":"%s","TailscaleIPs":%s,"Tags":[],"KeyExpiry":"%s"}}\n' \
      "$st" "$online" "$dns" "$ip" "$(cat "$TSM_STATE/ts/expiry")" ;;
  up)
    [[ -e $TSM_STATE/ts/fail_up ]] && { echo 'up failed' >&2; exit 1; }
    if [[ $st != Running || $* == *--force-reauth* ]]; then
      echo 'To authenticate, visit:'
      echo 'https://login.tailscale.com/a/stubauth123'
    fi
    printf 'Running\n' >"$TSM_STATE/ts/state" ;;
  set)
    [[ -e $TSM_STATE/ts/fail_set ]] && { echo 'set failed' >&2; exit 1; }
    [[ -e $TSM_STATE/ts/mismatch_set ]] && exit 0
    for a in "$@"; do
      case $a in
        --hostname=*) printf '%s\n' "${a#--hostname=}" >"$TSM_STATE/ts/hostname" ;;
        --accept-routes=*) printf '%s\n' "${a#--accept-routes=}" >"$TSM_STATE/ts/RouteAll" ;;
        --accept-dns=*) printf '%s\n' "${a#--accept-dns=}" >"$TSM_STATE/ts/CorpDNS" ;;
        --shields-up=*) printf '%s\n' "${a#--shields-up=}" >"$TSM_STATE/ts/ShieldsUp" ;;
      esac
    done ;;
  debug)
    printf '{"Hostname":"%s","RouteAll":%s,"CorpDNS":%s,"ShieldsUp":%s,"RunSSH":false}\n' \
      "$(cat "$TSM_STATE/ts/hostname")" "$(cat "$TSM_STATE/ts/RouteAll")" \
      "$(cat "$TSM_STATE/ts/CorpDNS")" "$(cat "$TSM_STATE/ts/ShieldsUp")" ;;
  logout) printf 'NeedsLogin\n' >"$TSM_STATE/ts/state" ;;
  down) printf 'Stopped\n' >"$TSM_STATE/ts/state" ;;
  ip) [[ $st == Running ]] && echo '100.101.102.103' || exit 1 ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_TEST_CF_TEMPLATE" <<'EOF'
#!/usr/bin/env bash
echo "cloudflared $*" >>"$TSM_STATE/calls.log"
case "$*" in
  --version) echo 'cloudflared version 2025.1.0 (stub)' ;;
  'tunnel login')
    [[ -e $TSM_STATE/cf/fail_login ]] && exit 1
    echo 'https://dash.cloudflare.com/argotunnel?aud=stub'
    printf 'stub-cert\n' >"$TSM_SETUP_CF_CERT" ;;
  'tunnel create '*)
    [[ -e $TSM_STATE/cf/fail_create ]] && exit 1
    printf 'Created tunnel %s with id 11111111-2222-3333-4444-555555555555\n' "${3:-}" ;;
  'tunnel list') echo '11111111-2222-3333-4444-555555555555 vps' ;;
  *'ingress validate'*)
    [[ -e $TSM_STATE/cf/fail_validate ]] && { echo 'invalid' >&2; exit 1; }
    echo 'Validating rules from config: OK' ;;
  'tunnel route dns '*) echo 'Added CNAME stub' ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >>"$TSM_STATE/calls.log"
unit=${2:-}; unit=${unit%.service}
case "$1" in
  is-active)
    if [[ -e $TSM_STATE/unit-$unit.inactive ]]; then echo inactive; exit 3; fi
    echo active ;;
  is-enabled) echo enabled ;;
  start|restart) rm -f "$TSM_STATE/unit-$unit.inactive" ;;
  stop) : >"$TSM_STATE/unit-$unit.inactive" ;;
  reload|daemon-reload|status) echo ok ;;
  *) echo ok ;;
esac
[[ -e $TSM_STATE/fail_systemctl ]] && exit 1
exit 0
EOF
cat >"$TSM_STATE/bin/apt-get" <<'EOF'
#!/usr/bin/env bash
echo "apt-get $*" >>"$TSM_STATE/calls.log"
[[ -e $TSM_STATE/fail_apt ]] && { echo 'apt failed' >&2; exit 1; }
case "$*" in
  *'install -y tailscale'*) cp "$TSM_TEST_TS_TEMPLATE" "$TSM_TAILSCALE_CMD"; chmod +x "$TSM_TAILSCALE_CMD" ;;
  *'install -y cloudflared'*) cp "$TSM_TEST_CF_TEMPLATE" "$TSM_CLOUDFLARED_CMD"; chmod +x "$TSM_CLOUDFLARED_CMD" ;;
esac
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
[[ -e $TSM_STATE/fail_curl ]] && exit 1
if [[ $url == *install.sh* ]]; then
  content='cp "$TSM_TEST_TS_TEMPLATE" "$TSM_TAILSCALE_CMD"; chmod +x "$TSM_TAILSCALE_CMD"'
else
  content='stub-download'
fi
if [[ -n $tout ]]; then printf '%s\n' "$content" >"$tout"; else printf '%s\n' "$content"; fi
EOF
cat >"$TSM_STATE/bin/sshd" <<'EOF'
#!/usr/bin/env bash
echo "sshd $*" >>"$TSM_STATE/calls.log"
case "$1" in
  -T) cat "$TSM_STATE/sshd-T.txt" 2>/dev/null || true ;;
  -t) [[ -e $TSM_STATE/fail_sshd_t ]] && exit 1; exit 0 ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_SS:-Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process}"
EOF
chmod +x "$TSM_STATE/bin/"* "$TSM_TEST_TS_TEMPLATE" "$TSM_TEST_CF_TEMPLATE"
export PATH="$TSM_STATE/bin:$PATH"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
has() { case $2 in *"$3"*) check "$1" 1 1 ;; *) check "$1" 1 0 ;; esac; }
hasnt() { case $2 in *"$3"*) check "$1" 1 0 ;; *) check "$1" 1 1 ;; esac; }
run() { # stdin文本 参数...
  local input=$1; shift
  printf '%s' "$input" | bash scripts/tvm-manager.sh "$@" 2>&1
}

# 菜单形态（第四十三轮重组）：02 配置向导 [08]-[13]，
# 03 锁网 [14]-[16]，04 维护 [17]-[18]
rm -f "$TSM_GUARD_STATE"
tout=$(run $'00\n')
has "向导40 菜单09" "$tout" "[09] Tailscale 安装/登录/配置"
has "向导40 菜单08" "$tout" "[08] 一键完整配置"
has "向导40 菜单13锁网" "$tout" "[14] 锁网"
has "向导40 菜单16repair" "$tout" "[17] 修复开机 unit"
has "向导40 菜单17卸载" "$tout" "[18] 卸载"
tout=$(bash scripts/tvm-manager.sh help 2>&1)
has "向导40 help tailscale install" "$tout" "tailscale install"
has "向导40 help setup" "$tout" "setup"
has "向导40 help不持有凭据" "$tout" "不持有"

# 未安装：状态与锁网拒绝指向向导
tout=$(bash scripts/tvm-manager.sh tailscale 2>&1); rc=$?
check "向导40 未装状态rc1" 1 "$rc"
has "向导40 未装指向向导" "$tout" "[09]"
lockmsg=$(
  # shellcheck disable=SC1091
  source scripts/tvm-common.sh
  tsm_load_lib status
  tsm_tailscale_lock_preconditions 2>&1
)
has "向导40 锁网拒绝指向向导" "$lockmsg" "tailscale install"

# 安装拒绝：不执行 apt
: >"$TSM_STATE/calls.log"
tout=$(run $'0\n' tailscale install); rc=$?
check "向导40 安装拒绝rc非零" 1 "$((rc != 0))"
hasnt "向导40 安装拒绝未跑apt" "$(cat "$TSM_STATE/calls.log")" "apt-get"
[[ -e $TSM_TAILSCALE_CMD ]] && check "向导40 拒绝后仍未装" 0 1 ||
  check "向导40 拒绝后仍未装" 0 0

# 安装包仓库路径成功
tout=$(run $'1\nyes\n' tailscale install); rc=$?
check "向导40 apt安装rc0" 0 "$rc"
has "向导40 apt安装确切命令" "$tout" "apt-get install -y tailscale"
has "向导40 安装后版本校验" "$tout" "1.86.0"
has "向导40 apt调用记录" "$(cat "$TSM_STATE/calls.log")" \
  "apt-get install -y tailscale"
[[ -f $TSM_SETUP_KEYRING_DIR/tailscale-archive-keyring.gpg ]] &&
  check "向导40 官方keyring落盘" 1 1 || check "向导40 官方keyring落盘" 1 0

# 已安装：显示版本+升级路径，不静默升级
: >"$TSM_STATE/calls.log"
tout=$(run '' tailscale install); rc=$?
check "向导40 已装install rc0" 0 "$rc"
has "向导40 已装显示版本" "$tout" "1.86.0"
has "向导40 已装升级路径" "$tout" "升级"
hasnt "向导40 已装不跑apt install" "$(cat "$TSM_STATE/calls.log")" \
  "install -y"

# 官方脚本路径：风险披露 + 确认
rm -f "$TSM_TAILSCALE_CMD"
tout=$(run $'2\nno\n' tailscale install); rc=$?
check "向导40 脚本拒绝rc非零" 1 "$((rc != 0))"
has "向导40 脚本风险披露" "$tout" "install.sh"
[[ -e $TSM_TAILSCALE_CMD ]] && check "向导40 脚本拒绝未装" 0 1 ||
  check "向导40 脚本拒绝未装" 0 0
tout=$(run $'2\nyes\nyes\n' tailscale install); rc=$?
check "向导40 脚本安装rc0" 0 "$rc"
has "向导40 脚本安装后版本" "$tout" "1.86.0"

# 安装失败不假装成功
rm -f "$TSM_TAILSCALE_CMD"; : >"$TSM_STATE/fail_apt"
tout=$(run $'1\nyes\n' tailscale install); rc=$?
check "向导40 apt失败rc非零" 1 "$((rc != 0))"
hasnt "向导40 apt失败不报成功" "$tout" "安装完成"
rm -f "$TSM_STATE/fail_apt"
run $'1\nyes\n' tailscale install >/dev/null

# 登录引导：拒绝与成功（授权链接+轮询在线）
printf 'NeedsLogin\n' >"$TSM_STATE/ts/state"
tout=$(run $'no\n' tailscale login); rc=$?
check "向导40 登录拒绝rc非零" 1 "$((rc != 0))"
check "向导40 登录拒绝状态不变" NeedsLogin "$(cat "$TSM_STATE/ts/state")"
tout=$(run $'yes\n' tailscale login); rc=$?
check "向导40 登录rc0" 0 "$rc"
has "向导40 登录授权链接" "$tout" "login.tailscale.com/a/stubauth123"
has "向导40 登录校验tailnet地址" "$tout" "100.101.102.103"
has "向导40 登录校验MagicDNS" "$tout" "tail1234.ts.net"

# hostname / set 成功、失败、回读不一致
tout=$(run $'yes\n' tailscale hostname vps1); rc=$?
check "向导40 hostname rc0" 0 "$rc"
check "向导40 hostname回读" vps1 "$(cat "$TSM_STATE/ts/hostname")"
tout=$(run $'yes\n' tailscale hostname 'bad_host!'); rc=$?
check "向导40 hostname非法拒绝" 1 "$((rc != 0))"
tout=$(run $'yes\n' tailscale set accept-routes on); rc=$?
check "向导40 accept-routes rc0" 0 "$rc"
check "向导40 accept-routes回读" true "$(cat "$TSM_STATE/ts/RouteAll")"
has "向导40 accept-routes影响说明" "$tout" "子网路由"
: >"$TSM_STATE/ts/fail_set"
tout=$(run $'yes\n' tailscale set shields-up on); rc=$?
check "向导40 set失败rc非零" 1 "$((rc != 0))"
hasnt "向导40 set失败不报成功" "$tout" "已生效"
rm -f "$TSM_STATE/ts/fail_set"; : >"$TSM_STATE/ts/mismatch_set"
tout=$(run $'yes\n' tailscale set accept-dns off); rc=$?
check "向导40 set回读不一致rc非零" 1 "$((rc != 0))"
has "向导40 set回读不一致明说" "$tout" "回读不一致"
rm -f "$TSM_STATE/ts/mismatch_set"

# key expiry 引导
tout=$(bash scripts/tvm-manager.sh tailscale key-expiry 2>&1); rc=$?
check "向导40 key未关rc1" 1 "$rc"
has "向导40 key引导Disable" "$tout" "Disable key expiry"
printf '0001-01-01T00:00:00Z\n' >"$TSM_STATE/ts/expiry"
tout=$(bash scripts/tvm-manager.sh tailscale key-expiry 2>&1); rc=$?
check "向导40 key已关rc0" 0 "$rc"

# reauth 确认门
: >"$TSM_STATE/calls.log"
tout=$(run $'no\n' tailscale reauth); rc=$?
check "向导40 reauth拒绝rc非零" 1 "$((rc != 0))"
hasnt "向导40 reauth拒绝未执行" "$(cat "$TSM_STATE/calls.log")" \
  "force-reauth"
tout=$(run $'yes\nyes\n' tailscale reauth); rc=$?
check "向导40 reauth rc0" 0 "$rc"
has "向导40 reauth中断警告" "$tout" "中断"
has "向导40 reauth已执行" "$(cat "$TSM_STATE/calls.log")" \
  "up --force-reauth"

# logout：锁网拒绝，未锁危险确认
printf 'status=confirmed\nbackend=iptables\n' >"$TSM_GUARD_STATE"
tout=$(run $'yes\n' tailscale logout); rc=$?
check "向导40 logout锁网拒绝" 1 "$((rc != 0))"
check "向导40 logout锁网状态不变" Running "$(cat "$TSM_STATE/ts/state")"
rm -f "$TSM_GUARD_STATE"
tout=$(run $'no\n' tailscale logout); rc=$?
check "向导40 logout拒绝确认" 1 "$((rc != 0))"
tout=$(run $'yes\n' tailscale logout); rc=$?
check "向导40 logout rc0" 0 "$rc"
check "向导40 logout后未登录" NeedsLogin "$(cat "$TSM_STATE/ts/state")"
run $'yes\n' tailscale login >/dev/null

# sshd standalone 绑定 + 新会话实测确认
# 与模拟 tailscaled 的地址一致，避免读到宿主机真实的 tailscale0。
export TSM_TAILSCALE0_ADDRS=100.101.102.103
printf 'port 22\n' >"$TSM_STATE/sshd-T.txt"
tout=$(run $'yes\nyes\nyes\n' setup sshd); rc=$?
check "向导40 sshd绑定rc0" 0 "$rc"
has "向导40 sshd dropin内容" "$(cat "$TSM_SETUP_SSHD_DROPIN" 2>/dev/null)" \
  "ListenAddress 100.101.102.103"
has "向导40 sshd reload记录" "$(cat "$TSM_STATE/calls.log")" "reload"
# 新会话实测失败 -> 回滚
rm -f "$TSM_SETUP_SSHD_DROPIN"
tout=$(run $'yes\nyes\nno\n' setup sshd); rc=$?
check "向导40 sshd实测失败rc非零" 1 "$((rc != 0))"
[[ -e $TSM_SETUP_SSHD_DROPIN ]] &&
  check "向导40 sshd实测失败已回滚" 0 1 ||
  check "向导40 sshd实测失败已回滚" 0 0
# 显式公网 ListenAddress -> 拒绝代改
printf 'listenaddress 0.0.0.0:22\n' >"$TSM_STATE/sshd-T.txt"
tout=$(run $'yes\nyes\nyes\n' setup sshd); rc=$?
check "向导40 sshd公网显式拒绝" 1 "$((rc != 0))"
printf 'port 22\n' >"$TSM_STATE/sshd-T.txt"

# sshd socket 形态
mkdir -p "$TSM_STATE/systemd-ssh"
printf '[Socket]\nListenStream=22\nListenStream=[::]:22\nService=ssh.service\n' \
  >"$TSM_STATE/systemd-ssh/ssh.socket"
export TSM_SSH_SOCKET_DIRS=$TSM_STATE/systemd-ssh
export TSM_TEST_UNIT_STATES='ssh.socket=active'
socket_dir=$TSM_STATE/ssh/ssh.socket.d
: >"$TSM_STATE/calls.log"
tout=$(run $'yes\nno\n' setup sshd); rc=$?
check "向导40 socket取消返回失败" 1 "$((rc != 0))"
has "向导40 socket双栈端点分隔" "$tout" '0.0.0.0|22, ::|22'
check "向导40 socket取消不建目录" 0 "$(test -e "$socket_dir" && echo 1 || echo 0)"
hasnt "向导40 socket取消不重载" "$(cat "$TSM_STATE/calls.log")" 'daemon-reload'

# 首次改绑时，备份标记和配置所在的目录都尚不存在。
tout=$(run $'yes\nyes\nno\n' setup sshd); rc=$?
check "向导40 socket实测失败rc非零" 1 "$((rc != 0))"
check "向导40 socket首次目录权限" 755 "$(stat -c %a "$socket_dir" 2>/dev/null)"
check "向导40 socket首次保存缺失标记" 1 \
  "$(test -f "$TSM_SETUP_SSH_SOCKET_DROPIN.bak-tvm.absent" && echo 1 || echo 0)"
check "向导40 socket回滚移除新配置" 0 \
  "$(test -e "$TSM_SETUP_SSH_SOCKET_DROPIN" && echo 1 || echo 0)"
check "向导40 socket应用与回滚各重启一次" 2 \
  "$(grep -cFx 'systemctl restart ssh.socket' "$TSM_STATE/calls.log")"
chmod 700 "$socket_dir"
tout=$(run $'yes\nyes\nyes\n' setup sshd); rc=$?
check "向导40 ssh.socket绑定rc0" 0 "$rc"
check "向导40 socket既有目录权限不变" 700 "$(stat -c %a "$socket_dir")"
sock=$(cat "$TSM_SETUP_SSH_SOCKET_DROPIN" 2>/dev/null)
has "向导40 socket清空默认监听" "$sock" "ListenStream="
has "向导40 socket绑tailnet" "$sock" "ListenStream=100.101.102.103:22"
has "向导40 socket FreeBind" "$sock" "FreeBind=true"
mkdir "$TSM_STATE/ssh/other"
ln -s "$TSM_STATE/ssh/other" "$TSM_STATE/ssh/link"
: >"$TSM_STATE/calls.log"
tout=$(TSM_SETUP_SSH_SOCKET_DROPIN=$TSM_STATE/ssh/link/test.conf run $'yes\nyes\nyes\n' setup sshd); rc=$?
check "向导40 socket拒绝链接目录" 1 "$((rc != 0))"
check "向导40 socket链接目标未写入备份或配置" '' "$(find "$TSM_STATE/ssh/other" -mindepth 1 -print -quit)"
hasnt "向导40 socket拒绝链接后不重载" "$(cat "$TSM_STATE/calls.log")" 'daemon-reload'
unset TSM_SSH_SOCKET_DIRS TSM_TEST_UNIT_STATES
rm -rf "$TSM_STATE/systemd-ssh" "$TSM_SETUP_SSH_SOCKET_DROPIN"

# 1Panel：未检测到明说跳过；公网未改判失败；tailnet 通过
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
tout=$(run '' setup panel); rc=$?
check "向导40 1Panel未检出rc0" 0 "$rc"
has "向导40 1Panel未检出明说跳过" "$tout" "未检测到 1Panel"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 0.0.0.0:9999 0.0.0.0:* users:(("1panel",pid=2,fd=3))'
tout=$(run $'yes\n' setup panel); rc=$?
check "向导40 1Panel公网未改rc非零" 1 "$((rc != 0))"
has "向导40 1Panel绑定引导" "$tout" "100.101.102.103"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:9999 0.0.0.0:* users:(("1panel",pid=2,fd=3))'
tout=$(run '' setup panel); rc=$?
check "向导40 1Panel tailnet rc0" 0 "$rc"

# cloudflared 安装/登录/创建/ingress
tout=$(run $'1\nyes\n' tunnel install); rc=$?
check "向导40 cloudflared安装rc0" 0 "$rc"
has "向导40 cloudflared版本校验" "$tout" "cloudflared version"
tout=$(run $'yes\n' tunnel login); rc=$?
check "向导40 tunnel登录rc0" 0 "$rc"
[[ -f $TSM_SETUP_CF_CERT ]] && check "向导40 tunnel cert落盘" 1 1 ||
  check "向导40 tunnel cert落盘" 1 0
tout=$(run $'yes\n' tunnel create vps); rc=$?
check "向导40 tunnel创建rc0" 0 "$rc"
has "向导40 tunnel配置生成" "$(cat "$TSM_CLOUDFLARED_CONF" 2>/dev/null)" \
  "tunnel: 11111111-2222-3333-4444-555555555555"
tout=$(run $'yes\nyes\nno\n' tunnel ingress-add app.example.com 8080); rc=$?
check "向导40 ingress添加rc0" 0 "$rc"
has "向导40 ingress配置含域名" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "app.example.com"
has "向导40 ingress校验记录" "$(cat "$TSM_STATE/calls.log")" \
  "ingress validate"
# 管理面硬拦截：面板端口 / SSH 端口 / Vaultwarden 域名
tout=$(run $'yes\n' tunnel ingress-add panel.example.com 9999); rc=$?
check "向导40 ingress拦截面板端口" 1 "$((rc != 0))"
hasnt "向导40 拦截后配置不变" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "panel.example.com"
tout=$(run $'yes\n' tunnel ingress-add ssh.example.com 22); rc=$?
check "向导40 ingress拦截SSH端口" 1 "$((rc != 0))"
tout=$(run $'yes\n' tunnel ingress-add vaultwarden.example.com 8080); rc=$?
check "向导40 ingress拦截Vaultwarden" 1 "$((rc != 0))"
tout=$(run $'yes\n' tunnel ingress-remove app.example.com); rc=$?
check "向导40 ingress删除rc0" 0 "$rc"
hasnt "向导40 ingress删除后无域名" "$(cat "$TSM_CLOUDFLARED_CONF")" \
  "app.example.com"
tout=$(run $'yes\n' tunnel ingress-remove app.example.com); rc=$?
check "向导40 ingress删不存在rc非零" 1 "$((rc != 0))"
tout=$(bash scripts/tvm-manager.sh tunnel service status 2>&1); rc=$?
check "向导40 cloudflared服务状态rc0" 0 "$rc"
has "向导40 cloudflared服务active" "$tout" "active"
tout=$(run $'yes\n' tunnel service stop); rc=$?
check "向导40 cloudflared停服rc0" 0 "$rc"
tout=$(run $'yes\n' tunnel service start); rc=$?
check "向导40 cloudflared启服rc0" 0 "$rc"

# 串联续跑：预置已完成步，回读实况成立才跳过（第四十四轮 M3）
printf 'port 22\nlistenaddress 100.101.102.103:22\n' \
  >"$TSM_STATE/sshd-T.txt"
export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:9999 0.0.0.0:* users:(("1panel",pid=2,fd=3))
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
printf 'TSM_TAILNET_PORTS=22 9999\n' >"$TSM_CONF"
printf 'tailscale=done\nlogin=done\nsshd=done\npanel=done\nwhitelist=done\nlock=done\ncloudflared=done\n' \
  >"$TSM_STATE/setup.state"
printf 'status=confirmed\nbackend=iptables\ntailnet_ports=22 9999\n' \
  >"$TSM_GUARD_STATE"
printf 'stub-cred\n' \
  >"$TSM_STATE/cf/11111111-2222-3333-4444-555555555555.json"
tout=$(run $'s\n' setup all); rc=$?
has "向导40 串联续跑跳过已完成" "$tout" "已完成"
has "向导40 串联最终审计" "$tout" "最终审计"
has "向导40 串联外部扫描提示" "$tout" "外部"
check "向导40 串联状态落盘" 1 \
  "$([[ -f $TSM_STATE/setup.state ]] && echo 1 || echo 0)"
tout=$(bash scripts/tvm-manager.sh setup status 2>&1)
has "向导40 setup状态可见" "$tout" "tailscale"

exit $fail
