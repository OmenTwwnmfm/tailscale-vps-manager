#!/usr/bin/env bash
# 第四十二轮回归：0 基础向导 + vbm/vhm 交互风格。
# 只有键入 0 退出/返回；报错停留在当前步骤可重试；
# 默认值回车完成；大白话与术语解释；README 快速开始。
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
mkdir -p "$TSM_STATE/bin" "$TSM_STATE/ts"
printf 'NeedsLogin\n' >"$TSM_STATE/ts/state"
printf 'oldhost\n' >"$TSM_STATE/ts/hostname"
printf '0001-01-01T00:00:00Z\n' >"$TSM_STATE/ts/expiry"
printf 'false\n' >"$TSM_STATE/ts/RouteAll"
printf 'true\n' >"$TSM_STATE/ts/CorpDNS"
printf 'false\n' >"$TSM_STATE/ts/ShieldsUp"
cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
st=$(cat "$TSM_STATE/ts/state")
case "$1" in
  version) echo '1.86.0' ;;
  status)
    online=false; ip='[]'; dns=''
    if [[ $st == Running ]]; then
      online=true; ip='["100.101.102.103"]'
      dns="$(cat "$TSM_STATE/ts/hostname").tail1234.ts.net."
    fi
    printf '{"BackendState":"%s","MagicDNSSuffix":"tail1234.ts.net","Self":{"Online":%s,"DNSName":"%s","TailscaleIPs":%s,"Tags":[],"KeyExpiry":"%s"}}\n' \
      "$st" "$online" "$dns" "$ip" "$(cat "$TSM_STATE/ts/expiry")" ;;
  up)
    if [[ -e $TSM_STATE/ts/fail_up_once ]]; then
      rm -f "$TSM_STATE/ts/fail_up_once"; echo 'boom' >&2; exit 1
    fi
    echo 'https://login.tailscale.com/a/stub42'
    printf 'Running\n' >"$TSM_STATE/ts/state" ;;
  set)
    for a in "$@"; do
      case $a in
        --hostname=*) printf '%s\n' "${a#--hostname=}" >"$TSM_STATE/ts/hostname" ;;
      esac
    done ;;
  debug)
    printf '{"Hostname":"%s","RouteAll":false,"CorpDNS":true,"ShieldsUp":false,"RunSSH":false}\n' \
      "$(cat "$TSM_STATE/ts/hostname")" ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  *) echo ok ;;
esac
EOF
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
EOF
chmod +x "$TSM_STATE/bin/"*
export TSM_TAILSCALE_CMD=$TSM_STATE/bin/tailscale
export TSM_SYSTEMCTL_CMD=$TSM_STATE/bin/systemctl
export PATH="$TSM_STATE/bin:$PATH"
fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else
    echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}
has() { case $2 in *"$3"*) check "$1" 1 1 ;; *) check "$1" 1 0 ;; esac; }
run() { local input=$1; shift; printf '%s' "$input" |
  bash scripts/tvm-manager.sh "$@" 2>&1; }

# 主菜单：空回车/非法输入不退出，只有 0 退出
tout=$(run $'\nx\n00\n'); rc=$?
check "风格42 主菜单0退出rc64保留" 64 "$rc"
has "风格42 空回车不退出提示" "$tout" "输入 0 退出"
# 子菜单：非法输入停留，0 返回主菜单再 0 退出
tout=$(run $'09\nx\n\n0\n00\n')
has "风格42 子菜单非法停留" "$tout" "Tailscale 安装与配置"
has "风格42 子菜单0返回" "$tout" "Tailscale VPS Manager"
# 子菜单内动作失败停留当前子菜单，可重试成功
printf 'NeedsLogin\n' >"$TSM_STATE/ts/state"
: >"$TSM_STATE/ts/fail_up_once"
tout=$(run $'09\n2\nyes\n2\nyes\n0\n00\n')
has "风格42 失败后重试成功" "$tout" "Tailscale 已在线"
# 串联向导：步失败停留当前步，重试成功；大白话/术语
printf 'NeedsLogin\n' >"$TSM_STATE/ts/state"
: >"$TSM_STATE/ts/fail_up_once"
printf 'tailscale=done\n' >"$TSM_STATE/setup.state"
tout=$(run $'\nyes\nr\n\nyes\ns\ns\ns\ns\ns\ns\n' setup all)
has "风格42 向导术语tailnet解释" "$tout" "tailnet（"
has "风格42 向导大白话做什么" "$tout" "这一步做什么"
has "风格42 向导失败停留重试" "$tout" "重试"
has "风格42 向导重试后登录成功" "$tout" "Tailscale 已在线"
# 串联向导 0 返回（不执行步）
rm -f "$TSM_STATE/setup.state"
tout=$(run $'0\n' setup all); rc=$?
has "风格42 向导0返回" "$tout" "已返回"
# 白名单默认值回车完成（默认含 SSH）
printf 'TSM_FW_BACKEND=auto\n' >"$TSM_CONF"
tout=$(run $'\nyes\n' setup whitelist); rc=$?
check "风格42 白名单回车默认rc0" 0 "$rc"
has "风格42 白名单默认含SSH" "$(cat "$TSM_CONF")" \
  "TSM_TAILNET_PORTS=22"
# README 0 基础快速开始与 FAQ、徽章头
readme=$(cat README.md)
has "风格42 README快速开始" "$readme" "0 基础快速开始"
has "风格42 README救援控制台" "$readme" "救援控制台"
has "风格42 README手机Tailscale" "$readme" "手机"
has "风格42 README FAQ" "$readme" "常见卡点"
has "风格42 README徽章" "$readme" "img.shields.io"
has "风格42 READMEen快速开始" "$(cat README.en.md)" "Quick start"
exit $fail
