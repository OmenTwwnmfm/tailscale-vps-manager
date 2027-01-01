# shellcheck shell=bash
# 零入站配置向导（第四十轮）：Tailscale 安装/配置、
# sshd/1Panel 绑定、cloudflared/公开应用、串联续跑。
# 边界：不持有 Tailscale/Cloudflare API key 或账号
# 凭据；登录授权由用户在浏览器完成，本项目只发起
# 官方命令并等待/回读校验。命令失败不假装成功；
# 危险动作显式确认；锁网判定/证据链不在此文件，
# 只调用既有 guard 状态与 lock/confirm 流程。
# 外部命令经 tsm_cmd 封装（测试模式可 stub）。

# 确认门：生产走 tsm_confirm_yes（交互终端输入
# yes，管道不能绕过）；测试模式读 stdin 一行，
# 恰为 yes 才继续（fixture 驱动用）。
tsm_setup_confirm() { # 提示语
  if tsm_test_mode; then
    local answer=""
    printf '%s\n输入 yes 继续，其他任意输入取消：' "$1" >&2
    # IFS= 保空格（第四十五轮低危）：空格输入不
    # 等同回车/yes，不被 read 剥掉冒充确认。
    IFS= read -r answer || return 1
    [[ $answer == yes ]]
    return $?
  fi
  tsm_confirm_yes "$1"
}

# 读一行选择到全局 TSM_SETUP_ANSWER（避免命令替换
# 子 shell 吃 stdin）。EOF 返回 1。
TSM_SETUP_ANSWER=""
tsm_setup_ask() { # 提示语
  printf '%s' "$1" >&2
  TSM_SETUP_ANSWER=""
  IFS= read -r TSM_SETUP_ANSWER || return 1
  return 0
}

# 测试模式路径覆盖（fixture 落点）；生产模式忽略
# 覆盖、用固定系统路径，防环境把 root 写导向任意处。
tsm_setup_path() { # 覆盖变量名 默认路径
  local var=$1 default=$2
  if tsm_test_mode && [[ -n ${!var:-} ]]; then
    printf '%s' "${!var}"
  else
    printf '%s' "$default"
  fi
}

# 安装路径选择（第四十五轮低危顺手）：非法输入
# 停在当前选择重新选择，不落穿执行/退出；EOF
# 返回 1，0 取消由调用方处理。答案在
# TSM_SETUP_ANSWER（''/0/1/2）。
tsm_setup_ask_install_choice() {
  while :; do
    tsm_setup_ask '请选择 [1]（回车=1 推荐，0 取消）：' || return 1
    case $TSM_SETUP_ANSWER in
      ''|0|1|2) return 0 ;;
      *) printf '[提示] 无效选择 %s，还停在安装选择：回车=1，2=另一路径，0 取消，请重新选择。\n' \
           "$(tsm_strip_ctrl "$TSM_SETUP_ANSWER")" >&2 ;;
    esac
  done
}

# 子提示（第四十五轮低危顺手）：输入 0 取消返回
# 上级菜单（rc=2），EOF 退出向导（rc=1），不当作
# 参数值落穿执行。
tsm_setup_ask_sub() { # 提示语
  tsm_setup_ask "$1" || return 1
  if [[ $TSM_SETUP_ANSWER == 0 ]]; then
    printf '已取消，返回菜单。\n' >&2
    return 2
  fi
  return 0
}

# 中断 trap（第四十五轮追加7，第四十七轮
# 低危补 SIGHUP）：sshd 已改绑待
# 实测确认时 Ctrl-C/TERM 必须回滚 drop-in 并重载，
# tailscale up 中断必须杀后台进程并清理含授权
# 链接的临时文件；处理后以 130/143 退出，不留
# 半成品状态。正常路径清除 trap。
TSM_SETUP_SSHD_TRAP_TARGET=""
TSM_SETUP_SSHD_TRAP_MODE=""
_tsm_setup_sshd_signal() { # INT|TERM|HUP
  local sig=$1 restore_ok=1 reload_ok=1
  trap '' INT TERM HUP
  printf '\n[中断] 收到 SIG%s，正在回滚 sshd 改绑（回滚期间再次信号将被忽略，请等待回滚完成，不要强杀进程）...\n' "$sig" >&2
  if [[ -n $TSM_SETUP_SSHD_TRAP_TARGET ]]; then
    # 回滚失败不假宣称（第四十六轮低危）：恢复与
    # 重载任一失败明说回滚失败与人工救援路径。
    tsm_setup_restore_file "$TSM_SETUP_SSHD_TRAP_TARGET" ||
      restore_ok=0
    tsm_timeout 30 tsm_cmd systemctl daemon-reload \
      >/dev/null 2>&1 || reload_ok=0
    if [[ $TSM_SETUP_SSHD_TRAP_MODE == socket ]]; then
      tsm_timeout 30 tsm_cmd systemctl restart ssh.socket \
        >/dev/null 2>&1 || reload_ok=0
    else
      tsm_timeout 30 tsm_cmd systemctl reload ssh \
        >/dev/null 2>&1 ||
        tsm_timeout 30 tsm_cmd systemctl reload sshd \
          >/dev/null 2>&1 || reload_ok=0
    fi
  fi
  if ((restore_ok && reload_ok)); then
    printf '[中断] sshd 改绑已回滚（原配置恢复并重载），未生效。\n' >&2
  else
    printf '[中断] sshd 改绑回滚失败（恢复成功=%s，重载成功=%s）：新配置可能仍生效，请经救援控制台核查 %s 与其 .bak-tvm 备份并手动重载 ssh/ssh.socket。\n' \
      "$restore_ok" "$reload_ok" \
      "${TSM_SETUP_SSHD_TRAP_TARGET:-未知}" >&2
  fi
  case $sig in
    INT) exit 130 ;;
    HUP) exit 129 ;;
    *) exit 143 ;;
  esac
}
TSM_SETUP_TS_UP_TMP=""
TSM_SETUP_TS_UP_PID=""
_tsm_setup_ts_up_signal() { # INT|TERM|HUP
  local sig=$1
  trap '' INT TERM HUP
  printf '\n[中断] 收到 SIG%s，正在停止 tailscale up 并清理临时文件（清理期间再次信号将被忽略，请等待完成）...\n' \
    "$sig" >&2
  if [[ -n $TSM_SETUP_TS_UP_PID ]]; then
    if command -v pkill >/dev/null 2>&1; then
      pkill -TERM -P "$TSM_SETUP_TS_UP_PID" 2>/dev/null || true
    fi
    kill -TERM "$TSM_SETUP_TS_UP_PID" 2>/dev/null || true
    wait "$TSM_SETUP_TS_UP_PID" 2>/dev/null || true
  fi
  local cleanup_ok=1
  if [[ -n $TSM_SETUP_TS_UP_TMP ]]; then
    rm -f "$TSM_SETUP_TS_UP_TMP" "$TSM_SETUP_TS_UP_TMP.rc" ||
      cleanup_ok=0
    [[ ! -e $TSM_SETUP_TS_UP_TMP &&
       ! -e $TSM_SETUP_TS_UP_TMP.rc ]] || cleanup_ok=0
  fi
  if ((cleanup_ok)); then
    printf '[中断] tailscale up 已停止，授权链接临时文件已清理，未报登录成功。\n' >&2
  else
    printf '[中断] tailscale up 已停止，但授权链接临时文件清理失败，请手动删除 %s，未报登录成功。\n' \
      "$TSM_SETUP_TS_UP_TMP" >&2
  fi
  case $sig in
    INT) exit 130 ;;
    HUP) exit 129 ;;
    *) exit 143 ;;
  esac
}

tsm_setup_os_field() { # ID|VERSION_CODENAME|VERSION_ID
  local file key=$1 line value
  file=$(tsm_setup_path TSM_SETUP_OS_RELEASE /etc/os-release)
  [[ -f $file ]] || return 1
  while IFS= read -r line; do
    case $line in
      "$key="*)
        value=${line#"$key="}
        value=${value%\"} value=${value#\"}
        value=${value%\' } value=${value#\'}
        printf '%s' "$(tsm_strip_ctrl "$value")"
        return 0 ;;
    esac
  done <"$file"
  return 1
}

# 包管理器探测：apt-get 优先，其次 dnf；都无输出空。
tsm_setup_pkg_mgr() {
  if tsm_have_cmd apt-get; then printf 'apt'
  elif tsm_have_cmd dnf; then printf 'dnf'
  fi
}

# systemd unit 是否 active（经 systemctl 封装回读；
# 与 _tsm_unit_state 的声明判定互补，此处查实况）。
tsm_setup_unit_active() { # unit
  local out rc=0
  out=$(tsm_timeout 10 tsm_cmd systemctl is-active "$1" \
    2>/dev/null) || rc=$?
  [[ $out == active && $rc -eq 0 ]]
}

# 安装下载统一入口（第四十四轮 L1，第四十六轮
# M-A）：curl 首参 -q 禁读 $HOME/.curlrc（及
# CURL_HOME 下同名文件）——.curlrc 可写 insecure/
# cacert/proxy 等废掉 TLS 校验或改向下载，root
# 操作的 HOME 可被环境改向，命令行 --proto 挡不住
# 配置文件里的 TLS 放松项；-q 必须是第一个参数
# 才生效。--proto/--proto-redir 只许 https（防
# 重定向降级到 http/其他协议）；落盘拒符号链接
# 目标/父目录，先下到同目录临时文件再 mv，不
# 跟随预置链接把 root 写导向任意文件。
tsm_setup_curl() {
  tsm_cmd curl -q --proto '=https' --proto-redir '=https' -fsSL "$@"
}

tsm_setup_download() { # URL 目标 [超时秒]
  local url=$1 target=$2 timeout=${3:-60} dir tmp
  dir=$(dirname "$target")
  if [[ -L $target || -L $dir ]]; then
    printf '[错误] %s 或其父目录是符号链接，拒绝下载落盘。\n' \
      "$target" >&2
    return 1
  fi
  mkdir -p "$dir" || return 1
  if [[ -L $dir ]]; then
    printf '[错误] %s 父目录是符号链接，拒绝下载落盘。\n' \
      "$target" >&2
    return 1
  fi
  if [[ -e $target && ! -f $target ]]; then
    printf '[错误] %s 不是普通文件（目录等），拒绝下载落盘。\n' \
      "$target" >&2
    return 1
  fi
  tmp=$(mktemp "$dir/.tvm-dl.XXXXXX") || return 1
  if ! tsm_timeout "$timeout" tsm_setup_curl "$url" -o "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  chmod 644 "$tmp" || { rm -f "$tmp"; return 1; }
  # mv 到既有目录会把临时文件移进目录内并报
  # 成功（第四十七轮低危假成功）：落盘后核实
  # 目标确为普通文件。
  if ! mv -fT "$tmp" "$target"; then
    rm -f "$tmp"
    return 1
  fi
  [[ -f $target && ! -L $target ]]
}

tsm_setup_unit_state_text() { # unit
  local out
  out=$(tsm_timeout 10 tsm_cmd systemctl is-active "$1" \
    2>/dev/null) || true
  out=$(tsm_strip_ctrl "$out")
  printf '%s' "${out:-unknown}"
}

# --- Tailscale 安装 ---

tsm_ts_version() {
  tsm_have_cmd tailscale || return 1
  local out
  out=$(tsm_timeout 10 tsm_cmd tailscale version 2>/dev/null) ||
    return 1
  out=${out%%$'\n'*}
  out=$(tsm_strip_ctrl "$out")
  [[ -n $out ]] || return 1
  printf '%s' "$out"
}

# 安装后校验：二进制、版本、tailscaled 服务状态。
# 服务未起尝试 start 一次再回读，仍不 active 报错。
tsm_ts_verify_installed() {
  local version state
  version=$(tsm_ts_version) || {
    printf '[错误] 安装后校验失败：tailscale 命令不可用或版本读不到，不报安装成功。\n' >&2
    return 1
  }
  state=$(tsm_setup_unit_state_text tailscaled.service)
  if [[ $state != active ]]; then
    tsm_timeout 30 tsm_cmd systemctl enable --now \
      tailscaled.service >/dev/null 2>&1 || true
    state=$(tsm_setup_unit_state_text tailscaled.service)
  fi
  printf 'tailscale 版本：%s\n' "$version"
  printf 'tailscaled 服务状态：%s\n' "$state"
  if [[ $state != active ]]; then
    printf '[错误] tailscaled 未处于 active（%s），请查 systemctl status tailscaled 后重试；不报安装成功。\n' \
      "$state" >&2
    return 1
  fi
  return 0
}

# 官方仓库包安装（apt/dnf）。确切命令先打印、确认
# 后逐条执行，任一失败即停并报错。
tsm_ts_install_pkg() { # apt|dnf
  local mgr=$1 distro codename keyring_dir sources_dir
  if [[ $mgr == apt ]]; then
    distro=$(tsm_setup_os_field ID) || distro=""
    codename=$(tsm_setup_os_field VERSION_CODENAME) || codename=""
    case $distro in ubuntu|debian) ;; *)
      printf '[错误] 发行版 %s 无已知的 Tailscale 官方 apt 仓库路径，请改用官方脚本或按 https://tailscale.com/download 手动安装。\n' \
        "${distro:-未知}" >&2
      return 1 ;;
    esac
    if [[ ! $codename =~ ^[a-z0-9.-]+$ ]]; then
      printf '[错误] 无法确定发行版代号（%s），拒绝拼仓库 URL；请手动安装。\n' \
        "${codename:-空}" >&2
      return 1
    fi
    keyring_dir=$(tsm_setup_path TSM_SETUP_KEYRING_DIR \
      /usr/share/keyrings)
    sources_dir=$(tsm_setup_path TSM_SETUP_SOURCES_DIR \
      /etc/apt/sources.list.d)
    printf '将执行（Tailscale 官方 apt 仓库）：\n'
    printf '  curl -q --proto =https --proto-redir =https -fsSL https://pkgs.tailscale.com/stable/%s/%s.noarmor.gpg -o %s/tailscale-archive-keyring.gpg\n' \
      "$distro" "$codename" "$keyring_dir"
    printf '  curl -q --proto =https --proto-redir =https -fsSL https://pkgs.tailscale.com/stable/%s/%s.tailscale-keyring.list -o %s/tailscale.list\n' \
      "$distro" "$codename" "$sources_dir"
    printf '  apt-get update\n  apt-get install -y tailscale\n'
    tsm_setup_confirm '确认按上命令添加官方仓库并安装 tailscale？' || {
      printf '已取消，未执行任何安装命令。\n' >&2; return 1; }
    tsm_setup_download \
      "https://pkgs.tailscale.com/stable/$distro/$codename.noarmor.gpg" \
      "$keyring_dir/tailscale-archive-keyring.gpg" || {
      printf '[错误] 下载官方 keyring 失败，安装中止。\n' >&2; return 1; }
    tsm_setup_download \
      "https://pkgs.tailscale.com/stable/$distro/$codename.tailscale-keyring.list" \
      "$sources_dir/tailscale.list" || {
      printf '[错误] 下载官方仓库清单失败，安装中止。\n' >&2; return 1; }
    tsm_timeout 300 tsm_cmd apt-get update || {
      printf '[错误] apt-get update 失败，安装中止。\n' >&2; return 1; }
    tsm_timeout 300 tsm_cmd apt-get install -y tailscale || {
      printf '[错误] apt-get install -y tailscale 失败，未安装成功。\n' >&2
      return 1; }
  else
    printf '将执行（Tailscale 官方 dnf 仓库，Fedora 口径；RHEL 系请核对官方文档对应路径）：\n'
    printf '  dnf config-manager --add-repo https://pkgs.tailscale.com/stable/fedora/tailscale.repo\n'
    printf '  dnf install -y tailscale\n'
    tsm_setup_confirm '确认按上命令添加官方仓库并安装 tailscale？' || {
      printf '已取消，未执行任何安装命令。\n' >&2; return 1; }
    tsm_timeout 120 tsm_cmd dnf config-manager --add-repo \
      https://pkgs.tailscale.com/stable/fedora/tailscale.repo || {
      printf '[错误] 添加官方 dnf 仓库失败，安装中止。\n' >&2; return 1; }
    tsm_timeout 300 tsm_cmd dnf install -y tailscale || {
      printf '[错误] dnf install -y tailscale 失败，未安装成功。\n' >&2
      return 1; }
  fi
  tsm_ts_verify_installed || return 1
  printf '安装完成。下一步：tvm tailscale login（浏览器授权，本项目不持有账号凭据）。\n'
}

# 官方脚本安装：先披露风险并确认，下载到临时文件
# （打印 sha256 供核对）再执行，不做 curl|sh 直灌。
tsm_ts_install_script() {
  local tmp hash
  printf '[警告] 官方脚本路径：下载 https://tailscale.com/install.sh 并以 root 执行。\n'
  printf '风险：脚本内容由官方服务器当场决定，本项目无法逐行审计；仓库包路径可经包管理器签名校验，优先选包路径。\n'
  tsm_setup_confirm '确认下载并执行官方 install.sh？' || {
    printf '已取消，未下载未执行。\n' >&2; return 1; }
  tmp=$(mktemp) || return 1
  if ! tsm_timeout 60 tsm_setup_curl \
      https://tailscale.com/install.sh -o "$tmp"; then
    rm -f "$tmp"
    printf '[错误] 下载 install.sh 失败，安装中止。\n' >&2
    return 1
  fi
  if tsm_have sha256sum; then
    hash=$(sha256sum "$tmp" | awk '{print $1}')
    printf 'install.sh sha256：%s（可与官方公布值核对）\n' "$hash"
  else
    printf '[警告] sha256sum 不可用，无法打印 install.sh 哈希核对。\n' >&2
  fi
  # 哈希打印后二次确认（第四十四轮 L1）：第一次
  # 确认在下载前，用户没机会核对实际下载内容；
  # 执行前再确认一次，拒绝则删临时文件不执行。
  if ! tsm_setup_confirm '已核对上列 sha256（或明知无法核对），确认以 root 执行该 install.sh？'; then
    rm -f "$tmp"
    printf '已取消，未执行 install.sh。\n' >&2
    return 1
  fi
  if ! sh "$tmp"; then
    rm -f "$tmp"
    printf '[错误] install.sh 执行失败，未安装成功。\n' >&2
    return 1
  fi
  rm -f "$tmp"
  tsm_ts_verify_installed || return 1
  printf '安装完成。下一步：tvm tailscale login。\n'
}

tsm_ts_install() {
  tsm_require_root || return 1
  local version mgr
  if version=$(tsm_ts_version); then
    printf 'tailscale 已安装，版本：%s\n' "$version"
    printf 'tailscaled 服务状态：%s\n' \
      "$(tsm_setup_unit_state_text tailscaled.service)"
    mgr=$(tsm_setup_pkg_mgr)
    case $mgr in
      apt) printf '升级路径（不静默升级，手动执行）：apt-get update && apt-get install -y --only-upgrade tailscale\n' ;;
      dnf) printf '升级路径（不静默升级，手动执行）：dnf upgrade -y tailscale\n' ;;
      *) printf '升级路径：按 https://tailscale.com/download 的官方方式升级，本项目不静默升级。\n' ;;
    esac
    return 0
  fi
  printf 'tailscale 未安装。选择安装路径：\n'
  printf '  1) 官方仓库包（推荐，直接回车选这个）\n'
  printf '  2) 官方脚本 install.sh（风险见确认前披露）\n'
  printf '  0) 取消\n'
  tsm_setup_ask_install_choice || return 1
  case $TSM_SETUP_ANSWER in
    1|'')
      mgr=$(tsm_setup_pkg_mgr)
      if [[ -z $mgr ]]; then
        printf '[错误] 未检测到 apt-get/dnf，无法走仓库包路径；可选官方脚本或手动安装。\n' >&2
        return 1
      fi
      tsm_ts_install_pkg "$mgr" ;;
    2) tsm_ts_install_script ;;
    0) printf '已取消，未安装。\n' >&2; return 1 ;;
    *) printf '[错误] 无效选择：%s\n' \
        "$(tsm_strip_ctrl "$TSM_SETUP_ANSWER")" >&2; return 64 ;;
  esac
}

# --- 登录 / reauth ---

# 在线校验：Running + Online + tailnet 地址，打印
# 地址与 MagicDNS 名。任一不满足返回 1。
tsm_ts_verify_online() {
  local facts state online ip dns
  facts=$(tsm_tailscale_facts || true)
  state=$(tsm_fact_get backend_state <<<"$facts" || true)
  online=$(tsm_fact_get online <<<"$facts" || true)
  ip=$(tsm_fact_get tailnet_ip <<<"$facts" || true)
  dns=$(tsm_fact_get dns_name <<<"$facts" || true)
  if [[ $state != Running || $online != 1 ||
        -z $ip || $(tsm_addr_class "$ip") != tailnet ]]; then
    printf '[错误] Tailscale 未确认在线（BackendState=%s，在线=%s，tailnet 地址=%s），不报登录成功。\n' \
      "${state:-未知}" "${online:-未知}" "${ip:-无}" >&2
    return 1
  fi
  printf 'tailnet 地址：%s\n' "$ip"
  printf 'MagicDNS 名：%s\n' "${dns:-无（MagicDNS 未开或未报告）}"
  return 0
}

# 发起 tailscale up（可带 --force-reauth），后台运行
# 并轮询：授权链接一出现即提示用户浏览器授权，
# 在线即校验收尾；超时/失败明说，不假装成功。
tsm_ts_up() { # [reauth]
  local mode=${1:-login} tmp pid tries interval i url shown=0 rc=0
  tsm_have_cmd tailscale || {
    printf '[错误] tailscale 未安装，先运行 tvm tailscale install。\n' >&2
    return 1; }
  # 先装 trap 后建临时文件/起后台（第四十七
  # 轮低危窗口）：信号落在启动与装 trap 之间
  # 会漏杀子进程、留含授权链接的临时文件。
  TSM_SETUP_TS_UP_TMP="" TSM_SETUP_TS_UP_PID=""
  trap '_tsm_setup_ts_up_signal INT' INT
  trap '_tsm_setup_ts_up_signal TERM' TERM
  trap '_tsm_setup_ts_up_signal HUP' HUP
  tmp=$(mktemp) || { trap - INT TERM HUP; return 1; }
  TSM_SETUP_TS_UP_TMP=$tmp
  if [[ $mode == reauth ]]; then
    (tsm_cmd tailscale up --force-reauth >"$tmp" 2>&1;
     printf '%s' "$?" >"$tmp.rc") &
  else
    (tsm_cmd tailscale up >"$tmp" 2>&1;
     printf '%s' "$?" >"$tmp.rc") &
  fi
  pid=$!
  TSM_SETUP_TS_UP_PID=$pid
  tries=${TSM_SETUP_POLL_TRIES:-60}
  _tsm_uint_in_range "$tries" 1 3600 || tries=60
  interval=${TSM_SETUP_POLL_INTERVAL:-5}
  _tsm_uint_in_range "$interval" 0 60 || interval=5
  for ((i = 0; i < tries; i++)); do
    if ((shown == 0)); then
      url=$(grep -aoE 'https://login\.tailscale\.com/[A-Za-z0-9/._-]+' \
        "$tmp" 2>/dev/null | head -1) || url=""
      if [[ -n $url ]]; then
        printf '请在浏览器打开授权链接完成登录（本项目不持有账号凭据）：\n  %s\n' "$url"
        shown=1
      fi
    fi
    if (tsm_ts_verify_online >/dev/null 2>&1); then
      wait "$pid" 2>/dev/null || true
      if ((shown == 0)); then
        url=$(grep -aoE 'https://login\.tailscale\.com/[A-Za-z0-9/._-]+' \
          "$tmp" 2>/dev/null | head -1) || url=""
        [[ -n $url ]] && printf '授权链接：%s\n' "$url"
      fi
      rm -f "$tmp" "$tmp.rc"
      trap - INT TERM HUP
      printf 'Tailscale 已在线。\n'
      tsm_ts_verify_online
      return $?
    fi
    [[ -f $tmp.rc ]] && break
    ((interval > 0)) && sleep "$interval"
  done
  wait "$pid" 2>/dev/null || true
  if [[ -f $tmp.rc ]]; then rc=$(cat "$tmp.rc"); else rc=1; fi
  if ((shown == 0)); then
    url=$(grep -aoE 'https://login\.tailscale\.com/[A-Za-z0-9/._-]+' \
      "$tmp" 2>/dev/null | head -1) || url=""
    [[ -n $url ]] && printf '授权链接：%s\n' "$url"
  fi
  if tsm_ts_verify_online; then
    rm -f "$tmp" "$tmp.rc"
    trap - INT TERM HUP
    return 0
  fi
  printf '[错误] tailscale up 未确认在线（退出码 %s）。输出摘录：\n' "$rc" >&2
  head -c 2000 "$tmp" | tr -d '\000-\010\012-\037\177' >&2
  printf '\n请完成浏览器授权后重跑 tvm tailscale login，或查 systemctl status tailscaled。\n' >&2
  rm -f "$tmp" "$tmp.rc"
  trap - INT TERM HUP
  return 1
}

tsm_ts_login() {
  tsm_require_root || return 1
  if tsm_ts_verify_online >/dev/null 2>&1; then
    printf 'Tailscale 已登录且在线：\n'
    tsm_ts_verify_online
    return $?
  fi
  printf '将发起 tailscale up：授权在你的浏览器完成，本项目不持有 Tailscale 账号凭据/API key。\n'
  tsm_setup_confirm '确认发起登录？' || {
    printf '已取消，未发起登录。\n' >&2; return 1; }
  tsm_ts_up login
}

tsm_ts_reauth() {
  tsm_require_root || return 1
  printf '[警告] --force-reauth 换钥匙：节点将重新授权，期间 tailnet 连接短暂中断，管理通道会断开直至授权完成。\n'
  printf '若当前只经 tailnet 管理本机且授权失败，将只能经救援控制台进入。\n'
  tsm_setup_confirm '确认救援通道（服务商控制台/VNC）已验证可用？' || {
    printf '已取消，未执行 reauth。\n' >&2; return 1; }
  tsm_setup_confirm '确认执行 tailscale up --force-reauth？' || {
    printf '已取消，未执行 reauth。\n' >&2; return 1; }
  tsm_ts_up reauth
}

# --- hostname / set 选项 ---

# prefs 回读单键（debug prefs JSON，严格类型）。
tsm_ts_pref_get() { # 键名
  local key=$1 json
  json=$(tsm_timeout 10 tsm_cmd tailscale debug prefs 2>/dev/null) ||
    return 1
  [[ -n $json ]] || return 1
  printf '%s' "$json" | tsm_python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    raise SystemExit(1)
v = d.get(sys.argv[1])
if isinstance(v, bool):
    print("true" if v else "false")
elif isinstance(v, str):
    print("".join(c for c in v if c >= " " and c != "\x7f"))
else:
    raise SystemExit(1)
' "$key"
}

tsm_ts_hostname() { # [名字]
  tsm_require_root || return 1
  local name=${1:-} current
  if [[ -z $name ]]; then
    local sub_rc=0
    tsm_setup_ask_sub '输入新 hostname（DNS 标签，0 取消）：' || sub_rc=$?
    ((sub_rc == 0)) || return 1
    name=$TSM_SETUP_ANSWER
  fi
  if [[ ! $name =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
    printf '[错误] hostname %s 非法（小写字母/数字/连字符，1-63 字符，不以连字符首尾）。\n' \
      "$(tsm_strip_ctrl "$name")" >&2
    return 64
  fi
  current=$(tsm_ts_pref_get Hostname 2>/dev/null) || current=未知
  printf '当前 hostname：%s；将执行：tailscale set --hostname=%s（MagicDNS 名随之变化，旧名失效）\n' \
    "$current" "$name"
  tsm_setup_confirm '确认修改 hostname？' || {
    printf '已取消，未修改。\n' >&2; return 1; }
  tsm_timeout 30 tsm_cmd tailscale set --hostname="$name" || {
    printf '[错误] tailscale set --hostname 失败，未生效。\n' >&2
    return 1; }
  current=$(tsm_ts_pref_get Hostname 2>/dev/null) || current=""
  if [[ $current != "$name" ]]; then
    printf '[错误] hostname 回读不一致：期望 %s，实际 %s，不报成功。\n' \
      "$name" "${current:-读不到}" >&2
    return 1
  fi
  printf 'hostname 已生效：%s（回读一致）\n' "$name"
}

tsm_ts_set() { # accept-routes|accept-dns|shields-up on|off
  tsm_require_root || return 1
  local opt=${1:-} value=${2:-} pref bool explain
  case $opt in
    accept-routes) pref=RouteAll
      explain='接受 tailnet 内其他节点广播的子网路由（本机可经 tailnet 访问那些子网；不广播本机子网）' ;;
    accept-dns) pref=CorpDNS
      explain='接受 Tailscale 下发的 DNS（MagicDNS 解析与 tailnet DNS 设置接管本机解析）' ;;
    shields-up) pref=ShieldsUp
      explain='拒绝一切 tailnet 入站连接（管理面也进不来；锁网机器慎开，开后只能经救援控制台关）' ;;
    *) printf '[错误] 未知选项：%s（可用：accept-routes|accept-dns|shields-up）\n' \
        "$(tsm_strip_ctrl "$opt")" >&2; return 64 ;;
  esac
  case $value in
    on|true) bool=true ;;
    off|false) bool=false ;;
    *) printf '[错误] 值须为 on|off，收到：%s\n' \
        "$(tsm_strip_ctrl "$value")" >&2; return 64 ;;
  esac
  printf '%s=%s 影响：%s\n将执行：tailscale set --%s=%s\n' \
    "$opt" "$value" "$explain" "$opt" "$bool"
  tsm_setup_confirm '确认执行？' || {
    printf '已取消，未修改。\n' >&2; return 1; }
  tsm_timeout 30 tsm_cmd tailscale set --"$opt=$bool" || {
    printf '[错误] tailscale set --%s 失败，未生效。\n' "$opt" >&2
    return 1; }
  local current
  current=$(tsm_ts_pref_get "$pref" 2>/dev/null) || current=""
  if [[ $current != "$bool" ]]; then
    printf '[错误] %s 回读不一致：期望 %s，实际 %s，不报成功。\n' \
      "$opt" "$bool" "${current:-读不到}" >&2
    return 1
  fi
  printf '%s=%s 已生效（回读一致）\n' "$opt" "$value"
}

tsm_ts_key_expiry() {
  local facts expiry
  facts=$(tsm_tailscale_facts || true)
  expiry=$(tsm_fact_get key_expiry <<<"$facts" || true)
  if [[ $expiry == 0001-01-01T00:00:00Z ]]; then
    printf '密钥过期：已关闭（Disable key expiry 已生效）。\n'
    return 0
  fi
  printf '[警告] 节点密钥过期未关闭%s。\n' \
    "$([[ -n $expiry ]] && printf '（将于 %s 过期）' "$expiry")"
  printf '关闭方法（本项目不持有 API key，须你在控制台操作）：\n'
  printf '  1) 打开 https://login.tailscale.com/admin/machines\n'
  printf '  2) 找到本节点 -> ... 菜单 -> Disable key expiry\n'
  printf '  3) 回来重跑 tvm tailscale key-expiry 回读确认\n'
  printf '服务器节点必须关闭，否则过期后管理通道断裂、锁网后只能走救援控制台。\n'
  return 1
}

# --- logout / down ---

tsm_ts_logout() { # logout|down
  tsm_require_root || return 1
  local action=${1:-logout} status
  if declare -F tsm_guard_status >/dev/null 2>&1; then
    status=$(tsm_guard_status 2>/dev/null) || status=unknown
  else
    status=unknown
  fi
  case $status in
    none|unlocked|rolled-back) ;;
    *)
      printf '[错误] 当前锁网状态 %s：%s 会断开唯一管理通道，拒绝执行。先经救援控制台 tvm unlock，再 %s。\n' \
        "$status" "$action" "$action" >&2
      return 1 ;;
  esac
  printf '[警告] tailscale %s 将断开 tailnet%s。\n' "$action" \
    "$([[ $action == logout ]] && printf ' 并清除本机登录态，重新登录须再次浏览器授权')"
  tsm_setup_confirm "确认执行 tailscale $action？" || {
    printf '已取消，未执行。\n' >&2; return 1; }
  tsm_timeout 30 tsm_cmd tailscale "$action" || {
    printf '[错误] tailscale %s 失败。\n' "$action" >&2
    return 1; }
  if tsm_ts_verify_online >/dev/null 2>&1; then
    printf '[错误] %s 后节点仍报告在线，回读不一致，不报成功。\n' \
      "$action" >&2
    return 1
  fi
  printf 'tailscale %s 已执行，节点已离线（回读确认）。\n' "$action"
}

# Tailscale 配置子菜单（菜单 [09]）。
tsm_ts_wizard() {
  local choice
  while :; do
    printf '\n== Tailscale 安装与配置 ==\n'
    tsm_tailscale_report || true
    printf '  [1] 安装（官方仓库包/官方脚本）\n'
    printf '  [2] 登录（浏览器授权）\n'
    printf '  [3] 设置 hostname\n'
    printf '  [4] set 选项（accept-routes/accept-dns/shields-up）\n'
    printf '  [5] 密钥过期状态与关闭引导\n'
    printf '  [6] 换钥匙（--force-reauth）\n'
    printf '  [7] logout / 停用\n'
    printf '  [0] 返回\n'
    tsm_setup_ask '请选择：' || return 0
    choice=$TSM_SETUP_ANSWER
    case $choice in
      1) tsm_ts_install || true ;;
      2) tsm_ts_login || true ;;
      3) tsm_ts_hostname "" || true ;;
      4)
        local sub_rc=0 opt
        tsm_setup_ask_sub '选项 accept-routes|accept-dns|shields-up（0 返回）：' || sub_rc=$?
        if ((sub_rc == 1)); then return 0; fi
        if ((sub_rc == 0)); then
          opt=$TSM_SETUP_ANSWER
          sub_rc=0
          tsm_setup_ask_sub '值 on|off（0 返回）：' || sub_rc=$?
          if ((sub_rc == 1)); then return 0; fi
          if ((sub_rc == 0)); then
            tsm_ts_set "$opt" "$TSM_SETUP_ANSWER" || true
          fi
        fi ;;
      5) tsm_ts_key_expiry || true ;;
      6) tsm_ts_reauth || true ;;
      7) tsm_ts_logout logout || true ;;
      0) return 0 ;;
      '') printf '[提示] 还在本菜单：输入编号选择，输入 0 返回主菜单。\n' >&2 ;;
      *) printf '[警告] 无效选择：%s（还在本菜单，可重新输入；输入 0 返回主菜单）\n' \
          "$(tsm_strip_ctrl "$choice")" >&2 ;;
    esac
  done
}

# --- 本机通告为出口节点（不替客户端选择出口） ---

# 只认 prefs 中两条默认路由；子网路由由 tailscale set 保留。
tsm_ts_exit_advertised() {
  local json
  json=$(tsm_timeout 10 tsm_cmd tailscale debug prefs 2>/dev/null) || return 1
  printf '%s' "$json" | tsm_python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    routes = d["AdvertiseRoutes"]
    if routes is None: routes = []
    if not isinstance(routes, list) or any(not isinstance(x, str) for x in routes):
        raise ValueError()
    v4, v6 = "0.0.0.0/0" in routes, "::/0" in routes
    print("on" if v4 and v6 else "partial" if v4 or v6 else "off")
except Exception:
    raise SystemExit(1)
'
}

tsm_ts_exit_guidance() {
  printf '下一步：在 https://login.tailscale.com/admin/machines 找到本机，Edit route settings -> Use as exit node（配置 autoApprovers 时可能自动批准）。\n'
  printf '其他设备须在各自 Tailscale 客户端选择本机为出口；Linux：sudo tailscale set --exit-node=<本机的 Tailscale IP>。\n'
  printf '通告回读不代表后台已批准或客户端互联网访问已验证；ACL/grants、其他防火墙和 NAT 仍可能影响转发。\n'
}

tsm_ts_exit_status() {
  local advertised v4 v6 ports rc=0
  printf '== Tailscale 出口节点（本机通告）==\n'
  advertised=$(tsm_ts_exit_advertised) || advertised=unknown
  case $advertised in
    on) printf '出口通告：已启用（IPv4/IPv6 默认路由 prefs 回读一致）。\n' ;;
    off) printf '出口通告：已停用。\n' ;;
    partial) printf '[注意] 仅通告一种地址族的默认路由，请核查现有设置。\n'; rc=1 ;;
    *) printf '[无法判定] 无法读取出口通告设置。\n'; rc=1 ;;
  esac
  v4=$(tsm_cmd sysctl -n net.ipv4.ip_forward 2>/dev/null) || v4=unknown
  v6=$(tsm_cmd sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null) || v6=unknown
  printf '系统转发：IPv4=%s IPv6=%s（启用出口须均为 1）。\n' "$v4" "$v6"
  if [[ $advertised == on && ( $v4 != 1 || $v6 != 1 ) ]]; then rc=1; fi
  ports=$(tsm_tailnet_ports_effective) || return 1
  if [[ -n $ports ]]; then
    printf '[注意] tailnet TCP 端口白名单也限制 FORWARD，不能作为通用互联网出口；启用前须重新规划锁网白名单。\n'
    [[ $advertised != on ]] || rc=1
  fi
  tsm_ts_exit_guidance
  return "$rc"
}

tsm_ts_exit_preflight() { # on|off
  local action=$1 status ports
  status=$(tsm_guard_status 2>/dev/null) || status=unknown
  case $status in
    none|unlocked|rolled-back|confirmed) ;;
    *) printf '[错误] 锁网状态 %s，暂不变更出口通告；先完成确认或恢复。\n' "$status" >&2; return 1 ;;
  esac
  if [[ $action == on ]]; then
    tsm_ts_verify_online || return 1
    ports=$(tsm_tailnet_ports_effective) || return 1
    if [[ -n $ports ]]; then
      printf '[错误] tailnet TCP 端口白名单限制 FORWARD，拒绝启用通用出口。请先规划白名单；已锁网须经安全的 unlock/lock 流程应用更改。\n' >&2
      return 1
    fi
  fi
}

# 独立子 shell 确保失败/返回时释放操作锁，等待确认期间不占锁。
tsm_ts_exit_change() ( # on|off
  local action=${1:-} bool current path content v4 v6
  case $action in on) bool=true ;; off) bool=false ;; *) return 64 ;; esac
  tsm_require_root || return 1
  tsm_ts_exit_preflight "$action" || return 1
  printf '将执行：tailscale set --advertise-exit-node=%s\n' "$bool"
  if [[ $action == on ]]; then
    printf '同时启用并持久化 IPv4/IPv6 系统转发：/etc/sysctl.d/99-tvm-exit-node.conf。保留现有子网路由和其他 Tailscale 选项。\n'
    printf '系统转发也影响其他接口，实际通行仍由防火墙控制；本操作不改防火墙。停用通告或后续失败时保留转发配置，避免影响 Docker/其他路由。\n'
  else
    printf '仅撤回本机出口通告，客户端须改选出口或停止使用；保留系统转发及其配置，避免影响其他服务。\n'
  fi
  tsm_setup_confirm "确认将本机出口通告设置为 $action？" || { printf '已取消，未修改。\n'; return 1; }
  tsm_lock_acquire || return $?
  trap 'tsm_lock_release' EXIT
  tsm_ts_exit_preflight "$action" || return 1
  current=$(tsm_ts_exit_advertised) || { printf '[错误] prefs 无法读取，未修改。\n' >&2; return 1; }
  [[ $current != partial ]] || { printf '[错误] 现有默认路由仅一种地址族，拒绝覆盖，请先人工核查。\n' >&2; return 1; }
  if [[ $action == on ]]; then
    path=$(tsm_setup_path TSM_SETUP_EXIT_SYSCTL /etc/sysctl.d/99-tvm-exit-node.conf)
    content=$'# tailscale-vps-manager: exit node forwarding\nnet.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1'
    if [[ -L $path || -L ${path%/*} ]] ||
       { ! tsm_test_mode && ! tsm_path_trusted "$path" target; }; then
      printf '[错误] 转发配置路径不可信，拒绝写入。\n' >&2; return 1
    fi
    if [[ -e $path ]] && { [[ ! -f $path ]] || [[ $(cat "$path") != "$content" ]]; }; then
      printf '[错误] %s 已有其他内容，拒绝覆盖，请人工核查。\n' "$path" >&2; return 1
    fi
    # 先确认内核支持两个键，避免缺失 IPv6 时写入无效持久配置。
    v4=$(tsm_cmd sysctl -n net.ipv4.ip_forward) || return 1
    v6=$(tsm_cmd sysctl -n net.ipv6.conf.all.forwarding) || return 1
    [[ $v4 =~ ^[01]$ && $v6 =~ ^[01]$ ]] || { printf '[错误] 系统转发键无法确认。\n' >&2; return 1; }
    tsm_setup_write_file "$path" "$content" || return 1
    if ! tsm_cmd sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; then
      printf '[错误] 系统转发设置失败，可能部分生效；保留转发配置 %s，未继续通告。\n' "$path" >&2; return 1
    fi
    v4=$(tsm_cmd sysctl -n net.ipv4.ip_forward) || v4=unknown
    v6=$(tsm_cmd sysctl -n net.ipv6.conf.all.forwarding) || v6=unknown
    if [[ $v4 != 1 || $v6 != 1 ]]; then
      printf '[错误] 转发回读未均为 1，保留转发配置，未继续通告。\n' >&2; return 1
    fi
  fi
  if ! tsm_timeout 30 tsm_cmd tailscale set --advertise-exit-node="$bool"; then
    printf '[错误] 出口通告命令失败，可能部分生效，请重新查询状态；转发配置保留。\n' >&2; return 1
  fi
  current=$(tsm_ts_exit_advertised) || current=unknown
  if [[ $current != "$action" ]]; then
    printf '[错误] 出口通告回读不一致（期望 %s，实际 %s），不报成功；转发配置保留，请核查状态。\n' "$action" "$current" >&2; return 1
  fi
  printf '本机出口通告已设置为 %s（prefs 回读确认）。\n' "$action"
  [[ $action != on ]] || tsm_ts_exit_guidance
)

tsm_ts_exit_wizard() {
  while :; do
    tsm_ts_exit_status || true
    printf '  [1] 将本机通告为出口节点\n  [2] 停用本机出口通告\n  [3] 刷新状态\n  [0] 返回\n'
    tsm_setup_ask '请选择：' || return 0
    case $TSM_SETUP_ANSWER in
      1) tsm_ts_exit_change on || true ;;
      2) tsm_ts_exit_change off || true ;;
      3) ;;
      0) return 0 ;;
      *) printf '[提示] 请输入 1/2/3，0 返回。\n' ;;
    esac
  done
}

# --- sshd / 1Panel 绑定 ---

# 原子写配置文件（拒符号链接目标/父目录），644。
tsm_setup_write_file() { # 路径 内容
  local target=$1 content=$2 dir tmp
  dir=$(dirname "$target")
  if [[ -L $target || -L $dir ]]; then
    printf '[错误] %s 或其父目录是符号链接，拒绝写入。\n' "$target" >&2
    return 1
  fi
  if [[ -e $target && ! -f $target ]]; then
    printf '[错误] %s 不是普通文件（目录等），拒绝写入。\n' "$target" >&2
    return 1
  fi
  mkdir -p "$dir" || return 1
  tmp=$(mktemp "$dir/.tvm-setup.XXXXXX") || return 1
  printf '%s\n' "$content" >"$tmp" || { rm -f "$tmp"; return 1; }
  chmod 644 "$tmp" || { rm -f "$tmp"; return 1; }
  if ! mv -fT "$tmp" "$target"; then
    rm -f "$tmp"
    return 1
  fi
  [[ -f $target && ! -L $target ]]
}

# 原子复制（第四十六轮低危）：同目录临时文件
# 复制完整后 mv 替换，中断/失败不留半截备份或
# 半截恢复目标冒充完整原样。
_tsm_setup_atomic_copy() { # 源 目标
  local src=$1 dst=$2 dir tmp
  dir=${dst%/*}
  [[ $dir == "$dst" ]] && dir=.
  [[ -n $dir ]] || dir=/
  # 源须普通文件（第四十八轮低危）：FIFO 源
  # cp 会阻塞、符号链接源跟随目标，均拒绝。
  [[ -f $src && ! -L $src ]] || return 1
  # 目标是目录时 mv 会把临时文件移进目录内
  # 报成功、原样未恢复（第四十七轮低危）：
  # 既有非普通文件目标一律拒绝，落盘后逐
  # 字节核对。竞态残留（第四十八轮低危）：
  # mv 前复查目标形态、mv -T 不移入目录、
  # 任一失败清理临时文件不留残留。
  if [[ -e $dst || -L $dst ]]; then
    [[ -f $dst && ! -L $dst ]] || return 1
  fi
  tmp=$(mktemp "$dir/.tvm-bak.XXXXXX") || return 1
  if ! cp -a "$src" "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  if [[ -e $dst || -L $dst ]]; then
    if [[ ! -f $dst || -L $dst ]]; then
      rm -f "$tmp"
      return 1
    fi
  fi
  if ! mv -fT "$tmp" "$dst"; then
    rm -f "$tmp"
    return 1
  fi
  [[ -f $dst && ! -L $dst ]] && cmp -s -- "$src" "$dst"
}

# 备份既有文件到 <文件>.bak-tvm（已有备份不覆盖，
# 保留最早原样；备份原子落盘）；无既有文件则记
# absent 标记（同样原子）。备份/标记形态异常
# （目录/链接）提前失败，不留到回滚时才发现。
tsm_setup_backup_file() { # 路径
  local target=$1 dir tmp
  dir=$(dirname "$target")
  if [[ -e $target.bak-tvm || -L $target.bak-tvm ]]; then
    [[ -f $target.bak-tvm && ! -L $target.bak-tvm ]] || return 1
    return 0
  fi
  if [[ -f $target && ! -L $target ]]; then
    _tsm_setup_atomic_copy "$target" "$target.bak-tvm"
    return $?
  fi
  if [[ -e $target || -L $target ]]; then
    return 1
  fi
  if [[ -e $target.bak-tvm.absent ||
        -L $target.bak-tvm.absent ]]; then
    [[ -f $target.bak-tvm.absent &&
       ! -L $target.bak-tvm.absent ]] || return 1
    return 0
  fi
  tmp=$(mktemp "$dir/.tvm-bak.XXXXXX") || return 1
  if ! mv -fT "$tmp" "$target.bak-tvm.absent"; then
    rm -f "$tmp"
    return 1
  fi
}

# 恢复备份（原子替换）；absent 标记则删除目标
# 并核实消失。无备份无标记/形态异常返回非零，
# 调用方不得假宣称已回滚。
tsm_setup_restore_file() { # 路径
  local target=$1
  if [[ -f $target.bak-tvm && ! -L $target.bak-tvm ]]; then
    _tsm_setup_atomic_copy "$target.bak-tvm" "$target"
    return $?
  fi
  if [[ -e $target.bak-tvm || -L $target.bak-tvm ]]; then
    return 1
  fi
  if [[ -f $target.bak-tvm.absent &&
        ! -L $target.bak-tvm.absent ]]; then
    rm -f "$target" || return 1
    [[ ! -e $target && ! -L $target ]]
    return $?
  fi
  return 1
}

tsm_setup_tailnet_ip() {
  local facts ip
  facts=$(tsm_tailscale_facts || true)
  ip=$(tsm_fact_get tailnet_ip <<<"$facts" || true)
  if [[ -z $ip || $(tsm_addr_class "$ip") != tailnet ]]; then
    printf '[错误] 未取得 tailnet 地址：先完成 Tailscale 安装/登录（菜单 [09]），再绑管理面。\n' >&2
    return 1
  fi
  printf '%s' "$ip"
}

# sshd 绑 tailnet：socket activation 写 ssh.socket
# drop-in（清空默认监听+只绑 tailnet+FreeBind），
# standalone 写 sshd_config.d drop-in ListenAddress。
# 显式公网 ListenAddress 拒绝代改（须人工删旧行，
# drop-in 只追加不覆盖）。生效后须用户实测新
# tailnet SSH 会话，失败自动回滚。
tsm_setup_sshd() {
  tsm_require_root || return 1
  local ip socket_rc=0 socket_out="" mode target content unit
  ip=$(tsm_setup_tailnet_ip) || return 1
  socket_out=$(_tsm_ssh_socket_endpoints 2>/dev/null) || socket_rc=$?
  case $socket_rc in
    0) mode=socket ;;
    1|3) mode=standalone ;;
    *)
      printf '[错误] ssh.socket 配置无法可靠解析（rc=%s），拒绝改绑（fail-closed）；请人工核查 socket unit。\n' \
        "$socket_rc" >&2
      return 1 ;;
  esac
  if [[ $mode == standalone ]]; then
    tsm_have_cmd sshd || {
      printf '[错误] 未检测到 sshd，跳过 SSH 绑定（若用 Tailscale SSH 管理面，无需此步）。\n' >&2
      return 1; }
    local config addrs addr class host
    config=$(tsm_timeout 10 tsm_cmd sshd -T 2>/dev/null) || {
      printf '[错误] sshd -T 执行失败，无法确认现有监听，拒绝改绑。\n' >&2
      return 1; }
    addrs=$(printf '%s\n' "$config" | tsm_sshd_listen_parse)
    while IFS= read -r addr; do
      [[ -n $addr ]] || continue
      host=${addr%:*}; host=${host#[}; host=${host%]}
      class=$(tsm_addr_class "$host")
      case $class in
        loopback|tailnet) ;;
        *)
          printf '[错误] sshd 已有显式 %s 监听 %s：drop-in 的 ListenAddress 只追加不覆盖，代改会留下公网监听。\n' \
            "$class" "$(tsm_strip_ctrl "$addr")" >&2
          printf '请先人工删除/注释 sshd_config 中的公网 ListenAddress 行（保留当前会话+救援控制台），再重跑本向导。\n' >&2
          return 1 ;;
      esac
    done <<<"$addrs"
    target=$(tsm_setup_path TSM_SETUP_SSHD_DROPIN \
      /etc/ssh/sshd_config.d/10-tvm-tailnet.conf)
    content="# tailscale-vps-manager: SSH 只绑 tailnet
ListenAddress $ip"
    unit=ssh
  else
    target=$(tsm_setup_path TSM_SETUP_SSH_SOCKET_DROPIN \
      /etc/systemd/system/ssh.socket.d/10-tvm-tailnet.conf)
    # 保留现有端点端口集（第四十四轮 M4）：改绑
    # 只换地址不换端口，不写死 22——自定义 SSH
    # 端口写死 22 会让管理通道换口锁死。
    local ep sock_ports=""
    while IFS= read -r ep; do
      [[ $ep == *'|'* ]] && sock_ports+=" ${ep##*|}"
    done <<<"$socket_out"
    sock_ports=$(tsm_tailnet_ports_normalize "$sock_ports")
    if [[ -z $sock_ports ]]; then
      printf '[错误] ssh.socket 现有端点端口读不到，拒绝改绑（不猜 22）。\n' >&2
      return 1
    fi
    content="# tailscale-vps-manager: SSH 只绑 tailnet
[Socket]
ListenStream="
    local sp
    for sp in $sock_ports; do
      content+="
ListenStream=$ip:$sp"
    done
    content+="
FreeBind=true"
    unit=ssh.socket
    printf '检测到 ssh.socket 形态（监听由 socket unit 决定），现有端点：%s；改绑保留端口：%s\n' \
      "$(tsm_strip_ctrl "${socket_out//$'\n'/, }")" "$sock_ports"
  fi
  printf '[警告] 绑错地址将锁死 SSH 管理通道。目标文件：%s\n内容：\n%s\n' \
    "$target" "$content"
  printf '回滚路径：备份 %s.bak-tvm；实测失败自动恢复并重载；救援控制台手动删该 drop-in 后重载 %s 亦可。\n' \
    "$target" "$unit"
  tsm_setup_confirm '确认救援通道（服务商控制台/VNC）已验证可用，且当前 SSH 会话保留不关？' || {
    printf '已取消，未改 sshd 配置。\n' >&2; return 1; }
  tsm_setup_confirm '确认写入上列配置并重载？' || {
    printf '已取消，未改 sshd 配置。\n' >&2; return 1; }
  # 首次改绑也要在目标目录内原子写入 .bak-tvm.absent，再开始改配置。
  local dir=${target%/*}
  if [[ -L $dir || ( -e $dir && ! -d $dir ) ]] ||
     { ! tsm_test_mode && ! tsm_path_trusted "$dir" target; }; then
    printf '[错误] SSH 配置目录 %s 非普通目录或路径不可信，拒绝改绑。\n' "$dir" >&2
    return 1
  fi
  if [[ ! -d $dir ]] && ! mkdir -m 0755 -- "$dir"; then
    printf '[错误] 无法创建 SSH 配置目录 %s，未改绑。\n' "$dir" >&2
    return 1
  fi
  tsm_setup_backup_file "$target" || {
    printf '[错误] 无法备份 %s 或记录其原先不存在，未改绑。\n' "$target" >&2
    return 1; }
  TSM_SETUP_SSHD_TRAP_TARGET=$target
  TSM_SETUP_SSHD_TRAP_MODE=$mode
  trap '_tsm_setup_sshd_signal INT' INT
  trap '_tsm_setup_sshd_signal TERM' TERM
  trap '_tsm_setup_sshd_signal HUP' HUP
  if ! tsm_setup_write_file "$target" "$content"; then
    printf '[错误] 写入 %s 失败。\n' "$target" >&2
    trap - INT TERM HUP
    return 1
  fi
  local apply_ok=1
  if [[ $mode == standalone ]]; then
    tsm_timeout 10 tsm_cmd sshd -t 2>/dev/null || apply_ok=0
    if ((apply_ok)); then
      tsm_timeout 30 tsm_cmd systemctl reload ssh 2>/dev/null ||
        tsm_timeout 30 tsm_cmd systemctl reload sshd 2>/dev/null ||
        apply_ok=0
    fi
  else
    tsm_timeout 30 tsm_cmd systemctl daemon-reload 2>/dev/null ||
      apply_ok=0
    if ((apply_ok)); then
      tsm_timeout 30 tsm_cmd systemctl restart ssh.socket \
        2>/dev/null || apply_ok=0
    fi
  fi
  if ((apply_ok == 0)); then
    printf '[错误] 配置校验/重载失败，自动回滚 %s。\n' "$target" >&2
    if ! tsm_setup_restore_file "$target"; then
      printf '[错误] 回滚失败：%s 未能恢复原样，请经救援控制台核查其 .bak-tvm 备份。\n' "$target" >&2
    fi
    tsm_timeout 30 tsm_cmd systemctl daemon-reload >/dev/null 2>&1 || true
    tsm_timeout 30 tsm_cmd systemctl reload ssh >/dev/null 2>&1 || true
    trap - INT TERM HUP
    return 1
  fi
  printf '已重载。请保留当前会话，另开新终端经 tailnet 新建 SSH 连接验证：ssh <用户>@%s\n' "$ip"
  if ! tsm_setup_confirm '新 tailnet SSH 会话已实测登录成功？'; then
    printf '[错误] 新会话未实测成功，自动回滚 %s 并重载。\n' "$target" >&2
    if ! tsm_setup_restore_file "$target"; then
      printf '[错误] 回滚失败：%s 未能恢复原样，请经救援控制台核查其 .bak-tvm 备份。\n' "$target" >&2
    fi
    tsm_timeout 30 tsm_cmd systemctl daemon-reload >/dev/null 2>&1 || true
    if [[ $mode == socket ]]; then
      tsm_timeout 30 tsm_cmd systemctl restart ssh.socket \
        >/dev/null 2>&1 || true
    else
      tsm_timeout 30 tsm_cmd systemctl reload ssh >/dev/null 2>&1 ||
        tsm_timeout 30 tsm_cmd systemctl reload sshd >/dev/null 2>&1 || true
    fi
    trap - INT TERM HUP
    return 1
  fi
  trap - INT TERM HUP
  printf 'SSH 已绑 tailnet 地址 %s，新会话实测通过。锁网前再跑 tvm audit 复核无公网 SSH 监听。\n' "$ip"
}

# 1Panel 检测行：输出 TSV proto/addr/port/class（仅
# 面板进程 TCP 监听），复用 audit 采集口径。
tsm_setup_panel_rows() {
  local data proto addr port class process token
  data=$(tsm_audit_collect 2>/dev/null) || return 1
  while IFS=$'\t' read -r proto addr port class process; do
    [[ $proto == tcp ]] || continue
    local -a procs=()
    IFS=',; ' read -ra procs <<<"$process"
    for token in "${procs[@]}"; do
      case ${token,,} in
        *1panel*) printf '%s\t%s\t%s\t%s\n' \
          "$proto" "$addr" "$port" "$class"; break ;;
      esac
    done
  done <<<"$data"
}

# ssh.socket 解析未核实判定（第四十五轮 M4′）：
# rc=2（存在但无法可靠解析/映射异常）时实际 SSH
# 端口集少一源且不可知，ingress/whitelist/lock
# 三处 fail-closed 或明说，不静默少一源。rc=1 无
# socket unit、rc=3 全部停用不算未核实。
tsm_setup_sshd_socket_unverified() {
  local rc=0
  _tsm_ssh_socket_endpoints >/dev/null 2>&1 || rc=$?
  ((rc == 2))
}

# sshd 实际监听端口集（第四十四轮 M1/M4）：ssh.socket
# 声明端点 + sshd -T 的 port/listenaddress + 实际监听
# 采集中的 sshd 进程端口，三源并集。socket rc=2 时
# 本集不完整，调用方须先查
# tsm_setup_sshd_socket_unverified 并 fail-closed/
# 明说未核实；全读不到输出空（不拿 TSM_SSH_PORT
# 冒充实际端口）。输出空格分隔。
tsm_setup_sshd_actual_ports() {
  local ports="" ep config line addr data
  local proto _a port class process token
  local socket_out="" socket_rc=0
  socket_out=$(_tsm_ssh_socket_endpoints 2>/dev/null) || socket_rc=$?
  if ((socket_rc == 0)); then
    while IFS= read -r ep; do
      [[ $ep == *'|'* ]] && ports+=" ${ep##*|}"
    done <<<"$socket_out"
  fi
  if tsm_have_cmd sshd; then
    config=$(tsm_timeout 10 tsm_cmd sshd -T 2>/dev/null) || config=""
    while IFS= read -r line; do
      case ${line,,} in
        'port '*)
          port=${line#* }
          _tsm_uint_in_range "$port" 1 65535 && ports+=" $port" ;;
      esac
    done <<<"$config"
    while IFS= read -r addr; do
      [[ -n $addr ]] || continue
      port=${addr##*:}
      _tsm_uint_in_range "$port" 1 65535 && ports+=" $port"
    done <<<"$(printf '%s\n' "$config" | tsm_sshd_listen_parse)"
  fi
  data=$(tsm_audit_collect 2>/dev/null) || data=""
  while IFS=$'\t' read -r proto _a port class process; do
    [[ $proto == tcp ]] || continue
    local -a procs=()
    IFS=',; ' read -ra procs <<<"$process"
    for token in "${procs[@]}"; do
      case ${token,,} in
        sshd|sshd-session)
          _tsm_uint_in_range "$port" 1 65535 && ports+=" $port"
          break ;;
      esac
    done
  done <<<"$data"
  tsm_tailnet_ports_normalize "$ports"
}

# 1Panel 安装证据（第四十四轮 M1/L5）：1pctl 命令、
# 已知安装路径、unit 文件任一存在即有证据。测试模式
# 可用 TSM_SETUP_PANEL_PATHS（冒号分隔）替换路径集；
# 生产固定已知路径，不读环境。输出证据描述，无则 rc1。
tsm_setup_panel_evidence() {
  local paths p
  if tsm_test_mode && [[ -n ${TSM_SETUP_PANEL_PATHS:-} ]]; then
    paths=$TSM_SETUP_PANEL_PATHS
  elif tsm_have 1pctl; then
    printf '1pctl 命令'
    return 0
  else
    paths=/opt/1panel:/usr/local/bin/1panel:/usr/local/bin/1pctl:/etc/systemd/system/1panel.service:/lib/systemd/system/1panel.service
  fi
  local -a list=()
  IFS=: read -ra list <<<"$paths"
  for p in "${list[@]}"; do
    if [[ -e $p || -L $p ]]; then
      printf '%s' "$p"
      return 0
    fi
  done
  return 1
}

# 1Panel 配置端口（停机时读已知配置路径，第四十
# 五轮 M1′，第四十六轮 M-D）：只认生成器形态——
# 顶层块映射 server: 段直属子键 port/server_port
# （完整键名，support/transport/export_port 等含
# port 子串的键不抓；其他段的 port、server 段
# 嵌套子段的 port、顶层 port 均不可信不认），
# 键/值认单/双引号与 flow 形态
# server: {port: '18080'}，不执行配置内容。
# 面板自身不可解析的非法 YAML（tab 缩进、flow
# {port=18080} 的 = 分隔、顶层序列与映射混排、
# 重复 server/port 键）与合法但非生成器形态
# （server 锚点/标签、显式键、port 标签值、flow
# 跨行等）一律不产出可信 known 端口：整文件
# 端口作废，known 为空时常见端口 fail-closed、
# 白名单默认集不并入，并明说只认生成器形态
# （tsm_setup_panel_config_unrecognized）。
# 杂端口不进 known 集。测试模式可用
# TSM_SETUP_PANEL_CONF_FILES 替换文件集。
# $1=ports 输出可信端口集；$1=reason 输出首个
# 不采信原因（无则空）。
# 面板配置整文件分类（第四十七轮 M-D′）：
# server 段/flow 段内无法归类行（锚点/标签/
# 转义/合并键、大小写 port 键、序列/裸标量
# 行、重复键）整文件作废；他段非法形态
# （未定义别名、任意层级重复键、合并键、
# flow 跨行/未闭合、无法归类行）同样整文件
# 不采信——面板自身不可解析或生效端口不可
# 知时，可信 known 集不得关闭常见端口
# fail-closed。多文件任一不可信（含符号
# 链接/非普通文件/不可读，明说原因）整集
# 作废。锚点定义后别名引用在他段合法认。
# 第四十九轮 M-D：块式 server 子键 flow 值
# 里的嵌套 port 不提取且整文件作废，与 flow
# server 嵌套 port 三形一致（块式嵌套映射
# port 如 tls: 下 port: 不提取不作废）；键
# 行冒号后须空白/EOL（引号键 flow 合法保
# 留）；block scalar 头全形校验；平标量指
# 示符后 tab 与内含冒号 tab 同口径作废。
# 第五十一轮 M-1′：面板区键/值正则的
# [[:space:]] 逐位点收为字面空格（flow 切段
# 标量起始、引号键成对、平标量指示符、嵌套
# port 探测、list 段/合并/port= 探测、flow
# 主键与 flow port 值、行首缩进、序列项键、
# 块式合并/主键）——键侧 tab（裸/引号键与冒
# 号之间）与 flow port 尾随 tab 此前被
# [[:space:]]* 放行采信，面板自身不可解析却
# 关闭 fail-closed；收窄后整文件作废。仅标签
# 否定类 [^[:space:]...] 保留（须排除 tab 防
# 标签 token 吞掉分隔符）。行首只数空格：
# tab 起头内容落入键/值分类作废，block
# scalar 内容行空格缩进后的 tab 与注释/引号
# 内 tab 不误杀。第五十二轮低危：文件含
# YAML 不可打印控制字符（VT/FF/C0/DEL，
# 引号/注释/block scalar 内同）字节预检
# 整文件作废，UTF-8/CRLF/tab 不误杀。第
# 五十三轮 L-1：C1（U+0080–U+009F 含
# NEL）/U+FFFE/U+FFFF/LS/PS/无效 UTF-8
# 字节预检同整文件作废，中间 BOM 与正常
# 中文/UTF-8 不误杀。
_PANEL_BAD=""
_PANEL_ANCHORS=" "
_PANEL_FILE_PORTS=""
_PANEL_SEEN_PORT=0
_PANEL_SEEN_SERVER_PORT=0
_panel_bad() { # 原因
  [[ -n $_PANEL_BAD ]] || _PANEL_BAD=$1
}
_panel_trim() { # 值 -> 去两侧空格（tab 不修剪：
  # 平标量中段/尾随 tab 须被分类器看见作废，
  # 第五十轮低危；引号/block scalar 内 tab
  # 不经此修剪误杀）
  local _pt_v=$1
  _pt_v=${_pt_v#"${_pt_v%%[! ]*}"}
  _pt_v=${_pt_v%"${_pt_v##*[! ]}"}
  printf '%s' "$_pt_v"
}
# flow 内部按顶层逗号切段（引号/嵌套括号内
# 逗号不切）；结果进全局数组 _PANEL_SEGS。
_PANEL_SEGS=()
_panel_flow_split() { # flow 内部串
  local _pf_s=$1 _pf_i _pf_c _pf_nxt _pf_depth=0
  local _pf_in_s=0 _pf_in_d=0 _pf_esc=0 _pf_seg=""
  # 引号只在真标量起始位置打开（第四十九轮
  # 低危他段撇号、第五十六轮 M-3 同口径）：
  # don't/a- "b/a:"b 平标量中段引号字面，
  # 键值分隔冒号/flow 分隔/锚点标签前缀后
  # 才是起始。
  local _pf_scalar_start=1 _pf_prefix=0 _pf_prefix_angle=0
  local _pf_prev_sig=""
  _PANEL_SEGS=()
  for ((_pf_i = 0; _pf_i < ${#_pf_s}; _pf_i++)); do
    _pf_c=${_pf_s:_pf_i:1}
    _pf_nxt=${_pf_s:_pf_i+1:1}
    if ((_pf_in_d)); then
      _pf_seg+=$_pf_c
      if ((_pf_esc)); then _pf_esc=0
      elif [[ $_pf_c == '\' ]]; then _pf_esc=1
      elif [[ $_pf_c == '"' ]]; then
        _pf_in_d=0; _pf_scalar_start=0
      fi
      [[ $_pf_c == ' ' ]] || _pf_prev_sig=$_pf_c
      continue
    fi
    if ((_pf_in_s)); then
      _pf_seg+=$_pf_c
      if [[ $_pf_c == "'" ]]; then
        if [[ $_pf_nxt == "'" ]]; then
          _pf_seg+=$_pf_nxt; _pf_i=$((_pf_i + 1))
        else
          _pf_in_s=0; _pf_scalar_start=0
        fi
      fi
      [[ $_pf_c == ' ' ]] || _pf_prev_sig=$_pf_c
      continue
    fi
    if ((_pf_prefix && !_pf_prefix_angle)) &&
       [[ $_pf_c == '{' || $_pf_c == '[' ||
          $_pf_c == ',' || $_pf_c == '}' ||
          $_pf_c == ']' ]]; then
      # 前缀 token 在 flow 分隔符处结束，粘连
      # flow &a{..} 的 { 仍计深度（第五十六轮）
      _pf_prefix=0; _pf_scalar_start=1
    elif ((_pf_prefix)); then
      _pf_seg+=$_pf_c
      if ((_pf_prefix_angle)); then
        [[ $_pf_c == '>' ]] && _pf_prefix_angle=0
        _pf_prev_sig=$_pf_c
      elif [[ $_pf_c == ' ' ]]; then
        _pf_prefix=0; _pf_scalar_start=1
      else
        _pf_prev_sig=$_pf_c
      fi
      continue
    fi
    case $_pf_c in
      '"')
        ((_pf_scalar_start)) && _pf_in_d=1
        _pf_scalar_start=0; _pf_seg+=$_pf_c ;;
      "'")
        ((_pf_scalar_start)) && _pf_in_s=1
        _pf_scalar_start=0; _pf_seg+=$_pf_c ;;
      '&'|'!')
        if ((_pf_scalar_start)); then
          _pf_prefix=1
          if [[ $_pf_c == '!' && $_pf_nxt == '<' ]]; then
            _pf_prefix_angle=1
          fi
        fi
        _pf_scalar_start=0; _pf_seg+=$_pf_c ;;
      '['|'{')
        _pf_depth=$((_pf_depth + 1))
        _pf_scalar_start=1; _pf_seg+=$_pf_c ;;
      ']'|'}')
        _pf_depth=$((_pf_depth - 1))
        _pf_scalar_start=0; _pf_seg+=$_pf_c ;;
      ',')
        _pf_scalar_start=1; _pf_seg+=$_pf_c
        if ((_pf_depth == 0)); then
          _PANEL_SEGS+=("${_pf_seg%,}"); _pf_seg=""
        fi
        _pf_prev_sig=$_pf_c
        continue ;;
      ':')
        if [[ -z $_pf_nxt || $_pf_nxt == ' ' ||
              $_pf_nxt == ',' || $_pf_nxt == '}' ||
              $_pf_nxt == ']' || $_pf_prev_sig == '"' ||
              $_pf_prev_sig == "'" || $_pf_prev_sig == '}' ||
              $_pf_prev_sig == ']' ]]; then
          _pf_scalar_start=1
        else
          _pf_scalar_start=0
        fi
        _pf_seg+=$_pf_c ;;
      '?'|'-')
        if ((_pf_scalar_start)) &&
           [[ -z $_pf_nxt || $_pf_nxt == ' ' ||
              $_pf_c == '?' ]]; then
          _pf_scalar_start=1
        else
          _pf_scalar_start=0
        fi
        _pf_seg+=$_pf_c ;;
      ' ') _pf_seg+=$_pf_c ;;
      *) _pf_scalar_start=0; _pf_seg+=$_pf_c ;;
    esac
    [[ $_pf_c == ' ' ]] || _pf_prev_sig=$_pf_c
  done
  _PANEL_SEGS+=("$_pf_seg")
  if ((_pf_depth != 0 || _pf_in_s || _pf_in_d)); then
    _panel_bad 'flow 段未闭合/引号跨行'
  fi
}
# 引号键成对校验（第四十八轮 M-D′）：键形
# 正则 ["']?key["']? 会放行 "port': / 'port": /
# "port: / port": 等不成对引号键，面板自身
# 不可解析却采信 port。凡键以引号起/止，须
# 同型成对。$1=键行/段原文
_panel_key_quote_ok() {
  local _pk_s=$1
  _pk_s=${_pk_s#"${_pk_s%%[! ]*}"}
  case $_pk_s in
    '"'*)
      [[ $_pk_s =~ ^\"[A-Za-z0-9_-]+\"\ *: ]] ;;
    \'*)
      [[ $_pk_s =~ ^\'[A-Za-z0-9_-]+\'\ *: ]] ;;
    *)
      # 裸键后不得紧跟引号再冒号（port": 形态）
      [[ ! $_pk_s =~ ^[A-Za-z0-9_-]+[\"\']\ *: ]] ;;
  esac
}
# 平标量非法形态（第四十八轮 M-D′）：指示符
# 起头（@/`/%/,/]/} 等保留/流指示符）、
# "- "/"? "/": " 序列/映射指示、内含 ": "
# 或尾冒号的平标量面板自身不可解析，整文件
# 作废。URL 的 :// 与多词平标量合法不误杀。
_panel_plain_ok() { # 值
  local _pp_v=$1
  case $_pp_v in
    ''|'#'*|'@'*|'`'*|'%'*|','*|']'*|'}'*|'['*|'{'*)
      return 1 ;;
  esac
  # 指示符后空白/tab 同口径（第四十九轮 M-D）：
  # "-\tfoo"/"?\tfoo"/":\tfoo" 与内含 ":\t"
  # 面板自身不可解析（tab 形由下方内含 tab
  # 判定承接）；-foo/?foo/:foo/a:b 合法。
  if [[ $_pp_v =~ ^[-?:](\ |$) ]]; then
    return 1
  fi
  local _pp_tab=$'\t'
  # 平标量内含 tab（中段/空格后/尾随，第五十
  # 轮低危）面板自身不可解析；引号/block
  # scalar/注释内 tab 不走平标量分类。
  if [[ $_pp_v == *"$_pp_tab"* ||
        $_pp_v == *': '* || $_pp_v == *':' ]]; then
    return 1
  fi
  return 0
}
# 键冒号后须空白/EOL（第四十九轮 M-D）：块式
# port:18080 是平标量不是映射，flow 平键
# {port:18080} 键名含冒号同理；引号键 flow
# {"port":18080} 合法保留。tab 作冒号后分隔
# 面板自身不可解析，一律不采信。显式 tab 变量
# 逐字判定（第五十轮 M-1）：bash ERE 里 \t 是
# 字面 t，旧正则 [^\ \t] 误拒 t 开头合法值、
# 反放行空格后 tab。剥前导空格后首字为 tab
# 即拒（紧跟冒号/空格后同口径）；块式/flow
# 平键另须至少一空格或 EOL，引号键 flow 可
# 粘连值。值内 tab 由平标量/引号分类另判，
# 引号值内空格后 tab 合法不误杀。$1=冒号后串
# $2=block|flow $3=引号键 1/0
_panel_colon_rest_ok() {
  local _pc_rest=$1 _pc_mode=$2 _pc_quoted=${3:-0}
  local _pc_tab=$'\t' _pc_s=$1
  while [[ $_pc_s == ' '* ]]; do _pc_s=${_pc_s# }; done
  [[ $_pc_s == "$_pc_tab"* ]] && return 1
  if [[ $_pc_mode == flow && $_pc_quoted -eq 1 ]]; then
    return 0
  fi
  [[ -z $_pc_rest || $_pc_rest == ' '* ]]
}
# 值内是否含嵌套 port 键（flow/列表形态）
_panel_value_has_port() { # 值
  local _ph_lower=${1,,}
  [[ $_ph_lower =~ (^|[{,\[])\ *[\"\']?(port|server_port)[\"\']?\ *: ]]
}
# block scalar 头全形校验（第四十九轮 M-D）：
# 只认 [>|]([+-][1-9]?|[1-9][+-]?)? 全形，
# >-foo/>+9/>0/>10/>--/| - 等面板自身不可
# 解析；锚点/标签前缀后接合法头合法。
_panel_block_scalar_form() { # 值 -> 0合法头 1非block 2非法头
  local _pb_v=$1
  while [[ $_pb_v =~ ^(&[A-Za-z0-9_-]+|![^[:space:]]*)\ +(.*)$ ]]; do
    _pb_v=${BASH_REMATCH[2]}
  done
  case $_pb_v in
    '>'*|'|'*) ;;
    *) return 1 ;;
  esac
  if [[ $_pb_v =~ ^[\>\|]([+-][1-9]?|[1-9][+-]?)?$ ]]; then
    return 0
  fi
  return 2
}
# block scalar 显式缩进数字（第五十七轮
# M-1′）：合法头返回数字（自动形态 0），
# 内容缩进=父缩进+数字；锚点/标签前缀同
# _panel_block_scalar_form 口径剥离。
_panel_block_scalar_digit() { # 值
  local _pd_v=$1
  while [[ $_pd_v =~ ^(&[A-Za-z0-9_-]+|![^[:space:]]*)\ +(.*)$ ]]; do
    _pd_v=${BASH_REMATCH[2]}
  done
  if [[ $_pd_v =~ ^[\>\|][+-]([1-9])$ ||
        $_pd_v =~ ^[\>\|]([1-9])[+-]?$ ]]; then
    printf '%s' "${BASH_REMATCH[1]}"
  else
    printf '0'
  fi
}
# 值分类：$1=值（已去注释尾巴由调用方处理
# 引号外注释）$2=上下文 server|other。
# 锚点定义登记、别名须已定义；server 上下文
# 锚点/标签/别名/block scalar/转义引号一律
# 不可归类。flow 值递归查重复键/合并/别名。
_panel_value_check() { # 值 上下文
  local _pv_v _pv_ctx=$2
  _pv_v=$(_panel_trim "$1")
  [[ -n $_pv_v ]] || return 0
  if [[ $_pv_v == '&'* && ! $_pv_v =~ ^\&[A-Za-z0-9_-]+(\ |$) ]]; then
    _panel_bad '锚点名非法形态（带点等，面板自身不可解析）'
    return 0
  fi
  if [[ $_pv_v =~ ^\&([A-Za-z0-9_-]+)(\ +(.*))?$ ]]; then
    local _pv_anchor=${BASH_REMATCH[1]}
    local _pv_rest=${BASH_REMATCH[3]:-}
    case $_PANEL_ANCHORS in
      *" $_pv_anchor "*) ;;
      *) _PANEL_ANCHORS+="$_pv_anchor " ;;
    esac
    [[ $_pv_ctx == server ]] &&
      _panel_bad 'server 段锚点值形态'
    _panel_value_check "$_pv_rest" "$_pv_ctx"
    return 0
  fi
  if [[ $_pv_v =~ ^![^[:space:],}]*(\ +(.*))?$ ]]; then
    local _pv_rest2=${BASH_REMATCH[2]:-}
    [[ $_pv_ctx == server ]] &&
      _panel_bad 'server 段标签值形态'
    _panel_value_check "$_pv_rest2" "$_pv_ctx"
    return 0
  fi
  if [[ $_pv_v == '*'* && ! $_pv_v =~ ^\*[A-Za-z0-9_-]+$ ]]; then
    _panel_bad '别名名非法形态（带点未定义别名等，面板自身不可解析）'
    return 0
  fi
  if [[ $_pv_v =~ ^\*([A-Za-z0-9_-]+)$ ]]; then
    local _pv_alias=${BASH_REMATCH[1]}
    case $_PANEL_ANCHORS in
      *" $_pv_alias "*) ;;
      *) _panel_bad '含未定义别名（YAML 非法，面板自身不可解析）' ;;
    esac
    [[ $_pv_ctx == server ]] &&
      _panel_bad 'server 段别名值形态'
    return 0
  fi
  local _pv_block_rc=0
  _panel_block_scalar_form "$_pv_v" || _pv_block_rc=$?
  if ((_pv_block_rc != 1)); then
    if ((_pv_block_rc == 2)); then
      _panel_bad 'block scalar 头形态非法（面板自身不可解析）'
    elif [[ ${_panel_in_flow:-0} -eq 1 ]]; then
      _panel_bad 'flow 内 block scalar 形态（面板自身不可解析）'
    elif [[ $_pv_ctx == server || $_pv_ctx == serverflow ]]; then
      _panel_bad 'server 段 block scalar 值形态'
    fi
    return 0
  fi
  if [[ $_pv_v == '{'* ]]; then
    if [[ $_pv_v =~ ^\{(.*)\}$ ]]; then
      local _pv_inner=${BASH_REMATCH[1]}
      if [[ $_pv_ctx == server ]]; then
        # 块式 server 子键 flow 值（第四十九轮
        # M-D）：嵌套 port 不提取且整文件作废，
        # 与 flow server 嵌套 port 三形一致。
        if _panel_value_has_port "$_pv_v"; then
          _panel_bad 'server 段嵌套 flow port 形态（非直属端口）'
        fi
        _panel_flow_check "$_pv_inner" other
      else
        _panel_flow_check "$_pv_inner" "$_pv_ctx"
      fi
    else
      _panel_bad 'flow 值跨行/未闭合'
    fi
    return 0
  fi
  if [[ $_pv_v == '['* ]]; then
    if [[ $_pv_ctx == server ]] &&
       _panel_value_has_port "$_pv_v"; then
      _panel_bad 'server 段嵌套 flow port 形态（非直属端口）'
    fi
    if [[ $_pv_v =~ ^\[(.*)\]$ ]]; then
      local _pv_inner=${BASH_REMATCH[1]} _pv_seg
      local _panel_in_flow=1
      _panel_flow_split "$_pv_inner"
      local -a _pv_segs=("${_PANEL_SEGS[@]}")
      for _pv_seg in "${_pv_segs[@]}"; do
        _pv_seg=$(_panel_trim "$_pv_seg")
        [[ -n $_pv_seg ]] || continue
        if [[ $_pv_seg == '{'* ]]; then
          _panel_value_check "$_pv_seg" other
        elif [[ $_pv_seg =~ ^[\"\']?[A-Za-z0-9_-]+[\"\']?\ *: ]]; then
          _panel_flow_check "$_pv_seg" other
        else
          _panel_value_check "$_pv_seg" other
        fi
      done
    else
      _panel_bad 'flow 值跨行/未闭合'
    fi
    return 0
  fi
  if [[ $_pv_v == '"'* ]]; then
    if [[ ! $_pv_v =~ ^\"([^\"\\]|\\.)*\"$ ]]; then
      _panel_bad '双引号值未闭合/尾随垃圾'
    elif [[ $_pv_ctx == server && $_pv_v == *'\'* ]]; then
      _panel_bad 'server 段转义引号值形态'
    fi
    return 0
  fi
  if [[ $_pv_v == \'* ]]; then
    if [[ ! $_pv_v =~ ^\'([^\']|\'\')*\'$ ]]; then
      _panel_bad '单引号值未闭合/尾随垃圾'
    fi
    return 0
  fi
  _panel_plain_ok "$_pv_v" ||
    _panel_bad '平标量非法形态（指示符/内含映射指示，面板自身不可解析）'
}
# flow 映射内部逐段分类：每段须 key: value，
# 重复键（大小写不敏感）/合并/锚点/标签/
# 转义键/大小写 port 键（server 上下文）整
# 文件作废；server 上下文 port 值提取可信集。
_panel_flow_check() { # flow 内部串 上下文
  local _pf_ctx=$2 _pf_seg _pf_key _pf_rest _pf_lower
  local _pf_seen=" " _pf_port
  local _panel_in_flow=1
  _panel_flow_split "$1"
  local -a _pf_segs=("${_PANEL_SEGS[@]}")
  local _pf_idx=0
  for _pf_seg in "${_pf_segs[@]}"; do
    _pf_idx=$((_pf_idx + 1))
    _pf_seg=$(_panel_trim "$_pf_seg")
    if [[ -z $_pf_seg ]]; then
      # 尾逗号空段合法；中间空段非法
      ((_pf_idx < ${#_pf_segs[@]})) &&
        _panel_bad 'flow 段空段形态'
      continue
    fi
    if [[ $_pf_seg =~ ^\<\<\ *: ]]; then
      _panel_bad 'flow 段合并键形态'
      continue
    fi
    if [[ $_pf_seg =~ ^[\"\']?(port|server_port)[\"\']?\ *= ]]; then
      _panel_bad 'flow 段 port 以 = 分隔（非 YAML 映射形态）'
      continue
    fi
    if [[ ! $_pf_seg =~ ^[\"\']?([A-Za-z0-9_-]+)[\"\']?\ *:(.*)$ ]]; then
      _panel_bad 'flow 段无法归类行（锚点/标签/转义/裸标量段）'
      continue
    fi
    _pf_key=${BASH_REMATCH[1]} _pf_rest=${BASH_REMATCH[2]}
    _panel_key_quote_ok "$_pf_seg" ||
      _panel_bad 'flow 段引号键不成对形态'
    local _pf_quoted=0
    case $_pf_seg in
      '"'*|\'*) _pf_quoted=1 ;;
    esac
    if ! _panel_colon_rest_ok "$_pf_rest" flow "$_pf_quoted"; then
      _panel_bad 'flow 段键冒号后须空白/EOL（平键冒号粘连非映射）'
      continue
    fi
    _pf_lower=${_pf_key,,}
    case $_pf_seen in
      *" $_pf_lower "*) _panel_bad 'flow 段重复键' ;;
      *) _pf_seen+=" $_pf_lower " ;;
    esac
    if [[ $_pf_ctx == serverflow ]]; then
      case $_pf_lower in
        port|server_port)
          if [[ $_pf_key != "$_pf_lower" ]]; then
            _panel_bad 'server flow 段大小写 port 键形态'
            continue
          fi
          if [[ $_pf_rest =~ ^\ *(\"[0-9]{1,5}\"|\'[0-9]{1,5}\'|[0-9]{1,5})\ *$ ]]; then
            _pf_port=${BASH_REMATCH[1]}
            _pf_port=${_pf_port#\"} _pf_port=${_pf_port%\"}
            _pf_port=${_pf_port#\'} _pf_port=${_pf_port%\'}
            if [[ $_pf_key == port ]]; then
              ((_PANEL_SEEN_PORT)) && _panel_bad '重复 port 键'
              _PANEL_SEEN_PORT=1
            else
              ((_PANEL_SEEN_SERVER_PORT)) &&
                _panel_bad '重复 server_port 键'
              _PANEL_SEEN_SERVER_PORT=1
            fi
            if _tsm_uint_in_range "$_pf_port" 1 65535; then
              _PANEL_FILE_PORTS+=" $_pf_port"
            else
              _panel_bad 'port 值超范围'
            fi
          else
            _panel_bad 'flow 段 port 值非生成器形态'
          fi
          continue ;;
      esac
    fi
    if [[ $_pf_ctx == serverflow ]]; then
      # 嵌套 flow 里的 port 不是 server 直属端口
      # （第四十八轮 M-D′）：不提取且整文件作废，
      # 不拿嵌套端口关闭常见端口 fail-closed。
      local _pf_rest_trim
      _pf_rest_trim=$(_panel_trim "$_pf_rest")
      case $_pf_rest_trim in
        '{'*|'['*)
          if [[ $_pf_rest_trim =~ [{,]\ *[\"\']?(port|server_port)[\"\']?\ *: ]]; then
            _panel_bad 'server 段嵌套 flow port 形态（非直属端口）'
            continue
          fi
          ;;
      esac
      case $_pf_rest_trim in
        '{'*|'['*) _panel_value_check "$_pf_rest" other ;;
        *) _panel_value_check "$_pf_rest" server ;;
      esac
    else
      _panel_value_check "$_pf_rest" "$_pf_ctx"
    fi
  done
}
# 面板文件字节级 UTF-8 校验（第五十三轮
# L-1）：C1 控制 U+0080–U+009F（含 NEL
# U+0085，YAML 行分隔口径一并拒绝）、
# U+FFFE/U+FFFF 非字符、LS/PS（U+2028/
# U+2029，go-yaml 作行分隔、行式扫描口径
# 不一致，fail-closed 拒绝）、无效 UTF-8
# （\xff、裸续字节、overlong、代理区编码、
# 超 U+10FFFF、截断序列）整文件作废。
# 文件头/中间 BOM（U+FEFF）合法不作废，
# 正常中文/emoji/NBSP/U+FFFD 不误杀。
# od 输出十进制字节流喂 awk 状态机，纯
# 字节口径不依赖 locale/awk 多字节处理
# （mawk/gawk 同结果），NUL 字节同在流内
# 由既有 C0 预检承接。返回 0=坏字节。
_panel_utf8_bad() { # 文件
  local -a scan_status=()
  od -An -v -tu1 -- "$1" 2>/dev/null | LC_ALL=C awk '
    function bad() { found = 1 }
    {
      if (found) next
      for (i = 1; i <= NF; i++) {
        b = $i + 0
        if (need > 0) {
          if (b < lo || b > hi) bad()
          seq = seq " " b
          need--
          lo = 128; hi = 191
          if (need == 0) {
            # C1 控制 U+0080-U+009F / 非字符
            # U+FFFE/U+FFFF / LS/PS
            if (seq ~ /^194 (12[8-9]|1[3-4][0-9]|15[0-9])$/) bad()
            if (seq == "239 191 190" || seq == "239 191 191") bad()
            if (seq == "226 128 168" || seq == "226 128 169") bad()
          }
          continue
        }
        seq = b
        if (b < 128) continue
        else if (b >= 194 && b <= 223) { need = 1; lo = 128; hi = 191 }
        else if (b == 224) { need = 2; lo = 160; hi = 191 }
        else if (b >= 225 && b <= 236) { need = 2; lo = 128; hi = 191 }
        else if (b == 237) { need = 2; lo = 128; hi = 159 }
        else if (b >= 238 && b <= 239) { need = 2; lo = 128; hi = 191 }
        else if (b == 240) { need = 3; lo = 144; hi = 191 }
        else if (b >= 241 && b <= 243) { need = 3; lo = 128; hi = 191 }
        else if (b == 244) { need = 3; lo = 128; hi = 143 }
        else bad()
      }
    }
    END { if (need > 0) found = 1; exit(found ? 0 : 1) }
  ' || scan_status=("${PIPESTATUS[@]}")
  if ((${#scan_status[@]} == 0)); then return 0; fi
  if ((scan_status[0] == 0 && scan_status[1] == 1)); then return 1; fi
  return 0
}
_tsm_setup_panel_config_scan() { # ports|reason
  local mode=$1 files f line ports="" content indent key rest
  local in_server=0 top_indent=-1 child_indent=-1
  local reason="" started=0 lead lower value ctx
  local any_bad=0 block_indent=-1 block_content=-1 item_no=0
  local -a list=() stack_indent=() stack_key=()
  local -A seen_key=()
  if tsm_test_mode && [[ -n ${TSM_SETUP_PANEL_CONF_FILES:-} ]]; then
    files=$TSM_SETUP_PANEL_CONF_FILES
  else
    files=/opt/1panel/conf/app.yaml:/opt/1panel/conf/config.yaml:/opt/1panel/app.yaml
  fi
  IFS=: read -ra list <<<"$files"
  for f in "${list[@]}"; do
    if [[ -L $f ]]; then
      any_bad=1
      [[ -n $reason ]] ||
        reason="面板配置 ${f##*/} 是符号链接，只认生成器形态 server: 直属 port/server_port（或 flow {port: ...}），符号链接配置不采信为 known"
      continue
    fi
    if [[ -e $f && ! -f $f ]]; then
      any_bad=1
      [[ -n $reason ]] ||
        reason="面板配置 ${f##*/} 不是普通文件，只认生成器形态 server: 直属 port/server_port（或 flow {port: ...}），该配置不采信为 known"
      continue
    fi
    [[ -f $f ]] || continue
    if [[ ! -r $f ]]; then
      any_bad=1
      [[ -n $reason ]] ||
        reason="面板配置 ${f##*/} 不可读，只认生成器形态 server: 直属 port/server_port（或 flow {port: ...}），该配置不采信为 known"
      continue
    fi
    # YAML 不可打印控制字符整文件预检（第
    # 五十二轮低危）：VT/FF/\x01 等 C0（tab/
    # LF/CR 除外）与 DEL 无论在平标量/引号/
    # 注释/block scalar 内，面板自身不可
    # 解析，整文件作废不采信端口。字节级
    # tr 删除后 cmp，UTF-8 中文不误报。第
    # 五十三轮 L-1 扩集：C1 控制（U+0080–
    # U+009F，含 NEL）、U+FFFE/U+FFFF、LS/
    # PS、无效 UTF-8 字节同整文件作废
    # （_panel_utf8_bad 字节状态机）；文件
    # 中间 BOM 合法不作废。
    if ! tr -d '\000-\010\013\014\016-\037\177' \
        <"$f" 2>/dev/null | cmp -s - "$f" 2>/dev/null ||
       _panel_utf8_bad "$f"; then
      any_bad=1
      [[ -n $reason ]] ||
        reason="面板配置 ${f##*/} 含 YAML 不可打印控制字符或无效 UTF-8 字节，只认生成器形态 server: 直属 port/server_port（或 flow {port: ...}），该配置不采信为 known"
      continue
    fi
    _PANEL_BAD="" _PANEL_ANCHORS=" " _PANEL_FILE_PORTS=""
    _PANEL_SEEN_PORT=0 _PANEL_SEEN_SERVER_PORT=0
    in_server=0 top_indent=-1 child_indent=-1 started=0
    block_indent=-1 block_content=-1 item_no=0
    stack_indent=() stack_key=() seen_key=()
    while IFS= read -r line || [[ -n $line ]]; do
      line=${line#$'\xef\xbb\xbf'}
      line=${line%$'\r'}
      lead=${line%%[! ]*}
      content=${line#"$lead"}
      indent=${#lead}
      # lead 只含空格（第五十一轮 M-1′）：tab
      # 缩进/键侧 tab 在 content 里，键正则收窄
      # 后无法归类整文件作废；block scalar 内容
      # 行（空格缩进后 tab）下方跳过不误杀。
      # block scalar 内容行不分类（他段合法形
      # 态），内容缩进精确判定（第五十七轮
      # M-1′）：显式数字定内容缩进，自动由首
      # 内容行定，介于父与内容缩进之间的行与
      # dedent 注释行结束 block 正常分类，不
      # 跳过藏匿 port 字样行；空行不结束。
      case $content in
        '') continue ;;
        '#'*)
          if ((block_indent >= 0)); then
            if ((indent <= block_indent)) ||
               { ((block_content >= 0)) &&
                 ((indent < block_content)); }; then
              block_indent=-1 block_content=-1
            elif ((block_content < 0)); then
              # 内容内 # 行是首内容行，定内容缩进
              block_content=$indent
            fi
          fi
          continue ;;
      esac
      if ((block_indent >= 0)); then
        if ((block_content >= 0 && indent >= block_content)); then
          continue
        fi
        if ((block_content < 0 && indent > block_indent)); then
          block_content=$indent
          continue
        fi
        block_indent=-1 block_content=-1
      fi
      if [[ $content == '---' ]]; then
        ((started)) && _panel_bad '多文档形态'
        continue
      fi
      if [[ $content == '--- '* || $content == '...' ||
            $content == '... '* || $content == '%'* ]]; then
        _panel_bad '文档标记/指令同行形态'
        started=1
        continue
      fi
      if ((started == 0)); then
        started=1
        top_indent=$indent
        if [[ $content == '- '* || $content == '-' ||
              $content == '{'* || $content == '['* ]]; then
          _panel_bad '顶层非块映射（序列/flow/标量根）'
          continue
        fi
      fi
      if ((indent < top_indent)); then
        _panel_bad '缩进低于顶层基准'
        continue
      fi
      # 序列项行
      if [[ $content == '- '* || $content == '-' ]]; then
        local item_rest=${content#-}
        item_rest=$(_panel_trim "$item_rest")
        if ((indent == top_indent)); then
          _panel_bad '顶层序列与映射混排（YAML 非法）'
          continue
        fi
        if ((in_server)) && { ((child_indent < 0)) ||
             ((indent <= child_indent)); }; then
          # server 段序列后端口（第四十八轮 M-D′）：
          # 序列在映射子键之前/同层即 server 非
          # 映射，后续 port 不得采信，整文件作废。
          _panel_bad 'server 段序列行无法归类'
          continue
        fi
        item_no=$((item_no + 1))
        # 弹栈到序列所属父键
        while ((${#stack_indent[@]} > 0)) &&
              ((stack_indent[-1] > indent)); do
          unset 'stack_indent[-1]' 'stack_key[-1]'
        done
        if [[ -z $item_rest ]]; then
          continue
        fi
        if [[ $item_rest =~ ^[\"\']?([A-Za-z0-9_-]+)[\"\']?\ *:(.*)$ ]]; then
          key=${BASH_REMATCH[1]} rest=${BASH_REMATCH[2]}
          _panel_key_quote_ok "$item_rest" ||
            _panel_bad '序列项引号键不成对形态'
          if ! _panel_colon_rest_ok "$rest" block 0; then
            _panel_bad '序列项键冒号后须空白/EOL（冒号粘连非映射）'
            continue
          fi
          lower=${key,,}
          local item_parent="${stack_key[*]}${stack_key[*]:+ }-item$item_no"
          if [[ -n ${seen_key[$item_parent|$lower]:-} ]]; then
            _panel_bad '序列项映射重复键'
          fi
          seen_key[$item_parent|$lower]=1
          value=$(_panel_trim "$rest")
          case $value in
            '#'*) value="" ;;
            *) value=${value%%' #'*} ;;
          esac
          _panel_value_check "$value" other
          # 序列项作用域（第四十八轮 M-D′）：首键与
          # 后续同缩进字段同属一项映射，首键重复
          # 须检出；不同项同名键不误报。伪栈项缩进
          # 取键列-1，后续字段行不弹掉它。
          local item_key_col=$((indent + 2))
          stack_indent+=("$((item_key_col - 1))")
          stack_key+=("-item$item_no")
          if _panel_block_scalar_form "$value"; then
            block_indent=$item_key_col
            block_content=$(_panel_block_scalar_digit "$value")
            if ((block_content > 0)); then
              block_content=$((block_indent + block_content))
            else
              block_content=-1
            fi
          elif [[ -z $value ||
                  $value =~ ^(\&[A-Za-z0-9_-]+|![^[:space:]]*)$ ]]; then
            stack_indent+=("$item_key_col")
            stack_key+=("$key")
          fi
          continue
        fi
        _panel_value_check "$item_rest" other
        if _panel_block_scalar_form "$item_rest"; then
          block_indent=$indent
          block_content=$(_panel_block_scalar_digit "$item_rest")
          if ((block_content > 0)); then
            block_content=$((block_indent + block_content))
          else
            block_content=-1
          fi
        fi
        continue
      fi
      # 映射键行：无法归类整文件作废
      if [[ $content =~ ^\<\<\ *: ]]; then
        _panel_bad '合并键形态'
        continue
      fi
      if [[ ! $content =~ ^[\"\']?([A-Za-z0-9_-]+)[\"\']?\ *:(.*)$ ]]; then
        if ((in_server && indent >= child_indent && child_indent >= 0)); then
          _panel_bad 'server 段无法归类行（锚点/标签/转义/显式/裸标量）'
        else
          _panel_bad '无法归类行（锚点/标签/转义/显式/裸标量）'
        fi
        continue
      fi
      key=${BASH_REMATCH[1]} rest=${BASH_REMATCH[2]}
      _panel_key_quote_ok "$content" ||
        _panel_bad '引号键不成对形态'
      if ! _panel_colon_rest_ok "$rest" block 0; then
        _panel_bad '键行冒号后须空白/EOL（冒号粘连非映射，面板自身不可解析）'
        continue
      fi
      lower=${key,,}
      value=$(_panel_trim "$rest")
      # 引号外行尾注释剥离（引号值由值分类校验）
      if [[ $value != '"'* && $value != \'* ]]; then
        case $value in
          '#'*) value="" ;;
          *) value=${value%%' #'*} ;;
        esac
        value=$(_panel_trim "$value")
      elif [[ $value =~ ^(\"[^\"]*\"|\'[^\']*\')\ *(#.*)?$ ]]; then
        value=${BASH_REMATCH[1]}
      fi
      # 父路径与重复键（任意层级）
      while ((${#stack_indent[@]} > 0)) &&
            ((stack_indent[-1] >= indent)); do
        unset 'stack_indent[-1]' 'stack_key[-1]'
      done
      local parent_path="${stack_key[*]}"
      if ((indent > top_indent && ${#stack_indent[@]} == 0)); then
        _panel_bad '缩进续行无法归类（无父键）'
      fi
      if [[ -n ${seen_key[$parent_path|$lower]:-} ]]; then
        _panel_bad '重复键（任意层级，YAML 口径不一）'
      fi
      seen_key[$parent_path|$lower]=1
      # 顶层 server 段进出
      if ((indent == top_indent)); then
        in_server=0 child_indent=-1
        if [[ $lower == server && $key != server ]]; then
          _panel_bad '顶层大小写 server 键形态'
          continue
        fi
        if [[ $key == server ]]; then
          if [[ -z $value ]]; then
            in_server=1
            stack_indent+=("$indent"); stack_key+=("$key")
            continue
          fi
          if [[ $value == '{'* ]]; then
            _panel_value_check "$value" serverflow
            continue
          fi
          _panel_bad 'server 段非生成器形态（锚点/标签/标量/flow 跨行）'
          continue
        fi
        _panel_value_check "$value" other
        if _panel_block_scalar_form "$value"; then
          block_indent=$indent
          block_content=$(_panel_block_scalar_digit "$value")
          if ((block_content > 0)); then
            block_content=$((block_indent + block_content))
          else
            block_content=-1
          fi
        elif [[ -z $value ||
                $value =~ ^(\&[A-Za-z0-9_-]+|![^[:space:]]*)$ ]]; then
          stack_indent+=("$indent"); stack_key+=("$key")
        fi
        continue
      fi
      # 缩进子行
      ctx=other
      if ((in_server)); then
        if ((child_indent < 0)); then child_indent=$indent; fi
        if ((indent < child_indent)); then
          _panel_bad 'server 段缩进不一致'
          continue
        fi
        # 块式嵌套映射 port（tls: 下 port:）非
        # 直属不提取、也不作废：直属 port 仍可信
        # （第四十五轮 fixture 口径）；作废只针对
        # 子键 flow 值嵌套 port 与 flow server
        # 嵌套 port 三形一致（见 _panel_value_check）。
        if ((indent == child_indent)); then
          ctx=server
          case $lower in
            port|server_port)
              if [[ $key != "$lower" ]]; then
                _panel_bad 'server 段大小写 port 键形态'
                continue
              fi
              if [[ $value =~ ^(\"[0-9]{1,5}\"|\'[0-9]{1,5}\'|[0-9]{1,5})$ ]]; then
                local _port=${BASH_REMATCH[1]}
                _port=${_port#\"} _port=${_port%\"}
                _port=${_port#\'} _port=${_port%\'}
                if [[ $key == port ]]; then
                  ((_PANEL_SEEN_PORT)) && _panel_bad '重复 port 键'
                  _PANEL_SEEN_PORT=1
                else
                  ((_PANEL_SEEN_SERVER_PORT)) &&
                    _panel_bad '重复 server_port 键'
                  _PANEL_SEEN_SERVER_PORT=1
                fi
                if _tsm_uint_in_range "$_port" 1 65535; then
                  _PANEL_FILE_PORTS+=" $_port"
                else
                  _panel_bad 'port 值超范围'
                fi
              else
                _panel_bad 'port 值非生成器形态（锚点/标签/别名/block scalar）'
              fi
              continue ;;
          esac
        fi
      fi
      _panel_value_check "$value" "$ctx"
      if _panel_block_scalar_form "$value"; then
        block_indent=$indent
        block_content=$(_panel_block_scalar_digit "$value")
        if ((block_content > 0)); then
          block_content=$((block_indent + block_content))
        else
          block_content=-1
        fi
      elif [[ -z $value ||
              $value =~ ^(\&[A-Za-z0-9_-]+|![^[:space:]]*)$ ]]; then
        stack_indent+=("$indent"); stack_key+=("$key")
      fi
    done <"$f"
    if [[ -n $_PANEL_BAD ]]; then
      any_bad=1
      [[ -n $reason ]] ||
        reason="面板配置 ${f##*/} $_PANEL_BAD，只认生成器形态 server: 直属 port/server_port（或 flow {port: ...}），该文件端口不采信为 known"
    else
      ports+=" $_PANEL_FILE_PORTS"
    fi
  done
  if [[ $mode == reason ]]; then
    printf '%s' "$reason"
  elif ((any_bad)); then
    # 多文件任一不可信整集作废，不关 fail-closed
    printf ''
  else
    tsm_tailnet_ports_normalize "$ports"
  fi
}

tsm_setup_panel_config_ports() {
  _tsm_setup_panel_config_scan ports
}

# 面板配置不采信原因（第四十六轮 M-D）：合法但
# 非生成器形态/非法 YAML 时明说只认生成器形态，
# 调用方在未核实警告中带出，不静默当无配置。
tsm_setup_panel_config_unrecognized() {
  _tsm_setup_panel_config_scan reason
}

# 1Panel 已知（可信）端口集：实际监听 + server 段
# 配置端口并集。为空且有安装证据=端口未核实，
# 调用方常见端口 fail-closed / 明说，不拿杂端口
# 冒充已知。
tsm_setup_panel_known_ports() {
  local rows proto addr port class ports=""
  rows=$(tsm_setup_panel_rows 2>/dev/null) || rows=""
  while IFS=$'\t' read -r proto addr port class; do
    [[ -n $port ]] && ports+=" $port"
  done <<<"$rows"
  ports+=" $(tsm_setup_panel_config_ports)"
  tsm_tailnet_ports_normalize "$ports"
}

# 管理面域名 token 判定（第四十四轮 M1）：单一
# 口径在 tunnel.sh _tsm_tunnel_host_mgmt_token
# （白名单审计 M2，report 与危险门共用），此处
# 转调；tunnel.sh 未加载时 fail-closed 按管理面
# 计，不静默放行（生产入口 tunnel 先于 setup）。
tsm_setup_host_mgmt_token() { # 域名
  if declare -F _tsm_tunnel_host_mgmt_token >/dev/null; then
    _tsm_tunnel_host_mgmt_token "$1"
    return $?
  fi
  return 0
}

TSM_SETUP_PANEL_SKIPPED=0
tsm_setup_panel() {
  tsm_require_root || return 1
  TSM_SETUP_PANEL_SKIPPED=0
  local ip rows proto addr port class bad=0 found=0
  ip=$(tsm_setup_tailnet_ip) || return 1
  rows=$(tsm_setup_panel_rows) || rows=""
  if [[ -z $rows ]]; then
    # 多信号识别（第四十四轮 L5）：进程监听之外
    # 再查 1pctl/已知安装路径/unit 文件；有证据
    # 无监听=面板停机或漏检，明说未核实不静默
    # 跳过；全无证据才跳过。
    local evidence
    if evidence=$(tsm_setup_panel_evidence); then
      local _panel_reason
      _panel_reason=$(tsm_setup_panel_config_unrecognized)
      printf '[警告] 检测到 1Panel 安装证据（%s）但未采到面板监听（可能未运行或采集不全），绑定未核实，不假装已配置、也不静默跳过。%s请启动面板后重跑本步，或人工确认面板绑定只在 tailnet。\n' \
        "$evidence" "${_panel_reason:+$_panel_reason。}" >&2
      return 1
    fi
    printf '未检测到 1Panel（无面板监听进程、无 1pctl、无已知安装路径），跳过此步，不假装已配置。\n'
    TSM_SETUP_PANEL_SKIPPED=1
    return 0
  fi
  while IFS=$'\t' read -r proto addr port class; do
    [[ -n $proto ]] || continue
    found=1
    printf '1Panel 监听：%s %s:%s（%s）\n' "$proto" \
      "$(tsm_strip_ctrl "$addr")" "$(tsm_strip_ctrl "$port")" "$class"
    case $class in loopback|tailnet) ;; *) bad=1 ;; esac
  done <<<"$rows"
  if ((bad == 0)); then
    printf '1Panel 已只绑 loopback/tailnet，公网不可达（锁网后以 tvm audit + 外部扫描复核）。\n'
    return 0
  fi
  printf '[警告] 1Panel 当前监听超出管理网，公网可达。本项目不代改 1Panel 内部配置（格式随版本变化），请在面板内操作：\n'
  printf '  1) 经当前地址登录 1Panel -> 面板设置/安全设置\n'
  printf '  2) 监听/绑定地址改为 tailnet 地址 %s（或授权 IP 白名单只填 tailnet 网段 100.64.0.0/10）\n' "$ip"
  printf '  3) 保存并重启面板后，经 http://%s:<面板端口> 验证可达\n' "$ip"
  tsm_setup_confirm '已在 1Panel 内完成绑定/白名单并重启面板？' || {
    printf '已取消，1Panel 仍公网可达，未配置完成。\n' >&2; return 1; }
  rows=$(tsm_setup_panel_rows) || rows=""
  bad=0 found=0
  while IFS=$'\t' read -r proto addr port class; do
    [[ -n $proto ]] || continue
    found=1
    case $class in loopback|tailnet) ;; *) bad=1 ;; esac
  done <<<"$rows"
  if ((found == 0 || bad == 1)); then
    printf '[错误] 回读仍未确认 1Panel 只绑管理网（found=%s，超出管理网=%s），不报配置成功。\n' \
      "$found" "$bad" >&2
    return 1
  fi
  printf '1Panel 已只绑管理网（回读确认）。公网不可达以锁网后 tvm audit + 外部扫描最终复核。\n'
}

# --- cloudflared / 公开应用 ---

tsm_cf_version() {
  tsm_have_cmd cloudflared || return 1
  local out
  out=$(tsm_timeout 10 tsm_cmd cloudflared --version 2>/dev/null) ||
    return 1
  out=${out%%$'\n'*}
  out=$(tsm_strip_ctrl "$out")
  [[ -n $out ]] || return 1
  printf '%s' "$out"
}

tsm_cf_verify_installed() {
  local version
  version=$(tsm_cf_version) || {
    printf '[错误] 安装后校验失败：cloudflared 命令不可用或版本读不到，不报安装成功。\n' >&2
    return 1; }
  printf 'cloudflared 版本：%s\n' "$version"
  printf 'cloudflared 服务状态：%s（隧道创建/配置后启停见 tunnel service）\n' \
    "$(tsm_setup_unit_state_text cloudflared.service)"
}

# cloudflared 官方二进制安装（第四十四轮 L1）：
# 按架构选包（x86_64->amd64、aarch64->arm64、
# armv7l->arm、i386/i686->386，未知架构拒绝），
# 校验 GitHub 官方发布 API 给出的 asset sha256
# digest。取舍：取不到校验和（API 不可达/无
# digest/sha256sum 缺失）拒绝二进制路径、指引
# 仓库包，不做强确认放行——无校验的 root 二进制
# 与仓库包签名路径差距过大，强确认只是把判断
# 推给看不懂哈希的新手。下载先落同目录临时文件
# 校验通过才 mv，拒符号链接目标/父目录。
tsm_cf_install_binary() {
  local target arch machine asset url digest tmp actual dir
  target=$(tsm_setup_path TSM_SETUP_CF_BIN \
    /usr/local/bin/cloudflared)
  machine=$(uname -m 2>/dev/null) || machine=""
  case $machine in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    armv7l|armv6l) arch=arm ;;
    i386|i686) arch=386 ;;
    *)
      printf '[错误] 未知架构 %s，拒绝猜 cloudflared 二进制包；请走仓库包或手动安装。\n' \
        "$(tsm_strip_ctrl "$machine")" >&2
      return 1 ;;
  esac
  asset=cloudflared-linux-$arch
  url=https://github.com/cloudflare/cloudflared/releases/latest/download/$asset
  printf '[警告] 二进制路径：从 github.com/cloudflare/cloudflared 官方发布下载 %s 到 %s 并以 root 运行，无包管理器签名校验（以发布 digest sha256 校验完整性）；优先选仓库包。\n' \
    "$asset" "$target"
  tsm_setup_confirm '确认下载官方二进制并安装？' || {
    printf '已取消，未下载。\n' >&2; return 1; }
  tsm_have sha256sum || {
    printf '[错误] sha256sum 不可用，无法校验二进制，拒绝二进制路径；请走仓库包。\n' >&2
    return 1; }
  digest=$(tsm_timeout 60 tsm_setup_curl \
    https://api.github.com/repos/cloudflare/cloudflared/releases/latest \
    2>/dev/null | tsm_python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    raise SystemExit(1)
for a in d.get("assets", []):
    if a.get("name") == sys.argv[1]:
        dg = a.get("digest") or ""
        if dg.startswith("sha256:") and len(dg) == 71:
            print(dg[7:])
            raise SystemExit(0)
raise SystemExit(1)
' "$asset") || digest=""
  if [[ ! $digest =~ ^[0-9a-f]{64}$ ]]; then
    printf '[错误] 取不到 %s 的官方 sha256 校验和（发布 API 不可达或无 digest），拒绝无校验二进制路径；请改走仓库包（选项 1）。\n' \
      "$asset" >&2
    return 1
  fi
  dir=$(dirname "$target")
  if [[ -L $target || -L $dir ]]; then
    printf '[错误] %s 或其父目录是符号链接，拒绝下载落盘。\n' \
      "$target" >&2
    return 1
  fi
  mkdir -p "$dir" || return 1
  tmp=$(mktemp "$dir/.tvm-cf.XXXXXX") || return 1
  if ! tsm_timeout 120 tsm_setup_curl "$url" -o "$tmp"; then
    rm -f "$tmp"
    printf '[错误] 下载 cloudflared 二进制失败，安装中止。\n' >&2
    return 1
  fi
  actual=$(sha256sum "$tmp" | awk '{print $1}')
  if [[ $actual != "$digest" ]]; then
    rm -f "$tmp"
    printf '[错误] cloudflared 二进制 sha256 校验不符（期望 %s，实际 %s），拒绝安装、未落盘。\n' \
      "$digest" "$actual" >&2
    return 1
  fi
  printf 'cloudflared 二进制 sha256 校验通过：%s\n' "$actual"
  chmod 755 "$tmp" || { rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$target" || return 1
  # 二进制自检同 L4′ 口径：生产 HOME=/root。
  if tsm_test_mode; then
    "$target" --version >/dev/null 2>&1
  else
    HOME=/root "$target" --version >/dev/null 2>&1
  fi || {
    printf '[错误] 下载的 cloudflared 无法运行，不报安装成功。\n' >&2
    return 1; }
  tsm_cf_verify_installed
}

tsm_cf_install() {
  tsm_require_root || return 1
  local version mgr distro codename keyring_dir sources_dir
  if version=$(tsm_cf_version); then
    printf 'cloudflared 已安装：%s\n' "$version"
    mgr=$(tsm_setup_pkg_mgr)
    case $mgr in
      apt) printf '升级路径（不静默升级，手动执行）：apt-get update && apt-get install -y --only-upgrade cloudflared\n' ;;
      dnf) printf '升级路径（不静默升级，手动执行）：dnf upgrade -y cloudflared\n' ;;
      *) printf '升级路径：按 Cloudflare 官方文档升级，本项目不静默升级。\n' ;;
    esac
    return 0
  fi
  printf 'cloudflared 未安装。选择安装路径：\n'
  printf '  1) Cloudflare 官方仓库包（推荐，直接回车选这个）\n'
  printf '  2) 官方二进制下载（无包签名，风险见确认前披露）\n'
  printf '  0) 取消\n'
  tsm_setup_ask_install_choice || return 1
  case $TSM_SETUP_ANSWER in
    0) printf '已取消，未安装。\n' >&2; return 1 ;;
    2) tsm_cf_install_binary ;;
    1|'')
      mgr=$(tsm_setup_pkg_mgr)
      if [[ $mgr == apt ]]; then
        distro=$(tsm_setup_os_field ID) || distro=""
        codename=$(tsm_setup_os_field VERSION_CODENAME) || codename=""
        case $distro in ubuntu|debian) ;; *)
          printf '[错误] 发行版 %s 无已知 Cloudflare apt 仓库路径，请手动安装。\n' \
            "${distro:-未知}" >&2; return 1 ;;
        esac
        [[ $codename =~ ^[a-z0-9.-]+$ ]] || {
          printf '[错误] 无法确定发行版代号，拒绝拼仓库行。\n' >&2
          return 1; }
        keyring_dir=$(tsm_setup_path TSM_SETUP_KEYRING_DIR \
          /usr/share/keyrings)
        sources_dir=$(tsm_setup_path TSM_SETUP_SOURCES_DIR \
          /etc/apt/sources.list.d)
        printf '将执行（Cloudflare 官方 apt 仓库）：\n'
        printf '  curl -q --proto =https --proto-redir =https -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o %s/cloudflare-main.gpg\n' \
          "$keyring_dir"
        printf '  写入 %s/cloudflared.list：deb [signed-by=%s/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared %s main\n' \
          "$sources_dir" "$keyring_dir" "$codename"
        printf '  apt-get update\n  apt-get install -y cloudflared\n'
        tsm_setup_confirm '确认按上命令添加官方仓库并安装 cloudflared？' || {
          printf '已取消，未执行。\n' >&2; return 1; }
        tsm_setup_download \
          https://pkg.cloudflare.com/cloudflare-main.gpg \
          "$keyring_dir/cloudflare-main.gpg" || {
          printf '[错误] 下载 Cloudflare keyring 失败，安装中止。\n' >&2
          return 1; }
        tsm_setup_write_file "$sources_dir/cloudflared.list" \
          "deb [signed-by=$keyring_dir/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared $codename main" ||
          return 1
        tsm_timeout 300 tsm_cmd apt-get update || {
          printf '[错误] apt-get update 失败，安装中止。\n' >&2; return 1; }
        tsm_timeout 300 tsm_cmd apt-get install -y cloudflared || {
          printf '[错误] apt-get install -y cloudflared 失败，未安装成功。\n' >&2
          return 1; }
      elif [[ $mgr == dnf ]]; then
        local repos_dir
        repos_dir=$(tsm_setup_path TSM_SETUP_YUM_REPOS_DIR \
          /etc/yum.repos.d)
        printf '将执行（Cloudflare 官方 dnf 仓库）：\n'
        printf '  curl -q --proto =https --proto-redir =https -fsSL https://pkg.cloudflare.com/cloudflared.repo -o %s/cloudflared.repo\n' \
          "$repos_dir"
        printf '  dnf install -y cloudflared\n'
        tsm_setup_confirm '确认按上命令添加官方仓库并安装 cloudflared？' || {
          printf '已取消，未执行。\n' >&2; return 1; }
        tsm_setup_download \
          https://pkg.cloudflare.com/cloudflared.repo \
          "$repos_dir/cloudflared.repo" || {
          printf '[错误] 下载 Cloudflare dnf 仓库失败，安装中止。\n' >&2
          return 1; }
        tsm_timeout 300 tsm_cmd dnf install -y cloudflared || {
          printf '[错误] dnf install -y cloudflared 失败，未安装成功。\n' >&2
          return 1; }
      else
        printf '[错误] 未检测到 apt-get/dnf，无法走仓库包路径；可选官方二进制或手动安装。\n' >&2
        return 1
      fi
      tsm_cf_verify_installed || return 1
      printf '安装完成。下一步：tvm tunnel login（浏览器授权，本项目不持有 Cloudflare 凭据）。\n' ;;
    *) printf '[错误] 无效选择：%s\n' \
        "$(tsm_strip_ctrl "$TSM_SETUP_ANSWER")" >&2; return 64 ;;
  esac
}

# cert 路径（第四十四轮 L4）：生产模式固定
# /root/.cloudflared，不读 HOME——root 操作的
# HOME 可被环境改向，证书判定/落盘不得跟随；
# 测试模式保留 TSM_SETUP_CF_CERT 覆盖。
tsm_cf_cert_path() {
  tsm_setup_path TSM_SETUP_CF_CERT /root/.cloudflared/cert.pem
}

tsm_cf_login() {
  tsm_require_root || return 1
  tsm_have_cmd cloudflared || {
    printf '[错误] cloudflared 未安装，先运行 tvm tunnel install。\n' >&2
    return 1; }
  local cert
  cert=$(tsm_cf_cert_path)
  if [[ -s $cert ]]; then
    printf '已存在隧道登录证书 %s（内容不读取），视为已授权；换账号请先移走该文件再重跑。\n' \
      "$cert"
    return 0
  fi
  printf '将发起 cloudflared tunnel login：浏览器打开 Cloudflare 授权页选域名，本项目不持有账号凭据，证书由 cloudflared 落盘。\n'
  tsm_setup_confirm '确认发起 tunnel 登录授权？' || {
    printf '已取消，未发起。\n' >&2; return 1; }
  mkdir -p "$(dirname "$cert")" || return 1
  tsm_timeout 300 tsm_cmd cloudflared tunnel login || {
    printf '[错误] cloudflared tunnel login 失败，未授权。\n' >&2
    return 1; }
  if [[ ! -s $cert ]]; then
    printf '[错误] 登录后未见证书 %s，不报授权成功。\n' "$cert" >&2
    return 1
  fi
  printf 'Tunnel 登录授权完成（证书已落盘，内容未读取）。\n'
}

# 顶层标量键回读（第四十六轮低危，第四十七
# 轮低危整类）：只认可归类根形态（与 ingress
# 分类同一形态集，flow 根/统一缩进/锚点标签
# 键等无法归类一律不采信，create 侧据此拒绝
# 覆盖既有配置）；顶层列 0 键认引号键/冒号
# 前空格，重复键与大小写变体重复一律拒绝
# （各解析器取首/取末/大小写口径不一，不拿
# 首个冒充生效值）。值认单引号（'' 转义）/
# 双引号（\" \\ \/ \n \t \r \uXXXX 转义，
# 其他转义拒绝）/平标量+行尾注释；锚点/
# 标签/别名/block scalar/flow 值与平标量
# 续行不冒充路径/ID。只读键值路径/ID，
# 不读凭据内容。$1=键名
_tsm_cf_config_value() { # 键名
  local want=$1 conf=$TSM_CLOUDFLARED_CONF
  local line content key rest value="" found=0
  local pending_plain=0 i c esc hex
  [[ -f $conf ]] || return 1
  if _tsm_cf_ingress_top_key_problem "$conf" >/dev/null; then
    return 1
  fi
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line#$'\xef\xbb\xbf'}
    line=${line%$'\r'}
    content=${line#"${line%%[![:space:]]*}"}
    case $content in ''|'#'*) continue ;; esac
    if [[ $line == [[:space:]]* ]]; then
      # 平标量续行折叠进值，回读口径不可靠拒绝
      ((pending_plain)) && return 1
      continue
    fi
    pending_plain=0
    [[ $content =~ ^[\"\']?([A-Za-z0-9_-]+)[\"\']?[[:space:]]*:(.*)$ ]] ||
      continue
    key=${BASH_REMATCH[1]} rest=${BASH_REMATCH[2]}
    if [[ ${key,,} == "${want,,}" && $key != "$want" ]]; then
      return 1
    fi
    [[ $key == "$want" ]] || continue
    ((found)) && return 1
    found=1
    rest=${rest#"${rest%%[![:space:]]*}"}
    case $rest in
      '&'*|'!'*|'*'*|'>'*|'|'*|'{'*|'['*) return 1 ;;
    esac
    if [[ $rest == '"'* ]]; then
      # 双引号值逐字解析转义，闭合后只许注释
      value="" i=1
      local closed_d=0
      while ((i < ${#rest})); do
        c=${rest:i:1}
        if [[ $c == '\' ]]; then
          esc=${rest:i+1:1}
          case $esc in
            '"') value+='"' ;;
            '\') value+='\' ;;
            '/') value+='/' ;;
            n) value+=$'\n' ;;
            t) value+=$'\t' ;;
            r) value+=$'\r' ;;
            u)
              hex=${rest:i+2:4}
              [[ $hex =~ ^[0-9a-fA-F]{4}$ ]] || return 1
              # shellcheck disable=SC2059 # hex 已校验为 4 位
              value+=$(printf "\\u$hex")
              i=$((i + 4)) ;;
            *) return 1 ;;
          esac
          i=$((i + 2))
          continue
        fi
        if [[ $c == '"' ]]; then
          rest=${rest:i+1}
          rest=${rest#"${rest%%[![:space:]]*}"}
          [[ -z $rest || $rest == '#'* ]] || return 1
          closed_d=1
          break
        fi
        value+=$c
        i=$((i + 1))
      done
      ((closed_d)) || return 1
    elif [[ $rest == \'* ]]; then
      # 单引号值：'' 为转义单引号
      value="" i=1
      local closed=0
      while ((i < ${#rest})); do
        c=${rest:i:1}
        if [[ $c == "'" ]]; then
          if [[ ${rest:i+1:1} == "'" ]]; then
            value+="'"
            i=$((i + 2))
            continue
          fi
          rest=${rest:i+1}
          rest=${rest#"${rest%%[![:space:]]*}"}
          [[ -z $rest || $rest == '#'* ]] || return 1
          closed=1
          break
        fi
        value+=$c
        i=$((i + 1))
      done
      ((closed)) || return 1
    else
      value=${rest%%[[:space:]]#*}
      value=${value%"${value##*[![:space:]]}"}
      pending_plain=1
    fi
  done <"$conf"
  ((found)) && [[ -n $value ]] || return 1
  printf '%s' "$value"
}
# 从现有配置读 tunnel: 值。
tsm_cf_config_tunnel() {
  _tsm_cf_config_value tunnel
}

# credentials-file 路径（第四十五轮低危回读，
# 第四十六轮解析形态）：相对路径按配置目录
# 解析；只查存在不读内容。
tsm_cf_credentials_file() {
  local conf=$TSM_CLOUDFLARED_CONF cred
  cred=$(_tsm_cf_config_value credentials-file) || return 1
  case $cred in
    /*) printf '%s' "$cred" ;;
    *) printf '%s/%s' "$(dirname "$conf")" "$cred" ;;
  esac
}

# 无公开路由判定（第四十六轮 M-C）：无具名路由
# 且 orphan 只剩恰为 http_status:404 的终结规则；
# http_status:200/503 等非 404 终结对全部主机名
# 返回该状态，计公开路由（not-needed 回读同
# 口径），不得当可丢弃 catch-all。配置不可解析
# 时不算无路由（fail-closed）。顶层模式键
# （url/token/warp/bastion/socks 等，含顶层
# originRequest bastionMode/proxyType，第五
# 十一轮附带）与 ingress 并存时 ingress 不是
# 完整路由来源，同不算无公开路由。
tsm_cf_no_public_routes() {
  local conf=$TSM_CLOUDFLARED_CONF routes orphans svc path
  local top_keys
  [[ -f $conf ]] || return 0
  tsm_cf_ingress_unparsable_gate "$conf" >/dev/null 2>&1 || return 1
  top_keys=$(_tsm_tunnel_top_keys_present "$conf" 2>/dev/null) ||
    top_keys=""
  [[ -z $top_keys ]] || return 1
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null) || routes=""
  [[ -z $routes ]] || return 1
  orphans=$(tsm_tunnel_ingress_orphans "$conf" 2>/dev/null) || orphans=""
  while IFS=$'\t' read -r svc path; do
    [[ -n $svc ]] || continue
    [[ $svc == http_status:404 ]] || return 1
  done <<<"$orphans"
  return 0
}

tsm_cf_create() { # 隧道名
  tsm_require_root || return 1
  local name=${1:-} out uuid conf cred_dir existing
  [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ ]] || {
    printf '[错误] 隧道名非法：%s\n' "$(tsm_strip_ctrl "$name")" >&2
    return 64; }
  tsm_have_cmd cloudflared || {
    printf '[错误] cloudflared 未安装，先运行 tvm tunnel install。\n' >&2
    return 1; }
  conf=$TSM_CLOUDFLARED_CONF
  # FIFO/悬空链接/目录预检（第四十八轮低危）：
  # 形态异常须在 tunnel create 副作用之前拒绝，
  # 不得先创建隧道再在备份/写配置时失败。
  if [[ -L $conf ]] || { [[ -e $conf ]] && [[ ! -f $conf ]]; }; then
    printf '[错误] 现有配置 %s 是符号链接或不是普通文件（FIFO/目录等），拒绝创建覆盖。请人工核查并移走该路径后重跑。\n' \
      "$conf" >&2
    return 1
  fi
  # 父目录预检（第四十九轮低危）：配置父目录
  # 是普通文件/符号链接/不可写，或缺失但祖先
  # 形态异常时，须在 tunnel create 副作用之前
  # 拒绝；父目录缺失且祖先正常则预先建好，
  # 不得先创建隧道再在写配置时失败。
  local conf_parent ancestor comp
  conf_parent=$(dirname "$conf")
  ancestor=$conf_parent
  while [[ ! -e $ancestor && ! -L $ancestor &&
           $ancestor == */* ]]; do
    ancestor=${ancestor%/*}
    [[ -n $ancestor ]] || ancestor=/
  done
  # 逐前缀查父目录及每个祖先（第五十轮低危：
  # 相对路径首组件此前漏查，link/sub 形态会
  # 穿过符号链接落盘，与绝对路径口径不一致；
  # link/../sub 同理逐前缀查到首组件）。
  comp=$conf_parent
  while :; do
    if [[ -L $comp ]] ||
       { [[ -e $comp ]] && [[ ! -d $comp ]]; }; then
      printf '[错误] 现有配置父目录 %s 是符号链接或不是目录，拒绝创建覆盖。请人工核查并移走该路径后重跑。\n' \
        "$comp" >&2
      return 1
    fi
    [[ $comp == */* && $comp != / ]] || break
    comp=${comp%/*}
    [[ -n $comp ]] || comp=/
  done
  if [[ -L $ancestor ]] ||
     { [[ -e $ancestor ]] && [[ ! -d $ancestor ]]; }; then
    printf '[错误] 现有配置父目录 %s 的祖先 %s 是符号链接或不是目录，拒绝创建覆盖。请人工核查后重跑。\n' \
      "$conf_parent" "$ancestor" >&2
    return 1
  fi
  if [[ ! -d $conf_parent ]]; then
    mkdir -p "$conf_parent" || {
      printf '[错误] 配置父目录 %s 无法创建，拒绝创建隧道（未执行 tunnel create）。请人工核查父目录权限后重跑。\n' \
        "$conf_parent" >&2
      return 1; }
  fi
  if [[ -L $conf_parent || ! -d $conf_parent ||
        ! -w $conf_parent || ! -x $conf_parent ]]; then
    printf '[错误] 配置父目录 %s 不是可写目录，拒绝创建隧道（未执行 tunnel create）。请人工核查父目录后重跑。\n' \
      "$conf_parent" >&2
    return 1
  fi
  existing=$(tsm_cf_config_tunnel 2>/dev/null) || existing=""
  if [[ -n $existing ]]; then
    printf '现有配置 %s 已指向隧道 %s，不覆盖。换隧道请先人工备份移走配置。\n' \
      "$conf" "$(tsm_strip_ctrl "$existing")"
    return 0
  fi
  # 既有非空配置回读不到 tunnel（第四十七轮
  # 低危）：flow 根/统一缩进/锚点键等无法归类
  # 形态下现有隧道不可知，创建生成配置会覆盖
  # 它——拒绝并明说人工规范化/移走，不假装
  # 无现有配置。
  if [[ -s $conf ]]; then
    printf '[错误] 现有配置 %s 非空但 tunnel 值无法回读（顶层形态无法归类或无 tunnel 键），拒绝创建覆盖。请人工核查/规范化为列 0 裸键形态，或备份移走后重跑。\n' \
      "$conf" >&2
    return 1
  fi
  printf '将执行：cloudflared tunnel create %s，并生成配置 %s（ingress 初始仅 catch-all 404）。\n' \
    "$name" "$conf"
  tsm_setup_confirm '确认创建隧道并生成配置？' || {
    printf '已取消，未创建。\n' >&2; return 1; }
  out=$(tsm_timeout 120 tsm_cmd cloudflared tunnel create "$name" \
    2>&1) || {
    printf '[错误] cloudflared tunnel create 失败：%s\n' \
      "$(tsm_strip_ctrl "$out")" >&2
    return 1; }
  uuid=$(printf '%s' "$out" |
    grep -aoE '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}' |
    head -1)
  if [[ -z $uuid ]]; then
    printf '[错误] 创建输出未解析到隧道 UUID，不生成配置、不报成功。输出：%s\n' \
      "$(tsm_strip_ctrl "$out")" >&2
    return 1
  fi
  cred_dir=$(tsm_setup_path TSM_SETUP_CF_CRED_DIR \
    /root/.cloudflared)
  tsm_setup_backup_file "$conf" || return 1
  tsm_setup_write_file "$conf" "tunnel: $uuid
credentials-file: $cred_dir/$uuid.json
ingress:
  - service: http_status:404" || {
    printf '[错误] 写入隧道配置 %s 失败。\n' "$conf" >&2
    return 1; }
  printf '隧道已创建：%s（%s），配置已生成 %s。下一步：tvm tunnel ingress-add <域名> <本地端口> 接入公开应用。\n' \
    "$name" "$uuid" "$conf"
}

# 管理面硬拦截（第四十四轮 M1 扩围）：拦截集 =
# 22 + TSM_SSH_PORT + sshd 实际监听端口（socket/
# sshd -T/实际监听三源）+ 1Panel 已知端口（实际
# 监听 + 停机时配置端口）+ TSM_VW_PORTS；域名按
# token 判定（my-panel/manage/console/1-panel 等）。
# 取舍：面板有安装证据但端口读不到时，面板常见
# 端口（10086/9999/8888/9090）fail-closed 硬拦——
# 停机面板重启即可能经隧道公开，误拦普通应用改
# 端口即可；无面板证据不拦常见端口，避免无面板
# 机器的普通应用被误伤。80/443 不入常见集（普通
# 应用高频端口，面板在 80 时靠实际监听/配置端口
# 命中）。Vaultwarden 未配 TSM_VW_PORTS 时 8080/
# 8000 是通用应用端口，不硬拦、改强确认（见
# ingress_add），与 tunnel.sh suspect 注意口径一致。
tsm_cf_ingress_blocked() { # 域名 本地端口
  local host=$1 port=$2 p
  # socket 未核实 fail-closed（第四十五轮 M4′）：
  # 实际 SSH 端口不可知，任何本地端口都可能正是
  # SSH，拒绝接入直至 socket 配置可解析。
  if tsm_setup_sshd_socket_unverified; then
    printf 'sshd 实际监听端口未核实（ssh.socket 解析 rc=2）'
    return 0
  fi
  if [[ $port == 22 || $port == "${TSM_SSH_PORT:-22}" ]]; then
    printf 'SSH 端口 %s' "$port"; return 0
  fi
  for p in $(tsm_setup_sshd_actual_ports); do
    [[ $port == "$p" ]] && {
      printf 'sshd 实际监听端口 %s' "$p"; return 0; }
  done
  if tsm_setup_host_mgmt_token "$host"; then
    printf '管理面域名'; return 0
  fi
  if tsm_tunnel_is_vaultwarden "$host" "http://localhost:$port"; then
    printf 'Vaultwarden'; return 0
  fi
  for p in ${TSM_VW_PORTS:-}; do
    [[ $port == "$p" ]] && { printf 'Vaultwarden 端口 %s' "$p"; return 0; }
  done
  local panel_ports
  panel_ports=$(tsm_setup_panel_known_ports)
  for p in $panel_ports; do
    [[ $port == "$p" ]] && {
      printf '1Panel 面板端口 %s' "$p"; return 0; }
  done
  # 配置任一不可信不关 fail-closed（第四十七
  # 轮 M-D′）：即使已有可信/监听端口，常见
  # 端口仍拦——不可信文件可能正是生效配置。
  local _panel_reason=""
  if tsm_setup_panel_evidence >/dev/null; then
    _panel_reason=$(tsm_setup_panel_config_unrecognized)
  fi
  if [[ -z $panel_ports || -n $_panel_reason ]] &&
     tsm_setup_panel_evidence >/dev/null; then
    case $port in
      10086|9999|8888|9090)
        printf '1Panel 常见端口 %s（面板已安装但端口未核实，fail-closed%s）' \
          "$port" "${_panel_reason:+；$_panel_reason}"; return 0 ;;
    esac
  fi
  return 1
}

# 域名归一（第四十六轮低危）：DNS 大小写不敏感、
# 尾点为根域标记，Blog.Example.COM. 与
# blog.example.com 同一域名。判重/remove 匹配/
# 同域名多条判定一律先归一（小写+去单个尾点），
# add 落盘归一形态。
_tsm_cf_host_normalize() { # 域名
  local host=${1,,}
  printf '%s' "${host%.}"
}

# ingress 路由域名存在判定（归一口径）：$1=配置
# $2=域名；存在返回 0。
_tsm_cf_ingress_host_exists() {
  local conf=$1 want routes host svc
  want=$(_tsm_cf_host_normalize "$2")
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null) || routes=""
  while IFS=$'\t' read -r host svc; do
    [[ -n $host ]] || continue
    [[ $(_tsm_cf_host_normalize "$host") == "$want" ]] && return 0
  done <<<"$routes"
  return 1
}

# ingress 顶层形态分类（白名单改造后为纵深；
# 白名单文法见 tunnel.sh。第四十六轮 M-B，第四
# 十七轮 M-B′ 整类 fail-closed）：自动改写只认
# 生成器根形态——可选单独一行 ---（列 0）后，
# 顶层块映射键全部列 0、键形可归类（裸键或
# 成对引号键）、无重复顶层键（大小写不敏感），
# ingress 恰为列 0 裸键 ingress: 且值为空
# （块序列条目缩进）或同行闭合 flow 序列。
# 其余根形态一律拒绝自动改写，不逐样本放行：
# --- 后统一缩进、flow 根（含跨行、锚点/标签
# 前缀、--- 同行 flow）、锚点/标签/显式/合并/
# 别名/转义键、ingress flow 值跨行、ingress
# 锚点/标签/别名/标量值、大小写键 Ingress、
# 无缩进序列条目、多文档/指令/文档结束标记、
# 顶层序列/标量、他键 flow 值跨行（其内
# ingress: 行不是顶层键）、tab 缩进、引号
# 跨行。改写以 /^ingress:/ 切段，上述形态
# 切段无从下手或会产重复顶层键/坏配置。
# 三门（unparsable/dangerous 改写门/
# unsupported）与 rewrite 本身统一经本判定，
# 同一形态集；dangerous 路由判定本身仍解析
# 条目，非生成器形态下危险路由不漏检。
# 输出问题行，返回 0=有问题，1=形态可改写
# （无 ingress 段亦可，改写追加生成器形态段）。
_tsm_cf_ingress_top_key_problem() { # 配置
  local conf=$1 line content lead indent problem=""
  # 白名单入口统一拒绝（OT 拍板）：白名单外
  # 先报行号+改法；下方既有顶层形态分类保留
  # 作纵深（白名单内形态其口径同为可改写）。
  local wl_problem
  if wl_problem=$(_tsm_tunnel_whitelist_problem "$conf"); then
    printf '%s\n' "$wl_problem"
    return 0
  fi
  local started=0 doc_started=0 seen_keys=" "
  local key rest lower value i c depth=0 in_s=0 in_d=0 esc=0
  [[ -f $conf ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line#$'\xef\xbb\xbf'}
    line=${line%$'\r'}
    lead=${line%%[![:space:]]*}
    content=${line#"$lead"}
    indent=${#lead}
    case $content in ''|'#'*) continue ;; esac
    case $lead in
      *$'\t'*) problem=${problem:-'顶层形态含 tab 缩进（自动改写只认列 0 裸键 ingress: 生成器形态）'} ;;
    esac
    if [[ $content == '---' || $content =~ ^---[[:space:]]+# ]]; then
      if ((started || doc_started)); then
        problem=${problem:-'多文档形态（自动改写只认单文档列 0 裸键 ingress: 生成器形态）'}
      fi
      doc_started=1
      continue
    fi
    if [[ $content == '---'* || $content == '...' ||
          $content == '... '* || $content == '%'* ]]; then
      problem=${problem:-'文档标记/指令同行形态（自动改写只认列 0 裸键 ingress: 生成器形态）'}
      started=1
      continue
    fi
    if ((indent > 0)); then
      if ((started == 0)); then
        problem=${problem:-'顶层统一缩进形态（自动改写只认列 0 裸键 ingress: 生成器形态）'}
        started=1
      fi
      continue
    fi
    # 列 0 行：顶层键或无法归类形态
    if [[ $content == '- '* || $content == '-' ]]; then
      problem=${problem:-'顶层/无缩进序列形态（自动改写只认列 0 裸键 ingress: 生成器形态）'}
      started=1
      continue
    fi
    if [[ ! $content =~ ^[\"\']?([A-Za-z0-9_-]+)[\"\']?[[:space:]]*:(.*)$ ]]; then
      problem=${problem:-'ingress 顶层形态无法归类（flow 根/锚点/标签/显式/合并/别名/转义键，自动改写只认列 0 裸键 ingress: 生成器形态）'}
      started=1
      continue
    fi
    key=${BASH_REMATCH[1]} rest=${BASH_REMATCH[2]}
    # 引号键须成对同型（"ingress': 不是合法键形）
    if [[ $content == \"* && ! $content =~ ^\"[^\"]*\"[[:space:]]*: ]] ||
       [[ $content == \'* && ! $content =~ ^\'[^\']*\'[[:space:]]*: ]]; then
      problem=${problem:-'顶层引号键不成对（自动改写只认列 0 裸键 ingress: 生成器形态）'}
    fi
    lower=${key,,}
    case $seen_keys in
      *" $lower "*)
        problem=${problem:-'顶层键重复出现（含大小写变体，自动改写只认单个列 0 裸键 ingress: 生成器形态）'} ;;
      *) seen_keys+=" $lower " ;;
    esac
    started=1
    # 值侧 flow 括号/引号须同行闭合：跨行 flow
    # 的续行（尤其列 0 ingress: 行）不是顶层键，
    # 切段会截断 flow 产坏配置。
    depth=0 in_s=0 in_d=0 esc=0
    # 引号只在真标量起始位置打开（第四十九轮
    # 低危他段撇号、第五十六轮 M-3 同口径）：
    # don't/a- "b/a{ "b 平标量中段引号/括号
    # 字面，不误判跨行 flow/引号未闭合。
    local scalar_start=1 prefix=0 prefix_angle=0
    local prev_sig="" nxt=""
    for ((i = 0; i < ${#rest}; i++)); do
      c=${rest:i:1}
      nxt=${rest:i+1:1}
      if ((in_d)); then
        if ((esc)); then esc=0
        elif [[ $c == '\' ]]; then esc=1
        elif [[ $c == '"' ]]; then in_d=0; scalar_start=0; fi
        [[ $c == [[:space:]] ]] || prev_sig=$c
        continue
      fi
      if ((in_s)); then
        if [[ $c == "'" ]]; then
          if [[ $nxt == "'" ]]; then i=$((i + 1))
          else in_s=0; scalar_start=0; fi
        fi
        [[ $c == [[:space:]] ]] || prev_sig=$c
        continue
      fi
      if ((prefix && !prefix_angle)) &&
         [[ $c == '{' || $c == '[' || $c == ',' ||
            $c == '}' || $c == ']' ]]; then
        prefix=0; scalar_start=1
      elif ((prefix)); then
        if ((prefix_angle)); then
          [[ $c == '>' ]] && prefix_angle=0
          prev_sig=$c
        elif [[ $c == [[:space:]] ]]; then
          prefix=0; scalar_start=1
        else
          prev_sig=$c
        fi
        continue
      fi
      case $c in
        '"')
          ((scalar_start)) && in_d=1
          scalar_start=0 ;;
        "'")
          ((scalar_start)) && in_s=1
          scalar_start=0 ;;
        '&'|'!')
          if ((scalar_start)); then
            prefix=1
            if [[ $c == '!' && $nxt == '<' ]]; then
              prefix_angle=1
            fi
          fi
          scalar_start=0 ;;
        '['|'{')
          if ((scalar_start || depth > 0)); then
            depth=$((depth + 1)); scalar_start=1
          else
            scalar_start=0
          fi ;;
        ']'|'}')
          if ((depth > 0)); then depth=$((depth - 1)); fi
          scalar_start=0 ;;
        ',')
          if ((depth > 0)); then scalar_start=1
          else scalar_start=0; fi ;;
        ':')
          if [[ -z $nxt || $nxt == [[:space:]] ||
                $prev_sig == '"' || $prev_sig == "'" ||
                $prev_sig == '}' || $prev_sig == ']' ]] ||
             { ((depth > 0)) &&
               [[ $nxt == ',' || $nxt == '}' ||
                  $nxt == ']' ]]; }; then
            scalar_start=1
          else
            scalar_start=0
          fi ;;
        '?'|'-')
          if ((scalar_start)) &&
             { [[ -z $nxt || $nxt == [[:space:]] ]] ||
               { ((depth > 0)) && [[ $c == '?' ]]; }; }; then
            scalar_start=1
          else
            scalar_start=0
          fi ;;
        '#')
          if ((i > 0)) &&
             { [[ ${rest:i-1:1} == [[:space:]] ]] ||
               { ((depth > 0)) &&
                 [[ ${rest:i-1:1} == [{}\[\],?\"\'] ]]; }; }; then
            break
          fi
          scalar_start=0 ;;
        [[:space:]]) ;;
        *) scalar_start=0 ;;
      esac
      [[ $c == [[:space:]] ]] || prev_sig=$c
    done
    if ((depth != 0 || in_s || in_d)); then
      problem=${problem:-'顶层 flow 值跨行/未闭合（自动改写只认列 0 裸键 ingress: 生成器形态）'}
    fi
    if [[ $lower == ingress ]]; then
      if [[ $line != ingress:* || $key != ingress ]]; then
        problem=${problem:-'ingress 顶层键形态非生成器形态（引号键/冒号前空格/缩进/大小写，自动改写只认列 0 裸键 ingress:）'}
        continue
      fi
      value=${rest#"${rest%%[![:space:]]*}"}
      if [[ -z $value || $value == '#'* ]]; then
        continue
      fi
      if [[ $value =~ ^\[.*\][[:space:]]*(#.*)?$ ]]; then
        continue
      fi
      problem=${problem:-'ingress 值形态非生成器形态（锚点/标签/别名/标量/flow 跨行，自动改写只认空值块序列或同行闭合 flow）'}
    fi
  done <"$conf"
  [[ -n $problem ]] || return 1
  printf '%s\n' "$problem"
  return 0
}

# 既有危险路由判定（第四十四轮 M2）：自动改写会
# 原样保留全部既有路由，改写前先对全集跑硬拦截
# （域名 token/管理端口/Vaultwarden，与 M1 同集）+
# 高危 unix socket + 顶层模式键（token/url/
# warp-routing/bastion 等，与 tunnel.sh
# _tsm_tunnel_top_keys_present 同口径），命中拒绝
# 自动改写并逐条列出，不替用户保留危险路由还报
# 成功。例外：ingress-remove 删除的正是该危险
# 路由本身时放行（整改路径，$2=排除域名）；顶层
# 模式键不因删路由消失，仍拒绝并指引人工编辑。
# 8080 suspect（未配 VW 端口的注意级）不计入：
# 经强确认接入的应用不应挡住后续改写。
# 输出问题行；返回 0=有危险路由，1=干净。
tsm_cf_existing_dangerous_routes() { # 配置 [排除域名]
  local conf=$1 exclude=${2:-} found=0
  local top_keys routes orphans host svc path
  local svc_host port sock label blocked
  # 分类器无法判定形态同口径（第四十九轮
  # M-B）：别名/锚点/标签/标量/嵌套序列条目、
  # 段键大小写/重复等解析不出的条目可能正是
  # 危险路由，危险门不得报干净，改写不得静
  # 默丢弃它们。
  local unparsable
  unparsable=$(tsm_tunnel_yaml_unparsable "$conf" 2>/dev/null) ||
    unparsable=""
  if [[ -n $unparsable ]]; then
    printf '无法可靠解析的 ingress 形态：%s（条目可能含危险路由，拒绝自动改写）\n' \
      "$unparsable"
    found=1
  fi
  top_keys=$(_tsm_tunnel_top_keys_present "$conf" 2>/dev/null) ||
    top_keys=""
  if [[ -n $top_keys ]]; then
    printf '顶层模式键：%s（与 ingress 并存语义未验，自动改写会保留）\n' \
      "$(tsm_strip_ctrl "$top_keys")"
    found=1
  fi
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null) || routes=""
  while IFS=$'\t' read -r host svc; do
    [[ -n $host && -n $svc ]] || continue
    [[ $(_tsm_cf_host_normalize "$host") == \
       "$(_tsm_cf_host_normalize "$exclude")" ]] && continue
    sock=$(_tsm_tunnel_unix_socket_path "$svc")
    if [[ -n $sock ]]; then
      if label=$(_tsm_tunnel_unix_sock_high_risk_label "$sock"); then
        printf '%s -> %s（高危 unix socket：%s）\n' \
          "$(tsm_strip_ctrl "$host")" "$(tsm_strip_ctrl "$svc")" "$label"
        found=1
        continue
      fi
      if _tsm_tunnel_unix_sock_is_panel "$sock"; then
        printf '%s -> %s（1Panel unix socket）\n' \
          "$(tsm_strip_ctrl "$host")" "$(tsm_strip_ctrl "$svc")"
        found=1
        continue
      fi
    fi
    if tsm_tunnel_is_vaultwarden "$host" "$svc"; then
      printf '%s -> %s（Vaultwarden）\n' \
        "$(tsm_strip_ctrl "$host")" "$(tsm_strip_ctrl "$svc")"
      found=1
      continue
    fi
    IFS=$'\t' read -r svc_host port \
      <<<"$(_tsm_tunnel_service_host_port "$svc")"
    if [[ -n $port ]] && _tsm_tunnel_host_localish "$svc_host"; then
      if blocked=$(tsm_cf_ingress_blocked "$host" "$port"); then
        printf '%s -> %s（%s）\n' \
          "$(tsm_strip_ctrl "$host")" "$(tsm_strip_ctrl "$svc")" \
          "$blocked"
        found=1
      fi
    elif tsm_setup_host_mgmt_token "$host"; then
      printf '%s -> %s（管理面域名）\n' \
        "$(tsm_strip_ctrl "$host")" "$(tsm_strip_ctrl "$svc")"
      found=1
    fi
  done <<<"$routes"
  orphans=$(tsm_tunnel_ingress_orphans "$conf" 2>/dev/null) || orphans=""
  while IFS=$'\t' read -r svc path; do
    [[ -n $svc && $svc != "-" ]] || continue
    # 只认 http_status:404 为可丢弃终结（第四十六
    # 轮 M-C）；非 404 不在此跳过，改写拒绝由
    # unsupported 门承接、公开路由计数由
    # tsm_cf_no_public_routes 承接。
    [[ $svc == http_status:404 ]] && continue
    sock=$(_tsm_tunnel_unix_socket_path "$svc")
    if [[ -n $sock ]] &&
       label=$(_tsm_tunnel_unix_sock_high_risk_label "$sock"); then
      printf 'catch-all/path-only -> %s（高危 unix socket：%s）\n' \
        "$(tsm_strip_ctrl "$svc")" "$label"
      found=1
      continue
    fi
    # orphan 面板 unix socket（第四十五轮 M2′）：
    # 与具名路由同口径，catch-all 指向面板 socket
    # 不得被改写静默删除/拓宽。
    if [[ -n $sock ]] && _tsm_tunnel_unix_sock_is_panel "$sock"; then
      printf 'catch-all/path-only -> %s（1Panel unix socket）\n' \
        "$(tsm_strip_ctrl "$svc")"
      found=1
      continue
    fi
    if tsm_tunnel_is_vaultwarden "" "$svc" ||
       [[ ${path,,} == *vault* || ${path,,} == *bitwarden* ]]; then
      printf 'catch-all/path-only -> %s（Vaultwarden）\n' \
        "$(tsm_strip_ctrl "$svc")"
      found=1
      continue
    fi
    IFS=$'\t' read -r svc_host port \
      <<<"$(_tsm_tunnel_service_host_port "$svc")"
    if [[ -n $port ]] && _tsm_tunnel_host_localish "$svc_host" &&
       blocked=$(tsm_cf_ingress_blocked "" "$port"); then
      printf 'catch-all/path-only -> %s（%s）\n' \
        "$(tsm_strip_ctrl "$svc")" "$blocked"
      found=1
    fi
  done <<<"$orphans"
  ((found == 1))
}

# 改写前门：有既有危险路由拒绝自动改写（M2）；
# ingress 顶层键非生成器形态同拒（第四十六轮
# M-B，三门统一口径，见
# _tsm_cf_ingress_top_key_problem）。
tsm_cf_ingress_rewrite_gate() { # 配置 [排除域名]
  local problems top_problem
  problems=$(tsm_cf_existing_dangerous_routes "$1" "${2:-}") ||
    problems=""
  top_problem=$(_tsm_cf_ingress_top_key_problem "$1") ||
    top_problem=""
  [[ -n $problems || -n $top_problem ]] || return 0
  printf '[错误] 现有 ingress 含危险路由或白名单外形态，拒绝自动改写（文件未改；改写会原样保留危险路由）：\n' >&2
  # 白名单问题已含在危险门分类器理由中时不重复打印
  if [[ -n $top_problem && $problems != *"$top_problem"* ]]; then
    printf '%s\n' "$top_problem" >&2
  fi
  [[ -n $problems ]] && printf '%s\n' "$problems" >&2
  printf '请先人工删除/改指上述路由（或 ingress-remove 删除该域名本身），或按行号提示把配置改成白名单标准形态，再重跑；保留白名单外形态时请手动改 ingress（cloudflared 本身不受影响）。管理面只走 Tailscale。\n' >&2
  return 1
}

# YAML 不可解析门（第四十五轮 M2′，第四十六轮
# M-B 并入顶层键形态）：add/remove 同查，此前
# remove 不查、改写会把解析不出的路由静默丢弃；
# 引号键/冒号前空格等顶层 ingress 形态改写无法
# 无损切段，同在此门拒绝并明说人工规范化。
tsm_cf_ingress_unparsable_gate() { # 配置
  local unparsable top_problem wl_problem
  # 白名单外统一拒绝并指出行号与改法（OT 拍板）；
  # 只限 tvm 自动改口径，cloudflared 本身不受影响。
  if wl_problem=$(_tsm_tunnel_whitelist_problem "$1"); then
    printf '[错误] 现有配置不在 tvm 白名单文法内：%s。拒绝自动改 ingress（文件未改）；按提示改成标准形态后重跑，或保留原配置手动改 ingress（cloudflared 本身不受影响）。\n' \
      "$wl_problem" >&2
    return 1
  fi
  unparsable=$(tsm_tunnel_yaml_unparsable "$1" 2>/dev/null) ||
    unparsable=""
  top_problem=$(_tsm_cf_ingress_top_key_problem "$1") ||
    top_problem=""
  if [[ -n $top_problem ]]; then
    printf '[错误] 现有配置 %s，拒绝自动改 ingress（不会产重复顶层键），请人工把顶层键规范化为列 0 裸键 ingress: 后 tunnel status 复核。\n' \
      "$top_problem" >&2
    return 1
  fi
  if [[ -n $unparsable ]]; then
    printf '[错误] 现有配置含无法可靠解析的 YAML 形态（%s），拒绝自动改 ingress，请人工编辑后 tunnel status 复核。\n' \
      "$unparsable" >&2
    return 1
  fi
  return 0
}

# 无法无损重排的 ingress 形态（白名单改造）：
# 白名单内条目 path/originRequest/同域名不同
# path 多条均由改写无损保留（见 rewrite），
# 不再因此拒绝；白名单外形态、分类器无法判定
# 形态与顶层模式键（bastion/socks/warp 等，
# 改写会原样保留）仍拒绝自动改写。输出问题
# 行，返回 0=有不支持形态，1=可无损改写。
tsm_cf_ingress_rewrite_unsupported() { # 配置
  local conf=$1 found=0 top_problem unparsable top_keys
  top_problem=$(_tsm_cf_ingress_top_key_problem "$conf") ||
    top_problem=""
  unparsable=$(tsm_tunnel_yaml_unparsable "$conf" 2>/dev/null) ||
    unparsable=""
  if [[ -n $top_problem ]]; then
    printf '%s\n' "$top_problem"
    found=1
  fi
  if [[ -n $unparsable ]]; then
    printf '无法可靠解析的 ingress 形态：%s（自动改写无法无损保留）\n' \
      "$unparsable"
    found=1
  fi
  # 顶层模式键同口径（含顶层 originRequest
  # bastionMode/proxyType、warp-routing enabled、
  # service bastion/socks-proxy）：改写会原样
  # 保留模式键，四门同拒绝，不假干净。
  top_keys=$(_tsm_tunnel_top_keys_present "$conf" 2>/dev/null) ||
    top_keys=""
  if [[ -n $top_keys ]]; then
    printf '顶层模式键：%s（与 ingress 并存语义未验，自动改写会保留）\n' \
      "$(tsm_strip_ctrl "$top_keys")"
    found=1
  fi
  ((found == 1))
}

tsm_cf_ingress_unsupported_gate() { # 配置
  local problems
  problems=$(tsm_cf_ingress_rewrite_unsupported "$1") || return 0
  printf '[错误] 现有 ingress 含自动改写无法无损保留的形态，拒绝自动改写（不会静默删除/拓宽）：\n' >&2
  printf '%s\n' "$problems" >&2
  printf '请按行号提示把配置改成白名单标准形态（或人工处理模式键）再重跑；保留白名单外形态时请手动改 ingress（cloudflared 本身不受影响）。管理面只走 Tailscale。\n' >&2
  return 1
}

# 重写 ingress：保留顶层非 ingress 行，条目
# 全集按白名单解析无损重排（hostname/service/
# path/originRequest 子键原样保留、同域名不同
# path 多条保留），末项 catch-all 404。
# $1=动作 add|remove $2=域名 $3=端口
# remove 删除该域名全部条目（含不同 path）。
tsm_cf_ingress_rewrite() {
  local action=$1 host port=${3:-} conf=$TSM_CLOUDFLARED_CONF
  host=$(_tsm_cf_host_normalize "$2")
  local entries tmp found=0 keep=1 origin_open=0
  local kind host_raw host_dec svc_raw path_raw
  local okey oraw
  # 纵深防御：绕过各门直调改写，白名单外同拒
  # （行号+改法），不产重复顶层键/坏配置。
  local wl_problem
  if wl_problem=$(_tsm_tunnel_whitelist_problem "$conf"); then
    printf '[错误] 现有配置不在 tvm 白名单文法内：%s。拒绝自动改写（文件未改）。\n' \
      "$wl_problem" >&2
    return 1
  fi
  if _tsm_cf_ingress_top_key_problem "$conf" >/dev/null; then
    printf '[错误] ingress 顶层键形态非生成器形态，拒绝自动改写（不会产重复顶层键）。\n' >&2
    return 1
  fi
  entries=$(_tsm_tunnel_whitelist_entries "$conf") || return 1
  tmp=$(mktemp "$(dirname "$conf")/.tvm-ingress.XXXXXX") || return 1
  awk '/^ingress:/{skip=1; next} skip && /^[^[:space:]#]/{skip=0} !skip{print}' \
    "$conf" >"$tmp" || { rm -f "$tmp"; return 1; }
  {
    printf 'ingress:\n'
    while IFS=$'\t' read -r kind host_raw host_dec svc_raw \
        _ path_raw _; do
      case $kind in
        entry)
          keep=1
          if [[ $(_tsm_cf_host_normalize "$host_dec") == "$host" ]]; then
            found=1
            [[ $action == remove ]] && keep=0
          fi
          if ((keep)); then
            printf '  - hostname: %s\n' "$host_raw"
            printf '    service: %s\n' "$svc_raw"
            [[ -n $path_raw ]] &&
              printf '    path: %s\n' "$path_raw"
          fi
          ;;
        origin)
          # origin 行字段：origin 键 raw dec（借用变量位）
          okey=$host_raw oraw=$host_dec
          if ((keep)); then
            if ((origin_open == 0)); then
              printf '    originRequest:\n'
              origin_open=1
            fi
            printf '      %s: %s\n' "$okey" "$oraw"
          fi
          continue
          ;;
        catchall)
          keep=0
          ;;
        *)
          continue
          ;;
      esac
      origin_open=0
    done <<<"$entries"
    if [[ $action == add && $found -eq 0 ]]; then
      printf '  - hostname: %s\n    service: http://localhost:%s\n' \
        "$host" "$port"
    fi
    printf '  - service: http_status:404\n'
  } >>"$tmp" || { rm -f "$tmp"; return 1; }
  printf '%s' "$tmp"
}

# ingress 变更落盘：校验临时配置 -> 备份 -> 替换 ->
# 重启服务 -> 回读；任一失败回滚原配置。
tsm_cf_ingress_apply() { # 临时配置 域名 add|remove [端口]
  local tmp=$1 host action=$3 port=${4:-} conf=$TSM_CLOUDFLARED_CONF
  host=$(_tsm_cf_host_normalize "$2")
  if ! tsm_timeout 60 tsm_cmd cloudflared tunnel \
      --config "$tmp" ingress validate >/dev/null 2>&1; then
    rm -f "$tmp"
    printf '[错误] cloudflared ingress validate 未通过，配置未变更。\n' >&2
    return 1
  fi
  tsm_setup_backup_file "$conf" || { rm -f "$tmp"; return 1; }
  chmod 644 "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$conf" || return 1
  if ! tsm_timeout 60 tsm_cmd systemctl restart cloudflared \
      >/dev/null 2>&1; then
    printf '[错误] cloudflared 重启失败，回滚原配置。\n' >&2
    if ! tsm_setup_restore_file "$conf"; then
      printf '[错误] 回滚失败：%s 未能恢复原样，请人工核查其 .bak-tvm 备份。\n' "$conf" >&2
    fi
    tsm_timeout 60 tsm_cmd systemctl restart cloudflared \
      >/dev/null 2>&1 || true
    return 1
  fi
  local routes
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null) || routes=""
  # 回读精确化（第四十五轮低危）：add 须恰为
  # host -> http://localhost:<端口> 且过硬拦截
  # 判定，remove 须域名确已消失。
  if [[ $action == add ]]; then
    local _rh _rs _found=0
    while IFS=$'\t' read -r _rh _rs; do
      if [[ $(_tsm_cf_host_normalize "$_rh") == "$host" &&
            $_rs == "http://localhost:$port" ]]; then
        _found=1
      fi
    done <<<"$routes"
    if ((_found == 0)); then
      printf '[错误] ingress 回读未见 %s -> localhost:%s，不报成功。\n' \
        "$host" "$port" >&2
      return 1
    fi
    if tsm_cf_ingress_blocked "$host" "$port" >/dev/null; then
      printf '[错误] ingress 回读路由 %s:%s 命中管理面硬拦截，不报成功，请人工删除。\n' \
        "$host" "$port" >&2
      return 1
    fi
  else
    if _tsm_cf_ingress_host_exists "$conf" "$host"; then
      printf '[错误] ingress 回读仍含 %s，删除未生效。\n' "$host" >&2
      return 1
    fi
  fi
  printf 'cloudflared 服务状态：%s\n' \
    "$(tsm_setup_unit_state_text cloudflared.service)"
  return 0
}

tsm_cf_ingress_add() { # 域名 本地端口
  tsm_require_root || return 1
  local host port=${2:-} blocked conf=$TSM_CLOUDFLARED_CONF
  host=$(_tsm_cf_host_normalize "${1:-}")
  if [[ ! $host =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
    printf '[错误] 域名非法：%s（须为 FQDN，大小写/尾点自动归一）\n' \
      "$(tsm_strip_ctrl "$host")" >&2
    return 64
  fi
  _tsm_uint_in_range "$port" 1 65535 || {
    printf '[错误] 本地端口非法：%s\n' "$(tsm_strip_ctrl "$port")" >&2
    return 64; }
  if blocked=$(tsm_cf_ingress_blocked "$host" "$port"); then
    printf '[错误] 硬拦截：%s 属管理面（%s），禁止进 Tunnel ingress。管理面只走 Tailscale。\n' \
      "$host:$port" "$blocked" >&2
    return 1
  fi
  [[ -f $conf ]] || {
    printf '[错误] 隧道配置不存在：%s。先 tvm tunnel create <名>。\n' \
      "$conf" >&2
    return 1; }
  tsm_cf_ingress_unparsable_gate "$conf" || return 1
  tsm_cf_ingress_rewrite_gate "$conf" || return 1
  tsm_cf_ingress_unsupported_gate "$conf" || return 1
  if _tsm_cf_ingress_host_exists "$conf" "$host"; then
    printf '[错误] ingress 已有域名 %s（大小写/尾点归一判重），先 ingress-remove 再添加。\n' \
      "$host" >&2
    return 1
  fi
  printf '将接入公开应用：https://%s -> http://localhost:%s（不开任何入站端口，cloudflared 主动外连；Cloudflare 终止 TLS 能看到明文）\n' \
    "$host" "$port"
  tsm_setup_confirm '确认写入 ingress 并重启 cloudflared？' || {
    printf '已取消，配置未变更。\n' >&2; return 1; }
  # Vaultwarden 默认端口强确认（M1）：未配
  # TSM_VW_PORTS 时 8080/8000 无法排除是
  # Vaultwarden（与 tunnel.sh suspect 同口径）；
  # 通用应用端口不硬拦，但须显式确认身份。
  if [[ -z ${TSM_VW_PORTS:-} ]] &&
     [[ $port == 8080 || $port == 8000 ]]; then
    printf '[警告] 端口 %s 是 Vaultwarden 常见端口且未配置 TSM_VW_PORTS，无法排除本地 Vaultwarden 经隧道公开。\n' \
      "$port" >&2
    printf '若本机跑 Vaultwarden，请先在 tvm.conf 配置 TSM_VW_PORTS 为其实际端口（配后该端口硬拦截），Vaultwarden 默认只走 tailnet。\n' >&2
    tsm_setup_confirm "确认 localhost:$port 不是 Vaultwarden 且确为可公开应用？" || {
      printf '已取消，配置未变更。\n' >&2; return 1; }
  fi
  local tmp
  tmp=$(tsm_cf_ingress_rewrite add "$host" "$port") || return 1
  tsm_cf_ingress_apply "$tmp" "$host" add "$port" || return 1
  printf 'ingress 已生效：%s -> localhost:%s（校验+回读通过）\n' \
    "$host" "$port"
  local tunnel_id
  tunnel_id=$(tsm_cf_config_tunnel 2>/dev/null) || tunnel_id=""
  if tsm_setup_confirm '现在配置 DNS 路由（cloudflared tunnel route dns）？'; then
    if [[ -n $tunnel_id ]] && tsm_timeout 120 tsm_cmd cloudflared \
        tunnel route dns "$tunnel_id" "$host"; then
      printf 'DNS 路由已配置。\n'
    else
      printf '[警告] DNS 路由配置失败：ingress 已生效，但域名解析未指向隧道，请在 Cloudflare 控制台手动添加 CNAME 到 %s.cfargotunnel.com。\n' \
        "${tunnel_id:-<隧道ID>}" >&2
      return 1
    fi
  else
    printf '未配 DNS：请在 Cloudflare 控制台为 %s 添加 CNAME 到 %s.cfargotunnel.com，或重跑 route dns。\n' \
      "$host" "${tunnel_id:-<隧道ID>}"
  fi
  printf '公网可达自检：在外部网络 curl -I https://%s 应返回应用响应；本机 tvm audit 应无新增公网监听。\n' \
    "$host"
}

tsm_cf_ingress_remove() { # 域名
  tsm_require_root || return 1
  local host conf=$TSM_CLOUDFLARED_CONF
  host=$(_tsm_cf_host_normalize "${1:-}")
  [[ -f $conf ]] || {
    printf '[错误] 隧道配置不存在：%s\n' "$conf" >&2; return 1; }
  # remove 与 add 同查（第四十五轮 M2′）：先查
  # unparsable 再查域名存在，解析不出的路由不
  # 误报无域名、更不静默丢弃。
  tsm_cf_ingress_unparsable_gate "$conf" || return 1
  if ! _tsm_cf_ingress_host_exists "$conf" "$host"; then
    printf '[错误] ingress 无域名 %s，未变更。\n' \
      "$(tsm_strip_ctrl "$host")" >&2
    return 1
  fi
  tsm_cf_ingress_rewrite_gate "$conf" "$host" || return 1
  tsm_cf_ingress_unsupported_gate "$conf" || return 1
  tsm_setup_confirm "确认从 ingress 删除 $host 并重启 cloudflared？" || {
    printf '已取消，配置未变更。\n' >&2; return 1; }
  local tmp
  tmp=$(tsm_cf_ingress_rewrite remove "$host") || return 1
  tsm_cf_ingress_apply "$tmp" "$host" remove || return 1
  printf 'ingress 已删除 %s（回读确认）。DNS 记录请在控制台自行清理。\n' \
    "$host"
}

tsm_cf_ingress_list() {
  local conf=$TSM_CLOUDFLARED_CONF routes h svc wl_problem
  [[ -f $conf ]] || {
    printf '[无法判定] 隧道配置不存在：%s\n' "$conf" >&2; return 1; }
  # 白名单外不把纵深提取结果当完整列表报出
  if wl_problem=$(_tsm_tunnel_whitelist_problem "$conf"); then
    printf '[无法判定] 现有配置不在 tvm 白名单文法内：%s。ingress 列表不作完整结论；按提示改成标准形态，或手动核对（cloudflared 本身不受影响）。\n' \
      "$wl_problem" >&2
    return 1
  fi
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null) || routes=""
  if [[ -z $routes ]]; then
    printf 'ingress 无公开应用路由（仅 catch-all 或空）。\n'
    return 0
  fi
  while IFS=$'\t' read -r h svc; do
    [[ -n $h ]] && printf '%s -> %s\n' \
      "$(tsm_strip_ctrl "$h")" "$(tsm_strip_ctrl "$svc")"
  done <<<"$routes"
}

tsm_cf_service() { # start|stop|status
  local action=${1:-status} state
  case $action in
    status)
      state=$(tsm_setup_unit_state_text cloudflared.service)
      printf 'cloudflared 服务状态：%s\n' "$state"
      [[ $state == active ]] ;;
    start|stop)
      tsm_require_root || return 1
      tsm_setup_confirm "确认 $action cloudflared 服务？" || {
        printf '已取消。\n' >&2; return 1; }
      tsm_timeout 60 tsm_cmd systemctl "$action" cloudflared || {
        printf '[错误] systemctl %s cloudflared 失败。\n' "$action" >&2
        return 1; }
      state=$(tsm_setup_unit_state_text cloudflared.service)
      printf 'cloudflared 服务状态：%s\n' "$state"
      if [[ $action == start && $state != active ]]; then
        printf '[错误] 启动后回读非 active，不报成功。\n' >&2
        return 1
      fi
      if [[ $action == stop && $state == active ]]; then
        printf '[错误] 停止后回读仍 active，不报成功。\n' >&2
        return 1
      fi ;;
    *) printf '[错误] 用法：tunnel service <start|stop|status>\n' >&2
       return 64 ;;
  esac
}

tsm_cf_app_prompt() {
  local host rc=0
  tsm_setup_ask_sub '公开应用域名（如 app.example.com，0 取消）：' || rc=$?
  ((rc == 0)) || return 1
  host=$TSM_SETUP_ANSWER
  rc=0
  tsm_setup_ask_sub '本地服务端口（如 8080，0 取消）：' || rc=$?
  ((rc == 0)) || return 1
  tsm_cf_ingress_add "$host" "$TSM_SETUP_ANSWER"
}

tsm_cf_wizard() {
  local choice
  while :; do
    printf '\n== Cloudflare Tunnel 配置 ==\n'
    tsm_tunnel_report || true
    printf '  [1] 安装 cloudflared\n  [2] 登录授权（浏览器）\n'
    printf '  [3] 创建隧道并生成配置\n  [4] 接入公开应用（ingress 添加）\n'
    printf '  [5] ingress 列表\n  [6] ingress 删除\n'
    printf '  [7] 服务启停/状态\n  [0] 返回\n'
    tsm_setup_ask '请选择：' || return 0
    choice=$TSM_SETUP_ANSWER
    case $choice in
      1) tsm_cf_install || true ;;
      2) tsm_cf_login || true ;;
      3)
        local sub_rc=0
        tsm_setup_ask_sub '隧道名（0 返回）：' || sub_rc=$?
        if ((sub_rc == 1)); then return 0; fi
        if ((sub_rc == 0)); then
          tsm_cf_create "$TSM_SETUP_ANSWER" || true
        fi ;;
      4) tsm_cf_app_prompt || true ;;
      5) tsm_cf_ingress_list || true ;;
      6)
        local sub_rc=0
        tsm_setup_ask_sub '要删除的域名（0 返回）：' || sub_rc=$?
        if ((sub_rc == 1)); then return 0; fi
        if ((sub_rc == 0)); then
          tsm_cf_ingress_remove "$TSM_SETUP_ANSWER" || true
        fi ;;
      7)
        local sub_rc=0
        tsm_setup_ask_sub 'start|stop|status（0 返回）：' || sub_rc=$?
        if ((sub_rc == 1)); then return 0; fi
        if ((sub_rc == 0)); then
          tsm_cf_service "$TSM_SETUP_ANSWER" || true
        fi ;;
      0) return 0 ;;
      '') printf '[提示] 还在本菜单：输入编号选择，输入 0 返回主菜单。\n' >&2 ;;
      *) printf '[警告] 无效选择：%s（还在本菜单，可重新输入；输入 0 返回主菜单）\n' \
          "$(tsm_strip_ctrl "$choice")" >&2 ;;
    esac
  done
}

# --- 零入站全套串联向导（可中断续跑）---

tsm_setup_state_file() { printf '%s/setup.state' "$TSM_STATE"; }

tsm_setup_state_get() { # 步名
  local file key value
  file=$(tsm_setup_state_file)
  [[ -f $file ]] || return 1
  while IFS='=' read -r key value; do
    [[ $key == "$1" ]] && { printf '%s' "$value"; return 0; }
  done <"$file"
  return 1
}

tsm_setup_state_set() { # 步名 值（done|skipped|not-needed|pending|failed）
  local step=$1 value=$2 file tmp key old
  case $step in
    tailscale|login|sshd|panel|whitelist|lock|cloudflared|app|audit) ;;
    *) return 1 ;;
  esac
  case $value in
    done|skipped|pending|failed) ;;
    # 已确认不需要（第四十五轮低危）：只许可选步，
    # 与 skipped 未完成区分，回执不计未完成。
    not-needed)
      case $step in panel|cloudflared|app) ;; *) return 1 ;; esac ;;
    *) return 1 ;;
  esac
  file=$(tsm_setup_state_file)
  # 状态目录 700（第四十五轮低危顺手）：经
  # tsm_state_init 建目录并收紧权限，不裸 mkdir。
  tsm_state_init || return 1
  tmp=$(mktemp "$TSM_STATE/.setup-state.XXXXXX") || return 1
  if [[ -f $file ]]; then
    while IFS='=' read -r key old; do
      [[ $key == "$step" ]] && continue
      case $key in
        tailscale|login|sshd|panel|whitelist|lock|cloudflared|app|audit)
          case $old in done|skipped|not-needed|pending|failed)
            printf '%s=%s\n' "$key" "$old" >>"$tmp" ;;
          esac ;;
      esac
    done <"$file"
  fi
  printf '%s=%s\n' "$step" "$value" >>"$tmp"
  chmod 600 "$tmp" || { rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$file"
}

tsm_setup_status() {
  local step value guard
  printf '== 零入站配置进度（%s）==\n' "$(tsm_setup_state_file)"
  for step in tailscale login sshd panel whitelist lock cloudflared app audit; do
    value=$(tsm_setup_state_get "$step" 2>/dev/null) || value=未开始
    printf '  %-12s %s\n' "$step" "$value"
  done
  if declare -F tsm_guard_status >/dev/null 2>&1; then
    guard=$(tsm_guard_status 2>/dev/null) || guard=unknown
    printf '  锁网 guard 状态：%s\n' "$guard"
  fi
  printf '续跑：tvm setup all（已完成步回读实况校验后跳过，实况不符重做；audit 步每次重跑不跳过）\n'
}

# 白名单是否覆盖 sshd 实际监听端口（M3/M4 共用）：
# 空集=all 全端口覆盖；实际端口读不到时不捏造
# 不一致（调用方明说未核实）；实际已知而白名单
# 缺任一实际端口=不一致，fail-closed。
tsm_setup_whitelist_covers_actual() { # 端口集
  local ports=$1 actual p
  [[ -n $ports ]] || return 0
  # socket rc=2 时实际集不完整，覆盖关系未核实
  # 不通过（第四十五轮 M4′），不静默少一源。
  tsm_setup_sshd_socket_unverified && return 1
  actual=$(tsm_setup_sshd_actual_ports)
  [[ -n $actual ]] || return 0
  for p in $actual; do
    case " $ports " in
      *" $p "*) ;;
      *) return 1 ;;
    esac
  done
  return 0
}

# lock 前置白名单核对（第四十四轮 M4）：白名单
# 非空时必须含 sshd 实际监听端口，缺失拒绝锁网
# （fail-closed，防锁后 confirm 新连接被白名单挡
# 死）；面板已知端口不在白名单时明说面板将被挡
# （不拒绝：用户可能有意只留 SSH）。实际 SSH 端口
# 读不到明说未核实。$1=生效白名单集（空=all 放行）。
tsm_setup_lock_whitelist_check() { # 白名单集
  local ports=${1:-} actual panel p
  if tsm_setup_sshd_socket_unverified; then
    if [[ -n $ports ]]; then
      printf '[错误] lock 前置：ssh.socket 解析 rc=2，sshd 实际监听端口未核实，白名单 %s 可能缺实际 SSH 端口，拒绝锁网（fail-closed）。请人工核查 ssh.socket 配置后重试。\n' \
        "$ports" >&2
      return 1
    fi
    printf '[警告] lock 前置：ssh.socket 解析 rc=2，sshd 实际监听端口未核实；白名单为空（全端口）不挡 SSH，但 SSH 绑定本身未核实，请人工核查 ssh.socket。\n' >&2
    return 0
  fi
  [[ -n $ports ]] || return 0
  actual=$(tsm_setup_sshd_actual_ports)
  if [[ -z $actual ]]; then
    printf '[警告] lock 前置：sshd 实际监听端口未核实，白名单 %s 仅按配置 TSM_SSH_PORT=%s 校验；请人工确认 SSH 实际端口在白名单内再锁网。\n' \
      "$ports" "${TSM_SSH_PORT:-22}" >&2
  elif ! tsm_setup_whitelist_covers_actual "$ports"; then
    printf '[错误] lock 前置：白名单 %s 缺 sshd 实际监听端口（实际 %s），锁网后 tailnet SSH 新连接将被挡、confirm 无法完成，拒绝锁网。请先 setup whitelist 把实际端口加入，或修正 sshd/TSM_SSH_PORT 口径。\n' \
      "$ports" "$actual" >&2
    return 1
  fi
  panel=$(tsm_setup_panel_known_ports)
  for p in $panel; do
    case " $ports " in
      *" $p "*) ;;
      *) printf '[警告] lock 前置：1Panel 已知端口 %s 不在白名单 %s 内，锁网后经 tailnet 也打不开面板（有意只留 SSH 可继续）。\n' \
           "$p" "$ports" >&2 ;;
    esac
  done
  local _panel_reason=""
  if tsm_setup_panel_evidence >/dev/null; then
    _panel_reason=$(tsm_setup_panel_config_unrecognized)
  fi
  if [[ -z $panel || -n $_panel_reason ]] &&
     tsm_setup_panel_evidence >/dev/null; then
    printf '[警告] lock 前置：检测到 1Panel 安装证据但面板端口未核实，无法确认白名单含面板端口，锁网后面板可能打不开。%s\n' \
      "${_panel_reason:+$_panel_reason。}" >&2
  fi
  return 0
}

# 配置行回读（第四十六轮低危）：与配置加载器
# tsm_conf_load 同口径——BOM 首键、行首空白、
# 键值两侧空白、# 注释、单/双引号剥一层、重复
# 键末行胜。此前回读只认列 0 精确
# TSM_TAILNET_PORTS=，加载器认而回读不认的
# 配置会被判未写重做（或反之）。$1=键；输出值，
# 无此键返回 1。
_tsm_setup_conf_value() { # 键
  local want=$1 line key value found=1 result=""
  [[ -f $TSM_CONF ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line#$'\xef\xbb\xbf'}
    line=${line%%#*}
    if [[ $line =~ ^[[:space:]]*([A-Z_][A-Z0-9_]*)[[:space:]]*=[[:space:]]*(.*[^[:space:]])?[[:space:]]*$ ]]; then
      key=${BASH_REMATCH[1]} value=${BASH_REMATCH[2]:-}
      if [[ $key == "$want" ]]; then
        value=${value%\"} value=${value#\"}
        value=${value%\'} value=${value#\'}
        result=$value found=0
      fi
    fi
  done <"$TSM_CONF"
  ((found == 0)) || return 1
  printf '%s' "$result"
}

# 步已完成回读校验（第四十四轮 M3）：状态说
# done/skipped 但实况不符则重做，不拿落盘状态冒充
# 实况。sshd 回读绑定判定、panel 回读监听分类、
# whitelist 回读配置行、app 回读 ingress 路由；
# audit 步永不凭状态跳过（每次重跑体检）。
# $2=落盘值（done|skipped）：panel/app 的 skipped
# 只在实况确无面板/确无路由时才算已核实跳过。
tsm_setup_step_verified() { # 步名 [落盘值]
  local step=$1 value=${2:-done} rows proto addr port class
  case $step in
    tailscale) tsm_have_cmd tailscale ;;
    login) tsm_ts_verify_online >/dev/null 2>&1 ;;
    sshd)
      tsm_sshd_bind_check >/dev/null 2>&1 ;;
    panel)
      rows=$(tsm_setup_panel_rows 2>/dev/null) || rows=""
      if [[ -z $rows ]]; then
        # 无监听：有安装证据=未核实（停机/漏检），
        # 重做；无证据且落盘 skipped=确无面板跳过。
        if tsm_setup_panel_evidence >/dev/null; then
          return 1
        fi
        [[ $value == skipped || $value == not-needed ]]
        return $?
      fi
      # 有面板监听时 not-needed 与实况不符，重做。
      [[ $value == not-needed ]] && return 1
      while IFS=$'\t' read -r proto addr port class; do
        [[ -n $proto ]] || continue
        case $class in loopback|tailnet) ;; *) return 1 ;; esac
      done <<<"$rows"
      return 0 ;;
    whitelist)
      # 回读 tvm.conf 的白名单行（空值=all 旧形态
      # 也是显式选择）；无行=配置丢失/未写，重做。
      # 已锁 pending/confirmed 时验 guard effective
      # 集（第四十五轮 M3′）：conf 与 effective 不
      # 一致即重做（明说须 unlock->lock 见白名单步），
      # 不拿 conf 冒充已生效集假完成。
      local conf_ports="" found=0 guard effective
      if conf_ports=$(_tsm_setup_conf_value TSM_TAILNET_PORTS); then
        found=1
      else
        conf_ports=""
      fi
      guard=$(tsm_guard_status 2>/dev/null) || guard=unknown
      case $guard in
        pending|confirmed|rollback-failed)
          effective=$(tsm_tailnet_ports_effective) || return 1
          if ((found)); then
            [[ $(tsm_tailnet_ports_normalize "$conf_ports") == \
               "$effective" ]] || return 1
          else
            [[ -z $effective ]] || return 1
            conf_ports=$effective
          fi
          tsm_tailnet_ports_validate "$effective" &&
            tsm_setup_whitelist_covers_actual "$effective"
          return $? ;;
      esac
      if ((found)); then
        tsm_tailnet_ports_validate "$conf_ports" &&
          tsm_setup_whitelist_covers_actual "$conf_ports"
        return $?
      fi
      effective=$(tsm_tailnet_ports_effective) || return 1
      [[ -n $effective ]] &&
        tsm_tailnet_ports_validate "$effective" &&
        tsm_setup_whitelist_covers_actual "$effective" ;;
    lock)
      [[ $(tsm_guard_status 2>/dev/null) == confirmed ]] ;;
    cloudflared)
      # 回读加深（第四十五轮低危）：凭据文件存在
      # 且非空、配置可解析；not-needed 只在确无
      # 公开路由时核实。
      if [[ $value == not-needed ]]; then
        tsm_cf_no_public_routes
        return $?
      fi
      local cred_file
      cred_file=$(tsm_cf_credentials_file 2>/dev/null) || cred_file=""
      tsm_have_cmd cloudflared &&
        [[ -s $(tsm_cf_cert_path) ]] &&
        [[ -n $(tsm_cf_config_tunnel 2>/dev/null) ]] &&
        [[ -n $cred_file && -s $cred_file ]] &&
        tsm_cf_ingress_unparsable_gate "$TSM_CLOUDFLARED_CONF" \
          >/dev/null 2>&1 ;;
    app)
      # 回读加深（第四十五轮低危）：路由须过既有
      # 危险路由判定（管理面域名/端口/Vaultwarden/
      # 高危与面板 unix socket/顶层模式键），危险
      # 路由不算 app 步完成；skipped/not-needed 只
      # 在确无公开路由（含非 404 orphan）时核实。
      local routes
      routes=$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF" \
        2>/dev/null) || routes=""
      if [[ $value == skipped || $value == not-needed ]]; then
        tsm_cf_no_public_routes
        return $?
      fi
      [[ -n $routes ]] || return 1
      tsm_cf_ingress_unparsable_gate "$TSM_CLOUDFLARED_CONF" \
        >/dev/null 2>&1 || return 1
      if tsm_cf_existing_dangerous_routes \
          "$TSM_CLOUDFLARED_CONF" >/dev/null 2>&1; then
        return 1
      fi
      return 0 ;;
    audit) return 1 ;;
    *) return 1 ;;
  esac
}

tsm_setup_run_step() { # 步名
  case $1 in
    tailscale) tsm_ts_install ;;
    login)
      tsm_ts_login || return 1
      tsm_ts_key_expiry || \
        printf '[警告] 密钥过期未关闭：锁网步会被拒绝，先按上引导关闭。\n' >&2
      return 0 ;;
    sshd) tsm_setup_sshd ;;
    panel) tsm_setup_panel ;;
    whitelist) tsm_setup_whitelist ;;
    lock)
      local guard
      guard=$(tsm_guard_status 2>/dev/null) || guard=unknown
      if [[ $guard == confirmed ]]; then
        printf '已锁定（confirmed），锁网步完成。\n'
        return 0
      fi
      if [[ $guard == pending ]]; then
        printf '锁网待确认：请经 tailnet 新建连接执行 sudo --preserve-env=SSH_CONNECTION tvm confirm，确认后重跑 tvm setup all 续跑。\n'
        tsm_setup_state_set lock pending
        return 2
      fi
      printf '锁网步调用既有 tvm lock 流程（判定/回滚不变）；确认须经 tailnet 新连接执行 tvm confirm，本向导不代替确认。\n'
      tsm_lock || return 1
      guard=$(tsm_guard_status 2>/dev/null) || guard=unknown
      if [[ $guard == confirmed ]]; then return 0; fi
      printf '锁网已发起（状态 %s）：经 tailnet 新连接 tvm confirm 后重跑 tvm setup all 续跑。\n' \
        "$guard"
      tsm_setup_state_set lock pending
      return 2 ;;
    cloudflared)
      tsm_cf_install || return 1
      tsm_cf_login || return 1
      if [[ -z $(tsm_cf_config_tunnel 2>/dev/null) ]]; then
        tsm_setup_ask '隧道名（如 vps）：' || return 1
        tsm_cf_create "$TSM_SETUP_ANSWER" || return 1
      else
        printf '隧道配置已存在：%s\n' "$TSM_CLOUDFLARED_CONF"
      fi ;;
    app) tsm_cf_app_prompt ;;
    audit)
      printf '最终审计：公网监听零管理面核查（tvm audit）\n'
      local rc=0
      tsm_audit_report || rc=$?
      printf '外部复核提示：从公网外部对本机 IP 做端口扫描（如 nmap -Pn <公网IP>），应无任何开放入站端口；管理面只经 tailnet 地址可达。\n'
      return $rc ;;
  esac
}

# 每步大白话说明（第四十二轮 0 基础）：做什么/为什么/
# 你需要做什么，术语首次出现给一句解释。
tsm_setup_step_intro() { # 步名
  case $1 in
    tailscale)
      printf '这一步做什么：安装 Tailscale（把你的设备连成一个只有自己能进的私人网络，叫 tailnet（私人网络））。\n'
      printf '为什么：以后管理这台服务器只走这个私人网络，公网（互联网）上看不见、连不上。\n'
      printf '你需要做什么：回车选推荐安装方式，确认时输入 yes。\n' ;;
    login)
      printf '这一步做什么：登录 Tailscale，把这台服务器加入你的 tailnet（私人网络）。\n'
      printf '为什么：没登录，私人网络里就没有这台机器，后面锁网会把自己锁在外面。\n'
      printf '你需要做什么：打开屏幕上出现的链接，在浏览器里登录并点同意（手机上先装 Tailscale App 并登录同一账号）。本工具不保存你的账号密码。\n' ;;
    sshd)
      printf '这一步做什么：让 SSH（远程登录服务器的通道）只在私人网络里开门。\n'
      printf '为什么：公网上的扫描和爆破就找不到 SSH 入口。\n'
      printf '你需要做什么：确认救援控制台能进（服务商网页上的控制台），完成后另开一个窗口用私人网络地址试登录，成功再回来输入 yes。失败会自动恢复原样。\n' ;;
    panel)
      printf '这一步做什么：检查 1Panel 面板（网页管理界面）是不是只在私人网络里开门。\n'
      printf '为什么：面板在公网等于把管理后台挂在互联网上。\n'
      printf '你需要做什么：如提示公网可达，按屏幕步骤在面板设置里改绑定地址；没装 1Panel 会自动跳过。\n' ;;
    whitelist)
      printf '这一步做什么：定一份名单——私人网络里也只开放名单上的端口（端口可以理解为不同的门牌号）。\n'
      printf '为什么：就算私人网络里有设备出问题，能碰到的门也最少。\n'
      printf '你需要做什么：直接回车用推荐名单即可（已包含 SSH 和面板端口，不会锁死自己）。\n' ;;
    lock)
      printf '这一步做什么：锁网——关掉服务器对公网的全部入站（别人主动连进来的方向），只留私人网络。\n'
      printf '为什么：这是零公网端口的核心一步。\n'
      printf '你需要做什么：按提示确认；锁后必须用私人网络新开一个连接执行 confirm（确认）才算数，超时会自动恢复，不会把你锁死。\n' ;;
    cloudflared)
      printf '这一步做什么：安装并登录 cloudflared，建一条 Tunnel（隧道：服务器主动向外连出的一条通道）。\n'
      printf '为什么：公开网站靠这条隧道对外提供服务，不需要在服务器上开任何公网端口。\n'
      printf '你需要做什么：在浏览器里完成 Cloudflare 授权选域名；没有公开网站可以跳过这步。\n' ;;
    app)
      printf '这一步做什么：把一个公开网站接进隧道（ingress 就是隧道的转发规则：哪个域名转到本机哪个端口）。\n'
      printf '为什么：访客打开域名就能看到网站，服务器本身仍零公网端口。\n'
      printf '你需要做什么：输入域名和网站在本机的端口；没有公开网站直接跳过。管理面（SSH/面板）会被硬拦截，不会误公开。\n' ;;
    audit)
      printf '这一步做什么：最后体检——检查公网还有没有开着的门、管理面是不是只在私人网络。\n'
      printf '你需要做什么：看结论；再按提示从外部扫一遍端口确认。\n' ;;
  esac
}

# 全套回执（第四十四轮 L3，第四十五轮低危）：
# skipped/failed 列入未完成项退出码非零；
# not-needed（已确认不需要，含 panel 无面板自动
# 确认）不计未完成、单独明说。参数=未完成步名。
tsm_setup_receipt() {
  (($# == 0)) && return 0
  printf '[未完成] 全套配置未全部完成，未完成项：%s\n' "$*" >&2
  printf '说明：skipped/failed 步未达成目标；可选步确不需要时在步提示输入 n 记为已确认不需要。处理后重跑 tvm setup all 续跑，最终以 tvm audit + 外部端口扫描为准。\n' >&2
  return 1
}

tsm_setup_all() {
  tsm_require_root || return 1
  local step value rc
  local -a unfinished=() not_needed=()
  printf '== 零入站全套配置向导（0 基础主路径）==\n'
  printf '目标：管理面（SSH + 1Panel）只走 Tailscale 私人网络；公开应用走 Cloudflare Tunnel（隧道）；服务器零公网入站。\n'
  printf '一路回车用推荐默认值即可；只有危险确认需要输入 yes。报错不会退出向导：停在当前步，可重试、跳过，或输入 0 返回。进度自动保存，中断后重跑续上。\n'
  printf '不持有 Tailscale/Cloudflare 凭据，授权均由你浏览器完成。\n'
  tsm_setup_status
  for step in tailscale login sshd panel whitelist lock cloudflared app audit; do
    value=$(tsm_setup_state_get "$step" 2>/dev/null) || value=""
    if [[ $value == 'done' || $value == skipped ||
          $value == not-needed ]]; then
      if tsm_setup_step_verified "$step" "$value"; then
        printf '\n-- 步 %s 已完成（%s），跳过 --\n' "$step" "$value"
        if [[ $value == not-needed ]]; then
          not_needed+=("$step")
        elif [[ $value == skipped && $step == panel ]]; then
          # panel skipped 且回读确无面板=已确认不
          # 需要，自动转记 not-needed 不计未完成。
          tsm_setup_state_set "$step" not-needed
          not_needed+=("$step")
        elif [[ $value == skipped ]]; then
          unfinished+=("$step")
        fi
        continue
      fi
      printf '\n-- 步 %s 落盘为 %s 但回读校验不符，重做 --\n' \
        "$step" "$value"
    fi
    while :; do
      printf '\n-- 步 %s --\n' "$step"
      tsm_setup_step_intro "$step"
      if [[ $step != audit ]]; then
        # 步提示（第四十四轮 L2）：仅回车执行、
        # s 跳过、0 返回；其余输入提示重新选择，
        # 不执行这一步（此前任意输入都落到执行）。
        local prompt_done=0 optional=0
        case $step in panel|cloudflared|app) optional=1 ;; esac
        while ((prompt_done == 0)); do
          if ((optional)); then
            tsm_setup_ask '回车执行这一步，s 跳过（未完成），n 已确认不需要，输入 0 返回：' || {
              printf '输入结束，进度已保存；重跑 tvm setup all 续跑。\n'
              return 1; }
          else
            tsm_setup_ask '回车执行这一步，s 跳过，输入 0 返回：' || {
              printf '输入结束，进度已保存；重跑 tvm setup all 续跑。\n'
              return 1; }
          fi
          case $TSM_SETUP_ANSWER in
            '') prompt_done=1 ;;
            s|S)
              tsm_setup_state_set "$step" skipped
              unfinished+=("$step")
              printf '步 %s 已跳过（未完成，锁网/审计结论以实况为准）。\n' "$step"
              prompt_done=2 ;;
            n|N)
              if ((optional)); then
                tsm_setup_state_set "$step" not-needed
                not_needed+=("$step")
                printf '步 %s 已确认不需要（不计未完成）。\n' "$step"
                prompt_done=2
              else
                printf '[提示] 步 %s 不是可选步，还停在步 %s：回车执行，s 跳过，0 返回，请重新选择。\n' \
                  "$step" "$step" >&2
              fi ;;
            0)
              printf '已返回（进度已保存；重跑 tvm setup all 从这一步续跑）。\n'
              return 1 ;;
            *)
              printf '[提示] 没看懂输入 %s，还停在步 %s：回车执行，s 跳过，0 返回，请重新选择。\n' \
                "$(tsm_strip_ctrl "$TSM_SETUP_ANSWER")" "$step" >&2 ;;
          esac
        done
        ((prompt_done == 2)) && break
      fi
      rc=0
      tsm_setup_run_step "$step" || rc=$?
      if ((rc == 0)); then
        if [[ $step == panel && $TSM_SETUP_PANEL_SKIPPED == 1 ]]; then
          # 无面板证据自动确认不需要，不计未完成。
          tsm_setup_state_set "$step" not-needed
          not_needed+=("$step")
        else
          tsm_setup_state_set "$step" 'done'
        fi
        printf '步 %s 完成。\n' "$step"
        break
      elif [[ $step == lock ]] && ((rc == 2)); then
        # rc=2 待外部确认只属 lock 步；audit 等步
        # rc=2 是体检不合规，走失败重试/跳过口径。
        printf '向导暂停于步 %s（待外部确认），完成后重跑 tvm setup all 续跑。\n' \
          "$step"
        return 1
      else
        tsm_setup_state_set "$step" failed
        printf '[错误] 卡在步 %s（rc=%s），没有退出向导。\n' "$step" "$rc" >&2
        printf '怎么修：看上面最后一行原因处理（如完成浏览器授权、检查网络/服务状态）；回滚入口：锁网相关用 tvm unlock，配置类步已自动回滚原文件，救援控制台随时可进。\n' >&2
        local fail_done=0
        while ((fail_done == 0)); do
          tsm_setup_ask '输入 r 重试这一步，s 跳过（未完成），n 已确认不需要（可选步），输入 0 返回：' || {
            printf '输入结束，进度已保存；重跑 tvm setup all 续跑。\n'
            return 1; }
          case $TSM_SETUP_ANSWER in
            r|R|'') fail_done=1 ;;
            s|S)
              tsm_setup_state_set "$step" skipped
              unfinished+=("$step")
              printf '步 %s 已跳过（未完成）。\n' "$step"
              fail_done=2 ;;
            n|N)
              case $step in
                panel|cloudflared|app)
                  tsm_setup_state_set "$step" not-needed
                  not_needed+=("$step")
                  printf '步 %s 已确认不需要（不计未完成）。\n' "$step"
                  fail_done=2 ;;
                *) printf '[提示] 步 %s 不是可选步，还停在步 %s，请重新选择。\n' \
                     "$step" "$step" >&2 ;;
              esac ;;
            0)
              printf '已返回（进度已保存；重跑 tvm setup all 从这一步续跑）。\n'
              return 1 ;;
            *) printf '[提示] 没看懂，还停在步 %s，请重新选择。\n' "$step" >&2 ;;
          esac
        done
        ((fail_done == 2)) && break
        continue
      fi
    done
  done
  printf '\n'
  tsm_setup_status
  if ((${#not_needed[@]} > 0)); then
    printf '已确认不需要（不计未完成）：%s\n' "${not_needed[*]}"
  fi
  if ((${#unfinished[@]} > 0)); then
    tsm_setup_receipt "${unfinished[@]}"
    return 1
  fi
  printf '全套配置完成（每步均已完成并回读校验）。最终以 tvm audit 结论 + 外部端口扫描为准；真机未验项见 README。\n'
  return 0
}
# --- tailnet 端口白名单 + ACL 模板 ---

# 生成 Tailscale ACL 模板（按设备标签/端口最小权限）：
# 只打印供用户粘贴到后台 Access Controls，不持凭据、
# 不调用 API。$1=端口集（空用生效集/SSH+面板示例）。
tsm_setup_acl_template() { # [端口集]
  local ports=${1:-} p first=1
  # effective 失败不吞错（第四十六轮低危）：畸形
  # 生效集不得静默回退 SSH 示例集生成 ACL。
  if (($# == 0)); then
    ports=$(tsm_tailnet_ports_effective) || return 1
  fi
  [[ -n $ports ]] || ports="${TSM_SSH_PORT:-22}"
  printf 'Tailscale ACL 模板（粘贴到 https://login.tailscale.com/admin/acls 的 Access Controls，按你的标签/用户调整 src）：\n'
  printf '{\n  "tagOwners": {\n    "tag:vps": ["autogroup:admin"],\n    "tag:admin-device": ["autogroup:admin"]\n  },\n'
  printf '  "acls": [\n    {\n      "action": "accept",\n'
  printf '      "src": ["tag:admin-device"],\n      "dst": ["tag:vps:'
  for p in $ports; do
    ((first)) || printf ','
    printf '%s' "$p"
    first=0
  done
  printf '"]\n    }\n  ],\n'
  printf '  "ssh": [\n    {\n      "action": "check",\n'
  printf '      "src": ["tag:admin-device"],\n      "dst": ["tag:vps"],\n'
  printf '      "users": ["autogroup:nonroot", "root"]\n    }\n  ]\n}\n'
  printf '说明：给本机打 tag:vps、给管理设备打 tag:admin-device 后生效；端口集与本机白名单一致（%s）。本项目不持有 API key，不代提交 ACL。\n' \
    "$ports"
  # 逐端口列出便于核对（JSON dst 为逗号集）
  for p in $ports; do printf '  允许端口："%s"\n' "$p"; done
}

# 白名单步：录入端口集 -> 校验含 SSH -> 写 tvm.conf
# -> 打印 ACL 模板。已锁定时只写配置不改已锁规则，
# 生效须 unlock->lock pending/confirm（防锁死流程）。
tsm_setup_whitelist() {
  tsm_require_root || return 1
  local current ports guard
  # effective 失败明说原因并停（第四十六轮低危），
  # 不把畸形集显示成空（全端口）继续录入。
  current=$(tsm_tailnet_ports_effective) || {
    printf '[错误] 生效白名单集读取失败（见上），拒绝继续录入；经救援控制台核查后 tvm unlock/重新 lock。\n' >&2
    return 1
  }
  printf 'tailnet 端口白名单：锁网后 tailnet 来源只放行列出的 TCP 端口（INPUT+FORWARD），其余 DROP。\n'
  printf '默认空=旧形态（tailnet 全端口）；开启后 UDP tailnet 服务不放行（DHCP/ICMPv6 必需集不变）。\n'
  # 实际 SSH 端口交叉核对（第四十四轮 M4）：默认
  # 集并入 sshd 实际监听端口，校验缺实际端口
  # fail-closed；实际读不到明说未核实、按配置
  # TSM_SSH_PORT 校验，不冒充已核对。
  local actual_ssh
  actual_ssh=$(tsm_setup_sshd_actual_ports)
  printf '防锁死：必须包含 SSH 端口 %s%s；established 保护当前会话；变更只经 unlock->lock 的 pending/confirm 生效。\n' \
    "${TSM_SSH_PORT:-22}" \
    "$([[ -n $actual_ssh ]] && printf ' 与 sshd 实际监听端口 %s' "$actual_ssh")"
  # socket rc=2 口径与 lock 一致（第四十六轮
  # 低危）：非空集拒绝写入（可能缺实际 SSH
  # 端口），all/空集全端口不挡 SSH、警告放行；
  # 判定在录入选集后，见下方。
  if [[ -z $actual_ssh ]]; then
    printf '[警告] sshd 实际监听端口未核实（socket/sshd -T/实际监听均读不到），白名单仅按配置 TSM_SSH_PORT=%s 校验；锁网前请人工确认 SSH 实际端口在白名单内。\n' \
      "${TSM_SSH_PORT:-22}" >&2
  fi
  printf '当前生效集：%s\n' "${current:-空（全端口）}"
  local default_ports="${TSM_SSH_PORT:-22} $actual_ssh" _pp
  local panel_known
  panel_known=$(tsm_setup_panel_known_ports)
  for _pp in $panel_known; do
    default_ports+=" $_pp"
  done
  local _panel_reason=""
  if tsm_setup_panel_evidence >/dev/null; then
    _panel_reason=$(tsm_setup_panel_config_unrecognized)
  fi
  if [[ -z $panel_known || -n $_panel_reason ]] &&
     tsm_setup_panel_evidence >/dev/null; then
    printf '[警告] 检测到 1Panel 安装证据但面板端口未核实（配置不可信/读不到，杂端口不采信），推荐默认不含不可信配置端口，锁网后面板可能打不开。%s请启动面板或核对配置后重跑本步。\n' \
      "${_panel_reason:+$_panel_reason。}" >&2
  fi
  default_ports=$(tsm_tailnet_ports_normalize "$default_ports")
  printf '推荐默认（直接回车）：%s（SSH 实际/配置端口 + 已知 1Panel 端口）\n' \
    "$default_ports"
  # 纯空格答案不等同回车/all（第四十七轮低危，
  # 第四十八轮留步）：normalize 后为空曾被当
  # all 全端口落盘；空格输入留在本步重新输入，
  # 不踢回菜单/不退出向导，EOF/0 才离开本步。
  # 两侧空格的 all/端口表修剪后认。0 语义
  # （第四十九轮低危）：恰输 0 取消本步不写
  # 配置，含 0 的端口表/非法端口/缺 SSH 端口
  # 留在本步明说原因重新输入，只有 0/EOF 离开。
  local trimmed_answer=""
  while :; do
    tsm_setup_ask "输入白名单端口（空格分隔，回车=推荐默认 $default_ports；输 all=全端口旧形态，0 取消）：" ||
      return 1
    trimmed_answer=$TSM_SETUP_ANSWER
    trimmed_answer=${trimmed_answer#"${trimmed_answer%%[![:space:]]*}"}
    trimmed_answer=${trimmed_answer%"${trimmed_answer##*[![:space:]]}"}
    if [[ -n $TSM_SETUP_ANSWER && -z $trimmed_answer ]]; then
      printf '[提示] 输入为空格：空格不等同回车（推荐默认）或 all（全端口），还在本步，请重新输入端口、all、直接回车或输 0 取消。\n' >&2
      continue
    fi
    if [[ $trimmed_answer == 0 ]]; then
      printf '已取消白名单录入，未写入配置。\n' >&2
      return 1
    fi
    if [[ -z $trimmed_answer ]]; then
      ports=$default_ports
    elif [[ $trimmed_answer == all ]]; then
      ports=""
    else
      ports=$(tsm_tailnet_ports_normalize "$trimmed_answer")
    fi
    if tsm_setup_sshd_socket_unverified && [[ -n $ports ]]; then
      printf '[错误] ssh.socket 解析 rc=2，sshd 实际监听端口未核实，白名单可能缺实际 SSH 端口，拒绝写入（fail-closed）。还在本步：请人工核查 ssh.socket 配置后重试，或输 all/0。\n' >&2
      continue
    fi
    if ! tsm_tailnet_ports_validate "$ports"; then
      printf '[错误] 白名单 %s 无效：须为 TCP 端口（0 不是端口）且包含 SSH 端口 %s，拒绝写入（防锁死管理通道）。还在本步，请重新输入端口、all、直接回车或输 0 取消。\n' \
        "$(tsm_strip_ctrl "$ports")" "${TSM_SSH_PORT:-22}" >&2
      continue
    fi
    if ! tsm_setup_whitelist_covers_actual "$ports"; then
      printf '[错误] 白名单 %s 缺 sshd 实际监听端口（实际 %s），锁网后 SSH 管理通道将被白名单挡住，拒绝写入（fail-closed）。还在本步，请把实际端口加入白名单，或输 0 取消后修正 TSM_SSH_PORT 与 sshd 配置一致再重试。\n' \
        "$(tsm_strip_ctrl "$ports")" "$actual_ssh" >&2
      continue
    fi
    break
  done
  if tsm_setup_sshd_socket_unverified; then
    printf '[警告] ssh.socket 解析 rc=2，sshd 实际监听端口未核实；白名单为空（全端口）不挡 SSH，与 lock 空集口径一致放行，但 SSH 绑定本身未核实，请人工核查 ssh.socket。\n' >&2
  fi
  printf '将写入 %s：TSM_TAILNET_PORTS=%s\n' "$TSM_CONF" "$ports"
  guard=$(tsm_guard_status 2>/dev/null) || guard=unknown
  local effective_before=""
  effective_before=$(tsm_tailnet_ports_effective) || {
    printf '[错误] 生效白名单集读取失败（见上），拒绝写入配置。\n' >&2
    return 1
  }
  if [[ $guard == confirmed || $guard == pending || \
        $guard == rollback-failed ]]; then
    printf '[警告] 当前已锁网（%s）：写入配置不改已锁规则（生效集 %s）；新白名单未生效，须 unlock 后重新 lock（pending/confirm）才生效。\n' \
      "$guard" "${effective_before:-空（全端口）}"
  fi
  tsm_setup_confirm '确认写入白名单配置？' || {
    printf '已取消，未写入。\n' >&2; return 1; }
  local dir tmp
  dir=$(dirname "$TSM_CONF")
  mkdir -p "$dir" || return 1
  tsm_setup_backup_file "$TSM_CONF" || return 1
  tmp=$(mktemp "$dir/.tvm-conf.XXXXXX") || return 1
  if [[ -f $TSM_CONF ]]; then
    grep -vE '^[[:space:]]*TSM_TAILNET_PORTS[[:space:]]*=' "$TSM_CONF" >"$tmp" || true
  fi
  printf 'TSM_TAILNET_PORTS=%s\n' "$ports" >>"$tmp"
  chmod 600 "$tmp" || { rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$TSM_CONF" || return 1
  # shellcheck disable=SC2034 # 同进程后续步/审计读配置值
  TSM_TAILNET_PORTS=$ports
  printf '白名单已写入配置：%s（锁网时落 guard 状态，repair/bootcheck 按状态集重应用）\n' \
    "${ports:-空（全端口）}"
  tsm_setup_acl_template "$ports"
  # 已锁改集不假完成（第四十五轮 M3′）：配置已
  # 落盘但生效集仍是 guard 状态集，不一致时非零
  # 退出并明说须 unlock->lock，向导回执列未完成。
  case $guard in
    pending|confirmed|rollback-failed)
      if [[ $ports != "$effective_before" ]]; then
        printf '[未生效] 当前已锁网（%s），新白名单 %s 仅写入配置、未生效；生效集仍为 %s。须经救援控制台确认后 unlock，再重新 lock（pending/confirm）才生效。\n' \
          "$guard" "${ports:-空（全端口）}" \
          "${effective_before:-空（全端口）}" >&2
        return 1
      fi
      printf '新白名单与当前生效集一致，已锁规则无需变更。\n' ;;
  esac
}
