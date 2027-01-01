#!/usr/bin/env -S -u BASH_ENV -u ENV -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT -u LD_DEBUG -u LD_TRACE_LOADED_OBJECTS -u PYTHONPATH -u PYTHONHOME -u SHELLOPTS -u BASHOPTS PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash --posix
# shellcheck shell=bash
# 入口净化（第四十八轮 M-A′，第四十九轮
# M-A1）：生产模式 env -i 自重 exec 一次封死
# 整类冒充/改向——导出函数（含 set/builtin/
# exec/command/dirname/stat/cd/pwd）、PATH
# 前置 fake 工具、LD_*/BASH_ENV/PYTHON*，以
# 及全部直调命令（systemd-run/iptables/nft/
# ss/ip/awk/grep/date/stat/sha256sum/flock/
# getent 等）的环境改向变量（XTABLES_
# LOCKFILE/TZ/GLIBC_TUNABLES/MALLOC_*/
# OPENSSL_CONF/NLSPATH/LOCPATH 等）一律不进
# 本进程后续与任何子进程，不再逐变量枚举。
# 白名单只保留 PATH/HOME/LANG/LC_ALL/TMPDIR
# 钉死值、SSH_CONNECTION/SUDO_USER（confirm
# 新连接核对）与 TSM_* 路径变量（后续信任检
# 查把关）；PWD/SHLVL/_ 为 bash 自带变量，不
# 保留也不判脏。环境转储以 NUL 分隔解析
# （/proc/self/environ 逐条 builtin read -d
# ''，无 /proc 时 env -0 同口径）：值含换行
# （含换行 cwd 的 PWD）是一条完整条目，不再
# 被行解析拆成假条目判脏、保留后重演死循
# 环；重复 env 条目（同名多条，bash 取末值
# 与其他消费者口径不一）一律判脏重 exec 折
# 叠为单一白名单，歧义消除。keep 值控制字
# 符校验：SSH_CONNECTION/SUDO_USER 含控制
# 字符丢弃（不保留伪造连接信息），TSM_* 路
# 径变量含控制字符直接拒绝运行（路径不可
# 信不降级猜测），HOME 含控制字符不保留。
# 判定段只用关键字、参数展开与绝对路径命令
# （env/realpath/awk/grep/kill/printf），不
# 调用任何可被导出函数冒充的裸名命令；
# hostile 预扫描（BASH_ENV 与 exec/builtin/
# exit/command 导出函数）经绝对路径 awk 读
# /proc/self/environ 完成——builtin 本身可
# 能已被冒充时，判定不能依赖 builtin read
# 自证清白；hostile 时子进程以绝对路径
# env -i 跑完后父进程 kill -KILL 自杀终止
# （TERM 可被 trap 忽略、exit 可被函数冒充
# 返回，KILL 不可捕获），绝不继续执行脚本
# 剩余部分，退出码为 137 不保留子进程码，
# 明说。shebang/wrapper 以 env -S 剥
# BASH_ENV/LD_* 并钉 PATH、bash --posix 使
# 特殊 builtin（set/unset/exec/exit/trap/
# export）不可被导出函数冒充。边界明说：直
# 跑 bash 脚本（非 shebang/wrapper）且
# BASH_ENV/LD_PRELOAD 已被毒化时，其加载发
# 生在脚本首行之前、无从撤销，自重 exec 只
# 保证后续进程干净；经 tvm wrapper/shebang
# 执行则在 bash 启动前即剥离。解释器进程边
# 界（第四十九轮 M-A2）：shebang 的解释器本
# 体（/usr/bin/env）由内核以调用者环境启
# 动，其 ld.so 环境（LD_PRELOAD/LD_AUDIT/
# LD_TRACE_LOADED_OBJECTS，后者使 ld.so 打
# 印库清单后以 rc0 退出、脚本根本不运行的
# 假成功）在 env 解析 -u 参数之前即已作用，
# 脚本无从剥离——与直跑 bash 边界同级，不
# 在剥离范围；依赖 sudo env_delete（sudo
# 默认剥 LD_*）或 systemd 干净环境启动，调
# 用者环境已毒化解释器时不宣称防住。代码能
# 收的已收（第五十轮低危）：shebang PATH 缩
# 短为系统四目录（判定段只用绝对路径命令，
# env -i 白名单 PATH 仍全集），长度内同时
# -u LD_DEBUG 与 LD_TRACE_LOADED_OBJECTS
# 护住 bash 本体。
# 测试模式（状
# 态目录规范化后在 /tmp 或 /var/tmp 下，判
# 定只用绝对路径 realpath）保留 stub 覆盖，
# 不自重 exec。
_tsm_entry_test=0
case ${TSM_TEST_MODE:-} in
  1)
    case ${TSM_STATE:-} in
      /*)
        _tsm_entry_rp=""
        if [[ -x /usr/bin/realpath ]]; then
          _tsm_entry_rp=/usr/bin/realpath
        elif [[ -x /bin/realpath ]]; then
          _tsm_entry_rp=/bin/realpath
        fi
        if [[ -n $_tsm_entry_rp ]]; then
          _tsm_entry_sc=$("$_tsm_entry_rp" -m -- "$TSM_STATE" 2>/dev/null)
          _tsm_entry_t1=$("$_tsm_entry_rp" -m -- /tmp 2>/dev/null)
          _tsm_entry_t2=$("$_tsm_entry_rp" -m -- /var/tmp 2>/dev/null)
          case $_tsm_entry_sc in
            "$_tsm_entry_t1"/*|"$_tsm_entry_t2"/*)
              _tsm_entry_test=1 ;;
          esac
        fi
        ;;
    esac
    ;;
esac
if [[ $_tsm_entry_test -eq 0 ]]; then
  _tsm_entry_env=""
  if [[ -x /usr/bin/env ]]; then
    _tsm_entry_env=/usr/bin/env
  elif [[ -x /bin/env ]]; then
    _tsm_entry_env=/bin/env
  fi
  _tsm_entry_kill=""
  if [[ -x /bin/kill ]]; then
    _tsm_entry_kill=/bin/kill
  elif [[ -x /usr/bin/kill ]]; then
    _tsm_entry_kill=/usr/bin/kill
  fi
  _tsm_entry_printf=""
  if [[ -x /usr/bin/printf ]]; then
    _tsm_entry_printf=/usr/bin/printf
  elif [[ -x /bin/printf ]]; then
    _tsm_entry_printf=/bin/printf
  fi
  if [[ -z $_tsm_entry_env ]]; then
    if [[ -n $_tsm_entry_printf ]]; then
      "$_tsm_entry_printf" \
        '[错误] 未找到 /usr/bin/env 或 /bin/env，无法净化入口环境，拒绝运行。\n' >&2
    fi
    if [[ -n $_tsm_entry_kill ]]; then
      "$_tsm_entry_kill" -KILL $$
    fi
    exit 1
  fi
  # hostile 预扫描 + 重复 keep 名 + TSM_* 控制
  # 字符（第四十九轮 M-A1）：绝对路径 awk 以
  # NUL 为记录分隔读 /proc/self/environ，只
  # 输出分类码不输出值。awk 缺失时退绝对路
  # 径 grep 查 env 转储行首 hostile 名（值含
  # 换行伪造行首只会误判 hostile 走子进程+
  # KILL，fail-closed 不假干净）；两者皆缺失
  # 拒绝运行，不靠可能被冒充的 builtin 自证。
  _tsm_entry_hostile=0
  _tsm_entry_dup_ssh=0
  _tsm_entry_dup_sudo=0
  _tsm_entry_tsm_bad=0
  _tsm_entry_scan=""
  _tsm_entry_awk=""
  if [[ -x /usr/bin/awk ]]; then
    _tsm_entry_awk=/usr/bin/awk
  elif [[ -x /bin/awk ]]; then
    _tsm_entry_awk=/bin/awk
  fi
  if [[ -n $_tsm_entry_awk && -r /proc/self/environ ]]; then
    _tsm_entry_scan=$("$_tsm_entry_awk" '
      BEGIN { RS = "\0" }
      {
        eq = index($0, "=")
        if (eq == 0) next
        name = substr($0, 1, eq - 1)
        value = substr($0, eq + 1)
        seen[name]++
        if (name == "BASH_ENV" ||
            name == "BASH_FUNC_exec%%" ||
            name == "BASH_FUNC_builtin%%" ||
            name == "BASH_FUNC_exit%%" ||
            name == "BASH_FUNC_command%%") hostile = 1
        if (name == "SSH_CONNECTION" && seen[name] > 1)
          dup_ssh = 1
        if (name == "SUDO_USER" && seen[name] > 1)
          dup_sudo = 1
        if ((name == "TSM_STATE" || name == "TSM_CONF" ||
             name == "TSM_LOG" || name == "TSM_LOCK" ||
             name == "TSM_GUARD_STATE" ||
             name == "TSM_FW_SNAPSHOT" ||
             name == "TSM_TRUST_FILE" ||
             name == "TSM_CLOUDFLARED_CONF") &&
            value ~ /[[:cntrl:]]/) tsm_bad = 1
      }
      END {
        if (hostile) print "hostile"
        if (dup_ssh) print "dup-ssh"
        if (dup_sudo) print "dup-sudo"
        if (tsm_bad) print "tsm-bad"
      }' /proc/self/environ 2>/dev/null)
  else
    _tsm_entry_grep=""
    if [[ -x /usr/bin/grep ]]; then
      _tsm_entry_grep=/usr/bin/grep
    elif [[ -x /bin/grep ]]; then
      _tsm_entry_grep=/bin/grep
    fi
    if [[ -n $_tsm_entry_grep ]]; then
      if "$_tsm_entry_env" 2>/dev/null |
          "$_tsm_entry_grep" -qE \
            '^(BASH_ENV|BASH_FUNC_(exec|builtin|exit|command)%%)='; then
        _tsm_entry_scan=hostile
      fi
    else
      if [[ -n $_tsm_entry_printf ]]; then
        "$_tsm_entry_printf" \
          '[错误] 未找到 awk/grep，无法核查入口环境冒充，拒绝运行。\n' >&2
      fi
      if [[ -n $_tsm_entry_kill ]]; then
        "$_tsm_entry_kill" -KILL $$
      fi
      exit 1
    fi
  fi
  case $_tsm_entry_scan in
    *hostile*) _tsm_entry_hostile=1 ;;
  esac
  case $_tsm_entry_scan in
    *dup-ssh*) _tsm_entry_dup_ssh=1 ;;
  esac
  case $_tsm_entry_scan in
    *dup-sudo*) _tsm_entry_dup_sudo=1 ;;
  esac
  case $_tsm_entry_scan in
    *tsm-bad*) _tsm_entry_tsm_bad=1 ;;
  esac
  # TSM_* 控制字符拒绝（bash 变量口径与逐条
  # 口径任一命中即拒；exit 可能被冒充，拒绝
  # 以 KILL 兜底保证不继续执行）
  for _tsm_entry_v in "${TSM_STATE:-}" "${TSM_CONF:-}" \
      "${TSM_LOG:-}" "${TSM_LOCK:-}" \
      "${TSM_GUARD_STATE:-}" "${TSM_FW_SNAPSHOT:-}" \
      "${TSM_TRUST_FILE:-}" \
      "${TSM_CLOUDFLARED_CONF:-}"; do
    case $_tsm_entry_v in
      *[[:cntrl:]]*) _tsm_entry_tsm_bad=1 ;;
    esac
  done
  if [[ $_tsm_entry_tsm_bad -eq 1 ]]; then
    if [[ -n $_tsm_entry_printf ]]; then
      "$_tsm_entry_printf" \
        '[错误] TSM_* 路径变量含控制字符，路径不可信，拒绝运行。请清除含换行/制表等控制字符的 TSM_* 环境变量后重跑。\n' >&2
    fi
    if [[ $_tsm_entry_hostile -eq 1 &&
          -n $_tsm_entry_kill ]]; then
      "$_tsm_entry_kill" -KILL $$
    fi
    exit 1
  fi
  # keep 白名单构造（值校验后才保留）
  _tsm_entry_home=/root
  if [[ ${EUID:-1} -ne 0 ]]; then
    case ${HOME:-} in
      /*)
        case $HOME in
          *[[:cntrl:]]*) ;;
          *) _tsm_entry_home=$HOME ;;
        esac
        ;;
    esac
  fi
  _tsm_entry_keep=(
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    "HOME=$_tsm_entry_home"
    "LANG=C.UTF-8"
    "LC_ALL=C.UTF-8"
    "TMPDIR=/tmp"
  )
  if [[ $_tsm_entry_dup_ssh -eq 0 ]]; then
    case ${SSH_CONNECTION:-} in
      ?*)
        case $SSH_CONNECTION in
          *[[:cntrl:]]*) ;;
          *) _tsm_entry_keep+=("SSH_CONNECTION=$SSH_CONNECTION") ;;
        esac
        ;;
    esac
  fi
  if [[ $_tsm_entry_dup_sudo -eq 0 ]]; then
    case ${SUDO_USER:-} in
      ?*)
        case $SUDO_USER in
          *[[:cntrl:]]*) ;;
          *) _tsm_entry_keep+=("SUDO_USER=$SUDO_USER") ;;
        esac
        ;;
    esac
  fi
  case ${TSM_TEST_MODE:-} in
    1) _tsm_entry_keep+=("TSM_TEST_MODE=1") ;;
  esac
  case ${TSM_STATE:-} in
    ?*) _tsm_entry_keep+=("TSM_STATE=$TSM_STATE") ;;
  esac
  case ${TSM_CONF:-} in
    ?*) _tsm_entry_keep+=("TSM_CONF=$TSM_CONF") ;;
  esac
  case ${TSM_LOG:-} in
    ?*) _tsm_entry_keep+=("TSM_LOG=$TSM_LOG") ;;
  esac
  case ${TSM_LOCK:-} in
    ?*) _tsm_entry_keep+=("TSM_LOCK=$TSM_LOCK") ;;
  esac
  case ${TSM_GUARD_STATE:-} in
    ?*) _tsm_entry_keep+=("TSM_GUARD_STATE=$TSM_GUARD_STATE") ;;
  esac
  case ${TSM_FW_SNAPSHOT:-} in
    ?*) _tsm_entry_keep+=("TSM_FW_SNAPSHOT=$TSM_FW_SNAPSHOT") ;;
  esac
  case ${TSM_TRUST_FILE:-} in
    ?*) _tsm_entry_keep+=("TSM_TRUST_FILE=$TSM_TRUST_FILE") ;;
  esac
  case ${TSM_CLOUDFLARED_CONF:-} in
    ?*) _tsm_entry_keep+=("TSM_CLOUDFLARED_CONF=$TSM_CLOUDFLARED_CONF") ;;
  esac
  if [[ $_tsm_entry_hostile -eq 1 ]]; then
    # exec/builtin/exit 可能已被导出函数/BASH_ENV
    # 冒充：子进程以绝对路径 env -i 跑完后父
    # 进程 kill -KILL 自杀终止，绝不继续执行
    # 脚本剩余部分（毒化环境下退出码 137 不
    # 保留子进程码，明说）。
    "$_tsm_entry_env" -i "${_tsm_entry_keep[@]}" \
      /bin/bash --posix "${BASH_SOURCE[0]}" "$@"
    if [[ -n $_tsm_entry_kill ]]; then
      "$_tsm_entry_kill" -KILL $$
    fi
    exit 1
  fi
  # NUL 分隔逐条判脏（第四十九轮 M-A1）：
  # /proc/self/environ 为初始环境逐条原文
  # （含重复条目与非法名）；无 /proc 时
  # env -0 转储当前导出环境同口径解析。
  _tsm_entry_dirty=0
  _tsm_entry_seen=" "
  _tsm_entry_fd=""
  if [[ -r /proc/self/environ ]]; then
    exec {_tsm_entry_fd}</proc/self/environ
  else
    exec {_tsm_entry_fd}< <("$_tsm_entry_env" -0)
  fi
  while IFS= builtin read -r -d '' _tsm_entry_item \
      <&"$_tsm_entry_fd"; do
    case $_tsm_entry_item in
      *=*) ;;
      *) _tsm_entry_dirty=1; continue ;;
    esac
    _tsm_entry_name=${_tsm_entry_item%%=*}
    _tsm_entry_value=${_tsm_entry_item#*=}
    case $_tsm_entry_name in
      ''|[0-9]*|*[!A-Za-z0-9_]*)
        _tsm_entry_dirty=1; continue ;;
    esac
    case $_tsm_entry_seen in
      *" $_tsm_entry_name "*)
        _tsm_entry_dirty=1 ;;
      *)
        _tsm_entry_seen+="$_tsm_entry_name " ;;
    esac
    case $_tsm_entry_item in
      PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin|LANG=C.UTF-8|LC_ALL=C.UTF-8|TMPDIR=/tmp|\
      PWD=/*|SHLVL=*|_=*|TSM_TEST_MODE=1)
        ;;
      HOME=/root)
        ;;
      HOME=/*)
        if [[ ${EUID:-1} -eq 0 ]]; then
          _tsm_entry_dirty=1
        else
          case $_tsm_entry_value in
            *[[:cntrl:]]*) _tsm_entry_dirty=1 ;;
          esac
        fi
        ;;
      SSH_CONNECTION=*|SUDO_USER=*)
        case $_tsm_entry_value in
          *[[:cntrl:]]*) _tsm_entry_dirty=1 ;;
        esac
        ;;
      TSM_STATE=*|TSM_CONF=*|TSM_LOG=*|TSM_LOCK=*|\
      TSM_GUARD_STATE=*|TSM_FW_SNAPSHOT=*|\
      TSM_TRUST_FILE=*|TSM_CLOUDFLARED_CONF=*)
        # 控制字符已在预扫描拒绝，此处合法保留
        ;;
      *)
        _tsm_entry_dirty=1
        ;;
    esac
  done
  exec {_tsm_entry_fd}<&-
  if [[ $_tsm_entry_dirty -eq 1 ]]; then
    # shellcheck disable=SC2093 # exec 失败兜底 KILL 有意保留
    exec "$_tsm_entry_env" -i "${_tsm_entry_keep[@]}" \
      /bin/bash --posix "${BASH_SOURCE[0]}" "$@"
    # exec 失败（非 posix 直调）不继续毒化执行
    if [[ -n $_tsm_entry_kill ]]; then
      "$_tsm_entry_kill" -KILL $$
    fi
    exit 1
  fi
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  LANG=C.UTF-8
  LC_ALL=C.UTF-8
  TMPDIR=/tmp
  if [[ ${EUID:-1} -eq 0 ]]; then
    HOME=/root
  fi
  export PATH LANG LC_ALL TMPDIR HOME
fi
unset _tsm_entry_test _tsm_entry_rp _tsm_entry_sc \
  _tsm_entry_t1 _tsm_entry_t2 _tsm_entry_env \
  _tsm_entry_kill _tsm_entry_printf _tsm_entry_awk \
  _tsm_entry_grep _tsm_entry_scan _tsm_entry_dirty \
  _tsm_entry_hostile _tsm_entry_dup_ssh \
  _tsm_entry_dup_sudo _tsm_entry_tsm_bad \
  _tsm_entry_v _tsm_entry_home _tsm_entry_keep \
  _tsm_entry_seen _tsm_entry_fd _tsm_entry_item \
  _tsm_entry_name _tsm_entry_value
set -Eeuo pipefail
builtin set +x
for _tsm_f in $(builtin compgen -A function); do
  builtin unset -f "$_tsm_f"
done
unset _tsm_f
for _tsm_v in $(builtin compgen -e); do
  case $_tsm_v in
    LD_*|DYLD_*|PYTHON*|BASH_FUNC_*) builtin unset "$_tsm_v" ;;
  esac
done
unset _tsm_v
builtin unset BASH_ENV ENV CDPATH GLOBIGNORE POSIXLY_CORRECT

# 脚本目录以参数展开求得（第四十八轮 M-A′）：
# 不调用外部目录名工具，PATH 改向无从下手。
_tsm_src=${BASH_SOURCE[0]}
case $_tsm_src in
  */*)
    _tsm_dir=${_tsm_src%/*}
    [[ -n $_tsm_dir ]] || _tsm_dir=/
    ;;
  *) _tsm_dir=. ;;
esac
unset _tsm_src
_tsm_dir=$(cd -- "$_tsm_dir" && pwd -P)

# 入口自校验（先验后载）：直接 bash scripts/tvm-manager.sh 也 fail-closed。
# 测试模式判定与 tvm-common.sh 一致：状态目录规范化后须在 /tmp 或
# /var/tmp 之下，TMPDIR 不参与判定。无 realpath 时按生产模式处理。
# 测试模式判定只用绝对路径 realpath（第四十
# 七轮 M-A′）：PATH 可被调用者改向，fake
# realpath 谎报状态目录在 /tmp 下即可关掉全部
# 信任检查；无系统 realpath 按生产模式。
_tsm_realpath_bin=""
if [[ -x /usr/bin/realpath ]]; then
  _tsm_realpath_bin=/usr/bin/realpath
elif [[ -x /bin/realpath ]]; then
  _tsm_realpath_bin=/bin/realpath
fi
_tsm_test_mode_ok() {
  [[ ${TSM_TEST_MODE:-0} == 1 ]] || return 1
  [[ -n $_tsm_realpath_bin ]] || return 1
  local state=${TSM_STATE:-/var/lib/tailscale-vps-manager}
  [[ $state == /* ]] || return 1
  local state_canon root root_canon
  state_canon=$("$_tsm_realpath_bin" -m -- "$state" 2>/dev/null) || return 1
  for root in /tmp /var/tmp; do
    root_canon=$("$_tsm_realpath_bin" -m -- "$root" 2>/dev/null) || continue
    [[ $state_canon == "$root_canon"/* ]] && return 0
  done
  return 1
}
if ! _tsm_test_mode_ok; then
  for _f in "$_tsm_dir/tvm-manager.sh" "$_tsm_dir/tvm-common.sh" "$_tsm_dir/lib/trust.sh"; do
    _p=$_f
    [[ -f $_p && ! -L $_p ]] || { echo "[错误] $_f 不存在或是符号链接，拒绝运行。" >&2; exit 1; }
    while :; do
      [[ ! -L $_p ]] || { echo "[错误] $_p 是符号链接，拒绝运行。" >&2; exit 1; }
      _owner=$(stat -c '%u' -- "$_p" 2>/dev/null) || exit 1
      _mode=$(stat -c '%a' -- "$_p" 2>/dev/null) || exit 1
      if [[ $_owner != 0 ]] || (( (8#$_mode & 8#022) != 0 )); then
        echo "[错误] $_p 不是 root 所有或可被他人写入；请将仓库放到 /opt 下（root 所有、755）。" >&2
        exit 1
      fi
      [[ $_p != / ]] || break
      _p=${_p%/*}
      [[ -n $_p ]] || _p=/
    done
  done
  unset _f _p _owner _mode
fi
unset -f _tsm_test_mode_ok
# shellcheck source=tvm-common.sh
source "$_tsm_dir/tvm-common.sh"

tsm_usage() {
  cat <<EOF
tailscale-vps-manager $TSM_VERSION_LABEL —— VPS 零公网端口管理器

用法：tvm [子命令]
  （无参数）        进入菜单
  status            综合状态体检（Tailscale/隧道/WebDAV/vhm）
  tailscale [status|install|login|hostname <名>|set <选项> <on|off>|key-expiry|reauth|logout|down]
  tailscale exit-node [status|on|off]   本机出口通告（后台批准、客户端自行选择）
                    Tailscale 状态 / 安装（tailscale install）/ 登录配置向导（不持有账号凭据，浏览器授权）
  setup [all|status|tailscale|sshd|panel|whitelist|cloudflared|app]
                    零入站全套配置向导（可中断续跑）
  audit             公网监听审计（有暴露退出码 2）
  lock [--dry-run] [--yes-i-have-rescue-console]
                    锁网：仅 tailnet 入站 + 默认 DROP（确认+超时回滚）
  confirm           确认锁网生效（须 root 经 tailnet 实连；sudo 时用 --preserve-env=SSH_CONNECTION）
  repair            修复 confirmed/pending 的开机 unit 与漂移规则（不代替 confirm）
  unlock [--dry-run] 解锁并恢复锁网前快照
  uninstall [--yes] 卸载本项目落盘物（锁定中拒绝，先 unlock）
  tunnel [status|install|login|create <名>|ingress-add <域名> <本地端口>|ingress-remove <域名>|ingress-list|service <start|stop|status>]
                    Cloudflare Tunnel 状态 / 安装配置 / 公开应用 ingress
  webdav [plan|check] WebDAV 状态 / 部署计划 / 数据目录内容检查
  vhm               vhm 联动只读校验（SSH/面板绑定）
  update [--check|status]  检查签名发布版；yes 更新、0 跳过
  version           显示版本
  help              本帮助

安装：仓库放 /opt/tailscale-vps-manager（root 所有、755），
  sudo bash /opt/tailscale-vps-manager/run.sh 安装全局命令 tvm；
  配置 /etc/tailscale-vps-manager/tvm.conf（600）。
  首次流程：tvm status -> tvm audit -> tvm lock --dry-run
  -> tvm lock -> 经 tailnet 新连接 tvm confirm。
EOF
}

# version 输出（第二十九轮低危）：首行保持精确
# 格式，第二行 experimental 标注；VERSION 畸形
# 时 stderr 明说且退出码 1，不假报。
tsm_print_version() {
  printf 'tailscale-vps-manager %s\n' "$TSM_VERSION"
  printf 'channel: %s（预发布，未真机验证）\n' \
    "$TSM_RELEASE_CHANNEL"
  if [[ $TSM_VERSION == unknown ]]; then
    printf '[警告] VERSION 文件缺失或畸形，版本未知。\n' >&2
    return 1
  fi
  return 0
}

# help/version 不依赖配置与模块，坏配置也挡不住（低危修复）；
# 多余参数仍报错，不静默忽略。
case ${1:-} in
  help|--help|-h)
    if (($# > 1)); then printf '[错误] help 不接受参数：%s\n' "$2" >&2; exit 64; fi
    tsm_usage; exit 0 ;;
  version|--version)
    if (($# > 1)); then printf '[错误] version 不接受参数：%s\n' "$2" >&2; exit 64; fi
    tsm_print_version; exit $? ;;
esac

# guard 恢复路径（bootcheck/rollback/confirm/unlock/
# repair/uninstall）不依赖配置校验：配置写错时自动
# 回滚、confirm、unlock、repair 与 uninstall 不能被
# 砖掉（审计 H3 + 第二十六轮中危 3 + 第二十八轮
# 中危：confirm 入降级名单——确认窗口内配置写错
# 不许让 confirm 必然失败等回滚，backend/deadline/
# 证明以状态文件为准，配置值重置默认值；菜单入口
# 仍严格校验，坏配置时直接跑 tvm confirm 子命令，
# backend/deadline 以状态文件为准）。恢复命令在环境/
# 配置校验失败时降级继续，backend/deadline 以状态文件为准，
# 配置值重置为默认值，测试注入钩子在生产模式下中和掉。
_tsm_cmd=${1:-menu}
_tsm_recovery=0
case $_tsm_cmd in
  _guard-bootcheck|_guard-rollback|confirm|unlock|repair|uninstall) _tsm_recovery=1 ;;
esac
if ((_tsm_recovery)); then
  # 恢复降级不中和路径变量曾让 TSM_LOCK=/etc/... 仍被截断（M10）：
  # 路径变量先逐个校验（白名单 + 路径信任检查，第八轮 2：
  # /home/user 下的用户文件/符号链接同样拒绝），坏值重置为
  # 默认值再继续恢复。
  tsm_recovery_sanitize_paths
  if ! tsm_validate_environment || ! tsm_conf_load; then
    printf '[警告] 环境/配置校验失败，guard 恢复路径降级继续（backend/deadline 以状态文件为准）。请尽快修复配置文件。\n' >&2
    TSM_FW_BACKEND=auto
    TSM_GUARD_TIMEOUT=180
    TSM_WEBDAV_PORT=8081
    TSM_WEBDAV_DIR=/srv/tsm-webdav
    TSM_CLOUDFLARED_CONF=/etc/cloudflared/config.yml
    TSM_VW_PORTS=""
    TSM_UPDATE_REQUIRE_SIGNED=1
    TSM_TAILNET_PORTS=""
    TSM_SSH_PORT=22
    if ! tsm_test_mode; then
      unset TSM_FW_EXEC TSM_GUARD_TIMER_CMD
    fi
  fi
else
  tsm_validate_environment
  tsm_conf_load
fi
unset _tsm_cmd _tsm_recovery
for _mod in status audit firewall guard vhm-link tunnel webdav update setup; do
  tsm_load_lib "$_mod"
done
unset _mod

# 退出码约定：0 正常，1 注意/未部署/无法判定，2 暴露/不合规。取最大值。
tsm_status_all() {
  local rc=0 part
  printf 'tailscale-vps-manager %s\n\n' "$TSM_VERSION_LABEL"
  tsm_tailscale_report || { part=$?; ((part > rc)) && rc=$part; }
  echo
  tsm_audit_report || { part=$?; ((part > rc)) && rc=$part; }
  echo
  tsm_tunnel_report || { part=$?; ((part > rc)) && rc=$part; }
  echo
  tsm_webdav_status || { part=$?; ((part > rc)) && rc=$part; }
  echo
  tsm_vhm_report || { part=$?; ((part > rc)) && rc=$part; }
  return $rc
}

tsm_menu_page() {
  if [[ -t 0 && -t 1 ]]; then
    printf '\033[2J\033[H'
  fi
  return 0
}

tsm_menu_wait() {
  local answer
  if [[ -t 0 && -t 1 ]]; then
    while :; do
      printf '\n按回车返回主菜单（输入 0 退出）：'
      IFS= read -r answer || return 1
      case $answer in
        '') return 0 ;;
        0|00) return 1 ;;
        *) printf '[提示] 请按回车返回主菜单，或输入 0 退出。\n' ;;
      esac
    done
  fi
  return 0
}

tsm_menu_status() {
  local status backend deadline now remain
  status=$(tsm_guard_status 2>/dev/null) || status=unknown
  case $status in
    none|unlocked|rolled-back)
      printf '状态：未锁网 · 公网入站未被本项目锁定\n' ;;
    pending)
      deadline=$(tsm_guard_read deadline_epoch 2>/dev/null) || deadline=""
      now=$(date +%s)
      if [[ $deadline =~ ^[0-9]+$ ]] && ((deadline > now)); then
        remain=$((deadline - now))
        printf '状态：锁网待确认 · 剩余 %d:%02d:%02d 自动回滚 · 选 [15] 确认\n' \
          $((remain / 3600)) $(((remain % 3600) / 60)) $((remain % 60))
      else
        printf '状态：锁网待确认 · 确认窗口已过期，等待回滚（菜单不自行回滚）\n'
      fi ;;
    confirmed)
      backend=$(tsm_guard_read backend 2>/dev/null) || backend=""
      tsm_guard_backend_valid "$backend" || backend=未知后端
      printf '状态：已锁定（confirmed）· 后端 %s · 公网入站仅 tailnet\n' "$backend" ;;
    rollback-failed)
      printf '状态：回滚失败 · 请选 [02] 审计核查后 [16] 解锁或经救援控制台处理\n' ;;
    *)
      printf '状态：无法判定（guard 状态未知/损坏）· 请选 [02] 审计\n' ;;
  esac
}

# 菜单渲染（第三十八轮）：与 vbm/vhm 同语言——框线
# 分区、两位数编号、只读与变更分离。python3 为本
# 项目硬依赖；缺失时降级纯文本，不挡只读菜单。
tsm_menu_render() {
  local status_line=$1
  if command -v python3 >/dev/null 2>&1; then
    tsm_python3 - "$TSM_VERSION_LABEL" "$status_line" <<'PYMENU'
import sys, unicodedata
version, status = sys.argv[1:3]
W = 70
def width(s):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in ("F","W") else 1 for c in s)
def pad(s, align="left"):
    while width(s) > W: s = s[:-1]
    n = W - width(s)
    return (" "*(n//2)+s+" "*(n-n//2)) if align=="center" else s+" "*n
def row(s="", align="left"):
    if s and align=="left": s="  "+s
    print("│"+pad(s,align)+"│")
def sep(): print("├"+"─"*W+"┤")
print("╭"+"─"*W+"╮")
row("Tailscale VPS Manager","center")
row(f"{version} · 零公网入站","center")
row("Powered by OmenTwwnmfm","center")
row(); row(status,"center"); sep()
sections=[
 ("01 · 查看（只读）",[("[01]","综合状态体检"),("[02]","公网监听审计"),("[03]","Tailscale 状态"),("[04]","Cloudflare Tunnel 状态"),("[05]","WebDAV 状态 / 部署计划"),("[06]","vhm 联动校验（只读）")]),
 ("02 · 完整配置向导",[("[08]","一键完整配置（绑管理面→锁网→Tunnel→审计）"),("[09]","Tailscale 安装/登录/配置"),("[10]","SSH 绑定 tailnet"),("[11]","Tailscale 出口节点"),("[12]","Cloudflare Tunnel 安装/配置"),("[13]","公开应用接入（ingress）")]),
 ("03 · 锁网流程（变更防火墙）",[("[14]","锁网（仅 tailnet 入站，带回滚确认）"),("[15]","确认锁网生效（须 tailnet 新连接）"),("[16]","解锁（恢复快照）")]),
 ("04 · 维护",[("[07]","检查 / 更新程序（签名校验，保留数据）"),("[17]","修复开机 unit / 漂移规则（repair）"),("[18]","卸载（先 unlock）")]),
]
for title,items in sections:
    row(title)
    for num,label in items:
        row(f"    {num} {label}")
    sep()
row("[00] 退出")
print("╰"+"─"*W+"╯")
PYMENU
  else
    printf '\n========== tailscale-vps-manager %s ==========\n%s\n' "$TSM_VERSION_LABEL" "$status_line"
    printf '[01] 综合状态体检  [02] 公网监听审计  [03] Tailscale 状态\n'
    printf '[04] Tunnel 状态  [05] WebDAV  [06] vhm 联动  [07] 检查 / 更新程序\n'
    printf '[08] 一键完整配置  [09] Tailscale 安装/登录/配置  [10] SSH 绑定\n'
    printf '[11] Tailscale 出口节点  [12] Tunnel 安装/配置  [13] 公开应用接入\n'
    printf '[14] 锁网  [15] 确认锁网  [16] 解锁  [17] repair  [18] 卸载  [00] 退出\n'
  fi
}

tsm_menu() {
  local choice last_rc=0 part=0
  while :; do
    tsm_menu_page
    tsm_menu_render "$(tsm_menu_status)"
    printf '请选择：'
    IFS= read -r choice || return $last_rc
    case $choice in 0|00) return $last_rc ;; esac
    tsm_menu_page
    # 菜单动作失败退出码不吞：退出菜单时返回最后一个动作的 rc
    # 编号与 vbm/vhm 一致接受一位/两位数（1 与 01 等价）。
    case $choice in
      1|01) last_rc=0; tsm_status_all || last_rc=$? ;;
      2|02) last_rc=0; tsm_audit_report || last_rc=$? ;;
      3|03) last_rc=0; tsm_tailscale_report || last_rc=$? ;;
      4|04) last_rc=0; tsm_tunnel_report || last_rc=$? ;;
      # [05] 是 status+plan 两个动作：退出码取最大值聚合
      # （第十九轮低危），plan 的较低退出码（如 status
      # 暴露 rc=2、plan 拒绝 rc=1）不得覆写降级结论。
      5|05) last_rc=0; part=0; tsm_webdav_status || part=$?
         ((part > last_rc)) && last_rc=$part
         part=0; tsm_webdav_plan || part=$?
         ((part > last_rc)) && last_rc=$part ;;
      6|06) last_rc=0; tsm_vhm_report || last_rc=$? ;;
      7|07) last_rc=0; tsm_update_offer manual || last_rc=$? ;;
      8|08) last_rc=0; tsm_setup_all || last_rc=$? ;;
      9|09) last_rc=0; tsm_ts_wizard || last_rc=$? ;;
      10) last_rc=0; tsm_setup_sshd || last_rc=$? ;;
      11) last_rc=0; tsm_ts_exit_wizard || last_rc=$? ;;
      12) last_rc=0; tsm_cf_wizard || last_rc=$? ;;
      13) last_rc=0; tsm_cf_app_prompt || last_rc=$? ;;
      14) last_rc=0; tsm_lock || last_rc=$? ;;
      15) last_rc=0; tsm_confirm || last_rc=$? ;;
      16) last_rc=0; tsm_unlock || last_rc=$? ;;
      17) last_rc=0; tsm_repair || last_rc=$? ;;
      18) last_rc=0; tsm_uninstall || last_rc=$? ;;
      '') printf '[提示] 还在主菜单：输入编号选择功能，输入 0 退出。\n' ;;
      *) last_rc=64; printf '[警告] 无效选择：%s（请输入 01-18，输入 0 退出；还在主菜单，可重新输入）\n' "$(tsm_strip_ctrl "$choice")" ;;
    esac
    # 每轮迭代后确保单实例锁已释放：菜单进程不永久持锁，
    # 新连接 confirm 不被菜单挡住（审计 H2）。
    while ((TSM_LOCK_DEPTH > 0)); do tsm_lock_release; done
    tsm_menu_wait || return $last_rc
  done
}

main() {
  local cmd=${1:-menu}
  # 只读命令 root 指引（第二十五轮中危 6）：非 root 可跑
  # 只读体检，但 ss 进程列/防火墙规则集可能读不全，
  # 结论可能降级——明说并指引 sudo，与 README 一致，
  # 不拒绝执行。
  case $cmd in
    status|tailscale|audit|tunnel|webdav|vhm|update|menu|setup)
      if ! tsm_test_mode && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        printf '注意：当前非 root，只读结果可能不完整（监听进程列/防火墙规则集受限）；完整结论请 sudo 运行。\n' >&2
      fi
      ;;
  esac
  # 无参子命令多余参数一律报错，不静默忽略（低危修复）。
  case $cmd in
    menu|_updated-menu|status|audit|confirm|repair|vhm)
      if (($# > 1)); then
        printf '[错误] 子命令 %s 不接受参数：%s\n' "$cmd" "$2" >&2
        return 64
      fi
      ;;
  esac
  case $cmd in
    menu) tsm_update_startup; tsm_menu ;;
    _updated-menu) tsm_menu ;;
    _program-install)
      (($# == 2)) || return 64
      tsm_update_install "$2" ;;
    status) tsm_status_all ;;
    tailscale)
      case ${2:-status} in
        status) (($# <= 2)) || { printf '[错误] tailscale status 不接受额外参数。\n' >&2; return 64; }; tsm_tailscale_report ;;
        install) (($# == 2)) || { printf '[错误] tailscale install 不接受额外参数。\n' >&2; return 64; }; tsm_ts_install ;;
        login) (($# == 2)) || { printf '[错误] tailscale login 不接受额外参数。\n' >&2; return 64; }; tsm_ts_login ;;
        hostname) (($# <= 3)) || { printf '[错误] tailscale hostname 只接受一个名字。\n' >&2; return 64; }; tsm_ts_hostname "${3:-}" ;;
        set) (($# == 4)) || { printf '[错误] 用法：tailscale set <accept-routes|accept-dns|shields-up> <on|off>\n' >&2; return 64; }; tsm_ts_set "$3" "$4" ;;
        exit-node) (($# <= 3)) || return 64; case ${3:-status} in
          status) tsm_ts_exit_status ;;
          on|off) tsm_ts_exit_change "$3" ;;
          *) printf '[错误] 用法：tvm tailscale exit-node [status|on|off]\n' >&2; return 64 ;;
        esac ;;
        key-expiry) (($# == 2)) || { printf '[错误] tailscale key-expiry 不接受额外参数。\n' >&2; return 64; }; tsm_ts_key_expiry ;;
        reauth) (($# == 2)) || { printf '[错误] tailscale reauth 不接受额外参数。\n' >&2; return 64; }; tsm_ts_reauth ;;
        logout) (($# == 2)) || { printf '[错误] tailscale logout 不接受额外参数。\n' >&2; return 64; }; tsm_ts_logout logout ;;
        down) (($# == 2)) || { printf '[错误] tailscale down 不接受额外参数。\n' >&2; return 64; }; tsm_ts_logout down ;;
        *) printf '[错误] tailscale 未知动作：%s（可用：status|install|login|hostname|set|exit-node|key-expiry|reauth|logout|down）\n' "$2" >&2; return 64 ;;
      esac ;;
    setup)
      case ${2:-all} in
        all) (($# <= 2)) || { printf '[错误] setup all 不接受额外参数。\n' >&2; return 64; }; tsm_setup_all ;;
        status) (($# == 2)) || { printf '[错误] setup status 不接受额外参数。\n' >&2; return 64; }; tsm_setup_status ;;
        tailscale) (($# == 2)) || { printf '[错误] setup tailscale 不接受额外参数。\n' >&2; return 64; }; tsm_ts_wizard ;;
        sshd) (($# == 2)) || { printf '[错误] setup sshd 不接受额外参数。\n' >&2; return 64; }; tsm_setup_sshd ;;
        panel) (($# == 2)) || { printf '[错误] setup panel 不接受额外参数。\n' >&2; return 64; }; tsm_setup_panel ;;
        whitelist) (($# == 2)) || { printf '[错误] setup whitelist 不接受额外参数。\n' >&2; return 64; }; tsm_setup_whitelist ;;
        cloudflared) (($# == 2)) || { printf '[错误] setup cloudflared 不接受额外参数。\n' >&2; return 64; }; tsm_cf_wizard ;;
        app) (($# == 2)) || { printf '[错误] setup app 不接受额外参数。\n' >&2; return 64; }; tsm_cf_app_prompt ;;
        *) printf '[错误] setup 未知动作：%s（可用：all|status|tailscale|sshd|panel|whitelist|cloudflared|app）\n' "$2" >&2; return 64 ;;
      esac ;;
    audit) tsm_audit_report ;;
    lock) shift; tsm_lock "$@" ;;
    confirm) tsm_confirm ;;
    repair) tsm_repair ;;
    unlock) shift; tsm_unlock "$@" ;;
    uninstall) shift; tsm_uninstall "$@" ;;
    tunnel)
      case ${2:-status} in
        status) (($# <= 2)) || { printf '[错误] tunnel status 不接受额外参数。\n' >&2; return 64; }; tsm_tunnel_report ;;
        install) (($# == 2)) || { printf '[错误] tunnel install 不接受额外参数。\n' >&2; return 64; }; tsm_cf_install ;;
        login) (($# == 2)) || { printf '[错误] tunnel login 不接受额外参数。\n' >&2; return 64; }; tsm_cf_login ;;
        create) (($# == 3)) || { printf '[错误] 用法：tunnel create <隧道名>\n' >&2; return 64; }; tsm_cf_create "$3" ;;
        ingress-add) (($# == 4)) || { printf '[错误] 用法：tunnel ingress-add <域名> <本地端口>\n' >&2; return 64; }; tsm_cf_ingress_add "$3" "$4" ;;
        ingress-remove) (($# == 3)) || { printf '[错误] 用法：tunnel ingress-remove <域名>\n' >&2; return 64; }; tsm_cf_ingress_remove "$3" ;;
        ingress-list) (($# == 2)) || { printf '[错误] tunnel ingress-list 不接受额外参数。\n' >&2; return 64; }; tsm_cf_ingress_list ;;
        service) (($# == 3)) || { printf '[错误] 用法：tunnel service <start|stop|status>\n' >&2; return 64; }; tsm_cf_service "$3" ;;
        *) printf '[错误] tunnel 未知动作：%s（可用：status|install|login|create|ingress-add|ingress-remove|ingress-list|service）\n' "$2" >&2; return 64 ;;
      esac ;;
    webdav)
      case ${2:-} in
        plan) (($# == 2)) || { printf '[错误] webdav plan 不接受额外参数。\n' >&2; return 64; }; tsm_webdav_plan ;;
        check) (($# == 2)) || { printf '[错误] webdav check 不接受额外参数。\n' >&2; return 64; }; tsm_webdav_check ;;
        "") tsm_webdav_status ;;
        *) printf '[错误] webdav 未知参数：%s（可用：plan|check）\n' "$2" >&2; return 64 ;;
      esac ;;
    vhm) tsm_vhm_report ;;
    update)
      (($# <= 2)) || return 64
      case ${2:-} in
        '') tsm_update_offer manual ;;
        --check) tsm_update_offer check ;;
        status) tsm_update_status ;;
        *) printf '[错误] 用法：tvm update [--check|status]\n' >&2; return 64 ;;
      esac ;;
    version|--version) tsm_print_version ;;
    help|--help|-h) tsm_usage ;;
    _guard-rollback)
      if (($# != 3)); then
        printf '[错误] _guard-rollback 需要后端与超时两个参数，不接受多余参数。\n' >&2
        return 64
      fi
      tsm_guard_rollback_worker "$2" "$3" ;;
    _guard-bootcheck)
      if (($# != 1)); then
        printf '[错误] _guard-bootcheck 不接受参数：%s\n' "$2" >&2
        return 64
      fi
      tsm_guard_bootcheck ;;
    *)
      printf '未知子命令：%s\n\n' "$cmd" >&2
      tsm_usage >&2
      return 64
      ;;
  esac
}

main "$@"
