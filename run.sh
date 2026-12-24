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

# 仓库目录以参数展开求得（第四十八轮 M-A′）。
_tsm_src=${BASH_SOURCE[0]}
case $_tsm_src in
  */*)
    REPO_DIR=${_tsm_src%/*}
    [[ -n $REPO_DIR ]] || REPO_DIR=/
    ;;
  *) REPO_DIR=. ;;
esac
unset _tsm_src
REPO_DIR="$(cd -- "$REPO_DIR" && pwd -P)"
BIN=/usr/local/bin/tvm

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "[错误] 请使用 root 运行：sudo bash ./run.sh" >&2
  exit 1
fi

# 拒绝从普通用户可写的目录以 root 运行（防止被替换脚本提权）
check_path_safe() {
  local p="$1"
  while [[ -n "$p" && "$p" != "/" ]]; do
    local owner mode
    owner=$(stat -c '%u' "$p")
    mode=$(stat -c '%a' "$p")
    if [[ "$owner" != "0" ]] || (( (8#$mode & 8#022) != 0 )); then
      echo "[错误] $p 不是 root 所有或可被他人写入；请将仓库放到 /opt 下（root 所有、755）。" >&2
      exit 1
    fi
    p=${p%/*}
    [[ -n $p ]] || p=/
  done
}
check_path_safe "$REPO_DIR"
[[ -f $REPO_DIR/scripts/tvm-manager.sh && ! -L $REPO_DIR/scripts/tvm-manager.sh ]] || exit 1
check_path_safe "$REPO_DIR/scripts/tvm-manager.sh"

# 路径将嵌入生成的入口脚本，含单引号/控制字符直接拒绝，防注入。
case $REPO_DIR in
  *"'"*|*[[:cntrl:]]*)
    echo "[错误] 仓库路径含单引号或控制字符：$REPO_DIR" >&2
    exit 1
    ;;
esac
if [[ ${1:-} == install ]]; then
  (($# <= 2)) || { echo '[错误] 用法：bash ./run.sh install [目标目录]' >&2; exit 64; }
  exec /bin/bash --posix "$REPO_DIR/scripts/tvm-manager.sh" _program-install "${2:-/opt/tailscale-vps-manager}"
fi
install -d -m 755 /usr/local/bin
install -d -m 700 /etc/tailscale-vps-manager /var/lib/tailscale-vps-manager
BIN_TMP=$(mktemp /usr/local/bin/.tvm.XXXXXX)
trap 'rm -f "$BIN_TMP"' EXIT
# 全局命令 wrapper（第四十八轮 M-A′）：shebang
# 以 env -S 在 bash 启动前剥 BASH_ENV/LD_* 并钉
# PATH、bash --posix 防特殊 builtin 冒充；再以
# env -i 白名单 exec manager（导出函数 BASH_FUNC_*
# 与全部改向变量整类剥离），只保留 confirm 需要
# 的 SSH_CONNECTION/SUDO_USER 与 TSM_* 路径变量。
cat >"$BIN_TMP" <<EOF
#!/usr/bin/env -S -u BASH_ENV -u ENV -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT -u LD_DEBUG -u LD_TRACE_LOADED_OBJECTS -u PYTHONPATH -u PYTHONHOME -u SHELLOPTS -u BASHOPTS PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash --posix
_tsm_wrap_keep=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "HOME=\${HOME:-/root}" LANG=C.UTF-8 LC_ALL=C.UTF-8 TMPDIR=/tmp)
[[ -n \${SSH_CONNECTION:-} ]] && _tsm_wrap_keep+=("SSH_CONNECTION=\$SSH_CONNECTION")
[[ -n \${SUDO_USER:-} ]] && _tsm_wrap_keep+=("SUDO_USER=\$SUDO_USER")
[[ -n \${TSM_STATE:-} ]] && _tsm_wrap_keep+=("TSM_STATE=\$TSM_STATE")
[[ -n \${TSM_CONF:-} ]] && _tsm_wrap_keep+=("TSM_CONF=\$TSM_CONF")
[[ -n \${TSM_LOG:-} ]] && _tsm_wrap_keep+=("TSM_LOG=\$TSM_LOG")
[[ -n \${TSM_LOCK:-} ]] && _tsm_wrap_keep+=("TSM_LOCK=\$TSM_LOCK")
[[ -n \${TSM_GUARD_STATE:-} ]] && _tsm_wrap_keep+=("TSM_GUARD_STATE=\$TSM_GUARD_STATE")
[[ -n \${TSM_FW_SNAPSHOT:-} ]] && _tsm_wrap_keep+=("TSM_FW_SNAPSHOT=\$TSM_FW_SNAPSHOT")
[[ -n \${TSM_TRUST_FILE:-} ]] && _tsm_wrap_keep+=("TSM_TRUST_FILE=\$TSM_TRUST_FILE")
[[ -n \${TSM_CLOUDFLARED_CONF:-} ]] && _tsm_wrap_keep+=("TSM_CLOUDFLARED_CONF=\$TSM_CLOUDFLARED_CONF")
exec /usr/bin/env -i "\${_tsm_wrap_keep[@]}" /bin/bash --posix '$REPO_DIR/scripts/tvm-manager.sh' "\$@"
EOF
chmod 755 "$BIN_TMP"
mv -f "$BIN_TMP" "$BIN"
trap - EXIT
echo "[信息] 已安装/修复全局命令：$BIN"

_tsm_keep=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "HOME=${HOME:-/root}" LANG=C.UTF-8 LC_ALL=C.UTF-8 TMPDIR=/tmp)
[[ -n ${SSH_CONNECTION:-} ]] && _tsm_keep+=("SSH_CONNECTION=$SSH_CONNECTION")
[[ -n ${SUDO_USER:-} ]] && _tsm_keep+=("SUDO_USER=$SUDO_USER")
[[ -n ${TSM_STATE:-} ]] && _tsm_keep+=("TSM_STATE=$TSM_STATE")
[[ -n ${TSM_CONF:-} ]] && _tsm_keep+=("TSM_CONF=$TSM_CONF")
[[ -n ${TSM_LOG:-} ]] && _tsm_keep+=("TSM_LOG=$TSM_LOG")
[[ -n ${TSM_LOCK:-} ]] && _tsm_keep+=("TSM_LOCK=$TSM_LOCK")
[[ -n ${TSM_GUARD_STATE:-} ]] && _tsm_keep+=("TSM_GUARD_STATE=$TSM_GUARD_STATE")
[[ -n ${TSM_FW_SNAPSHOT:-} ]] && _tsm_keep+=("TSM_FW_SNAPSHOT=$TSM_FW_SNAPSHOT")
[[ -n ${TSM_TRUST_FILE:-} ]] && _tsm_keep+=("TSM_TRUST_FILE=$TSM_TRUST_FILE")
[[ -n ${TSM_CLOUDFLARED_CONF:-} ]] && _tsm_keep+=("TSM_CLOUDFLARED_CONF=$TSM_CLOUDFLARED_CONF")
exec /usr/bin/env -i "${_tsm_keep[@]}" /bin/bash --posix "$REPO_DIR/scripts/tvm-manager.sh" "$@"
