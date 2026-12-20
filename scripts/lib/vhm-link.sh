# shellcheck shell=bash
# 与 vaultwarden-hardening-manager（vhm）只读联动校验：
# 检测 vhm 安装与版本、校验 sshd / 1Panel 面板绑定地址。
# 只读状态、给修复指引，绝不代改 vhm 或 sshd 配置。由 tvm-common.sh 加载。

# tsm_vhm_detect -> 输出 vhm 版本或空
tsm_vhm_detect() {
  local cand
  local -a candidates=(/opt/vaultwarden-hardening-manager /opt/vhm)
  # HOME 未设/为空时守卫（第二十轮低危）：set -u 下裸
  # $HOME 直接崩溃，vhm 报告退出码聚合被绕过。
  [[ -n ${HOME:-} ]] &&
    candidates+=("$HOME/vaultwarden-hardening-manager")
  for cand in "${candidates[@]}"; do
    if [[ -f $cand/VERSION ]]; then
      # 版本字符串净化：只留可打印安全字符并限长，防终端转义注入。
      head -c 64 "$cand/VERSION" | tr -cd 'A-Za-z0-9._-'
      echo
      return 0
    fi
  done
  if tsm_have vhm; then
    echo "installed(version-unknown)"
    return 0
  fi
  return 1
}

# tsm_sshd_listen_parse：stdin 读 sshd -T 输出，输出 listenaddress 值（每行一个）
tsm_sshd_listen_parse() {
  awk 'tolower($1)=="listenaddress"{print $2}'
}

# ssh.socket / sshd.socket 监听映射（第二十八轮 H1，
# 第二十九轮 H1+中危 1）：Ubuntu socket activation 下
# 监听由 socket unit 决定，sshd -T 无 ListenAddress
# 且 ss 监听由 systemd 持有。按 systemd 合并语义
# 解析本体 + drop-in（目录优先级优先于名字偏好；
# 同名 drop-in 高优先级目录胜出、按文件名词典序
# 合并、ListenStream= 空值清空先前监听），Service=
# 须映射到 ssh/sshd 服务（含 @ 模板）。
# 状态矩阵（第二十九轮 H1）：active（即使 disabled）
# 与 enabled 未启动按声明判；disabled/masked 未启用
# 未运行不采信声明（停用 socket 的默认公网声明不
# 判不合规，停用 socket 的 tailnet 改绑也不满足
# 合规）；unknown/not-found 文件已存在时 fail-closed
# 仍解析声明。两名不同文件时分别解析合并端点，
# 任一相关 unit 解析失败即失败，全部停用才忽略；
# 两名同一 canonical 文件才按别名合并 drop-in，
# 同优先级同 basename 两别名 drop-in 内容冲突
# 无法判定。输出端点 host|port（每行一个）；返回
# 0=解析成功，1=无 socket unit，2=存在但无法可靠
# 解析/映射异常，3=全部停用/masked（声明忽略）。
# 测试模式只查 TSM_SSH_SOCKET_DIRS（冒号分隔）或状态
# 目录下 fixture，不读宿主真实 unit。
_TSM_SSH_SOCKET_SERVICE=""
# 目录清单与 guard 共用 common 单一数据源
# （第三十一轮 A2）：生产模式取 systemd 搜索路径
# 全集（含 system.control/transient/generator/
# attached/usr-local），control drop-in 公网改绑
# 不再不可见；测试模式只查 fixture 目录。
_tsm_ssh_socket_dirs() {
  if tsm_test_mode; then
    printf '%s' "${TSM_SSH_SOCKET_DIRS:-$TSM_STATE/systemd-ssh}"
  else
    local _dirs
    _dirs=$(_tsm_systemd_prod_search_dirs | tr '\n' ':')
    printf '%s' "${_dirs%:}"
  fi
}
# 单个 socket unit 解析：$1=unit 名 $2=本体路径
# $3=可选别名 unit 名（仅同一 canonical 文件时传，
# 其 drop-in 目录一并合并）。输出端点；rc 同上
# （1 不用）。
_tsm_ssh_socket_parse_one() {
  local name=$1 base=$2 alias=${3:-}
  local dirs_str dir f bn
  local -a dirs=() files=() dropin_names=("$name")
  local -A dropin_winner=() dropin_winner_dir=()
  local conflict=0 idx=0
  [[ -n $alias && $alias != "$name" ]] &&
    dropin_names+=("$alias")
  if [[ -L $base ]]; then
    local resolved
    resolved=$(readlink -f -- "$base" 2>/dev/null || true)
    [[ $resolved == /dev/null ]] && return 3
  fi
  # 状态门（H1）：停用未启用不采信声明，解析前判。
  if [[ $(_tsm_unit_state "$name") == disabled ]]; then
    return 3
  fi
  [[ -f $base && -r $base ]] || return 2
  files+=("$base")
  dirs_str=$(_tsm_ssh_socket_dirs)
  IFS=: read -ra dirs <<<"$dirs_str"
  for dir in "${dirs[@]}"; do
    idx=$((idx + 1))
    local dname
    for dname in "${dropin_names[@]}"; do
      for f in "$dir/$dname.d"/*.conf; do
        [[ -e $f || -L $f ]] || continue
        bn=${f##*/}
        if [[ -z ${dropin_winner[$bn]:-} ]]; then
          dropin_winner[$bn]=$f
          dropin_winner_dir[$bn]=$idx
        elif [[ ${dropin_winner_dir[$bn]} == "$idx" &&
                ${dropin_winner[$bn]} != "$f" ]]; then
          # 同优先级两别名 drop-in 同 basename：同一
          # canonical 文件才等价，否则冲突无法判定。
          local r1 r2
          r1=$(readlink -f -- "${dropin_winner[$bn]}" \
            2>/dev/null || true)
          r2=$(readlink -f -- "$f" 2>/dev/null || true)
          [[ -n $r1 && $r1 == "$r2" ]] || conflict=1
        fi
      done
    done
  done
  ((conflict)) && return 2
  if ((${#dropin_winner[@]} > 0)); then
    local sorted
    sorted=$(printf '%s\n' "${!dropin_winner[@]}" | sort)
    while IFS= read -r bn; do
      [[ -n $bn ]] && files+=("${dropin_winner[$bn]}")
    done <<<"$sorted"
  fi
  local -a endpoints=()
  local section="" line trimmed key value token host port
  local logical="" have_logical=0 mode owner service=""
  for f in "${files[@]}"; do
    [[ -f $f && -r $f ]] || return 2
    local group
    read -r owner group mode <<<"$(stat -c '%u %g %a' -- "$f" \
      2>/dev/null)" || return 2
    if ! tsm_test_mode && [[ $owner != 0 ]]; then
      return 2
    fi
    [[ $mode =~ ^[0-7]{3,4}$ ]] || return 2
    (( (8#$mode & 8#002) == 0 )) || return 2
    if (( (8#$mode & 8#020) != 0 )); then
      if tsm_test_mode; then
        [[ $group == "$(id -g)" ]] || return 2
      else
        [[ $group == 0 ]] || return 2
      fi
    fi
    section="" logical="" have_logical=0
    while IFS= read -r line || [[ -n $line ]]; do
      line=${line//$'\xef\xbb\xbf'/}
      line=${line%$'\r'}
      if ((have_logical)); then
        trimmed=${line#"${line%%[![:space:]]*}"}
        case $trimmed in
          '#'*) continue ;;
          ';'*) continue ;;
        esac
        if [[ $line == *\\ ]]; then
          logical+=" ${line%\\}"
          continue
        fi
        logical+=" $line"
        line=$logical logical="" have_logical=0
      else
        trimmed=${line#"${line%%[![:space:]]*}"}
        case $trimmed in
          ''|'#'*|';'*) continue ;;
        esac
        if [[ $line == *\\ ]]; then
          logical=${line%\\} have_logical=1
          continue
        fi
      fi
      trimmed=${line#"${line%%[![:space:]]*}"}
      trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
      case $trimmed in
        '['*']')
          section=${trimmed#'['}
          section=${section%']'}
          continue ;;
      esac
      [[ $trimmed =~ ^([A-Za-z]+)[[:space:]]*=[[:space:]]*(.*)$ ]] ||
        continue
      key=${BASH_REMATCH[1]} value=${BASH_REMATCH[2]}
      [[ $section == Socket ]] || continue
      case $key in
        ListenStream)
          if [[ -z ${value//[[:space:]]/} ]]; then
            endpoints=()
            continue
          fi
          for token in $value; do
            case $token in
              /*|@*)
                return 2 ;;
              \[*\]:*)
                host=${token#\[}
                host=${host%%\]:*}
                port=${token##*:} ;;
              *:*)
                host=${token%:*}
                port=${token##*:} ;;
              *)
                host=0.0.0.0
                port=$token ;;
            esac
            [[ $port =~ ^[0-9]+$ ]] || return 2
            ((10#$port >= 1 && 10#$port <= 65535)) ||
              return 2
            [[ -n $host ]] || return 2
            endpoints+=("${host,,}|$((10#$port))")
          done
          ;;
        Service)
          service=$value
          ;;
      esac
    done < <(cat -- "$f" 2>/dev/null; printf '\n')
  done
  case $service in
    ''|ssh.service|ssh@.service|sshd.service|sshd@.service) ;;
    *) return 2 ;;
  esac
  _TSM_SSH_SOCKET_SERVICE=$service
  ((${#endpoints[@]} > 0)) || return 2
  printf '%s\n' "${endpoints[@]}"
  return 0
}
_tsm_ssh_socket_endpoints() {
  _TSM_SSH_SOCKET_SERVICE=""
  local dirs_str dir name
  local -a dirs=()
  local -A base_of=()
  dirs_str=$(_tsm_ssh_socket_dirs)
  IFS=: read -ra dirs <<<"$dirs_str"
  # 每名分别按目录优先级取最高优先级本体（目录
  # 优先级优先于名字偏好，第二十九轮中危 1）。
  for name in ssh.socket sshd.socket; do
    for dir in "${dirs[@]}"; do
      if [[ -e $dir/$name || -L $dir/$name ]]; then
        base_of[$name]=$dir/$name
        break
      fi
    done
  done
  ((${#base_of[@]} > 0)) || return 1
  if ((${#base_of[@]} == 1)); then
    for name in "${!base_of[@]}"; do
      _tsm_ssh_socket_parse_one "$name" "${base_of[$name]}"
      return $?
    done
  fi
  local r1 r2
  r1=$(readlink -f -- "${base_of[ssh.socket]}" \
    2>/dev/null || true)
  r2=$(readlink -f -- "${base_of[sshd.socket]}" \
    2>/dev/null || true)
  if [[ -n $r1 && $r1 == "$r2" ]]; then
    # 同一 canonical 文件：别名合并 drop-in；状态以
    # 任一名字 active/enabled 为准——ssh 名停用而
    # sshd 名启用时不能忽略。parse_one 只查传入名，
    # 故选未停用的名字传入。
    if [[ $(_tsm_unit_state ssh.socket) == disabled &&
          $(_tsm_unit_state sshd.socket) != disabled ]]; then
      _tsm_ssh_socket_parse_one sshd.socket \
        "${base_of[sshd.socket]}" ssh.socket
      return $?
    fi
    _tsm_ssh_socket_parse_one ssh.socket \
      "${base_of[ssh.socket]}" sshd.socket
    return $?
  fi
  # 两名不同文件：分别解析合并，停用者忽略，任一
  # 相关 unit 解析失败即失败，全部停用才 rc=3。
  local any_ok=0 ep
  local -a merged=()
  for name in ssh.socket sshd.socket; do
    local one_out="" one_rc=0
    one_out=$(_tsm_ssh_socket_parse_one "$name" \
      "${base_of[$name]}") || one_rc=$?
    case $one_rc in
      0)
        any_ok=1
        while IFS= read -r ep; do
          [[ -n $ep ]] && merged+=("$ep")
        done <<<"$one_out" ;;
      3) ;;
      *) return 2 ;;
    esac
  done
  ((any_ok)) || return 3
  printf '%s\n' "${merged[@]}" | sort -u
  return 0
}

# 校验 sshd 绑定：全部 listenaddress 须为 loopback 或 tailnet，
# 且至少一个 tailnet 监听实存（仅 loopback = tailnet 连不上，不合规）。
# 无 listenaddress 行表示 sshd 默认全地址监听 -> 不合规，
# 除非 ssh.socket drop-in 映射证明 socket activation
# 只绑 loopback/tailnet 且 systemd 持有的监听实存（H1）。
tsm_sshd_bind_check() {
  local config addrs addr class bad=0 tailnet_found=0 ts_ssh=0
  local data proto port process endpoint live_tailnet=0
  local -a tailnet_endpoints=() socket_endpoints=()
  local socket_rc=1 socket_out="" socket_mode=0 ep ehost eport
  printf '== SSH 绑定校验 ==\n'
  if declare -F tsm_tailscale_ssh_enabled >/dev/null && tsm_tailscale_ssh_enabled; then
    ts_ssh=1
  fi
  # 纯 Tailscale SSH 部署（第九轮低危）：无 sshd 二进制时管理
  # 通道由 tailscaled 应答，不是「sshd 默认全地址监听」，不许
  # 永久误诊 rc=2。无 sshd 且 Tailscale SSH 未启用是无管理
  # 通道，报注意 rc=1，同样不是暴露。
  if ! tsm_have_cmd sshd; then
    if ((ts_ssh)); then
      printf '[正常] 未检测到 sshd，Tailscale SSH 已启用，管理通道由 tailscaled 在 tailnet 地址上应答。\n'
      return 0
    fi
    printf '[注意] 未检测到 sshd 且 Tailscale SSH 未启用：当前无 SSH 管理通道（锁网前必须先备好其一）。\n'
    return 1
  fi
  config=$(tsm_timeout 10 tsm_cmd sshd -T 2>/dev/null) || {
    printf '[无法判定] sshd -T 执行失败，不能确认 SSH 配置。\n'
    return 1
  }
  addrs=$(printf '%s\n' "$config" | tsm_sshd_listen_parse)
  # ssh.socket 映射（H1）：socket activation 时监听
  # 以 socket unit 为准，sshd_config ListenAddress
  # 不决定实际监听；但已写公网 ListenAddress 时
  # standalone 启动仍可能公网监听，不放行（见下）。
  socket_rc=0
  socket_out=$(_tsm_ssh_socket_endpoints) || socket_rc=$?
  if ((socket_rc == 0)); then
    while IFS= read -r ep; do
      [[ -n $ep ]] && socket_endpoints+=("$ep")
    done <<<"$socket_out"
  fi
  if [[ -z $addrs ]]; then
    if ((socket_rc != 0)); then
      printf '[不合规] sshd 未显式设置 ListenAddress（默认全地址监听，含公网），且无可确认的 ssh.socket tailnet 改绑映射。\n'
      printf '修复指引：socket activation 形态按 README 写 ssh.socket drop-in（清空默认监听、只绑 <tailnet地址>:22、FreeBind=true）后重启 ssh.socket；或在 sshd_config 设置 ListenAddress <tailnet地址> 后重载 sshd；改前先验证 tailnet SSH 能通。\n'
      return 2
    fi
    socket_mode=1
  fi
  while IFS= read -r addr; do
    [[ -n $addr ]] || continue
    local host=$addr
    if [[ $host == \[*\]:* ]]; then
      host=${host#\[}
      host=${host%%\]:*}
    elif [[ $host == *:* && $host != *::* ]]; then
      host=${host%:*}
    fi
    class=$(tsm_addr_class "$host")
    case $class in
      tailnet)
        tailnet_found=1
        tailnet_endpoints+=("${host,,}|${addr##*:}")
        printf '[正常] sshd ListenAddress %s（%s）\n' "$(tsm_strip_ctrl "$addr")" "$(tsm_class_label "$class")" ;;
      loopback) printf '[正常] sshd ListenAddress %s（%s）\n' "$(tsm_strip_ctrl "$addr")" "$(tsm_class_label "$class")" ;;
      *)
        bad=$((bad + 1))
        printf '[不合规] sshd ListenAddress %s（%s）\n' "$(tsm_strip_ctrl "$addr")" "$(tsm_class_label "$class")" ;;
    esac
  done <<<"$addrs"
  if ((bad > 0)); then
    printf '修复指引：在 vhm 中将 sshd 改绑 tailnet 地址；本项目不代改 sshd 配置。\n'
    return 2
  fi
  if ((socket_rc == 0)); then
    for ep in "${socket_endpoints[@]}"; do
      ehost=${ep%|*} eport=${ep##*|}
      class=$(tsm_addr_class "$ehost")
      case $class in
        tailnet)
          tailnet_found=1
          tailnet_endpoints+=("$ep")
          printf '[正常] ssh.socket ListenStream %s:%s（%s，socket activation）\n' \
            "$(tsm_strip_ctrl "$ehost")" "$eport" \
            "$(tsm_class_label "$class")" ;;
        loopback)
          printf '[正常] ssh.socket ListenStream %s:%s（%s，socket activation）\n' \
            "$(tsm_strip_ctrl "$ehost")" "$eport" \
            "$(tsm_class_label "$class")" ;;
        *)
          bad=$((bad + 1))
          printf '[不合规] ssh.socket ListenStream %s:%s（%s，socket activation 实际监听）\n' \
            "$(tsm_strip_ctrl "$ehost")" "$eport" \
            "$(tsm_class_label "$class")" ;;
      esac
    done
    if ((bad > 0)); then
      printf '修复指引：按 README 改 ssh.socket drop-in 只绑 tailnet 地址（先 ListenStream= 清空默认监听），daemon-reload 后重启 ssh.socket 并验证新连接。\n'
      return 2
    fi
  elif ((socket_rc == 2)); then
    printf '[无法判定] ssh.socket 存在但监听映射无法可靠解析（Service 映射异常/文件信任/形态异常），不能确认 SSH 实际监听。按 README 核对 ssh.socket drop-in，或停用 socket activation 改 sshd_config ListenAddress。\n'
    return 1
  fi
  if ((tailnet_found == 0 && ts_ssh == 0)); then
    printf '[不合规] sshd 未监听任何 tailnet 地址（仅 loopback 时锁网后 tailnet SSH 连不上）。\n'
    printf '修复指引：在 vhm 中给 sshd 增加 ListenAddress <tailnet地址> 并验证能通；或启用 Tailscale SSH。\n'
    return 2
  fi
  data=$(tsm_audit_collect) || {
    printf '[无法判定] 无法采集实际 SSH 监听；sshd -T 仅代表配置，不能证明管理通道已就绪。\n'
    return 1
  }
  while IFS=$'\t' read -r proto addr port class process; do
    [[ $proto == tcp ]] || continue
    if [[ ",$process," != *",sshd,"* && ",$process," != *",sshd-session,"* && ",$process," != *",systemd,"* ]]; then
      continue
    fi
    if [[ ",$process," == *",systemd,"* && ",$process," != *",sshd,"* && ",$process," != *",sshd-session,"* ]]; then
      # systemd 持有的监听只认 ssh.socket 声明端点
      # （H1）；未声明的公网/内网监听任意端口判
      # 不合规（第二十九轮全端口核对）。
      local declared=0
      for ep in "${socket_endpoints[@]}"; do
        [[ $ep == "${addr,,}|$port" ]] && declared=1
      done
      if ((declared == 0)); then
        # 全端口核对（第二十九轮中危 1）：采信 socket
        # 声明时，systemd 持有的未声明公网/内网监听
        # 任意端口都判不合规（无法证明不是 ssh.socket
        # 未改绑净；其他 socket-activated 公网服务
        # 在此口径 fail-closed，README 披露）。
        if [[ $class != loopback && $class != tailnet ]]; then
          bad=$((bad + 1))
          printf '[不合规] systemd 实际监听 %s:%s（%s）未在 ssh.socket 声明端点内，无法证明不是 ssh.socket 未改绑净或 drop-in 未生效。\n' \
            "$(tsm_strip_ctrl "$addr")" "$(tsm_strip_ctrl "$port")" "$(tsm_class_label "$class")"
        fi
        continue
      fi
    fi
    case $class in
      tailnet)
        for endpoint in "${tailnet_endpoints[@]}"; do
          if [[ "${addr,,}|$port" == "$endpoint" ]]; then
            live_tailnet=1
          fi
        done
        ;;
      loopback) ;;
      *)
        bad=$((bad + 1))
        printf '[不合规] sshd 实际监听 %s:%s（%s），与仅 loopback/tailnet 的要求不符。\n' \
          "$(tsm_strip_ctrl "$addr")" "$(tsm_strip_ctrl "$port")" "$(tsm_class_label "$class")"
        ;;
    esac
  done <<<"$data"
  if ((bad > 0)); then
    printf '修复指引：核对 sshd 服务实际启动参数及 socket activation 配置，重载或重启后复查实际监听。\n'
    return 2
  fi
  if ((live_tailnet == 0)); then
    if ((ts_ssh)); then
      printf '[正常] 未核实到与配置一致的 tailnet sshd 监听；Tailscale SSH 已启用，管理通道由 tailscaled 应答。\n'
      return 0
    fi
    printf '[无法判定] 未发现与 ListenAddress 地址及端口一致、由 sshd/sshd-session 持有的 tailnet TCP 监听，不能证明管理通道已就绪。\n'
    printf '修复指引：检查服务是否运行、是否已重载及实际启动参数；socket activation 须核对 ssh.socket drop-in 已生效（daemon-reload + restart ssh.socket 后 ss 只剩 tailnet 监听），或启用 Tailscale SSH。\n'
    return 1
  fi
  if ((socket_mode)); then
    printf 'SSH 绑定合规（ssh.socket socket activation，systemd 持有的 tailnet 监听实存）。\n'
  else
    printf 'SSH 绑定合规（tailnet 监听实存）。\n'
  fi
  return 0
}

# cloudflared 已知默认配置路径探测（第十六轮中危 6）：
# 配置的 TSM_CLOUDFLARED_CONF 不存在不等于没有隧道配置——
# cloudflared 按安装方式把配置放在 /etc/cloudflared/、
# /usr/local/etc/cloudflared/、运行用户的 ~/.cloudflared/
# 等处，只查配置路径会把真实 ingress 漏掉假干净。$1=配置
# 路径；找到输出该路径返回 0，未找到返回 1。
# 测试模式只查 fixture 相邻路径（配置路径同目录及其
# .cloudflared/cloudflared 子目录），绝不读宿主真实配置，
# 否则测试结果随宿主机状态漂移。
_tsm_cloudflared_default_conf() { # $1=配置的 cloudflared 配置路径
  local configured=${1:-} cand dir
  local -a candidates=()
  if declare -F tsm_test_mode >/dev/null && tsm_test_mode; then
    dir=${configured%/*}
    [[ $dir == "$configured" ]] && dir=.
    candidates=(
      "$dir/config.yml" "$dir/config.yaml"
      "$dir/.cloudflared/config.yml" "$dir/.cloudflared/config.yaml"
      "$dir/cloudflared/config.yml" "$dir/cloudflared/config.yaml"
    )
  else
    candidates=(
      /etc/cloudflared/config.yml /etc/cloudflared/config.yaml
      /usr/local/etc/cloudflared/config.yml
      /usr/local/etc/cloudflared/config.yaml
      /var/lib/cloudflared/config.yml /var/lib/cloudflared/config.yaml
    )
    [[ -n ${HOME:-} ]] && candidates+=(
      "$HOME/.cloudflared/config.yml" "$HOME/.cloudflared/config.yaml")
    candidates+=(
      /root/.cloudflared/config.yml /root/.cloudflared/config.yaml
      /home/*/.cloudflared/config.yml /home/*/.cloudflared/config.yaml
    )
  fi
  for cand in "${candidates[@]}"; do
    if [[ $cand != "$configured" && -f $cand ]]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

# cloudflared 进程枚举根（第十七轮中危 11）：生产模式扫
# 宿主 /proc；测试模式绝不读宿主，只认
# _TSM_CLOUDFLARED_PROC_FIXTURE 指向的 fixture 目录
# （形如 <fixture>/<pid>/comm 与 <fixture>/<pid>/cmdline，
# cmdline 为 NUL 分隔参数，相对 --config 另以
# <fixture>/<pid>/cwd 符号链接给出进程工作目录；
# <fixture>/<pid>/environ 为 NUL 分隔环境变量，
# <fixture>/<pid>/stat 与 <fixture>/stat（btime 行）及
# <fixture>/clk_tck 注入进程启动时刻，第十九轮中危 11）。
# fixture 必须位于 /tmp 或 /var/tmp 下，防测试注入误指
# 宿主 /proc；未设置返回 1（无可枚举进程），设置但无效
# 返回 2（注入损坏，调用方 fail-closed 无法判定）。
_tsm_cloudflared_proc_root() {
  if declare -F tsm_test_mode >/dev/null && tsm_test_mode; then
    local fixture=${_TSM_CLOUDFLARED_PROC_FIXTURE:-}
    [[ -n $fixture ]] || return 1
    [[ -d $fixture ]] || return 2
    local canon root root_canon
    canon=$(tsm_canon_path "$fixture" 2>/dev/null) || return 2
    [[ -n $canon ]] || return 2
    for root in /tmp /var/tmp; do
      root_canon=$(tsm_canon_path "$root" 2>/dev/null) || continue
      if [[ $canon == "$root_canon"/* ]]; then
        printf '%s\n' "$canon"
        return 0
      fi
    done
    return 2
  fi
  printf '/proc\n'
}

# cloudflared 是否在运行（第十六轮中危 6）：扫进程 comm。
# 出站隧道常无非管理网监听、甚至只绑 loopback metrics，
# 监听数据里未必有它，进程实存才是「隧道可能在跑」的证据。
# 做成独立函数供测试覆写注入（覆写后不走本实现）；
# 测试模式只扫 cmdline fixture（见上），无 fixture 时靠
# 监听数据进程名或覆写本函数注入运行状态。
_tsm_cloudflared_running() {
  local root proc_dir comm_file comm
  root=$(_tsm_cloudflared_proc_root) || return 1
  for proc_dir in "$root"/[0-9]*; do
    [[ -d $proc_dir ]] || continue
    comm_file=$proc_dir/comm
    [[ -f $comm_file && -r $comm_file ]] || continue
    comm=""
    IFS= read -r comm <"$comm_file" 2>/dev/null || true
    [[ ${comm,,} == cloudflared ]] && return 0
  done
  return 1
}

# 路径规范化（相对路径按给定基准目录拼）：绑定比对用。
_tsm_cloudflared_canon() { # $1=路径 $2=相对基准目录
  local path=$1 base=${2:-$PWD}
  [[ -n $path ]] || return 1
  case $path in
    /*) ;;
    *) path=$base/$path ;;
  esac
  tsm_canon_path "$path" 2>/dev/null
}

# 进程启动时刻（第十九轮中危 11）：/proc/<pid>/stat
# 第 22 字段 starttime 是自开机起的 clock ticks，
# /proc/stat 的 btime 是开机墙钟 epoch 秒，两者换算到
# 同一 epoch 域输出纳秒。comm 可含空格/括号，字段从
# 最后一个 ") " 之后数（其后首字段是第 3 字段 state，
# starttime 是其后第 20 个 token）。CLK_TCK 取 getconf；
# 测试模式可由 fixture 的 clk_tck 文件注入（生产模式
# 不认该文件，枚举根是 /proc 本身也无此文件）。
# 任一数据缺失/畸形返回 1，调用方 fail-closed。
# $1=枚举根 $2=进程目录
_tsm_cloudflared_proc_start_ns() {
  local root=$1 proc_dir=$2 btime stat_line rest clk ticks
  local -a fields=()
  btime=$(awk '$1 == "btime" { print $2; exit }' \
    "$root/stat" 2>/dev/null) || return 1
  [[ $btime =~ ^[0-9]+$ ]] && ((${#btime} <= 12)) || return 1
  [[ -f $proc_dir/stat && -r $proc_dir/stat ]] || return 1
  IFS= read -r stat_line <"$proc_dir/stat" 2>/dev/null || return 1
  [[ $stat_line == *") "* ]] || return 1
  rest=${stat_line##*) }
  read -ra fields <<<"$rest"
  ((${#fields[@]} >= 20)) || return 1
  ticks=${fields[19]}
  [[ $ticks =~ ^[0-9]+$ ]] && ((${#ticks} <= 15)) || return 1
  clk=""
  if declare -F tsm_test_mode >/dev/null && tsm_test_mode &&
     [[ -f $root/clk_tck && -r $root/clk_tck ]]; then
    IFS= read -r clk <"$root/clk_tck" 2>/dev/null || clk=""
  fi
  if [[ -z $clk ]]; then
    clk=$(getconf CLK_TCK 2>/dev/null) || return 1
  fi
  [[ $clk =~ ^[0-9]+$ ]] && ((${#clk} <= 7)) || return 1
  ((10#$clk >= 1)) || return 1
  printf '%s\n' $((10#$btime * 1000000000 +
    (10#$ticks / 10#$clk) * 1000000000 +
    (10#$ticks % 10#$clk) * 1000000000 / 10#$clk))
}

# 配置文件 mtime（第十九轮中危 11）：epoch 纳秒，与
# 进程启动时刻同域比较。秒取 stat %Y，纳秒取 %y 的
# 小数部分（GNU stat）；无小数时按整秒。stat 失败或
# 形态畸形返回 1，调用方 fail-closed。$1=配置文件
_tsm_cloudflared_config_mtime_ns() {
  local conf=$1 sec full frac=""
  sec=$(stat -c '%Y' -- "$conf" 2>/dev/null) || return 1
  [[ $sec =~ ^-?[0-9]+$ ]] && ((${#sec} <= 13)) || return 1
  full=$(stat -c '%y' -- "$conf" 2>/dev/null) || full=""
  if [[ $full =~ \.([0-9]+) ]]; then
    frac=${BASH_REMATCH[1]}
    frac=${frac}000000000
    frac=${frac:0:9}
  else
    frac=000000000
  fi
  if ((sec < 0)); then
    printf '%s\n' $((sec * 1000000000 - 10#$frac))
  else
    printf '%s\n' $((sec * 1000000000 + 10#$frac))
  fi
}

# 运行中 cloudflared 与被核对配置绑定（第十七轮中危 11、
# 第十八轮中危 10/11、第十九轮中危 11/12 与低危）：
# 此前只核对配置路径/默认路径探到的文件，运行进程实际
# 用另一份 --config、或 --token/--token-file 远程管理
# 时，被核对文件指向其他服务仍报干净。逐个枚举
# cloudflared 进程读 cmdline：全部进程都须为
# cloudflared [全局 flag] tunnel [flag] run 形态、显式
# --config 且与被核对文件同一文件（device:inode 相同，
# 含符号/硬链接）或规范路径相同才算绑定。ingress
# validate/access tcp 等非 run 子命令不算绑定；
# --help/-h/--version/-v 出现在任意 flag 位置（run 前
# 后、隧道名之后都算，取舍：这类进程打印帮助/版本即
# 退出、不是隧道进程，承接不了运行证据；--help=false
# 显式关、flag 取值位置的 --help 字样、-- 之后的
# --help 隧道名不算）同样不算绑定。--url/--hostname
# （快速隧道/单服务转发）与 --bastion/--socks5/
# --hello-world/--quick-tunnel（bastion/socks 代理或
# 试用隧道，第二十轮中危 13；显式 =false/=0 关闭
# 豁免，布尔 flag 不消费下一个参数，--bastion false
# 的 false 是位置参数不算关闭）同样使 ingress 不是
# 完整路由来源，一律无法判定；flag 取值位置出现的
# --config/--token/tunnel/run 字样是上一个 flag 的值，
# 不计数（按下方 flag 取值表消费值，语义无法确认的
# 未知 flag fail-closed 无法判定）。token 远程管理、
# 未显式指定 --config（可能默认配置或环境变量 token）、
# 实际配置不一致、多个不同 --config、cmdline 不可读/
# 为空、environ 不可读（无法排除 TUNNEL_TOKEN 等环境
# 变量形态），一律无法绑定。绑定成功还要核配置新鲜度：
# 配置 mtime 晚于进程启动时刻说明改配置后未重启，
# 运行进程可能仍用旧 ingress（删面板路由未重启时旧
# 路由仍暴露），降级无法判定；启动时刻/mtime 取不到
# 同样 fail-closed。mtime 被人为回拨/保留旧时间戳的
# 编辑查不出，属已知边界。监听/运行检测已证明在运行
# 却枚举不到进程（容器 pid 命名空间、竞态、测试无
# fixture）同样无法绑定。无运行证据且无进程时返回 0
# （配置核对是静态核对，不因 cloudflared 未运行降级）。
# 枚举边界（第十八轮中危 11）：枚举只认 comm 恰为
# cloudflared 的进程。comm 不可读/为空的进程单独计数，
# 已有运行证据时降级无法判定（可能藏着改名/隐藏的
# 隧道进程）；无任何运行证据时不因 unknown comm 单独
# 降级（无关进程/竞态退出同样产生 unknown，静态核对
# 不误报）。comm 被改成其他可读名字的进程与无关进程
# 不可区分：证据无已枚举进程承接时由「枚举不到」降级
# 兜底，但已有绑定进程承接证据、另有可读改名 token
# 隧道并存时本枚举查不出，属已知边界，文档须明说。
# $1=被核对配置 $2=运行证据（0/1，监听进程名或运行检测）
# 返回 0=已绑定/未运行，1=无法绑定；原因写入
# _TSM_CLOUDFLARED_BINDING_REASON（不含 token 值），
# 是否枚举到进程写入 _TSM_CLOUDFLARED_PROCESS_SEEN。
_TSM_CLOUDFLARED_BINDING_REASON=""
_TSM_CLOUDFLARED_PROCESS_SEEN=0
_tsm_cloudflared_config_binding() {
  local checked=$1 evidence=${2:-0}
  local root root_rc=0 comm_file comm proc_dir cmdline_file arg
  local checked_canon checked_id actual_canon actual_id cwd
  local -a args=() config_values=()
  local i remote=0 ambiguous=0 reason="" found=0 unknown_comm=0
  _TSM_CLOUDFLARED_BINDING_REASON=""
  _TSM_CLOUDFLARED_PROCESS_SEEN=0
  root=$(_tsm_cloudflared_proc_root) || root_rc=$?
  if ((root_rc == 2)); then
    _TSM_CLOUDFLARED_BINDING_REASON="cloudflared cmdline fixture 无效，无法确认运行进程实际使用的配置"
    return 1
  fi
  if ((root_rc != 0)); then
    if ((evidence)); then
      _TSM_CLOUDFLARED_BINDING_REASON="监听/运行检测显示 cloudflared 正在运行，但无法枚举其进程 cmdline 确认实际配置"
      return 1
    fi
    return 0
  fi
  checked_canon=$(_tsm_cloudflared_canon "$checked") || checked_canon=""
  checked_id=$(stat -c '%d:%i' -- "$checked" 2>/dev/null) || checked_id=""
  for proc_dir in "$root"/[0-9]*; do
    [[ -d $proc_dir ]] || continue
    comm_file=$proc_dir/comm
    comm=""
    if [[ -f $comm_file && -r $comm_file ]]; then
      IFS= read -r comm <"$comm_file" 2>/dev/null || true
    fi
    if [[ -z $comm ]]; then
      # comm 不可读/为空计数（第十八轮中危 11）：进程已
      # 退出（目录消失）是竞态不计数；目录还在却读不到
      # comm 的进程可能藏着改名/隐藏的 cloudflared，
      # 有运行证据时在函数尾降级无法判定。
      [[ -d $proc_dir ]] && unknown_comm=$((unknown_comm + 1))
      continue
    fi
    [[ ${comm,,} == cloudflared ]] || continue
    found=1
    _TSM_CLOUDFLARED_PROCESS_SEEN=1
    cmdline_file=$proc_dir/cmdline
    args=()
    if [[ -r $cmdline_file ]]; then
      while IFS= read -r -d '' arg || [[ -n $arg ]]; do
        args+=("$arg")
        arg=""
        ((${#args[@]} > 1024)) && break
      done <"$cmdline_file" 2>/dev/null
    fi
    if ((${#args[@]} == 0 || ${#args[@]} > 1024)); then
      [[ -n $reason ]] ||
        reason="无法读取运行中 cloudflared 的 cmdline，不能确认其实际配置"
      continue
    fi
    config_values=()
    remote=0
    ambiguous=0
    # cmdline 形态状态机（第十八轮中危 10）：只认
    # cloudflared [全局 flag] tunnel [flag] run。stage
    # 0=未见 tunnel、1=已见 tunnel 未见 run、2=已见 run
    # （其后位置参数是隧道名）。其他位置参数（ingress
    # validate/access tcp/create 等子命令）一律不是
    # tunnel run，不算绑定。flag 按取值表消费值：取值
    # 位置出现的 --config/--token/tunnel/run 是上一个
    # flag 的值（如 --logfile --config），不计数；未知
    # flag 取值语义无法确认，fail-closed 无法判定。
    # --url/--hostname 与模式 flag（--bastion/--socks5/
    # --hello-world/--quick-tunnel，第二十轮中危 13）
    # 在 flag 位置出现一律无法判定：快速隧道/单服务
    # 转发/bastion/socks 代理/试用隧道形态下被核对
    # 配置的 ingress 不是完整路由来源。run 后隧道名
    # 位置参数之后的 flag 是否被 cloudflared 解析无法
    # 确认，同样降级（token/url/模式 flag 仍按出现
    # 处理，不因位置靠后放行）。
    local stage=0 positional_seen=0 not_run=0 url_flag=0 mode_flag=0
    local unknown_flag=0 help_flag=0 flag_name="" flag_value="" inline=0
    [[ -n ${args[0]} ]] || ambiguous=1
    for ((i = 1; i < ${#args[@]}; i++)); do
      arg=${args[i]}
      if [[ $arg == -- ]]; then
        # -- 之后全是位置参数：未到 run 形态即不是
        # tunnel run；已到 run 则是隧道名，不再扫 flag。
        ((stage == 2)) || not_run=1
        break
      fi
      if [[ $arg != -* || $arg == - ]]; then
        case $stage in
          0) if [[ $arg == tunnel ]]; then stage=1; else not_run=1; fi ;;
          1) if [[ $arg == run ]]; then stage=2; else not_run=1; fi ;;
          2)
            positional_seen=1
            [[ -n $arg ]] || ambiguous=1
            ;;
        esac
        continue
      fi
      # flag：-config 与 --config 同义（urfave/cli），
      # ---config 等形态语义无法确认按未知 flag 处理。
      flag_name=${arg#-}
      flag_name=${flag_name#-}
      inline=0
      flag_value=""
      if [[ $flag_name == *=* ]]; then
        inline=1
        flag_value=${flag_name#*=}
        flag_name=${flag_name%%=*}
      fi
      if [[ -z $flag_name || $flag_name == -* ]]; then
        unknown_flag=1
        continue
      fi
      if ((stage == 2 && positional_seen)); then
        ambiguous=1
      fi
      case $flag_name in
        token|token-file)
          remote=1
          # 跳过 token 值，避免把值误认成后续 flag；
          # 值本身绝不记录/输出。
          if ((inline == 0)); then
            if ((i + 1 < ${#args[@]})); then
              ((i += 1))
            else
              ambiguous=1
            fi
          fi
          ;;
        # --unix-socket（第二十三轮中危 3）：单服务
        # unix socket 转发同 --url，ingress 不是完整
        # 路由来源；取值 flag，消费下一个参数。
        url|hostname|unix-socket)
          url_flag=1
          if ((inline == 0)); then
            if ((i + 1 < ${#args[@]})); then
              ((i += 1))
            else
              ambiguous=1
            fi
          fi
          ;;
        config)
          if ((inline)); then
            if [[ -z $flag_value ]]; then
              ambiguous=1
            elif ((stage == 2 && positional_seen)); then
              # 隧道名之后的 --config 是否生效无法确认，
              # 不计数且降级（ambiguous 已置位）。
              :
            else
              config_values+=("$flag_value")
            fi
          elif ((i + 1 >= ${#args[@]})) || [[ -z ${args[i + 1]} ]]; then
            ambiguous=1
            ((i + 1 < ${#args[@]})) && ((i += 1))
          else
            ((stage == 2 && positional_seen)) ||
              config_values+=("${args[i + 1]}")
            ((i += 1))
          fi
          ;;
        # 已知取值 flag：消费下一个参数作值（值可以是
        # --config 等字样，消费后不计数）。名单外 flag
        # 走未知分支降级，不猜测其取值语义。第十九轮
        # 低危按 Cloudflare 官方 tunnel run 参数页补
        # dns-resolver-addrs/edge-bind-address/
        # log-directory/output（均为取值 flag），合法
        # 部署不再永久无法判定；只补确有把握的官方
        # 现行 flag，不猜测未文档化形态。
        origincert|credentials-file|credentials-contents|\
        loglevel|transport-loglevel|logfile|log-format|\
        log-directory|output|trace-output|pidfile|metrics|\
        autoupdate-freq|protocol|retries|grace-period|\
        region|edge|edge-bind-address|edge-ip-version|\
        dns-resolver-addrs|ha-connections|lb-pool|tag|\
        label|name|id|origin-ca-pool|origin-server-name|\
        http-host-header|proxy-connect-timeout|\
        proxy-tls-timeout|proxy-tcp-keepalive|\
        proxy-keepalive-connections|proxy-keepalive-timeout|\
        socks5-port|icmpv4-src|icmpv6-src|max-active-flows|\
        features)
          if ((inline == 0)); then
            if ((i + 1 < ${#args[@]})); then
              ((i += 1))
            else
              ambiguous=1
            fi
          fi
          ;;
        # --help/-h/--version/-v（第十九轮中危 12）：
        # 任意 flag 位置出现都不是隧道进程，不算绑定；
        # 显式 =false/=0 关掉时不算（进程可正常运行），
        # 畸形布尔值保守按 help/version 形态处理。
        help|version|h|v)
          if ((inline)); then
            case ${flag_value,,} in
              false|0) ;;
              *) help_flag=1 ;;
            esac
          else
            help_flag=1
          fi
          ;;
        # bastion/socks/hello-world/quick-tunnel 模式
        # flag（第二十轮中危 13）：同 --url 一律无法
        # 判定，显式 =false/=0 关闭豁免；布尔 flag 不
        # 消费下一个参数（--bastion false 的 false 是
        # 位置参数，模式仍开启），畸形布尔值保守按
        # 模式开启处理。取值位置的同名字样已被取值
        # flag 消费，不到这里。
        bastion|socks5|hello-world|quick-tunnel)
          if ((inline)); then
            case ${flag_value,,} in
              false|0) ;;
              *) mode_flag=1 ;;
            esac
          else
            mode_flag=1
          fi
          ;;
        # 已知布尔 flag：不消费下一个参数，其后的
        # tunnel/run 仍是子命令位置参数。
        # disable-path-normalization 是官方现行布尔
        # run 参数（--disable-path-normalization=false
        # 打开路径规范化），第十九轮低危补入。
        no-autoupdate|no-tls-verify|no-chunked-encoding|\
        http2-origin|proxy-no-happy-eyeballs|\
        post-quantum|pq|force|overwrite-dns|\
        management-diagnostics|disable-path-normalization|\
        is-autoupdated)
          if ((inline)); then
            case ${flag_value,,} in
              true|false|1|0) ;;
              *) ambiguous=1 ;;
            esac
          fi
          ;;
        *)
          unknown_flag=1
          ;;
      esac
    done
    ((stage == 2)) || not_run=1
    # 环境变量 token/url 不在 cmdline 里：environ 可读时
    # 只查变量名与非空，不记录/输出值；不可读/缺失/
    # 非普通文件时无法排除 TUNNEL_TOKEN 等环境变量
    # 形态，明说无法判定（第十九轮低危，此前静默放行
    # 是假干净；非 root 审计 root 的 cloudflared 时
    # 请以 root 重跑）。扫描超 4096 条截断 fail-closed
    # （第十八轮低危）：未扫到的条目可能藏
    # TUNNEL_TOKEN，截断即无法判定。
    local env_truncated=0 env_unreadable=0
    if ((remote == 0)); then
      if [[ -f $proc_dir/environ && -r $proc_dir/environ ]]; then
        local env_entry env_count=0
        while IFS= read -r -d '' env_entry || [[ -n $env_entry ]]; do
          case $env_entry in
            TUNNEL_TOKEN=?*|TUNNEL_TOKEN_FILE=?*) remote=1 ;;
            TUNNEL_URL=?*|TUNNEL_HOSTNAME=?*|TUNNEL_UNIX_SOCKET=?*)
              url_flag=1 ;;
            # 模式环境变量（第二十三轮中危 3）：与
            # --bastion 等 flag 同口径，显式 false/0/
            # 空值不算开启，畸形值保守按开启。
            TUNNEL_BASTION=*|TUNNEL_SOCKS5=*|TUNNEL_HELLO_WORLD=*|TUNNEL_QUICK_TUNNEL=*)
              case ${env_entry#*=} in
                ''|[Ff][Aa][Ll][Ss][Ee]|0) ;;
                *) mode_flag=1 ;;
              esac
              ;;
          esac
          env_entry=""
          env_count=$((env_count + 1))
          if ((env_count > 4096)); then
            env_truncated=1
            break
          fi
        done <"$proc_dir/environ" 2>/dev/null
      else
        env_unreadable=1
      fi
    fi
    if ((help_flag)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 命令行含 --help/-h/--version/-v，是打印帮助/版本后退出的形态、不是隧道进程，不算与被核对配置绑定，无法确认其实际 ingress 路由"
      continue
    fi
    if ((remote)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 使用 token/token-file（命令行或环境变量）远程管理，本地被核对配置不是其实际路由来源，请在 Cloudflare 控制台逐条核对 ingress"
      continue
    fi
    if ((url_flag)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 带 --url/--hostname/--unix-socket（或对应环境变量）的快速隧道/单服务转发形态，被核对配置的 ingress 不是其完整路由来源，无法判定，请人工核对该进程实际转发目标"
      continue
    fi
    if ((mode_flag)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 带 --bastion/--socks5/--hello-world/--quick-tunnel 模式 flag（或对应环境变量）（bastion/socks 代理或试用隧道绕过 ingress 路由），被核对配置的 ingress 不是其完整路由来源，无法判定，请人工核对该进程实际转发目标"
      continue
    fi
    if ((not_run)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 不是 tunnel … run 形态（可能是 ingress validate/access 等子命令），不算与被核对配置绑定，无法确认其实际 ingress 路由"
      continue
    fi
    if ((unknown_flag)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 命令行含无法确认语义的 flag，无法确认其实际配置与路由"
      continue
    fi
    if ((env_truncated)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 的 environ 条目超过扫描上限（4096 条），无法确认其未使用 token/url 环境变量，无法判定"
      continue
    fi
    if ((env_unreadable)); then
      [[ -n $reason ]] ||
        reason="无法读取运行中 cloudflared 的 environ，不能确认其未使用 token/url 环境变量，无法判定（请以 root 重跑或人工核对该进程环境）"
      continue
    fi
    if ((ambiguous)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 命令行参数形态无法确认（flag 缺值/空值或位置异常），无法确认其使用被核对配置"
      continue
    fi
    if ((${#config_values[@]} == 0)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 未显式指定可确认的 --config（可能使用默认配置或环境变量 token），无法确认其使用被核对配置"
      continue
    fi
    # 多个 --config 必须全部指向同一文件，否则实际生效
    # 哪份取决于解析顺序，无法绑定。实际文件身份优先经
    # /proc/<pid>/root 核对：容器 mount namespace 里同
    # 路径字符串可能是另一份文件，只比路径会误绑定；
    # root 可达却 stat 不到实际文件同样无法绑定。root
    # 不可达（权限/fixture 未提供）才退回宿主路径比对。
    local value bound=1 first_canon="" first_id="" identity_ok=1
    for value in "${config_values[@]}"; do
      cwd=""
      case $value in
        /*) ;;
        *) cwd=$(readlink -- "$proc_dir/cwd" 2>/dev/null) || cwd="" ;;
      esac
      if [[ $value != /* && -z $cwd ]]; then
        bound=0
        break
      fi
      actual_canon=$(_tsm_cloudflared_canon "$value" "${cwd:-$PWD}") ||
        actual_canon=""
      actual_id=""
      identity_ok=1
      if [[ -n $actual_canon && -d $proc_dir/root ]]; then
        actual_id=$(stat -c '%d:%i' -- "$proc_dir/root$actual_canon" \
          2>/dev/null) || identity_ok=0
      elif [[ -n $actual_canon ]]; then
        actual_id=$(stat -c '%d:%i' -- "$actual_canon" 2>/dev/null) ||
          actual_id=""
      fi
      if ((identity_ok == 0)); then
        bound=0
        break
      fi
      if [[ -z $first_canon && -z $first_id ]]; then
        first_canon=$actual_canon
        first_id=$actual_id
      elif [[ $actual_canon != "$first_canon" &&
              ( -z $actual_id || $actual_id != "$first_id" ) ]]; then
        bound=0
        break
      fi
      if [[ -n $checked_id && -n $actual_id ]]; then
        [[ $actual_id == "$checked_id" ]] || bound=0
      elif [[ -z $checked_canon || $actual_canon != "$checked_canon" ]]; then
        bound=0
      fi
      ((bound)) || break
    done
    if ((bound == 0)); then
      [[ -n $reason ]] ||
        reason="运行中 cloudflared 的实际 --config 与被核对配置不一致，被核对文件不能证明其实际 ingress"
      continue
    fi
    # 配置新鲜度（第十九轮中危 11）：文件身份绑定只证明
    # 是同一份文件，不证明运行进程读的是当前内容——
    # 改配置删面板路由但未重启 cloudflared 时，审计按
    # 新文件报合规、旧 ingress 仍暴露。配置 mtime 晚于
    # 进程启动时刻（/proc stat starttime + btime 换算
    # 同域比较）即降级无法判定；任一时刻取不到同样
    # fail-closed。每个绑定进程都查，最旧的进程决定
    # 结论（任一过期即降级）。
    local proc_start_ns config_mtime_ns
    proc_start_ns=$(_tsm_cloudflared_proc_start_ns \
      "$root" "$proc_dir") || proc_start_ns=""
    config_mtime_ns=$(_tsm_cloudflared_config_mtime_ns \
      "$checked") || config_mtime_ns=""
    if [[ -z $proc_start_ns || -z $config_mtime_ns ]]; then
      [[ -n $reason ]] ||
        reason="无法读取运行中 cloudflared 的启动时间或被核对配置的修改时间，不能确认配置未在进程启动后被修改，无法判定"
    elif ((config_mtime_ns > proc_start_ns)); then
      [[ -n $reason ]] ||
        reason="被核对配置的修改时间晚于运行中 cloudflared 的启动时间，运行进程可能仍在使用修改前的 ingress（改配置未重启时旧路由仍暴露），无法判定，请重启 cloudflared 后重查"
    fi
  done
  if ((found == 0 && evidence)); then
    if ((unknown_comm > 0)); then
      _TSM_CLOUDFLARED_BINDING_REASON="监听/运行检测显示 cloudflared 正在运行，但未枚举到 comm 为 cloudflared 的进程，且有进程 comm 不可读或为空，枚举可能漏掉改名/隐藏的隧道进程，无法确认其实际配置"
    else
      _TSM_CLOUDFLARED_BINDING_REASON="监听/运行检测显示 cloudflared 正在运行，但无法枚举其进程 cmdline 确认实际配置"
    fi
    return 1
  fi
  # 已枚举进程全部绑定、但另有 comm 不可读/为空的进程
  # 且已有运行证据（第十八轮中危 11）：unknown 进程
  # 可能藏着改名 token 隧道，不报干净。无运行证据时
  # unknown comm 不单独降级，避免无关进程误报。
  if [[ -z $reason ]] && ((evidence && unknown_comm > 0)); then
    reason="有进程 comm 不可读或为空，进程枚举可能漏掉改名/隐藏的 cloudflared，且已有 cloudflared 运行证据，无法确认全部隧道进程都绑定被核对配置"
  fi
  if [[ -n $reason ]]; then
    _TSM_CLOUDFLARED_BINDING_REASON=$reason
    return 1
  fi
  return 0
}

# 1Panel 面板绑定校验：从监听审计里找 1panel 进程，看其绑定类别。
# $1 可选：审计解析结果文件（测试注入）。
# 进程字段多名与大小写（第十二轮中危 10）：上游 audit.sh 的
# tsm_audit_parse 目前只取 ss users 的首个进程名写入 TSV，
# 本函数无法恢复被截断的名字；此处按逗号/分号/空白切分并
# 逐个判定、也认 users:(("name",...),("name2",...)) 原始形态
# 的全部引号名，上游将来保留全部进程名时任一命中即识别。
# 面板名与 docker-proxy 均大小写不敏感（1PANEL 同样识别）。
#
# 反向代理/转发暴露（第十三轮 10、第十四轮 12）：面板本体绑
# loopback/tailnet 不等于未暴露——其他进程在非 loopback/
# tailnet 地址（wildcard/public/private/bridge）监听 TCP，
# 可把请求转发到面板端口，ss 只看得到监听、看不到代理上游
# 或应用逻辑，证据不足以证明未转发。取舍（误报面评估）：
# - 强代理/隧道/通用转发工具名单（nginx/openresty/caddy/
#   envoy/kong/apisix/varnish/squid/stunnel/haproxy/traefik/
#   socat/nc/ngrok/cloudflared/frp/gost 等专职转发进程）：
#   面板已发现或未发现都降级 [无法判定] rc=1。未发现时
#   面板可能藏在容器 netns 后经代理转发（与 docker-proxy
#   既有口径一致），不报干净。第二十二轮中危 10 补
#   clash/clash-meta/mihomo（常见代理核心，clash-meta 是
#   mihomo 前身名）、ssh/autossh（进程名 ssh 的监听只可能
#   来自 -L/-R/-D 转发，autossh 是其保活包装）、nps/npc
#   （与 frps/frpc 同类内网穿透）、ssserver/sslocal
#   （shadowsocks-rust 二进制名，与已在名单的 libev 名
#   ss-server/ss-local 同工具）、trojan-go（trojan 变体
#   二进制）：此前 ingress 指向其 loopback 端口时面板
#   已发现/未发现两分支均 rc=0 假干净，与 nginx 同形。
#   sing-box/xray/v2ray/trojan/hysteria/hysteria2/frpc
#   此前已在名单，同口径不重复。brook/tuic/realm/naive
#   等小众或通用词进程名未纳入，属枚举边界。
# - 通用运行时（python3/node/deno/bun/ruby/perl）与未知
#   进程：面板已发现合规时同样降级——面板实存且本机进程
#   都能连到其 loopback/tailnet 端口，ss 无法证明该公网/
#   私网监听不是转发脚本或带代理功能的应用；代价是确有
#   独立公开应用时面板结论永远无法判定（rc=1 注意级，
#   不是不合规 rc=2），在本项目零公网入站模型下公开监听
#   本就被监听审计报暴露，增量误报有限，宁可无法判定
#   不假干净。未发现面板时通用运行时/未知进程不降级：
#   无面板实存证据时把每个公开应用都算面板风险，误报面
#   过大且越界成通用监听审计。
# - sshd/sshd-session/tailscaled 豁免：转发须经认证的
#   管理通道，不是公开暴露（sshd 公网监听本身由 SSH
#   绑定校验报不合规）。进程名 ssh 与 sshd 严格区分：
#   前者是客户端转发监听（强代理），后者是正常服务端
#   监听不误判；sshd-session 是新版 OpenSSH 每连接
#   进程，同 sshd 豁免（与 guard 确认通道白名单同口径）。
# - 代理绑 private/bridge 同样降级：LAN/容器网可达即可
#   转发到面板，不只公网。只绑 loopback/tailnet 不降级
#   （tailnet 内 ACL 细分不在本校验范围）。UDP 监听不
#   降级：面板是 TCP 服务，UDP 转发形态由监听审计另报。
# - 代理端口与面板端口相同是转发面板的典型形态，单独明说。
# - 链式代理（第二十一轮中危 8）：强代理/docker-proxy 只绑
#   loopback/tailnet 时上方登记不触发，但 cloudflared
#   ingress 指向其本地端口恰使该代理公网可达，上游仍不可
#   见。故强代理/docker-proxy 的 TCP 监听端口不论绑定类别
#   另行登记，与 ingress 本地目标端口交叉核对，重合降级
#   [无法判定] rc=1（面板已发现与未发现都降级，未发现时
#   面板可能藏在容器 netns 后经其转发）。cloudflared 本体
#   监听（metrics）不算链式代理上游；ingress 指向普通
#   应用进程端口（node/python/博客容器等）是公开应用走
#   隧道的既定架构，不降级；ingress 指向公网主机名同端口
#   不算本地目标，不降级。unix socket ingress 路径含
#   1panel/1-panel（第二十二轮低危分隔符变体）时按面板
#   身份命中（见 tunnel 交叉核对）。
# 综合体检的监听审计会另报公网监听本身，但 vhm 单独运行
# 不得假干净。
tsm_panel_bind_check() {
  local data found=0 bad=0 any_process=0 unknown_process=0
  local docker_exposed=0 strong_exposed=0 generic_exposed=0 other_exposed=0
  local exposed_same_port=0 cloudflared_seen=0
  local -a panel_ports=() exposed_ports=()
  local -a docker_desc=() strong_desc=() generic_desc=() other_desc=()
  local -a chain_ports=() chain_desc=()
  if [[ -n ${1:-} ]]; then data=$(cat "$1"); else data=$(tsm_audit_collect) || return 1; fi
  printf '== 1Panel 面板绑定校验 ==\n'
  local proto addr port class process token proc_lower rest
  local is_panel is_docker is_strong is_generic is_other is_chain
  local -a procs=()
  while IFS=$'\t' read -r proto addr port class process; do
    [[ -n $proto$addr$port$class$process ]] || continue
    procs=()
    if [[ $process == *'("'* ]]; then
      rest=$process
      while [[ $rest =~ \"([^\"]*)\" ]]; do
        procs+=("${BASH_REMATCH[1]}")
        rest=${rest#*"\"${BASH_REMATCH[1]}\""}
      done
    else
      IFS=',; ' read -ra procs <<<"$process"
    fi
    ((${#procs[@]} > 0)) || procs=("-")
    is_panel=0 is_docker=0 is_strong=0 is_generic=0 is_other=0 is_chain=0
    for token in "${procs[@]}"; do
      [[ -n $token ]] || continue
      if [[ $token == "-" ]]; then
        unknown_process=1
        continue
      fi
      any_process=1
      proc_lower=${token,,}
      case $proc_lower in
        *1panel*) is_panel=1; continue ;;
        # sshd/sshd-session 是服务端监听，豁免；进程名
        # ssh 是客户端转发监听，在下方强代理名单
        # （第二十二轮中危 10），两者不混判。
        sshd|sshd-session|tailscaled) continue ;;
        docker-proxy) is_docker=1; is_chain=1 ;;
        # 监听数据里的 cloudflared 是其在运行的证据（第十六
        # 轮中危 6），不论绑哪个地址/协议；同时仍按强代理计。
        # 本体监听是 metrics 不是链式代理上游，不计 is_chain。
        cloudflared) cloudflared_seen=1; is_strong=1 ;;
        openresty|openresty:*|nginx|nginx:*|caddy|caddy:*|socat|\
        haproxy|traefik|apache2|httpd|lighttpd|frps|frpc|gost|\
        rathole|chisel|envoy|kong|apisix|varnish|varnishd|squid|\
        stunnel|stunnel4|ngrok|pomerium|oauth2-proxy|\
        nc|ncat|netcat|\
        tinyproxy|privoxy|microsocks|sockd|ss-server|ss-local|\
        ssserver|sslocal|shadowsocks|v2ray|xray|sing-box|\
        trojan|trojan-go|hysteria|hysteria2|wireproxy|bore|\
        localtunnel|clash|clash-meta|mihomo|ssh|autossh|\
        nps|npc) is_strong=1; is_chain=1 ;;
        python|python3|python3.*|node|nodejs|deno|bun|ruby|perl)
          is_generic=1 ;;
        *) is_other=1 ;;
      esac
    done
    # 链式代理端口登记（第二十一轮中危 8）：强代理/
    # docker-proxy 的 TCP 监听不论绑定类别都登记，待与
    # ingress 本地目标端口交叉核对——只绑 loopback 的
    # nginx 被 ingress 指向时同样公网可达。UDP 不登记
    # （ingress 是 TCP 转发）。
    if [[ $proto == tcp ]] && ((is_chain)); then
      chain_ports+=("$port")
      ((${#chain_desc[@]} < 3)) &&
        chain_desc+=("$(tsm_strip_ctrl "$process") $(tsm_strip_ctrl "$addr"):$(tsm_strip_ctrl "$port")（$(tsm_class_label "$class")）")
    fi
    # 非 loopback/tailnet 的 TCP 监听登记（第十四轮 12）：
    # wildcard/public/private/bridge 及未知类别都算可达面
    # 超出管理网；面板本体监听不登记（其类别另行判定，
    # 公网面板直接不合规）。
    if [[ $proto == tcp && $class != loopback && $class != tailnet ]]; then
      local _desc
      _desc="$(tsm_strip_ctrl "$process") $(tsm_strip_ctrl "$addr"):$(tsm_strip_ctrl "$port")（$(tsm_class_label "$class")）"
      if ((is_docker)); then
        docker_exposed=1
        exposed_ports+=("$port")
        ((${#docker_desc[@]} < 3)) && docker_desc+=("$_desc")
      fi
      if ((is_strong)); then
        strong_exposed=1
        exposed_ports+=("$port")
        ((${#strong_desc[@]} < 3)) && strong_desc+=("$_desc")
      elif ((is_generic)); then
        generic_exposed=1
        exposed_ports+=("$port")
        ((${#generic_desc[@]} < 3)) && generic_desc+=("$_desc")
      elif ((is_other)); then
        other_exposed=1
        exposed_ports+=("$port")
        ((${#other_desc[@]} < 3)) && other_desc+=("$_desc")
      fi
    fi
    if ((is_panel)); then
      found=1
      # 面板端口只收 TCP（第十五轮中危 9）：ingress 是 TCP
      # 转发，UDP 同端口不构成面板暴露证据。
      [[ $proto == tcp ]] && panel_ports+=("$port")
      case $class in
        loopback|tailnet)
          printf '[正常] 面板 %s %s:%s（%s）\n' "$proto" "$(tsm_strip_ctrl "$addr")" "$(tsm_strip_ctrl "$port")" "$(tsm_class_label "$class")" ;;
        *)
          bad=$((bad + 1))
          printf '[不合规] 面板 %s %s:%s（%s）——面板不应暴露公网\n' "$proto" "$(tsm_strip_ctrl "$addr")" "$(tsm_strip_ctrl "$port")" "$(tsm_class_label "$class")" ;;
      esac
    fi
  done <<<"$data"
  local _ep _pp
  for _ep in "${exposed_ports[@]}"; do
    for _pp in "${panel_ports[@]}"; do
      if [[ $_ep == "$_pp" ]]; then
        exposed_same_port=1
      fi
    done
  done
  # 面板端口×cloudflared ingress 交叉核对（第十五轮中危
  # 9）：出站隧道无非管理网监听时强代理降级不触发，必须
  # 直接核对 ingress 是否指向实际面板端口。命中 rc=2；
  # 配置不可读/为空/无 ingress/不可靠解析（第十七轮中危
  # 10）rc=1 无法判定；配置指向其他服务且运行进程确与
  # 该配置绑定时不降级（公开应用经隧道是目标架构，不因
  # cloudflared 存在本身降级）。未发现面板无实际端口可
  # 核对命中与否，不猜测端口；但运行+配置缺失/不可核实/
  # 无法绑定同样降级（第十七轮中危 11/12）：面板可能藏
  # 在容器等 netns 后只经隧道可达，未发现不等于未暴露。
  # 配置缺失（第十六轮中危 6）：先探测已知默认路径集，
  # 找到则核对该配置；仍缺失且 cloudflared 在运行（监听
  # 数据进程名或进程 comm 扫描）则 rc=1 无法判定——
  # 隧道可能用非默认路径或远程管理，路由无从本地核查，
  # 此前直接报面板合规是假干净。cloudflared 未运行则
  # 配置缺失不降级：没有隧道在跑就没有 ingress 可暴露。
  # 配置实存但非普通文件/不可读不回退默认路径掩盖问题，
  # 直接按被核对配置无法核实处理。
  local ingress_hits="" ingress_rc=1 ingress_unverified=0
  local chain_hits="" chain_hit=0
  local ingress_missing_running=0 ingress_binding_unverified=0
  local ingress_binding_reason="" cf_running=0
  local cf_conf="" cf_conf_used=""
  cf_conf=${2:-${TSM_CLOUDFLARED_CONF:-/etc/cloudflared/config.yml}}
  if ((cloudflared_seen)) || _tsm_cloudflared_running; then
    cf_running=1
  fi
  if [[ -e $cf_conf || -L $cf_conf ]]; then
    cf_conf_used=$cf_conf
  elif cf_conf_used=$(_tsm_cloudflared_default_conf "$cf_conf"); then
    :
  else
    cf_conf_used=""
    ((cf_running)) && ingress_missing_running=1
  fi
  if [[ -n $cf_conf_used ]]; then
    if declare -F tsm_tunnel_panel_ingress_hits >/dev/null; then
      if ((${#panel_ports[@]} > 0)); then
        ingress_hits=$(tsm_tunnel_panel_ingress_hits "$cf_conf_used" \
          "${panel_ports[@]}") || ingress_rc=$?
      else
        # 无实际面板端口仍调用核对入口，取配置可核实性
        # （不可读/双空/不可靠解析返回 2），不猜测端口
        # 命中；unix socket 路径含 1panel/1-panel 是身份命中，
        # 无面板端口同样成立（第二十一轮中危 8）。
        ingress_hits=$(tsm_tunnel_panel_ingress_hits "$cf_conf_used") ||
          ingress_rc=$?
      fi
      if ((ingress_rc == 2)); then
        ingress_unverified=1
        ingress_rc=1
      fi
      # 链式代理交叉核对（第二十一轮中危 8）：ingress
      # 本地目标端口与强代理/docker-proxy 监听端口
      # （任意绑定类别）重合即降级无法判定——该代理经
      # 隧道公网可达、ss 看不到上游。此前交叉核对只比
      # 面板端口，只绑 loopback 的 nginx/docker-proxy
      # 被 ingress 指向时报合规/未发现假干净。复用同一
      # 核对入口（本地主机判定口径一致）；返回 2 的
      # 不可核实已由上方 ingress_unverified 承接。
      if ((${#chain_ports[@]} > 0)); then
        local chain_rc=0
        chain_hits=$(tsm_tunnel_panel_ingress_hits "$cf_conf_used" \
          "${chain_ports[@]}") || chain_rc=$?
        ((chain_rc == 0)) && chain_hit=1
      fi
    else
      ingress_unverified=1
    fi
    if ! _tsm_cloudflared_config_binding "$cf_conf_used" "$cf_running"; then
      ingress_binding_unverified=1
      ingress_binding_reason=$_TSM_CLOUDFLARED_BINDING_REASON
    fi
    (( _TSM_CLOUDFLARED_PROCESS_SEEN )) && cf_running=1
  fi
  if ((found == 0)); then
    # unix socket 路径含 1panel/1-panel 的 ingress 是面板身份命中
    # （第二十一轮中危 8）：未发现面板进程不等于未暴露，
    # 面板可能藏在容器等 netns 后只经该 socket/隧道可达。
    if [[ -n $ingress_hits ]]; then
      printf '[警告] 未发现面板进程，但 cloudflared ingress 指向 1Panel 面板（%s），面板可能藏在容器等 netns 后经隧道公开暴露。面板应只走 tailnet：请删除/改指该 ingress 路由。\n' "$ingress_hits"
      return 2
    fi
    # 链式代理（第二十一轮中危 8）：ingress 指向只绑
    # loopback/tailnet 的强代理/docker-proxy 端口时，
    # 该代理经隧道公网可达，未发现面板不许报干净。
    if ((chain_hit)); then
      printf '[无法判定] 未发现面板进程，但 cloudflared ingress 指向本机强代理/docker-proxy 监听端口（%s；ingress %s），该代理经隧道公网可达且 ss 看不到其上游，不能排除面板藏在容器等 netns 后经其转发。请核对代理上游配置与 1Panel 发布端口。\n' "${chain_desc[*]}" "$chain_hits"
      return 1
    fi
    # 部分可见（第十一轮中危 4）：非 root 跑 ss 只能看到自有
    # 进程名、root 进程显示 -。只要有任一进程名不可见的
    # 监听，面板就可能藏在其中，不许报未发现 rc=0。
    if [[ -n $data ]] && ((any_process == 0 || unknown_process)); then
      printf '[无法判定] 监听进程名部分或全部不可见（非 root 运行 ss），不能确认面板绑定。请以 root 重跑。\n'
      return 1
    fi
    if ((docker_exposed)); then
      printf '[无法判定] 未发现面板进程，但有 docker-proxy 非管理网转发（%s），面板可能经容器端口发布。请核对 1Panel 发布端口与绑定。\n' "${docker_desc[*]}"
      return 1
    fi
    # 未发现面板 + 强代理/隧道监听（第十四轮 12）：面板可能
    # 在容器 netns 内、只经代理上游可达，ss 看不到其进程，
    # 不许报未发现 rc=0 假干净。通用运行时/未知进程无面板
    # 实存证据，不在此降级（取舍见函数头注释）。
    if ((strong_exposed)); then
      printf '[无法判定] 未发现面板进程，但有反向代理/隧道进程在非管理网监听（%s），ss 看不到代理上游，不能排除面板藏在容器等 netns 后经其转发。请核对代理上游配置与 1Panel 发布端口。\n' "${strong_desc[*]}"
      return 1
    fi
    # 未发现面板同样查 cloudflared 运行+配置缺失（第十七
    # 轮中危 12）：出站隧道无监听时强代理降级不触发，
    # 面板可能只经隧道可达，配置缺失无从核查 ingress。
    if ((ingress_missing_running)); then
      printf '[无法判定] 未发现面板进程，但 cloudflared 正在运行且未找到其配置文件（配置路径 %s 不存在，已探测默认路径集），隧道可能使用非默认路径或远程管理，ingress 无法本地核查，不能排除面板藏在容器等 netns 后经隧道暴露。请在 Cloudflare 控制台逐条核对 ingress，或将 TSM_CLOUDFLARED_CONF 指向实际配置。\n' "$(tsm_strip_ctrl "$cf_conf")"
      return 1
    fi
    if ((ingress_binding_unverified)); then
      printf '[无法判定] 未发现面板进程，但%s，不能排除面板藏在容器等 netns 后经隧道暴露。请核对运行中 cloudflared 的实际配置。\n' "$ingress_binding_reason"
      return 1
    fi
    if ((ingress_unverified && cf_running)); then
      printf '[无法判定] 未发现面板进程，但 cloudflared 正在运行且其配置不可读、为空、无 ingress 路由或含无法可靠解析形态，不能排除面板藏在容器等 netns 后经隧道暴露。请人工核对全部 ingress。\n'
      return 1
    fi
    printf '未发现 1Panel 面板监听（未安装或未运行）。\n'
    return 0
  fi
  if ((bad > 0)); then
    if [[ -n $ingress_hits ]]; then
      printf '[警告] cloudflared ingress 指向 1Panel 面板端口（%s），面板可能经隧道公开暴露。\n' "$ingress_hits"
    fi
    if ((ingress_missing_running)); then
      printf '[注意] cloudflared 正在运行但未找到其配置文件（配置路径 %s 不存在，已探测默认路径集），隧道可能使用非默认路径或远程管理，ingress 无法本地核查。\n' "$(tsm_strip_ctrl "$cf_conf")"
    fi
    if ((ingress_binding_unverified)); then
      printf '[注意] %s。\n' "$ingress_binding_reason"
    elif ((ingress_unverified)); then
      printf '[注意] cloudflared 配置不可读、为空、无 ingress 路由或含无法可靠解析形态，ingress 无法本地核查。\n'
    fi
    if ((docker_exposed)); then
      printf '[注意] 另有 docker-proxy 非管理网转发（%s），面板可能同时经容器端口发布。\n' "${docker_desc[*]}"
    fi
    if ((strong_exposed)); then
      printf '[注意] 另有反向代理/隧道进程在非管理网监听（%s），面板可能同时经反向代理暴露。\n' "${strong_desc[*]}"
    fi
    if ((chain_hit)); then
      printf '[注意] cloudflared ingress 另指向本机强代理/docker-proxy 监听端口（%s；ingress %s），该代理经隧道公网可达、ss 看不到其上游，面板可能同时经链式代理暴露。\n' "${chain_desc[*]}" "$chain_hits"
    fi
    printf '修复指引：在 1Panel 设置中将面板监听地址改为 tailnet 地址，或经锁网由防火墙兜底；改前先验证 tailnet 可达。\n'
    return 2
  fi
  if [[ -n $ingress_hits ]]; then
    printf '[警告] cloudflared ingress 指向 1Panel 面板端口（%s），面板可能经 Cloudflare Tunnel 公开暴露。面板应只走 tailnet：请删除/改指该 ingress 路由。\n' "$ingress_hits"
    if ((chain_hit)); then
      printf '[注意] cloudflared ingress 另指向本机强代理/docker-proxy 监听端口（%s；ingress %s），该代理经隧道公网可达、ss 看不到其上游。\n' "${chain_desc[*]}" "$chain_hits"
    fi
    if ((ingress_binding_unverified)); then
      printf '[注意] %s。\n' "$ingress_binding_reason"
    fi
    return 2
  fi
  if ((ingress_unverified)); then
    if ((ingress_binding_unverified)); then
      printf '[无法判定] 已发现面板监听合规，但 cloudflared 配置不可读、为空、无 ingress 路由或含无法可靠解析形态，且%s，不能排除 ingress 指向面板端口。请人工核对全部 ingress。\n' "$ingress_binding_reason"
    else
      printf '[无法判定] 已发现面板监听合规，但 cloudflared 配置不可读、为空、无 ingress 路由或含无法可靠解析形态，不能排除 ingress 指向面板端口。请人工核对全部 ingress。\n'
    fi
    if ((chain_hit)); then
      printf '[注意] cloudflared ingress 另指向本机强代理/docker-proxy 监听端口（%s；ingress %s），该代理经隧道公网可达、ss 看不到其上游。\n' "${chain_desc[*]}" "$chain_hits"
    fi
    return 1
  fi
  # 已发现分支同样处理转发面（第十二轮中危 10、第十四轮
  # 12）：面板本体绑 tailnet 合规，不排除面板另经
  # docker-proxy/强代理/通用运行时/未知进程转发暴露。
  if ((docker_exposed || strong_exposed || generic_exposed || other_exposed)); then
    local _why=""
    if ((docker_exposed)); then
      _why="另有 docker-proxy 非管理网转发（${docker_desc[*]}），不能排除面板经容器端口发布"
    fi
    if ((strong_exposed)); then
      [[ -n $_why ]] && _why+="；"
      if ((exposed_same_port)); then
        _why+="另有反向代理/隧道进程在非管理网监听且与面板同端口（${strong_desc[*]}），形态与转发面板端口一致，ss 看不到代理上游、证据不足，不能排除面板经反向代理暴露"
      else
        _why+="另有反向代理/隧道进程在非管理网监听（${strong_desc[*]}），ss 看不到代理上游配置、证据不足，不能排除其转发到面板端口"
      fi
    fi
    if ((generic_exposed)); then
      [[ -n $_why ]] && _why+="；"
      _why+="另有通用运行时进程在非管理网监听（${generic_desc[*]}），ss 看不到其应用逻辑、证据不足，不能排除其为转发到面板端口的脚本/应用"
    fi
    if ((other_exposed)); then
      [[ -n $_why ]] && _why+="；"
      _why+="另有未知进程在非管理网监听（${other_desc[*]}），ss 看不到其应用逻辑、证据不足，不能排除其转发到面板端口"
    fi
    if ((ingress_missing_running)); then
      [[ -n $_why ]] && _why+="；"
      _why+="cloudflared 正在运行但未找到其配置文件（配置路径 $(tsm_strip_ctrl "$cf_conf") 不存在，已探测默认路径集），隧道可能使用非默认路径或远程管理、ingress 无法本地核查，不能排除 ingress 指向面板端口"
    fi
    if ((chain_hit)); then
      [[ -n $_why ]] && _why+="；"
      _why+="cloudflared ingress 指向本机强代理/docker-proxy 监听端口（${chain_desc[*]}；ingress $chain_hits），该代理经隧道公网可达、ss 看不到其上游，不能排除其转发到面板端口"
    fi
    if ((ingress_binding_unverified)); then
      [[ -n $_why ]] && _why+="；"
      _why+="$ingress_binding_reason，不能排除 ingress 指向面板端口"
    fi
    printf '[无法判定] 已发现面板监听合规，但%s。请核对 1Panel 发布端口与绑定、代理上游配置，并确认上述监听确为独立服务。\n' "$_why"
    return 1
  fi
  # 链式代理（第二十一轮中危 8）：面板合规、代理只绑
  # loopback/tailnet 时上方转发面登记不触发，但 ingress
  # 指向该代理端口恰使它公网可达，上游不可见，降级
  # 无法判定（rc=1 注意级，不是面板不合规）。
  if ((chain_hit)); then
    printf '[无法判定] 已发现面板监听合规，但 cloudflared ingress 指向本机强代理/docker-proxy 监听端口（%s；ingress %s），该代理经隧道公网可达且 ss 看不到其上游，不能排除其转发到面板端口。请核对代理上游配置，并确认该 ingress 确为独立公开应用。\n' "${chain_desc[*]}" "$chain_hits"
    if ((ingress_binding_unverified)); then
      printf '[注意] %s。\n' "$ingress_binding_reason"
    fi
    return 1
  fi
  if ((ingress_missing_running)); then
    printf '[无法判定] 已发现面板监听合规，但 cloudflared 正在运行且未找到其配置文件（配置路径 %s 不存在，已探测默认路径集），隧道可能使用非默认路径或远程管理，ingress 路由无法本地核查，不能排除 ingress 指向面板端口。请在 Cloudflare 控制台逐条核对 ingress，或将 TSM_CLOUDFLARED_CONF 指向实际配置。\n' "$(tsm_strip_ctrl "$cf_conf")"
    return 1
  fi
  if ((ingress_binding_unverified)); then
    printf '[无法判定] 已发现面板监听合规，但%s，不能排除 ingress 指向面板端口。请核对运行中 cloudflared 的实际配置，或将 TSM_CLOUDFLARED_CONF 指向其实际 --config。\n' "$ingress_binding_reason"
    return 1
  fi
  if ((unknown_process)); then
    printf '[无法判定] 已发现面板监听合规，但另有进程名不可见的监听（非 root 运行 ss），不能排除第二个面板实例。请以 root 重跑。\n'
    return 1
  fi
  printf '面板绑定合规。\n'
  return 0
}
tsm_vhm_report() {
  local ver rc=0
  printf '== vhm 联动（只读）==\n'
  if ver=$(tsm_vhm_detect); then
    printf 'vhm 已安装：%s\n' "$ver"
  else
    printf '未检测到 vhm（vaultwarden-hardening-manager）。本项目可独立使用；装 vhm 可获得主机层加固。\n'
  fi
  local part
  tsm_sshd_bind_check || { part=$?; ((part > rc)) && rc=$part; }
  tsm_panel_bind_check "${1:-}" "${2:-}" || { part=$?; ((part > rc)) && rc=$part; }
  printf '防火墙所有权：本项目拥有 INPUT 默认策略与 tailscale0 放行；vhm 拥有服务级规则。双方体检互查、互不覆盖。\n'
  return $rc
}
