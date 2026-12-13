# shellcheck shell=bash
# Cloudflare Tunnel 助手：cloudflared 检测、ingress 配置解析与校验、
# Vaultwarden 暴露警告、面板端口×ingress 交叉核对（第十五轮中危 9）。不自动创建隧道（需维护者账号操作），给引导步骤。
# 安全边界：Cloudflare 终止 TLS、能看到明文；Vaultwarden 默认只走 tailnet。
# 由 tsm-common.sh 加载。

# tsm_tunnel_ingress_parse 配置文件 -> TSV：hostname \t service
# 按列表项解析：容忍行尾注释、path 字段、service 在 hostname 前。
# 只做够校验用的解析，不做完整 YAML。
tsm_tunnel_ingress_parse() {
  local conf=$1
  [[ -f $conf ]] || return 1
  awk '
    function clean(v) { gsub(/["\x27]/, "", v); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); return v }
    function is_null(v) {
      # 裸 null/Null/NULL/~ 是 YAML null（第十轮 4）：hostname
      # 为 null 即无主机名限制（catch-all），不是主机名 "null"；
      # 引号 "null" 是字面主机名，不在此列（clean 前判定）。
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      return (v == "null" || v == "Null" || v == "NULL" || v == "~")
    }
    function flush() {
      if (host != "" && svc != "") printf "%s\t%s\n", host, svc
      host = ""; svc = ""
    }
    function norm_keys(t,   q) {
      # 引号键/冒号前空格等合法 YAML 写法归一（审计 M10）：
      # "hostname": / 单引号键 / hostname : 都认。单引号用
      # sprintf 生成，避免与 shell 单引号定界冲突。
      q = sprintf("%c", 39)
      gsub(/"hostname"[[:space:]]*:/, "hostname:", t)
      gsub(q "hostname" q "[[:space:]]*:", "hostname:", t)
      gsub(/hostname[[:space:]]+:/, "hostname:", t)
      gsub(/"service"[[:space:]]*:/, "service:", t)
      gsub(q "service" q "[[:space:]]*:", "service:", t)
      gsub(/service[[:space:]]+:/, "service:", t)
      return t
    }
    function flow_entry(seg,   h, v) {
      # flow 式条目 {hostname: x, service: y}（审计 M13）
      seg = norm_keys(seg)
      if (match(seg, /hostname:[[:space:]]*[^,}]+/)) {
        h = substr(seg, RSTART, RLENGTH); sub(/^hostname:[[:space:]]*/, "", h)
      }
      if (match(seg, /service:[[:space:]]*[^,}]+/)) {
        v = substr(seg, RSTART, RLENGTH); sub(/^service:[[:space:]]*/, "", v)
      }
      if (!is_null(h) && !is_null(v) && clean(h) != "" && clean(v) != "")
        printf "%s\t%s\n", clean(h), clean(v)
    }
    {
      line = norm_keys($0)
      sub(/[[:space:]]#.*$/, "", line)
      if (line ~ /\{/ && line ~ /(hostname|service):/) {
        # 一行可含多个 flow 条目，按 },{ 切分逐个解析
        n = split(line, segs, /\}[[:space:]]*,[[:space:]]*\{/)
        for (i = 1; i <= n; i++) flow_entry(segs[i])
        next
      }
      if (line ~ /^[[:space:]]*-[[:space:]]/) { flush(); sub(/^[[:space:]]*-[[:space:]]*/, "", line) }
      if (line ~ /^[[:space:]]*hostname:/) {
        sub(/^[[:space:]]*hostname:[[:space:]]*/, "", line)
        host = is_null(line) ? "" : clean(line)
      } else if (line ~ /^[[:space:]]*service:/) {
        sub(/^[[:space:]]*service:[[:space:]]*/, "", line)
        svc = is_null(line) ? "" : clean(line)
      }
    }
    END { flush() }
  ' "$conf"
}

# tsm_tunnel_ingress_orphans 配置文件 -> TSV：service \t path
# （service 在前：path 可为空，行首空字段会被 read 的 IFS 吞掉）
# 无 hostname 的条目（第九轮审计 8）：catch-all（仅 service，
# 匹配全部主机名）与 path-only（path+service）此前被 flush
# 静默丢弃，指向 Vaultwarden 时报全正常。单独列出逐条判定，
# 不并入 routes 以免改变既有解析契约。
tsm_tunnel_ingress_orphans() {
  local conf=$1
  [[ -f $conf ]] || return 1
  awk '
    function clean(v) { gsub(/["\x27]/, "", v); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); return v }
    function is_null(v) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      return (v == "null" || v == "Null" || v == "NULL" || v == "~")
    }
    function flush() {
      # 裸 null hostname 按 catch-all 列出（第十轮 4）；null
      # hostname 无 service / service 为 null 用哨兵 "-" 列出
      # 报无法判定，不静默丢弃。
      if (host == "" && svc != "") printf "%s\t%s\n", svc, path
      else if (host_null || svc_null || (host == "" && path != "")) printf "%s\t%s\n", "-", path
      host = ""; svc = ""; path = ""; host_null = 0; svc_null = 0
    }
    function norm_keys(t,   q) {
      q = sprintf("%c", 39)
      gsub(/"hostname"[[:space:]]*:/, "hostname:", t)
      gsub(q "hostname" q "[[:space:]]*:", "hostname:", t)
      gsub(/hostname[[:space:]]+:/, "hostname:", t)
      gsub(/"service"[[:space:]]*:/, "service:", t)
      gsub(q "service" q "[[:space:]]*:", "service:", t)
      gsub(/service[[:space:]]+:/, "service:", t)
      gsub(/"path"[[:space:]]*:/, "path:", t)
      gsub(q "path" q "[[:space:]]*:", "path:", t)
      gsub(/path[[:space:]]+:/, "path:", t)
      return t
    }
    function flow_entry(seg,   h, v, p) {
      seg = norm_keys(seg)
      if (match(seg, /hostname:[[:space:]]*[^,}]+/)) {
        h = substr(seg, RSTART, RLENGTH); sub(/^hostname:[[:space:]]*/, "", h)
      }
      if (match(seg, /service:[[:space:]]*[^,}]+/)) {
        v = substr(seg, RSTART, RLENGTH); sub(/^service:[[:space:]]*/, "", v)
      }
      if (match(seg, /(^|[,{[:space:]])path:[[:space:]]*[^,}]+/)) {
        p = substr(seg, RSTART, RLENGTH); sub(/^.*path:[[:space:]]*/, "", p)
      }
      if ((clean(h) == "" || is_null(h)) && !is_null(v) && clean(v) != "")
        printf "%s\t%s\n", clean(v), clean(p)
      else if (is_null(h) || is_null(v) || (clean(h) == "" && clean(p) != ""))
        printf "%s\t%s\n", "-", clean(p)
    }
    {
      line = norm_keys($0)
      sub(/[[:space:]]#.*$/, "", line)
      if (line ~ /\{/ && line ~ /(hostname|service|path):/) {
        n = split(line, segs, /\}[[:space:]]*,[[:space:]]*\{/)
        for (i = 1; i <= n; i++) flow_entry(segs[i])
        next
      }
      if (line ~ /^[[:space:]]*-[[:space:]]/) { flush(); sub(/^[[:space:]]*-[[:space:]]*/, "", line) }
      else if (line ~ /^[[:space:]]*-[[:space:]]*$/) { flush(); next }
      if (line ~ /^[[:space:]]*hostname:/) {
        sub(/^[[:space:]]*hostname:[[:space:]]*/, "", line)
        if (is_null(line)) { host = ""; host_null = 1 } else host = clean(line)
      } else if (line ~ /^[[:space:]]*service:/) {
        sub(/^[[:space:]]*service:[[:space:]]*/, "", line)
        if (is_null(line)) { svc = ""; svc_null = 1 } else svc = clean(line)
      } else if (line ~ /^[[:space:]]*path:/) {
        sub(/^[[:space:]]*path:[[:space:]]*/, "", line)
        path = clean(line)
      }
    }
    END { flush() }
  ' "$conf"
}

# service 主机/端口统一提取（第十四轮 13）：is_vaultwarden 与
# suspect_local_vw 共用同一口径。此前 is_vaultwarden 用
# ${svc##*:} 取端口，路径/查询串带冒号（http://127.0.0.1:8080
# /path:9999）即错位漏检；suspect 只认 localhost/127./[::1]，
# 0.0.0.0、十进制/八进制/十六进制回环、IPv4-mapped 回环、
# host.docker.internal、docker 网关、tailnet 地址全报正常。
# 输出：主机<TAB>端口（主机小写、去方括号与尾点；端口去
# 前导零）。只看 authority 段：路径/查询串/片段里的冒号与
# vaultwarden 字样不参与判定。
# 无显式端口时按 scheme 补默认端口（第十六轮中危 7）：
# http/ws=80、https/wss=443——cloudflared 实际连的就是默认
# 端口，此前 http://127.0.0.1（面板在 80）与 TSM_VW_PORTS
# 含 80/443 的 http://localhost 都漏检假干净。显式端口非法
# （含空端口、超范围、非数字）不补：配置写错与没写是两回事，
# 补了会捏造命中；裸 IPv6 不补（整段是主机，末组是否端口
# 本就不可判）；tcp/ssh 等无默认端口的 scheme 不补。
_tsm_tunnel_service_host_port() { # $1=service
  local svc=${1,,} scheme authority host port=""
  local explicit_port=0 bare_ipv6=0 rest
  case $svc in
    *://*)
      scheme=${svc%%://*}
      authority=${svc#*://}
      ;;
    # http_status:404 / hello_world / unix:/path 等非 URL
    # service 无主机端口，端口清单不得误命中其尾数。
    *) printf '\t\n'; return 0 ;;
  esac
  authority=${authority%%/*}
  authority=${authority%%\?*}
  authority=${authority%%#*}
  authority=${authority##*@}
  case $authority in
    \[*\]*)
      host=${authority#\[}
      host=${host%%\]*}
      rest=${authority##*\]}
      if [[ -n $rest ]]; then
        # ] 后有任何内容都算显式端口段（:8080 合法，
        # :abc / : / 垃圾后缀非法），非法不补默认端口。
        explicit_port=1
        port=${rest#:}
        [[ $rest == :* ]] || port=""
      fi
      ;;
    *:*.*:*|*:*:*)
      # 裸 IPv6（无方括号，URL 形态非法但配置可能如此写）：
      # 整段作主机，无端口可提取，不把末组当端口，也不补
      # 默认端口。
      host=$authority
      bare_ipv6=1
      ;;
    *:*)
      explicit_port=1
      host=${authority%%:*}
      port=${authority##*:}
      ;;
    *)
      host=$authority
      ;;
  esac
  host=${host%.}
  if ((explicit_port)); then
    # 端口规范化：08080 与 8080 同一端口；超长/超范围/非
    # 数字视为无端口，防算术溢出与清单误命中，且不补默认。
    if [[ $port =~ ^[0-9]+$ ]] && ((${#port} <= 10)); then
      port=$((10#$port))
      ((port >= 1 && port <= 65535)) || port=""
    else
      port=""
    fi
  elif ((bare_ipv6 == 0)) && [[ -n $host ]]; then
    case $scheme in
      http|ws) port=80 ;;
      https|wss) port=443 ;;
    esac
  fi
  printf '%s\t%s\n' "$host" "$port"
}

# inet_aton 形态 IPv4 解析（第十四轮 13）：cloudflared/Go
# 解析器与系统 resolver 认十进制单数（2130706433=127.0.0.1）、
# 八进制段（0177.0.0.1）、十六进制段（0x7f000001、0x7f.1）、
# 省略段（127.1、127.0.1）等形态，只认点分十进制会漏检。
# 成功输出 32 位地址整数，失败返回 1（按主机名处理）。
_tsm_tunnel_ipv4_aton() { # $1=主机
  local host=$1 part val
  local -a parts=() vals=()
  IFS=. read -ra parts <<<"$host"
  ((${#parts[@]} >= 1 && ${#parts[@]} <= 4)) || return 1
  for part in "${parts[@]}"; do
    case $part in
      0[xX][0-9a-fA-F]*)
        ((${#part} <= 10)) || return 1
        val=$((16#${part:2})) ;;
      0[0-9]*)
        # 八进制段含 8/9 是非法 inet_aton 形态，不当地址。
        [[ $part =~ ^0[0-7]+$ ]] || return 1
        ((${#part} <= 12)) || return 1
        val=$((8#$part)) ;;
      [0-9]*)
        [[ $part =~ ^[0-9]+$ ]] || return 1
        ((${#part} <= 10)) || return 1
        val=$((10#$part)) ;;
      *) return 1 ;;
    esac
    vals+=("$val")
  done
  # inet_aton 段宽语义：a.b.c.d 各 8 位；a.b.c 的 c 占 16 位；
  # a.b 的 b 占 24 位；单数占 32 位。超宽即非法形态。
  case ${#vals[@]} in
    1) ((vals[0] <= 4294967295)) || return 1
       printf '%s\n' "${vals[0]}" ;;
    2) ((vals[0] <= 255 && vals[1] <= 16777215)) || return 1
       printf '%s\n' $((vals[0] * 16777216 + vals[1])) ;;
    3) ((vals[0] <= 255 && vals[1] <= 255 && vals[2] <= 65535)) || return 1
       printf '%s\n' $((vals[0] * 16777216 + vals[1] * 65536 + vals[2])) ;;
    4) ((vals[0] <= 255 && vals[1] <= 255 && vals[2] <= 255 && vals[3] <= 255)) || return 1
       printf '%s\n' $((vals[0] * 16777216 + vals[1] * 65536 + vals[2] * 256 + vals[3])) ;;
  esac
}

# 32 位 IPv4 整数是否本地/内网可达面：回环 127/8、全零
# （0.0.0.0 本机）、tailnet 100.64/10、私网 10/8、172.16/12
# （含 docker 网关 172.17.0.1 等网桥地址）、192.168/16、
# 链路本地 169.254/16。指向这些地址的 8080 无法排除是
# 本机/内网 Vaultwarden。
_tsm_tunnel_ipv4_localish() { # $1=32 位整数
  local addr=$1 o1 o2
  o1=$((addr / 16777216))
  o2=$(((addr / 65536) % 256))
  if ((addr == 0 || o1 == 127 || o1 == 10 ||
       (o1 == 100 && o2 >= 64 && o2 <= 127) ||
       (o1 == 172 && o2 >= 16 && o2 <= 31) ||
       (o1 == 192 && o2 == 168) ||
       (o1 == 169 && o2 == 254))); then
    return 0
  fi
  return 1
}

# IPv6 主机是否本地/内网面：::1、::、fe80::/10、fc00::/7
# （含 tailnet fd7a:115c:a1e0::/48）、IPv4-mapped
# （::ffff:127.0.0.1、::ffff:7f00:1、展开式）按内嵌 IPv4
# 判定。展开 :: 与内嵌点分段后按 8 组判定，解析不了返回 1。
_tsm_tunnel_ipv6_localish() { # $1=主机（小写、无方括号）
  local host=${1%%\%*} left right group v4
  local -a lgroups=() rgroups=() groups=()
  # 末段内嵌点分 IPv4（mapped 形态）先换成两组十六进制，
  # 再展开 ::，避免补零位置错位。
  if [[ $host == *.* ]]; then
    v4=$(_tsm_tunnel_ipv4_aton "${host##*:}") || return 1
    host="${host%:*}:$(printf '%x:%x' $((v4 / 65536)) $((v4 % 65536)))"
  fi
  case $host in
    *::*)
      left=${host%%::*}
      right=${host#*::}
      [[ -n $left ]] && IFS=: read -ra lgroups <<<"$left"
      [[ -n $right ]] && IFS=: read -ra rgroups <<<"$right"
      ;;
    *)
      IFS=: read -ra lgroups <<<"$host"
      ;;
  esac
  local total=$((${#lgroups[@]} + ${#rgroups[@]}))
  ((total <= 8)) || return 1
  groups=("${lgroups[@]}")
  local i
  for ((i = total; i < 8; i++)); do groups+=("0"); done
  groups+=("${rgroups[@]}")
  ((${#groups[@]} == 8)) || return 1
  local -a vals=()
  for group in "${groups[@]}"; do
    [[ $group =~ ^[0-9a-f]{1,4}$ ]] || return 1
    vals+=($((16#$group)))
  done
  # ::1 回环、:: 未指定（本机）
  if ((vals[0] == 0 && vals[1] == 0 && vals[2] == 0 && vals[3] == 0 &&
       vals[4] == 0 && vals[5] == 0 && vals[6] == 0 &&
       (vals[7] == 0 || vals[7] == 1))); then
    return 0
  fi
  # IPv4-mapped ::ffff:a.b.c.d 按内嵌地址判定
  if ((vals[0] == 0 && vals[1] == 0 && vals[2] == 0 && vals[3] == 0 &&
       vals[4] == 0 && vals[5] == 65535)); then
    _tsm_tunnel_ipv4_localish $((vals[6] * 65536 + vals[7]))
    return $?
  fi
  # fe80::/10 链路本地、fc00::/7 ULA（含 tailnet）
  if ((vals[0] >= 0xfe80 && vals[0] <= 0xfebf)); then return 0; fi
  if ((vals[0] >= 0xfc00 && vals[0] <= 0xfdff)); then return 0; fi
  return 1
}

# service 主机是否本地/内网面（第十四轮 13）：localhost 及其
# 子域、host.docker.internal 等容器宿主名、单标签主机名
# （容器/内网服务名）、.local/.internal/.lan/.home.arpa
# 内网后缀、inet_aton 任意形态的本地/内网 IPv4、本地/内网
# IPv6。公网域名/IP 返回 1。
_tsm_tunnel_host_localish() { # $1=主机（小写）
  local host=$1 addr
  case $host in
    localhost|*.localhost|host.docker.internal|\
    gateway.docker.internal|host.containers.internal|\
    *.local|*.internal|*.lan|*.home.arpa) return 0 ;;
  esac
  if [[ $host == *:* ]]; then
    _tsm_tunnel_ipv6_localish "$host"
    return $?
  fi
  if addr=$(_tsm_tunnel_ipv4_aton "$host"); then
    _tsm_tunnel_ipv4_localish "$addr"
    return $?
  fi
  # 单标签主机名（无点）：容器名/内网短名，解析在本机或
  # 内网 DNS，不当公网域名放行。
  if [[ $host =~ ^[a-z0-9_-]+$ ]]; then
    return 0
  fi
  return 1
}

# unix socket service 的路径（第二十一轮中危 8）：
# service: unix:/run/1panel.sock 无主机/端口，host/port
# 提取返回空，此前 socket 路径里的身份字样不参与判定，
# 面板/Vaultwarden 经 unix socket 暴露报合规/正常。
# socket 路径本身即服务身份（无主机名段可看），含
# 1panel/vaultwarden/bitwarden 时按容器名同口径警告/
# 降级。输出小写路径，非 unix service 输出空；只认
# unix: 前缀（cloudflared 形态 unix:/path，容忍
# unix://path 与大小写），http 路径里的字样仍不算。
# 第二十二轮低危补分隔符/缩写变体：1-panel.sock
# （1 与 panel 间 [-_.] 分隔）与 vw.sock/bw.sock
# （与主机名/容器名判定已用的 vw/bw 缩写同口径）。
# 变体按 token 判定（路径按 /[-_.] 切分）：1 与
# panel 须相邻 token（21-panel、panel 单独出现不
# 命中），vw/bw 须为完整 token（可带数字后缀，
# preview/dev-web 等含字母序列不命中）。
_tsm_tunnel_unix_socket_path() { # $1=service
  local svc=${1,,}
  case $svc in
    unix://*) printf '%s\n' "${svc#unix://}" ;;
    unix:*) printf '%s\n' "${svc#unix:}" ;;
    *) printf '\n' ;;
  esac
}

# unix socket 路径是否面板身份（$1=小写 socket 路径）：
# 含 1panel 子串（既有口径）或 1/panel 相邻 token
# （1-panel.sock、my-1_panel.sock 等分隔符变体，
# panel 可带数字后缀如 1-panel2.sock）。
_tsm_tunnel_unix_sock_is_panel() {
  local sock=$1 prev="" token
  [[ -n $sock ]] || return 1
  [[ $sock == *1panel* ]] && return 0
  local -a tokens=()
  IFS='/-_.' read -ra tokens <<<"$sock"
  for token in "${tokens[@]}"; do
    if [[ $prev == 1 && $token =~ ^panel[0-9]*$ ]]; then
      return 0
    fi
    prev=$token
  done
  return 1
}

# unix socket 路径是否 Vaultwarden 缩写身份
# （$1=小写 socket 路径）：vw/bw 完整 token（可带
# 数字后缀），如 vw.sock、my-vw.sock、/run/vw/app.sock。
_tsm_tunnel_unix_sock_is_vw_abbr() {
  local sock=$1 token
  [[ -n $sock ]] || return 1
  local -a tokens=()
  IFS='/-_.' read -ra tokens <<<"$sock"
  for token in "${tokens[@]}"; do
    [[ $token =~ ^(vw|bw)[0-9]*$ ]] && return 0
  done
  return 1
}

# 判断一条 ingress 是否疑似暴露 Vaultwarden：
# hostname 含 vault/bitwarden、service 主机名段含
# vaultwarden/bitwarden（容器名，如 http://vaultwarden:8080，
# 第八轮审计 9）、unix socket 路径含 vaultwarden/
# bitwarden（第二十一轮中危 8）或 vw/bw 缩写 token
# （vw.sock，第二十二轮低危），或 service 端口命中
# TSM_VW_PORTS。service 只看主机名段：http 路径/查询串
# 里出现 vaultwarden 不算，unix socket 路径是身份本身。
tsm_tunnel_is_vaultwarden() {
  local host=$1 svc=$2 port p svc_host sock
  case ${host,,} in
    *vault*|*bitwarden*|bw.*|*.bw.*) return 0 ;;
  esac
  IFS=$'\t' read -r svc_host port <<<"$(_tsm_tunnel_service_host_port "$svc")"
  case $svc_host in
    *vaultwarden*|*bitwarden*|vw|bw|vault|vw.*|bw.*) return 0 ;;
  esac
  sock=$(_tsm_tunnel_unix_socket_path "$svc")
  case $sock in
    *vaultwarden*|*bitwarden*|*vault[-_.]warden*|*bit[-_.]warden*)
      return 0 ;;
  esac
  _tsm_tunnel_unix_sock_is_vw_abbr "$sock" && return 0
  for p in ${TSM_VW_PORTS:-}; do
    [[ -n $port && $port == "$p" ]] && return 0
  done
  return 1
}

# 本地/内网型 Vaultwarden 的可查部分（第九轮低危、第十四轮
# 13）：未配置 TSM_VW_PORTS 时，本地/内网面主机（回环任意
# 形态、0.0.0.0、host.docker.internal、docker 网关、tailnet
# 地址、私网、容器短名等，见 _tsm_tunnel_host_localish）的
# 8080（Vaultwarden 容器默认端口）无法排除是 Vaultwarden，
# 报注意而非正常；已配置端口清单时以清单为准（命中由
# is_vaultwarden 报警告），不再猜测。$1=service。
tsm_tunnel_suspect_local_vw() {
  local svc=$1 svc_host port
  [[ -z ${TSM_VW_PORTS:-} ]] || return 1
  IFS=$'\t' read -r svc_host port <<<"$(_tsm_tunnel_service_host_port "$svc")"
  [[ $port == 8080 ]] || return 1
  _tsm_tunnel_host_localish "$svc_host"
}

# 配置是否含 NUL 字节（第二十轮低危）：含 NUL 时 grep 把
# 文件当二进制，只往 stderr 打 "binary file matches" 且
# stdout 为空，计数/正文被掏空后假干净；bash 命令替换
# 捕获含 NUL 输出还会打 warning 噪声。tr 删 NUL 后与原
# 文件 cmp，不等即含 NUL（中文注释等 UTF-8 字节不误报，
# 不用 [^[:print:]] 之类 locale 相关判据）。
_tsm_tunnel_conf_has_nul() { # $1=配置文件
  [[ -f $1 && -r $1 ]] || return 1
  ! tr -d '\000' <"$1" 2>/dev/null | cmp -s - "$1" 2>/dev/null
}

# 无法可靠解析的合法 YAML 形态检测（第八轮审计 8）：双引号键
# 转义（"host\u006eame"）、显式键（? hostname）、block scalar
# 值（hostname: >-）、大小写键（Hostname）等，解析器会静默
# 丢弃或捏造路由。命中输出形态名（空格分隔），无命中输出空；
# report 据此报无法判定，绝不把漏检条目当正常。注释先剥掉，
# 注释里提到这些写法不误报。含 NUL 字节（第二十轮低危）
# 直接计入无法判定，正文先删 NUL 再 grep -a，stderr 不
# 泄漏 binary file matches / 命令替换 warning 噪声。
tsm_tunnel_yaml_unparsable() {
  local conf=$1 body reasons=() k joined
  if _tsm_tunnel_conf_has_nul "$conf"; then
    reasons+=("含 NUL 字节")
  fi
  body=$(tr -d '\000' <"$conf" 2>/dev/null |
    grep -avE '^[[:space:]]*#' | sed -E 's/[[:space:]]#.*$//' || true)
  while IFS= read -r k; do
    case $k in
      hostname|service) ;;
      *)
        joined=" ${reasons[*]} "
        [[ $joined == *" 大小写键 "* ]] || reasons+=("大小写键")
        ;;
    esac
  done < <(grep -aoiE "[\"']?(hostname|service)[\"']?[[:space:]]*:" <<<"$body" |
    tr -d "\"' \t:" || true)
  if grep -aqE '^[[:space:]]*(-[[:space:]]+)?\?[[:space:]]' <<<"$body"; then
    reasons+=("显式键")
  fi
  # 缩进续行位置的转义键同样要认（第九轮审计 9）：条目以裸 "-"
  # 起行、键在下一行缩进时，行首是空格而非 "-"，旧正则漏检且
  # 解析器会把其 service 串到上一条路由上捏造正常行。
  # 锚点/标签/显式键修饰前缀后的转义键同样要认（第二十一轮
  # 中危 7）：块式 &a "\u0074oken":、flow 内
  # {? &a "\u0074oken": …} 此前前缀使「行首或 [{,] 后紧跟
  # 引号」的旧正则漏检，顶层 token 键被藏匿假干净。修饰符
  # 可任意组合重复（? &a / !!str / &a ? 等）。
  if grep -aqE '(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)((\?|&[^[:space:],}]+|![^[:space:],}]+)[[:space:]]+)*"[^"]*\\[^"]*"[[:space:]]*:' <<<"$body"; then
    reasons+=("带转义的引号键")
  fi
  if grep -aqE "(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)((\?|&[^[:space:],}]+|![^[:space:],}]+)[[:space:]]+)*'[^']*''[^']*'[[:space:]]*:" <<<"$body"; then
    reasons+=("带转义的引号键")
  fi
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]*[>|]([+-][0-9]?|[0-9][+-]?)?[[:space:]]*$" <<<"$body"; then
    reasons+=("block scalar 值")
  fi
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]*\"[^\"]*\\\\" <<<"$body"; then
    reasons+=("带转义的引号值")
  fi
  # 合并键含 flow 形态（第二十轮中危 12）：{<<: {token: …},
  # ingress: […]} 能把顶层路由键藏进被合并映射，块式
  # <<: 与 flow 内 [{,] 后的 <<: 一律无法判定。
  if grep -aqE '^[[:space:]]*(-[[:space:]]+)?<<[[:space:]]*:' <<<"$body" ||
     grep -aqE '(^|[{,])[[:space:]]*<<[[:space:]]*:' <<<"$body"; then
    reasons+=("合并键")
  fi
  # 锚点/标签单独占行尾、真值在下一行缩进续行时旧正则要求其后
  # 有空格而漏检（第九轮审计 9：hostname: &a 换行值被捏造成
  # 主机名 "&a" 报正常；service: &s、hostname: !!str 同理）。
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]*((&[A-Za-z0-9_-]+|![^[:space:],}]*)([[:space:],}]|\$)|\\*[A-Za-z0-9_-])" <<<"$body"; then
    reasons+=("锚点/别名/标签值")
  fi
  # 值为空、真值在缩进续行（hostname: 换行缩进值）解析器取到
  # 空串会丢弃整条或串到相邻条目，必须报无法判定。
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]*([,}]|\$)" <<<"$body"; then
    reasons+=("值为空/续行")
  fi
  # 锚点/标签在键之前（- !!str hostname: x、- &a 占行尾后接
  # 缩进映射）与别名作键（*a: x），解析器同样认不出。
  if grep -aqiE "(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)(&[A-Za-z0-9_-]+|![^[:space:]]+)[[:space:]]+[\"']?(hostname|service)[\"']?[[:space:]]*:" <<<"$body" ||
     grep -aqE '^[[:space:]]*-[[:space:]]+(&[A-Za-z0-9_-]+|![^[:space:]]+)[[:space:]]*$' <<<"$body"; then
    reasons+=("锚点/标签键")
  fi
  if grep -aqE '(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)\*[A-Za-z0-9_-]+[[:space:]]*:' <<<"$body"; then
    reasons+=("别名键")
  fi
  # 引号值/键未在本行闭合（跨行引号标量）：解析器截断或丢弃。
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]+\"[^\"]*\$" <<<"$body" ||
     grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]+'[^']*\$" <<<"$body" ||
     grep -aqE '^[[:space:]]*(-[[:space:]]+)?"[^"]*$' <<<"$body" ||
     grep -aqE "^[[:space:]]*(-[[:space:]]+)?'[^']*\$" <<<"$body"; then
    reasons+=("引号未闭合/跨行")
  fi
  # 平标量续行：hostname/service 值下一行是更深缩进的裸标量，
  # YAML 折叠拼接，解析器只取首行截断值。
  if awk '
    {
      line = $0
      indent = match(line, /[^ ]/) ? RSTART - 1 : length(line)
      stripped = substr(line, indent + 1)
      if (prev_hs && stripped != "" && indent > prev_indent &&
          stripped !~ /^[A-Za-z0-9_"'"'"'-]+[[:space:]]*:/ &&
          stripped !~ /^-([[:space:]]|$)/) found = 1
      prev_hs = 0
      if (line ~ /^[[:space:]]*(-[[:space:]]+)?["'"'"']?(hostname|service)["'"'"']?[[:space:]]*:[[:space:]]*[^[:space:]]/) {
        prev_hs = 1
        # 键的缩进：行首空格加可选 "- " 前缀
        rest = line
        sub(/^[[:space:]]*/, "", rest)
        prev_indent = length(line) - length(rest)
        if (rest ~ /^-[[:space:]]/) prev_indent += 2
      }
    }
    END { exit(found ? 0 : 1) }
  ' <<<"$body"; then
    reasons+=("标量续行")
  fi
  # tab 缩进（第十四轮低危）：YAML 禁止 tab 作缩进，cloudflared
  # 会拒绝整份配置；解析器 [[:space:]] 却认 tab，会把非法
  # 配置的路由当正常报出。行首空白含 tab、或 "- " 后 tab
  # 接键，一律报无法判定（注释已剥，注释里的 tab 不误报）。
  if grep -aqE "^[ ]*"$'\t' <<<"$body" ||
     grep -aqE '^[[:space:]]*-[ ]*'$'\t' <<<"$body"; then
    reasons+=("tab 缩进")
  fi
  # 同一条目内重复 hostname/service/path 键（第十四轮低危）：
  # YAML 重复映射键各解析器口径不一（报错/取首/取末），本
  # 解析器取末值——首个 service 指向 Vaultwarden、第二个
  # 指向无害服务时会被捏造成正常路由。块式按条目（"- " 起
  # 行）重置计数，flow 式按 {...} 段内计数，重复即无法判定。
  if awk '
    function key_of(line,   t) {
      t = line
      sub(/^[[:space:]]*(-[[:space:]]+)?/, "", t)
      sub(/^["\x27]/, "", t)
      if (t ~ /^hostname["\x27]?[[:space:]]*:/) return "hostname"
      if (t ~ /^service["\x27]?[[:space:]]*:/) return "service"
      if (t ~ /^path["\x27]?[[:space:]]*:/) return "path"
      return ""
    }
    function count_in(seg, key,   n, tmp) {
      tmp = seg
      n = gsub("(^|[,{[:space:]\"'"'"'])" key "[\"'"'"']?[[:space:]]*:", ":", tmp)
      return n
    }
    {
      line = $0
      if (line ~ /\{/ && line ~ /(hostname|service|path):/) {
        n = split(line, segs, /\}[[:space:]]*,[[:space:]]*\{/)
        for (i = 1; i <= n; i++) {
          if (count_in(segs[i], "hostname") > 1 ||
              count_in(segs[i], "service") > 1 ||
              count_in(segs[i], "path") > 1) found = 1
        }
        next
      }
      if (line ~ /^[[:space:]]*-[[:space:]]/ || line ~ /^[[:space:]]*-[[:space:]]*$/) {
        seen_hostname = 0; seen_service = 0; seen_path = 0
      }
      k = key_of(line)
      if (k == "hostname") { if (seen_hostname) found = 1; seen_hostname = 1 }
      else if (k == "service") { if (seen_service) found = 1; seen_service = 1 }
      else if (k == "path") { if (seen_path) found = 1; seen_path = 1 }
    }
    END { exit(found ? 0 : 1) }
  ' <<<"$body"; then
    reasons+=("重复键")
  fi
  if ((${#reasons[@]} > 0)); then
    printf '%s' "${reasons[*]}"
  fi
}

# 顶层路由/模式键检测（第十八轮低危、第十九轮中危 10/低危、
# 第二十轮中危 12/13）：顶层 url: 是单服务转发形态，
# token:/token-file: 是远程管理形态，warp-routing: 打开
# WARP 私网路由，bastion:/socks5:/hello-world:/
# quick-tunnel: 是 bastion/socks 代理或试用隧道模式——
# 与 ingress 并存时 ingress 都不是完整路由/可达面来源，
# 哪份生效语义未验，调用方一律降级无法判定，不把
# ingress 核对当完整结论。ingress service: bastion/
# socks-proxy/hello_world 与 originRequest bastionMode
# 同样绕过 ingress 路由，一并计入（见下方包装函数）。
# 顶层起始形态先分类（第二十轮中危 12）：剥 BOM 后认
# 块映射（首个键的缩进即顶层基准，统一缩进 1 空格等
# 同样认，基准以下的 dedent 行降级）、flow 映射（含
# 缩进 flow、锚点/标签前缀 &a {…} / !!map {…}、--- 后
# flow）、锚点/标签单独占行后接块映射；flow 合并键
# {<<: …}、根序列/标量、flow 未闭合、块映射中途出现
# flow 节点等无法归类形态输出 unclassified 降级无法
# 判定，不假干净。正常 cloudflared 块式配置（tunnel:/
# credentials-file:/ingress: 等列 0 键、ingress 序列与
# 顶层键同缩进）不误报。flow 平标量含撇号/引号
# （tunnel: abc'def）不进引号状态吞后续段：引号只在
# 标量起始位置（{[, 后、键值分隔冒号后、锚点/标签后）
# 打开。值为空/null/~ 不算存在（url: null 不降级口径
# 不变）；warp-routing 与模式键显式关闭不算存在：标量
# false/no/off、块式直接子键 enabled: false（只认直接
# 子键，foo.enabled: false 这类嵌套不算关闭，第二十轮
# 低危）、flow 内联 {enabled: false}（只认直接键）。
# 注释不计，缩进的同名键（ingress 条目内字段）不算
# 顶层。键名大小写不敏感（Token: 等保守计入）。
# 输出命中的键名（空格分隔，固定顺序，不含任何值，
# token 值绝不输出）；无命中输出空。
_tsm_tunnel_top_keys_scan() { # $1=配置文件
  local conf=$1
  [[ -f $conf && -r $conf ]] || return 1
  LC_ALL=C awk '
    function trim(v) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); return v }
    function unquote(v,   q) {
      v = trim(v)
      if (length(v) >= 2) {
        q = substr(v, 1, 1)
        if ((q == "\"" || q == sq) && substr(v, length(v), 1) == q)
          v = substr(v, 2, length(v) - 2)
      }
      return trim(v)
    }
    function is_null(v) {
      v = unquote(v)
      return (v == "" || v == "null" || v == "Null" ||
              v == "NULL" || v == "~")
    }
    function is_bool_mode(k) {
      return (k == "warp-routing" || k == "bastion" ||
              k == "socks5" || k == "hello-world" ||
              k == "quick-tunnel")
    }
    function is_false_scalar(v) {
      v = tolower(unquote(v))
      return (v == "false" || v == "no" || v == "off")
    }
    # 解析一段 key: value 到全局 pk/pv。键前修饰符先循环
    # 剥离（第二十一轮中危 7）：锚点/标签/显式键指示符可
    # 任意组合出现在键之前（&a token:、!!str token:、
    # ? &a token:、? !!str token: 均为合法 YAML 且 token
    # 键成立），此前 flow 段不剥前缀、解析失败后静默
    # 放弃，顶层 wanted 键被藏匿假干净；块式同口径，
    # url/warp-routing/bastion 等全部 wanted 键同修。
    function parse_kv(t,   q, end, rest) {
      pk = ""; pv = ""
      while (1) {
        t = trim(t)
        if (sub(/^\?[[:space:]]+/, "", t)) continue
        if (sub(/^&[^[:space:]{}\[\],]+[[:space:]]+/, "", t)) continue
        if (sub(/^![^[:space:]{}\[\],]*[[:space:]]+/, "", t)) continue
        break
      }
      q = substr(t, 1, 1)
      if (q == "\"" || q == sq) {
        end = index(substr(t, 2), q)
        if (end == 0) return 0
        pk = substr(t, 2, end - 1)
        rest = substr(t, end + 2)
      } else {
        if (!match(t, /^[A-Za-z0-9_-]+/)) return 0
        pk = substr(t, RSTART, RLENGTH)
        rest = substr(t, RLENGTH + 1)
      }
      rest = trim(rest)
      if (substr(rest, 1, 1) != ":") return 0
      pv = substr(rest, 2)
      return 1
    }
    # flow 映射值 {…} 是否以直接键 enabled: false 关闭：
    # 只认深度 1 的直接键，{foo: {enabled: false}} 不算
    # （第二十轮低危）；enabled 非 false 出现即未关闭。
    function flow_enabled_false(v,   i, c, depth, seg, r) {
      depth = 0; seg = ""
      for (i = 1; i <= length(v); i++) {
        c = substr(v, i, 1)
        if (c == "{") { depth++; if (depth > 1) seg = seg c; continue }
        if (c == "}") {
          if (depth == 1) {
            r = seg_enabled(seg)
            if (r < 0) return 0
            return (r > 0 || found_disabled)
          }
          depth--; seg = seg c; continue
        }
        if (c == "," && depth == 1) {
          r = seg_enabled(seg)
          if (r < 0) return 0
          if (r > 0) found_disabled = 1
          seg = ""; continue
        }
        seg = seg c
      }
      r = seg_enabled(seg)
      if (r < 0) return 0
      return (r > 0 || found_disabled)
    }
    function seg_enabled(seg) {
      if (!parse_kv(seg)) return 0
      if (tolower(pk) != "enabled") return 0
      return is_false_scalar(pv) ? 1 : -1
    }
    function value_present(k, v,   lv) {
      if (is_null(v)) return 0
      if (is_bool_mode(k)) {
        lv = tolower(trim(v))
        if (lv == "false" || lv == "no" || lv == "off") return 0
        if (substr(lv, 1, 1) == "{") {
          found_disabled = 0
          return flow_enabled_false(lv) ? 0 : 1
        }
      }
      return 1
    }
    function eval_segment(seg,   k, v) {
      if (trim(seg) ~ /^<<[[:space:]]*:/) { unclassified = 1; return }
      if (parse_kv(seg)) {
        k = tolower(pk); v = pv
        if ((k in wanted) && value_present(k, v)) present[k] = 1
      } else if (trim(seg) != "") {
        # 解析失败的顶层 flow 段一律无法归类（第二十一轮
        # 中危 7）：静默放弃会把藏匿形态当无此键假干净。
        # 空段（尾逗号）是合法 flow 形态，不降级；正常
        # 键值段（锚点/标签在值侧等）解析成立，不误报。
        unclassified = 1
      }
    }
    function finalize_pending() {
      if (pending != "" && is_bool_mode(pending) &&
          pending_nested && !bool_disabled)
        present[pending] = 1
      pending = ""; pending_nested = 0; bool_disabled = 0
      child_indent = -1; explicit = 0; enabled_seen = 0
    }
    # 剥行首锚点/标签前缀（&a {…}、!!map {…}、&a 单独
    # 占行、&a token: …）：标签只在后接 flow/锚点/行尾
    # 时在此剥，!!str token: 这类标签后接块键的形态原样
    # 返回，由 parse_kv 剥键前修饰符后按真键判定
    # （第二十一轮中危 7）。
    function strip_prefixes(t,   rest, rt) {
      while (1) {
        t = trim(t)
        if (match(t, /^&[^[:space:]{}\[\],]+([[:space:]]+|$)/)) {
          t = substr(t, RLENGTH + 1); continue
        }
        if (match(t, /^![^[:space:]]*([[:space:]]+|$)/)) {
          rest = substr(t, RLENGTH + 1); rt = trim(rest)
          if (rt == "" || substr(rt, 1, 1) == "{" ||
              substr(rt, 1, 1) == "&") {
            t = rest; continue
          }
          return t
        }
        break
      }
      return trim(t)
    }
    # flow 顶层映射扫描：只在顶层深度（brace=1、bracket=0）
    # 以逗号切分键值段，嵌套结构内的逗号/括号不切分；段
    # 可跨行，值在下一行同样认。引号只在标量起始位置
    # 打开（scalar_start：{[, 后、键值分隔冒号后、锚点/
    # 标签/?/- 指示符后），平标量中途的撇号/引号
    # （abc'\''def、abc"def、abc:"x）不进引号状态吞后续
    # 段（第二十轮中危 12）。冒号是否键值分隔：后接
    # 空白/逗号/闭括号/行尾，或前一 token 是引号标量/
    # 闭括号（JSON 式 "token":"x"）；平标量内冒号
    # （abc:"x）不是分隔。
    function scan_flow(line,   i, c, n, nxt) {
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        nxt = substr(line, i + 1, 1)
        if (in_d) {
          seg = seg c
          if (esc) esc = 0
          else if (c == "\\") esc = 1
          else if (c == "\"") { in_d = 0; prev_sig = c; scalar_start = 0 }
          continue
        }
        if (in_s) {
          seg = seg c
          if (c == sq) {
            if (nxt == sq) { seg = seg nxt; i++ }
            else { in_s = 0; prev_sig = c; scalar_start = 0 }
          }
          continue
        }
        if (anchor_token) {
          seg = seg c
          if (c == " " || c == "\t") anchor_token = 0
          else prev_sig = c
          continue
        }
        if (c == "\"" || c == sq) {
          if (scalar_start) {
            if (c == "\"") in_d = 1; else in_s = 1
          } else {
            scalar_start = 0
          }
          seg = seg c; prev_sig = c; continue
        }
        if (c == "{" || c == "[") {
          if (c == "{") { brace++; if (brace > 1) seg = seg c }
          else { bracket++; seg = seg c }
          prev_sig = c; scalar_start = 1; continue
        }
        if (c == "}") {
          if (brace == 1 && bracket == 0) {
            eval_segment(seg); seg = ""; brace = 0; flow = 0
          } else {
            if (brace > 0) brace--
            seg = seg c
          }
          prev_sig = c; scalar_start = 0; continue
        }
        if (c == "]") {
          if (bracket > 0) bracket--
          seg = seg c; prev_sig = c; scalar_start = 0; continue
        }
        if (c == ",") {
          if (brace == 1 && bracket == 0) { eval_segment(seg); seg = "" }
          else seg = seg c
          prev_sig = c; scalar_start = 1; continue
        }
        if (c == ":") {
          seg = seg c
          if (nxt == "" || nxt == " " || nxt == "\t" ||
              nxt == "," || nxt == "}" || nxt == "]" ||
              prev_sig == "\"" || prev_sig == sq ||
              prev_sig == "}" || prev_sig == "]")
            scalar_start = 1
          else
            scalar_start = 0
          prev_sig = c; continue
        }
        if (scalar_start && (c == "&" || c == "!") &&
            nxt != "" && nxt != " " && nxt != "\t") {
          anchor_token = 1
          seg = seg c; prev_sig = c; continue
        }
        if (scalar_start && (c == "?" || c == "-") &&
            (nxt == " " || nxt == "\t")) {
          seg = seg c; prev_sig = c; continue
        }
        seg = seg c
        if (c != " " && c != "\t") { prev_sig = c; scalar_start = 0 }
      }
      if (flow) seg = seg " "
    }
    function start_flow(t) {
      flow = 1; brace = 0; bracket = 0; seg = ""
      in_d = 0; in_s = 0; esc = 0; prev_sig = ""
      scalar_start = 1; anchor_token = 0
      scan_flow(t)
    }
    # 顶层基准缩进处的一行（块映射键/序列项/显式键等）
    function top_line(t,   k, v) {
      if (t == "") { unclassified = 1; return }
      if (substr(t, 1, 1) == "{") {
        # 块映射中途的 flow 节点无法归类，仍扫描收集键名
        unclassified = 1; start_flow(t); return
      }
      if (t ~ /^<<[[:space:]]*:/) { unclassified = 1; return }
      if (t ~ /^-([[:space:]]|$)/) return
      if (parse_kv(t)) {
        k = tolower(pk); v = pv
        if (k in wanted) {
          if (trim(v) == "") {
            pending = k; pending_nested = 0; bool_disabled = 0
            child_indent = -1; explicit = 0; enabled_seen = 0
          } else if (value_present(k, v)) {
            present[k] = 1
          }
        }
        return
      }
      if (t ~ /^\?[[:space:]]/ && pk != "") {
        k = tolower(pk)
        if (k in wanted) {
          pending = k; pending_nested = 0; bool_disabled = 0
          child_indent = -1; explicit = 1; enabled_seen = 0
        }
        return
      }
      unclassified = 1
    }
    BEGIN {
      sq = sprintf("%c", 39)
      bom = sprintf("%c%c%c", 239, 187, 191)
      wanted["url"] = 1; wanted["token"] = 1
      wanted["token-file"] = 1; wanted["warp-routing"] = 1
      wanted["bastion"] = 1; wanted["socks5"] = 1
      wanted["hello-world"] = 1; wanted["quick-tunnel"] = 1
      started = 0; base = -1; root_flow = 0; unclassified = 0
      flow = 0; pending = ""; need_doc = 0; ended = 0
    }
    {
      line = $0
      if (NR == 1 && substr(line, 1, 3) == bom) line = substr(line, 4)
      sub(/[[:space:]]#.*$/, "", line)
      if (flow) { scan_flow(line); next }
      if (trim(line) == "") next
      if (substr(trim(line), 1, 1) == "#") next
      if (!started && substr(trim(line), 1, 1) == "%") {
        need_doc = 1; next
      }
      if (line ~ /^---([[:space:]]|$)/) {
        finalize_pending()
        if (started) unclassified = 1
        need_doc = 0; ended = 0
        sub(/^---[[:space:]]*/, "", line)
        if (trim(line) == "") next
      } else if (line ~ /^\.\.\.([[:space:]]|$)/) {
        finalize_pending()
        ended = 1; next
      }
      if (ended) unclassified = 1
      indent = 0
      while (substr(line, indent + 1, 1) == " " ||
             substr(line, indent + 1, 1) == "\t") indent++
      content = substr(line, indent + 1)
      if (pending != "") {
        if (explicit && indent == base &&
            substr(content, 1, 1) == ":") {
          if (value_present(pending, substr(content, 2)))
            present[pending] = 1
          finalize_pending()
          next
        }
        if (indent > base) {
          pending_nested = 1
          if (is_bool_mode(pending)) {
            if (child_indent < 0) child_indent = indent
            if (indent == child_indent) {
              t = strip_prefixes(content)
              if (substr(t, 1, 1) == "{") {
                found_disabled = 0
                bool_disabled = flow_enabled_false(t) ? 1 : 0
              } else if (is_false_scalar(t)) {
                bool_disabled = 1
              } else if (parse_kv(t) &&
                         tolower(pk) == "enabled") {
                # 重复 enabled 键口径不一，不算显式关闭
                if (enabled_seen) bool_disabled = 0
                else {
                  enabled_seen = 1
                  bool_disabled = is_false_scalar(pv) ? 1 : 0
                }
              }
            }
            next
          }
          # url/token/token-file 的缩进续行即其值
          present[pending] = 1
          finalize_pending()
          next
        }
        finalize_pending()
      }
      if (!started) {
        if (need_doc) unclassified = 1
        t = strip_prefixes(content)
        if (t == "") next
        started = 1
        if (substr(t, 1, 1) == "{") {
          root_flow = 1; start_flow(t); next
        }
        base = indent
        if (parse_kv(t) || (t ~ /^\?[[:space:]]/ && pk != "") ||
            t ~ /^-([[:space:]]|$)/) {
          if (t ~ /^-([[:space:]]|$)/) unclassified = 1
          top_line(t)
        } else {
          unclassified = 1
        }
        next
      }
      if (root_flow) { unclassified = 1; next }
      if (indent > base) next
      if (indent < base) unclassified = 1
      top_line(strip_prefixes(content))
    }
    END {
      finalize_pending()
      if (flow) {
        # flow 未闭合（含引号未闭合吞段）无法归类
        unclassified = 1
        eval_segment(seg)
      }
      out = ""
      split("url token token-file warp-routing bastion socks5 hello-world quick-tunnel", order, " ")
      for (i = 1; i <= 8; i++) {
        if (present[order[i]])
          out = out (out == "" ? "" : " ") order[i]
      }
      if (unclassified)
        out = out (out == "" ? "" : " ") "unclassified"
      if (out != "") print out
    }
  ' "$conf"
}

# originRequest bastionMode 检测（第二十轮中危 13）：
# 块式 originRequest: 下 bastionMode: true 与 flow 内联
# originRequest: {bastionMode: true} 均开启 bastion
# 模式绕过 ingress；显式 false/no/off/null 不算，注释
# 不计。只查键名与真值形态，不输出任何值。
_tsm_tunnel_origin_bastion_mode() { # $1=配置文件
  LC_ALL=C awk '
    {
      line = tolower($0)
      sub(/[[:space:]]#.*$/, "", line)
      if (line ~ /^[[:space:]]*#/) next
      rest = line
      while (match(rest, /(^|[{,[:space:]-])["\x27]?bastionmode["\x27]?[[:space:]]*:/)) {
        tail = substr(rest, RSTART + RLENGTH)
        sub(/^[[:space:]]*/, "", tail)
        sub(/^(&[^[:space:],}]+|![^[:space:],}]+)[[:space:]]+/, "", tail)
        v = tail
        sub(/[,}\]].*$/, "", v)
        sub(/[[:space:]].*$/, "", v)
        gsub(/["\x27]/, "", v)
        if (v != "false" && v != "no" && v != "off" &&
            v != "null" && v != "~") found = 1
        if (tail == "") break
        rest = tail
      }
    }
    END { exit(found ? 0 : 1) }
  ' "$1" 2>/dev/null
}

# 顶层路由/模式键全量检测：顶层扫描（上）+ ingress
# service: bastion/socks-proxy/hello_world + originRequest
# bastionMode（第二十轮中危 13）。service 按已解析路由/
# catch-all 条目精确判定，不误报路径/主机名里的字样。
_tsm_tunnel_top_keys_present() { # $1=配置文件
  local conf=$1 keys routes orphans host svc path token
  local -a extra=()
  keys=$(_tsm_tunnel_top_keys_scan "$conf" 2>/dev/null) || keys=""
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null) || routes=""
  orphans=$(tsm_tunnel_ingress_orphans "$conf" 2>/dev/null) || orphans=""
  while IFS=$'\t' read -r host svc; do
    case ${svc,,} in
      bastion) extra+=(bastion) ;;
      socks-proxy) extra+=(socks-proxy) ;;
      # hello-world 连字符形态上游同样接受（第二十一轮
      # 低危），与 hello_world 同口径降级。
      hello_world|hello-world) extra+=(hello-world) ;;
    esac
  done <<<"$routes"
  while IFS=$'\t' read -r svc path; do
    case ${svc,,} in
      bastion) extra+=(bastion) ;;
      socks-proxy) extra+=(socks-proxy) ;;
      # hello-world 连字符形态上游同样接受（第二十一轮
      # 低危），与 hello_world 同口径降级。
      hello_world|hello-world) extra+=(hello-world) ;;
    esac
  done <<<"$orphans"
  if _tsm_tunnel_origin_bastion_mode "$conf"; then
    extra+=(bastion)
  fi
  for token in "${extra[@]}"; do
    case " $keys " in
      *" $token "*) ;;
      *) keys=${keys:+$keys }$token ;;
    esac
  done
  if [[ -n $keys ]]; then
    printf '%s\n' "$keys"
  fi
  return 0
}

# 面板端口×ingress 交叉核对（第十五轮中危 9）：出站隧道
# 常只绑 loopback 甚至无监听，强代理监听降级不触发；
# ingress 指向本机/内网/tailnet 主机的实际 1Panel 端口
# 即面板可能经隧道公开。参数：配置文件 面板端口...
# 输出命中描述（有界、已去控制字符）；返回 0=命中，
# 1=无命中且可核实，2=配置存在但无法可靠核实（不可读、
# 为空、无 ingress 路由、不可解析 YAML 形态或 hostname
# 漏检，重复键等藏匿形态不假干净；第十七轮中危 10 与
# tsm_tunnel_report 的无法判定口径一致）。配置不存在
# 返回 1，由调用方结合 cloudflared 是否运行判定缺失
# 降级。公网主机名同端口不命中；cloudflared 存在本身
# 不降级，公开应用经隧道正是目标架构。
tsm_tunnel_panel_ingress_hits() {
  local conf=$1; shift
  local -a panel_ports=("$@")
  if [[ ! -e $conf && ! -L $conf ]]; then
    return 1
  fi
  # 入口先查普通文件且可读：不可读时解析器/grep 只会得到
  # 空结果，此前被当作「无命中且可核实」假干净。
  [[ -f $conf && -r $conf ]] || return 2
  local routes orphans host svc path svc_host port pp sock
  local hits=() unverified=0
  # 捕获重定向 stderr：含 NUL 配置的解析输出经命令替换
  # 会打 bash warning 噪声（第二十轮低危），NUL 本身由
  # unparsable 检测降级无法判定。
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null)
  orphans=$(tsm_tunnel_ingress_orphans "$conf" 2>/dev/null)
  # 双空（空文件/无 ingress 段/只有 hostname 无 service 等）
  # 与 tunnel_report 一致报无法判定，不把「没解析到路由」
  # 当作「确认没有指向面板的路由」。
  if [[ -z $routes && -z $orphans ]]; then
    return 2
  fi
  local unparsable host_mentions null_host_mentions route_count
  unparsable=$(tsm_tunnel_yaml_unparsable "$conf" 2>/dev/null)
  [[ -n $unparsable ]] && unverified=1
  # 顶层 url:/token:/token-file:/warp-routing:/模式键
  # 与 ingress 并存语义未验、顶层形态无法归类（第十八
  # 轮低危、第十九轮中危 10/低危、第二十轮中危 12/13）：
  # 无面板命中时也不报可核实，降级无法判定；已命中
  # 面板时警告优先（下方 hits 先返回）。
  local top_keys
  top_keys=$(_tsm_tunnel_top_keys_present "$conf" 2>/dev/null)
  [[ -n $top_keys ]] && unverified=1
  host_mentions=$(tr -d '\000' <"$conf" 2>/dev/null |
    grep -avE '^[[:space:]]*#' | sed -E 's/[[:space:]]#.*$//' |
    grep -aoiE "[\"']?hostname[\"']?[[:space:]]*:" | wc -l)
  null_host_mentions=$(tr -d '\000' <"$conf" 2>/dev/null |
    grep -avE '^[[:space:]]*#' | sed -E 's/[[:space:]]#.*$//' |
    grep -aoE "[\"']?hostname[\"']?[[:space:]]*:[[:space:]]*(null|Null|NULL|~)([,}]|[[:space:]]|$)" | wc -l)
  host_mentions=$((host_mentions - null_host_mentions))
  route_count=$(printf '%s\n' "$routes" | grep -c .)
  ((host_mentions > route_count)) && unverified=1
  while IFS=$'\t' read -r host svc; do
    [[ -n ${host:-} && -n ${svc:-} ]] || continue
    # unix socket 路径含 1panel/1-panel 即面板身份
    # （第二十一轮中危 8、第二十二轮低危变体）：无主机/
    # 端口可比，路径字样本身算命中，
    # 与是否发现面板进程、面板端口多少无关。
    sock=$(_tsm_tunnel_unix_socket_path "$svc")
    if _tsm_tunnel_unix_sock_is_panel "$sock"; then
      ((${#hits[@]} < 3)) &&
        hits+=("$(tsm_strip_ctrl "$host") -> $(tsm_strip_ctrl "$svc")（unix socket 路径含 1panel/1-panel）")
      continue
    fi
    IFS=$'\t' read -r svc_host port <<<"$(_tsm_tunnel_service_host_port "$svc")"
    [[ -n $port ]] || continue
    _tsm_tunnel_host_localish "$svc_host" || continue
    for pp in "${panel_ports[@]}"; do
      if [[ $port == "$pp" ]]; then
        ((${#hits[@]} < 3)) &&
          hits+=("$(tsm_strip_ctrl "$host") -> $(tsm_strip_ctrl "$svc")")
      fi
    done
  done <<<"$routes"
  while IFS=$'\t' read -r svc path; do
    [[ -n ${svc:-} && $svc != "-" ]] || continue
    sock=$(_tsm_tunnel_unix_socket_path "$svc")
    if _tsm_tunnel_unix_sock_is_panel "$sock"; then
      ((${#hits[@]} < 3)) &&
        hits+=("catch-all/path-only -> $(tsm_strip_ctrl "$svc")（unix socket 路径含 1panel/1-panel）")
      continue
    fi
    IFS=$'\t' read -r svc_host port <<<"$(_tsm_tunnel_service_host_port "$svc")"
    [[ -n $port ]] || continue
    _tsm_tunnel_host_localish "$svc_host" || continue
    for pp in "${panel_ports[@]}"; do
      if [[ $port == "$pp" ]]; then
        ((${#hits[@]} < 3)) &&
          hits+=("catch-all/path-only -> $(tsm_strip_ctrl "$svc")")
      fi
    done
  done <<<"$orphans"
  if ((${#hits[@]} > 0)); then
    printf '%s\n' "${hits[*]}"
    return 0
  fi
  ((unverified)) && return 2
  return 1
}

tsm_tunnel_report() {
  local conf=${1:-$TSM_CLOUDFLARED_CONF} rc=0
  printf '== Cloudflare Tunnel ==\n'
  if tsm_have cloudflared; then
    printf 'cloudflared：%s\n' "$(tsm_strip_ctrl "$(tsm_timeout 10 cloudflared --version 2>/dev/null | head -1)")"
  else
    printf '[注意] 本机未找到 cloudflared 二进制（可能以 Docker 运行或未安装）。\n'
    printf '引导：到 Cloudflare Zero Trust 控制台创建隧道，按其给出的命令安装并登录；本项目不代操作账号。\n'
    rc=1
  fi
  printf '提醒：Cloudflare 终止 TLS、能看到明文；Vaultwarden 默认只走 tailnet，不走隧道。\n'
  if [[ ! -e $conf && ! -L $conf ]]; then
    printf '[无法判定] 未找到隧道配置：%s。远程管理隧道无本地配置时路由无法本地核查，请在控制台逐条核对。\n' "$conf"
    ((rc < 1)) && rc=1
    return $rc
  fi
  # 入口查可读（第十七轮中危 10）：配置实存但不可读/非
  # 普通文件时解析只得空结果，与面板核对一致报无法判定，
  # 不把空解析当作无路由。
  if [[ ! -f $conf || ! -r $conf ]]; then
    printf '[无法判定] 隧道配置 %s 不可读或不是普通文件，ingress 无法本地核查，请人工核对。\n' "$conf"
    ((rc < 1)) && rc=1
    return $rc
  fi
  local routes orphans host svc path
  # 捕获重定向 stderr：含 NUL 配置的解析输出经命令替换
  # 会打 bash warning 噪声（第二十轮低危），NUL 本身由
  # unparsable 检测降级无法判定。
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null)
  orphans=$(tsm_tunnel_ingress_orphans "$conf" 2>/dev/null)
  if [[ -z $routes && -z $orphans ]]; then
    printf '[无法判定] 配置 %s 中未解析到 ingress 路由，请人工核对。\n' "$conf"
    ((rc < 1)) && rc=1
    return $rc
  fi
  # 部分漏检即假干净（审计 M13）：配置中 hostname 出现次数多于
  # 解析出路由数时报无法判定，不许静默丢弃报正常。计数大小写
  # 不敏感（第八轮审计 8：Hostname 键也要计数），注释不计数。
  # unverified 时已解析行也不许标 [正常]（第九轮审计 9：锚点值
  # 会被捏造成主机名 "&a"），只标 [未核实]。
  local host_mentions route_count unparsable unverified=0
  host_mentions=$(tr -d '\000' <"$conf" 2>/dev/null |
    grep -avE '^[[:space:]]*#' | sed -E 's/[[:space:]]#.*$//' |
    grep -aoiE "[\"']?hostname[\"']?[[:space:]]*:" | wc -l)
  # 裸 null hostname 已按 catch-all 在 orphans 列出（第十轮 4），
  # 不计入 hostname 漏检计数；引号 "null" 字面主机名仍计数。
  local null_host_mentions
  null_host_mentions=$(tr -d '\000' <"$conf" 2>/dev/null |
    grep -avE '^[[:space:]]*#' | sed -E 's/[[:space:]]#.*$//' |
    grep -aoE "[\"']?hostname[\"']?[[:space:]]*:[[:space:]]*(null|Null|NULL|~)([,}]|[[:space:]]|$)" | wc -l)
  host_mentions=$((host_mentions - null_host_mentions))
  route_count=$(printf '%s\n' "$routes" | grep -c .)
  if ((host_mentions > route_count)); then
    printf '[无法判定] 配置 %s 含 %s 处 hostname 仅解析出 %s 条路由（可能含跨行 flow 式写法），请人工核对全部 ingress。\n' \
      "$conf" "$host_mentions" "$route_count"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  # 转义键/显式键/block scalar/大小写键等计数也数不到或会捏造
  # 路由的形态，单独检测（第八轮审计 8、第九轮审计 9）。
  unparsable=$(tsm_tunnel_yaml_unparsable "$conf" 2>/dev/null)
  if [[ -n $unparsable ]]; then
    printf '[无法判定] 配置 %s 含无法可靠解析的 YAML 形态（%s），相关 ingress 可能被漏检，请人工核对全部 ingress。\n' \
      "$conf" "$unparsable"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  # 顶层路由/模式键与 ingress 并存（第十八轮低危、第十九
  # 轮中危 10/低危、第二十轮中危 12/13）：url:/token:/
  # token-file: 哪份生效语义未验，warp-routing: 打开
  # WARP 私网路由、bastion/socks5/hello-world/
  # quick-tunnel 模式（顶层键、ingress service:
  # bastion/socks-proxy、originRequest bastionMode）
  # 绕过 ingress 使其不是完整可达面，顶层起始形态无法
  # 归类时无法确认路由键未被藏匿——一律保守降级无法
  # 判定，已解析行只标 [未核实]。只报键名，token 值
  # 绝不输出。
  local top_keys top_key routing_keys="" mode_keys=""
  local warp_routing=0 top_unclassified=0
  top_keys=$(_tsm_tunnel_top_keys_present "$conf" 2>/dev/null)
  for top_key in $top_keys; do
    case $top_key in
      warp-routing) warp_routing=1 ;;
      bastion|socks5|hello-world|quick-tunnel|socks-proxy)
        [[ -n $mode_keys ]] && mode_keys+="/"
        mode_keys+=$top_key
        ;;
      unclassified) top_unclassified=1 ;;
      *)
        [[ -n $routing_keys ]] && routing_keys+="/"
        routing_keys+="$top_key:"
        ;;
    esac
  done
  if [[ -n $routing_keys ]]; then
    printf '[无法判定] 配置 %s 含顶层 %s 与 ingress 并存，实际生效路由语义未验（token/token-file 为远程管理、url 为单服务转发），请人工核对全部路由。\n' \
      "$conf" "$routing_keys"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  if ((warp_routing)); then
    printf '[无法判定] 配置 %s 含顶层 warp-routing:（WARP 私网路由），ingress 不是完整可达面，不能排除面板/Vaultwarden 经 WARP 私网路由可达，请人工核对 WARP 路由与 Access 策略。\n' \
      "$conf"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  if [[ -n $mode_keys ]]; then
    printf '[无法判定] 配置 %s 含 bastion/socks5/hello-world/quick-tunnel 模式（%s，顶层键、ingress service: bastion/socks-proxy 或 originRequest bastionMode），该模式绕过 ingress 路由或为试用隧道，ingress 不是完整路由来源，请人工核对全部路由。\n' \
      "$conf" "$mode_keys"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  if ((top_unclassified)); then
    printf '[无法判定] 配置 %s 顶层起始形态无法归类（非块映射/flow 映射、含合并键或 flow 未闭合等），无法确认顶层路由键未被藏匿，请人工核对全部路由。\n' \
      "$conf"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  # 运行进程与被核对配置绑定（第十七轮中危 11、第十八
  # 轮中危 11）：实际 --config 不一致或 token 远程管理
  # 时，本文件路由不是实际路由，已解析行只标 [未核实]
  # 并报无法判定。运行证据传真实 comm 扫描结果，不再
  # 恒传 0——否则 comm 不可读/为空的 unknown 进程与
  # 改名隧道在 tunnel_report 侧永远不降级。绑定助手在
  # vhm-link.sh，manager 一并加载；助手缺失时无法确认
  # 绑定，同样 fail-closed。枚举边界见绑定助手注释。
  local cf_evidence=0
  if declare -F _tsm_cloudflared_running >/dev/null &&
     _tsm_cloudflared_running; then
    cf_evidence=1
  fi
  if declare -F _tsm_cloudflared_config_binding >/dev/null; then
    if ! _tsm_cloudflared_config_binding "$conf" "$cf_evidence"; then
      printf '[无法判定] %s，以下路由不作正常结论。\n' \
        "$_TSM_CLOUDFLARED_BINDING_REASON"
      ((rc < 1)) && rc=1
      unverified=1
    fi
  else
    printf '[无法判定] 无法确认运行中 cloudflared 与被核对配置的绑定，以下路由不作正常结论。\n'
    ((rc < 1)) && rc=1
    unverified=1
  fi
  while IFS=$'\t' read -r host svc; do
    [[ -n ${host:-} ]] || continue
    host=$(tsm_strip_ctrl "$host"); svc=$(tsm_strip_ctrl "$svc")
    if tsm_tunnel_is_vaultwarden "$host" "$svc"; then
      rc=2
      printf '[警告] %s -> %s 疑似 Vaultwarden 经隧道暴露公网。\n' "$host" "$svc"
      printf '  若确为公网模式，逐项核对防护：/admin 已用 Cloudflare 规则拦截（仅 tailnet）、开放注册已关闭（SIGNUPS_ALLOWED=false）、主密码强口令+两步验证、WAF/速率限制已启用。\n'
      printf '  默认建议：Vaultwarden 只走 tailnet，隧道只给真正公开的服务。\n'
    elif _tsm_tunnel_unix_sock_is_panel "$(_tsm_tunnel_unix_socket_path "$svc")"; then
      # unix socket 路径含 1panel/1-panel（第二十一轮
      # 中危 8、第二十二轮低危变体）：
      # 面板经隧道暴露同 Vaultwarden 口径警告，不标正常。
      rc=2
      printf '[警告] %s -> %s 疑似 1Panel 面板经隧道暴露公网（unix socket 路径含 1panel/1-panel）。面板应只走 tailnet，隧道只给真正公开的服务。\n' "$host" "$svc"
    elif tsm_tunnel_suspect_local_vw "$svc"; then
      ((rc < 1)) && rc=1
      printf '[注意] %s -> %s：8080 是 Vaultwarden 常见端口且未配置 TSM_VW_PORTS，无法排除本地/内网型 Vaultwarden；请配置 TSM_VW_PORTS 或人工确认该服务身份。\n' "$host" "$svc"
    elif ((unverified)); then
      printf '[未核实] %s -> %s（配置含无法可靠解析形态，此行不作正常结论）\n' "$host" "$svc"
    else
      printf '[正常] %s -> %s\n' "$host" "$svc"
    fi
  done <<<"$routes"
  # catch-all/path-only 逐条判定（第九轮审计 8）：指向
  # Vaultwarden 警告 rc=2；指向真实服务至少计数展示并报注意
  # （全部主机名都路由到它）；http_status 终结规则是标准形态。
  if [[ -n $orphans ]]; then
    local orphan_count label
    orphan_count=$(printf '%s\n' "$orphans" | grep -c .)
    printf '无 hostname 的 ingress 条目：%s 条（catch-all/path-only，匹配全部主机名，逐条列出）\n' "$orphan_count"
    while IFS=$'\t' read -r svc path; do
      [[ -n ${svc:-} ]] || continue
      path=$(tsm_strip_ctrl "$path"); svc=$(tsm_strip_ctrl "$svc")
      if [[ -n $path ]]; then
        label="path-only（path=$path）"
      else
        label="catch-all"
      fi
      if [[ $svc == "-" ]]; then
        ((rc < 1)) && rc=1
        printf '[无法判定] %s 条目 hostname/service 为裸 null 或缺 service（YAML null 即无主机名限制），请人工核对该 ingress。\n' "$label"
      elif tsm_tunnel_is_vaultwarden "" "$svc" ||
         [[ ${path,,} == *vault* || ${path,,} == *bitwarden* ]]; then
        rc=2
        printf '[警告] %s -> %s 疑似 Vaultwarden 经隧道暴露公网（无 hostname 限制，全部主机名均可达）。\n' "$label" "$svc"
        printf '  若确为公网模式，逐项核对防护：/admin 已用 Cloudflare 规则拦截（仅 tailnet）、开放注册已关闭（SIGNUPS_ALLOWED=false）、主密码强口令+两步验证、WAF/速率限制已启用。\n'
        printf '  默认建议：Vaultwarden 只走 tailnet，隧道只给真正公开的服务。\n'
      elif _tsm_tunnel_unix_sock_is_panel "$(_tsm_tunnel_unix_socket_path "$svc")"; then
        rc=2
        printf '[警告] %s -> %s 疑似 1Panel 面板经隧道暴露公网（unix socket 路径含 1panel/1-panel，无 hostname 限制，全部主机名均可达）。面板应只走 tailnet。\n' "$label" "$svc"
      elif [[ $svc == http_status:* ]]; then
        if ((unverified)); then
          printf '[未核实] %s -> %s（配置含无法可靠解析形态，此行不作正常结论）\n' "$label" "$svc"
        else
          printf '[正常] %s -> %s\n' "$label" "$svc"
        fi
      elif ((unverified)); then
        ((rc < 1)) && rc=1
        printf '[未核实] %s -> %s（配置含无法可靠解析形态，此条目归属不作结论）\n' "$label" "$svc"
      else
        ((rc < 1)) && rc=1
        if tsm_tunnel_suspect_local_vw "$svc"; then
          printf '[注意] %s -> %s：全部主机名均路由到此服务，且 8080 是 Vaultwarden 常见端口、未配置 TSM_VW_PORTS，无法排除本地/内网型 Vaultwarden，请人工确认。\n' "$label" "$svc"
        else
          printf '[注意] %s -> %s：全部主机名均路由到此服务，请确认这正是意图且该服务确可公开。\n' "$label" "$svc"
        fi
      fi
    done <<<"$orphans"
  fi
  return $rc
}
