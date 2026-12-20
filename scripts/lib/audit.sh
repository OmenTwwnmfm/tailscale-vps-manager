# shellcheck shell=bash
# 公网暴露审计：监听（ss）+ 防火墙规则集（iptables/ip6tables/nft）+
# DNAT/REDIRECT 发布规则。解析与判定是纯函数（stdin 输入），可喂样本测试。
# 规则集审计逐条校验本项目自有链内容白名单与跳转位置，不只看链尾；
# nft 按 table/chain 结构解析，不做子串匹配。采集失败一律报无法判定。
# iptables 另以 iptables-save 第二数据源交叉校验（第九轮），
# nft 另以 nft -j JSON 第二数据源交叉校验（第十轮）：平衡引号
# 换行 comment 可在文本渲染里藏一整段伪造规则，行文本解析
# 信息论上不可区分，必须两种渲染对照（见 _tsm_ipt_save_crosscheck
# 与 _tsm_nft_json_crosscheck）。
# 由 tvm-common.sh 加载，不要单独执行。

# IPv4-mapped 地址剥出内嵌 IPv4（第十八轮 7）：dotted 形
# ::ffff:100.64.0.1 与 hex 形 ::ffff:6440:1（及全展开
# 0:0:0:0:0:ffff:...）都认，输出点分四段；非 mapped 或
# 形态无法可靠解析返回 1，调用方 fail-closed 按 public，
# 绝不因 mapped 前缀误降级（::ffff:100.64.0.0/96 覆盖
# 全部 IPv4，不是 tailnet）。
_tsm_mapped_v4() {
  local addr=${1,,} tail hi lo
  case $addr in
    ::ffff:*) tail=${addr#::ffff:} ;;
    0:0:0:0:0:ffff:*) tail=${addr#0:0:0:0:0:ffff:} ;;
    *) return 1 ;;
  esac
  case $tail in
    *.*.*.*)
      # dotted 形原样交 IPv4 分支校验（八进制/越界拒绝）
      printf '%s' "$tail" ;;
    *:*)
      hi=${tail%%:*} lo=${tail#*:}
      [[ $hi =~ ^[0-9a-f]{1,4}$ && $lo =~ ^[0-9a-f]{1,4}$ ]] || return 1
      printf '%d.%d.%d.%d' $((16#$hi >> 8)) $((16#$hi & 255)) \
        $((16#$lo >> 8)) $((16#$lo & 255)) ;;
    *) return 1 ;;
  esac
}

# tsm_addr_class 地址 -> loopback|tailnet|private|bridge|public|wildcard
# tailnet = 100.64.0.0/10 与 fd7a:115c:a1e0::/48。非法/八进制形 IPv4
# 一律按 public 处理（fail-safe，绝不因解析含糊报内网）。
tsm_addr_class() {
  local addr=$1 mapped
  addr=${addr#[} addr=${addr%]}
  if mapped=$(_tsm_mapped_v4 "$addr"); then addr=$mapped; fi
  case $addr in
    ''|'*'|0.0.0.0|::) echo wildcard; return ;;
    ::1) echo loopback; return ;;
  esac
  if [[ $addr == *:* ]]; then
    local lower=${addr,,} first rest
    case $lower in
      fd7a:115c:a1e0:*) echo tailnet; return ;;
    esac
    first=${lower%%:*}
    rest=${lower#*:}
    # 首组须为 1-4 位十六进制；:: 开头（首组为空）除 ::1 外按 public
    if [[ ! $first =~ ^[0-9a-f]{1,4}$ ]]; then echo public; return; fi
    local val=$((16#$first))
    if ((val >= 0xfe80 && val <= 0xfebf)); then echo private; return; fi # fe80::/10
    if ((val >= 0xfc00 && val <= 0xfdff)); then echo private; return; fi # fc00::/7 ULA
    : "$rest"
    echo public; return
  fi
  # IPv4：四段十进制、无前导零（八进制形拒绝）、每段 <=255
  local o1 o2 o3 o4 extra
  IFS=. read -r o1 o2 o3 o4 extra <<<"$addr"
  local o
  for o in "$o1" "$o2" "$o3" "$o4"; do
    if [[ ! $o =~ ^(0|[1-9][0-9]*)$ ]] || ((10#$o > 255)); then
      echo public; return
    fi
  done
  [[ -z ${extra:-} ]] || { echo public; return; }
  if ((10#$o1 == 127)); then echo loopback; return; fi
  if [[ $addr == 172.17.0.1 ]]; then echo bridge; return; fi
  if ((10#$o1 == 100 && 10#$o2 >= 64 && 10#$o2 <= 127)); then echo tailnet; return; fi
  if ((10#$o1 == 10 || (10#$o1 == 172 && 10#$o2 >= 16 && 10#$o2 <= 31) ||
       (10#$o1 == 192 && 10#$o2 == 168) || (10#$o1 == 169 && 10#$o2 == 254))); then
    echo private; return
  fi
  echo public
}

# scope 判定用地址/前缀分类（第十七轮中8）：带前缀时须
# 整个网段落在该类范围内才降级。127.0.0.0/7（含 126/8
# 公网）、100.64.0.0/9（含非 tailnet 段）等宽前缀按
# public，不因基地址落在内网段误降级为 loopback/
# tailnet-dst。无前缀同 tsm_addr_class；前缀非法或
# 网段越界一律 public（fail-safe）。
_tsm_scope_addr_class() {
  local addr=$1 plen="" class mapped
  if [[ $addr == */* ]]; then plen=${addr##*/}; addr=${addr%/*}; fi
  addr=${addr#[} addr=${addr%]}
  # mapped 形剥 ::ffff: 后前缀减 96 再走 IPv4 分支（第十八
  # 轮 7）：/96 覆盖全部 IPv4、/104 才等价 IPv4 /8，旧
  # IPv6 分支按 plen>=48 判 tailnet 是误降级。plen<96 的
  # mapped 前缀溢出 IPv4 空间、形态解析不了的 mapped 一律
  # public，不降级。
  if mapped=$(_tsm_mapped_v4 "$addr"); then
    addr=$mapped
    if [[ -n $plen ]]; then
      if [[ ! $plen =~ ^(0|[1-9][0-9]*)$ ]] ||
         ((plen < 96 || plen > 128)); then
        echo public; return
      fi
      plen=$((plen - 96))
    fi
  elif [[ ${addr,,} == ::ffff:* || ${addr,,} == 0:0:0:0:0:ffff:* ]]; then
    echo public; return
  fi
  class=$(tsm_addr_class "$addr")
  [[ -n $plen ]] || { echo "$class"; return; }
  if [[ ! $plen =~ ^(0|[1-9][0-9]*)$ ]]; then echo public; return; fi
  if [[ $class == wildcard ]]; then
    ((plen == 0)) && echo wildcard || echo public
    return
  fi
  if [[ $addr == *:* ]]; then
    ((plen <= 128)) || { echo public; return; }
    case $class in
      loopback) ((plen == 128)) && echo loopback || echo public ;;
      tailnet) ((plen >= 48)) && echo tailnet || echo public ;;
      private)
        local first=${addr%%:*} val=0
        [[ $first =~ ^[0-9a-fA-F]{1,4}$ ]] && val=$((16#$first))
        if ((val >= 0xfe80 && val <= 0xfebf)); then
          ((plen >= 10)) && echo private || echo public
        else
          ((plen >= 7)) && echo private || echo public
        fi
        ;;
      *) echo public ;;
    esac
    return
  fi
  ((plen <= 32)) || { echo public; return; }
  local o1 o2 o3 o4 extra
  IFS=. read -r o1 o2 o3 o4 extra <<<"$addr"
  case $class in
    loopback) ((plen >= 8)) && echo loopback || echo public ;;
    tailnet) ((plen >= 10)) && echo tailnet || echo public ;;
    private)
      if ((10#$o1 == 10)); then
        ((plen >= 8)) && echo private || echo public
      elif ((10#$o1 == 172)); then
        ((plen >= 12)) && echo private || echo public
      else
        ((plen >= 16)) && echo private || echo public
      fi
      ;;
    bridge)
      if ((plen == 32)); then echo bridge
      elif ((plen >= 12)); then echo private
      else echo public; fi
      ;;
    *) echo public ;;
  esac
}

# tsm_audit_parse：stdin 读 ss 输出，输出 TSV proto/addr/port/class/process。
# 两种真实形态都认：
# - ss -tulnp 合并采集：Netid State Recv-Q Send-Q Local Peer Process
#   （行首 tcp/udp）；
# - ss -tlnp / -ulnp 单独采集：State Recv-Q Send-Q Local Peer Process
#   （无 Netid 列，行首 LISTEN/UNCONN，协议由状态推断：监听套接字
#   中 LISTEN 为 tcp、UNCONN 为 udp）。
# 此前 collect 跑单独采集、parse 只认合并形态，真机恒报无监听。
tsm_audit_parse() {
  local line proto _state _recv _send local_addr _peer rest process addr port
  while IFS= read -r line; do
    case $line in
      tcp\ *|udp\ *)
        read -r proto _state _recv _send local_addr _peer rest <<<"$line"
        ;;
      LISTEN\ *)
        proto=tcp
        read -r _state _recv _send local_addr _peer rest <<<"$line"
        ;;
      UNCONN\ *)
        proto=udp
        read -r _state _recv _send local_addr _peer rest <<<"$line"
        ;;
      *) continue ;;
    esac
    [[ -n ${local_addr:-} && $local_addr == *:* ]] || continue
    port=${local_addr##*:}
    addr=${local_addr%:*}
    addr=${addr#[} addr=${addr%]}
    # 全部进程名逗号拼接（第十二轮追加）：同端口多进程共享
    # 监听时只取首个会让面板校验漏掉后面的 1panel。去重保序；
    # 名字内的逗号/制表符折成 _，保住字段分隔语义。消费方
    # 判定须按逗号拆分任一命中（监听 tailscaled 降级、面板
    # 校验均已如此）。
    process="-"
    if [[ ${rest:-} == *'users:(('* ]]; then
      local seg=${rest#*users:(} pname joined=""
      while [[ $seg =~ \(\"([^\"]+)\" ]]; do
        pname=$(tsm_strip_ctrl "${BASH_REMATCH[1]}")
        pname=${pname//$'\t'/_} pname=${pname//,/_}
        seg=${seg#*"(\"${BASH_REMATCH[1]}\""}
        [[ -n $pname ]] || continue
        case ",$joined," in
          *,"$pname",*) ;;
          *) joined="${joined:+$joined,}$pname" ;;
        esac
      done
      [[ -n $joined ]] && process=$joined
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$proto" "$addr" "$port" "$(tsm_addr_class "$addr")" "$process"
  done
}

# tailscale0 实际地址集（第二十五轮中危 5）：100.64/10
# 是 CGNAT 共享段，地址落在该段不证明归属 tailnet——
# 上游 NAT/其他接口同样可持有。监听审计只认 tailscale0
# 接口上实际配置的地址为 tailnet，其余降级 public。
# 测试模式可用 TSM_TAILSCALE0_ADDRS 注入夹具。
# tailscaled 自报地址集（状态门控，第二十六轮中危
# 7）：Stopped/NeedsLogin/离线时 Self.TailscaleIPs
# 仍保留旧地址，须 Running 且 online 不为 0 才算
# 归属证据；不满足输出空。
_tsm_tailscale_facts_addrs() {
  declare -F tsm_tailscale_facts >/dev/null 2>&1 ||
    return 0
  local facts ip state online
  facts=$(tsm_tailscale_facts 2>/dev/null || true)
  state=$(tsm_fact_get backend_state <<<"$facts" 2>/dev/null || true)
  online=$(tsm_fact_get online <<<"$facts" 2>/dev/null || true)
  [[ $state == Running && $online != 0 ]] || return 0
  ip=$(tsm_fact_get tailnet_ips <<<"$facts" 2>/dev/null || true)
  if [[ -n $ip ]]; then
    printf '%s\n' "${ip//,/$'\n'}"
  else
    ip=$(tsm_fact_get tailnet_ip <<<"$facts" 2>/dev/null || true)
    [[ -n $ip ]] && printf '%s\n' "$ip"
  fi
  return 0
}

tsm_tailscale0_addrs() {
  if tsm_test_mode && [[ -n ${TSM_TAILSCALE0_ADDRS:-} ]]; then
    printf '%s\n' $TSM_TAILSCALE0_ADDRS
    return 0
  fi
  # 双来源交叉（第二十七轮中危 8）：ip addr（接口
  # 实际地址）与 tailscaled 状态（自报地址）两来源
  # 都取到时取交集——任一来源独有的地址不算 tailnet
  # 归属（接口上残留旧地址/daemon 自报未落接口都
  # 不证明可达）；交集为空或一来源有地址而另一
  # 来源明确为空/未 Running 时 fail-closed 返回空集
  # 并明说不一致，监听降级 public、lock 前置拒绝。
  # ip 工具缺失时单来源降级用 facts 并明说。
  local iface_addrs="" facts_addrs="" ip_rc=0
  if tsm_have ip; then
    local out=""
    out=$(tsm_timeout 10 ip -o addr show dev tailscale0 \
      2>/dev/null) || ip_rc=$?
    if [[ -n $out ]]; then
      iface_addrs=$(printf '%s\n' "$out" |
        awk '{for(i=1;i<=NF;i++) if($i=="inet"||$i=="inet6"){split($(i+1),a,"/"); print a[1]}}')
    fi
    facts_addrs=$(_tsm_tailscale_facts_addrs)
    if [[ -n $iface_addrs && -n $facts_addrs ]]; then
      local addr common=""
      while IFS= read -r addr; do
        [[ -n $addr ]] || continue
        case $'\n'"$facts_addrs"$'\n' in
          *$'\n'"$addr"$'\n'*) common+="$addr"$'\n' ;;
        esac
      done <<<"$iface_addrs"
      if [[ -z $common ]]; then
        printf '注意：tailscale0 接口地址与 tailscaled 自报地址不一致（接口=%s，自报=%s），不按 tailnet 计（fail-closed）。\n' \
          "$(printf '%s' "$iface_addrs" | tr '\n' ' ')" \
          "$(printf '%s' "$facts_addrs" | tr '\n' ' ')" >&2
        return 0
      fi
      if [[ $(printf '%s' "$common" | grep -c .) != \
            $(printf '%s' "$iface_addrs" | grep -c .) ]] ||
         [[ $(printf '%s' "$common" | grep -c .) != \
            $(printf '%s' "$facts_addrs" | grep -c .) ]]; then
        printf '注意：tailscale0 接口地址与 tailscaled 自报地址部分不一致，只认交集（%s）。\n' \
          "$(printf '%s' "$common" | tr '\n' ' ')" >&2
      fi
      printf '%s' "$common"
      return 0
    fi
    if [[ -n $iface_addrs ]]; then
      printf '注意：tailscale0 接口有地址但 tailscaled 未 Running/无自报地址，双来源不一致，不按 tailnet 计（fail-closed）。\n' >&2
      return 0
    fi
    if [[ -n $facts_addrs ]]; then
      if ((ip_rc == 0)); then
        # 接口存在但无地址、daemon 自报有地址：不一致
        printf '注意：tailscaled 自报 tailnet 地址但 tailscale0 接口无地址，双来源不一致，不按 tailnet 计（fail-closed）。\n' >&2
        return 0
      fi
      # ip 查询失败（接口不存在等）：单来源降级
      printf '注意：ip 查询 tailscale0 失败，tailnet 地址仅按 tailscaled 自报判定（单来源降级）。\n' >&2
      printf '%s\n' "$facts_addrs"
      return 0
    fi
    return 0
  fi
  facts_addrs=$(_tsm_tailscale_facts_addrs)
  if [[ -n $facts_addrs ]]; then
    printf '注意：ip 工具缺失，tailnet 地址仅按 tailscaled 自报判定（单来源降级）。\n' >&2
    printf '%s\n' "$facts_addrs"
  fi
  return 0
}

_tsm_audit_collect_impl() {
  if ! tsm_have ss; then
    printf '错误：未找到 ss 命令（iproute2），无法审计监听端口。\n' >&2
    return 1
  fi
  # 单来源标志与结果走全局（第二十九轮中危 3）：
  # 此前调用方命令替换捕获输出，子 shell 里的标志
  # 丢失，降级提示/退出码是死代码。impl 直调写
  # 全局，wrapper 打印兼容命令替换调用方。
  _TSM_TAILNET_SINGLE_SOURCE=0
  _TSM_AUDIT_COLLECT_DATA=""
  local raw parsed data_rows parsed_rows
  raw=$(tsm_timeout 10 ss -tulnp 2>/dev/null) || {
    printf '错误：ss -tulnp 执行失败，监听审计无法判定（可能需要 root）。\n' >&2
    return 1
  }
  # fail-closed（第十二轮低危）：ss 成功时恒输出表头，真无
  # 监听也是只有表头；输出全空是采集异常（截断/假成功），
  # 不许当「无监听」报干净。
  if [[ -z ${raw//[[:space:]]/} ]]; then
    printf '错误：ss -tulnp 输出为空，监听审计无法判定。\n' >&2
    return 1
  fi
  parsed=$(printf '%s\n' "$raw" | tsm_audit_parse)
  # fail-closed：采集到数据行却解析不出来（格式漂移）时报无法判定，
  # 绝不把解析全丢伪装成「无监听」。
  data_rows=$(printf '%s\n' "$raw" | grep -cvE '^(Netid|State)[[:space:]]|^[[:space:]]*$' || true)
  parsed_rows=0
  [[ -n $parsed ]] && parsed_rows=$(printf '%s\n' "$parsed" | grep -c .)
  if ((data_rows != parsed_rows)); then
    printf '错误：ss 输出 %s 行仅解析出 %s 行，监听审计无法判定（ss 格式可能已变化）。\n' \
      "$data_rows" "$parsed_rows" >&2
    return 1
  fi
  if [[ -n $parsed ]]; then
    # tailnet 归属复核：解析层按网段分类，采集层按
    # tailscale0 实际地址降级非归属监听（fail-closed：
    # 地址集取不到时 tailnet 行一律降 public 并明说）。
    local ts_addrs="" _proto _addr _port _class _proc
    # 单来源降级明说（第二十八轮中危）：此前 stderr
    # 被吞，ip 缺失/查询失败时只按 tailscaled 自报
    # 判 tailnet 而报告全绿。捕获警告、原样转出，
    # 并置全局供监听报告降级退出码。
    local _ts_err=""
    _ts_err=$(mktemp 2>/dev/null) || _ts_err=""
    if [[ -n $_ts_err ]]; then
      ts_addrs=$(tsm_tailscale0_addrs 2>"$_ts_err" || true)
      if [[ -s $_ts_err ]]; then
        cat "$_ts_err" >&2
        grep -q '单来源降级' "$_ts_err" &&
          _TSM_TAILNET_SINGLE_SOURCE=1
      fi
      rm -f "$_ts_err"
    else
      # 临时文件建不出无法捕获警告：保守按单来源
      # 降级计，不静默全绿。
      _TSM_TAILNET_SINGLE_SOURCE=1
      ts_addrs=$(tsm_tailscale0_addrs || true)
    fi
    while IFS=$'\t' read -r _proto _addr _port _class _proc; do
      if [[ $_class == tailnet ]]; then
        case $'\n'"$ts_addrs"$'\n' in
          *$'\n'"$_addr"$'\n'*) ;;
          *)
            printf '注意：监听 %s:%s 落在 100.64/10 但不在 tailscale0 地址集内，不按 tailnet 计。\n' \
              "$_addr" "$_port" >&2
            _class=public ;;
        esac
      fi
      _TSM_AUDIT_COLLECT_DATA+="$(printf '%s\t%s\t%s\t%s\t%s' \
        "$_proto" "$_addr" "$_port" "$_class" "$_proc")"$'\n'
    done <<<"$parsed"
    _TSM_AUDIT_COLLECT_DATA=${_TSM_AUDIT_COLLECT_DATA%$'\n'}
  fi
  return 0
}

tsm_audit_collect() {
  _tsm_audit_collect_impl || return $?
  [[ -n ${_TSM_AUDIT_COLLECT_DATA:-} ]] &&
    printf '%s\n' "$_TSM_AUDIT_COLLECT_DATA"
  return 0
}

tsm_class_label() {
  case $1 in
    loopback) echo "仅本机" ;;
    tailnet) echo "仅 tailnet" ;;
    private) echo "内网地址" ;;
    bridge) echo "Docker 网桥（提示）" ;;
    wildcard) echo "公网暴露（全地址监听）" ;;
    public) echo "公网暴露" ;;
    *) echo "$1" ;;
  esac
}

# 监听审计。$1 可选解析结果文件；$2=1 表示规则集锁定完整，
# 此时 tailscaled 的 UDP 41641 通配监听降为注意（被防火墙挡住）。
tsm_audit_listen_report() {
  local data proto addr port class process
  local exposed=0 private=0 total=0 locked=${2:-0}
  if [[ -n ${1:-} ]]; then
    data=$(cat "$1") || return 1
  else
    if ! _tsm_audit_collect_impl; then
      printf '== 公网监听审计 ==\n[无法判定] 监听采集失败，不能证明零暴露。\n'
      return 1
    fi
    data=$_TSM_AUDIT_COLLECT_DATA
  fi
  printf '== 公网监听审计 ==\n'
  if [[ -z $data ]]; then
    printf '未发现任何监听端口。\n'
    return 0
  fi
  while IFS=$'\t' read -r proto addr port class process; do
    [[ -n ${proto:-} ]] || continue
    addr=$(tsm_strip_ctrl "$addr"); port=$(tsm_strip_ctrl "$port")
    process=$(tsm_strip_ctrl "$process")
    total=$((total + 1))
    # 进程字段可为逗号拼接多名（第十二轮追加），任一命中
    # tailscaled 即按 Tailscale 直连端口降级。
    if [[ $locked == 1 && $proto == udp && $port == 41641 &&
          ",$process," == *",tailscaled,"* &&
          ( $class == wildcard || $class == public ) ]]; then
      printf '[注意] %s %s:%s 进程=%s —— Tailscale 直连端口通配监听，当前被防火墙锁定挡住；解锁即暴露。\n' \
        "$proto" "$addr" "$port" "$process"
      ((private < 1)) && private=1
      continue
    fi
    case $class in
      wildcard|public)
        exposed=$((exposed + 1))
        printf '[暴露] %s %s:%s 进程=%s —— %s\n' "$proto" "$addr" "$port" "$process" "$(tsm_class_label "$class")" ;;
      private)
        private=$((private + 1))
        printf '[注意] %s %s:%s 进程=%s —— %s（确认是否为预期内网）\n' "$proto" "$addr" "$port" "$process" "$(tsm_class_label "$class")" ;;
      bridge)
        printf '[提示] %s %s:%s 进程=%s —— %s\n' "$proto" "$addr" "$port" "$process" "$(tsm_class_label "$class")" ;;
      *)
        printf '[正常] %s %s:%s 进程=%s —— %s\n' "$proto" "$addr" "$port" "$process" "$(tsm_class_label "$class")" ;;
    esac
  done <<<"$data"
  if [[ -z ${1:-} && ${_TSM_TAILNET_SINGLE_SOURCE:-0} == 1 ]]; then
    printf '[注意] tailnet 地址为单来源降级判定（ip 工具缺失或接口查询失败，仅按 tailscaled 自报），tailnet 归属未经双来源交叉确认。\n'
    ((private < 1)) && private=1
  fi
  printf '共 %d 个监听：公网暴露 %d，内网/注意 %d，其余仅本机/tailnet/网桥。\n' "$total" "$exposed" "$private"
  if ((exposed > 0)); then
    printf '结论：存在公网暴露监听。\n'
    return 2
  fi
  if ((private > 0)); then
    printf '结论：无公网暴露监听，但有内网/注意项，请确认预期。\n'
    return 1
  fi
  printf '结论：零公网暴露监听。\n'
  return 0
}

# --- 未闭合引号 / comment 换行续行检测（第八轮，统一入口）---
# comment 含换行时真实 -S/list 输出跨物理行：逐行剥 comment 会把
# 续行上的 -j DNAT / -j TSM-LOCK 等判定关键词漏掉或误认。所有解析
# 入口（DNAT 审计、规则集校验、残留检测、快照解析）先过本扫描：
# 状态跨行保存在 _TSM_QSTATE（"" / '"' / "'"），调用方在循环前置空。
# 返回：0=本行引号闭合且非续行；1=行尾仍在引号内（未闭合，续行
# 序列未结束）；2=本行是续行且引号在本行闭合（序列结束）。
# 单引号只认 --comment '...' 形态，普通撇号不算引号起点。
_TSM_QSTATE=""
_tsm_quote_scan_line() {
  local line=$1 was=$_TSM_QSTATE
  # 快路径：无引号字符时状态不变
  if [[ $line != *'"'* && $line != *"'"* ]]; then
    [[ -n $was ]] && return 1
    return 0
  fi
  local i ch prefix
  for ((i = 0; i < ${#line}; i++)); do
    ch=${line:i:1}
    if [[ $_TSM_QSTATE == '"' ]]; then
      if [[ $ch == "\\" ]]; then
        i=$((i + 1)) # 跳过转义字符（与 tsm_strip_*_comment 同假设）
      elif [[ $ch == '"' ]]; then
        _TSM_QSTATE=""
      fi
    elif [[ $_TSM_QSTATE == "'" ]]; then
      [[ $ch == "'" ]] && _TSM_QSTATE=""
    elif [[ $ch == '"' ]]; then
      _TSM_QSTATE='"'
    elif [[ $ch == "'" ]]; then
      prefix=${line:0:i}
      [[ $prefix =~ --comment[[:space:]]+$ ]] && _TSM_QSTATE="'"
    fi
  done
  if [[ -n $_TSM_QSTATE ]]; then return 1; fi
  if [[ -n $was ]]; then return 2; fi
  return 0
}

# iptables -S 行形状：真实输出只有 -P/-N/-A 行。非空且非此形状的
# 行是疑似 comment 续行（引号恰好逐行配平也逃不过），fail-closed。
_tsm_ipt_line_shape_ok() {
  [[ -z $1 || $1 =~ ^-[PNA][[:space:]] ]]
}

# --- 第二数据源交叉校验（第九轮 5：平衡引号换行 comment）---
# 前提（真机未验，文档另行注明）：iptables -S 原样渲染 comment
# 里的引号与换行。则 comment 值 x"\n<伪造段>\n-A F -m comment
# --comment "y 渲染出的每物理行引号配平、行形状合法，伪造段与
# 真规则在 -S 文本上完全同形（真实策略 ACCEPT、无 TSM 链也可
# 渲染出「锁定完整」段），单数据源解析无从区分。
# 对策：同一表再采 iptables-save -t <表> -c 交叉核对。两种文法
# 的合法行交集为空（-S 只有 -P/-N/-A；save 只有 #/*表/:链声明/
# [计数] -A/COMMIT，-c 计数前缀使伪造 -A 行必在一种渲染里
# 违规），且链声明集、内置链策略、逐链规则数必须一致。伪造段
# 要骗过 -S 必须含 -P/-N 行（save 文法违规）或只含 -A 行
# （save 无对应链声明、计数对不上）；藏 DNAT 的伪造行同理
# （无计数前缀 save 违规，带前缀 -S 行形状违规）。
# _tsm_ipt_save_crosscheck 表名 -S文本 save文本：
# 0=一致；1=不一致/无法判定，原因打到 stdout（调用方格式化）。
_tsm_ipt_save_crosscheck() {
  local table=$1 s_text=$2 v_text=$3 line chain policy
  local -A s_decl=() s_policy=() s_rules=() v_decl=() v_policy=() v_rules=()
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    if [[ $line =~ ^-P[[:space:]]([^[:space:]]+)[[:space:]](ACCEPT|DROP)$ ]]; then
      chain=${BASH_REMATCH[1]} policy=${BASH_REMATCH[2]}
      [[ -z ${s_decl[$chain]:-} ]] || { printf '%s -S 重复声明链 %s' "$table" "$chain"; return 1; }
      s_decl[$chain]=P s_policy[$chain]=$policy
    elif [[ $line =~ ^-N[[:space:]]([^[:space:]]+)$ ]]; then
      chain=${BASH_REMATCH[1]}
      [[ -z ${s_decl[$chain]:-} ]] || { printf '%s -S 重复声明链 %s' "$table" "$chain"; return 1; }
      s_decl[$chain]=N
    elif [[ $line =~ ^-A[[:space:]]([^[:space:]]+)([[:space:]]|$) ]]; then
      chain=${BASH_REMATCH[1]}
      s_rules[$chain]=$(( ${s_rules[$chain]:-0} + 1 ))
    else
      printf '%s -S 含非法行（疑似 comment 伪造段）：%s' "$table" "$(tsm_strip_ctrl "$line")"
      return 1
    fi
  done <<<"$s_text"
  local table_seen=0 commit_seen=0
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    if [[ $line == \#* ]]; then
      continue
    elif [[ $line =~ ^\*([a-z]+)$ ]]; then
      [[ ${BASH_REMATCH[1]} == "$table" && $table_seen == 0 ]] || {
        printf 'save 表头异常（期望 *%s）：%s' "$table" "$(tsm_strip_ctrl "$line")"; return 1; }
      table_seen=1
    elif [[ $line == COMMIT ]]; then
      ((table_seen == 1 && commit_seen == 0)) || { printf 'save COMMIT 位置异常'; return 1; }
      commit_seen=1
    elif [[ $line =~ ^:([^[:space:]]+)[[:space:]](ACCEPT|DROP|-)[[:space:]]\[[0-9]+:[0-9]+\]$ ]]; then
      chain=${BASH_REMATCH[1]} policy=${BASH_REMATCH[2]}
      [[ -z ${v_decl[$chain]:-} ]] || { printf '%s save 重复声明链 %s' "$table" "$chain"; return 1; }
      v_decl[$chain]=1 v_policy[$chain]=$policy
    elif [[ $line =~ ^\[[0-9]+:[0-9]+\][[:space:]]-A[[:space:]]([^[:space:]]+)([[:space:]]|$) ]]; then
      chain=${BASH_REMATCH[1]}
      v_rules[$chain]=$(( ${v_rules[$chain]:-0} + 1 ))
    else
      printf '%s save 含非法行（疑似 comment 伪造段）：%s' "$table" "$(tsm_strip_ctrl "$line")"
      return 1
    fi
  done <<<"$v_text"
  if ((table_seen == 0 || commit_seen == 0 || ${#v_decl[@]} == 0)); then
    printf '%s save 输出不完整（缺表头/COMMIT/链声明），无法交叉校验' "$table"
    return 1
  fi
  for chain in "${!s_decl[@]}"; do
    [[ -n ${v_decl[$chain]:-} ]] || {
      printf '%s 链 %s 只在 -S 出现、save 无声明（疑似伪造段）' "$table" "$chain"; return 1; }
    if [[ ${s_decl[$chain]} == P && ${v_policy[$chain]} != "${s_policy[$chain]}" ]]; then
      printf '%s 链 %s 策略不一致（-S=%s save=%s，疑似伪造段）' \
        "$table" "$chain" "${s_policy[$chain]}" "${v_policy[$chain]}"
      return 1
    fi
    if [[ ${s_decl[$chain]} == N && ${v_policy[$chain]} != - ]]; then
      printf '%s 用户链 %s 在 save 中带策略 %s（疑似伪造段）' "$table" "$chain" "${v_policy[$chain]}"
      return 1
    fi
  done
  for chain in "${!v_decl[@]}"; do
    [[ -n ${s_decl[$chain]:-} ]] || {
      printf '%s 链 %s 只在 save 出现、-S 无声明（疑似伪造段）' "$table" "$chain"; return 1; }
  done
  for chain in "${!s_rules[@]}"; do
    [[ -n ${v_decl[$chain]:-} ]] || {
      printf '%s -S 规则所在链 %s 在 save 无声明（疑似伪造段）' "$table" "$chain"; return 1; }
    if [[ ${s_rules[$chain]} != "${v_rules[$chain]:-0}" ]]; then
      printf '%s 链 %s 规则数不一致（-S=%s save=%s，疑似伪造段）' \
        "$table" "$chain" "${s_rules[$chain]}" "${v_rules[$chain]:-0}"
      return 1
    fi
  done
  for chain in "${!v_rules[@]}"; do
    [[ -n ${s_decl[$chain]:-} ]] || {
      printf '%s save 规则所在链 %s 在 -S 无声明（疑似伪造段）' "$table" "$chain"; return 1; }
    if [[ ${v_rules[$chain]} != "${s_rules[$chain]:-0}" ]]; then
      printf '%s 链 %s 规则数不一致（-S=%s save=%s，疑似伪造段）' \
        "$table" "$chain" "${s_rules[$chain]:-0}" "${v_rules[$chain]}"
      return 1
    fi
  done
  return 0
}

# 采集第二数据源：_tsm_ipt_save_collect iptables|ip6tables 表名。
# save 二进制缺失/执行失败返回 1，调用方按无法判定 fail-closed
# （与 iptables 同包，缺失本身即异常，不许退回单数据源报干净）。
_tsm_ipt_save_collect() {
  local save_bin=$1-save
  tsm_have "$save_bin" || return 1
  tsm_timeout 15 "$save_bin" -t "$2" -c 2>/dev/null
}

# --- nft 第二数据源交叉校验（第十轮 2 + 第十一轮 H1 内容级）---
# 前提（真机未验，与 iptables 侧同级）：nft list 原样渲染 comment
# 里的引号与换行。则 dummy 链 comment 规则即可在文本里伪造出
# table inet tsm 锁定段，或把公网 DNAT 藏进 comment 续行，单
# 数据源行文本解析不可区分。第十轮只对照表/链/逐链规则数，
# 第十一轮审计实测计数可配平：真实 eth0 accept 藏进伪造段的
# 不计数区、再补白名单行配平，文本与 JSON 计数摘要逐行相等
# 仍报锁定完整。故本轮升级为内容级对照：两侧逐链按序输出每
# 条规则的语义指纹（verdict/jump/goto/dnat 目标、iifname/
# oifname、ct state、l4proto、sport/dport、saddr/daddr、
# icmpv6 type），重复表/链声明一律 fail-closed（真实 nft list
# 永不重复声明，重复即伪造段拼接痕迹）。指纹只取安全相关
# 字段：counter/log/comment 等不参与，藏匿 eth0 accept 或
# DNAT 目标/入接口/端口必然使指纹不一致；配平所需的伪造
# 文本行本身会进入文本侧指纹与白名单/DNAT 解析被检出。
# JSON 采集/解析失败（旧 nft 不支持 -j、python3 缺失、JSON
# 畸形）一律 fail-closed，绝不退回单数据源报 OK；python3
# 因此也是 nft 审计/lock_intact 的硬依赖（README 声明）。
# 文本与 JSON 摘要共用同一 python 程序（mode 参数区分），
# 保证两侧指纹规范化口径一致。第十二轮 7 对齐常见合法构造
# 的两侧规范化（此前恒不一致、audit 恒 BAD）：reject with
# 详情、数值集合数值排序、iifname+oifname 双接口、vmap/
# verdict map 键与 verdict 对、redirect to :port 前导冒号、
# icmp/icmpv6 type、meta l4proto 集合、dnat to … map、
# 表/链 flags、log prefix 等全部引号串占位剥除；第十六轮
# action 类 expr（fwd/dup/flow add/ct helper set/mangle/
# notrack/动态 set 更新）两侧同进指纹，fwd/dup 另在 DNAT
# 解析按转发发布报出；set/map
# elements 内容一并进摘要（命名 verdict map 的 accept/drop
# 不再只看 jump 目标）。第十三轮 6 继续对齐恒红构造：比较
# 运算符（tcp dport > 1024 等）、concat 匹配（extra 字段）、
# 匿名/命名集合与命名 map 元素的 timeout/expires/comment/
# counter 注解、queue num 范围+逗号 flags、reject with
# icmpx type、vmap 的 symhash/jhash/fib 键。第十九轮 7/8
# 对齐 NAT concat 目标分量（双字段/map/set 分量逐个规范
# 化、字段分量降 * 保个数与位置，JSON concat 形与 addr/
# port 分槽形同 token）与 queue 目标名为 counter/log/
# comment 的命名 map（verdict 尾巴切分排除 @ 前缀）。
# 第二十一轮中3-6：未知 JSON statement 存在性标记
# fail-closed（ct count/meter/动态 set 状态语句两侧同
# token，合法构造不恒红、条件 verdict 不与裸 verdict
# 碰撞）、foreign 表/链 comment 属性摘要跳过与表内
# meter 对象白名单、标识符字符集补 / 与 \、match left
# 补 tcp option/sctp chunk/dccp option/rt/ipsec/ct
# 方向表达式两侧同 token。
# 第二十轮中6-9：未捕获 match/limit/quota/synproxy 以键级
# 存在性标记进 extra（条件终结 drop 不再与裸 drop 碰撞）、
# 命名引用连字符/点分量不被 counter 剥除与 verdict 尾巴
# 切分截断、reject 尾巴 icmp type 不当匹配字段、implicit
# chain（jump { … }）内层语句两侧同进指纹。
_tsm_nft_summary_py() { # text|json，stdin 输入，TSV 输出
  tsm_have python3 || { printf 'python3 缺失，无法解析 nft 摘要'; return 1; }
  tsm_python3 -c '
import ipaddress, json, re, sys
mode = sys.argv[1]
ICMP6_NAMES = {1:"destination-unreachable",2:"packet-too-big",3:"time-exceeded",
 4:"parameter-problem",128:"echo-request",129:"echo-reply",
 130:"multicast-listener-query",131:"multicast-listener-report",
 132:"multicast-listener-done",133:"nd-router-solicit",134:"nd-router-advert",
 135:"nd-neighbor-solicit",136:"nd-neighbor-advert",137:"nd-redirect",
 138:"router-renumbering",143:"mld2-listener-report"}
ICMP6_ALIAS = {"router-solicitation":"nd-router-solicit",
 "router-advertisement":"nd-router-advert",
 "neighbour-solicitation":"nd-neighbor-solicit",
 "neighbour-advertisement":"nd-neighbor-advert",
 "neighbor-solicitation":"nd-neighbor-solicit",
 "neighbor-advertisement":"nd-neighbor-advert"}
ICMP_NAMES = {0:"echo-reply",3:"destination-unreachable",4:"source-quench",
 5:"redirect",8:"echo-request",9:"router-advertisement",
 10:"router-solicitation",11:"time-exceeded",12:"parameter-problem",
 13:"timestamp-request",14:"timestamp-reply",15:"info-request",
 16:"info-reply",17:"address-mask-request",18:"address-mask-reply"}
ICMP_ALIAS = {"information-request":"info-request",
 "information-reply":"info-reply"}
L4_NAMES = {1:"icmp",2:"igmp",6:"tcp",17:"udp",33:"dccp",41:"ipv6",
 47:"gre",50:"esp",51:"ah",58:"ipv6-icmp",89:"ospf",103:"pim",
 112:"vrrp",132:"sctp",136:"udplite"}
VERDICTS = ("accept","drop","return","continue","jump","goto","reject","queue")
def fail(msg):
    print(msg); sys.exit(1)
def sort_key(v):
    # 数值感知排序（第十二轮 7）：数字段按数值比，端口集合
    # {80,443} 两侧同序；纯字符串排序会把 443 排到 80 前。
    return tuple((0,int(p),"") if p.isdigit() else (1,0,p)
                 for p in re.split(r"([0-9]+)", str(v)))
def join_sorted(vals):
    return ",".join(sorted(set(vals), key=sort_key))
def is_addr_like(s):
    s = str(s)
    if re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", s):
        return True
    try:
        ipaddress.ip_address(s.split("/")[0]); return True
    except Exception:
        return False
def norm_scalar_addr(s):
    s = str(s).strip().strip("\"")
    if re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", s):
        return s.lower()
    if "/" in s:
        try:
            return str(ipaddress.ip_network(s, strict=False))
        except Exception:
            return s
    try:
        return str(ipaddress.ip_address(s))
    except Exception:
        return s
def norm_verdict_obj(kind, obj):
    if kind in ("jump","goto"):
        t = obj.get("target") if isinstance(obj, dict) else obj
        if isinstance(t, str) and len(t) >= 2 and \
                t.startswith('"') and t.endswith('"'):
            t = t[1:-1]
        return "%s:%s" % (kind, t)
    if kind == "reject":
        # reject with icmp port-unreachable / tcp reset：详情两侧
        # 同规范化（文本词序列 vs JSON type+expr），不只取 reject。
        # inet 表文本渲染 reject with icmpx type <code>（第十三轮
        # 6），JSON type=icmpx、expr=<code> 无 type 词，两侧同
        # 剥 icmp/icmpv6/icmpx 后的 type 词对齐。
        words = []
        if isinstance(obj, dict):
            for k in ("type","expr"):
                if obj.get(k) is not None:
                    words += str(obj[k]).split()
        elif obj:
            words = str(obj).split()
        if len(words) >= 2 and words[0] in ("icmp","icmpv6","icmpx") \
                and words[1] == "type":
            del words[1]
        return "reject" + (":" + ":".join(words) if words else "")
    if kind == "queue":
        if isinstance(obj, dict) and obj:
            num = obj.get("num", "-")
            if isinstance(num, dict):
                # num 为 map/numgen/range 内容级对齐，字段表达式
                # （queue num tcp dport）与文本侧同降 *（第十八轮 6）
                num = norm_target_value(num)
            flags = obj.get("flags") or []
            if isinstance(flags, str):
                flags = re.split(r"[,\s]+", flags.strip())
            return "queue:%s:%s" % (num, join_sorted(flags) if flags else "-")
        return "queue"
    return kind
def norm_expr(v, addr=False):
    if isinstance(v, dict):
        if "set" in v:
            return join_sorted(norm_expr(x, addr) for x in v["set"])
        if "range" in v:
            return "%s-%s" % (norm_expr(v["range"][0], addr),
                              norm_expr(v["range"][1], addr))
        if "prefix" in v:
            p = v["prefix"]
            try:
                return str(ipaddress.ip_network(
                    "%s/%s" % (p["addr"], p["len"]), strict=False))
            except Exception:
                return "%s/%s" % (p.get("addr"), p.get("len"))
        if "map" in v:
            return norm_map(v["map"], addr)
        if "vmap" in v:
            return norm_map(v["vmap"], addr, "vmap")
        if "concat" in v:
            return norm_concat_value(v, addr)
        if isinstance(v.get("elem"), dict) and "val" in v["elem"]:
            # 元素 timeout/expires/comment/counter 注解不参与指纹
            # （第十三轮 6）：只取 val，文本侧同剥注解对齐。
            return norm_expr(v["elem"]["val"], addr)
        if len(v) == 1:
            k, obj = next(iter(v.items()))
            if k in VERDICTS:
                return norm_verdict_obj(k, obj)
            if k in ("numgen","jhash","symhash","fib"):
                return norm_key_expr(v)
        return json.dumps(v, sort_keys=True)
    if isinstance(v, list):
        # map 值可为 [counter, verdict] 列表（第十三轮 6）：
        # counter 语句不参与指纹，剥后单值直接规范化。
        vals = [x for x in v if not (isinstance(x, dict) and len(x) == 1
                and next(iter(x)) == "counter")]
        if len(vals) == 1:
            return norm_expr(vals[0], addr)
        return join_sorted(norm_expr(x, addr) for x in vals)
    s = str(v).strip().strip("\"")
    return norm_scalar_addr(s) if addr or is_addr_like(s) else s
def norm_addr(v):
    return norm_expr(v, True)
def norm_val(v):
    return norm_expr(v, False)
def norm_concat_part(v, addr=False):
    # concat 单分量（第十九轮 7）：字面量/map/set/range/
    # prefix/numgen/hash 分量内容级规范化；字段表达式分量
    # （payload/meta/ct/位运算/osf 等，文本中缀 vs JSON 表
    # 达式树无法可靠对齐）同降 *，但分量个数与位置保留，
    # 不把双字段整体降一个 * 丢 port 槽。文本侧
    # norm_text_concat_part 同口径。
    if isinstance(v, dict):
        if "concat" in v:
            return norm_concat_value(v, addr)
        if any(k in v for k in ("map","vmap","set","range","prefix",
                "numgen","symhash","jhash","fib","elem")):
            return norm_expr(v, addr)
        return "*"
    if isinstance(v, list):
        return norm_expr(v, addr)
    if isinstance(v, bool):
        return "*"
    return norm_addr(v) if addr else norm_val(v)
def norm_concat_parts(v, addr=False):
    # concat 分量表（嵌套 concat 摊平）：NAT 目标分槽用，
    # 与文本侧顶层 " . " 切分同序。
    parts = []
    for x in v.get("concat") or []:
        if isinstance(x, dict) and "concat" in x:
            parts += norm_concat_parts(x, addr)
        else:
            parts.append(norm_concat_part(x, addr))
    return parts
def norm_concat_value(v, addr=False):
    # concat 值整体：分量逐个规范化后同序拼接；地址+端口
    # 两分量保留既有冒号形（集合元素 192.168.1.1:80），
    # 其余点拼接（eth0.22、*.*、map(...)@a.8080）。
    parts = [norm_concat_part(x, addr) for x in v.get("concat") or []]
    if len(parts) == 2 and is_addr_like(parts[0]) and parts[1].isdigit():
        return "%s:%s" % (parts[0], parts[1])
    return ".".join(parts)
def norm_target_value(v, addr=False):
    # NAT/queue 目标值（第十八轮 6 + 第十九轮 7）：字面量、
    # 命名/匿名 map、set/range/prefix、numgen/hash 键内容
    # 级对齐；字段表达式目标（dnat to ip saddr、redirect
    # to tcp dport、queue num tcp dport）与位运算文本中缀
    # vs JSON 表达式树无法可靠对齐，与 mangle/fwd 同口径
    # 降 *，文本侧同降，不恒红合法样本、也不把字段名当
    # 地址凑一致。concat 目标分量逐个规范化（见
    # norm_concat_part），不再因含字段分量整体降 *。
    if isinstance(v, dict):
        if "concat" in v:
            return norm_concat_value(v, addr)
        if any(k in v for k in ("map","vmap","set","range","prefix",
                "numgen","symhash","jhash","fib","elem")):
            return norm_expr(v, addr)
        return "*"
    if isinstance(v, list):
        return "*"
    return norm_addr(v) if addr else norm_val(v)
def norm_key_expr(node):
    if isinstance(node, dict):
        if "exthdr" in node:
            return "exthdr"
        if "osf" in node:
            return "osf"
        if "socket" in node:
            return "socket"
        if "payload" in node:
            p = node["payload"]
            if p.get("base") is not None:
                return "@%s,%s,%s" % (p.get("base"), p.get("offset"),
                                      p.get("len"))
            if p.get("field") in ("hbh","dst","rt","frag","mh","srh",
                    "option"):
                return "exthdr"
            return "%s.%s" % (p.get("protocol"), p.get("field"))
        if "meta" in node:
            return "meta.%s" % node["meta"].get("key")
        if "ct" in node:
            # ct 方向键（第二十一轮中4）：dir 进 token，
            # 与文本 ct original/reply <field> 同形。
            if node["ct"].get("dir"):
                return "ct.%s.%s" % (node["ct"]["dir"],
                                     node["ct"].get("key"))
            return "ct.%s" % node["ct"].get("key")
        if "tcp option" in node:
            return "tcp.option"
        if "sctp chunk" in node:
            return "sctp.chunk"
        if "dccp option" in node:
            return "dccp.option"
        if "rt" in node:
            return "rt.%s" % (node["rt"].get("key")
                              if isinstance(node["rt"], dict) else node["rt"])
        if "ipsec" in node or "xfrm" in node:
            # ipsec JSON 键名真机未验（第二十一轮中4）：
            # 与文本侧同降 *，不恒红也不冒充普通 saddr。
            return "*"
        if "numgen" in node:
            n = node["numgen"]
            out = "numgen:%s:%s" % (n.get("mode"), n.get("mod"))
            if n.get("offset"):
                out += ":%s" % n["offset"]
            return out
        if "symhash" in node:
            # vmap symhash 键（第十三轮 6）：JSON {symhash:{mod,
            # offset}} 与文本 symhash mod N [offset N] 同规范化，
            # offset 缺省/0 不写（两侧同口径）。
            n = node["symhash"] if isinstance(node["symhash"], dict) else {}
            out = "symhash:mod=%s" % n.get("mod")
            if n.get("offset"):
                out += ":offset=%s" % n["offset"]
            return out
        if "jhash" in node:
            n = node["jhash"] if isinstance(node["jhash"], dict) else {}
            out = "jhash(%s):mod=%s" % (norm_key_expr(n.get("expr")),
                                        n.get("mod"))
            if n.get("seed"):
                out += ":seed=%s" % n["seed"]
            if n.get("offset"):
                out += ":offset=%s" % n["offset"]
            return out
        if "fib" in node:
            n = node["fib"] if isinstance(node["fib"], dict) else {}
            flags = n.get("flags") or []
            if isinstance(flags, str):
                flags = [flags]
            return "fib(%s):%s" % (".".join(str(x) for x in flags),
                                   n.get("result"))
        if "concat" in node:
            return ".".join(norm_key_expr(x) for x in node["concat"])
        return json.dumps(node, sort_keys=True)
    return str(node)
def map_pairs(data):
    if isinstance(data, dict):
        if "set" in data:
            data = data["set"]
        elif "elem" in data:
            data = data["elem"]
        else:
            return None
    if isinstance(data, list):
        pairs = []
        for it in data:
            if isinstance(it, list) and len(it) == 2:
                pairs.append((it[0], it[1]))
            elif (isinstance(it, dict) and isinstance(it.get("elem"), dict)
                  and isinstance(it["elem"].get("val"), list)
                  and len(it["elem"]["val"]) == 2):
                pairs.append(tuple(it["elem"]["val"]))
            else:
                return None
        return pairs
    return None
def norm_map(inner, addr=False, kind="map"):
    if not isinstance(inner, dict):
        return "%s(%s)" % (kind, norm_expr(inner, addr))
    key = norm_key_expr(inner.get("key"))
    data = inner.get("data")
    if isinstance(data, str):
        # 命名 map 引用（第二十二轮 7）：JSON data 为
        # "@my map"（含空格引号名）或裸名，两侧同 norm_ref
        # 与文本 @"my map" 还原后对齐。
        return "%s(%s)%s" % (kind, key, norm_ref(data))
    pairs = map_pairs(data)
    if pairs is None:
        return "%s(%s)%s" % (kind, key, json.dumps(data, sort_keys=True))
    return "%s(%s){%s}" % (kind, key, join_sorted(
        "%s:%s" % (norm_expr(k, addr), norm_expr(v, addr)) for k, v in pairs))
def norm_icmp(v, proto):
    names = ICMP6_NAMES if proto == "icmpv6" else ICMP_NAMES
    alias = ICMP6_ALIAS if proto == "icmpv6" else ICMP_ALIAS
    if isinstance(v, dict) and "set" in v:
        return join_sorted(norm_icmp(x, proto) for x in v["set"])
    if isinstance(v, list):
        return join_sorted(norm_icmp(x, proto) for x in v)
    if isinstance(v, int):
        return names.get(v, str(v))
    s = str(v).strip().strip("\"")
    if s.isdigit():
        return names.get(int(s), s)
    return alias.get(s, s)
def norm_l4(v):
    if isinstance(v, dict) and "set" in v:
        return join_sorted(norm_l4(x) for x in v["set"])
    if isinstance(v, list):
        return join_sorted(norm_l4(x) for x in v)
    if isinstance(v, int):
        return L4_NAMES.get(v, str(v))
    s = str(v).strip().strip("\"").lower()
    if s.isdigit():
        return L4_NAMES.get(int(s), s)
    return "ipv6-icmp" if s == "icmpv6" else s
def norm_action_value(v):
    # mangle 值内容级对齐（第十六轮）：只认两侧表示稳定的
    # 数值（十进制/0x 十六进制同规范化）与地址/MAC；命名值
    # （dscp af23 vs JSON 数字、pkttype broadcast 等）与复杂
    # 表达式（map/位运算/osf/字段引用，文本中缀 vs JSON
    # 表达式树）无法可靠对齐，降为 * 只保留 mangle 键级，
    # 不恒红合法样本（见 json/text 两侧同口径调用）。
    if isinstance(v, bool):
        return "*"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        s = v.strip().strip("\"")
        if re.fullmatch(r"0x[0-9a-fA-F]+", s):
            return str(int(s, 16))
        if re.fullmatch(r"-?[0-9]+", s):
            return str(int(s))
        if is_addr_like(s):
            return norm_scalar_addr(s)
    return "*"
# 值在文本侧为命名常量、JSON 侧常为数字的 mangle 键：两侧
# 一律降 *（第十六轮），否则 dscp/ecn/flags 等恒不一致。
NAMED_MANGLE_KEYS = {"ip.dscp","ip.ecn","ip.protocol","ip.tos",
 "ip6.dscp","ip6.ecn","ip6.nexthdr","tcp.flags","ether.type",
 "vlan.type","arp.htype","arp.ptype","arp.operation",
 "icmp.type","icmpv6.type","igmp.type","dccp.type",
 "meta.pkttype","meta.nfproto","meta.l4proto","meta.protocol",
 "meta.priority","meta.iif","meta.oif","meta.iifname",
 "meta.oifname","meta.skuid","meta.skgid","ct.status",
 "ct.direction"}
def norm_mangle_key(k):
    if isinstance(k, dict):
        if isinstance(k.get("meta"), dict) and k["meta"].get("key"):
            return "meta.%s" % k["meta"]["key"]
        if isinstance(k.get("ct"), dict) and k["ct"].get("key"):
            return "ct.%s" % k["ct"]["key"]
        p = k.get("payload")
        if isinstance(p, dict) and p.get("protocol") and p.get("field"):
            # exthdr 的 JSON 键形态不一（{exthdr:{...}} /
            # payload ip6.hbh / tcp.option）与文本 exthdr 形
            # 同降 *（第十七轮中5）；arp saddr ip/ether 三
            # token 键与 JSON field 形态同理降 *。
            if p["field"] in ("hbh","dst","rt","frag","mh","srh",
                    "option") or (p["protocol"] == "arp" and
                    str(p["field"]).split()[0] in ("saddr","daddr")):
                return "*"
            return "%s.%s" % (p["protocol"],
                              str(p["field"]).replace(" ", "."))
    # exthdr/原始 payload（@nh,off,len）键文本形态与 JSON
    # 结构无法可靠对齐（第十六轮）：降 kind 级 mangle:*，
    # 文本侧同降，不恒红。
    return "*"
def norm_ref(v):
    s = str(v).strip().strip("\"")
    return s if s.startswith("@") else "@" + s
def norm_fwd_dup(kind, obj):
    # fwd/dup 目标内容级（第十六轮）：addr/dev 两侧同规范化；
    # addr/dev 为 map 表达式时同 map 规范化，其余复杂表达式
    # 降 *（文本侧同口径），至少保留 kind+另一目标。
    addr = dev = "-"
    if isinstance(obj, dict):
        for field in ("addr", "dev"):
            v = obj.get(field)
            if v is None:
                continue
            if isinstance(v, (str, int)):
                val = norm_addr(v) if field == "addr" else norm_val(v)
            elif isinstance(v, dict) and ("map" in v or "vmap" in v):
                val = norm_expr(v, field == "addr")
            else:
                val = "*"
            if field == "addr":
                addr = val
            else:
                dev = val
    return "%s:addr=%s:dev=%s" % (kind, addr, dev)
def add(f, k, v):
    if v not in f.setdefault(k, []):
        f[k].append(v)
def token(f):
    out = []
    for k in ("action","iif","oif","ct","l4","sport","dport",
              "saddr","daddr","icmp6","extra"):
        vals = f.get(k) or []
        out.append("&".join(sorted(set(vals), key=sort_key)) if vals else "-")
    return "|".join(out)
def match_left_keys(left):
    # 未捕获 match 的键级存在性标记（第二十轮中6）：只取键
    # 身份不取比较值（命名常量/位运算/集合形态两侧表示不
    # 稳定），条件 drop 与裸 drop 必然不同指纹；同一规则
    # 两侧同键同标记不恒红。binop/map/jhash 包裹的字段取
    # 内层键，与文本侧字段出现扫描同口径；concat 分量逐个
    # 取键（文本侧逐个出现）。无法识别降 *。
    if isinstance(left, dict):
        if isinstance(left.get("meta"), dict):
            return ["meta.%s" % left["meta"].get("key")]
        if isinstance(left.get("ct"), dict):
            if left["ct"].get("dir"):
                return ["ct.%s.%s" % (left["ct"]["dir"],
                                      left["ct"].get("key"))]
            return ["ct.%s" % left["ct"].get("key")]
        if "tcp option" in left:
            return ["tcp.option"]
        if "sctp chunk" in left:
            return ["sctp.chunk"]
        if "dccp option" in left:
            return ["dccp.option"]
        if "rt" in left:
            return ["rt.%s" % (left["rt"].get("key")
                               if isinstance(left["rt"], dict)
                               else left["rt"])]
        if "ipsec" in left or "xfrm" in left:
            # 键名未验同降 *（第二十一轮中4），文本侧
            # ipsec 表达式同降 match:*。
            return ["*"]
        if "ct helper" in left:
            return ["ct.helper"]
        if isinstance(left.get("payload"), dict):
            p = left["payload"]
            if p.get("base") is not None:
                return ["@%s,%s,%s" % (p.get("base"), p.get("offset"),
                                       p.get("len"))]
            proto, field = p.get("protocol"), str(p.get("field"))
            if field.split()[0] in ("hbh","dst","rt","frag","mh",
                    "srh","option"):
                return ["exthdr"]
            return ["%s.%s" % (proto, field.split()[0])]
        if "exthdr" in left:
            return ["exthdr"]
        if "osf" in left:
            return ["osf"]
        if "socket" in left:
            return ["socket"]
        if "fib" in left:
            return ["fib"]
        if "numgen" in left:
            return ["numgen"]
        if "symhash" in left:
            return ["symhash"]
        if "jhash" in left:
            inner = left["jhash"].get("expr") \
                if isinstance(left["jhash"], dict) else None
            return match_left_keys(inner) if inner is not None \
                else ["jhash"]
        if "concat" in left:
            keys = []
            for part in left["concat"] or []:
                keys += match_left_keys(part)
            return keys or ["*"]
        if "map" in left or "vmap" in left:
            inner = left.get("map") or left.get("vmap")
            if isinstance(inner, dict) and inner.get("key") is not None:
                return match_left_keys(inner["key"])
            return ["*"]
        if len(left) == 1:
            k, obj = next(iter(left.items()))
            if k in ("&","|","^","<<",">>","+","-","*","/","%") \
                    and isinstance(obj, list) and obj:
                return match_left_keys(obj[0])
    return ["*"]
def merge_token_fields(f, l4_list, tok):
    # 把一条已规范化 token 的各字段并入 f（implicit chain
    # 内层规则、JSON 字符串 expr 条目，第二十轮中9）。
    keys = ("action","iif","oif","ct","l4","sport","dport",
            "saddr","daddr","icmp6","extra")
    for k, v in zip(keys, tok.split("|")):
        if v == "-":
            continue
        for val in v.split("&"):
            if k == "l4":
                if val not in l4_list:
                    l4_list.append(val)
            else:
                add(f, k, val)
def stmt_extra(kind):
    # statement 存在性标记（第二十一轮中3）：已知条件
    # 语句与文本侧同 token；counter/log/comment 不条件
    # 化 verdict 两侧同忽略；其余未知/未处理 kind 给
    # stmt:<kind> fail-closed 标记，绝不静默忽略与裸
    # verdict 碰撞假绿（文本侧无同 token 时交叉校验
    # 不一致报 BAD，方向 fail-closed）。
    if kind == "ct count":
        return "match:ct.count"
    if kind in ("limit", "quota", "synproxy"):
        return kind
    if kind in ("counter", "log", "comment"):
        return None
    return "stmt:" + str(kind).replace(" ", "-")
def collect_stmt_extras(node, out):
    # 动态 set/meter 内嵌状态语句（第二十一轮中3）：
    # JSON 精确形态真机未验，limit/quota/ct count 无论
    # 嵌在 elem.stmt、elem 内同名字段、set.stmt 还是
    # elem 列表里都收集为与文本侧相同的 extra 标记；
    # 独立成条的 limit/quota/ct count 语句走 stmt_extra
    # 同标记，多种形态同 token。
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("limit", "quota", "ct count"):
                mark = stmt_extra(k)
                if mark and mark not in out:
                    out.append(mark)
            collect_stmt_extras(v, out)
    elif isinstance(node, list):
        for v in node:
            collect_stmt_extras(v, out)
def collect_nested_unknown(node, out, top_keys=None):
    # 动态 set/meter 内嵌未知 statement（第二十二轮 8）：
    # 此前 collect_stmt_extras 只收 limit/quota/ct count，
    # 内嵌未知 kind（elem.stmt 列表形、meter stmt 列表
    # 形、elem 注解未知字段、set/meter 对象未知字段）
    # 两侧同忽略，与合法 limit 规则/裸 verdict 碰撞假
    # 绿。未知 kind 一律 stmt:<kind> fail-closed 标记，
    # 文本侧 split_stateful_stmt 同词标记对齐；已知
    # limit/quota/ct count/counter/log/comment 不重复
    # 标记（stmt_extra 口径）。只在 statement 语境判定
    # （stmt 值、elem 注解字段、elem 列表条目、对象顶层
    # 字段），不把 limit 的 rate/per 等参数字段误标。
    def mark(kind):
        m = stmt_extra(kind)
        if m and m not in out:
            out.append(m)
    def stmt_value(v):
        if isinstance(v, dict):
            for k in v:
                mark(k)
        elif isinstance(v, list):
            for it in v:
                if isinstance(it, dict):
                    for k in it:
                        mark(k)
                elif isinstance(it, str):
                    mark(it)
    def walk(n, in_elem_list=False):
        if isinstance(n, dict):
            if in_elem_list and len(n) == 1:
                k = next(iter(n))
                if k not in ("payload", "meta", "ct", "concat",
                        "map", "vmap", "set", "range", "prefix",
                        "elem", "numgen", "symhash", "jhash",
                        "fib", "tcp option", "sctp chunk",
                        "dccp option", "rt", "ipsec", "xfrm",
                        "exthdr", "osf", "socket", "ct helper",
                        "match", "mangle") and k not in VERDICTS:
                    mark(k)
            for k, v in n.items():
                if k == "stmt":
                    stmt_value(v)
                elif k == "elem" and isinstance(v, dict) and \
                        ("val" in v or "stmt" in v):
                    # elem 注解形 {val,stmt,...} 的未知字段；
                    # 直接键表达式 {payload:...} 不是注解。
                    for ek in v:
                        if ek not in ("val", "stmt", "timeout",
                                "expires", "comment", "counter",
                                "limit", "quota", "ct count"):
                            mark(ek)
                walk(v, k == "elem" and isinstance(v, list))
        elif isinstance(n, list):
            for v in n:
                walk(v, in_elem_list)
    if isinstance(node, dict) and top_keys is not None:
        for k in node:
            if k not in top_keys:
                mark(k)
    walk(node)
def set_elem_key(elem):
    # 动态 set 元素键（第二十一轮中3）：elem 可为字段
    # 表达式、{elem:{val:字段,...}} 注解形或列表首元
    # 素，逐层剥到键表达式与文本侧同规范化；字面量/
    # 复杂表达式降 *（文本侧同口径）。
    while isinstance(elem, dict) and isinstance(
            elem.get("elem"), dict) and "val" in elem["elem"]:
        elem = elem["elem"]["val"]
    if isinstance(elem, list) and elem:
        elem = elem[0]
        while isinstance(elem, dict) and isinstance(
                elem.get("elem"), dict) and "val" in elem["elem"]:
            elem = elem["elem"]["val"]
    if isinstance(elem, dict) and any(
            k in elem for k in ("payload", "meta", "ct", "concat",
                    "tcp option", "sctp chunk", "dccp option",
                    "rt", "ipsec", "xfrm", "exthdr", "osf",
                    "socket", "fib", "numgen", "symhash",
                    "jhash")):
        return norm_key_expr(elem)
    return "*"
def json_rule_token(expr):
    f = {}; l4_exp = []; l4_inf = []
    if isinstance(expr, str):
        # implicit chain 规则的 JSON expr 为原始字符串（第
        # 二十轮中9）：整条规则文本走文本侧同一 token 化，
        # 内层语句与 implicit 标记同口径进指纹，不再 fail
        # 恒 BAD。空串仍 fail-closed。
        if not expr.strip():
            fail("nft JSON rule expr 类型异常")
        return text_rule_token(expr, True)
    if not isinstance(expr, list):
        fail("nft JSON rule expr 类型异常")
    for item in expr:
        if isinstance(item, str):
            # expr 列表内嵌原始字符串条目（implicit chain
            # 段）：同文本侧解析后并入本条指纹。
            if not item.strip():
                fail("nft JSON expr 条目结构异常")
            merge_token_fields(f, l4_exp if l4_exp else l4_inf,
                               text_rule_token(item, True))
            continue
        if not isinstance(item, dict) or len(item) != 1:
            fail("nft JSON expr 条目结构异常")
        kind, obj = next(iter(item.items()))
        if kind == "match" and isinstance(obj, dict):
            left, right, op = obj.get("left"), obj.get("right"), obj.get("op", "==")
            if op == "in" and isinstance(left, dict) and \
                    left.get("ct") == {"key": "state"} and \
                    isinstance(right, list) and right and all(
                        isinstance(state, str) and state in (
                            "invalid", "established", "related", "new",
                            "untracked") for state in right):
                op = "=="
            pre = "!" if op == "!=" else ("" if op == "==" else str(op))
            captured = False
            if isinstance(left, dict) and "concat" in left:
                captured = True
                # concat 匹配（第十三轮 6）：键分量与值集合整体进
                # extra 字段，文本侧同形提取；不拆进单字段以免与
                # 普通单字段匹配混淆、藏匿分量差异。
                add(f, "extra", "concat(%s)%s%s" % (
                    norm_key_expr(left),
                    "=" if op == "==" else str(op),
                    norm_expr(right, True)))
            elif isinstance(left, dict) and "meta" in left:
                key = left["meta"].get("key")
                if key == "iifname":
                    captured = True
                    add(f, "iif", pre + norm_val(right))
                elif key == "oifname":
                    captured = True
                    add(f, "oif", pre + norm_val(right))
                elif key == "l4proto":
                    captured = True
                    v = pre + norm_l4(right)
                    if v not in l4_exp:
                        l4_exp.append(v)
            elif isinstance(left, dict) and "ct" in left:
                if left["ct"].get("key") == "state":
                    captured = True
                    add(f, "ct", pre + norm_val(right))
            elif isinstance(left, dict) and "payload" in left:
                p = left["payload"]
                proto, field = p.get("protocol"), p.get("field")
                if field in ("sport","dport") and proto in ("tcp","udp","sctp","dccp","th"):
                    captured = True
                    add(f, field, pre + norm_val(right))
                    if proto != "th" and proto not in l4_inf:
                        l4_inf.append(proto)
                elif field in ("saddr","daddr") and proto in ("ip","ip6","ether"):
                    captured = True
                    add(f, field, pre + norm_addr(right))
                elif field == "type" and proto in ("icmpv6","icmp"):
                    captured = True
                    add(f, "icmp6", pre + proto + ":" + norm_icmp(right, proto))
            if not captured:
                # 未捕获 match（meta mark/tcp flags/ct mark/
                # ip ttl/meta nfproto 等，第二十轮中6）键级
                # 存在性标记进 extra，文本侧同扫描；已捕获
                # 字段不重复标记，避免两侧口径不一致。
                for mk in match_left_keys(left):
                    add(f, "extra", "match:" + mk)
        elif kind in VERDICTS:
            target = obj.get("target") if isinstance(obj, dict) else obj
            chain_obj = obj.get("chain") if isinstance(obj, dict) else None
            if kind in ("jump","goto") and isinstance(target, str) \
                    and target.strip().startswith("{") \
                    and target.strip().endswith("}"):
                # implicit chain 目标以花括号字符串呈现时
                # （第二十轮中9）：内层语句走文本侧 token
                # 化并入，另记 implicit 存在性。
                add(f, "extra", "implicit:" + kind)
                for seg in split_implicit_inner(
                        target.strip()[1:-1]):
                    merge_token_fields(
                        f, l4_exp if l4_exp else l4_inf,
                        text_rule_token(seg, True))
            elif kind in ("jump","goto") and chain_obj is not None:
                add(f, "extra", "implicit:" + kind)
                if isinstance(chain_obj, str) \
                        and chain_obj.strip().startswith("{"):
                    for seg in split_implicit_inner(
                            chain_obj.strip()[1:-1]):
                        merge_token_fields(
                            f, l4_exp if l4_exp else l4_inf,
                            text_rule_token(seg, True))
                elif isinstance(chain_obj, dict):
                    for sub in chain_obj.get("rules") or []:
                        if isinstance(sub, dict) \
                                and sub.get("expr") is not None:
                            merge_token_fields(
                                f, l4_exp if l4_exp else l4_inf,
                                json_rule_token(sub["expr"]))
            else:
                add(f, "action", norm_verdict_obj(kind, obj))
        elif kind in ("dnat","redirect","snat","masquerade","tproxy"):
            addr = obj.get("addr", "-") if isinstance(obj, dict) else "-"
            port = obj.get("port", "-") if isinstance(obj, dict) else "-"
            if (isinstance(addr, dict) and "concat" in addr) or \
                    (isinstance(port, dict) and "concat" in port):
                # NAT concat 目标（第十九轮 7）：JSON 可能把
                # addr . port 整体放 addr（或 redirect 放
                # port）concat，也可能 addr/port 分槽；两种
                # 真机形态须同 token，否则必有一种合法规则
                # 恒红。分量逐个规范化后按文本侧分槽：两分
                # 量落 addr/port 槽（双字段 *:*、单字段
                # *:8080 / 10.0.0.1:*），单分量落原槽，多
                # 分量点拼接落 addr 槽、port 记 -。
                comps = []
                if addr != "-":
                    comps += norm_concat_parts(addr, True) \
                        if isinstance(addr, dict) and "concat" in addr \
                        else [norm_target_value(addr, True)]
                if port != "-":
                    comps += norm_concat_parts(port) \
                        if isinstance(port, dict) and "concat" in port \
                        else [norm_target_value(port)]
                if len(comps) == 2:
                    addr_tok, port_tok = comps
                elif len(comps) == 1 and kind in ("redirect",
                        "masquerade") and addr == "-":
                    addr_tok, port_tok = "-", comps[0]
                elif len(comps) == 1:
                    addr_tok, port_tok = comps[0], "-"
                else:
                    addr_tok, port_tok = ".".join(comps), "-"
                act = "%s:%s:%s" % (kind, addr_tok, port_tok)
            else:
                act = "%s:%s:%s" % (kind,
                    norm_target_value(addr, True) if addr != "-" else "-",
                    norm_target_value(port) if port != "-" else "-")
            flags = obj.get("flags") if isinstance(obj, dict) else None
            if flags:
                act += ":flags=" + join_sorted(flags)
            add(f, "action", act)
        elif kind in ("fwd","dup"):
            # 转发/复制发布（第十六轮）：目标 dev/addr 进指纹，
            # 藏匿或改目标必然不一致；DNAT 解析另行报出。
            add(f, "action", norm_fwd_dup(kind, obj))
        elif kind == "flow":
            # flow add @ft（第十六轮）：op+flowtable 名进指纹。
            op = obj.get("op", "add") if isinstance(obj, dict) else "add"
            ft = obj.get("flowtable", "-") if isinstance(obj, dict) else obj
            add(f, "action", "flow:%s:%s" % (op, norm_ref(ft)))
        elif kind == "ct helper":
            # ct helper set "name"（第十六轮）：helper 名进指纹。
            name = obj.get("name", "-") if isinstance(obj, dict) else obj
            add(f, "action", "cthelper:%s" % str(name).strip("\"").lstrip("@"))
        elif kind == "notrack":
            add(f, "action", "notrack")
        elif kind == "mangle":
            # mangle 键值（第十六轮）：键内容级、值见
            # norm_action_value 降级口径；ct helper 键形态
            # 与 ct helper 语句同 token。
            key = obj.get("key") if isinstance(obj, dict) else None
            val = obj.get("value") if isinstance(obj, dict) else None
            if isinstance(key, dict) and "ct helper" in key:
                add(f, "action", "cthelper:%s" %
                    str(val).strip("\"").lstrip("@"))
            elif isinstance(key, dict) and isinstance(
                    key.get("ct"), dict) and key["ct"].get("key") in (
                    "timeout","expectation"):
                # ct timeout/expectation 存在性进指纹（第
                # 二十一轮中3）：mangle 形与独立语句形、
                # 文本 ct timeout set 形同 token，不与裸
                # verdict 碰撞；对象名形态未验不取内容。
                add(f, "action", "ct-" + key["ct"]["key"])
            else:
                mk = norm_mangle_key(key)
                if mk == "*":
                    # exthdr/raw payload 降 kind 级 token 与文本
                    # 侧 mangle:* 同形，不写 mangle:*=*。
                    add(f, "action", "mangle:*")
                else:
                    mv = "*" if mk in NAMED_MANGLE_KEYS \
                        else norm_action_value(val)
                    add(f, "action", "mangle:%s=%s" % (mk, mv))
        elif kind == "set" and isinstance(obj, dict) \
                and obj.get("op") in ("add","update"):
            # 动态 set 更新 add/update @set { elem }（第十六
            # 轮）：op+set 名+元素键表达式进指纹；元素为复杂
            # 表达式时降 *，文本侧同口径。内嵌状态语句
            # limit/quota/ct count（第二十一轮中3）另记
            # extra 标记与文本侧同 token，条件更新不与
            # 无条件更新/裸 verdict 碰撞，合法构造不恒红。
            add(f, "action", "set%s:%s:%s" % (
                obj["op"], norm_ref(obj.get("set", "-")),
                set_elem_key(obj.get("elem"))))
            marks = []
            collect_stmt_extras(obj, marks)
            collect_nested_unknown(obj, marks,
                                   ("op", "set", "elem", "stmt"))
            for mark in marks:
                add(f, "extra", mark)
        elif kind in ("vmap","map"):
            # map 数据是 verdict 对/命名引用时算动作（值可
            # 为 [counter, verdict] 列表）；非 verdict 数
            # 据 map 到这一层属未处理形态（第二十一轮
            # 中3），给 stmt:map 标记 fail-closed 不静默
            # 忽略。数据 map 出现在 mangle value 里时不
            # 到这一层，不受影响。
            if kind == "map" and isinstance(obj, dict):
                pairs = map_pairs(obj.get("data"))
                def _is_verdict_val(v):
                    if isinstance(v, dict) and len(v) == 1:
                        return next(iter(v)) in VERDICTS
                    if isinstance(v, list):
                        return any(_is_verdict_val(x) for x in v)
                    return False
                if pairs is not None and not any(
                        _is_verdict_val(v) for _, v in pairs):
                    add(f, "extra", "stmt:map")
                    continue
            add(f, "action", norm_map(obj, False, kind))
        elif kind == "meter":
            # meter 条件语句（第二十一轮中3）：meter 名+
            # 键字段标记+内嵌状态语句标记进 extra，与文
            # 本 meter name { key stmt } 抽取同 token；
            # 此前两侧同忽略与裸 drop 碰撞假绿。
            name = obj.get("name", "-") if isinstance(obj, dict) else obj
            add(f, "extra", "meter:%s" %
                str(name).strip("\"").lstrip("@"))
            if isinstance(obj, dict):
                for mk in match_left_keys(obj.get("key")):
                    add(f, "extra", "match:" + mk)
                # stmt 单 dict/列表两形同收（第二十二轮
                # 8）：列表形此前只收 limit/quota，未知
                # kind 静默忽略假绿；内嵌未知一律
                # stmt:<kind> 标记与文本侧同词对齐。
                marks = []
                collect_stmt_extras(obj, marks)
                collect_nested_unknown(obj, marks,
                                       ("name", "key", "stmt"))
                for mark in marks:
                    add(f, "extra", mark)
        elif kind in ("ct timeout", "ct expectation"):
            # 独立语句形与 mangle 形/文本形同 token（见上）。
            add(f, "action", kind.replace(" ", "-"))
        else:
            # limit/quota/synproxy/ct count 条件语句与未
            # 知 kind（第二十轮中6 + 第二十一轮中3）：
            # 存在性标记进 extra，文本侧同扫描；未知
            # kind 标记 stmt:<kind> fail-closed，绝不
            # 静默忽略。counter/log/comment 不参与指纹
            # （不条件化 verdict，stmt_extra 返回 None）。
            mark = stmt_extra(kind)
            if mark:
                add(f, "extra", mark)
    f["l4"] = l4_exp or l4_inf
    return token(f)
def strip_comment(line):
    return re.sub(r"(^|\s)comment\s+\"(\\.|[^\"\\])*\"", r"\1", line)
def split_top(s):
    parts = []; depth = 0; cur = ""
    for ch in s:
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur); cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts if p.strip()]
def strip_elem_notes(s):
    # 集合/map 元素注解（第十三轮 6）：timeout/expires/comment/
    # counter 不参与指纹，JSON 侧 elem 只取 val、counter 列表
    # 同剥。comment 值在文本侧多已被占位或整段剥除，此处兜底。
    # 裸 counter 只剥 verdict 前的注解形态，且不剥 jump/goto
    # 的目标链名 counter；冒号前/行尾的 counter 是元素键值
    # 本身（如 ifname 集合元素 counter，第十四轮低危），
    # 剥掉会与 JSON 侧恒不一致。
    s = re.sub(r"\s+counter\s+packets\s+\d+\s+bytes\s+\d+", "", s)
    s = re.sub(r"(?<!jump )(?<!goto )(^|\s)counter(?=\s+(?:accept|drop|return|continue|jump|goto|reject|queue)\b)",
               r"\1", s)
    s = re.sub(r"\s+(?:timeout|expires)\s+\S+", "", s)
    s = re.sub(r"\s+comment\s+(?:\x01\d+\x02|\S+)", "", s)
    return s.strip()
def norm_text_verdict(s, unq):
    # 占位符保留到捕获后还原（第二十二轮 7）：此前先
    # unq 整串，queue num ... map @"my qmap" 还原成含
    # 空格裸名后正则只截 @my，与 JSON @my qmap 恒不
    # 一致。jump 目标/reject 词/queue num 捕获值逐个
    # unq，map 引用认 @占位符形态。
    s = strip_elem_notes(s.strip())
    # 引号链名可含空格（第十四轮低危）：目标取 jump 后全部。
    m = re.match(r"(jump|goto)\s+(.+)$", s)
    if m:
        return "%s:%s" % (m.group(1), unq(m.group(2)))
    m = re.match(r"reject(?:\s+with\s+(.+))?$", s)
    if m:
        words = [unq(w) for w in m.group(1).split()] \
            if m.group(1) else []
        if len(words) >= 2 and words[0] in ("icmp","icmpv6","icmpx") \
                and words[1] == "type":
            del words[1]
        return "reject" + (":" + ":".join(words) if words else "")
    if s == "queue" or s.startswith("queue "):
        # queue num 0-3 bypass,fanout 与新语法 queue flags
        # bypass,fanout to 0-3 同规范化（第十三轮 6）：flags
        # 可逗号连写，num 可为范围/numgen/hash 表达式。
        rest = s[5:].strip()
        flags = []; num = "-"
        toks = rest.split()
        i = 0
        while i < len(toks):
            t = toks[i]
            if t == "flags" and i + 1 < len(toks):
                flags += [x for x in toks[i + 1].split(",") if x]
                i += 2
            elif t in ("num", "to"):
                tail = toks[i + 1:]
                while tail and all(x in ("bypass","fanout")
                                   for x in tail[-1].split(",")):
                    flags += tail[-1].split(",")
                    tail = tail[:-1]
                expr = " ".join(tail)
                mm = re.match(r"(.+)\s+map\s+(@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|\{.*\})$",
                              expr)
                if mm:
                    k2, _ = extract_key(mm.group(1))
                    data = mm.group(2)
                    num = "map(%s)%s" % (k2 or "-", norm_ref(unq(data)) if data.startswith("@")
                        else "{%s}" % join_sorted(
                            norm_text_pair_list(data[1:-1], unq)))
                elif re.match(r"(numgen|symhash|jhash|fib)\b", expr):
                    num = norm_text_key(expr)
                elif len(split_concat_top(expr)) > 1:
                    # concat num 分量逐个规范化（第十九轮 7），
                    # 与 JSON queue num concat 同拼接，字段
                    # 分量降 * 保个数与位置。
                    num = norm_text_elem(expr, unq)
                elif expr.startswith("{"):
                    num = join_sorted(
                        norm_text_elem(x, unq)
                        for x in split_top(expr[1:-1].rstrip("}")))
                elif len(tail) == 1:
                    num = unq(tail[0])
                elif tail:
                    # 字段表达式 num（queue num tcp dport）与
                    # JSON 侧同降 *（第十八轮 6），不取首词
                    # tcp 当 num 凑不一致。
                    num = "*"
                else:
                    num = "-"
                i = len(toks)
            elif all(x in ("bypass","fanout") for x in t.split(",")):
                flags += t.split(",")
                i += 1
            elif re.fullmatch(r"\d+(?:-\d+)?", t):
                num = unq(t)
                i += 1
            else:
                i += 1
        if num != "-" or flags:
            return "queue:%s:%s" % (num,
                                    join_sorted(flags) if flags else "-")
        return "queue"
    return s.split()[0] if s.split() else s
def split_concat_top(s):
    # 顶层 " . " 切分（第十九轮 7）：集合/map 花括号内的
    # concat 元素点不切（{ 10.0.0.1 . 8080, ... } 是 set
    # 值不是目标 concat），只切深度 0 的分量分隔。
    parts = []; depth = 0; start = 0; i = 0
    while i < len(s):
        ch = s[i]
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        elif depth == 0 and s[i:i + 3] == " . ":
            parts.append(s[start:i].strip())
            i += 3; start = i
            continue
        i += 1
    parts.append(s[start:].strip())
    return [p for p in parts if p]
def norm_text_concat_part(s, unq, addr=False):
    # concat 单分量文本侧（第十九轮 7，与 JSON
    # norm_concat_part 同口径）：字面量/map/set/引用/
    # numgen/hash 分量内容级规范化，字段表达式分量降 *。
    s = strip_elem_notes(s.strip())
    if re.match(r"(accept|drop|return|continue|jump|goto|reject|queue)\b",
                unq(s)):
        return norm_text_verdict(s, unq)
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        return join_sorted(norm_text_elem(x, unq, addr)
                           for x in split_top(inner)) if inner else ""
    m = re.match(r"^(.+?)\s+(map|vmap)\s+"
                 r"(@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|\{.*\})$", s)
    if m:
        key, _ = extract_key(m.group(1))
        data = m.group(3)
        if data.startswith("@"):
            return "%s(%s)%s" % (m.group(2), key or "-",
                                 norm_ref(unq(data)))
        return "%s(%s){%s}" % (m.group(2), key or "-",
            join_sorted(norm_text_pair_list(data[1:-1], unq, True)))
    if re.match(r"(numgen|symhash|jhash|fib)\b", s):
        return norm_text_key(s)
    if re.fullmatch(r"iifname|oifname|iif|oif", s) or \
            re.fullmatch(r"(?:meta|ct|ip6?|tcp|udp|udplite|sctp|dccp|"
                         r"th|ether|vlan|arp|icmpv6|icmp|igmp|ah|esp|"
                         r"comp|mpls)\s+[a-z][a-z0-9_-]*"
                         r"(?:\s+(?:ip|ether))?", s) or \
            re.match(r"(?:tcp\s+option|sctp\s+chunk|dccp\s+option|"
                     r"rt\s+(?:ip6?\s+)?(?:classid|nexthop|mtu|ipsec)|"
                     r"ct\s+(?:original|reply)\b|ipsec\b|"
                     r"ip6?\s+(?:hbh|dst|rt|frag|mh|srh)|osf|socket)\b", s) or \
            re.fullmatch(r"@(?:ll|nh|th),\d+,\d+", s) or \
            re.search(r"\s(?:<<|>>|\||&|\^|\+|-|\*|/|%)\s", s):
        return "*"
    if re.fullmatch(r"@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)", s):
        return norm_ref(unq(s))
    s = unq(s)
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        return str(int(s, 16))
    return norm_scalar_addr(s) if addr or is_addr_like(s) else s.strip("\"")
def norm_text_elem(s, unq, addr=False):
    s = strip_elem_notes(s.strip())
    if re.match(r"(accept|drop|return|continue|jump|goto|reject|queue)\b",
                unq(s)):
        return norm_text_verdict(s, unq)
    parts = split_concat_top(s)
    if len(parts) > 1:
        # concat 分量逐个规范化后同序拼接（第十九轮 7）：
        # 地址+端口保留冒号形，其余点拼接，与 JSON
        # norm_concat_value 同口径。
        comps = [norm_text_concat_part(p, unq, addr) for p in parts]
        if len(comps) == 2 and is_addr_like(comps[0]) and comps[1].isdigit():
            return "%s:%s" % (comps[0], comps[1])
        return ".".join(comps)
    s = unq(s)
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        return str(int(s, 16))
    return norm_scalar_addr(s) if addr or is_addr_like(s) else s.strip("\"")
def norm_text_pair_list(inner, unq, addr=False):
    entries = []
    for item in split_top(inner):
        item = strip_elem_notes(item)
        pair = re.split(r"\s+:\s+", item, maxsplit=1)
        if len(pair) == 2:
            entries.append("%s:%s" % (norm_text_elem(pair[0], unq, addr),
                                      norm_text_elem(pair[1], unq, addr)))
        else:
            entries.append(norm_text_elem(item, unq, addr))
    return entries
def norm_text_key(s):
    s = " ".join(s.strip().split())
    # vmap/map 的 symhash/jhash/fib 键（第十三轮 6）：与 JSON
    # {symhash}/{jhash}/{fib} 同规范化，seed/offset 缺省或 0
    # 不写。jhash 的 concat 分量递归规范化，须先于通用
    # " . " 拆分判定（分量后还有 mod/seed/offset 尾巴）。
    m = re.match(r"symhash\s+mod\s+(\d+)(?:\s+offset\s+(\d+))?$", s)
    if m:
        out = "symhash:mod=%s" % m.group(1)
        if m.group(2) and int(m.group(2)):
            out += ":offset=%s" % m.group(2)
        return out
    m = re.match(r"jhash\s+(.+)\s+mod\s+(\d+)(?:\s+seed\s+(\d+))?"
                 r"(?:\s+offset\s+(\d+))?$", s)
    if m:
        out = "jhash(%s):mod=%s" % (norm_text_key(m.group(1)), m.group(2))
        if m.group(3) and int(m.group(3)):
            out += ":seed=%s" % m.group(3)
        if m.group(4) and int(m.group(4)):
            out += ":offset=%s" % m.group(4)
        return out
    m = re.match(r"fib\s+((?:saddr|daddr|mark|iif|oif)"
                 r"(?:\s+\.\s+(?:saddr|daddr|mark|iif|oif))*)\s+"
                 r"(oifname|oif|type)$", s)
    if m:
        return "fib(%s):%s" % (m.group(1).replace(" . ", "."), m.group(2))
    if " . " in s:
        return ".".join(norm_text_key(p) for p in s.split(" . "))
    m = re.match(r"numgen\s+(inc|random)\s+mod\s+(\d+)(?:\s+offset\s+(\d+))?$", s)
    if m:
        out = "numgen:%s:%s" % (m.group(1), m.group(2))
        if m.group(3) and int(m.group(3)):
            out += ":" + m.group(3)
        return out
    # 新键种类（第二十一轮中4）：与 JSON norm_key_expr
    # 同 token。tcp option/sctp chunk/dccp option 只取
    # 种类不取选项名/字段（JSON 侧同口径），rt 取键名，
    # ct 方向取 dir+字段，ipsec 键名未验同降 *。
    if re.match(r"tcp\s+option\b", s):
        return "tcp.option"
    if re.match(r"sctp\s+chunk\b", s):
        return "sctp.chunk"
    if re.match(r"dccp\s+option\b", s):
        return "dccp.option"
    m = re.match(r"rt\s+(?:ip6?\s+)?(classid|nexthop|mtu|ipsec)$", s)
    if m:
        return "rt." + m.group(1)
    m = re.match(r"ct\s+(original|reply)\s+"
                 r"(?:ip6?\s+(saddr|daddr)|"
                 r"(?:tcp|udp|sctp|dccp)\s+(sport|dport)|"
                 r"([a-z][a-z0-9_-]*))$", s)
    if m:
        return "ct.%s.%s" % (m.group(1),
                             m.group(2) or m.group(3) or m.group(4))
    m = re.match(r"ct\s+ip6?\s+(saddr|daddr)$", s)
    if m:
        return "ct." + m.group(1)
    if re.match(r"ipsec\b", s):
        return "*"
    if s in ("iifname","oifname","iif","oif"):
        return "meta." + s
    parts = s.split()
    if len(parts) == 2:
        return "%s.%s" % (parts[0], parts[1])
    return s
KEY_PAT = (r"(?:numgen\s+(?:inc|random)\s+mod\s+\d+(?:\s+offset\s+\d+)?"
           r"|tcp\s+option\s+[a-z0-9_-]+(?:\s+[a-z0-9_-]+)?"
           r"|sctp\s+chunk\s+[a-z0-9_-]+(?:\s+[a-z0-9_-]+)?"
           r"|dccp\s+option\s+\d+"
           r"|rt\s+(?:ip6?\s+)?(?:classid|nexthop|mtu|ipsec)"
           r"|ct\s+(?:original|reply)\s+"
           r"(?:ip6?\s+(?:saddr|daddr)|"
           r"(?:tcp|udp|sctp|dccp)\s+(?:sport|dport)|"
           r"[a-z][a-z0-9_-]*)"
           r"|ct\s+ip6?\s+(?:saddr|daddr)"
           r"|ipsec\s+(?:in|out)(?:\s+spnum\s+\d+)?"
           r"(?:\s+(?:reqid|spi)|\s+ip6?\s+(?:saddr|daddr))"
           r"|(?:ip6?|tcp|udp|sctp|dccp|th|ether|icmpv6|icmp|arp|igmp|vlan|meta|ct)\s+[a-z0-9_]+"
           r"|iifname|oifname|iif|oif)")
HASH_KEY_PAT = (
    r"(?:symhash\s+mod\s+\d+(?:\s+offset\s+\d+)?"
    r"|jhash\s+" + KEY_PAT + r"(?:\s+\.\s+" + KEY_PAT + r")*"
    r"\s+mod\s+\d+(?:\s+seed\s+\d+)?(?:\s+offset\s+\d+)?"
    r"|fib\s+(?:saddr|daddr|mark|iif|oif)"
    r"(?:\s+\.\s+(?:saddr|daddr|mark|iif|oif))*\s+(?:oifname|oif|type))")
def extract_key(prefix):
    # hash/fib 键先于通用键判定（第十三轮 6）：fib ... oif 的
    # 尾词 oif 会被通用键误取为 meta.oif，jhash 分量后的
    # mod 尾巴使通用键整体不匹配。
    m = re.search(r"(?:^|\s)(" + HASH_KEY_PAT + r")\s*$", prefix)
    if not m:
        m = re.search(r"(?:^|\s)(" + KEY_PAT +
                      r"(?:\s+\.\s+" + KEY_PAT + r")*)\s*$", prefix)
    if not m:
        return None, prefix
    return norm_text_key(m.group(1)), prefix[:m.start(1)].rstrip()
def split_implicit_inner(s):
    # implicit chain 内层规则切分（第二十轮中9）：顶层分号
    # /换行分隔多条内层规则，花括号与引号内不切。
    parts = []; depth = 0; cur = ""; i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\"":
            cur += ch; i += 1
            while i < len(s):
                cur += s[i]
                if s[i] == "\\" and i + 1 < len(s):
                    cur += s[i + 1]; i += 2; continue
                i += 1
                if s[i - 1] == "\"":
                    break
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if depth == 0 and ch in ";\n":
            if cur.strip():
                parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip():
        parts.append(cur.strip())
    return parts
def extract_implicit(line):
    # 顶层 jump { … } / goto { … } 段抽出（第二十轮中9）：
    # 引号占位前调用，内层原文递归 token 化（引号/comment
    # 由递归同口径处理）；vmap 花括号内的 jump { } 深度
    # 非零不抽（仍走 vmap 段），接口名恰为 jump 后随集合
    # 花括号不抽。返回 (剩余行, [(kind, 内层文本), ...])。
    found = []
    while True:
        depth = 0; i = 0; hit = None
        while i < len(line):
            ch = line[i]
            if ch == "\"":
                i += 1
                while i < len(line):
                    if line[i] == "\\":
                        i += 2; continue
                    if line[i] == "\"":
                        i += 1; break
                    i += 1
                continue
            if ch == "{":
                depth += 1; i += 1; continue
            if ch == "}":
                depth -= 1; i += 1; continue
            if depth == 0:
                m = re.match(r"(jump|goto)\s*\{", line[i:])
                if m and (i == 0 or not re.match(
                        r"[A-Za-z0-9_@./\\-]", line[i - 1])):
                    prev = re.search(r"([A-Za-z0-9_./\\-]+)\s*$",
                                     line[:i])
                    if not prev or prev.group(1) not in (
                            "jump","goto","iifname","oifname",
                            "iif","oif","name","dev","to",
                            "map","vmap"):
                        hit = (i, m)
                        break
            i += 1
        if not hit:
            return line, found
        start, m = hit
        brace = start + m.end() - 1
        depth = 0; i = brace; end = None
        while i < len(line):
            ch = line[i]
            if ch == "\"":
                i += 1
                while i < len(line):
                    if line[i] == "\\":
                        i += 2; continue
                    if line[i] == "\"":
                        i += 1; break
                    i += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1; break
            i += 1
        if end is None:
            return line, found
        found.append((m.group(1), line[brace + 1:end - 1]))
        line = line[:start] + " " + line[end:]
def text_key_markers(key_text):
    # 键表达式文本的字段标记（第二十一轮中3 meter 键）：
    # 与 JSON match_left_keys 同 token 逐分量标记，concat
    # 分量逐个取键；无法识别降 match:* 不静默丢弃。
    marks = []
    for part in split_concat_top(key_text.strip()):
        part = " ".join(part.split())
        if not part:
            continue
        if part in ("iifname", "oifname", "iif", "oif"):
            marks.append("match:meta." + part)
        elif re.match(r"tcp\s+option\b", part):
            marks.append("match:tcp.option")
        elif re.match(r"sctp\s+chunk\b", part):
            marks.append("match:sctp.chunk")
        elif re.match(r"dccp\s+option\b", part):
            marks.append("match:dccp.option")
        elif re.match(r"ipsec\b", part):
            marks.append("match:*")
        elif re.match(r"(?:ip6?\s+(?:hbh|dst|rt|frag|mh|srh)|"
                      r"ip\s+option)\b", part):
            marks.append("match:exthdr")
        else:
            m = re.match(r"rt\s+(?:ip6?\s+)?"
                         r"(classid|nexthop|mtu|ipsec)$", part)
            if m:
                marks.append("match:rt." + m.group(1))
                continue
            m = re.match(r"ct\s+(original|reply)\s+"
                         r"(?:ip6?\s+(saddr|daddr)|"
                         r"(?:tcp|udp|sctp|dccp)\s+(sport|dport)|"
                         r"([a-z][a-z0-9_-]*))$", part)
            if m:
                marks.append("match:ct.%s.%s" % (
                    m.group(1),
                    m.group(2) or m.group(3) or m.group(4)))
                continue
            m = re.match(r"ct\s+ip6?\s+(saddr|daddr)$", part)
            if m:
                marks.append("match:ct." + m.group(1))
                continue
            m = re.match(r"(meta|ct|ip6?|tcp|udp|udplite|sctp|dccp|"
                         r"th|ether|vlan|arp|icmpv6|icmp|igmp|ah|esp|"
                         r"comp|mpls)\s+([a-z][a-z0-9_-]*)", part)
            if m:
                marks.append("match:%s.%s" % (m.group(1), m.group(2)))
                continue
            m = re.match(r"(fib|numgen|symhash|osf|socket)\b", part)
            if m:
                marks.append("match:" + m.group(1))
                continue
            if re.match(r"jhash\b", part):
                inner = re.sub(r"^jhash\s+", "", part)
                inner = re.sub(r"\s+mod\s+\d+.*$", "", inner)
                marks += text_key_markers(inner)
                continue
            if re.fullmatch(r"@(?:ll|nh|th),\d+,\d+", part):
                marks.append("match:" + part)
                continue
            marks.append("match:*")
    return marks
def split_stateful_stmt(inner):
    # 动态 set/meter 花括号内 key + 状态语句切分（第二
    # 十一轮中3 + 第二十二轮 8）：timeout/expires/comment
    # 注解先剥，limit/quota/ct count/counter 语句起始处
    # 切分，返回 (键文本, extra 标记列表)。counter 不条
    # 件化 verdict 只切分不标记，与 JSON 侧同口径。内嵌
    # 未知词（键后、已知语句尾巴后）一律 stmt:<词> 标
    # 记 fail-closed，与 JSON 内嵌未知 kind 同词对齐，
    # 不再两侧同忽略与合法 limit 规则碰撞假绿；未知词
    # 的参数 token 跳到下一已知语句起始处为止。
    inner = re.sub(r"\b(?:timeout|expires)\s+\S+", "", inner)
    inner = re.sub(r"\bcomment\s+(?:\x01\d+\x02|\S+)", "",
                   inner).strip()
    marks = []
    def add_mark(kind):
        m = stmt_extra(kind)
        if m and m not in marks:
            marks.append(m)
    STMT_PAT = (r"(?:limit(?:\s+name\s+\S+)?"
                r"(?:\s+rate(?:\s+over)?\s+\S+"
                r"(?:\s+burst\s+\S+\s+packets)?)?"
                r"|quota(?:\s+name\s+\S+)?"
                r"(?:\s+(?:over|until)\s+\S+"
                r"(?:\s+(?:bytes|kbytes|mbytes|gbytes))?"
                r"(?:\s+used\s+\S+(?:\s+\S+)?)?)?"
                r"|ct\s+count(?:\s+over)?\s+\d+"
                r"|counter(?:\s+name\s+\S+)?"
                r"(?:\s+packets\s+\d+\s+bytes\s+\d+)?)")
    def scan_tail(tail):
        # 已知语句逐段消费；段间/段后未知词标记。
        while True:
            tail = tail.strip()
            if not tail:
                return
            m = re.match(STMT_PAT +
                         r"(?![A-Za-z0-9_./\\-])", tail)
            if m:
                kind = "ct count" if tail.startswith("ct") \
                    else tail.split()[0]
                add_mark(kind)
                tail = tail[m.end():]
                continue
            m = re.match(r"([A-Za-z][A-Za-z0-9_-]*)", tail)
            if not m:
                # 运算符/数值等非词尾巴不标记，跳过一 token
                tail = re.sub(r"^\S+\s*", "", tail)
                continue
            add_mark(m.group(1))
            rest = tail[m.end():]
            nxt = re.search(r"(?<![A-Za-z0-9_@./\\-])"
                            r"(?:limit|quota|counter|"
                            r"ct\s+count)"
                            r"(?![A-Za-z0-9_./\\-])", rest)
            tail = rest[nxt.start():] if nxt else ""
    m = re.search(r"(?<![A-Za-z0-9_@./\\-])"
                  r"(limit|quota|counter|ct\s+count)"
                  r"(?![A-Za-z0-9_./\\-])", inner)
    if m:
        key_text = inner[:m.start()].strip()
        scan_tail(inner[m.start():])
    else:
        key_text = inner
    # 键后未知词：键表达式前缀可识别时，余下词按未知
    # 语句标记、键文本只留前缀与 JSON 键对齐；map/vmap
    # 键表达式与位运算尾巴不是未知语句，不标记。
    KEY_FULL = (r"(?:" + HASH_KEY_PAT + r"|" + KEY_PAT +
                r"(?:\s+\.\s+" + KEY_PAT + r")*"
                r"|osf(?:\s+ttl\s+(?:skip|loose))?"
                r"(?:\s+(?:name|version)(?:\s+(?:==|!=))?"
                r"\s+\S+)+"
                r"|socket\s+(?:cgroupv2\s+level\s+\d+\s+\S+"
                r"|transparent|mark|wildcard)"
                r"|ip6?\s+(?:hbh|dst|rt|frag|mh|srh)"
                r"(?:\s+[A-Za-z][A-Za-z0-9_-]*)?"
                r"|@(?:ll|nh|th),\d+,\d+)")
    if key_text and not re.fullmatch(KEY_FULL, key_text):
        km = re.match(KEY_FULL + r"(?=\s|$)", key_text)
        if km:
            rest = key_text[km.end():].strip()
            if rest and not re.match(
                    r"(?:map|vmap)(?![A-Za-z0-9_./\\-])",
                    rest) and re.match(r"[A-Za-z]", rest):
                scan_tail(rest)
                key_text = km.group(0)
    return key_text, marks
def text_rule_token(raw, implicit=False):
    line = strip_comment(raw)
    line = re.sub(r"counter\s+packets\s+\d+\s+bytes\s+\d+", "counter", line)
    line, implicit_segs = extract_implicit(line)
    line = line.replace("\n", " ")
    # 全部引号串占位（第十二轮 7）：comment/log prefix 内容里的
    # verdict/jump/dnat 等关键词不得参与指纹；语义引号值
    # （iifname、vmap 键、jump 目标）经占位还原。
    quoted = []
    def qsub(m):
        quoted.append(re.sub(r"\\(.)", r"\1", m.group(1)))
        return "\x01%d\x02" % (len(quoted) - 1)
    line = re.sub(r"\"((?:\\.|[^\"\\])*)\"", qsub, line)
    def unq(s):
        return re.sub(r"\x01(\d+)\x02",
                      lambda m: quoted[int(m.group(1))], s)
    # counter 语句不参与指纹，去掉以免挡住行尾 vmap/NAT 段；
    # 但 @counter 是名为 counter 的 set/map 引用、iifname/
    # oifname counter 是接口名（第十四轮低危），不得剥掉，
    # 否则与 JSON 侧 @counter / iif=counter 恒不一致。命名
    # 引用连字符/点分量（@my-counter、jump my-counter、
    # @a.counter，第二十轮中7）前置字符同排除，counter
    # 后随连字符/点分量（counter-foo 集合元素）同样不剥；
    # 裸 counter 语句照常剥除。
    line = re.sub(r"(?<![A-Za-z0-9_@./\\-])(?<!jump )(?<!goto )"
                  r"(?<!iifname )(?<!oifname )(?<!iif )(?<!oif )"
                  r"counter(?![A-Za-z0-9_./\\-])",
                  " ", line)
    # meter 条件语句抽取（第二十一轮中3）：meter name
    # { key stmt } 整段摘除，meter 名+键字段标记+状态
    # 语句标记进 pre_extras 与 JSON meter 同 token；此
    # 前花括号内 limit/键字段被深度过滤、两侧同忽略与
    # 裸 drop 碰撞。链/接口名恰为 meter 不抽（前置词
    # jump/goto/iifname/oifname/name/dev/to）。
    pre_extras = []
    while True:
        hit = None
        for m in re.finditer(
                r"(?<![A-Za-z0-9_@./\\-])meter"
                r"(?![A-Za-z0-9_./\\-])"
                r"(?:\s+(\x01\d+\x02|[A-Za-z0-9_./\\-]+))?\s*\{",
                line):
            prev = re.search(r"([A-Za-z0-9_./\\-]+)\s*$",
                             line[:m.start()])
            if prev and prev.group(1) in ("jump", "goto", "iifname",
                    "oifname", "iif", "oif", "name", "dev", "to"):
                continue
            depth = 0; end = None
            for i in range(m.end() - 1, len(line)):
                if line[i] == "{":
                    depth += 1
                elif line[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i + 1
                        break
            if end is None:
                continue
            hit = (m, end)
            break
        if not hit:
            break
        m, end = hit
        inner = line[m.end():end - 1]
        key_text, marks = split_stateful_stmt(inner)
        pre_extras.append("meter:%s" %
                          (unq(m.group(1)) if m.group(1) else "-"))
        pre_extras += text_key_markers(key_text)
        pre_extras += marks
        line = line[:m.start()] + " " + line[end:]
    # action 类 expr（第十六轮）：fwd/dup/flow add/ct helper
    # set/mangle/notrack/动态 set 更新提取进指纹并从行中摘除，
    # 免 mangle 值/动态 set 元素里的字段被匹配字段正则误捕
    # （meta mark set ip saddr map @m 的 @m 不是 saddr 匹配）。
    # 与 JSON 侧同 token 规范化；复杂值降级口径见
    # norm_action_value / norm_mangle_key 注释。jump 目标或
    # 接口名恰为 notrack/fwd 等同形词不算 action。
    actions = []
    STOP_WORDS = ("accept","drop","return","continue","jump","goto",
                  "reject","queue","log","notrack","flow","fwd","dup",
                  "dnat","snat","redirect","masquerade","tproxy")
    def prev_word(pos):
        m = re.search(r"([A-Za-z0-9_./\\-]+)\s*$", line[:pos])
        return m.group(1) if m else ""
    def take(pat, make):
        nonlocal line
        offset = 0
        while True:
            found = None
            for m in re.finditer(pat, line):
                if m.start() < offset:
                    continue
                if prev_word(m.start()) in ("jump","goto","iifname",
                                            "oifname","iif","oif"):
                    continue
                found = m
                break
            if not found:
                return
            tok, end = make(found)
            if tok is None:
                offset = end
                continue
            actions.append(tok)
            line = line[:found.start()] + " " + line[end:]
            offset = 0
    # 表达式跨度解析（第十七轮中4/中6）：mangle 复杂值与
    # fwd/dup 目标共用。只消费一个完整表达式（字段引用/
    # concat/位运算/map 数据/集合），后续语句（第二条
    # mangle、匹配、verdict）不吞入跨度；字段表达式目标
    # 与 JSON 侧同降 *，map 目标同 map 规范化。
    FIELD_PROTOS = ("meta","ct","ip","ip6","tcp","udp","udplite",
      "sctp","dccp","th","ether","vlan","arp","icmp","icmpv6",
      "igmp","ah","esp","comp","mpls")
    def skip_ws(s, pos):
        while pos < len(s) and s[pos].isspace():
            pos += 1
        return pos
    def balanced_end(s, pos):
        depth = 0
        for i in range(pos, len(s)):
            if s[i] in "{[(":
                depth += 1
            elif s[i] in "}])":
                depth -= 1
                if depth == 0:
                    return i + 1
        return len(s)
    def map_token(mkind, key, data_text):
        data = data_text.strip()
        if data.startswith("@"):
            return "%s(%s)%s" % (mkind, key, norm_ref(unq(data)))
        if data.startswith("{"):
            return "%s(%s){%s}" % (mkind, key, join_sorted(
                norm_text_pair_list(data[1:-1], unq, True)))
        return "%s(%s)%s" % (mkind, key, unq(data))
    def parse_primary(s, pos):
        pos = skip_ws(s, pos)
        if pos >= len(s):
            return pos, "none", None
        rest = s[pos:]
        if rest[0] in "{[(":
            return balanced_end(s, pos), "set", None
        m = re.match(r"\x01\d+\x02", rest)
        if m:
            return pos + m.end(), "literal", unq(m.group(0))
        m = re.match(r"@(?:ll|nh|th),\d+,\d+", rest)
        if m:
            return pos + m.end(), "field", None
        m = re.match(r"@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)", rest)
        if m:
            return pos + m.end(), "ref", norm_ref(unq(m.group(0)))
        m = re.match(r"numgen\s+(?:inc|random)\s+mod\s+\d+"
                     r"(?:\s+offset\s+\d+)?", rest)
        if m:
            return pos + m.end(), "field", None
        m = re.match(r"symhash\s+mod\s+\d+(?:\s+offset\s+\d+)?", rest)
        if m:
            return pos + m.end(), "field", None
        m = re.match(r"jhash\s+", rest)
        if m:
            end, _, _ = parse_expr(s, pos + m.end())
            mm = re.match(r"\s+mod\s+\d+(?:\s+seed\s+\d+)?"
                          r"(?:\s+offset\s+\d+)?", s[end:])
            if mm:
                end += mm.end()
            return end, "field", None
        m = re.match(r"fib\s+(?:saddr|daddr|mark|iif|oif)"
                     r"(?:\s+\.\s+(?:saddr|daddr|mark|iif|oif))*"
                     r"\s+(?:oifname|oif|type)", rest)
        if m:
            return pos + m.end(), "field", None
        m = re.match(r"osf(?:\s+ttl\s+(?:skip|loose))?"
                     r"(?:\s+(?:name|version)(?:\s+(?:==|!=))?"
                     r"\s+(?:\x01\d+\x02|[A-Za-z0-9_.:-]+))+", rest)
        if m:
            return pos + m.end(), "field", None
        m = re.match(r"socket\s+(?:cgroupv2\s+level\s+\d+"
                     r"|transparent|mark|wildcard)", rest)
        if m:
            return pos + m.end(), "field", None
        m = re.match(r"(?:tcp\s+option|sctp\s+chunk|dccp\s+option|"
                     r"ip6?\s+(?:hbh|dst|rt|frag|mh|srh))"
                     r"(?:\s+(?!(?:map|vmap|dev|set)\b)"
                     r"[A-Za-z][A-Za-z0-9_-]*){1,2}", rest)
        if m:
            return pos + m.end(), "field", None
        m = re.match(r"(?:rt\s+(?:ip6?\s+)?"
                     r"(?:classid|nexthop|mtu|ipsec)"
                     r"|ct\s+(?:original|reply)\s+"
                     r"(?:ip6?\s+(?:saddr|daddr)|"
                     r"(?:tcp|udp|sctp|dccp)\s+(?:sport|dport)|"
                     r"[a-z][a-z0-9_-]*)"
                     r"|ct\s+ip6?\s+(?:saddr|daddr)"
                     r"|ipsec\s+(?:in|out)(?:\s+spnum\s+\d+)?"
                     r"(?:\s+(?:reqid|spi)|"
                     r"\s+ip6?\s+(?:saddr|daddr)))"
                     r"(?![A-Za-z0-9_./\\-])", rest)
        if m:
            return pos + m.end(), "field", None
        m = re.match(r"(iifname|oifname|iif|oif)(?![A-Za-z0-9_./\\-])", rest)
        if m:
            return pos + m.end(), "field", m.group(1)
        m = re.match(r"(" + "|".join(FIELD_PROTOS) +
                     r")\s+([a-z][a-z0-9_-]*)", rest)
        if m:
            if m.group(2) in STOP_WORDS or m.group(2) in (
                    "dev", "map", "vmap", "set", "to"):
                # 命名值恰为协议词（meta protocol set ip /
                # arp htype set ether）：后随 verdict 不是
                # 字段名，只消费协议词本身（第十七轮中5）。
                return pos + len(m.group(1)), "literal", m.group(1)
            end = pos + m.end()
            if m.group(1) == "arp" and m.group(2) in ("saddr", "daddr"):
                mm = re.match(r"\s+(?:ip|ether)(?![A-Za-z0-9_./\\-])", s[end:])
                if mm:
                    end += mm.end()
            return end, "field", m.group(2)
        m = re.match(r"[^\s]+", rest)
        if m:
            return pos + m.end(), "literal", unq(m.group(0))
        return pos, "none", None
    def parse_expr(s, pos):
        start = skip_ws(s, pos)
        end, kind, val = parse_primary(s, start)
        if end == start:
            return end, kind, val
        if kind == "literal" and val in ("map", "vmap"):
            dstart = skip_ws(s, end)
            dend, _, _ = parse_primary(s, dstart)
            if dend > dstart:
                return dend, "map", map_token(val, "-", s[dstart:dend])
        while True:
            p = skip_ws(s, end)
            rest = s[p:]
            m = re.match(r"(map|vmap)\s+", rest)
            if m:
                key_text = s[start:end].strip()
                key, _ = extract_key(key_text)
                if key is None:
                    if key_text.startswith("osf"):
                        key = "osf"
                    elif re.fullmatch(r"@(?:ll|nh|th),\d+,\d+", key_text):
                        key = key_text
                    elif re.match(r"(?:tcp\s+option|ip6?\s+"
                                  r"(?:hbh|dst|rt|frag|mh|srh))\b",
                                  key_text):
                        key = "exthdr"
                    elif key_text.startswith("socket"):
                        key = "socket"
                    else:
                        key = "-"
                dstart = p + m.end()
                dend, _, _ = parse_primary(s, dstart)
                if dend == dstart:
                    break
                val = map_token(m.group(1), key, s[dstart:dend])
                kind = "map"
                end = dend
                continue
            m = re.match(r"\.\s+", rest)
            if m:
                nend, _, _ = parse_primary(s, p + m.end())
                if nend == p + m.end():
                    break
                kind, val, end = "complex", None, nend
                continue
            m = re.match(r"(<<|>>|\||&|\^|\+|-|\*|/|%)(?=\s)", rest)
            if m:
                ostart = skip_ws(s, p + m.end())
                if ostart >= len(s):
                    break
                otok = re.match(r"[^\s]+", s[ostart:]).group(0)
                if otok in STOP_WORDS or otok in ("dev", "map", "vmap"):
                    break
                nend, _, _ = parse_primary(s, ostart)
                if nend == ostart:
                    break
                kind, val, end = "complex", None, nend
                continue
            break
        return end, kind, val
    def value_span(start):
        # 复杂 mangle 值跨度（第十七轮中6）：解析一个完整
        # 表达式为止，不吞后续 mangle/匹配/verdict 语句；
        # 解析失败时退回旧的顶层关键词跨度。
        end, _, _ = parse_expr(line, start)
        if end > start:
            return end
        depth = 0; end = len(line); first = True
        for m in re.finditer(r"\S+", line[start:]):
            tok = m.group(0)
            if not first and depth == 0 and tok in STOP_WORDS:
                return start + m.start()
            depth += (tok.count("{") + tok.count("[") + tok.count("(")
                      - tok.count("}") - tok.count("]") - tok.count(")"))
            first = False
            end = start + m.end()
        return end
    def make_set(m):
        # 内嵌状态语句 limit/quota/ct count（第二十一轮
        # 中3）：切分后键文本同规范化、语句标记进
        # pre_extras 与 JSON 内嵌/独立形态同 token；此前
        # 键降 * 与 JSON 键 token 对不上恒红。
        inner, marks = split_stateful_stmt(m.group(3))
        pre_extras.extend(marks)
        if re.fullmatch(r"(?:" + HASH_KEY_PAT + r"|" + KEY_PAT +
                        r"(?:\s+\.\s+" + KEY_PAT + r")*)",
                        inner):
            ev = norm_text_key(inner)
        elif re.match(r"osf(?![A-Za-z0-9_./\\-])", inner):
            ev = "osf"
        elif re.match(r"socket(?![A-Za-z0-9_./\\-])", inner):
            ev = "socket"
        elif re.match(r"ip6?\s+(?:hbh|dst|rt|frag|mh|srh)"
                      r"(?![A-Za-z0-9_./\\-])", inner):
            ev = "exthdr"
        else:
            ev = "*"
        return ("set%s:%s:%s" % (m.group(1),
                norm_ref(unq(m.group(2))), ev), m.end())
    take(r"(?<![A-Za-z0-9_@./\\-])(add|update)\s+"
         r"(@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+))\s*\{([^{}]*)\}", make_set)
    take(r"\bct\s+helper\s+set\s+(@?(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+))",
         lambda m: ("cthelper:%s" % unq(m.group(1)).lstrip("@"),
                    m.end()))
    # ct timeout/expectation set 存在性（第二十一轮中3）：
    # 与 JSON 独立语句形/mangle 形同 token，不与裸
    # verdict 碰撞；对象名形态未验不取内容。
    take(r"\bct\s+(timeout|expectation)\s+set\s+"
         r"@?(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)",
         lambda m: ("ct-" + m.group(1), m.end()))
    # flow offload 为旧渲染，同 flow add 规范化（JSON op=add）。
    take(r"\bflow\s+(?:add|offload)\s+(@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+))",
         lambda m: ("flow:add:%s" % norm_ref(unq(m.group(1))),
                    m.end()))
    # exthdr/原始 payload mangle 降 kind 级，与 JSON 侧同口径。
    take(r"@(?:ll|nh|th),\d+,\d+\s+set\s+",
         lambda m: ("mangle:*", value_span(m.end())))
    take(r"\b(?:tcp\s+option|ip6?\s+(?:hbh|dst|rt|frag|mh|srh))"
         r"(?:\s+(?!(?:meta|ct|accept|drop|jump|goto)\b)"
         r"[A-Za-z0-9_./\\-]+)*?\s+set\s+",
         lambda m: ("mangle:*", value_span(m.end())))
    # arp saddr/daddr ip/ether 三 token 键同降 kind 级，
    # 与 JSON 侧 norm_mangle_key 同口径（第十七轮中5）。
    take(r"\barp\s+(?:saddr|daddr)\s+(?:ip|ether)\s+set\s+",
         lambda m: ("mangle:*", value_span(m.end())))
    def make_mangle(m):
        proto, field = m.group(1), m.group(2)
        # ct helper/timeout/expectation set 不是 mangle
        # （已单独捕获存在性/名称，见上）；
        # exthdr 字段已由上一条降 kind 级。
        if (proto, field) in (("ct","helper"),("ct","timeout"),
                ("ct","expectation"),("ct","state"),("tcp","option")) \
                or field in ("hbh","dst","rt","frag","mh","srh"):
            return None, m.end()
        key = "%s.%s" % (proto, field)
        # 值跨度与形态由表达式解析判定（第十七轮中5/中6）：
        # 字面量值内容级对齐（命名值键降 *），字段/map/位
        # 运算等复杂值降 * 且不吞后续语句。
        vend, vkind, vval = parse_expr(line, m.end())
        if vkind == "literal":
            val = "*" if key in NAMED_MANGLE_KEYS \
                else norm_action_value(vval)
            return "mangle:%s=%s" % (key, val), vend
        return "mangle:%s=*" % key, vend if vend > m.end() else m.end()
    # 协议表补 icmp/icmpv6/igmp 等（第十七轮中5）：此前
    # icmp type set 被匹配正则误捕为 type=set 恒不一致。
    take(r"\b(meta|ct|ip6?|tcp|udp|udplite|sctp|dccp|th|ether|"
         r"vlan|arp|icmpv6|icmp|igmp|ah|esp|comp|mpls)"
         r"\s+([a-z][a-z0-9_-]*)\s+set\s+", make_mangle)
    def make_fwd(m):
        # fwd/dup 目标切分（第十七轮中4）：addr/dev 均可为
        # 字面量、字段表达式、map 表达式；字段/复杂表达式
        # 与 JSON 侧同降 *，map 同规范化，后续 verdict 等
        # 语句不吞入。ip/ip6 前缀仅当后随地址字面量时是
        # 地址族，后随字段名时是字段表达式（ip saddr）。
        kind = m.group(1); rest = line[m.end():]
        addr = dev = "-"; pos = 0
        fm = re.match(r"ip6?\s+(?=\S)", rest)
        if fm:
            tail = rest[fm.end():].split()
            if tail and is_addr_like(unq(tail[0])):
                pos = fm.end()
        def expr_token(ekind, eval_, is_addr):
            if ekind == "map":
                return eval_
            if ekind == "literal":
                return norm_scalar_addr(eval_) if is_addr else eval_
            if ekind == "ref":
                return eval_
            return "*"
        end, ekind, eval_ = parse_expr(rest, pos)
        if end == pos:
            return "%s:addr=-:dev=-" % kind, m.end()
        p = skip_ws(rest, end)
        dm = re.match(r"dev\s+", rest[p:])
        if dm:
            dend, dkind, dval = parse_expr(rest, p + dm.end())
            addr = expr_token(ekind, eval_, True)
            dev = expr_token(dkind, dval, False)
            return ("%s:addr=%s:dev=%s" % (kind, addr, dev),
                    m.end() + dend)
        if ekind == "literal" and not is_addr_like(eval_):
            dev = eval_
        elif ekind == "field" and eval_ in ("iifname","oifname",
                                            "iif","oif"):
            dev = "*"
        else:
            addr = expr_token(ekind, eval_, True)
        return ("%s:addr=%s:dev=%s" % (kind, addr, dev),
                m.end() + end)
    take(r"(?<![A-Za-z0-9_@./\\-])(fwd|dup)\s+to\s+", make_fwd)
    def make_notrack(m):
        # 集合/map 元素里的 notrack 是接口名等元素值，不是
        # notrack 语句（第十七轮中6）；counter/quota name
        # notrack 同理。顶层 notrack 语句照常进指纹。
        depth = 0
        for ch in line[:m.start()]:
            if ch in "{[(":
                depth += 1
            elif ch in "}])":
                depth -= 1
        if depth > 0 or prev_word(m.start()) == "name":
            return None, m.end()
        return "notrack", m.end()
    take(r"(?<![A-Za-z0-9_@./\\-])notrack(?![A-Za-z0-9_./\\-])",
         make_notrack)
    f = {}; l4_exp = []; l4_inf = []; action = None
    def scan_unknown_words(text, spans=()):
        # implicit 字符串未知词（第二十二轮 8）：内层段/
        # JSON 字符串 expr 此前未知 statement 词两侧同
        # 忽略，与裸 verdict 碰撞假绿。只在 implicit 形
        # 扫描（普通规则未知词对 JSON 结构化 stmt:<kind>
        # 已不一致 fail-closed）：已捕获跨度/log 段/集合
        # 花括号内不扫，字段后一裸值词按值消费（tcp
        # flags syn、ether type ip），其余不在已知词表
        # 的裸词一律 stmt:<词> 标记，两侧同词对齐。
        if not implicit:
            return []
        KNOWN = set((
            "meta ct ip ip6 tcp udp udplite sctp dccp th ether "
            "vlan arp icmp icmpv6 igmp ah esp comp mpls "
            "iifname oifname iif oif saddr daddr sport dport "
            "mark state type code length ttl protocol dscp ecn "
            "flags seq ack window checksum urgent pointer id "
            "frag-off ihl version tos nexthdr flowlabel hoplimit "
            "payload-length priority nfproto l4proto pkttype "
            "skuid skgid cpu time day hour minute second month "
            "year original reply direction status helper timeout "
            "expectation count option chunk hbh dst rt frag mh "
            "srh classid nexthop mtu ipsec in out spnum reqid "
            "spi osf ttl skip loose name version socket cgroupv2 "
            "level transparent wildcard fib numgen symhash jhash "
            "inc random mod offset seed exthdr tunnel secmark "
            "limit quota rate over burst packets bytes used until "
            "kbytes mbytes gbytes synproxy mss wscale timestamp "
            "sack-perm log prefix level group snaplen "
            "queue-threshold counter comment notrack flow add "
            "update offload meter fwd dup dev to map vmap set "
            "dnat snat redirect masquerade tproxy queue reject "
            "accept drop return continue jump goto with num "
            "bypass fanout persistent random fully-random "
            "established related new invalid untracked syn ack "
            "fin rst psh urg ece cwr expected seen assured "
            "confirmed dying unicast broadcast multicast "
            "otherhost outgoing loopback fastroute request "
            "reply maxseg size sack window scale nop eol md5 "
            "mptcp tsn exists label cpi key gre vxlan geneve "
            "erspan ip6gre ipip sit vti xfrm policy").split())
        marks = []
        expect_field = expect_value = False
        for tm in re.finditer(r"\S+", text):
            tok = tm.group(0)
            if any(a <= tm.start() < b for a, b in spans):
                expect_field = expect_value = False
                continue
            depth = 0
            for ch in text[:tm.start()]:
                if ch in "{[(":
                    depth += 1
                elif ch in "}])":
                    depth -= 1
            if depth > 0:
                continue
            word = tok.strip(",;()[]{}<>")
            if not word or word.startswith(("@", "\x01")) or \
                    re.match(r"[0-9:./-]", word) or \
                    word in ("==", "!=", ">=", "<=", ">", "<",
                             "&", "|", "^", "<<", ">>", "+",
                             "-", "*", "/", "%", ".", "!",
                             ":", "="):
                expect_field = expect_value = False
                continue
            if expect_field:
                expect_field = False
                expect_value = True
                continue
            if word in KNOWN or re.fullmatch(
                    r"(?:af|cs)[0-9]+|ef|va|not-ect|ect[01]|ce",
                    word):
                expect_value = False
                if word in ("meta", "ct", "ip", "ip6", "tcp",
                        "udp", "udplite", "sctp", "dccp", "th",
                        "ether", "vlan", "arp", "icmp", "icmpv6",
                        "igmp", "ah", "esp", "comp", "mpls"):
                    expect_field = True
                elif word in ("iifname", "oifname", "iif",
                        "oif", "jump", "goto", "name", "dev"):
                    expect_value = True
                continue
            if expect_value:
                expect_value = False
                continue
            mark = "stmt:" + word.replace(" ", "-")
            if mark not in marks:
                marks.append(mark)
        return marks
    # vmap / verdict map 段（到行尾），键表达式进指纹、段从
    # 匹配解析中摘除，避免 tcp dport vmap 把 vmap 当端口值。
    # 引号名引用（第二十二轮 7）：vmap/map @"my map"
    # 占位符形态须认、捕获后 unq 还原，此前正则只认裸
    # 名、整段不摘、指纹只剩 match 标记恒不一致。
    m = re.search(r"\b(vmap|map)\s+(@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|\{.*\})\s*$", line)
    if m:
        is_verdict_map = m.group(1) == "vmap"
        if m.group(1) == "map" and not re.search(r"\bset\b", line[:m.start()]):
            is_verdict_map = m.group(2).startswith("@") or bool(re.search(
                r":\s*(accept|drop|return|continue|jump|goto|reject|queue)\b",
                m.group(2)))
            # NAT/queue 目标的命名 map 不是 verdict map（第十八
            # 轮 6）：dnat to ip saddr map @a / redirect to tcp
            # dport map @p / queue num tcp dport map @q 的 map
            # 段若先被此处摘走，dnat/redirect/queue 动作丢失、
            # 与 JSON 侧 dnat:map(...)/queue:map(...) 恒不一致。
            # 前缀含 NAT/queue 语句且 map 前是其目标键表达式时
            # 不摘，交下方 NAT 段/queue verdict 解析。接口名恰
            # 为 dnat/queue 等同形词后无 to/num 不触发。
            prefix = line[:m.start()]
            kw = list(re.finditer(
                r"(?<![A-Za-z0-9_@./\\-])(dnat|snat|redirect|masquerade|"
                r"tproxy|queue)(?![A-Za-z0-9_./\\-])", prefix)) \
                if m.group(2).startswith("@") else []
            if kw:
                seg = prefix[kw[-1].end():]
                if kw[-1].group(1) == "queue":
                    if re.match(r"\s+(num|flags|to)\b", seg):
                        is_verdict_map = False
                elif re.search(r"\bto\s+(\S+\s+)*$", seg):
                    is_verdict_map = False
        if is_verdict_map:
            key, rest = extract_key(line[:m.start()])
            if key is None:
                key, rest = "-", line[:m.start()]
            data = m.group(2)
            if data.startswith("@"):
                action = "%s(%s)%s" % (m.group(1), key,
                                       norm_ref(unq(data)))
            else:
                action = "%s(%s){%s}" % (m.group(1), key, join_sorted(
                    norm_text_pair_list(data[1:-1], unq)))
            line = rest
    # NAT 段（dnat to ip saddr map {...} / redirect to :8080 等）
    if action is None:
        m = re.search(r"(?<![A-Za-z0-9_@./\\-])(dnat|snat|redirect|masquerade|tproxy)(?=\s|$)(.*)$", line)
        if m and not re.search(r"\b(jump|goto)\s+$", line[:m.start()]):
            kind, rest = m.group(1), m.group(2).strip()
            line = line[:m.start()].rstrip()
            flags = []
            fm = re.search(r"\bflags\s+([a-z]+(?:,[a-z]+)*)\s*$", rest)
            if fm:
                flags = fm.group(1).split(",")
                rest = rest[:fm.start()].strip()
            rest = re.sub(r"^ip6?\s+(?=to\s)", "", rest)
            dest = rest[3:].strip() if rest.startswith("to ") else ""
            addr = port = "-"
            # 目标槽位（第十八轮 6）：redirect/masquerade 的
            # map/字段/引用目标是端口（JSON port 字段），其余
            # NAT 的是地址（JSON addr 字段）；旧实现一律塞
            # addr，redirect to tcp dport map @p 与 JSON 侧
            # redirect:-:map(...) 恒不一致。
            def set_slot(val):
                nonlocal addr, port
                if kind in ("redirect", "masquerade"):
                    port = val
                else:
                    addr = val
            if implicit and dest:
                # NAT 目标尾巴未知词（第二十二轮 8）：
                # dnat to 10.0.0.1 frobnicate 此前 dest 只
                # 取首 token、未知词吞掉假绿。须在 dest
                # 切分前扫全串。
                pre_extras.extend(scan_unknown_words(dest))
            if dest:
                # NAT concat 目标（第十九轮 7）：顶层分量逐个
                # 规范化后分槽（双字段 *:*、单字段 *:8080 /
                # 10.0.0.1:*、map/set 分量内容级），与 JSON
                # concat 形/分槽形同 token。例外是 concat 键
                # map（ip saddr . tcp dport map @m）：各分量
                # 皆键表达式且末分量带 map 时整体是 map 值，
                # 不是 concat 目标，交下方 map 分支取全键。
                dest_parts = split_concat_top(dest)
                def is_key_part(p):
                    return bool(re.fullmatch(
                        r"iifname|oifname|iif|oif|"
                        r"(?:meta|ct|ip6?|tcp|udp|udplite|sctp|dccp|"
                        r"th|ether|vlan|arp|icmpv6|icmp|igmp|ah|esp|"
                        r"comp|mpls)\s+[a-z][a-z0-9_-]*"
                        r"(?:\s+(?:ip|ether))?", p.strip())) or \
                        bool(re.match(r"(?:numgen|symhash|jhash|fib|"
                                      r"osf|socket)\b", p.strip()))
                last_map = re.match(
                    r"^(.+?)\s+map\s+(@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|\{.*\})$",
                    dest_parts[-1]) if len(dest_parts) > 1 else None
                concat_key_map = bool(last_map) and \
                    all(is_key_part(p) for p in dest_parts[:-1]) and \
                    is_key_part(last_map.group(1))
                # NAT map 引号名（第二十二轮 7）：同 vmap
                # 段认 @占位符、捕获还原。
                mm = re.search(r"\bmap\s+(@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|\{.*\})\s*$", dest)
                if len(dest_parts) > 1 and not concat_key_map:
                    comps = [norm_text_concat_part(p, unq, True)
                             for p in dest_parts]
                    if len(comps) == 2:
                        addr, port = comps
                    else:
                        addr, port = ".".join(comps), "-"
                elif mm:
                    key, _ = extract_key(dest[:mm.start()])
                    data = mm.group(1)
                    if data.startswith("@"):
                        set_slot("map(%s)%s" % (key or "-",
                                                norm_ref(unq(data))))
                    else:
                        set_slot("map(%s){%s}" % (key or "-",
                            join_sorted(norm_text_pair_list(
                                data[1:-1], unq, True))))
                elif re.match(r"(?:numgen|symhash|fib)\b", dest):
                    # hash 目标与 JSON 侧 norm_key_expr 同
                    # token（第十九轮 7 分量口径延伸到单目标），
                    # 不降 * 丢 mod/offset 内容。
                    hm = re.match(
                        r"(numgen\s+(?:inc|random)\s+mod\s+\d+"
                        r"(?:\s+offset\s+\d+)?"
                        r"|symhash\s+mod\s+\d+(?:\s+offset\s+\d+)?"
                        r"|fib\s+(?:saddr|daddr|mark|iif|oif)"
                        r"(?:\s+\.\s+(?:saddr|daddr|mark|iif|oif))*"
                        r"\s+(?:oifname|oif|type))", dest)
                    set_slot(norm_text_key(hm.group(1)) if hm else "*")
                else:
                    dend, dkind, _ = parse_expr(dest, 0)
                    if dkind in ("field", "complex"):
                        # 字段表达式目标（dnat to ip saddr /
                        # redirect to tcp dport）与 JSON 侧同
                        # 降 *（第十八轮 6），不把 ip/tcp 当
                        # 地址/端口凑不一致。
                        set_slot("*")
                    elif dkind == "set":
                        set_slot(join_sorted(
                            norm_text_elem(x, unq, True)
                            for x in split_top(
                                dest[1:dend - 1])))
                    else:
                        dest = dest.split()[0]
                        if dest.startswith("@"):
                            set_slot(norm_ref(unq(dest)))
                        elif dest.startswith(":"):
                            # 前导冒号先判（第十二轮 7）：redirect
                            # to :8080 只有端口，旧分支顺序使此
                            # 判断不可达。
                            port = dest[1:]
                        elif dest.startswith("["):
                            mm = re.match(r"\[([^\]]+)\](?::(\S+))?$",
                                          dest)
                            if mm:
                                addr, port = mm.group(1), \
                                    mm.group(2) or "-"
                            else:
                                addr = dest
                        elif dest.count(":") == 1:
                            addr, port = dest.split(":", 1)
                        else:
                            set_slot(dest)
            if addr != "-" and not addr.startswith(("map(", "@")):
                addr = norm_scalar_addr(unq(addr))
            action = "%s:%s:%s" % (kind, addr, port)
            if flags:
                action += ":flags=" + join_sorted(flags)
    # concat 匹配（第十三轮 6）：ip saddr . tcp dport { ... } /
    # 单值 concat / @命名集整体进 extra 并从行中摘除，避免单
    # 字段正则把集合内容误取为 dport/saddr 值。JSON 侧 match
    # left concat 同形。值分量经 norm_text_elem 规范化（地址+
    # 端口冒号形与 JSON concat 同口径），元素注解同剥。
    def op_pre(op):
        # 比较运算符前缀（第十三轮 6）：== 不写、!= 写 !、
        # > >= < <= 原样，与 JSON match op 同口径。
        return "!" if op == "!=" else ("" if op in (None, "==") else op)
    concat_pat = re.compile(
        r"(?<![A-Za-z0-9_./\\-])(" + KEY_PAT +
        r"(?:\s+\.\s+" + KEY_PAT + r")+)\s*(==|!=|>=|<=|>|<)?\s*"
        r"(\{[^{}]*\}|@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|"
        r"(?:\x01\d+\x02|[^\s]+)(?:\s+\.\s+(?:\x01\d+\x02|[^\s]+))+)")
    while True:
        m = concat_pat.search(line)
        if not m:
            break
        key = norm_text_key(m.group(1))
        val = m.group(3).strip()
        if val.startswith("{"):
            val = join_sorted(norm_text_pair_list(val[1:-1], unq, True))
        elif val.startswith("@"):
            val = norm_ref(unq(val))
        else:
            val = norm_text_elem(val, unq, True)
        add(f, "extra", "concat(%s)%s%s" % (
            key, m.group(2) if m.group(2) not in (None, "==") else "=", val))
        line = line[:m.start()] + " " + line[m.end():]
    # 匹配区截断于首个顶层 verdict/jump/goto/synproxy（第
    # 二十轮中6/中8）：reject with icmp/icmpv6 type … 尾巴
    # 是 reject 参数不是匹配字段（此前 icmp type 正则误捕
    # 恒红，JSON 侧只进 action），queue num 字段表达式不
    # 是匹配，verdict 后 log/counter 尾巴不参与；集合花括
    # 号内 verdict 词、接口名恰为 verdict 词不截断。匹配
    # 字段+reject 双形态只捕获 verdict 前真匹配，与 JSON
    # match+reject action 对齐。
    match_line = line; verdict_word = None
    for vm in re.finditer(
            r"(?<![A-Za-z0-9_@./\\-])(accept|drop|return|continue|"
            r"reject|queue|jump|goto|synproxy)(?![A-Za-z0-9_./\\-])",
            line):
        vdepth = 0
        for ch in line[:vm.start()]:
            if ch in "{[(":
                vdepth += 1
            elif ch in "}])":
                vdepth -= 1
        if vdepth > 0:
            continue
        if prev_word(vm.start()) in ("iifname","oifname","iif",
                "oif","name","dev","to"):
            continue
        match_line = line[:vm.start()]
        verdict_word = vm.group(1)
        break
    captured_spans = []
    # ipsec/ct 方向/rt 表达式（第二十一轮中4）：整段抹
    # 除后记标记，内层 ip saddr/tcp dport 不得被普通匹
    # 配字段捕获冒充（ipsec 隧道 saddr、ct original
    # saddr 此前恒红且语义错位）；ipsec JSON 键名未验
    # 两侧同降 match:*，ct 方向/rt 与 JSON 同 token。
    def _blank_expr(pat, make_mark):
        nonlocal match_line
        out = []
        last = 0
        for m in re.finditer(pat, match_line):
            if prev_word(m.start()) in ("jump", "goto", "iifname",
                    "oifname", "iif", "oif", "name", "dev", "to",
                    "ip", "ip6"):
                continue
            out.append(match_line[last:m.start()])
            out.append(" " * (m.end() - m.start()))
            last = m.end()
            add(f, "extra", make_mark(m))
        if last:
            out.append(match_line[last:])
            match_line = "".join(out)
    _blank_expr(
        r"(?<![A-Za-z0-9_@./\\-])ipsec\s+(?:in|out)"
        r"(?:\s+spnum\s+\d+)?"
        r"(?:\s+(?:reqid|spi)|\s+ip6?\s+(?:saddr|daddr))"
        r"(?![A-Za-z0-9_./\\-])",
        lambda m: "match:*")
    _blank_expr(
        r"(?<![A-Za-z0-9_@./\\-])ct\s+(original|reply)\s+"
        r"(?:ip6?\s+(saddr|daddr)|"
        r"(?:tcp|udp|sctp|dccp)\s+(sport|dport)|"
        r"([a-z][a-z0-9_-]*))(?![A-Za-z0-9_./\\-])",
        lambda m: "match:ct.%s.%s" % (
            m.group(1), m.group(2) or m.group(3) or m.group(4)))
    _blank_expr(
        r"(?<![A-Za-z0-9_@./\\-])ct\s+ip6?\s+(saddr|daddr)"
        r"(?![A-Za-z0-9_./\\-])",
        lambda m: "match:ct." + m.group(1))
    _blank_expr(
        r"(?<![A-Za-z0-9_@./\\-])rt\s+(?:ip6?\s+)?"
        r"(classid|nexthop|mtu|ipsec)(?![A-Za-z0-9_./\\-])",
        lambda m: "match:rt." + m.group(1))
    # 匹配字段：iifname/oifname 分别捕获全部出现（双接口规则
    # 旧实现只取首个，JSON 侧两字段都有，恒不一致）。
    for name, field in (("iifname","iif"), ("oifname","oif")):
        for m in re.finditer(r"\b" + name + r"\s+(==|!=|>=|<=|>|<)?\s*(?!(?:vmap|map)\b)(\{[^}]*\}|\x01\d+\x02|@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|[A-Za-z0-9_*][A-Za-z0-9_.*-]*)", match_line):
            if re.search(r"\bfib\s+(?:saddr|daddr|mark|iif|oif)"
                         r"(?:\s+\.\s+(?:saddr|daddr|mark|iif|oif))*\s+$",
                         match_line[:m.start()]):
                # fib 结果 iifname/oifname 不是 meta 接口匹配
                # （第二十轮中6）：JSON 侧 match left 为 fib，
                # 只记 match:fib 标记，不捕获 iif/oif。
                continue
            span_start = m.start()
            meta_m = re.search(r"\bmeta\s+$", match_line[:span_start])
            if meta_m:
                span_start = meta_m.start()
            captured_spans.append((span_start, m.end()))
            val = m.group(2).strip()
            if val.startswith("{"):
                val = join_sorted(unq(strip_elem_notes(x.strip()))
                                  for x in split_top(val[1:-1]))
            else:
                val = unq(val)
            add(f, field, op_pre(m.group(1)) + val)
    for m in re.finditer(r"\bct\s+state\s+(==|!=|>=|<=|>|<)?\s*(?!(?:vmap|map)\b)(\{[^}]*\}|@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|[a-z,]+)", match_line):
        captured_spans.append(m.span())
        val = m.group(2).strip("{}")
        add(f, "ct", op_pre(m.group(1)) +
            join_sorted(unq(strip_elem_notes(x.strip()))
                        for x in val.split(",") if x.strip()))
    for m in re.finditer(r"\bmeta\s+l4proto\s+(==|!=|>=|<=|>|<)?\s*(?!(?:vmap|map)\b)(\{[^}]*\}|@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|[A-Za-z0-9_-]+)", match_line):
        captured_spans.append(m.span())
        val = m.group(2).strip()
        if val.startswith("{"):
            val = join_sorted(norm_l4(unq(strip_elem_notes(x.strip())))
                              for x in split_top(val[1:-1]))
        elif val.startswith("@"):
            val = norm_ref(unq(val))
        else:
            val = norm_l4(val)
        v = op_pre(m.group(1)) + val
        if v not in l4_exp:
            l4_exp.append(v)
    for m in re.finditer(r"\b(tcp|udp|sctp|dccp|th)\s+(sport|dport)\s+(==|!=|>=|<=|>|<)?\s*(?!(?:vmap|map)\b)(\{[^}]*\}|@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|[0-9]+(?:-[0-9]+)?)", match_line):
        captured_spans.append(m.span())
        if m.group(1) != "th" and m.group(1) not in l4_inf:
            l4_inf.append(m.group(1))
        val = m.group(4).strip()
        if val.startswith("{"):
            val = join_sorted(unq(strip_elem_notes(x.strip()))
                              for x in split_top(val[1:-1]))
        elif val.startswith("@"):
            val = norm_ref(unq(val))
        add(f, m.group(2), op_pre(m.group(3)) + val)
    for m in re.finditer(r"\b(?:ip6?|ether)\s+(saddr|daddr)\s+(==|!=|>=|<=|>|<)?\s*(?!(?:vmap|map)\b)(\{[^}]*\}|@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|[0-9a-fA-F][0-9a-fA-F:.]*(?:/[0-9]+)?(?:-[0-9a-fA-F:.]+)?)", match_line):
        captured_spans.append(m.span())
        val = m.group(3).strip()
        if val.startswith("{"):
            val = join_sorted(norm_scalar_addr(unq(strip_elem_notes(x.strip())))
                              for x in split_top(val[1:-1]))
        elif val.startswith("@"):
            val = norm_ref(unq(val))
        else:
            val = norm_scalar_addr(val)
        add(f, m.group(1), op_pre(m.group(2)) + val)
    for m in re.finditer(r"\b(icmpv6|icmp)\s+type\s+(==|!=|>=|<=|>|<)?\s*(?!(?:vmap|map)\b)(\{[^}]*\}|@(?:\x01\d+\x02|[A-Za-z0-9_./\\-]+)|[a-z0-9-]+)", match_line):
        captured_spans.append(m.span())
        proto, val = m.group(1), m.group(3).strip()
        if val.startswith("{"):
            val = join_sorted(norm_icmp(
                unq(strip_elem_notes(x.strip())), proto)
                for x in split_top(val[1:-1]))
        elif val.startswith("@"):
            val = norm_ref(unq(val))
        else:
            val = norm_icmp(val, proto)
        add(f, "icmp6", op_pre(m.group(2)) + proto + ":" + val)
    # 未捕获 match/limit/quota 存在性标记（第二十轮中6）：
    # 匹配区内未被上列捕获跨度覆盖的字段出现、裸 iif/oif、
    # limit/quota 语句、fib/numgen/symhash/osf/socket 键、
    # 原始 payload 键进 extra，与 JSON 侧 match_left_keys/
    # limit/quota kind 同标记。已捕获字段不重复标记；集合
    # 花括号内元素、log 语句参数（log flags tcp options
    # 等）、mangle 的 set 尾巴（ct timeout set 已单独捕获）、
    # 接口/链/引用名同形词不标记，合法规则不恒红。
    def _depth_at(pos):
        d = 0
        for ch in match_line[:pos]:
            if ch in "{[(":
                d += 1
            elif ch in "}])":
                d -= 1
        return d
    log_spans = []
    for m in re.finditer(
            r"(?<![A-Za-z0-9_@./\\-])log(?![A-Za-z0-9_./\\-])"
            r"(?:\s+(?:prefix\s+\x01\d+\x02|level\s+\S+|"
            r"flags\s+\S+|group\s+\S+|snaplen\s+\S+|"
            r"queue-threshold\s+\S+))*", match_line):
        if prev_word(m.start()) not in ("jump","goto","iifname",
                "oifname","iif","oif","name","dev","to"):
            log_spans.append(m.span())
    def _marker_skip(pos):
        if _depth_at(pos) > 0:
            return True
        if any(s <= pos < e for s, e in captured_spans):
            return True
        if any(s <= pos < e for s, e in log_spans):
            return True
        return prev_word(pos) in ("jump","goto","iifname",
            "oifname","iif","oif","name","dev","to")
    for m in re.finditer(
            r"(?<![A-Za-z0-9_@./\\-])(meta|ct|ip6?|tcp|udp|udplite|"
            r"sctp|dccp|th|ether|vlan|arp|icmpv6|icmp|igmp|ah|"
            r"esp|comp|mpls)\s+([a-z][a-z0-9_-]*)", match_line):
        if _marker_skip(m.start()):
            continue
        proto, field = m.group(1), m.group(2)
        if field in STOP_WORDS or field in ("set","map","vmap",
                "to","dev","name"):
            continue
        if re.match(r"\s+set(?![A-Za-z0-9_./\\-])",
                    match_line[m.end():]):
            continue
        if proto == "tcp" and field == "option":
            add(f, "extra", "match:tcp.option")
        elif proto == "dccp" and field == "option":
            add(f, "extra", "match:dccp.option")
        elif field == "option" or (proto == "ip6" and field in
                ("hbh","dst","rt","frag","mh","srh")):
            add(f, "extra", "match:exthdr")
        else:
            add(f, "extra", "match:%s.%s" % (proto, field))
    for m in re.finditer(
            r"(?<![A-Za-z0-9_@./\\-])(iifname|oifname|iif|oif)"
            r"(?![A-Za-z0-9_./\\-])", match_line):
        if _marker_skip(m.start()):
            continue
        if re.search(r"\bfib\s+(?:saddr|daddr|mark|iif|oif)"
                     r"(?:\s+\.\s+(?:saddr|daddr|mark|iif|oif))*\s+$",
                     match_line[:m.start()]):
            continue
        add(f, "extra", "match:meta." + m.group(1))
    for kw in ("limit","quota"):
        for m in re.finditer(
                r"(?<![A-Za-z0-9_@./\\-])" + kw +
                r"(?![A-Za-z0-9_./\\-])", match_line):
            if not _marker_skip(m.start()):
                add(f, "extra", kw)
    for kw in ("fib","numgen","symhash","osf","socket"):
        for m in re.finditer(
                r"(?<![A-Za-z0-9_@./\\-])" + kw +
                r"(?![A-Za-z0-9_./\\-])", match_line):
            if not _marker_skip(m.start()):
                add(f, "extra", "match:" + kw)
    for m in re.finditer(r"@(?:ll|nh|th),\d+,\d+", match_line):
        if not _marker_skip(m.start()):
            add(f, "extra", "match:" + m.group(0))
    if implicit:
        for mark in scan_unknown_words(
                match_line, captured_spans + log_spans):
            add(f, "extra", mark)
        # verdict 尾巴未知词：accept/drop/return/continue
        # 后只应有 log/counter/comment，余下裸词标记；
        # reject/queue/jump 参数词表内不标记。
        if verdict_word in ("accept", "drop", "return",
                "continue"):
            tail = line[len(match_line):]
            tail = re.split(
                r"(?<![A-Za-z0-9_@./\\-])(?:log|counter|comment)"
                r"(?![A-Za-z0-9_./\\-])", tail)[0]
            for mark in scan_unknown_words(tail):
                add(f, "extra", mark)
    if verdict_word == "synproxy":
        add(f, "extra", "synproxy")
    if action is None:
        jumps = re.findall(r"\b(jump|goto)\s+(\x01\d+\x02|[A-Za-z0-9_./\\-]+)", line)
        if jumps:
            action = "%s:%s" % (jumps[0][0], unq(jumps[0][1]))
        else:
            # verdict 不锚定行尾：reject with ... / queue num ...
            # 后还有参数，旧正则恒漏检。引号内容已占位不误命中。
            m = re.search(r"(?<![A-Za-z0-9_@./\\-])(reject|queue|accept|drop|return|continue)\b(?![A-Za-z0-9_./\\-])(.*)$", line)
            if m:
                # verdict 后 log/counter/comment 语句不参与
                # 指纹，尾巴在此切分；但 @counter/@log/
                # @comment 是名为 counter/log/comment 的
                # set/map 引用（queue num tcp dport map
                # @counter，第十九轮 8），连字符/点分量形
                # （@my-counter、@a.comment，第二十轮中7）
                # 前置 [A-Za-z0-9_@./\\-] 同样不得切分，否则
                # 目标指纹截断恒红。裸语句词照常切。
                tail = re.split(
                    r"(?<![A-Za-z0-9_@./\\-])(?:log|counter|comment)"
                    r"(?![A-Za-z0-9_./\\-])",
                    m.group(2).strip())[0].strip()
                action = norm_text_verdict(
                    m.group(1) + (" " + tail if tail else ""), unq)
    for act in actions:
        add(f, "action", act)
    for mark in pre_extras:
        add(f, "extra", mark)
    if action:
        add(f, "action", action)
    f["l4"] = list(l4_exp or l4_inf)
    # implicit chain 内层（第二十轮中9）：内层每条规则递归
    # token 化后字段并入本条指纹，另记 implicit:jump/goto
    # 存在性；内层 verdict/dnat/匹配不再只记外层，条件
    # 内层与裸 verdict 不碰撞。JSON 字符串 expr 走同一
    # 文本 token 化，两侧同口径。
    for ikind, inner in implicit_segs:
        add(f, "extra", "implicit:" + ikind)
        for seg in split_implicit_inner(inner):
            merge_token_fields(f, f["l4"], text_rule_token(seg, True))
    return token(f)
def json_object_entries(elem):
    if elem is None:
        return []
    if isinstance(elem, dict):
        if "set" in elem:
            elem = elem["set"]
        elif "elem" in elem:
            elem = elem["elem"]
        else:
            return [norm_expr(elem, True)]
    entries = []
    if isinstance(elem, list):
        for it in elem:
            # map 元素可为 {elem:{val:[key,value],timeout,...}}
            # 或 [key, [counter, verdict]]（第十三轮 6）：注解
            # 与 counter 不参与指纹，键值对同文本侧冒号形。
            if (isinstance(it, dict) and isinstance(it.get("elem"), dict)
                    and isinstance(it["elem"].get("val"), list)
                    and len(it["elem"]["val"]) == 2):
                it = it["elem"]["val"]
            if isinstance(it, list) and len(it) == 2:
                entries.append("%s:%s" % (norm_expr(it[0], True),
                                          norm_expr(it[1], True)))
            else:
                entries.append(norm_expr(it, True))
    return entries
def text_object_entries(lines):
    text = " ".join(lines)
    quoted = []
    def qsub(m):
        quoted.append(re.sub(r"\\(.)", r"\1", m.group(1)))
        return "\x01%d\x02" % (len(quoted) - 1)
    text = re.sub(r"\"((?:\\.|[^\"\\])*)\"", qsub, text)
    def unq(s):
        return re.sub(r"\x01(\d+)\x02",
                      lambda m: quoted[int(m.group(1))], s)
    m = re.search(r"\belements\s*=\s*\{", text)
    if not m:
        return []
    depth = 0; start = m.end() - 1; end = None
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                end = i; break
    if end is None:
        fail("nft 文本 set/map elements 未闭合")
    inner = text[start + 1:end].strip()
    return norm_text_pair_list(inner, unq, True) if inner else []
def norm_flags(v):
    if isinstance(v, list) and v:
        return join_sorted(str(x) for x in v)
    if isinstance(v, str) and v.strip():
        return join_sorted(re.split(r"[,\s]+", v.strip().strip(";")))
    return "-"
def emit(tables, chains, rules, objects):
    for (fam, name), flags in tables.items():
        print("table\t%s\t%s\t%s" % (fam, name, flags))
    for key in chains:
        hook, policy, prio, flags = chains[key]
        print("chain\t%s\t%s\t%s\t%s\t%s\t%s\t%s" %
              (key[0], key[1], key[2], hook, policy, prio, flags))
        toks = rules.get(key, [])
        dnat = sum(1 for t in toks
                   if t.split("|")[0].startswith(("dnat:", "redirect:")))
        print("rules\t%s\t%s\t%s\t%d\t%d" % (key[0], key[1], key[2],
                                             len(toks), dnat))
        for i, t in enumerate(toks):
            print("rule\t%s\t%s\t%s\t%06d\t%s" % (key[0], key[1], key[2], i, t))
    for (kind, fam, table, name), entries in objects.items():
        print("%s\t%s\t%s\t%s\t%s" % (kind, fam, table, name,
                                      join_sorted(entries)))
def req_str(obj, key):
    v = obj.get(key)
    if not isinstance(v, str) or not v or any(c in v for c in "\t\n\r"):
        raise ValueError("字段 %s 异常" % key)
    return v.strip("\"")
if mode == "json":
    try:
        data = json.load(sys.stdin)
    except Exception as e:
        fail("nft JSON 解析失败：%s" % e)
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        fail("nft JSON 结构异常（缺 nftables 数组）")
    tables, chains, rules, objects = {}, {}, {}, {}
    try:
        for item in data["nftables"]:
            if not isinstance(item, dict) or len(item) != 1:
                raise ValueError("nftables 条目结构异常")
            kind, obj = next(iter(item.items()))
            if kind == "metainfo":
                continue
            if not isinstance(obj, dict):
                raise ValueError("%s 对象异常" % kind)
            if kind == "table":
                key = (req_str(obj, "family"), req_str(obj, "name"))
                if key in tables:
                    raise ValueError("nft JSON 重复声明表 %s %s" % key)
                tables[key] = norm_flags(obj.get("flags"))
            elif kind == "chain":
                key = (req_str(obj, "family"), req_str(obj, "table"),
                       req_str(obj, "name"))
                if key in chains:
                    raise ValueError("nft JSON 重复声明链 %s" % (key,))
                hook = obj.get("hook", "-")
                policy = obj.get("policy", "-")
                prio = obj.get("prio", "-")
                if not isinstance(hook, str) or not isinstance(policy, str):
                    raise ValueError("chain hook/policy 类型异常")
                if prio != "-" and (not isinstance(prio, int)
                                    or isinstance(prio, bool)):
                    raise ValueError("chain prio 类型异常")
                chains[key] = (hook, policy, prio, norm_flags(obj.get("flags")))
            elif kind == "rule":
                key = (req_str(obj, "family"), req_str(obj, "table"),
                       req_str(obj, "chain"))
                rules.setdefault(key, []).append(json_rule_token(obj.get("expr")))
            elif kind in ("map", "set"):
                key = (kind, req_str(obj, "family"), req_str(obj, "table"),
                       req_str(obj, "name"))
                if key in objects:
                    raise ValueError("nft JSON 重复声明 %s %s" % (kind, key[3]))
                objects[key] = json_object_entries(obj.get("elem"))
            # flowtable/counter 等不参与对照
        for key in chains:
            if (key[0], key[1]) not in tables:
                raise ValueError("nft JSON 链所在表未声明 %s" % (key,))
        for key in rules:
            if key not in chains:
                raise ValueError("nft JSON 规则所在链未声明 %s" % (key,))
    except SystemExit:
        raise
    except Exception as e:
        fail("nft JSON 结构校验失败：%s" % e)
    emit(tables, chains, rules, objects)
else:
    tables, chains, rules, objects, obj_lines = {}, {}, {}, {}, {}
    depth = 0
    cur = None        # (family, table)
    cur_chain = None
    cur_obj = None    # (kind, name)
    qstate = False
    pending_lines = None  # 多行规则累积（implicit chain 等）
    pending_key = None
    pending_implicit = False
    PRIO_BASE = {"raw":-300,"mangle":-150,"dstnat":-100,"filter":0,
                 "security":50,"srcnat":100}
    for raw in sys.stdin:
        line = raw.rstrip("\n")
        # 未闭合引号/comment 续行 fail-closed（第八轮口径）
        i = 0
        while i < len(line):
            ch = line[i]
            if qstate:
                if ch == "\\":
                    i += 1
                elif ch == "\"":
                    qstate = False
            elif ch == "\"":
                qstate = True
            i += 1
        if qstate:
            fail("nft 文本含未闭合引号或 comment 续行")
        stripped = strip_comment(line).strip()
        if not stripped:
            continue
        if pending_lines is not None:
            # 多行规则续行（第二十轮中9）：implicit chain
            # 渲染为 jump { / 内层规则逐行 / }，累积到深度
            # 回到链层再整条 token 化，内层不再被深度过滤
            # 丢弃只记外层；内层逐行以分号重构为多条规则。
            pending_lines.append(stripped)
            count_line = re.sub(r"\"(\\.|[^\"\\])*\"", "\"\"", stripped)
            depth += count_line.count("{") - count_line.count("}")
            if depth < 2:
                fail("nft 文本多行规则花括号深度异常")
            if depth == 2:
                if pending_implicit and len(pending_lines) >= 2:
                    logical = pending_lines[0] + " " + "; ".join(
                        pending_lines[1:-1]) + " " + pending_lines[-1]
                else:
                    logical = " ".join(pending_lines)
                rules[pending_key].append(text_rule_token(logical))
                pending_lines = None
                pending_key = None
                pending_implicit = False
            continue
        if depth == 0:
            # 引号表名可含空格（第十四轮低危），与 JSON name 对齐。
            m = re.match(r"table\s+(\S+)\s+(\"[^\"]+\"|\S+)\s*\{$", stripped)
            if not m:
                fail("nft 文本顶层行无法解析：%s" % stripped[:80])
            cur = (m.group(1), m.group(2).strip("\""))
            if cur in tables:
                fail("nft 文本重复声明表 %s %s（疑似伪造段拼接）" % cur)
            tables[cur] = "-"
            depth = 1
            continue
        if depth == 1 and stripped != "}":
            if stripped == ";":
                # 表级 comment "mine"; 属性行（第二十一轮
                # 中6）：strip_comment 后只剩分号，与 JSON
                # table comment 字段同忽略；此前无匹配分
                # 支 fail，foreign 表带 comment 时 audit
                # 恒 BAD、重应用只删 tsm 表修不好楔死。
                continue
            m = re.match(r"chain\s+(\"[^\"]+\"|\S+)\s*\{$", stripped)
            if m:
                cur_chain = m.group(1).strip("\"")
                key = (cur[0], cur[1], cur_chain)
                if key in chains:
                    fail("nft 文本重复声明链 %s（疑似伪造段拼接）" % (key,))
                chains[key] = ("-", "-", "-", "-")
                rules[key] = []
                depth = 2
                continue
            m = re.match(r"(map|set)\s+(\"[^\"]+\"|\S+)\s*\{$", stripped)
            if m:
                cur_obj = (m.group(1), m.group(2).strip("\""))
                key = (cur_obj[0], cur[0], cur[1], cur_obj[1])
                if key in objects:
                    fail("nft 文本重复声明 %s %s（疑似伪造段拼接）" % (key[0], key[3]))
                objects[key] = []
                obj_lines[key] = []
                depth = 2
                continue
            # 表内 flags dormant;（第十二轮 7）：合法表属性行，
            # 与 JSON table flags 同规范化进摘要，不再误判无法解析。
            m = re.match(r"flags\s+([a-z0-9_, ]+?);?$", stripped)
            if m:
                tables[cur] = norm_flags(m.group(1))
                continue
            # meter 对象行入白名单（第二十一轮中6）：现
            # 代 nft 渲染形态真机未验、按推测的 meter
            # name { type/flags/size } 形态处理，JSON 侧
            # meter 对象同不参与对照。
            m = re.match(r"(flowtable|counter|quota|limit|meter|ct\s+helper|ct\s+timeout|ct\s+expectation|synproxy|tunnel|secmark)\b.*\{$", stripped)
            if m:
                cur_obj = ("other", "")
                depth = 2
                continue
            fail("nft 文本表内行无法解析：%s" % stripped[:80])
        # 花括号深度（剥引号内容后计数）
        count_line = re.sub(r"\"(\\.|[^\"\\])*\"", "\"\"", stripped)
        opens, closes = count_line.count("{"), count_line.count("}")
        if depth == 2 and cur_chain and stripped != "}":
            key = (cur[0], cur[1], cur_chain)
            if stripped == ";":
                # 链级 comment "mine"; 属性行（第二十一
                # 轮中6）：与 JSON chain comment 字段同忽
                # 略，不当规则 token 进指纹。tsm 链
                # comment 仍由规则集审计判 BAD + 漂移重
                # 建（audit/firewall 独立判定），不削弱。
                pass
            elif stripped.startswith("type "):
                hook = policy = prio = "-"
                m = re.search(r"hook\s+([a-z]+)", stripped)
                if m:
                    hook = m.group(1)
                m = re.search(r"policy\s+(accept|drop)", stripped)
                if m:
                    policy = m.group(1)
                m = re.search(r"priority\s+([^;]+);", stripped)
                if m:
                    raw_p = m.group(1).strip()
                    if re.fullmatch(r"-?[0-9]+", raw_p):
                        prio = int(raw_p)
                    else:
                        mm = re.fullmatch(r"(raw|mangle|dstnat|filter|security|srcnat)(?:\s*([+-])\s*([0-9]+))?", raw_p)
                        if not mm:
                            fail("nft 文本 priority 无法解析：%s" % raw_p)
                        prio = PRIO_BASE[mm.group(1)]
                        if mm.group(2) == "+":
                            prio += int(mm.group(3))
                        elif mm.group(2) == "-":
                            prio -= int(mm.group(3))
                chains[key] = (hook, policy, prio, chains[key][3])
            elif re.match(r"flags\s+[a-z0-9_, ]+;?$", stripped):
                # 链内 flags offload; 与 JSON chain flags 对齐
                old = chains[key]
                chains[key] = (old[0], old[1], old[2],
                               norm_flags(stripped.split(None, 1)[1]))
            elif opens > closes:
                pending_lines = [stripped]
                pending_key = key
                pending_implicit = bool(re.search(
                    r"(?<![A-Za-z0-9_@./\\-])(jump|goto)\s*\{$",
                    stripped))
            else:
                rules[key].append(text_rule_token(stripped))
        elif depth >= 2 and cur_obj and cur_obj[0] in ("map", "set"):
            key = (cur_obj[0], cur[0], cur[1], cur_obj[1])
            obj_lines[key].append(stripped)
        depth += opens - closes
        if depth < 0:
            fail("nft 文本花括号深度异常")
        if depth <= 1:
            cur_chain = None
            cur_obj = None
        if depth == 0:
            cur = None
    if depth != 0:
        fail("nft 文本结构未闭合（深度 %d）" % depth)
    for key, lines in obj_lines.items():
        objects[key] = text_object_entries(lines)
    emit(tables, chains, rules, objects)
' "$1"
}

# 文本摘要：stdin 读 nft list ruleset（第十一轮 H1 内容级指纹）。
_tsm_nft_text_summary() { _tsm_nft_summary_py text; }

# JSON 摘要：stdin 读 nft -j list ruleset，与文本摘要同形 TSV。
_tsm_nft_json_summary() { _tsm_nft_summary_py json; }

# _tsm_nft_json_crosscheck 文本 JSON：0=一致；1=不一致/无法判定，
# 原因打 stdout（调用方格式化）。
_tsm_nft_json_crosscheck() {
  local text_summary json_summary
  if ! text_summary=$(printf '%s\n' "$1" | _tsm_nft_text_summary); then
    printf 'nft 文本摘要无法判定：%s' "$text_summary"
    return 1
  fi
  if ! json_summary=$(printf '%s' "$2" | _tsm_nft_json_summary); then
    printf 'nft JSON 摘要无法判定：%s' "$json_summary"
    return 1
  fi
  # RHS 必须引用（第十七轮中4）：未引用的 $(...) 在 [[ != ]]
  # 右侧是 glob 模式，JSON 摘要里的 *（iifname "*"/mangle:*）
  # 会匹配任意文本摘要，真实公网规则可被伪造文本段配平假绿。
  if [[ $(printf '%s\n' "$text_summary" | LC_ALL=C sort) != \
        "$(printf '%s\n' "$json_summary" | LC_ALL=C sort)" ]]; then
    printf 'nft 文本与 JSON 内容摘要不一致（表/链/hook/policy/priority/逐链有序规则指纹，疑似平衡引号换行 comment 伪造或藏匿）'
    return 1
  fi
  return 0
}

# 采集 nft 文本+JSON 并交叉校验（第十轮 2）：结果文本写入全局
# _TSM_NFT_RULESET，失败原因写入 _TSM_NFT_CROSSCHECK_REASON。
# 返回 0=一致，1=采集失败，2=不一致/无法判定。不一致重试一轮
# （采集间规则漂移 TOCTOU），持续不一致才 fail-closed。
_TSM_NFT_RULESET=""
_TSM_NFT_CROSSCHECK_REASON=""
_tsm_nft_collect_crosschecked() {
  local text json reason tries=0
  _TSM_NFT_RULESET="" _TSM_NFT_CROSSCHECK_REASON=""
  while ((tries < 2)); do
    tries=$((tries + 1))
    if ! text=$(tsm_timeout 15 nft list ruleset 2>/dev/null); then
      _TSM_NFT_CROSSCHECK_REASON="nft list ruleset 执行失败（可能需要 root）"
      return 1
    fi
    if ! json=$(tsm_timeout 15 nft -j list ruleset 2>/dev/null); then
      _TSM_NFT_CROSSCHECK_REASON="nft -j list ruleset 执行失败（旧 nft 可能不支持 JSON 输出），无法交叉校验锁定完整性"
      return 2
    fi
    if reason=$(_tsm_nft_json_crosscheck "$text" "$json"); then
      _TSM_NFT_RULESET=$text
      return 0
    fi
    _TSM_NFT_CROSSCHECK_REASON=$reason
    _TSM_NFT_RULESET=$text
  done
  return 2
}

# 剥一行中双引号内容（保留引号本身），供 nft 花括号深度计数：
# comment 已由 tsm_strip_nft_comment 剥除，但 log prefix 等其他
# 引号串里的花括号同样会破坏深度（第八轮低危）。
_tsm_strip_quoted() {
  local s=$1 out="" i ch inq=0
  [[ $s == *'"'* ]] || { printf '%s' "$s"; return; }
  for ((i = 0; i < ${#s}; i++)); do
    ch=${s:i:1}
    if ((inq)); then
      if [[ $ch == "\\" ]]; then
        i=$((i + 1))
      elif [[ $ch == '"' ]]; then
        out+='"'; inq=0
      fi
    else
      out+=$ch
      [[ $ch == '"' ]] && inq=1
    fi
  done
  printf '%s' "$out"
}

# 剥 iptables 行中全部引号参数内容（第十三轮 5）：--string /
# --log-prefix 等引号串里的 " -i tailscale0 "、" -j OUTPUT "
# 不是语义 token，不得伪造 DNAT scope 或劫持跳转边收集
# （边只取首个 -j，string 里的假 -j 会吞掉真实目标边）。
# comment 已先行剥除；语义参数（-i/-j/--dport/--to-*）在
# -S 渲染中均不带引号，剥内容保留引号占位不影响判定。
_tsm_ipt_strip_quoted_params() {
  local s out="" i ch inq=0
  s=$(_tsm_strip_quoted "$1")
  [[ $s == *"'"* ]] || { printf '%s' "$s"; return; }
  for ((i = 0; i < ${#s}; i++)); do
    ch=${s:i:1}
    if ((inq)); then
      [[ $ch == "'" ]] && { out+="'"; inq=0; }
    else
      out+=$ch
      [[ $ch == "'" ]] && inq=1
    fi
  done
  printf '%s' "$out"
}

# nft DNAT scope 判定行（第十三轮 5）：先把语义 iifname/
# oifname "name" 去引号（仅合法接口名字符集，含空格等异常
# 值不去引号、随后被剥空 fail-safe），再剥全部引号内容，
# 使 log prefix "iifname tailscale0 " 等引号串不得伪造
# tailnet scope，proto/dport/dest 也不从 prefix 里误取。
_tsm_nft_dnat_scope_line() {
  local s=$1
  while [[ $s =~ ^(.*[^A-Za-z0-9_-])?(iifname|oifname)([[:space:]]+(!=|==)[[:space:]]*|[[:space:]]+)\"([A-Za-z0-9_.*-]+)\"(.*)$ ]]; do
    s="${BASH_REMATCH[1]}${BASH_REMATCH[2]}${BASH_REMATCH[3]}${BASH_REMATCH[5]}${BASH_REMATCH[6]}"
  done
  # fwd/dup 目标 dev 引号去引号（第十六轮）：fwd to "eth1" /
  # dup to addr dev "eth1" 的 dest 不得被剥空；同 iifname
  # 口径只认合法接口名字符集，异常值剥空 fail-safe。
  while [[ $s =~ ^(.*[^A-Za-z0-9_-])?(fwd|dup)([[:space:]]+to[[:space:]]+)\"([A-Za-z0-9_.*-]+)\"(.*)$ ]]; do
    s="${BASH_REMATCH[1]}${BASH_REMATCH[2]}${BASH_REMATCH[3]}${BASH_REMATCH[4]}${BASH_REMATCH[5]}"
  done
  while [[ $s =~ ^(.*[^A-Za-z0-9_-])?dev([[:space:]]+)\"([A-Za-z0-9_.*-]+)\"(.*)$ ]]; do
    s="${BASH_REMATCH[1]}dev${BASH_REMATCH[2]}${BASH_REMATCH[3]}${BASH_REMATCH[4]}"
  done
  _tsm_strip_quoted "$s"
}

# 引号值前置 token 是否为期待引号值的合法位置（第十四轮 H1、
# 第十五轮 8、第十六轮中危 4）。$1=iptables|nft $2=前置
# token $3..$6=再前一至四 token $7=nft 集合花括号深度
# $8=整行（ct helper 对象体 type 全形判定用）$9=引号前
# 前缀（osf name+version / --genre 前置项 / fwd dev 上下文
# 超出 token 窗口时用，第十七轮中7/中9）。只认真实
# 渲染中带引号的值位置：iptables 的 comment/string/
# log-prefix/helper 等，nft 的 log prefix/comment/iifname/
# oifname/jump 目标/对象声明名/集合元素，以及带上下文的
# ct helper、netdev hook device、socket cgroupv2、命名
# counter/quota、osf name、ct helper 对象体 type 等。-i/-j/
# --dport 等语义参数在渲染中不带引号，不在此列，带引号即
# 按内嵌引号形态处理。上下文不足的同形尾巴（裸 device、
# 裸 name、裸 type、裸 level N）不放行，防内嵌段借扩表绕过。
_tsm_quoted_value_prev_ok() {
  local mode=$1 prev=$2 prev_prev=${3:-} brace_depth=${7:-${4:-0}}
  local prev3=${4:-} prev4=${5:-} prev5=${6:-} line=${8:-} prefix=${9:-}
  # 兼容旧四参调用：第四参是 brace_depth 时 prev3..5 为空。
  if (($# <= 4)); then prev3=""; prev4=""; prev5=""; fi
  if [[ $mode == iptables ]]; then
    # -m osf [--ttl N] [!] --genre [!] "Linux"（第十七轮
    # 中9）：--ttl 前置与 ! --genre 均须 osf 上下文整形
    # 匹配前缀，裸 --genre/--ttl 同形尾巴不放行。
    if [[ $prefix =~ (^|[[:space:]])-m[[:space:]]+osf([[:space:]]+--ttl([[:space:]]+|=)[^[:space:]]+)?([[:space:]]+![[:space:]]+--genre([[:space:]]+|=)|[[:space:]]+--genre([[:space:]]+![[:space:]]*|[[:space:]]+|=))$ ]]; then
      return 0
    fi
    case $prev in
      --comment|--string|--hex-string|--log-prefix|--nflog-prefix|\
      --ulog-prefix|--selctx|--label|--led-trigger-id|--bytecode|--u32|\
      --helper|--cthelper)
        return 0 ;;
      --genre)
        # -m osf --genre "Linux"（第十六轮）：须有 osf 上下文，
        # 裸 --genre "x" / -m foo --genre "x" 不放行。
        [[ $prev_prev == osf ]] && return 0
        return 1
        ;;
      '!')
        # -m osf --genre ! "Linux"
        [[ $prev_prev == --genre && $prev3 == osf ]] && return 0
        return 1
        ;;
      *) return 1 ;;
    esac
  fi
  # osf name+version 完整形（第十七轮中9）：osf [ttl
  # skip|loose] name [op] "x" version [op] "y"，及单
  # name/version 形；前缀整形匹配，裸 name/version 或
  # 中间夹杂 token 的同形尾巴不放行。
  if [[ $prefix =~ (^|[[:space:]])osf([[:space:]]+ttl[[:space:]]+(skip|loose))?[[:space:]]+(name|version)([[:space:]]+(==|!=))?[[:space:]]+$ ]] ||
     [[ $prefix =~ (^|[[:space:]])osf([[:space:]]+ttl[[:space:]]+(skip|loose))?[[:space:]]+name([[:space:]]+(==|!=))?[[:space:]]+\"[^\"]*\"[[:space:]]+version([[:space:]]+(==|!=))?[[:space:]]+$ ]]; then
    return 0
  fi
  # fwd/dup 引号 dev（第十七轮中7）：fwd to "eth1" /
  # fwd|dup to <目标表达式> dev "eth1"，与 scope 去引号
  # 口径一致；须有 fwd/dup 上下文且中间不含引号串或
  # 其他语句关键词，裸 dev "x" 同形尾巴不放行。
  if [[ $prefix =~ (^|[[:space:]])(fwd|dup)[[:space:]]+to[[:space:]]+$ ]]; then
    return 0
  fi
  if [[ $prefix =~ (^|[[:space:]])(fwd|dup)[[:space:]]+to[[:space:]]+(.*[[:space:]])dev[[:space:]]+$ ]]; then
    local seg=${BASH_REMATCH[3]}
    if [[ $seg != *'"'* ]] &&
       [[ ! $seg =~ (^|[[:space:]])(accept|drop|return|continue|jump|goto|reject|queue|log|counter|comment|notrack|dnat|snat|redirect|masquerade|tproxy|flow|add|update|limit|quota|synproxy)([[:space:]]|$) ]]; then
      return 0
    fi
    return 1
  fi
  # nft 集合/map 元素位置：{ "eth0", "eth1" }、concat 的
  # . "eth0"、map 值 : "eth0"，及多行 elements 的续行行首。
  if ((brace_depth > 0)); then
    case $prev in
      ''|'{'|','|'.'|':') return 0 ;;
    esac
  fi
  # tunnel 对象声明（第二十二轮低危）：tunnel "my
  # tunnel" { 此前前置词表漏 tunnel、游离误判 suspect，
  # foreign tunnel 对象 audit 恒 BAD。只认行首声明全形
  # （行首 tunnel + 引号名 + {），规则行中段/裸 tunnel
  # "x" accept 同形尾巴不放行。
  if [[ $prev == tunnel &&
        $line =~ ^[[:space:]]*tunnel[[:space:]]+\"[^\"]+\"[[:space:]]*\{[[:space:]]*$ ]]; then
    return 0
  fi
  case $prev in
    prefix|comment|iifname|oifname|iif|oif|jump|goto|table|chain|\
    set|map|counter|quota|limit|meter|flowtable|helper|timeout|\
    expectation|secmark|synproxy)
      return 0 ;;
    name)
      # 命名对象引用：counter name "x" / quota name "x" 等，
      # 须有对象类型上下文，裸 foo name "x" 不放行。osf
      # name "Linux" / osf ttl skip name "Linux"（第十六轮）
      # 同须 osf 上下文。
      case $prev_prev in
        counter|quota|limit|helper|timeout|expectation|secmark|\
        synproxy|flowtable|set|map|osf) return 0 ;;
        skip|loose)
          [[ $prev3 == ttl && $prev4 == osf ]] && return 0
          return 1
          ;;
        *) return 1 ;;
      esac
      ;;
    version)
      # osf version "Linux:4.20" / osf ttl skip version "x" /
      # osf name version "x"（第十六轮，同 osf 表达式）。
      if [[ $prev_prev == osf ]] ||
         { [[ $prev_prev == skip || $prev_prev == loose ]] &&
           [[ $prev3 == ttl && $prev4 == osf ]]; } ||
         { [[ $prev_prev == name ]] &&
           { [[ $prev3 == osf ]] ||
             { [[ $prev3 == skip || $prev3 == loose ]] &&
               [[ $prev4 == ttl && $prev5 == osf ]]; }; }; }; then
        return 0
      fi
      return 1
      ;;
    type)
      # ct helper 对象体（第十六轮）：只认整行全形
      # type "ftp" protocol tcp [l3proto ip]（行首 type、
      # protocol 必备、其后无语义 token）。裸 type "x"、
      # type "x" accept、规则行中段 type "x" protocol tcp
      # 均不放行，防内嵌段借 type 扩表绕过；与全形逐字
      # 同形的伪造行靠 JSON 内容指纹交叉校验兜底。
      if [[ $line =~ ^[[:space:]]*type[[:space:]]+\"[^\"]+\"[[:space:]]*\;?[[:space:]]+(protocol[[:space:]]+(tcp|udp)([[:space:]]+l3proto[[:space:]]+(ip|ip6))?|l3proto[[:space:]]+(ip|ip6)[[:space:]]+protocol[[:space:]]+(tcp|udp))[[:space:]]*\;?[[:space:]]*$ ]]; then
        return 0
      fi
      return 1
      ;;
    device)
      # netdev 基链：type filter hook ingress device "eth0"。
      if [[ $prev_prev == ingress || $prev_prev == egress ]] &&
         [[ $prev3 == hook ]]; then
        return 0
      fi
      return 1
      ;;
    cgroupv2)
      [[ $prev_prev == socket ]] && return 0
      return 1
      ;;
    '=='|'!=')
      case $prev_prev in
        iifname|oifname|iif|oif) return 0 ;;
        name|version)
          # osf name != "Linux"（第十六轮）：须 osf 上下文。
          if [[ $prev3 == osf ]] ||
             { [[ $prev3 == skip || $prev3 == loose ]] &&
               [[ $prev4 == ttl && $prev5 == osf ]]; }; then
            return 0
          fi
          return 1
          ;;
      esac
      # socket cgroupv2 level N != "path"：五 token 上下文。
      if [[ $prev_prev =~ ^[0-9]+$ && $prev3 == level &&
            $prev4 == cgroupv2 && $prev5 == socket ]]; then
        return 0
      fi
      if [[ $prev_prev == cgroupv2 && $prev3 == socket ]]; then
        return 0
      fi
      return 1
      ;;
    inet|ip|ip6|arp|bridge|netdev)
      [[ $prev_prev == table ]] && return 0
      return 1
      ;;
    *)
      # socket cgroupv2 level N "path"：引号前是数字层级。
      if [[ $prev =~ ^[0-9]+$ && $prev_prev == level &&
            $prev3 == cgroupv2 && $prev4 == socket ]]; then
        return 0
      fi
      return 1
      ;;
  esac
}

# 单行内嵌未转义引号检测（第十四轮 H1）：comment/string/
# log prefix 值里含未转义引号时，渲染行如
# --comment "x" -i tailscale0 "y" -j DNAT，逐行剥引号会把
# 引号内的 -i tailscale0 当语义 token 伪造 tailnet scope，
# 或把 -j OUTPUT 当跳转边藏匿 DNAT 链。token 级判定：引号串
# 不紧跟在期待值的选项后（游离引号 token，如上例的 "y" 前
# 是裸 token tailscale0）、引号紧贴裸词（foo"bar"）、或引号
# 串后紧跟裸词（"y"foo）即 suspect，调用方按无法判定/public
# fail-closed。合法 --comment "x" -m string --string "y"、
# nft log prefix "x" iifname "tailscale0" 不误报。与合法规则
# 逐字同形的内嵌段（再补一个合法引号参数收尾）单行文本
# 信息论上不可区分，靠第二数据源交叉校验兜底（nft JSON
# 内容指纹；iptables save 仅计数，见报告未尽事项）。
# $1=iptables|nft $2=行 $3=nft 初始集合花括号深度（多行
# elements 续行由调用方按解析深度传入）。0=可疑 1=干净。
_tsm_stray_quoted_suspect() {
  local mode=$1 s=$2 brace_depth=${3:-0}
  if [[ $s != *'"'* ]] && { [[ $mode != iptables ]] || [[ $s != *"'"* ]]; }; then
    return 1
  fi
  local i ch next prev="" prev_prev="" prev3="" prev4="" prev5="" cur="" in_q="" ok=0 before_eq=""
  for ((i = 0; i < ${#s}; i++)); do
    ch=${s:i:1}
    if [[ -n $in_q ]]; then
      if [[ $in_q == '"' && $ch == "\\" ]]; then
        i=$((i + 1))
      elif [[ $ch == "$in_q" ]]; then
        in_q=""
        next=${s:i+1:1}
        [[ $next =~ [A-Za-z0-9_./\\-] ]] && return 0
        prev5=$prev4 prev4=$prev3 prev3=$prev_prev prev_prev=$prev
        prev="__QUOTED__" cur=""
      fi
      continue
    fi
    if [[ $ch == '"' ]] || { [[ $mode == iptables ]] && [[ $ch == "'" ]]; }; then
      ok=0
      if [[ -n $cur ]]; then
        # 引号紧贴裸词：只认 --comment="x" / iifname="eth0"
        # 等 = 形态、nft @"name" 引用、集合内 {"/,"/."/:" 形态。
        if [[ $cur == *= ]]; then
          before_eq=${cur%=}
          before_eq=${before_eq%!}
          before_eq=${before_eq%=}
          _tsm_quoted_value_prev_ok "$mode" "$before_eq" "$prev" \
            "$prev_prev" "$prev3" "$prev4" "$brace_depth" "$s" \
            "${s:0:i}" && ok=1
        elif [[ $mode == nft && $cur == "@" ]]; then
          ok=1
        elif [[ $mode == nft ]] && ((brace_depth > 0)) &&
             [[ $cur == *[\{,:.] ]]; then
          ok=1
        fi
      else
        _tsm_quoted_value_prev_ok "$mode" "$prev" "$prev_prev" \
          "$prev3" "$prev4" "$prev5" "$brace_depth" "$s" \
          "${s:0:i}" && ok=1
      fi
      ((ok)) || return 0
      in_q=$ch cur=""
      continue
    fi
    if [[ $ch == [[:space:]] ]]; then
      if [[ -n $cur ]]; then
        prev5=$prev4 prev4=$prev3 prev3=$prev_prev prev_prev=$prev
        prev=$cur cur=""
      fi
      continue
    fi
    if [[ $mode == nft ]]; then
      [[ $ch == "{" ]] && brace_depth=$((brace_depth + 1))
      [[ $ch == "}" ]] && brace_depth=$((brace_depth - 1))
    fi
    cur+=$ch
  done
  [[ -n $in_q ]] && return 0
  return 1
}

# filter 关键行游离引号（第十五轮 H3）：含未转义内嵌引号且
# 引用关键链/自有链的行，剥 comment 后可伪造首跳/终结 DROP/
# tailscale0 白名单/空 hold 豁免，iptables-save 计数对照也
# 查不出。合法带引号 comment/string/log-prefix 不触发游离
# 检测，不因含关键链名误报。0=可疑 1=干净。
_tsm_ipt_critical_stray_suspect() { # 原始行
  case $1 in
    *INPUT*|*FORWARD*|*DOCKER-USER*|*TSM-LOCK*|*TSM-FWD*|\
    *TSM-HOLD*) ;;
    *) return 1 ;;
  esac
  _tsm_stray_quoted_suspect iptables "$1"
}

# 关键行含引号参数（第十八轮 8）：comment 值含
# x" -j TSM-LOCK --comment "y 时渲染行与合法带 comment
# 跳转逐字同形，剥 comment 后伪造首跳/白名单/终结 DROP，
# 单行文本信息论上不可区分（save 计数对照也查不出）。
# 收窄口径：规则集校验认定的关键行（自有跳转、TSM-LOCK/
# TSM-FWD 白名单与终结 DROP）只要原始行含引号参数即判
# BAD 且不计数——本项目生成的关键行从不带引号；重应用
# flush 自有链并按位置删除引号跳转行后重建，自愈收敛。
# 合法引号 comment 的非关键行（INPUT 其余规则等）不触发。
# $1=原始行 $2=剥 comment 后行。0=关键行含引号 1=否。
_tsm_ipt_critical_quoted_suspect() {
  [[ $1 == *'"'* || $1 == *"'"* ]] || return 1
  case $2 in
    "-A INPUT -j TSM-LOCK"|"-A FORWARD -j DOCKER-USER"|\
    "-A DOCKER-USER -j TSM-FWD"|"-A INPUT -j TSM-HOLD"|\
    "-A FORWARD -j TSM-HOLD-FWD")
      return 0 ;;
    "-A TSM-LOCK "*)
      local rest=${2#-A TSM-LOCK }
      [[ $rest == "-j DROP" ]] && return 0
      _tsm_ipt_lock_rule_ok "$rest" ;;
    "-A TSM-FWD "*)
      local rest=${2#-A TSM-FWD }
      [[ $rest == "-j DROP" ]] && return 0
      _tsm_ipt_fwd_rule_ok "$rest" ;;
    *) return 1 ;;
  esac
}

# nft 自有表引用行游离引号（第十五轮中危 7）：含内嵌引号且
# 引用 tsm/tsmhold 的行按无法判定，残留/快照/恢复不假干净、
# 不假残留楔死。$2=集合花括号深度（多行 elements 续行）。
_tsm_nft_critical_stray_suspect() { # 原始行 [深度]
  case $1 in
    *tsmhold*|*tsm*) ;;
    *) return 1 ;;
  esac
  _tsm_stray_quoted_suspect nft "$1" "${2:-0}"
}

# 空链他人引用豁免判定（第八轮，与 hold 同等）：stdin 读 iptables
# -S 全量输出，$1=链名。链已声明、无规则、至少一条他人 -j 引用、
# 且无关键父链无条件跳转时返回 0（落入空链即返回，无锁定效果）；
# 链非空、关键跳转存在、无引用、存在未闭合引号/续行、或存在
# 任何 -g（goto）引用时返回 1（严格处理，绝不因解析含糊放行）。
# goto 与 jump 不同（第九轮 6）：goto 空链隐含 RETURN 到父链
# 调用者（内置链即落 policy），跳过父链其后全部规则——条件
# goto 空 hold 放在锁定跳转之前即可挡住管理通道，绝不豁免。
# firewall.sh 共用本判定（audit 先于 firewall 加载）。
_tsm_ipt_empty_chain_exempt() {
  local chain=$1 parent line stripped qrc=0
  case $chain in
    TSM-LOCK|TSM-HOLD) parent=INPUT ;;
    TSM-FWD) parent=DOCKER-USER ;;
    DOCKER-USER) parent=FORWARD ;;
    TSM-HOLD-FWD) parent=FORWARD ;;
    *) return 1 ;;
  esac
  local declared=0 rules=0 other_ref=0 key_jump=0 goto_ref=0 suspect=0
  _TSM_QSTATE=""
  while IFS= read -r line; do
    qrc=0
    _tsm_quote_scan_line "$line" || qrc=$?
    if ((qrc != 0)) || ! _tsm_ipt_line_shape_ok "$line"; then
      suspect=1
    fi
    # 游离引号行计为关键行/豁免依据时不豁免（第十五轮 H3）：
    # 伪造的空 hold 引用可让真实 accept-all 被跳过计数。
    if { [[ $line == *"$chain"* ]] || [[ $line == *"$parent"* ]]; } &&
       _tsm_ipt_critical_stray_suspect "$line"; then
      suspect=1
    fi
    # 不含链名的行不可能是声明/规则/引用，免剥 comment 省 fork
    [[ $line == *"$chain"* ]] || continue
    stripped=$(tsm_strip_ipt_comment "$line")
    if [[ $stripped == "-N $chain" ]]; then
      declared=1
    elif [[ $stripped == "-A $chain "* ]]; then
      rules=$((rules + 1))
    elif [[ $stripped =~ (^|[[:space:]])-g[[:space:]]${chain}([[:space:]]|$) ]]; then
      goto_ref=1
    elif [[ $stripped == "-A $parent -j $chain" ]]; then
      key_jump=1
    elif [[ $stripped =~ (^|[[:space:]])-j[[:space:]]${chain}([[:space:]]|$) ]]; then
      other_ref=1
    fi
  done
  ((declared == 1 && rules == 0 && other_ref == 1 && key_jump == 0 && goto_ref == 0 && suspect == 0))
}

# tailnet 白名单集判定（第四十一轮）：生效集为空须
# 全端口形态；非空须逐端口集与生效集精确相等且无
# 全端口行混合（混合即白名单失效）；SSH 口径以
# 状态集/实际端口为准（第四十五轮追加4），配置
# 端口变更不砖旧集，缺实际 SSH 单独明说。
# $1=链标签 $2=全端口行数 $3=实际端口集
_tsm_tailnet_set_check() {
  local label=$1 full=$2 actual=$3 expected p bad=0
  # 生效集读路径校验失败判 BAD（第四十五轮追加1）：
  # 伪造集不与规则互证自证干净。
  if ! expected=$(tsm_tailnet_ports_effective 2>&1); then
    # effective 失败原因带入 BAD 行（第四十六轮
    # 低危），不只报笼统畸形吞掉具体 token。
    printf 'BAD\t%s 生效白名单集畸形（%s），规则与生效集无法核对，运行 tvm repair 或 unlock 后重新 lock。\n' \
      "$label" "$(tsm_strip_ctrl "$expected")"
    return 1
  fi
  actual=$(tsm_tailnet_ports_normalize "$actual")
  if [[ -z $expected ]]; then
    if [[ -n $actual ]]; then
      printf 'BAD\t%s 含 tailnet 端口白名单规则（%s）但生效白名单为空（旧形态），规则与配置/状态不一致，运行 tvm repair 或 unlock 后重新 lock。\n' \
        "$label" "$actual"
      return 1
    fi
    return 0
  fi
  if ((full > 0)); then
    printf 'BAD\t%s 同时含 tailnet 全端口放行与端口白名单规则，白名单失效（混合形态），锁定不完整。\n' \
      "$label"
    bad=1
  fi
  # 配置 SSH 在生效集内却不在规则里：缺 SSH 明说。
  # 配置 SSH 不在生效集（旧状态集）不单独判 BAD，
  # 以精确集比对+实际 SSH 端口为准。
  case " $expected " in
    *" ${TSM_SSH_PORT:-22} "*)
      case " $actual " in
        *" ${TSM_SSH_PORT:-22} "*) ;;
        *)
          printf 'BAD\t%s tailnet 白名单缺 SSH 端口 %s，管理通道会被锁死。\n' \
            "$label" "${TSM_SSH_PORT:-22}"
          bad=1 ;;
      esac ;;
  esac
  if declare -F tsm_setup_sshd_actual_ports >/dev/null 2>&1 &&
     ! tsm_setup_sshd_socket_unverified; then
    local actual_ssh
    actual_ssh=$(tsm_setup_sshd_actual_ports 2>/dev/null) ||
      actual_ssh=""
    for p in $actual_ssh; do
      case " $actual " in
        *" $p "*) ;;
        *)
          printf 'BAD\t%s tailnet 白名单缺 sshd 实际 SSH 端口 %s，管理通道会被锁死。\n' \
            "$label" "$p"
          bad=1 ;;
      esac
    done
  fi
  # 精确集比对（顺序无关）
  local -A want=() got=()
  for p in $expected; do want[$p]=1; done
  for p in $actual; do got[$p]=1; done
  for p in "${!want[@]}"; do
    [[ -n ${got[$p]+x} ]] || {
      printf 'BAD\t%s tailnet 白名单缺端口 %s（生效集 %s，实际 %s），规则漂移。\n' \
        "$label" "$p" "$expected" "${actual:-空}"
      bad=1; }
  done
  for p in "${!got[@]}"; do
    [[ -n ${want[$p]+x} ]] || {
      printf 'BAD\t%s tailnet 白名单含生效集外端口 %s（生效集 %s），规则漂移。\n' \
        "$label" "$p" "$expected"
      bad=1; }
  done
  return $bad
}

# --- iptables 规则集校验（纯函数，逐条白名单）---
# TSM-LOCK 只允许本项目生成的规则形态；终结 DROP 须为最后一条。
_tsm_ipt_lock_rule_ok() {
  local rest
  rest=$(printf '%s' "$1" | tr -s ' ')
  case $rest in
    "-i lo -j ACCEPT"|"-i tailscale0 -j ACCEPT") return 0 ;;
    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"|\
    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"|\
    "-m state --state ESTABLISHED,RELATED -j ACCEPT"|\
    "-m state --state RELATED,ESTABLISHED -j ACCEPT") return 0 ;;
    "-p udp -m udp --sport 67 --dport 68 -j ACCEPT"|"-p udp --sport 67 --dport 68 -j ACCEPT"|\
    "-p udp -m udp --sport 547 --dport 546 -j ACCEPT"|"-p udp --sport 547 --dport 546 -j ACCEPT") return 0 ;;
  esac
  # ND 白名单与生成口径对齐（第二十四轮低危）：生成
  # 时 ND 类型（134/135/136）恒带 -s fe80::/10，错误
  # 类型不带；白名单此前 ND 无源也放行，比生成宽。
  if [[ $rest =~ ^(-s\ fe80::/10\ )?-p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (destination-unreachable|packet-too-big|time-exceeded|parameter-problem|1|2|3|4)\ -j\ ACCEPT$ ]]; then
    return 0
  fi
  if [[ $rest =~ ^-s\ fe80::/10\ -p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (router-advertisement|neighbour-solicitation|neighbour-advertisement|neighbor-solicitation|neighbor-advertisement|134|135|136)\ -j\ ACCEPT$ ]]; then
    return 0
  fi
  # tailnet 端口白名单形态（第四十一轮）
  if [[ $rest =~ ^-i\ tailscale0\ -p\ tcp(\ -m\ tcp)?\ --dport\ [0-9]{1,5}\ -j\ ACCEPT$ ]]; then
    return 0
  fi
  return 1
}

# Docker 网桥接口名形态（第二十五轮中危 5）：只认
# br-<12 位小写十六进制>，br-evil/br-+ 通配不算网桥。
_tsm_is_docker_bridge() { # 接口名
  [[ $1 =~ ^br-[0-9a-f]{12}$ ]]
}

_tsm_ipt_fwd_rule_ok() {
  local rest
  rest=$(printf '%s' "$1" | tr -s ' ')
  case $rest in
    "-i lo -j ACCEPT"|"-i tailscale0 -j ACCEPT") return 0 ;;
    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"|\
    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"|\
    "-m state --state ESTABLISHED,RELATED -j ACCEPT"|\
    "-m state --state RELATED,ESTABLISHED -j ACCEPT") return 0 ;;
    "-i docker0 -j RETURN") return 0 ;;
  esac
  if [[ $rest =~ ^-i\ (br-[0-9a-f]{12})\ -j\ RETURN$ ]]; then
    return 0
  fi
  if [[ $rest =~ ^-i\ tailscale0\ -p\ tcp(\ -m\ tcp)?\ --dport\ [0-9]{1,5}\ -j\ ACCEPT$ ]]; then
    return 0
  fi
  return 1
}

# 输入 iptables -w 5 -S 全量输出。输出 TSV OK|WARN|BAD + 说明。
# 锁定完整 = INPUT 策略 DROP 且首跳 TSM-LOCK（唯一）、TSM-LOCK 内容
# 全白名单且终结 DROP 收尾且含 tailscale0 放行、FORWARD 首跳
# DOCKER-USER（唯一）、DOCKER-USER 首跳 TSM-FWD（唯一）、TSM-FWD
# 内容全白名单且终结 DROP 收尾且含 tailscale0 放行。
# Docker 网桥集精确比对（第二十六轮中危 4）：期望集
# （空格分隔，调用方采集现存网桥传入）与规则中实际
# RETURN 网桥集必须精确相等——锁后新建网桥未纳入、
# 已删网桥 RETURN 残留（旧名被非 Docker 接口复用即
# 绕过）、重复网桥都判不完整。此前只验形态，repair
# 因此纳入不了新网桥。docker0 计划无条件生成，
# 同样入集比对（第二十七轮中危 6）：docker0 RETURN
# 缺失/重复此前不判不完整，容器转发实际被 DROP
# 或规则漂移无出口。
# $1=期望集 $2=实际集（空格分隔）；不一致打印 BAD 并返 1。
_tsm_bridge_set_check() {
  local expected=$1 actual=$2 b
  local -A want=() got=()
  # docker0 无条件期望（计划恒生成其 RETURN）
  want[docker0]=1
  for b in $expected; do want[$b]=1; done
  for b in $actual; do
    if [[ -n ${got[$b]+x} ]]; then
      printf 'BAD\tDocker 网桥 %s 的 RETURN 规则重复，锁定不完整（运行 tvm repair 重应用）。\n' "$b"
      return 1
    fi
    got[$b]=1
  done
  local bad=0
  for b in "${!want[@]}"; do
    if [[ -z ${got[$b]+x} ]]; then
      printf 'BAD\tDocker 网桥 %s 未纳入转发锁定放行集（锁后新建网络或规则漂移），运行 tvm repair 纳入。\n' "$b"
      bad=1
    fi
  done
  for b in "${!got[@]}"; do
    if [[ -z ${want[$b]+x} ]]; then
      printf 'BAD\t转发规则含已不存在的 Docker 网桥 %s 的 RETURN 残留（旧名复用可绕过），运行 tvm repair 重应用清除。\n' "$b"
      bad=1
    fi
  done
  return $bad
}

# 必需集分类（第三十一轮 B1）：白名单只判「每条在
# 名单内」不判必需集齐全时，缺 lo/established/
# DHCP/ND 仍判锁定完整、repair/bootcheck 见完整
# 跳过重应用无自愈出口。分类与白名单同口径（含
# state 模块、RELATED 顺序、数字 icmp 类型、ND
# 拼写变体），输出类别名供齐全判定计数。
_tsm_ipt_lock_rule_class() { # TSM-LOCK 规则 rest
  local rest
  rest=$(printf '%s' "$1" | tr -s ' ')
  case $rest in
    "-i lo -j ACCEPT") printf 'lo' ;;
    "-i tailscale0 -j ACCEPT") printf 'tailnet' ;;
    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"|\
    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"|\
    "-m state --state ESTABLISHED,RELATED -j ACCEPT"|\
    "-m state --state RELATED,ESTABLISHED -j ACCEPT")
      printf 'established' ;;
    "-p udp -m udp --sport 67 --dport 68 -j ACCEPT"|\
    "-p udp --sport 67 --dport 68 -j ACCEPT")
      printf 'dhcp4' ;;
    "-p udp -m udp --sport 547 --dport 546 -j ACCEPT"|\
    "-p udp --sport 547 --dport 546 -j ACCEPT")
      printf 'dhcp6' ;;
    *)
      if [[ $rest =~ ^-i\ tailscale0\ -p\ tcp(\ -m\ tcp)?\ --dport\ ([0-9]{1,5})\ -j\ ACCEPT$ ]]; then
        printf 'tailnet-port-%s' "${BASH_REMATCH[2]}"
      elif [[ $rest =~ ^(-s\ fe80::/10\ )?-p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (destination-unreachable|1)\ -j\ ACCEPT$ ]]; then
        printf 'icmp6-err-destination-unreachable'
      elif [[ $rest =~ ^(-s\ fe80::/10\ )?-p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (packet-too-big|2)\ -j\ ACCEPT$ ]]; then
        printf 'icmp6-err-packet-too-big'
      elif [[ $rest =~ ^(-s\ fe80::/10\ )?-p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (time-exceeded|3)\ -j\ ACCEPT$ ]]; then
        printf 'icmp6-err-time-exceeded'
      elif [[ $rest =~ ^(-s\ fe80::/10\ )?-p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (parameter-problem|4)\ -j\ ACCEPT$ ]]; then
        printf 'icmp6-err-parameter-problem'
      elif [[ $rest =~ ^-s\ fe80::/10\ -p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (router-advertisement|134)\ -j\ ACCEPT$ ]]; then
        printf 'nd-router-advert'
      elif [[ $rest =~ ^-s\ fe80::/10\ -p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (neighbour-solicitation|neighbor-solicitation|135)\ -j\ ACCEPT$ ]]; then
        printf 'nd-neighbor-solicit'
      elif [[ $rest =~ ^-s\ fe80::/10\ -p\ ipv6-icmp(\ -m\ icmp6)?\ --icmpv6-type\ (neighbour-advertisement|neighbor-advertisement|136)\ -j\ ACCEPT$ ]]; then
        printf 'nd-neighbor-advert'
      fi
      ;;
  esac
}

_tsm_ipt_fwd_rule_class() { # TSM-FWD 规则 rest
  local rest
  rest=$(printf '%s' "$1" | tr -s ' ')
  case $rest in
    "-i lo -j ACCEPT") printf 'lo' ;;
    "-i tailscale0 -j ACCEPT") printf 'tailnet' ;;
    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"|\
    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"|\
    "-m state --state ESTABLISHED,RELATED -j ACCEPT"|\
    "-m state --state RELATED,ESTABLISHED -j ACCEPT")
      printf 'established' ;;
    *)
      if [[ $rest =~ ^-i\ tailscale0\ -p\ tcp(\ -m\ tcp)?\ --dport\ ([0-9]{1,5})\ -j\ ACCEPT$ ]]; then
        printf 'tailnet-port-%s' "${BASH_REMATCH[2]}"
      fi ;;
  esac
}

# $1 可选：期望 Docker 网桥集（空格分隔，可为空串）；
# 不传则只验形态不比集合（纯解析样本口径），生产
# 调用方（lock_intact/audit 报告）必须传入现存集。
# $2 可选：地址族 v4|v6（第三十一轮 B1 必需集分族：
# v4 须 DHCPv4，v6 须 DHCPv6+ICMPv6 错误类+ND；
# 生产调用方必须传。纯样本不传时按内容推断：
# DHCPv4 齐全或 DHCPv6+错误类+ND 齐全才算完整，
# 两族都不齐判不完整；畸形族参 fail-closed）。
tsm_audit_fw_rules_check() {
  local line rest chain
  local input_policy="" input_jump_pos=0 input_jump_count=0 input_pos=0
  local fwd_jump_pos=0 fwd_jump_count=0 fwd_pos=0
  local du_jump_pos=0 du_jump_count=0 du_pos=0
  local lock_exists=0 lock_rules=0 lock_last="" lock_tailnet=0 lock_drop_seen=0
  local fwdchain_exists=0 fwd_rules=0 fwd_last="" fwd_tailnet=0 fwd_drop_seen=0
  local lock_full=0 fwd_full=0 lock_ports="" fwd_ports="" _cls_port
  local expected_bridges=${1-__skip__} actual_bridges="" _brest
  local family=${2:-}
  local -A lock_classes=() fwd_classes=()
  local hold_seen=0 hold_empty=0
  local bad_msgs=()
  # 两遍扫描：先整表读入判空链豁免（第八轮），再逐行校验。
  # 空 TSM-LOCK/TSM-FWD/DOCKER-USER 仅他人引用时与空 hold 同等
  # 豁免只提示；链非空或关键父链无条件跳转仍严格。
  local -a raw_lines=()
  while IFS= read -r line; do raw_lines+=("$line"); done
  local exempt_lock=0 exempt_fwd=0 exempt_du=0 exempt_hold=0 exempt_hold_fwd=0
  local exempt_notes=""
  if ((${#raw_lines[@]} > 0)); then
    printf '%s\n' "${raw_lines[@]}" | _tsm_ipt_empty_chain_exempt TSM-LOCK && exempt_lock=1
    printf '%s\n' "${raw_lines[@]}" | _tsm_ipt_empty_chain_exempt TSM-FWD && exempt_fwd=1
    printf '%s\n' "${raw_lines[@]}" | _tsm_ipt_empty_chain_exempt DOCKER-USER && exempt_du=1
    printf '%s\n' "${raw_lines[@]}" | _tsm_ipt_empty_chain_exempt TSM-HOLD && exempt_hold=1
    printf '%s\n' "${raw_lines[@]}" | _tsm_ipt_empty_chain_exempt TSM-HOLD-FWD && exempt_hold_fwd=1
  fi
  ((exempt_lock)) && exempt_notes+=" TSM-LOCK"
  ((exempt_fwd)) && exempt_notes+=" TSM-FWD"
  ((exempt_du)) && exempt_notes+=" DOCKER-USER"
  local qrc=0 suspect_active=0
  _TSM_QSTATE=""
  local raw_line
  for raw_line in "${raw_lines[@]}"; do
    line=$raw_line
    # 未闭合引号/comment 续行 fail-closed（第八轮）：续行上的
    # 跳转/放行关键词逐行解析不可信，整段报无法判定。
    qrc=0
    _tsm_quote_scan_line "$line" || qrc=$?
    if ((qrc != 0)) || ! _tsm_ipt_line_shape_ok "$line"; then
      if ((suspect_active == 0)); then
        bad_msgs+=("规则行含未闭合引号或 comment 续行，无法判定（fail-closed）：$(tsm_strip_ctrl "$line")")
      fi
      if ((qrc == 1)); then suspect_active=1; else suspect_active=0; fi
    else
      suspect_active=0
    fi
    # 游离引号关键行 fail-closed（第十五轮 H3）：剥 comment
    # 后伪造的首跳/终结 DROP/白名单/hold 引用不计数，直接
    # 报 BAD，lock_intact 不假跳过重应用。
    if _tsm_ipt_critical_stray_suspect "$raw_line"; then
      bad_msgs+=("规则行含内嵌未转义引号且引用关键链，无法判定（fail-closed）：$(tsm_strip_ctrl "$raw_line")")
      continue
    fi
    line=$(tsm_strip_ipt_comment "$line")
    # 关键行含引号参数判 BAD 且不计数（第十八轮 8，见
    # _tsm_ipt_critical_quoted_suspect）：同形 comment 伪造
    # 的首跳/白名单/终结 DROP 不得凑锁定完整；重应用 flush
    # 自有链、按位置删除引号跳转行后重建可自愈。
    if _tsm_ipt_critical_quoted_suspect "$raw_line" "$line"; then
      bad_msgs+=("自有关键行含引号参数，无法判定是本项目规则还是 comment 同形伪造（fail-closed）：$(tsm_strip_ctrl "$raw_line")")
      continue
    fi
    # goto 引用自有链一律报残留/不完整（第九轮 6）：goto 空链
    # 隐含 RETURN 落 policy 并跳过其后规则，与 -j 落入返回不同；
    # 位置在锁定跳转之后虽不可达，仍按残留报，提示核查删除。
    if [[ $line =~ (^|[[:space:]])-g[[:space:]](TSM-LOCK|TSM-FWD|TSM-HOLD-FWD|TSM-HOLD|DOCKER-USER)([[:space:]]|$) ]]; then
      bad_msgs+=("存在 goto (-g) 引用自有链 ${BASH_REMATCH[2]}：goto 空链隐含 RETURN 落 policy、跳过其后规则，锁定完整性不成立。请核查后删除该 goto 规则。")
    fi
    # hold 残留（审计 M2/M4）：hold 链有规则或无条件跳转在关键链上
    # 才算活动残留报红；他人引用保留的空 hold 链无锁定效果，只提示，
    # 不让 lock_intact 恒假、开机反复重应用。
    if [[ $line == "-A TSM-HOLD "* || $line == "-A TSM-HOLD-FWD "* ||
          $line == "-A INPUT -j TSM-HOLD" || $line == "-A FORWARD -j TSM-HOLD-FWD" ]]; then
      hold_seen=1
    elif [[ $line == "-N TSM-HOLD" || $line == "-N TSM-HOLD-FWD" ]]; then
      hold_empty=1
    fi
    case $line in
      "-P INPUT "*) input_policy=${line##* } ;;
      "-N TSM-LOCK") ((exempt_lock)) || lock_exists=1 ;;
      "-N TSM-FWD") ((exempt_fwd)) || fwdchain_exists=1 ;;
      "-N DOCKER-USER") ;; # 空链豁免见 exempt_notes，非空由跳转校验判定
      "-N TSM-HOLD"|"-N TSM-HOLD-FWD") ;; # 空 hold 保留链，见 hold_empty
      "-A INPUT "*)
        rest=${line#-A INPUT }
        # 条件引用保留空链无锁定效果，不计入跳转位置（第八轮）
        if { ((exempt_lock)) && [[ $rest =~ (^|[[:space:]])-j[[:space:]]TSM-LOCK([[:space:]]|$) ]]; } ||
           { ((exempt_hold)) && [[ $rest =~ (^|[[:space:]])-j[[:space:]]TSM-HOLD([[:space:]]|$) ]]; }; then
          continue
        fi
        input_pos=$((input_pos + 1))
        if [[ $rest == "-j TSM-LOCK" ]]; then
          input_jump_count=$((input_jump_count + 1))
          ((input_jump_pos == 0)) && input_jump_pos=$input_pos
        fi
        ;;
      "-A FORWARD "*)
        rest=${line#-A FORWARD }
        if { ((exempt_du)) && [[ $rest =~ (^|[[:space:]])-j[[:space:]]DOCKER-USER([[:space:]]|$) ]]; } ||
           { ((exempt_hold_fwd)) && [[ $rest =~ (^|[[:space:]])-j[[:space:]]TSM-HOLD-FWD([[:space:]]|$) ]]; }; then
          continue
        fi
        fwd_pos=$((fwd_pos + 1))
        if [[ $rest == "-j DOCKER-USER" ]]; then
          fwd_jump_count=$((fwd_jump_count + 1))
          ((fwd_jump_pos == 0)) && fwd_jump_pos=$fwd_pos
        fi
        ;;
      "-A DOCKER-USER "*)
        rest=${line#-A DOCKER-USER }
        if ((exempt_fwd)) && [[ $rest =~ (^|[[:space:]])-j[[:space:]]TSM-FWD([[:space:]]|$) ]]; then
          continue
        fi
        du_pos=$((du_pos + 1))
        if [[ $rest == "-j TSM-FWD" ]]; then
          du_jump_count=$((du_jump_count + 1))
          ((du_jump_pos == 0)) && du_jump_pos=$du_pos
        fi
        ;;
      "-A TSM-LOCK "*)
        rest=${line#-A TSM-LOCK }
        lock_exists=1
        lock_rules=$((lock_rules + 1))
        if [[ $rest == "-j DROP" ]]; then
          lock_last=DROP
          lock_drop_seen=1
        elif _tsm_ipt_lock_rule_ok "$rest"; then
          lock_last=ACCEPT
          local _cls
          _cls=$(_tsm_ipt_lock_rule_class "$rest")
          [[ -n $_cls ]] && lock_classes[$_cls]=1
          [[ $rest == "-i tailscale0 -j ACCEPT" ]] && { lock_tailnet=1; lock_full=$((lock_full + 1)); }
          case $_cls in
            tailnet-port-*) lock_tailnet=1; lock_ports+=" ${_cls#tailnet-port-}" ;;
          esac
          if ((lock_drop_seen)); then
            bad_msgs+=("TSM-LOCK 放行规则位于终结 DROP 之后（永不生效，管理通道实际被挡）：$rest")
          fi
        else
          lock_last=OTHER
          bad_msgs+=("TSM-LOCK 含非白名单规则（可能绕过锁定）：$rest")
        fi
        ;;
      "-A TSM-FWD "*)
        rest=${line#-A TSM-FWD }
        fwdchain_exists=1
        fwd_rules=$((fwd_rules + 1))
        if [[ $rest == "-j DROP" ]]; then
          fwd_last=DROP
          fwd_drop_seen=1
        elif _tsm_ipt_fwd_rule_ok "$rest"; then
          fwd_last=OK
          local _fcls
          _fcls=$(_tsm_ipt_fwd_rule_class "$rest")
          [[ -n $_fcls ]] && fwd_classes[$_fcls]=1
          [[ $rest == "-i tailscale0 -j ACCEPT" ]] && { fwd_tailnet=1; fwd_full=$((fwd_full + 1)); }
          case $_fcls in
            tailnet-port-*) fwd_tailnet=1; fwd_ports+=" ${_fcls#tailnet-port-}" ;;
          esac
          _brest=$(printf '%s' "$rest" | tr -s ' ')
          if [[ $_brest =~ ^-i\ (docker0|br-[0-9a-f]{12})\ -j\ RETURN$ ]]; then
            actual_bridges+=" ${BASH_REMATCH[1]}"
          fi
          if ((fwd_drop_seen)); then
            bad_msgs+=("TSM-FWD 放行规则位于终结 DROP 之后（永不生效）：$rest")
          fi
        else
          fwd_last=OTHER
          bad_msgs+=("TSM-FWD 含非白名单规则（可能绕过转发锁定）：$rest")
        fi
        ;;
      *)
        # fail-closed：涉及自有链/关键链但格式无法解析的行不忽略
        # （制表符分隔、异常空格等真实 -S 不产生，出现即无法判定）。
        if [[ $line =~ ^-A[[:space:]][^[:space:]]+[[:space:]].*-[jg][[:space:]]TSM-HOLD(-FWD)?$ ]]; then
          : # 他人条件引用保留的空 hold 链，无锁定效果（M4）
        elif { ((exempt_lock)) && [[ $line =~ (^|[[:space:]])-j[[:space:]]TSM-LOCK([[:space:]]|$) ]]; } ||
             { ((exempt_fwd)) && [[ $line =~ (^|[[:space:]])-j[[:space:]]TSM-FWD([[:space:]]|$) ]]; } ||
             { ((exempt_du)) && [[ $line =~ (^|[[:space:]])-j[[:space:]]DOCKER-USER([[:space:]]|$) ]]; }; then
          : # 他人引用保留的空链，无锁定效果（第八轮，见 exempt_notes）
        elif [[ $line == *TSM-LOCK* || $line == *TSM-FWD* || $line == *TSM-HOLD* ]] ||
           [[ $line =~ ^-A[[:space:]]+(INPUT|FORWARD|DOCKER-USER)([[:space:]]|$) ]]; then
          bad_msgs+=("无法解析的规则行（fail-closed）：$(tsm_strip_ctrl "$line")")
        fi
        ;;
    esac
    : "${chain:-}"
  done

  if [[ -n $exempt_notes ]]; then
    printf 'WARN\t提示：存在保留的空链%s（他人规则引用，无锁定效果）；重新锁网前请核查后手动删除。\n' "$exempt_notes"
  fi
  if ((hold_seen)); then
    bad_msgs+=("存在活动 TSM-HOLD 残留（重应用中断或未撤 hold），锁定状态不可信。运行 tvm unlock 清理，或等开机重应用完成后再审计。")
  fi
  if ((${#bad_msgs[@]} > 0)) && ((lock_exists == 0 && input_jump_count == 0)); then
    local m0
    for m0 in "${bad_msgs[@]}"; do printf 'BAD\t%s\n' "$m0"; done
    return 2
  fi
  if ((lock_exists == 0 && input_jump_count == 0)); then
    if [[ $input_policy == DROP ]]; then
      printf 'WARN\t未锁网：INPUT 无 TSM-LOCK 跳转但策略为 DROP（可能是锁定残留，也可能是管理员策略）。确认是残留时运行 tvm unlock 清理。\n'
    else
      printf 'WARN\t未锁网：INPUT 无 TSM-LOCK 跳转，公网入站未被本项目锁定。\n'
    fi
    return 1
  fi
  local bad=0 m
  [[ $input_policy == DROP ]] || { printf 'BAD\tINPUT 策略为 %s（应为 DROP）。\n' "${input_policy:-未知}"; bad=1; }
  if ((input_jump_count == 0)); then
    printf 'BAD\tINPUT 未跳转 TSM-LOCK，锁定不完整。\n'; bad=1
  elif ((input_jump_pos != 1)); then
    printf 'BAD\tTSM-LOCK 跳转位于 INPUT 第 %d 条（应为第 1 条），其前规则可能绕过锁定。\n' "$input_jump_pos"; bad=1
  fi
  ((input_jump_count > 1)) && { printf 'BAD\tINPUT 有 %d 条 TSM-LOCK 跳转（应为唯一一条）。\n' "$input_jump_count"; bad=1; }
  if ((lock_rules == 0)) || [[ $lock_last != DROP ]]; then
    printf 'BAD\tTSM-LOCK 链尾无终结 DROP，存量 INPUT ACCEPT 规则仍可生效（假锁）。\n'; bad=1
  fi
  ((lock_tailnet == 1)) || { printf 'BAD\tTSM-LOCK 缺 tailscale0 放行，管理通道会被锁死。\n'; bad=1; }
  _tsm_tailnet_set_check "TSM-LOCK" "$lock_full" "$lock_ports" || bad=1
  if ((fwd_jump_count == 0)); then
    printf 'BAD\tFORWARD 未跳转 DOCKER-USER，Docker 发布端口可能公网可达。\n'; bad=1
  elif ((fwd_jump_pos != 1)); then
    printf 'BAD\tDOCKER-USER 跳转位于 FORWARD 第 %d 条（应为第 1 条），其前转发规则可能绕过锁定。\n' "$fwd_jump_pos"; bad=1
  fi
  ((fwd_jump_count > 1)) && { printf 'BAD\tFORWARD 有 %d 条 DOCKER-USER 跳转（应为唯一一条）。\n' "$fwd_jump_count"; bad=1; }
  if ((du_jump_count == 0)); then
    printf 'BAD\t转发未锁定：DOCKER-USER 未跳转 TSM-FWD，Docker 发布端口可能公网可达。\n'; bad=1
  elif ((du_jump_pos != 1)); then
    printf 'BAD\tTSM-FWD 跳转位于 DOCKER-USER 第 %d 条（应为第 1 条）。\n' "$du_jump_pos"; bad=1
  fi
  ((du_jump_count > 1)) && { printf 'BAD\tDOCKER-USER 有 %d 条 TSM-FWD 跳转（应为唯一一条）。\n' "$du_jump_count"; bad=1; }
  if ((fwdchain_exists == 0 || fwd_rules == 0)) || [[ $fwd_last != DROP ]]; then
    printf 'BAD\tTSM-FWD 链尾无终结 DROP，转发锁定不完整。\n'; bad=1
  fi
  ((fwd_tailnet == 1)) || { printf 'BAD\tTSM-FWD 缺 tailscale0 放行，tailnet 转发会被锁死。\n'; bad=1; }
  _tsm_tailnet_set_check "TSM-FWD" "$fwd_full" "$fwd_ports" || bad=1
  # 必需集齐全（第三十一轮 B1）：lo/established 两链
  # 必备；DHCP/ND 按地址族（v4=DHCPv4，v6=DHCPv6+
  # ICMPv6 错误四类+ND 三类）。缺任一判不完整，
  # repair/bootcheck 据此重应用自愈。
  local _req
  for _req in lo established; do
    [[ -n ${lock_classes[$_req]+x} ]] || {
      printf 'BAD\tTSM-LOCK 缺 %s 放行，锁定不完整（运行 tvm repair 重应用）。\n' "$_req"; bad=1; }
    [[ -n ${fwd_classes[$_req]+x} ]] || {
      printf 'BAD\tTSM-FWD 缺 %s 放行，转发锁定不完整（运行 tvm repair 重应用）。\n' "$_req"; bad=1; }
  done
  local _v6_complete=1
  for _req in dhcp6 icmp6-err-destination-unreachable \
              icmp6-err-packet-too-big icmp6-err-time-exceeded \
              icmp6-err-parameter-problem nd-router-advert \
              nd-neighbor-solicit nd-neighbor-advert; do
    [[ -n ${lock_classes[$_req]+x} ]] || _v6_complete=0
  done
  case $family in
    v4)
      [[ -n ${lock_classes[dhcp4]+x} ]] || {
        printf 'BAD\tTSM-LOCK 缺 DHCPv4 放行（udp 67->68），地址续租会被锁死，锁定不完整。\n'; bad=1; } ;;
    v6)
      for _req in dhcp6 icmp6-err-destination-unreachable \
                  icmp6-err-packet-too-big \
                  icmp6-err-time-exceeded \
                  icmp6-err-parameter-problem \
                  nd-router-advert nd-neighbor-solicit \
                  nd-neighbor-advert; do
        [[ -n ${lock_classes[$_req]+x} ]] || {
          printf 'BAD\tTSM-LOCK 缺 %s 放行（DHCPv6/ICMPv6/ND 必需集），锁定不完整。\n' "$_req"; bad=1; }
      done ;;
    "")
      if [[ -z ${lock_classes[dhcp4]+x} ]] && \
         ((_v6_complete == 0)); then
        printf 'BAD\tTSM-LOCK 必需集不齐（DHCPv4 或 DHCPv6+ICMPv6+ND 均不完整），锁定不完整。\n'
        bad=1
      fi ;;
    *)
      printf 'BAD\t地址族参数异常（%s），无法判定必需集，锁定完整性不成立。\n' \
        "$(tsm_strip_ctrl "$family")"; bad=1 ;;
  esac
  if [[ $expected_bridges != __skip__ ]]; then
    _tsm_bridge_set_check "$expected_bridges" "$actual_bridges" || bad=1
  fi
  for m in "${bad_msgs[@]}"; do
    printf 'BAD\t%s\n' "$m"; bad=1
  done
  if ((bad)); then return 2; fi
  if ((hold_empty)); then
    printf 'WARN\t提示：存在保留的空 TSM-HOLD 链（他人规则引用，无锁定效果）；重新锁网前请核查后手动删除。\n'
  fi
  printf 'OK\t规则集锁定完整：INPUT 首跳 TSM-LOCK（内容白名单+终结 DROP），FORWARD 首跳 DOCKER-USER，转发经 TSM-FWD 终结 DROP。\n'
  return 0
}

# DNAT/REDIRECT 发布规则解析（纯函数）：输入 iptables -w 5 -t nat -S。
# OUTPUT 链是本机出站改写，不算公网发布，跳过；仅 OUTPUT 可达的
# 用户链（本地代理）与已声明但无人引用的死链同理跳过（第九轮
# 低危收窄误报面）。DOCKER 链按 Docker 发布链恒按外部可达处理
# （其 PREROUTING 跳转在样本里常被省略，fail-safe 不收窄）。
# 源地址限定（-s 私网/tailnet）不收窄：源可伪造，无法证明仅
# 内网可达，仍按 public 报。
# 输出 TSV proto/dport/dest/scope，--with-path 追加 nat/forward/unknown。
tsm_audit_dnat_parse() {
  local line chain proto dport dest scope daddr iiface neg_i neg_d
  local qrc=0 suspect_active=0 suspect_suppress=0 stray=0 quoted=0
  local rest_edges target
  local -a entries=() edges=()
  local -A declared=() ext_reach=() out_reach=()
  _TSM_QSTATE=""
  # 第一遍：引号/续行扫描 + 剥 comment，条目按序暂存
  # （S=未闭合无法判定行，Q=内嵌引号无法判定行，R=规则行），
  # 同时收集链声明与跳转边。
  while IFS= read -r line; do
    # 未闭合引号/comment 续行（第八轮）：-j DNAT 可能藏在续行上，
    # 逐行解析会漏报公网发布。整段按 public 无法判定行输出，
    # 绝不静默放行；引号逐行配平的续行由行形状检测兜住。
    # OUTPUT 链本机改写不算发布，序列首行可判时不误报。
    qrc=0
    _tsm_quote_scan_line "$line" || qrc=$?
    if ((qrc != 0)) || ! _tsm_ipt_line_shape_ok "$line"; then
      if ((suspect_active == 0)); then
        suspect_suppress=0
        [[ $line == "-A OUTPUT "* ]] && suspect_suppress=1
        ((suspect_suppress)) || entries+=("S")
      fi
      if ((qrc == 1)); then suspect_active=1; else suspect_active=0; fi
      continue
    fi
    suspect_active=0
    # 单行内嵌未转义引号（第十四轮 H1）：游离引号 token 即
    # suspect，本行按无法判定/public 输出，绝不让引号内的
    # -i tailscale0 伪造 scope、-j OUTPUT 劫持跳转边藏匿
    # DNAT。判定须在剥 comment/引号内容之前对原始行做。
    stray=0
    _tsm_stray_quoted_suspect iptables "$line" && stray=1
    # 原始行含引号参数标记（第十八轮 8）：comment 同形伪造
    # 可把 -i tailscale0/-d 私网藏进 comment 值，剥 comment
    # 后伪造 scope 降级；scope 降为非 public 且含引号时
    # 降为注意不报正常（见第二遍 scope 收口）。
    quoted=0
    [[ $line == *'"'* || $line == *"'"* ]] && quoted=1
    line=$(tsm_strip_ipt_comment "$line")
    # 剥 --string/--log-prefix 等引号参数内容（第十三轮 5）：
    # 边收集与 scope 判定只认独立 token，引号串里的
    # " -j OUTPUT " 不得劫持首个 -j、" -i tailscale0 "
    # 不得伪造 tailnet。
    line=$(_tsm_ipt_strip_quoted_params "$line")
    if ((stray == 0)) && [[ $line =~ ^-N[[:space:]]([^[:space:]]+)$ ]]; then
      declared[${BASH_REMATCH[1]}]=1
      continue
    fi
    if [[ $line != "-A "* ]]; then
      ((stray)) && entries+=("Q"$'\t')
      continue
    fi
    chain=$(printf '%s' "$line" | awk '{print $2}')
    # 跳转边收集全部 -j/-g 目标（第十四轮 H1）：合法行只有
    # 一个目标，引号内容已剥不会误收；内嵌引号行里假目标
    # （-j OUTPUT）与真目标（-j WEB）一并收集，可达性只
    # 多报不少报，DNAT 链不因假边被判死链藏匿。
    rest_edges=$line
    while [[ $rest_edges =~ (^|[[:space:]])-[jg][[:space:]]([^[:space:]]+) ]]; do
      target=${BASH_REMATCH[2]}
      case $target in
        ACCEPT|DROP|RETURN|REJECT|LOG|DNAT|REDIRECT|SNAT|MASQUERADE|MARK|\
        CONNMARK|NFLOG|QUEUE|NFQUEUE|TEE|NOTRACK|CT|CHECKSUM|TCPMSS|\
        SYNPROXY|SECMARK|CONNSECMARK|CLASSIFY|DSCP|TOS|TTL|HL|ECN|\
        LED|SET|AUDIT|CLUSTERIP|IDLETIMER|RATEEST) ;;
        *) edges+=("$chain"$'\t'"$target") ;;
      esac
      rest_edges=${rest_edges#*"${BASH_REMATCH[0]}"}
    done
    if ((stray)); then
      entries+=("Q"$'\t'"$chain")
      continue
    fi
    entries+=("R"$'\t'"$quoted"$'\t'"$line")
  done
  # 可达性不动点：外部根（PREROUTING/INPUT/FORWARD/POSTROUTING/
  # DOCKER）与本机根（OUTPUT）分别传播。
  local root edge from to changed=1
  for root in PREROUTING INPUT FORWARD POSTROUTING DOCKER; do ext_reach[$root]=1; done
  out_reach[OUTPUT]=1
  while ((changed)); do
    changed=0
    for edge in "${edges[@]}"; do
      from=${edge%%$'\t'*} to=${edge#*$'\t'}
      if [[ -n ${ext_reach[$from]:-} && -z ${ext_reach[$to]:-} ]]; then
        ext_reach[$to]=1 changed=1
      fi
      if [[ -n ${out_reach[$from]:-} && -z ${out_reach[$to]:-} ]]; then
        out_reach[$to]=1 changed=1
      fi
    done
  done
  # 第二遍：按序输出。外部不可达的 DNAT 不报：OUTPUT 本链、
  # 仅 OUTPUT 可达的本地代理链、已声明无人引用的死链。
  # 未声明链（样本不完整）fail-safe 照报。
  local entry
  for entry in "${entries[@]}"; do
    if [[ $entry == S ]]; then
      printf -- '-\t-\t无法判定（未闭合 comment/续行）\tpublic\n'
      continue
    fi
    if [[ $entry == Q$'\t'* ]]; then
      # 内嵌引号行（第十四轮 H1）：外部不可达的死链/仅
      # OUTPUT 可达链不报，与 DNAT 规则行同口径；其余按
      # public 无法判定报出，不报 tailnet、不消失。
      chain=${entry#*$'\t'}
      if [[ -n $chain && -z ${ext_reach[$chain]:-} ]] &&
         [[ -n ${declared[$chain]:-} || -n ${out_reach[$chain]:-} ]]; then
        continue
      fi
      printf -- '-\t-\t无法判定（引号串内嵌未转义引号）\tpublic\n'
      continue
    fi
    line=${entry#*$'\t'}
    quoted=${line%%$'\t'*} line=${line#*$'\t'}
    chain=$(printf '%s' "$line" | awk '{print $2}')
    if [[ -n $chain && -z ${ext_reach[$chain]:-} ]] &&
       [[ -n ${declared[$chain]:-} || -n ${out_reach[$chain]:-} ]]; then
      continue
    fi
    # -j DNAT/REDIRECT 锚定独立 token（第十三轮 5）：同名前缀
    # 用户链（-j DNATFOO）不是发布目标。
    [[ $line =~ (^|[[:space:]])-j[[:space:]](DNAT|REDIRECT)([[:space:]]|$) ]] || continue
    proto="-" dport="-" dest="-" daddr="" iiface="" neg_i=0 neg_d=0
    if [[ $line =~ (^|[[:space:]])-p[[:space:]](tcp|udp)([[:space:]]|$) ]]; then proto=${BASH_REMATCH[2]}; fi
    if [[ $line =~ (^|[[:space:]])--dport[[:space:]]([0-9]+(:[0-9]+)?)([[:space:]]|$) ]]; then dport=${BASH_REMATCH[2]}; fi
    # multiport --dports 与 --to/--to-port 别名形态
    # （第二十四轮低危）：报告提取此前漏这两类，
    # 端口/目标报 '-' 掩盖发布面。
    if [[ $dport == - && $line =~ (^|[[:space:]])--dports[[:space:]]([0-9]+(:[0-9]+)?(,[0-9]+(:[0-9]+)?)*)([[:space:]]|$) ]]; then dport=${BASH_REMATCH[2]}; fi
    if [[ $line =~ (^|[[:space:]])--to-destination[[:space:]]([^[:space:]]+) ]]; then dest=${BASH_REMATCH[2]}; fi
    if [[ $dest == - && $line =~ (^|[[:space:]])--to[[:space:]]([^[:space:]]+) ]]; then dest=${BASH_REMATCH[2]}; fi
    if [[ $line =~ (^|[[:space:]])--to-ports[[:space:]]([^[:space:]]+) ]]; then dest="local:${BASH_REMATCH[2]}"; fi
    if [[ $dest == - && $line =~ (^|[[:space:]])--to-port[[:space:]]([^[:space:]]+) ]]; then dest="local:${BASH_REMATCH[2]}"; fi
    # 否定匹配（审计 M4）：! -i tailscale0 / ! -d tailnet 网段恰是
    # 公网发布，绝不报 tailnet 正常。
    if [[ $line =~ (^|[[:space:]])![[:space:]]-i[[:space:]]([^[:space:]]+) ]]; then
      neg_i=1; iiface=${BASH_REMATCH[2]}
    elif [[ $line =~ (^|[[:space:]])-i[[:space:]]![[:space:]]([^[:space:]]+) ]]; then
      neg_i=1; iiface=${BASH_REMATCH[2]}
    elif [[ $line =~ (^|[[:space:]])-i[[:space:]]([^[:space:]]+) ]]; then
      iiface=${BASH_REMATCH[2]}
    fi
    if [[ $line =~ (^|[[:space:]])![[:space:]]-d[[:space:]]([^[:space:]]+) ]]; then
      neg_d=1; daddr=${BASH_REMATCH[2]}
    elif [[ $line =~ (^|[[:space:]])-d[[:space:]]![[:space:]]([^[:space:]]+) ]]; then
      neg_d=1; daddr=${BASH_REMATCH[2]}
    elif [[ $line =~ (^|[[:space:]])-d[[:space:]]([^[:space:]]+) ]]; then
      daddr=${BASH_REMATCH[2]}
    fi
    # scope：tailnet 仅当正向限定 tailscale0 入接口且目标不限定
    # 公网；只看 -d 不看入接口会假阴性（M4）。
    if ((neg_i || neg_d)); then
      scope=public
    elif [[ $iiface == tailscale0 ]]; then
      if [[ -z $daddr ]]; then
        scope=tailnet
      else
        case $(_tsm_scope_addr_class "$daddr") in
          tailnet|loopback|wildcard) scope=tailnet ;;
          *) scope=public ;;
        esac
      fi
    elif [[ -n $iiface ]]; then
      # 限定其他入接口：lo 仅本机、docker0/br 入站是容器出站
      # 回程改写不算发布，其余（eth0 等）按公网发布报。
      if [[ $iiface == lo ]]; then
        scope=loopback
      elif [[ $iiface == docker0 ]] || _tsm_is_docker_bridge "$iiface"; then
        scope=bridge
      else
        scope=public
      fi
    elif [[ -n $daddr ]]; then
      scope=$(_tsm_scope_addr_class "$daddr")
      case $scope in
        wildcard) scope=public ;;
        tailnet) scope=tailnet-dst ;;
        # 目标回环仅本机可达（外部报文 dst 为 127/8 属 martian
        # 被丢弃），本地代理形态，报正常（第九轮低危收窄）。
        loopback) scope=loopback ;;
        # 目标私网不报正常（审计 M5）：云浮动 IP 上游 NAT 到私网
        # 是常见公网发布形态，无法证明仅内网可达。
        private|bridge) scope="private-dst" ;;
      esac
    else
      scope=public
    fi
    # scope 降级且行含引号参数时降为注意（第十八轮 8）：
    # tailnet/loopback/bridge 本报正常，但限定 token 可能
    # 是 comment 同形伪造藏的，无法证明仅内网可达；标
    # -quoted 后缀交报告层报注意。public/tailnet-dst/
    # private-dst 本已注意/暴露，不再叠加。
    if [[ $quoted == 1 ]]; then
      case $scope in
        tailnet|loopback|bridge) scope="$scope-quoted" ;;
      esac
    fi
    printf '%s\t%s\t%s\t%s\n' "$proto" "$dport" "$dest" "$scope"
  done
  return 0
}

# nft icmpv6 类型集合是否全在白名单内。$1=类型文本（可带花括号/逗号）
_tsm_nft_icmp6_types_ok() { # 类型文本 [nd_allowed]
  local types=$1 nd_allowed=${2:-0} t
  types=${types//\{/} types=${types//\}/} types=${types//,/ }
  for t in $types; do
    case $t in
      destination-unreachable|packet-too-big|time-exceeded|parameter-problem) ;;
      nd-router-advert|nd-neighbor-solicit|nd-neighbor-advert|\
      router-advertisement|neighbour-solicitation|neighbour-advertisement)
        # ND 须 fe80 源限定（与生成口径对齐）
        ((nd_allowed)) || return 1 ;;
      *) return 1 ;;
    esac
  done
  [[ -n ${types//[[:space:]]/} ]]
}

_tsm_nft_input_rule_ok() {
  local rule
  rule=$(printf '%s' "$1" | tr -s ' ')
  case $rule in
    'iifname "lo" accept'|'iifname lo accept') return 0 ;;
    'iifname "tailscale0" accept'|'iifname tailscale0 accept') return 0 ;;
    'ct state established,related accept'|'ct state related,established accept') return 0 ;;
    'iifname "tailscale0" tcp dport '[0-9]*' accept'|'iifname tailscale0 tcp dport '[0-9]*' accept') return 0 ;;
    'udp sport 67 udp dport 68 accept'|'udp sport 547 udp dport 546 accept') return 0 ;;
  esac
  local types="" nd_allowed=0
  if [[ $rule =~ ^meta\ l4proto\ ipv6-icmp\ icmpv6\ type\ (.+)\ accept$ ]]; then
    types=${BASH_REMATCH[1]}
  elif [[ $rule =~ ^ip6\ saddr\ fe80::/10\ (meta\ l4proto\ ipv6-icmp\ )?icmpv6\ type\ (.+)\ accept$ ]]; then
    types=${BASH_REMATCH[2]} nd_allowed=1
  elif [[ $rule =~ ^icmpv6\ type\ (.+)\ accept$ ]]; then
    types=${BASH_REMATCH[1]}
  else
    return 1
  fi
  _tsm_nft_icmp6_types_ok "$types" "$nd_allowed"
}

_tsm_nft_forward_rule_ok() {
  local rule
  rule=$(printf '%s' "$1" | tr -s ' ')
  case $rule in
    'iifname "lo" return'|'iifname lo return') return 0 ;;
    'iifname "tailscale0" accept'|'iifname tailscale0 accept') return 0 ;;
    'ct state established,related return'|'ct state related,established return') return 0 ;;
    'iifname "tailscale0" tcp dport '[0-9]*' accept'|'iifname tailscale0 tcp dport '[0-9]*' accept') return 0 ;;
    'iifname "docker0" return'|'iifname docker0 return') return 0 ;;
  esac
  rule=${rule//\"/}
  if [[ $rule =~ ^iifname[[:space:]](br-[0-9a-f]{12})[[:space:]]return$ ]]; then
    return 0
  fi
  return 1
}

# nft input 必需集分类（第三十一轮 B1）：输出类别
# （每行一个，icmpv6 集合逐类型展开；ND 类只认
# fe80 源限定形态，与白名单同口径）。
_tsm_nft_input_rule_classes() { # 规则行
  local rule
  rule=$(printf '%s' "$1" | tr -s ' ')
  case $rule in
    'iifname "lo" accept'|'iifname lo accept')
      printf 'lo\n'; return 0 ;;
    'iifname "tailscale0" accept'|'iifname tailscale0 accept')
      printf 'tailnet\n'; return 0 ;;
    'iifname "tailscale0" tcp dport '[0-9]*' accept'|\
    'iifname tailscale0 tcp dport '[0-9]*' accept')
      local _nport=${rule##*dport }
      printf 'tailnet-port-%s\n' "${_nport%% *}"
      return 0 ;;
    'ct state established,related accept'|\
    'ct state related,established accept')
      printf 'established\n'; return 0 ;;
    'udp sport 67 udp dport 68 accept')
      printf 'dhcp4\n'; return 0 ;;
    'udp sport 547 udp dport 546 accept')
      printf 'dhcp6\n'; return 0 ;;
  esac
  local types="" nd_allowed=0 t
  if [[ $rule =~ ^meta\ l4proto\ ipv6-icmp\ icmpv6\ type\ (.+)\ accept$ ]]; then
    types=${BASH_REMATCH[1]}
  elif [[ $rule =~ ^ip6\ saddr\ fe80::/10\ (meta\ l4proto\ ipv6-icmp\ )?icmpv6\ type\ (.+)\ accept$ ]]; then
    types=${BASH_REMATCH[2]} nd_allowed=1
  elif [[ $rule =~ ^icmpv6\ type\ (.+)\ accept$ ]]; then
    types=${BASH_REMATCH[1]}
  else
    return 0
  fi
  types=${types//\{/} types=${types//\}/} types=${types//,/ }
  for t in $types; do
    case $t in
      destination-unreachable|packet-too-big|\
      time-exceeded|parameter-problem)
        printf 'icmp6-err-%s\n' "$t" ;;
      nd-router-advert|router-advertisement)
        ((nd_allowed)) && printf 'nd-router-advert\n' ;;
      nd-neighbor-solicit|neighbour-solicitation|\
      neighbor-solicitation)
        ((nd_allowed)) && printf 'nd-neighbor-solicit\n' ;;
      nd-neighbor-advert|neighbour-advertisement|\
      neighbor-advertisement)
        ((nd_allowed)) && printf 'nd-neighbor-advert\n' ;;
    esac
  done
}

# nft 规则集结构校验（纯函数）：按 table/chain 解析，只认 table inet tsm
# 内的 input/forward 链；别的表里的 policy drop 不算数。
# table inet tsm 带 flags dormant 时基链未注册、规则不求值
# （第十三轮 H1，与 hold 表 dormant 判无效同口径）：内容再
# 完整也是假锁，判锁定不完整；lock_intact 经本函数同步，
# 重应用计划在 hold 保护下删 dormant 表重建（firewall.sh）。
# $1 可选期望 Docker 网桥集，口径同 iptables 版。
tsm_audit_nft_rules_check() {
  local line trimmed cur_table="" cur_chain="" depth=0
  local table_seen=0 hold_table_seen=0 input_seen=0 forward_seen=0
  local table_dormant=0
  local input_hook="" input_policy="" forward_hook=""
  local input_tailnet=0 forward_tailnet=0 forward_last="" forward_rules=0
  local input_full=0 forward_full=0 input_ports="" forward_ports=""
  local input_drop_seen=0 forward_drop_seen=0
  local -A nft_in_classes=() nft_fwd_classes=()
  local expected_bridges=${1-__skip__} actual_bridges="" _brule
  local bad_msgs=()
  local qrc=0 suspect_active=0
  _TSM_QSTATE=""
  while IFS= read -r line; do
    # 未闭合引号/comment 续行 fail-closed（第八轮）：续行可藏
    # table/chain/规则关键词，逐行结构解析不可信。
    qrc=0
    _tsm_quote_scan_line "$line" || qrc=$?
    if ((qrc != 0)); then
      if ((suspect_active == 0)); then
        bad_msgs+=("nft 规则行含未闭合引号或 comment 续行，无法判定（fail-closed）：$(tsm_strip_ctrl "$line")")
      fi
      if ((qrc == 1)); then suspect_active=1; else suspect_active=0; fi
    else
      suspect_active=0
    fi
    line=$(tsm_strip_nft_comment "$line")
    trimmed=${line#"${line%%[![:space:]]*}"}
    trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
    [[ -n $trimmed ]] || continue
    # 引号表名/链名（第十四轮低危）：table inet "tsm" /
    # chain "input" 去引号后判定，不恒判锁定不完整。
    if ((depth == 0)) && [[ $trimmed =~ ^table[[:space:]]+([^[:space:]]+)[[:space:]]+(\"[^\"]+\"|[^[:space:]]+)[[:space:]]*\{$ ]]; then
      local table_name=${BASH_REMATCH[2]}
      table_name=${table_name#\"} table_name=${table_name%\"}
      cur_table="${BASH_REMATCH[1]} $table_name"
      [[ $cur_table == "inet tsm" ]] && table_seen=1
      [[ $cur_table == "inet tsmhold" ]] && hold_table_seen=1
      depth=1
      continue
    fi
    if ((depth == 1)) && [[ $trimmed =~ ^chain[[:space:]]+(\"[^\"]+\"|[^[:space:]]+)[[:space:]]*\{$ ]]; then
      cur_chain=${BASH_REMATCH[1]}
      cur_chain=${cur_chain#\"} cur_chain=${cur_chain%\"}
      depth=2
      if [[ $cur_table == "inet tsm" ]]; then
        case $cur_chain in
          input) input_seen=1 ;;
          forward) forward_seen=1 ;;
          *) bad_msgs+=("table inet tsm 含未知链 $cur_chain（非本项目生成）") ;;
        esac
      fi
      continue
    fi
    # 表级 flags dormant（第十三轮 H1）：只认 depth=1 的表属性
    # 行（链内 flags offload 在 depth=2 不误判）；comment 已剥，
    # 引号串里的 dormant 字样不算。tsmhold 已按残留报 BAD，
    # 此处只标记 tsm 表。
    if ((depth == 1)) && [[ $cur_table == "inet tsm" ]] &&
       [[ $trimmed =~ ^flags[[:space:]]+([a-z0-9_,[:space:]]+)\;?$ ]] &&
       [[ ${BASH_REMATCH[1]} =~ (^|[,[:space:]])dormant([,[:space:]]|$) ]]; then
      table_dormant=1
    fi
    local opens closes count_line=$trimmed
    # 深度计数前剥引号内容（第八轮低危）：log prefix 等引号串
    # 里的花括号不算结构花括号。
    [[ $count_line == *'"'* ]] && count_line=$(_tsm_strip_quoted "$count_line")
    opens=$(printf '%s' "$count_line" | tr -cd '{' | wc -c)
    closes=$(printf '%s' "$count_line" | tr -cd '}' | wc -c)
    if [[ $cur_table == "inet tsm" && $depth == 2 && -n $cur_chain && $trimmed != "}" ]]; then
      if [[ $trimmed == "type filter hook "* ]]; then
        # priority 校验（第八轮低危）：本项目链恒为 -10。真实
        # nft list 渲染 filter - 10，-y 数字形态渲染 -10，
        # 两种都认；其余 priority 可能被他人链抢先/绕过，报 BAD。
        if [[ ! $trimmed =~ priority[[:space:]]+(filter[[:space:]]*-[[:space:]]*10|-10)([[:space:]]|;|$) ]]; then
          bad_msgs+=("nft $cur_chain 链 priority 异常（应为 -10，真实渲染 filter - 10）：$trimmed")
        fi
        if [[ $cur_chain == input ]]; then
          [[ $trimmed == *"hook input"* ]] && input_hook=input
          if [[ $trimmed =~ policy[[:space:]]([a-z]+) ]]; then input_policy=${BASH_REMATCH[1]}; fi
        elif [[ $cur_chain == forward ]]; then
          [[ $trimmed == *"hook forward"* ]] && forward_hook=forward
        fi
      elif [[ $cur_chain == input ]]; then
        if [[ $trimmed == drop ]]; then
          # 裸 drop 之后规则永不生效（第三十二轮 B1，
          # 与 iptables TSM-LOCK 对称）：不计数必需集/
          # tailnet，位置错误本身报 BAD。
          input_drop_seen=1
        elif ((input_drop_seen)); then
          bad_msgs+=("nft input 放行规则位于裸 drop 之后（永不生效）：$trimmed")
        elif _tsm_nft_input_rule_ok "$trimmed"; then
          [[ $trimmed == *tailscale0* ]] && input_tailnet=1
          case $trimmed in
            'iifname "tailscale0" accept'|'iifname tailscale0 accept')
              input_full=$((input_full + 1)) ;;
            *'tcp dport '*)
              local _iport=${trimmed##*dport }
              input_ports+=" ${_iport%% *}" ;;
          esac
          local _ncls
          while IFS= read -r _ncls; do
            [[ -n $_ncls ]] && nft_in_classes[$_ncls]=1
          done <<<"$(_tsm_nft_input_rule_classes "$trimmed")"
        else
          bad_msgs+=("nft input 链含非白名单规则：$trimmed")
        fi
      elif [[ $cur_chain == forward ]]; then
        forward_rules=$((forward_rules + 1))
        if [[ $trimmed == drop ]]; then
          forward_last=drop
          forward_drop_seen=1
        elif ((forward_drop_seen)); then
          # drop 之后必需/tailnet/网桥规则永不生效
          # （第三十二轮 B1，与 iptables TSM-FWD
          # 对称）：不计数，判不完整。
          forward_last=other
          bad_msgs+=("nft forward 放行规则位于终结 drop 之后（永不生效）：$trimmed")
        elif _tsm_nft_forward_rule_ok "$trimmed"; then
          forward_last=ok
          [[ $trimmed == *tailscale0* ]] && forward_tailnet=1
          case $trimmed in
            'iifname "tailscale0" accept'|'iifname tailscale0 accept')
              forward_full=$((forward_full + 1)) ;;
            *'tcp dport '*)
              local _fport=${trimmed##*dport }
              forward_ports+=" ${_fport%% *}" ;;
          esac
          local _nfrule
          _nfrule=$(printf '%s' "$trimmed" | tr -s ' ')
          case $_nfrule in
            'iifname "lo" return'|'iifname lo return')
              nft_fwd_classes[lo]=1 ;;
            'ct state established,related return'|\
            'ct state related,established return')
              nft_fwd_classes[established]=1 ;;
          esac
          _brule=$(printf '%s' "$trimmed" | tr -s ' ')
          _brule=${_brule//\"/}
          if [[ $_brule =~ ^iifname[[:space:]](docker0|br-[0-9a-f]{12})[[:space:]]return$ ]]; then
            actual_bridges+=" ${BASH_REMATCH[1]}"
          fi
        else
          forward_last=other
          bad_msgs+=("nft forward 链含非白名单规则：$trimmed")
        fi
      fi
    fi
    depth=$((depth + opens - closes))
    if ((depth <= 1)); then cur_chain=""; fi
    if ((depth <= 0)); then cur_table=""; depth=0; fi
  done

  if ((hold_table_seen)); then
    bad_msgs+=("存在 table inet tsmhold 残留（重应用中断或未撤 hold），锁定状态不可信。运行 tvm unlock 清理，或等开机重应用完成后再审计。")
  fi
  if ((table_dormant)); then
    bad_msgs+=("table inet tsm 带 flags dormant：基链未注册、锁定规则不求值，锁定不完整（假锁）。等开机重应用在 hold 保护下删表重建，或运行 tvm unlock 后重新 lock。")
  fi
  if ((table_seen == 0)); then
    if ((${#bad_msgs[@]} > 0)); then
      local m0
      for m0 in "${bad_msgs[@]}"; do printf 'BAD\t%s\n' "$m0"; done
      return 2
    fi
    printf 'WARN\t未锁网：无 table inet tsm，公网入站未被本项目锁定。\n'
    return 1
  fi
  local bad=0 m
  if ((input_seen == 0)) || [[ $input_hook != input || $input_policy != drop ]]; then
    printf 'BAD\tnft tsm input 链缺失、hook 错误或策略非 drop，锁定不完整。\n'; bad=1
  fi
  ((input_tailnet == 1)) || { printf 'BAD\tnft input 链缺 tailscale0 放行，管理通道会被锁死。\n'; bad=1; }
  _tsm_tailnet_set_check "nft input" "$input_full" "$input_ports" || bad=1
  if ((forward_seen == 0)) || [[ $forward_hook != forward ]]; then
    printf 'BAD\tnft tsm forward 链缺失或 hook 错误，Docker 发布端口可能公网可达。\n'; bad=1
  fi
  if ((forward_rules == 0)) || [[ $forward_last != drop ]]; then
    printf 'BAD\tnft forward 链尾无终结 drop，转发锁定不完整。\n'; bad=1
  fi
  ((forward_tailnet == 1)) || { printf 'BAD\tnft forward 链缺 tailscale0 放行。\n'; bad=1; }
  _tsm_tailnet_set_check "nft forward" "$forward_full" "$forward_ports" || bad=1
  # 必需集齐全（第三十一轮 B1，nft inet 双族同表：
  # lo/established/DHCPv4/DHCPv6/ICMPv6 错误四类/
  # ND 三类 input 必备，forward lo/established 必备）。
  local _nreq
  for _nreq in lo established dhcp4 dhcp6 \
               icmp6-err-destination-unreachable \
               icmp6-err-packet-too-big \
               icmp6-err-time-exceeded \
               icmp6-err-parameter-problem \
               nd-router-advert nd-neighbor-solicit \
               nd-neighbor-advert; do
    [[ -n ${nft_in_classes[$_nreq]+x} ]] || {
      printf 'BAD\tnft input 链缺 %s 放行（必需集），锁定不完整（运行 tvm repair 重应用）。\n' "$_nreq"; bad=1; }
  done
  for _nreq in lo established; do
    [[ -n ${nft_fwd_classes[$_nreq]+x} ]] || {
      printf 'BAD\tnft forward 链缺 %s 放行（必需集），转发锁定不完整。\n' "$_nreq"; bad=1; }
  done
  if [[ $expected_bridges != __skip__ ]]; then
    _tsm_bridge_set_check "$expected_bridges" "$actual_bridges" || bad=1
  fi
  for m in "${bad_msgs[@]}"; do
    printf 'BAD\t%s\n' "$m"; bad=1
  done
  if ((bad)); then return 2; fi
  printf 'OK\tnft 锁定完整：tsm input 策略 drop 且规则全白名单，forward 终结 drop。\n'
  return 0
}

# nft DNAT/REDIRECT 解析：外部 hook 链（prerouting/input/forward/
# postrouting）及其可达 regular chain 算发布；output 链、仅
# output 可达的本地代理链、无人引用的死链不算（第九轮低危
# 收窄，与 iptables DNAT 同语义）。fwd/dup 转发/复制（第十六
# 轮）同按发布报出：dest 为 fwd:/dup: 前缀加目标 dev/addr，
# scope 按 iifname 同口径判定，报告明说转发发布。
# 输出 TSV proto/dport/dest/scope。
tsm_audit_nft_dnat_parse() {
  local with_path=${1:-}
  local line trimmed cur_table="" cur_chain="" cur_hook="" cur_map="" depth=0
  local qrc=0 suspect_active=0 stray=0 extra_depth=0 suspect_added=0
  local name rest mrest scan_src target match0 eff_trimmed
  local -a entries=() edges=() map_edges=()
  local -A chain_hook=() ext_reach=() out_reach=() map_targets=()
  local -A implicit_prefix=()
  _TSM_QSTATE=""
  while IFS= read -r line; do
    # 未闭合引号/comment 续行（第八轮）：dnat 可能藏在续行上，
    # 按 public 无法判定行输出，绝不漏报（死链/output 链内
    # 的续行在第二遍按可达性抑制）。
    qrc=0
    _tsm_quote_scan_line "$line" || qrc=$?
    if ((qrc != 0)); then
      if ((suspect_active == 0)) && [[ $cur_hook != output ]]; then
        entries+=("S"$'\t'"$cur_table/$cur_chain")
      fi
      if ((qrc == 1)); then suspect_active=1; else suspect_active=0; fi
      continue
    fi
    suspect_active=0
    # 单行内嵌未转义引号（第十四轮 H1）：log prefix/comment
    # 值含引号时渲染如 log prefix "x" iifname tailscale0 "y"
    # dnat …，游离引号 token 即 suspect，本行按无法判定/
    # public 输出，不让引号内的 iifname 伪造 tailnet scope。
    # 多行 elements 续行时初始集合深度按解析深度传入。
    stray=0 extra_depth=0 suspect_added=0
    ((depth > 2)) && extra_depth=$((depth - 2))
    _tsm_stray_quoted_suspect nft "$line" "$extra_depth" && stray=1
    line=$(tsm_strip_nft_comment "$line")
    trimmed=${line#"${line%%[![:space:]]*}"}
    trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
    if [[ -z $trimmed ]]; then
      if ((stray)); then
        entries+=("Q"$'\t'"$cur_table/$cur_chain")
      fi
      continue
    fi
    # 引号表名/链名/set/map 名去引号（第十四轮低危），
    # chain "counter" 与 jump "counter" 键名一致。
    if ((depth == 0)) && [[ $trimmed =~ ^table[[:space:]]([^[:space:]]+)[[:space:]]+(\"[^\"]+\"|[^[:space:]]+) ]]; then
      name=${BASH_REMATCH[2]}
      name=${name#\"} name=${name%\"}
      cur_table="${BASH_REMATCH[1]} $name"
      depth=1
      ((stray)) && entries+=("Q"$'\t'"$cur_table/")
      continue
    fi
    if ((depth == 1)) && [[ $trimmed =~ ^chain[[:space:]]+(\"[^\"]+\"|[^[:space:]]+)[[:space:]]*\{$ ]]; then
      cur_chain=${BASH_REMATCH[1]}; cur_hook=""; depth=2
      cur_chain=${cur_chain#\"} cur_chain=${cur_chain%\"}
      chain_hook["$cur_table/$cur_chain"]=""
      ((stray)) && entries+=("Q"$'\t'"$cur_table/$cur_chain")
      continue
    fi
    # 命名 map/set 定义（第十一轮中危 2）：elements 里的
    # jump/goto 目标是可达性边，规则以 vmap @name 引用时
    # 展开。只取每行第一个 jump 会漏匿名 vmap 第二目标与
    # 命名 vmap 全部目标，DNAT 链可达却漏报。
    if ((depth == 1)) && [[ $trimmed =~ ^(map|set)[[:space:]]+(\"[^\"]+\"|[^[:space:]]+)[[:space:]]*\{$ ]]; then
      cur_map=${BASH_REMATCH[2]}; depth=2
      cur_map=${cur_map#\"} cur_map=${cur_map%\"}
      map_targets["$cur_table/$cur_map"]=${map_targets["$cur_table/$cur_map"]:-}
      ((stray)) && entries+=("Q"$'\t'"$cur_table/$cur_map")
      continue
    fi
    local opens closes count_line=$trimmed
    [[ $count_line == *'"'* ]] && count_line=$(_tsm_strip_quoted "$count_line")
    opens=$(printf '%s' "$count_line" | tr -cd '{' | wc -c)
    closes=$(printf '%s' "$count_line" | tr -cd '}' | wc -c)
    # 扫描行剥全部引号内容（log prefix 等）：引号里的 hook/
    # jump/dnat/@name 不是语义关键词，不得劫持判定（第十二
    # 轮 8）；条目存 scope 判定行（第十三轮 5：语义 iifname
    # 去引号后剥其余引号内容，log prefix "iifname tailscale0 "
    # 不得伪造 tailnet scope）。引号 jump 目标/@引用先去
    # 引号再剥（第十四轮低危）：jump "counter" / @"counter"
    # 的边不得因引号剥空丢失、DNAT 链被判死链藏匿。
    # implicit chain 内层（第二十轮中9）：多行 jump { … }
    # 内层行深度 >2，此前只在 depth==2 收集、内层公网
    # DNAT 漏报。内层行与外层前缀（入接口/端口限定）合
    # 并判定 scope 与 dest，嵌套 implicit 逐层存前缀；
    # 单行 jump { dnat … } 本就在 depth==2 收集。
    eff_trimmed=$trimmed
    if ((depth > 2)) && [[ -n ${implicit_prefix[$depth]+x} ]]; then
      eff_trimmed="${implicit_prefix[$depth]}$trimmed"
    fi
    scan_src=$eff_trimmed
    while [[ $scan_src =~ ^(.*[^A-Za-z0-9_./\\-])?(jump|goto)([[:space:]]+)\"([A-Za-z0-9_./\\-]+)\"(.*)$ ]]; do
      scan_src="${BASH_REMATCH[1]}${BASH_REMATCH[2]}${BASH_REMATCH[3]}${BASH_REMATCH[4]}${BASH_REMATCH[5]}"
    done
    while [[ $scan_src =~ ^(.*)@\"([A-Za-z0-9_./\\-]+)\"(.*)$ ]]; do
      scan_src="${BASH_REMATCH[1]}@${BASH_REMATCH[2]}${BASH_REMATCH[3]}"
    done
    local scan_line=$scan_src
    [[ $scan_line == *'"'* ]] && scan_line=$(_tsm_strip_quoted "$scan_line")
    if ((depth >= 2)) && [[ -n $cur_chain ]] &&
       { ((depth == 2)) || [[ -n ${implicit_prefix[$depth]+x} ]]; }; then
      # hook 只从 type … hook … 行取首个（第十二轮 8）：链内
      # log prefix "hook output " 等规则行不得覆盖 chain_hook
      # 把 prerouting 链伪装成 output 链藏匿公网 DNAT。
      if ((depth == 2)) && [[ $scan_line =~ ^type[[:space:]].*[[:space:]]hook[[:space:]]([a-z]+) ]]; then
        if [[ -z $cur_hook ]]; then
          cur_hook=${BASH_REMATCH[1]}
          chain_hook["$cur_table/$cur_chain"]=$cur_hook
        fi
        if ((stray)); then
          entries+=("Q"$'\t'"$cur_table/$cur_chain")
          suspect_added=1
        fi
      else
        # 全部 jump/goto 目标（匿名 vmap 多目标逐个取）；
        # 引号链名含空格时再从原始行补收（边只多报不少报）。
        rest=$scan_line
        while [[ $rest =~ (^|[^A-Za-z0-9_./\\-])(jump|goto)[[:space:]]+([A-Za-z0-9_./\\-]+) ]]; do
          match0=${BASH_REMATCH[0]} target=${BASH_REMATCH[3]}
          edges+=("$cur_table/$cur_chain"$'\t'"$cur_table/$target")
          rest=${rest#*"$match0"}
        done
        rest=$eff_trimmed
        while [[ $rest =~ (^|[^A-Za-z0-9_./\\-])(jump|goto)[[:space:]]+\"([^\"]+)\" ]]; do
          match0=${BASH_REMATCH[0]} target=${BASH_REMATCH[3]}
          edges+=("$cur_table/$cur_chain"$'\t'"$cur_table/$target")
          rest=${rest#*"$match0"}
        done
        # 命名 map/set 引用：vmap @name / map @name，展开在解析后
        rest=$scan_line
        while [[ $rest =~ @([A-Za-z0-9_./\\-]+) ]]; do
          match0=${BASH_REMATCH[0]} target=${BASH_REMATCH[1]}
          # map 边单独存表名（第二十一轮中5）：map 名含
          # / 时不能靠剥末段反推表前缀。
          map_edges+=("$cur_table/$cur_chain"$'\t'"$cur_table"$'\t'"$target")
          rest=${rest#*"$match0"}
        done
        rest=$eff_trimmed
        while [[ $rest =~ @\"([^\"]+)\" ]]; do
          match0=${BASH_REMATCH[0]} target=${BASH_REMATCH[1]}
          map_edges+=("$cur_table/$cur_chain"$'\t'"$cur_table"$'\t'"$target")
          rest=${rest#*"$match0"}
        done
        if [[ $scan_line =~ (^|[[:space:]])(dnat|redirect)([[:space:]]|$) ]] ||
           [[ $scan_line =~ (^|[[:space:]])(fwd|dup)[[:space:]]+to[[:space:]] ]]; then
          if ((stray)); then
            entries+=("Q"$'\t'"$cur_table/$cur_chain")
          else
            entries+=("R"$'\t'"$cur_table/$cur_chain"$'\t'"$(_tsm_nft_dnat_scope_line "$eff_trimmed")")
          fi
          suspect_added=1
        elif ((stray)); then
          # 非 DNAT 的 suspect 规则行同样报无法判定：真 DNAT
          # 可能落在移位后的引号段里被剥掉（第十四轮 H1）。
          entries+=("Q"$'\t'"$cur_table/$cur_chain")
          suspect_added=1
        fi
      fi
    fi
    if ((depth >= 2)) && [[ -n $cur_map ]]; then
      mrest=$scan_line
      while [[ $mrest =~ (^|[^A-Za-z0-9_./\\-])(jump|goto)[[:space:]]+([A-Za-z0-9_./\\-]+) ]]; do
        match0=${BASH_REMATCH[0]} target=${BASH_REMATCH[3]}
        map_targets["$cur_table/$cur_map"]+=$'\t'"$target"
        mrest=${mrest#*"$match0"}
      done
      mrest=$trimmed
      while [[ $mrest =~ (^|[^A-Za-z0-9_./\\-])(jump|goto)[[:space:]]+\"([^\"]+)\" ]]; do
        match0=${BASH_REMATCH[0]} target=${BASH_REMATCH[3]}
        map_targets["$cur_table/$cur_map"]+=$'\t'"$target"
        mrest=${mrest#*"$match0"}
      done
      if ((stray && suspect_added == 0)); then
        entries+=("Q"$'\t'"$cur_table/$cur_map")
        suspect_added=1
      fi
    fi
    if ((stray && suspect_added == 0)); then
      # 表级/结构行 suspect：键名不对应已声明链，第二遍
      # fail-safe 照报无法判定。
      entries+=("Q"$'\t'"$cur_table/$cur_chain")
      suspect_added=1
    fi
    if ((opens > closes)) && [[ -n $cur_chain ]] &&
       [[ $scan_line =~ (^|[^A-Za-z0-9_@.-])(jump|goto)[[:space:]]*\{$ ]]; then
      # implicit 开启行：存外层前缀供内层行合并（见上）。
      local imp_prefix=$eff_trimmed
      imp_prefix=${imp_prefix%jump[[:space:]]*\{}
      imp_prefix=${imp_prefix%goto[[:space:]]*\{}
      implicit_prefix[$((depth + opens - closes))]=$imp_prefix
    fi
    depth=$((depth + opens - closes))
    if ((depth <= 1)); then
      cur_chain=""; cur_hook=""; cur_map=""; implicit_prefix=()
    else
      local imp_d
      for imp_d in "${!implicit_prefix[@]}"; do
        ((imp_d > depth)) && unset 'implicit_prefix[$imp_d]'
      done
    fi
    if ((depth <= 0)); then cur_table=""; depth=0; fi
  done
  # 展开命名 map/set 引用为可达性边（第十一轮中危 2）；
  # 目标以制表符分隔存，引号链名含空格不被拆碎。
  local medge mtarget mtable mname
  local -a mtargets=()
  for medge in "${map_edges[@]}"; do
    from=${medge%%$'\t'*} mtable=${medge#*$'\t'}
    mname=${mtable#*$'\t'} mtable=${mtable%%$'\t'*}
    mtargets=()
    IFS=$'\t' read -r -a mtargets <<<"${map_targets[$mtable/$mname]:-}"
    for mtarget in "${mtargets[@]}"; do
      [[ -n $mtarget ]] || continue
      edges+=("$from"$'\t'"$mtable/$mtarget")
    done
  done
  local key hook edge from to changed=1
  for key in "${!chain_hook[@]}"; do
    hook=${chain_hook[$key]}
    case $hook in
      prerouting|input|forward|postrouting|ingress) ext_reach[$key]=1 ;;
      output) out_reach[$key]=1 ;;
    esac
  done
  while ((changed)); do
    changed=0
    for edge in "${edges[@]}"; do
      from=${edge%%$'\t'*} to=${edge#*$'\t'}
      if [[ -n ${ext_reach[$from]:-} && -z ${ext_reach[$to]:-} ]]; then
        ext_reach[$to]=1 changed=1
      fi
      if [[ -n ${out_reach[$from]:-} && -z ${out_reach[$to]:-} ]]; then
        out_reach[$to]=1 changed=1
      fi
    done
  done
  local entry rest
  for entry in "${entries[@]}"; do
    rest=${entry#*$'\t'}
    key=${rest%%$'\t'*}
    # 已声明链外部不可达（死链/仅 output 可达）不报；链未知
    # （样本不完整）fail-safe 照报。
    if [[ -n ${chain_hook[$key]+x} && -z ${ext_reach[$key]:-} ]]; then
      continue
    fi
    if [[ $entry == S$'\t'* ]]; then
      printf -- '-\t-\t无法判定（未闭合 comment/续行）\tpublic'
      [[ $with_path != --with-path ]] || printf '\tunknown'
      printf '\n'
      continue
    fi
    if [[ $entry == Q$'\t'* ]]; then
      printf -- '-\t-\t无法判定（引号串内嵌未转义引号）\tpublic'
      [[ $with_path != --with-path ]] || printf '\tunknown'
      printf '\n'
      continue
    fi
    # trimmed 为 scope 判定行（引号内容已剥、语义 iifname 已
    # 去引号）；判定锚定独立 token（第十三轮 5），
    # iifname tailscale0evil 不得按 tailnet 放行。
    trimmed=${rest#*$'\t'}
    local proto="-" dport="-" dest="-" scope=public
    local iif_pos="" iif_neg=0 rest_iif="" iif_op="" iif_val="" iif_pre=""
    [[ $trimmed =~ (^|[[:space:]])(tcp|udp)[[:space:]] ]] && proto=${BASH_REMATCH[2]}
    [[ $trimmed =~ (^|[[:space:]])dport[[:space:]]([0-9]+)([[:space:]]|$) ]] && dport=${BASH_REMATCH[2]}
    if [[ $trimmed =~ (^|[[:space:]])dnat[[:space:]](ip6?[[:space:]])?to[[:space:]]([^[:space:]]+) ]]; then
      dest=${BASH_REMATCH[3]}
    fi
    if [[ $trimmed =~ (^|[[:space:]])redirect[[:space:]]to[[:space:]]:?([0-9]+) ]]; then dest="local:${BASH_REMATCH[2]}"; fi
    # fwd/dup dest（第十六轮）：fwd:addr@dev / fwd:dev /
    # dup:addr，map 目标记 fwd:@map 名（内容级目标在指纹
    # 里）；字段表达式目标记 *（第十七轮中4），不把字段
    # 名误报为地址/dev 名。
    if [[ $dest == "-" && $trimmed =~ (^|[[:space:]])(fwd|dup)[[:space:]]+to[[:space:]]+((ip6?|tcp|udp|meta|ct|ether)[[:space:]]+[A-Za-z0-9_]+|iifname|oifname)[[:space:]]+map[[:space:]]+(@[^[:space:]]+) ]]; then
      dest="${BASH_REMATCH[2]}:${BASH_REMATCH[5]}"
    elif [[ $dest == "-" && $trimmed =~ (^|[[:space:]])(fwd|dup)[[:space:]]+to[[:space:]]+(meta|ct|ether|vlan|arp|icmpv6|icmp|igmp|tcp|udp|udplite|sctp|dccp|th|ah|esp|comp|mpls)[[:space:]]+[A-Za-z0-9_-]+([[:space:]]+dev[[:space:]]+([^[:space:]]+))? ]]; then
      dest="${BASH_REMATCH[2]}:*"
      case ${BASH_REMATCH[5]:-} in
        "") ;;
        iifname|oifname|meta|ct|map|vmap) dest+="@*" ;;
        *) dest+="@${BASH_REMATCH[5]}" ;;
      esac
    elif [[ $dest == "-" && $trimmed =~ (^|[[:space:]])(fwd|dup)[[:space:]]+to[[:space:]]+ip6?[[:space:]]+(saddr|daddr|ttl|hoplimit|dscp|ecn|protocol|nexthdr|length|id|tos|version|flowlabel|checksum|hdrlength|frag-off)([[:space:]]+dev[[:space:]]+([^[:space:]]+))? ]]; then
      dest="${BASH_REMATCH[2]}:*"
      case ${BASH_REMATCH[5]:-} in
        "") ;;
        iifname|oifname|meta|ct|map|vmap) dest+="@*" ;;
        *) dest+="@${BASH_REMATCH[5]}" ;;
      esac
    elif [[ $dest == "-" && $trimmed =~ (^|[[:space:]])(fwd|dup)[[:space:]]+to[[:space:]]+(ip6?[[:space:]]+)?([^[:space:]]+)([[:space:]]+dev[[:space:]]+([^[:space:]]+))? ]]; then
      dest="${BASH_REMATCH[2]}:${BASH_REMATCH[4]}"
      case ${BASH_REMATCH[6]:-} in
        "") ;;
        iifname|oifname|meta|ct|map|vmap) dest+="@*" ;;
        *) dest+="@${BASH_REMATCH[6]}" ;;
      esac
    fi
    # iifname scope（第十七轮中8）：正向限定 eth0 等公网
    # 接口时不被 ip daddr 私网/回环/tailnet 降级，与
    # iptables -i eth0 同口径；docker0/br-* 按 bridge；
    # 集合/@引用/通配等无法证明仅内网的正向限定按
    # public。否定限定无正向安全接口收窄时同 public。
    rest_iif=$trimmed
    while [[ $rest_iif =~ (^|[[:space:]])iifname[[:space:]]+(!=|==)?[[:space:]]*([^[:space:]]+) ]]; do
      match0=${BASH_REMATCH[0]} iif_op=${BASH_REMATCH[2]:-}
      iif_val=${BASH_REMATCH[3]}
      iif_pre=${rest_iif%%"$match0"*}
      if [[ $iif_pre =~ (^|[[:space:]])(dev|to)([[:space:]]+meta)?$ ]]; then
        # dev/dnat 目标字段表达式里的 iifname 不是入接口
        # 限定，不参与 scope（第十七轮中8）。
        :
      elif [[ $iif_val == map || $iif_val == vmap ]]; then
        [[ -n $iif_pos ]] || iif_pos="__multi__"
      elif [[ $iif_op == "!=" ]]; then
        iif_neg=1
      elif [[ -z $iif_pos ]]; then
        iif_pos=$iif_val
      elif [[ $iif_pos != "$iif_val" ]]; then
        if [[ $iif_val == "*" ]]; then
          :
        elif [[ $iif_pos == "*" ]]; then
          iif_pos=$iif_val
        else
          iif_pos="__multi__"
        fi
      fi
      rest_iif=${rest_iif#*"$match0"}
    done
    if [[ -n $iif_pos ]]; then
      case $iif_pos in
        tailscale0) scope=tailnet ;;
        lo) scope=loopback ;;
        docker0) scope=bridge ;;
        br-*)
          if _tsm_is_docker_bridge "$iif_pos"; then
            scope=bridge
          else
            scope=public
          fi ;;
        *) scope=public ;;
      esac
    elif ((iif_neg)); then
      scope=public
    elif [[ $trimmed =~ (^|[[:space:]])(ip|ip6)[[:space:]]daddr[[:space:]]([^[:space:]]+) ]]; then
      case $(_tsm_scope_addr_class "${BASH_REMATCH[3]}") in
        tailnet) scope=tailnet-dst ;;
        loopback) scope=loopback ;;
        # 目标私网不报正常（审计 M5）：上游 NAT 可能公网发布
        private|bridge) scope="private-dst" ;;
        *) scope=public ;;
      esac
    fi
    # 单行 implicit chain 的 dest 可能紧贴闭合花括号
    # （jump { dnat to 203.0.113.5}，第二十轮中9）。
    if [[ $dest == *'}' && $dest != *'{'* ]]; then
      dest=${dest%\}}
      dest=${dest%;}
    fi
    printf '%s\t%s\t%s\t%s' "$proto" "$dport" "$dest" "$scope"
    if [[ $with_path == --with-path ]]; then
      if [[ $trimmed =~ (^|[[:space:]])(fwd|dup)[[:space:]]+to[[:space:]] ]]; then
        printf '\tforward'
      else
        printf '\tnat'
      fi
    fi
    printf '\n'
  done
  : "${out_reach[*]:-}"
  return 0
}

# 规则集锁定完整性（第十四轮 9）：与 DNAT 注意/暴露的合并
# rc 解耦。_TSM_AUDIT_RULES_LOCKED=1 表示至少一个后端规则集
# 锁定完整（tailscaled 41641 监听降级只看它，Docker DNAT
# 注意 rc=1 不再使降级失效）；_TSM_AUDIT_RULES_RC 为主后端
# 规则集 rc（0=完整 1=未锁/无法判定 2=锁定不完整/BAD，
# 不含 DNAT 合并结果，供 guard 一致性判定）。
_TSM_AUDIT_RULES_LOCKED=0
_TSM_AUDIT_RULES_RC=1

# 防火墙审计报告：规则集 + DNAT。采集失败报无法判定返回 1。
# $1 可选样本文件（iptables -S 输出，段以 "# nat"、"# save-filter"、
# "# save-nat" 分隔；save 段为 iptables-save -t <表> -c 第二
# 数据源，样本缺 save 段时跳过交叉校验——仅限测试样本，真实
# 采集恒采 save 且失败即无法判定，第九轮 5）。
_tsm_audit_fw_report_once() {
  printf '== 防火墙规则集审计 ==\n'
  local backend rc=0 part rules_rc=1
  _TSM_AUDIT_RULES_LOCKED=0
  _TSM_AUDIT_RULES_RC=1
  backend=$(tsm_fw_backend)
  if [[ -n ${1:-} ]]; then
    local rules nat save_filter save_nat reason
    rules=$(awk '/^# (nat|save-filter|save-nat)$/{exit} {print}' "$1")
    nat=$(awk '/^# nat$/{f=1;next} /^# save-(filter|nat)$/{f=0} f' "$1")
    save_filter=$(awk '/^# save-filter$/{f=1;next} /^# (nat|save-nat)$/{f=0} f' "$1")
    save_nat=$(awk '/^# save-nat$/{f=1;next} /^# (nat|save-filter)$/{f=0} f' "$1")
    rules_rc=0
    printf '%s\n' "$rules" | tsm_audit_fw_rules_check "$(tsm_docker_bridges | tr '\n' ' ')" || rules_rc=$?
    if [[ -n $save_filter ]]; then
      if ! reason=$(_tsm_ipt_save_crosscheck filter "$rules" "$save_filter"); then
        printf 'BAD\tfilter 表 -S 与 iptables-save 交叉校验不一致，锁定完整性无法判定（疑似平衡引号换行 comment 伪造段）：%s\n' "$reason"
        rules_rc=2
      fi
    fi
    _TSM_AUDIT_RULES_RC=$rules_rc
    ((rules_rc == 0)) && _TSM_AUDIT_RULES_LOCKED=1
    rc=$rules_rc
    part=0
    _tsm_audit_dnat_report "$nat" "$rules_rc" "$save_nat" || part=$?
    ((part > rc)) && rc=$part
    return $rc
  fi
  case $backend in
    iptables)
      # 后端已确定为 iptables 时必需二进制缺失报无法判定/BAD，
      # 不许双缺失静默报干净（审计 M6）。
      if ! tsm_have iptables; then
        printf '[无法判定] 后端为 iptables 但未找到 iptables 命令，不能证明锁定完整。\n'
        return 1
      fi
      local locked_candidate=1 checked_families=0 worst_rules_rc=0
      if declare -F tsm_ipv6_enabled >/dev/null && tsm_ipv6_enabled && ! tsm_have ip6tables; then
        printf 'BAD\t本机启用了 IPv6 但未找到 ip6tables，IPv6 入站未被锁定/无法核查。\n'
        rc=2
        locked_candidate=0
        worst_rules_rc=2
      fi
      local fam ipt rules nat save_text reason fam_rules_rc
      for fam in v4 v6; do
        if [[ $fam == v4 ]]; then ipt=iptables; else ipt=ip6tables; fi
        tsm_have "$ipt" || continue
        checked_families=$((checked_families + 1))
        printf -- '-- %s --\n' "$ipt"
        if ! rules=$(tsm_timeout 15 "$ipt" -w 5 -S 2>/dev/null); then
          printf '[无法判定] %s -S 执行失败（可能需要 root），不能证明锁定完整。\n' "$ipt"
          ((rc < 1)) && rc=1
          locked_candidate=0
          ((worst_rules_rc < 1)) && worst_rules_rc=1
          continue
        fi
        part=0
        printf '%s\n' "$rules" | tsm_audit_fw_rules_check "$(tsm_docker_bridges | tr '\n' ' ')" "$fam" || part=$?
        fam_rules_rc=$part
        # 第二数据源交叉校验（第九轮 5）：平衡引号换行 comment
        # 可在 -S 里藏伪造锁定段，save 采集失败/不一致一律
        # 无法判定并按锁定不完整处理，绝不退回单数据源报 OK。
        if ! save_text=$(_tsm_ipt_save_collect "$ipt" filter); then
          printf 'BAD\t%s-save -t filter -c 采集失败，无法交叉校验锁定完整性（不能证明无 comment 伪造段）。\n' "$ipt"
          fam_rules_rc=2
        elif ! reason=$(_tsm_ipt_save_crosscheck filter "$rules" "$save_text"); then
          printf 'BAD\t%s filter 表 -S 与 iptables-save 交叉校验不一致，锁定完整性无法判定（疑似平衡引号换行 comment 伪造段）：%s\n' "$ipt" "$reason"
          fam_rules_rc=2
        fi
        # 锁定完整性只看各族规则集（第十四轮 9）：任一族
        # 未锁/不完整/无法判定即整体不完整，DNAT 注意不影响。
        ((fam_rules_rc != 0)) && locked_candidate=0
        ((fam_rules_rc > worst_rules_rc)) && worst_rules_rc=$fam_rules_rc
        ((fam_rules_rc > rc)) && rc=$fam_rules_rc
        if nat=$(tsm_timeout 15 "$ipt" -w 5 -t nat -S 2>/dev/null); then
          if ! save_text=$(_tsm_ipt_save_collect "$ipt" nat); then
            printf '[无法判定] %s-save -t nat -c 采集失败，DNAT 发布无法交叉校验（不能证明无 comment 藏匿）。\n' "$ipt"
            ((rc < 1)) && rc=1
            save_text=""
          fi
          part=0
          _tsm_audit_dnat_report "$nat" "$fam_rules_rc" "$save_text" || part=$?
          ((part > rc)) && rc=$part
        else
          printf '[无法判定] %s -t nat -S 执行失败，DNAT 发布无法核查。\n' "$ipt"
          ((rc < 1)) && rc=1
        fi
      done
      if ((checked_families > 0 && locked_candidate)); then
        _TSM_AUDIT_RULES_LOCKED=1
        _TSM_AUDIT_RULES_RC=0
      else
        _TSM_AUDIT_RULES_LOCKED=0
        _TSM_AUDIT_RULES_RC=$worst_rules_rc
        ((_TSM_AUDIT_RULES_RC == 0)) && _TSM_AUDIT_RULES_RC=1
      fi
      ;;
    nftables)
      local ruleset collect_rc=0
      if ! tsm_have nft; then
        printf '[无法判定] 后端为 nftables 但未找到 nft 命令，不能证明锁定完整。\n'
        return 1
      fi
      # 第二数据源交叉校验（第十轮 2）：文本与 JSON 不一致/
      # JSON 不可用一律 BAD fail-closed，不退回单数据源报 OK；
      # DNAT 解析仍展示但结论按锁定不完整处理。
      _tsm_nft_collect_crosschecked || collect_rc=$?
      if ((collect_rc == 1)); then
        printf '[无法判定] %s。\n' "$_TSM_NFT_CROSSCHECK_REASON"
        return 1
      fi
      ruleset=$_TSM_NFT_RULESET
      rules_rc=0
      printf '%s\n' "$ruleset" | tsm_audit_nft_rules_check "$(tsm_docker_bridges | tr '\n' ' ')" || rules_rc=$?
      if ((collect_rc == 2)); then
        printf 'BAD\t%s，锁定完整性无法判定（不能证明无 comment 伪造/藏匿）。\n' \
          "$_TSM_NFT_CROSSCHECK_REASON"
        rules_rc=2
      fi
      _TSM_AUDIT_RULES_RC=$rules_rc
      ((rules_rc == 0)) && _TSM_AUDIT_RULES_LOCKED=1
      rc=$rules_rc
      part=0
      _tsm_audit_nft_dnat_report "$ruleset" "$rules_rc" "nft " || part=$?
      ((part > rc)) && rc=$part
      ;;
    *)
      printf '[无法判定] 未检测到 iptables/nftables。\n'
      return 1
      ;;
  esac
  return $rc
}

# $1=nat -S 文本 $2=规则集 rc $3=可选 nat save 文本（第二数据源，
# 第九轮 5：平衡引号换行 comment 可把 DNAT 藏进看似 OUTPUT 的
# 伪造行，交叉校验不一致按 public 无法判定行报）。
# $4=可选来源标签（如「另一后端（iptables）」，第十四轮 10）。
# 判定只看规则集 rc（第十四轮 9）：完整时 public DNAT 为
# 注意（解锁即暴露），不完整/未锁时为暴露；多条 public
# DNAT 不因首条注意把后续误升暴露。
_tsm_audit_dnat_report() {
  local nat=$1 rules_rc=${2:-0} label=${4:-}
  local parsed proto dport dest scope rc=0 reason
  parsed=$(printf '%s\n' "$nat" | tsm_audit_dnat_parse)
  if [[ -n ${3:-} ]] && ! reason=$(_tsm_ipt_save_crosscheck nat "$nat" "$3"); then
    local suspect_row
    suspect_row=$(printf -- '-\t-\t无法判定（nat 交叉校验不一致：%s）\tpublic' "$reason")
    parsed="${suspect_row}${parsed:+$'\n'$parsed}"
  fi
  [[ -n $parsed ]] || return 0
  while IFS=$'\t' read -r proto dport dest scope; do
    [[ -n ${proto:-} ]] || continue
    case $scope in
      public)
        if ((rules_rc == 0)); then
          printf '[注意] %sDNAT 发布 %s/%s -> %s（公网地址），当前被转发锁定挡住；解锁即暴露。\n' "$label" "$proto" "$dport" "$dest"
          ((rc < 1)) && rc=1
        else
          printf '[暴露] %sDNAT 发布 %s/%s -> %s 公网可达（转发锁定不完整或未锁网）。\n' "$label" "$proto" "$dport" "$dest"
          rc=2
        fi
        ;;
      tailnet-dst)
        printf '[注意] %sDNAT 发布 %s/%s -> %s 仅限定 tailnet 目标地址、未限定入接口，无法证明仅 tailnet 可达。\n' "$label" "$proto" "$dport" "$dest"
        ((rc < 1)) && rc=1
        ;;
      private-dst)
        printf '[注意] %sDNAT 发布 %s/%s -> %s 目标为私网地址、未限定入接口，可能是上游 NAT 公网发布，无法证明仅内网可达。\n' "$label" "$proto" "$dport" "$dest"
        ((rc < 1)) && rc=1
        ;;
      *-quoted)
        # scope 降级行含引号参数（第十八轮 8）：限定 token
        # 可能是 comment 同形伪造，降为注意不报正常。
        printf '[注意] %sDNAT 发布 %s/%s -> %s 行含引号参数，%s 限定无法证明（comment 同形伪造不可区分），不报正常。\n' "$label" "$proto" "$dport" "$dest" "$(tsm_class_label "${scope%-quoted}")"
        ((rc < 1)) && rc=1
        ;;
      *)
        printf '[正常] %sDNAT 发布 %s/%s -> %s（%s）\n' "$label" "$proto" "$dport" "$dest" "$(tsm_class_label "$scope")"
        ;;
    esac
  done <<<"$parsed"
  return $rc
}

# nft DNAT 发布报告：$1=ruleset 文本 $2=规则集 rc
# $3=来源标签（主后端「nft 」/另一后端「另一后端（nftables）」）。
# 完整锁定时 public DNAT 为注意（解锁即暴露），多条
# public DNAT 不误升暴露。fwd/dup 可能绕过 INPUT/FORWARD，
# 保留暴露；无法解析的发布规则不据锁定完整性宣称已阻断。
_tsm_audit_nft_dnat_report() {
  local ruleset=$1 rules_rc=${2:-0} label=${3:-nft }
  local parsed proto dport dest scope path rc=0 kind pub_note
  parsed=$(printf '%s\n' "$ruleset" | tsm_audit_nft_dnat_parse --with-path)
  [[ -n $parsed ]] || return 0
  while IFS=$'\t' read -r proto dport dest scope path; do
    [[ -n ${proto:-} ]] || continue
    kind="DNAT 发布" pub_note="（公网地址）"
    case $dest in fwd:*|dup:*) kind="转发发布" pub_note="" ;; esac
    [[ $path != forward ]] || { kind="转发发布"; pub_note=""; }
    case $scope in
      public)
        if [[ $path == unknown ]]; then
          printf '[无法判定] %s发布规则 %s，不能证明流量经过 INPUT/FORWARD 锁定规则。\n' "$label" "$dest"
          ((rc < 1)) && rc=1
        elif ((rules_rc == 0)) && [[ $path == forward ]]; then
          printf '[暴露] %s%s %s/%s -> %s，fwd/dup 可能绕过 INPUT/FORWARD，不能证明公网转发已被锁定阻断。\n' \
            "$label" "$kind" "$proto" "$dport" "$dest"
          rc=2
        elif ((rules_rc == 0)); then
          printf '[注意] %s%s %s/%s -> %s%s，当前被转发锁定挡住；解锁即暴露。\n' \
            "$label" "$kind" "$proto" "$dport" "$dest" "$pub_note"
          ((rc < 1)) && rc=1
        else
          printf '[暴露] %s%s %s/%s -> %s 公网可达（转发锁定不完整或未锁网）。\n' \
            "$label" "$kind" "$proto" "$dport" "$dest"
          rc=2
        fi
        ;;
      tailnet-dst)
        printf '[注意] %s%s %s/%s -> %s 仅限定 tailnet 目标地址、未限定入接口，无法证明仅 tailnet 可达。\n' \
          "$label" "$kind" "$proto" "$dport" "$dest"
        ((rc < 1)) && rc=1
        ;;
      private-dst)
        printf '[注意] %s%s %s/%s -> %s 目标为私网地址、未限定入接口，可能是上游 NAT 公网发布，无法证明仅内网可达。\n' \
          "$label" "$kind" "$proto" "$dport" "$dest"
        ((rc < 1)) && rc=1
        ;;
      *)
        printf '[正常] %s%s %s/%s -> %s（%s）\n' \
          "$label" "$kind" "$proto" "$dport" "$dest" "$(tsm_class_label "$scope")"
        ;;
    esac
  done <<<"$parsed"
  return $rc
}

# 跨后端 foreign DNAT 补查（第十四轮 10）：另一后端无 TSM
# 残留时此前整段跳过，foreign DNAT（Docker/他人发布规则）
# 解锁即暴露却不报。此处只查 DNAT、不合并另一后端未锁
# WARN（另一后端未锁本身正常）；判定按主后端规则集完整性：
# 锁定完整时 public DNAT 为注意（解锁即暴露），未锁/不完整
# 时为暴露。采集/交叉校验失败按无法判定 rc>=1 明说，不
# 报干净；nft 侧文本+JSON 交叉校验不一致时仍展示文本解析
# 结果并明说不能证明无藏匿（不因未用后端恒红 BAD）。
# $1=另一后端 $2=主后端锁定完整(0/1)。
_tsm_audit_foreign_dnat_report() {
  local other=$1 locked=${2:-0} rc=0 part=0 dnat_rules_rc=1
  ((locked)) && dnat_rules_rc=0
  case $other in
    nftables)
      local collect_rc=0
      _tsm_nft_collect_crosschecked || collect_rc=$?
      if ((collect_rc == 1)); then
        printf '[无法判定] 另一后端（nftables）DNAT 发布无法核查：%s。\n' \
          "$_TSM_NFT_CROSSCHECK_REASON"
        return 1
      fi
      if ((collect_rc == 2)); then
        printf '[无法判定] 另一后端（nftables）DNAT 发布无法交叉校验：%s；以下为文本解析结果，不能证明无藏匿。\n' \
          "$_TSM_NFT_CROSSCHECK_REASON"
        rc=1
      fi
      part=0
      _tsm_audit_nft_dnat_report "$_TSM_NFT_RULESET" "$dnat_rules_rc" \
        "另一后端（nftables）" || part=$?
      ((part > rc)) && rc=$part
      ;;
    iptables)
      local fam ipt nat save_text
      if declare -F tsm_ipv6_enabled >/dev/null && tsm_ipv6_enabled &&
         ! tsm_have ip6tables; then
        printf '[无法判定] 本机启用了 IPv6 但未找到 ip6tables，另一后端（iptables）IPv6 DNAT 发布无法核查。\n'
        rc=1
      fi
      for fam in v4 v6; do
        if [[ $fam == v4 ]]; then ipt=iptables; else ipt=ip6tables; fi
        tsm_have "$ipt" || continue
        if ! nat=$(tsm_timeout 15 "$ipt" -w 5 -t nat -S 2>/dev/null); then
          printf '[无法判定] %s -t nat -S 执行失败，另一后端（iptables）DNAT 发布无法核查。\n' "$ipt"
          ((rc < 1)) && rc=1
          continue
        fi
        if ! save_text=$(_tsm_ipt_save_collect "$ipt" nat); then
          printf '[无法判定] %s-save -t nat -c 采集失败，另一后端（iptables）DNAT 发布无法交叉校验（不能证明无 comment 藏匿）。\n' "$ipt"
          ((rc < 1)) && rc=1
          save_text=""
        fi
        part=0
        _tsm_audit_dnat_report "$nat" "$dnat_rules_rc" "$save_text" \
          "另一后端（iptables）" || part=$?
        ((part > rc)) && rc=$part
      done
      ;;
    *) return 1 ;;
  esac
  return $rc
}

# 双后端残留互查（审计 M6）：backend=auto 时主后端未锁不代表
# 另一后端无锁定残留（状态/快照丢失后 nft 锁定曾被报干净）。
# 另一后端有 TSM 残留时一并审计并合并退出码；无残留时补查
# foreign DNAT（第十四轮 10）。
tsm_audit_fw_report() {
  local rc=0 primary_locked=0 primary_rules_rc=1
  _tsm_audit_fw_report_once "$@" || rc=$?
  primary_locked=${_TSM_AUDIT_RULES_LOCKED:-0}
  primary_rules_rc=${_TSM_AUDIT_RULES_RC:-1}
  if [[ -n ${1:-} || -n ${_TSM_AUDIT_SECONDARY:-} ]]; then
    return $rc
  fi
  local primary other residual_rc=0 part=0
  primary=$(tsm_fw_backend)
  # 显式指定后端时也查另一后端残留（审计 M6）：指定 iptables
  # 不代表 nft 无锁定残留。
  case $primary in
    iptables) other=nftables ;;
    nftables) other=iptables ;;
    *) return $rc ;;
  esac
  declare -F tsm_fw_residual_present >/dev/null || return $rc
  # 另一后端二进制缺失按无法判定（第八轮）：内核里可能仍有该
  # 后端锁定残留/DNAT（工具被卸载不等于规则消失），缺失时
  # 明说无法核查、rc 至少 1，绝不报干净（双工具缺失口径
  # 不变，第十四轮 10）。
  if [[ $other == nftables ]] && ! tsm_have nft; then
    printf '[无法判定] 未找到 nft 命令，无法核查另一后端（nftables）是否有 TSM 残留或 DNAT 发布，不能证明无残留。\n'
    ((rc < 1)) && rc=1
    return $rc
  fi
  if [[ $other == iptables ]] && ! tsm_have iptables; then
    printf '[无法判定] 未找到 iptables 命令，无法核查另一后端（iptables）是否有 TSM 残留或 DNAT 发布，不能证明无残留。\n'
    ((rc < 1)) && rc=1
    return $rc
  fi
  tsm_fw_residual_present "$other" || residual_rc=$?
  if ((residual_rc == 0 || residual_rc == 3)); then
    printf '\n-- 另一后端（%s）存在 TSM 残留，一并审计 --\n' "$other"
    local saved_backend=${TSM_FW_BACKEND:-auto} secondary_locked=0
    part=0
    TSM_FW_BACKEND=$other
    _TSM_AUDIT_SECONDARY=1 _tsm_audit_fw_report_once || part=$?
    TSM_FW_BACKEND=$saved_backend
    secondary_locked=${_TSM_AUDIT_RULES_LOCKED:-0}
    # 锁定完整性任一后端成立即成立（第十四轮 9）：主后端
    # 完整时另一后端残留/DNAT 注意不使 41641 降级失效；
    # 主后端未锁但另一后端完整时同样降级。主后端规则 rc
    # 保留供 guard 判定，不被另一后端覆盖。
    if ((primary_locked || secondary_locked)); then
      _TSM_AUDIT_RULES_LOCKED=1
    else
      _TSM_AUDIT_RULES_LOCKED=0
    fi
    _TSM_AUDIT_RULES_RC=$primary_rules_rc
    if ((part == 0 && rc == 1)); then
      # 主后端未锁但另一后端锁定完整：以锁定完整为准
      rc=0
    elif ((part > rc)); then
      rc=$part
    fi
  else
    if ((residual_rc == 2)); then
      printf '[注意] 无法判定另一后端（%s）是否有 TSM 残留（查询失败或规则含未闭合 comment）。\n' "$other"
      ((rc < 1)) && rc=1
    fi
    # 无 TSM 残留（或残留无法判定）时补查 foreign DNAT
    # （第十四轮 10）：解锁即暴露的发布规则不因无 TSM 表
    # 被跳过。锁定完整性仍只看主后端规则集。
    part=0
    _tsm_audit_foreign_dnat_report "$other" "$primary_locked" || part=$?
    ((part > rc)) && rc=$part
    _TSM_AUDIT_RULES_LOCKED=$primary_locked
    _TSM_AUDIT_RULES_RC=$primary_rules_rc
  fi
  return $rc
}

# 综合审计：先判定规则集（供 tailscaled 监听降级），再打印监听+规则集。
# guard 状态 confirmed 但规则集不完整时明确报状态与规则不一致。
# 锁定完整性与 DNAT 注意解耦（第十四轮 9）：locked 只看
# 规则集是否完整（_TSM_AUDIT_RULES_LOCKED），锁定完整 +
# Docker DNAT 注意（fw_rc=1）时 41641 仍降为注意，不恒报
# 暴露。fw 报告经临时文件捕获而非命令替换子 shell，使
# locked 全局能传回本函数；mktemp 失败时回退旧捕获并按
# fw_rc 保守判定。guard 一致性同样只看规则集 rc，DNAT
# 注意不触发 confirmed 不一致误报。
# 共存报告（第二十九轮中危 5）：检出降级注意；
# 未检出也明说覆盖边界不降级——未检出不证明无
# 共存（改名/自定义 unit、脚本/cron 重载、停用
# 残留规则、其他 nft base chain、云外层防火墙
# 均不在名单覆盖内）。
_tsm_audit_coexist_report() {
  local managers=""
  managers=$(_tsm_foreign_fw_managers)
  if [[ -n $managers ]]; then
    printf '\n[注意] 检测到异类防火墙/虚拟化管理器共存（%s）：其规则重载可能覆盖或重排锁定规则（nftables.service 开机加载配置常含 flush），input 链可能 DROP tailnet 流量；audit 不查其链内容。共存前请在测试机验证，或停用后锁网。\n' \
      "$managers"
    return 1
  fi
  printf '\n[提示] 未检出已知异类防火墙管理器共存（名单：ufw/firewalld/nftables.service/shorewall/ferm/fail2ban/Podman/libvirt，按二进制与 unit 状态判定，不查其链内容）；改名/自定义 unit、脚本或 cron/timer 重载、已停用但残留的规则、其他 nft base chain、云/宿主机外层防火墙不在覆盖内，未检出不证明无共存。\n'
  return 0
}

tsm_audit_report() {
  local rc=0 part fw_out="" fw_rc=0 locked=0 rules_rc=1 fw_tmp=""
  _TSM_AUDIT_RULES_LOCKED=0
  _TSM_AUDIT_RULES_RC=1
  if [[ -n ${2:-} || -z ${1:-} ]]; then
    fw_tmp=$(mktemp 2>/dev/null) || fw_tmp=""
    if [[ -n $fw_tmp ]]; then
      if [[ -n ${2:-} ]]; then
        tsm_audit_fw_report "$2" >"$fw_tmp" || fw_rc=$?
      else
        tsm_audit_fw_report >"$fw_tmp" || fw_rc=$?
      fi
      fw_out=$(cat "$fw_tmp")
      rm -f "$fw_tmp"
      locked=${_TSM_AUDIT_RULES_LOCKED:-0}
      rules_rc=${_TSM_AUDIT_RULES_RC:-1}
    else
      if [[ -n ${2:-} ]]; then
        fw_out=$(tsm_audit_fw_report "$2") || fw_rc=$?
      else
        fw_out=$(tsm_audit_fw_report) || fw_rc=$?
      fi
      ((fw_rc == 0)) && locked=1
      rules_rc=$fw_rc
    fi
  fi
  tsm_audit_listen_report "${1:-}" "$locked" || { part=$?; ((part > rc)) && rc=$part; }
  if [[ -n $fw_out ]]; then
    echo
    printf '%s\n' "$fw_out"
    ((fw_rc > rc)) && rc=$fw_rc
    if [[ -z ${1:-} && -z ${2:-} ]] && declare -F tsm_guard_audit_check >/dev/null; then
      local guard_rc=1
      if ((rules_rc == 2)); then
        guard_rc=2
      elif ((locked)); then
        guard_rc=0
      fi
      part=0
      tsm_guard_audit_check "$guard_rc" || part=$?
      ((part > rc)) && rc=$part
    fi
  fi
  # 共存复检（第二十八轮中危）：异类防火墙管理器
  # 此前只在 lock 前警告，audit 全绿掩盖共存风险
  # （nftables.service 开机 flush、fail2ban/shorewall/
  # ferm 重载覆盖、ufw/firewalld 链 DROP tailnet）。
  # 全量 audit 明说并降级退出码；只报在场不查其链。
  if [[ -z ${1:-} && -z ${2:-} ]] &&
     declare -F _tsm_foreign_fw_managers >/dev/null; then
    part=0
    _tsm_audit_coexist_report || part=$?
    ((part > rc)) && rc=$part
  fi
  return $rc
}
