# shellcheck shell=bash
# 防火墙锁网：后端检测、规则计划生成（纯函数，可 dry-run/测试）、
# 快照/应用/恢复。所有权划分：本项目拥有 INPUT 默认策略、tailscale0
# 放行与转发锁定（DOCKER-USER 中的 TSM-FWD）；vhm 拥有服务级规则。
#
# 锁网语义（审计 H1/H2 修复）：
# - INPUT 第 1 位跳 TSM-LOCK，链内放行 lo/established/tailscale0/
#   DHCP/ICMPv6 必需类型，链尾终结 DROP——存量 INPUT ACCEPT 规则
#   被遮蔽，不再构成假锁。
# - FORWARD 经 DOCKER-USER 跳 TSM-FWD：tailnet 入站与 established
#   放行，容器网桥出站 RETURN 交回 Docker 规则，其余 DROP，
#   Docker 发布端口（DNAT+FORWARD）公网不可达。
# - 恢复只撤销本项目改动（删自有链与跳转、恢复 INPUT 策略），
#   不全量覆盖，锁网期间他人新增规则（fail2ban/Docker/vhm）保留。
# 由 tvm-common.sh 加载。

# tsm_fw_backend -> iptables|nftables|none
tsm_fw_backend() {
  case ${TSM_FW_BACKEND:-auto} in
    iptables|nftables) echo "$TSM_FW_BACKEND"; return ;;
  esac
  if tsm_have iptables; then echo iptables
  elif tsm_have nft; then echo nftables
  else echo none; fi
}

# Docker 自定义网络网桥枚举（第二十五轮中危 5）：只认
# br-<12 位小写十六进制>（Docker 网桥命名形态），此前
# br-+ / br-* 通配会放行任意 br- 前缀接口（他人自建
# 网桥/伪造接口名同样 RETURN/ACCEPT）。iptables/nft
# 通配无法表达长度约束，改为锁网时枚举现存网桥逐条
# 生成规则；锁后新建的 Docker 网络网桥不在放行集内，
# 其转发被 DROP（fail-closed），tvm repair 重应用可
# 纳入。测试模式可用 TSM_DOCKER_BRIDGES 注入夹具，
# 注入值同样逐个过形态校验。
tsm_docker_bridges() {
  local name path
  if tsm_test_mode && [[ -n ${TSM_DOCKER_BRIDGES:-} ]]; then
    for name in $TSM_DOCKER_BRIDGES; do
      [[ $name =~ ^br-[0-9a-f]{12}$ ]] && printf '%s\n' "$name"
    done
    return 0
  fi
  for path in /sys/class/net/br-*; do
    [[ -e $path ]] || continue
    name=${path##*/}
    [[ $name =~ ^br-[0-9a-f]{12}$ ]] && printf '%s\n' "$name"
  done
  return 0
}

# 自定义名网桥枚举（第二十七轮中危 6）：Docker 网络
# 用 com.docker.network.bridge.name 指定自定义名
# （mybr0 等）时接口不是 br-<12hex>，不在放行集内、
# 转发被 DROP（fail-closed），此前无任何提示，用户
# 只看到容器断网。枚举全部 bridge 接口中未被识别
# 者（docker0/br-<12hex> 之外）供 lock 警告给出路：
# 不自动放行任意网桥（伪造接口名同样可冒充），
# 出路是重建网络去掉自定义名让 Docker 分配
# br-<12hex> 后 tvm repair 纳入，或接受该网络
# 转发被锁。测试模式可用 TSM_CUSTOM_BRIDGES 注入。
tsm_custom_bridges() {
  local name path
  if tsm_test_mode && [[ -n ${TSM_CUSTOM_BRIDGES+x} ]]; then
    for name in $TSM_CUSTOM_BRIDGES; do
      [[ $name =~ ^[A-Za-z0-9_.-]+$ ]] &&
        printf '%s\n' "$name"
    done
    return 0
  fi
  for path in /sys/class/net/*; do
    [[ -d $path/bridge ]] || continue
    name=${path##*/}
    case $name in
      docker0|lo|tailscale0|virbr*|podman*|cni-podman*)
        continue ;;
    esac
    [[ $name =~ ^br-[0-9a-f]{12}$ ]] && continue
    printf '%s\n' "$name"
  done
  return 0
}

# 删除含引号参数的自有跳转行计划行（第十八轮 8 + 第十九
# 轮 6）：comment 同形伪造/合法带 comment 的 -A INPUT -j
# TSM-LOCK 等关键行审计判 BAD 且不计数（audit.sh），精确
# -C/-D 删不掉带 comment 的行，不按位置删除则重应用后仍
# BAD 恒假。只删剥 comment 段后与自有跳转逐字相等且原始
# 行含引号的行（真跳转带 comment 与 match-only 伪造行同
# 形，一并删后由计划重插无引号跳转；hold 两跳删后不重插，
# 见撤 hold）；其余他人规则不碰。-S 首行是策略/链声明，
# 规则号 = 行号-1；链不存在时 -S 失败、位置为空跳过
# （DOCKER-USER 由计划先建，见调用处顺序）。双引号
# comment 剥除认转义引号（第二十轮中11）：
# --comment "a\"b" 旧正则 "[^"]*" 在转义处截断残留未删，
# 五跳（LOCK/DU/FWD/hold 两跳）同楔；改
# "([^"\\]|\\.)*" 后整段剥除。
_tsm_fw_delete_quoted_jump_line() { # ipt 父链 目标链
  printf 'while _tsm_pos=$(%s -w 5 -S %s 2>/dev/null | awk %s); [ -n "$_tsm_pos" ]; do %s -w 5 -D %s "$_tsm_pos" || return 1; done\n' \
    "$1" "$2" \
    "'NR>1 { line=\$0; q=sprintf(\"%c\",39); if (index(line,\"\\\"\")==0 && index(line,q)==0) next; gsub(/ -m comment --comment \"([^\"\\\\]|\\\\.)*\"/,\"\",line); gsub(/ --comment \"([^\"\\\\]|\\\\.)*\"/,\"\",line); pat=\" -m comment --comment \" q \"[^\" q \"]*\" q; gsub(pat,\"\",line); pat=\" --comment \" q \"[^\" q \"]*\" q; gsub(pat,\"\",line); if (line==\"-A $2 -j $3\") { print NR-1; exit } }'" \
    "$1" "$2"
}

# tailnet 放行规则行（第四十一轮白名单维度）：生效
# 集为空生成旧形态全端口行；非空逐端口 TCP 行。
# $1=iptables|ip6tables|nft $2=链（TSM-LOCK/TSM-FWD/
# input/forward）
_tsm_fw_tailnet_rules() {
  local kind=$1 chain=$2 ports port
  # 读路径校验失败不生成规则（第四十五轮追加1）：
  # 伪造集 token 不得拼进 eval 计划行。
  ports=$(tsm_tailnet_ports_effective) || return 1
  if [[ -z $ports ]]; then
    case $kind in
      nft) printf 'nft add rule inet tsm %s iifname "tailscale0" accept\n' "$chain" ;;
      *) printf '%s -w 5 -A %s -i tailscale0 -j ACCEPT\n' "$kind" "$chain" ;;
    esac
    return 0
  fi
  for port in $ports; do
    case $kind in
      nft) printf 'nft add rule inet tsm %s iifname "tailscale0" tcp dport %s accept\n' "$chain" "$port" ;;
      *) printf '%s -w 5 -A %s -i tailscale0 -p tcp --dport %s -j ACCEPT\n' "$kind" "$chain" "$port" ;;
    esac
  done
}

# 单个地址族的 iptables 锁网计划。$1=iptables|ip6tables
_tsm_fw_plan_ipt_family() {
  local ipt=$1
  cat <<EOF
$ipt -w 5 -N TSM-LOCK 2>/dev/null || $ipt -w 5 -F TSM-LOCK
$ipt -w 5 -A TSM-LOCK -i lo -j ACCEPT
$ipt -w 5 -A TSM-LOCK -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
EOF
  _tsm_fw_tailnet_rules "$ipt" TSM-LOCK || return 1
  if [[ $ipt == iptables ]]; then
    echo "$ipt -w 5 -A TSM-LOCK -p udp --sport 67 --dport 68 -j ACCEPT"
  else
    cat <<EOF
$ipt -w 5 -A TSM-LOCK -p udp --sport 547 --dport 546 -j ACCEPT
$ipt -w 5 -A TSM-LOCK -p ipv6-icmp --icmpv6-type destination-unreachable -j ACCEPT
$ipt -w 5 -A TSM-LOCK -p ipv6-icmp --icmpv6-type packet-too-big -j ACCEPT
$ipt -w 5 -A TSM-LOCK -p ipv6-icmp --icmpv6-type time-exceeded -j ACCEPT
$ipt -w 5 -A TSM-LOCK -p ipv6-icmp --icmpv6-type parameter-problem -j ACCEPT
$ipt -w 5 -A TSM-LOCK -s fe80::/10 -p ipv6-icmp --icmpv6-type router-advertisement -j ACCEPT
$ipt -w 5 -A TSM-LOCK -s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-solicitation -j ACCEPT
$ipt -w 5 -A TSM-LOCK -s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-advertisement -j ACCEPT
EOF
  fi
  cat <<EOF
$ipt -w 5 -A TSM-LOCK -j DROP
EOF
  _tsm_fw_delete_quoted_jump_line "$ipt" INPUT TSM-LOCK
  cat <<EOF
while $ipt -w 5 -C INPUT -j TSM-LOCK 2>/dev/null; do $ipt -w 5 -D INPUT -j TSM-LOCK || return 1; done
$ipt -w 5 -I INPUT 1 -j TSM-LOCK
$ipt -w 5 -P INPUT DROP
$ipt -w 5 -N DOCKER-USER 2>/dev/null || $ipt -w 5 -S DOCKER-USER >/dev/null
EOF
  _tsm_fw_delete_quoted_jump_line "$ipt" FORWARD DOCKER-USER
  cat <<EOF
while $ipt -w 5 -C FORWARD -j DOCKER-USER 2>/dev/null; do $ipt -w 5 -D FORWARD -j DOCKER-USER || return 1; done
$ipt -w 5 -I FORWARD 1 -j DOCKER-USER
$ipt -w 5 -N TSM-FWD 2>/dev/null || $ipt -w 5 -F TSM-FWD
$ipt -w 5 -A TSM-FWD -i lo -j ACCEPT
$ipt -w 5 -A TSM-FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
EOF
  _tsm_fw_tailnet_rules "$ipt" TSM-FWD || return 1
  cat <<EOF
$ipt -w 5 -A TSM-FWD -i docker0 -j RETURN
EOF
  local _br
  while IFS= read -r _br; do
    [[ -n $_br ]] && echo "$ipt -w 5 -A TSM-FWD -i $_br -j RETURN"
  done <<<"$(tsm_docker_bridges)"
  cat <<EOF
$ipt -w 5 -A TSM-FWD -j DROP
EOF
  _tsm_fw_delete_quoted_jump_line "$ipt" DOCKER-USER TSM-FWD
  cat <<EOF
while $ipt -w 5 -C DOCKER-USER -j TSM-FWD 2>/dev/null; do $ipt -w 5 -D DOCKER-USER -j TSM-FWD || return 1; done
$ipt -w 5 -I DOCKER-USER 1 -j TSM-FWD
EOF
}

# tsm_fw_plan 后端：打印锁网将执行的命令（每行一条），不执行。
# 不开 UDP 41641：Tailscale 无入站端口也能经 DERP 中继工作，
# 直连优化与零端口目标冲突时优先零端口（文档注明取舍）。
tsm_fw_plan() {
  local backend=$1
  case $backend in
    iptables)
      _tsm_fw_plan_ipt_family iptables || return 1
      if tsm_have ip6tables; then
        _tsm_fw_plan_ipt_family ip6tables || return 1
      elif tsm_ipv6_enabled; then
        echo '# 警告：本机启用了 IPv6 但无 ip6tables，IPv6 入站无法锁定，tvm lock 将拒绝执行。'
      fi
      ;;
    nftables)
      # nft add table 不带 flags 即重新激活 dormant 表
      # （nft(8) 手册示例，第十三轮 H1）；重应用路径已在
      # hold 罩护下先删 dormant 表，此处为新建/双保险。
      cat <<'EOF'
nft add table inet tsm
nft 'add chain inet tsm input { type filter hook input priority -10; policy drop; }'
nft flush chain inet tsm input
nft add rule inet tsm input iifname "lo" accept
nft add rule inet tsm input ct state established,related accept
EOF
      _tsm_fw_tailnet_rules nft input || return 1
      cat <<'EOF'
nft add rule inet tsm input udp sport 67 udp dport 68 accept
nft add rule inet tsm input udp sport 547 udp dport 546 accept
nft add rule inet tsm input meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
nft add rule inet tsm input ip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
nft 'add chain inet tsm forward { type filter hook forward priority -10; policy accept; }'
nft flush chain inet tsm forward
nft add rule inet tsm forward iifname "lo" return
nft add rule inet tsm forward ct state established,related return
EOF
      _tsm_fw_tailnet_rules nft forward || return 1
      cat <<'EOF'
nft add rule inet tsm forward iifname "docker0" return
EOF
      local _br
      while IFS= read -r _br; do
        [[ -n $_br ]] &&
          echo "nft add rule inet tsm forward iifname \"$_br\" return"
      done <<<"$(tsm_docker_bridges)"
      cat <<'EOF'
nft add rule inet tsm forward drop
EOF
      ;;
    *)
      printf '错误：未检测到 iptables 或 nftables，无法锁网。请先安装其一，或在配置中指定 TSM_FW_BACKEND。\n' >&2
      return 1
      ;;
  esac
  return 0
}

# hold 链内容白名单正则（复用校验用，审计 M2）：残留 hold 只有
# 跳转在首位、内容全白名单、终结 DROP 收尾、含 tailscale0 放行
# 才可复用；否则重建，坏 hold 不许被当兜底。
_tsm_fw_hold_whitelist() { # iptables|ip6tables 链名
  local ipt=$1 chain=$2
  if [[ $chain == TSM-HOLD-FWD ]]; then
    printf '%s' '^-N TSM-HOLD-FWD$|^-A TSM-HOLD-FWD (-i lo|-i tailscale0|-i docker0|-i br-[0-9a-f]{12}) -j ACCEPT$|^-A TSM-HOLD-FWD -m (conntrack --ctstate|state --state) (ESTABLISHED,RELATED|RELATED,ESTABLISHED) -j ACCEPT$|^-A TSM-HOLD-FWD -j DROP$'
  elif [[ $ipt == iptables ]]; then
    printf '%s' '^-N TSM-HOLD$|^-A TSM-HOLD (-i lo|-i tailscale0) -j ACCEPT$|^-A TSM-HOLD -m (conntrack --ctstate|state --state) (ESTABLISHED,RELATED|RELATED,ESTABLISHED) -j ACCEPT$|^-A TSM-HOLD -p udp( -m udp)? --sport 67 --dport 68 -j ACCEPT$|^-A TSM-HOLD -j DROP$'
  else
    printf '%s' '^-N TSM-HOLD$|^-A TSM-HOLD (-i lo|-i tailscale0) -j ACCEPT$|^-A TSM-HOLD -m (conntrack --ctstate|state --state) (ESTABLISHED,RELATED|RELATED,ESTABLISHED) -j ACCEPT$|^-A TSM-HOLD -p udp( -m udp)? --sport 547 --dport 546 -j ACCEPT$|^-A TSM-HOLD (-s fe80::/10 )?-p ipv6-icmp( -m icmp6)? --icmpv6-type (destination-unreachable|packet-too-big|time-exceeded|parameter-problem|1|2|3|4) -j ACCEPT$|^-A TSM-HOLD -s fe80::/10 -p ipv6-icmp( -m icmp6)? --icmpv6-type (router-advertisement|neighbour-solicitation|neighbour-advertisement|neighbor-solicitation|neighbor-advertisement|134|135|136) -j ACCEPT$|^-A TSM-HOLD -j DROP$'
  fi
}

# 单条 hold 链确保行：校验通过复用；否则重建。重建先立终结 DROP
# 再逐条插到链首（fail-closed），最后把跳转移到父链首位。全部
# && 串联，任一步失败整行失败（审计 M1，不许 ; 掩盖中途失败）。
# 坏 hold 修复期间 flush 到 DROP 落地之间有极短窗口，坏 hold 本身
# 已不构成保护，audit 会把 hold 残留报红提示先处理。
_tsm_fw_hold_line() { # ipt 父链 hold链 额外规则(逆序,|分隔,可空)
  local ipt=$1 parent=$2 chain=$3 extras=$4
  local whitelist insert_cmds="" rule
  whitelist=$(_tsm_fw_hold_whitelist "$ipt" "$chain")
  if [[ -n $extras ]]; then
    local IFS='|'
    for rule in $extras; do
      insert_cmds+=" && $ipt -w 5 -I $chain 1 $rule"
    done
    unset IFS
  fi
  # hold 网桥集精确比对（第二十七轮中危 7）：复用
  # 条件除形态白名单外，TSM-HOLD-FWD 的网桥 ACCEPT
  # 集须与当前期望集（docker0+现存 br 网桥）精确
  # 相等，与 lock/confirm 同口径——旧 hold 含已消失
  # 网桥 ACCEPT（旧名复用绕过）或缺新网桥（hold 期间
  # 容器转发被 DROP）都不复用，走重建。期望集由
  # extras 中的网桥规则导出。
  local bridge_cond="" rendered
  if [[ $chain == TSM-HOLD-FWD ]]; then
    local expected_bridges="" _r _iface
    local IFS='|'
    for _r in $extras; do
      case $_r in
        "-i "*" -j ACCEPT")
          _iface=${_r#-i }
          _iface=${_iface% -j ACCEPT}
          expected_bridges+="$_iface "
          ;;
      esac
    done
    unset IFS
    expected_bridges=$(printf '%s\n' $expected_bridges |
      sort | tr '\n' ' ')
    bridge_cond=" && [ \"\$($ipt -w 5 -S $chain 2>/dev/null | awk '\$1==\"-A\" && \$3==\"-i\" && \$5==\"-j\" && \$6==\"ACCEPT\" && (\$4==\"docker0\" || \$4 ~ /^br-[0-9a-f]+$/) {print \$4}' | sort | tr '\\n' ' ')\" = \"$expected_bridges\" ]"
  fi
  # hold 必需集齐全（第三十一轮 B1）：复用条件除
  # 白名单/终结 DROP/tailscale0 外，lo/established
  # 与分族 DHCP/ICMPv6/ND 必需规则逐条在场才复用，
  # 与规则集审计同口径——缺必需规则的旧 hold 不
  # 复用，走重建补齐（hold 期间出站回复/DHCP/ND
  # 不被 DROP 断掉）。
  local required_cond="" _pat
  local -a _required_pats=(
    "^-A $chain -i lo -j ACCEPT\$"
    "^-A $chain -m (conntrack --ctstate|state --state) (ESTABLISHED,RELATED|RELATED,ESTABLISHED) -j ACCEPT\$"
  )
  if [[ $chain == TSM-HOLD && $ipt == iptables ]]; then
    _required_pats+=(
      "^-A $chain -p udp( -m udp)? --sport 67 --dport 68 -j ACCEPT\$")
  elif [[ $chain == TSM-HOLD ]]; then
    _required_pats+=(
      "^-A $chain -p udp( -m udp)? --sport 547 --dport 546 -j ACCEPT\$"
      "^-A $chain (-s fe80::/10 )?-p ipv6-icmp( -m icmp6)? --icmpv6-type (destination-unreachable|1) -j ACCEPT\$"
      "^-A $chain (-s fe80::/10 )?-p ipv6-icmp( -m icmp6)? --icmpv6-type (packet-too-big|2) -j ACCEPT\$"
      "^-A $chain (-s fe80::/10 )?-p ipv6-icmp( -m icmp6)? --icmpv6-type (time-exceeded|3) -j ACCEPT\$"
      "^-A $chain (-s fe80::/10 )?-p ipv6-icmp( -m icmp6)? --icmpv6-type (parameter-problem|4) -j ACCEPT\$"
      "^-A $chain -s fe80::/10 -p ipv6-icmp( -m icmp6)? --icmpv6-type (router-advertisement|134) -j ACCEPT\$"
      "^-A $chain -s fe80::/10 -p ipv6-icmp( -m icmp6)? --icmpv6-type (neighbour-solicitation|neighbor-solicitation|135) -j ACCEPT\$"
      "^-A $chain -s fe80::/10 -p ipv6-icmp( -m icmp6)? --icmpv6-type (neighbour-advertisement|neighbor-advertisement|136) -j ACCEPT\$")
  fi
  for _pat in "${_required_pats[@]}"; do
    required_cond+=" && $ipt -w 5 -S $chain 2>/dev/null | grep -qE '$_pat'"
  done
  # 重建顺序（第九轮 7，推翻旧 M3 先插跳转）：坏 hold 若为
  # accept-all 且原跳转不可达，先插首位会在 flush 前激活它，
  # flush 失败/超时即 accept-all 持久留首位。故恒先 flush
  # 重建（立即落终结 DROP 再逐条插放行），跳转已在首位时原地
  # flush（坏内容本已生效，尽快中和），不在首位时建链完成
  # 后才插首位跳转；flush/建链任一步失败都不插跳转，坏 hold
  # 保持不可达。最后删重复跳转只留首位一条。
  rendered=$(printf 'if [ "$(%s -w 5 -S %s 2>/dev/null | awk %s)" = "-j %s" ] && [ "$(%s -w 5 -S %s 2>/dev/null | grep -c %s || true)" = 1 ] && %s -w 5 -S %s >/dev/null 2>&1 && ! %s -w 5 -S %s 2>/dev/null | grep -qvE %s && [ "$(%s -w 5 -S %s 2>/dev/null | tail -n 1)" = "-A %s -j DROP" ] && [ "$(%s -w 5 -S %s 2>/dev/null | grep -c %s || true)" = 1 ] && %s -w 5 -S %s 2>/dev/null | grep -qx -- %s; then :; else { %s -w 5 -N %s 2>/dev/null || %s -w 5 -S %s >/dev/null 2>&1; } && _tsm_head=$(%s -w 5 -S %s 2>/dev/null | awk %s) && %s -w 5 -F %s && %s -w 5 -A %s -j DROP%s && %s -w 5 -I %s 1 -i tailscale0 -j ACCEPT && %s -w 5 -I %s 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT && %s -w 5 -I %s 1 -i lo -j ACCEPT && { [ "$_tsm_head" = "-j %s" ] || %s -w 5 -I %s 1 -j %s; } && _tsm_n=$(%s -w 5 -S %s 2>/dev/null | grep -c %s || true) && while [ "$_tsm_n" -gt 1 ]; do _tsm_pos=$(%s -w 5 -S %s 2>/dev/null | awk %s); %s -w 5 -D %s "$_tsm_pos" || return 1; _tsm_n=$((_tsm_n - 1)); done; fi\n' \
    "$ipt" "$parent" "'!found&&\$1==\"-A\"&&\$2==\"$parent\"{print \$3\" \"\$4; found=1}'" "$chain" \
    "$ipt" "$parent" "'^-A $parent -j $chain\$'" \
    "$ipt" "$chain" "$ipt" "$chain" "'$whitelist'" \
    "$ipt" "$chain" "$chain" \
    "$ipt" "$chain" "'^-A $chain -j DROP\$'" \
    "$ipt" "$chain" "'-A $chain -i tailscale0 -j ACCEPT'" \
    "$ipt" "$chain" "$ipt" "$chain" \
    "$ipt" "$parent" "'!found&&\$1==\"-A\"&&\$2==\"$parent\"{print \$3\" \"\$4; found=1}'" \
    "$ipt" "$chain" \
    "$ipt" "$chain" "$insert_cmds" \
    "$ipt" "$chain" "$ipt" "$chain" "$ipt" "$chain" \
    "$chain" "$ipt" "$parent" "$chain" \
    "$ipt" "$parent" "'^-A $parent -j $chain\$'" \
    "$ipt" "$parent" "'\$1==\"-A\"&&\$2==\"$parent\"{n++; if(\$3==\"-j\"&&\$4==\"$chain\") p=n} END{print p}'" \
    "$ipt" "$parent")
  if [[ -n $bridge_cond || -n $required_cond ]]; then
    rendered=${rendered%%; then :; else*}$required_cond$bridge_cond"; then :; else"${rendered#*; then :; else}
  fi
  printf '%s\n' "$rendered"
}

# 单族 hold 行：重建自有链期间的 fail-closed 临时锁定（审计 M6）。
_tsm_fw_hold_lines_family() { # iptables|ip6tables
  local ipt=$1
  if [[ $ipt == iptables ]]; then
    _tsm_fw_hold_line "$ipt" INPUT TSM-HOLD "-p udp --sport 67 --dport 68 -j ACCEPT"
  else
    # 额外规则按最终顺序的逆序插入链首
    _tsm_fw_hold_line "$ipt" INPUT TSM-HOLD \
      "-s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-advertisement -j ACCEPT|-s fe80::/10 -p ipv6-icmp --icmpv6-type neighbour-solicitation -j ACCEPT|-s fe80::/10 -p ipv6-icmp --icmpv6-type router-advertisement -j ACCEPT|-p ipv6-icmp --icmpv6-type parameter-problem -j ACCEPT|-p ipv6-icmp --icmpv6-type time-exceeded -j ACCEPT|-p ipv6-icmp --icmpv6-type packet-too-big -j ACCEPT|-p ipv6-icmp --icmpv6-type destination-unreachable -j ACCEPT|-p udp --sport 547 --dport 546 -j ACCEPT"
  fi
  local _extras="-i docker0 -j ACCEPT" _br
  while IFS= read -r _br; do
    [[ -n $_br ]] && _extras="-i $_br -j ACCEPT|$_extras"
  done <<<"$(tsm_docker_bridges)"
  _tsm_fw_hold_line "$ipt" FORWARD TSM-HOLD-FWD "$_extras"
}

# 撤单条 hold 链行：区分链不存在（正常）与查询/删除失败（报错，
# 不许 || true 掩盖，审计 M1/M3）。
_tsm_fw_unhold_line() { # ipt 父链 hold链
  local ipt=$1 parent=$2 chain=$3
  # hold 引号跳转按位置清理（第十九轮 6）：INPUT->TSM-HOLD /
  # FORWARD->TSM-HOLD-FWD 带 comment 的跳转同列引号关键行
  # 判 BAD，此前按位置清理只接了 LOCK/DU/FWD 三跳，撤 hold
  # 精确 -D 删不掉引号行、-X 被其引用保留空链，完整锁定集
  # + 引号 hold 跳转重应用后仍 BAD、lock_intact 恒假无限
  # 退避，残留清理/恢复同根无确定性出口。撤 hold 是三条
  # 路径（重应用锁后撤、残留清理、恢复）共用点，在此先按
  # 位置删引号 hold 跳转再删精确跳转/flush/删链，三处同
  # 收敛；重应用时锁网计划已落地、残留/恢复本就是解锁，
  # 删 hold 跳转不打开暴露窗口。他人条件引用（剥 comment
  # 后非逐字无条件跳转）不碰，仍走保留空链口径。
  _tsm_fw_delete_quoted_jump_line "$ipt" "$parent" "$chain"
  # 他人条件/goto 引用 hold 链时保留空链（审计 M4，与残留清理对齐）：
  # 删无条件跳转、清空链、尝试删链；仍被引用则保留空链（无锁定
  # 效果）并提示，不许 -X 失败把恢复/回滚/重应用楔死。
  printf '_tsm_out=$(%s -w 5 -S %s 2>&1); _tsm_rc=$?; if [ "$_tsm_rc" -eq 0 ]; then while %s -w 5 -C %s -j %s 2>/dev/null; do %s -w 5 -D %s -j %s || return 1; done && %s -w 5 -F %s && { %s -w 5 -X %s 2>/dev/null || { %s -w 5 -S 2>/dev/null | grep -Eq %s && echo "提示：%s 仍被他人规则引用，保留空链（无锁定效果）；重新锁网前请核查后手动删除。" >&2; }; }; elif printf %%s "$_tsm_out" | grep -q "No chain/target/match"; then :; else echo "错误：%s -S %s 失败，无法判定 hold 链状态：$_tsm_out" >&2; return 1; fi\n' \
    "$ipt" "$chain" "$ipt" "$parent" "$chain" "$ipt" "$parent" "$chain" \
    "$ipt" "$chain" "$ipt" "$chain" "$ipt" \
    "'(^| )-[jg] $chain( |\$)'" "$chain" "$ipt" "$chain"
}

_tsm_fw_unhold_lines_family() { # iptables|ip6tables
  local ipt=$1
  _tsm_fw_unhold_line "$ipt" INPUT TSM-HOLD
  _tsm_fw_unhold_line "$ipt" FORWARD TSM-HOLD-FWD
}

# nft 表状态：0=存在，1=不存在，2=无法判定（权限/超时等，审计 M3）。
# 不许把 list 失败一律当表不存在。
tsm_nft_table_state() { # 表名（tsm|tsmhold）
  tsm_have nft || return 2
  local out rc=0
  out=$(tsm_timeout 15 nft list table inet "$1" 2>&1) || rc=$?
  if ((rc == 0)); then return 0; fi
  if [[ $out == *"No such file or directory"* ]]; then return 1; fi
  return 2
}

# nft hold 表结构化白名单校验（审计 M1）：只认 table inet tsmhold
# 内 input/forward 双链、priority -20（真实 nft list 渲染
# filter - 20，-y 数字形态渲染 -20，两种都认；第八轮）、
# policy drop、规则逐条白名单、
# 两链各含一条 tailscale0 放行，且必需集齐全
# （第三十一轮 B1：input lo/established/DHCPv4/
# DHCPv6/ICMPv6 错误四类/ND 三类，forward
# lo/established；缺任一判无效走重建，与规则集
# 审计同口径）。子串计数废除：eth0 accept、
# priority 异常的 accept-all 链、comment 凑数一律判无效走重建。
# awk 程序单一来源：校验函数与重应用计划行共用同一份。
_TSM_NFT_HOLD_AWK=$(cat <<'AWKEOF'
function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
function norm(s) { s = trim(s); gsub(/[ \t]+/, " ", s); return s }
function icmp6_ok(line,   t, n, i, parts) {
  t = line;
  if (t ~ /\{/) { sub(/^.*\{ /, "", t); sub(/ \} accept$/, "", t) }
  else { sub(/^.*icmpv6 type /, "", t); sub(/ accept$/, "", t) }
  n = split(t, parts, ", ");
  if (n < 1) return 0;
  for (i = 1; i <= n; i++) {
    if (parts[i] == "destination-unreachable" || parts[i] == "packet-too-big" || parts[i] == "time-exceeded" || parts[i] == "parameter-problem") { err[parts[i]] = 1; continue }
    if (line ~ /^ip6 saddr fe80::\/10 / && (parts[i] == "nd-router-advert" || parts[i] == "router-advertisement")) { nd["ra"] = 1; continue }
    if (line ~ /^ip6 saddr fe80::\/10 / && (parts[i] == "nd-neighbor-solicit" || parts[i] == "neighbour-solicitation" || parts[i] == "neighbor-solicitation")) { nd["ns"] = 1; continue }
    if (line ~ /^ip6 saddr fe80::\/10 / && (parts[i] == "nd-neighbor-advert" || parts[i] == "neighbour-advertisement" || parts[i] == "neighbor-advertisement")) { nd["na"] = 1; continue }
    return 0;
  }
  return 1;
}
BEGIN { depth = 0; chain = ""; bad = 0; seen_in = 0; seen_fwd = 0; ts_in = 0; ts_fwd = 0; hook_in = 0; hook_fwd = 0; lo_in = 0; est_in = 0; dhcp4 = 0; dhcp6 = 0; lo_fwd = 0; est_fwd = 0; want_n = split(expected, _parts, " "); for (_i = 1; _i <= want_n; _i++) if (_parts[_i] != "") want[_parts[_i]] = 1; got_n = 0 }
{
  line = norm($0);
  if (line == "") next;
  if (depth == 0) {
    if (line == "table inet tsmhold {") { depth = 1; next }
    bad = 1; next;
  }
  if (depth == 1) {
    if (line == "}") { depth = 0; next }
    if (line == "chain input {") { chain = "input"; seen_in++; depth = 2; next }
    if (line == "chain forward {") { chain = "forward"; seen_fwd++; depth = 2; next }
    bad = 1; next;
  }
  if (depth == 2) {
    if (line == "}") { chain = ""; depth = 1; next }
    if (chain == "input") {
      if (line == "type filter hook input priority -20; policy drop;" || line == "type filter hook input priority filter - 20; policy drop;") { hook_in++; next }
      if (line == "iifname \"lo\" accept" || line == "iifname lo accept") { lo_in++; next }
      if (line == "ct state established,related accept" || line == "ct state related,established accept") { est_in++; next }
      if (line == "iifname \"tailscale0\" accept" || line == "iifname tailscale0 accept") { ts_in++; next }
      if (line == "udp sport 67 udp dport 68 accept") { dhcp4++; next }
      if (line == "udp sport 547 udp dport 546 accept") { dhcp6++; next }
      if (line ~ /^(meta l4proto ipv6-icmp )?icmpv6 type (\{ [a-z, -]+ \}|[a-z-]+) accept$/ && icmp6_ok(line)) next;
      if (line ~ /^ip6 saddr fe80::\/10 (meta l4proto ipv6-icmp )?icmpv6 type (\{ [a-z, -]+ \}|[a-z-]+) accept$/ && icmp6_ok(line)) next;
      bad = 1; next;
    }
    if (chain == "forward") {
      if (line == "type filter hook forward priority -20; policy drop;" || line == "type filter hook forward priority filter - 20; policy drop;") { hook_fwd++; next }
      if (line == "iifname \"lo\" accept" || line == "iifname lo accept") { lo_fwd++; next }
      if (line == "ct state established,related accept" || line == "ct state related,established accept") { est_fwd++; next }
      if (line == "iifname \"tailscale0\" accept" || line == "iifname tailscale0 accept") { ts_fwd++; next }
      if (line == "iifname \"docker0\" accept" || line == "iifname docker0 accept") { got["docker0"]++; got_n++; next }
      if (line ~ /^iifname "br-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]" accept$/ || line ~ /^iifname br-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f] accept$/) { _n = line; sub(/^iifname "?/, "", _n); sub(/"? accept$/, "", _n); got[_n]++; got_n++; next }
      bad = 1; next;
    }
    bad = 1; next;
  }
  bad = 1;
}
END { if (bad || depth != 0 || seen_in != 1 || seen_fwd != 1 || hook_in != 1 || hook_fwd != 1 || ts_in != 1 || ts_fwd != 1) exit 1; if (lo_in < 1 || est_in < 1 || dhcp4 < 1 || dhcp6 < 1 || lo_fwd < 1 || est_fwd < 1) exit 1; if (!("destination-unreachable" in err) || !("packet-too-big" in err) || !("time-exceeded" in err) || !("parameter-problem" in err)) exit 1; if (!("ra" in nd) || !("ns" in nd) || !("na" in nd)) exit 1; for (_k in want) if (got[_k] != 1) exit 1; for (_k in got) if (!(_k in want)) exit 1 }
AWKEOF
)

# stdin 读 nft list table inet tsmhold 输出，结构白名单
# 校验 + 网桥集精确比对（第二十七轮中危 7）：$1 可选
# 期望集（空格分隔，含 docker0）；不传按当前现存
# 网桥集（docker0+tsm_docker_bridges）判定。
tsm_nft_hold_valid() {
  local expected=${1:-}
  if [[ -z $expected ]]; then
    expected="docker0 $(tsm_docker_bridges | tr '\n' ' ')"
  fi
  awk -v expected="$expected" "$_TSM_NFT_HOLD_AWK"
}

# nft 删表计划行：不存在正常，删除/判定失败报错（审计 M1/M3）。
_tsm_nft_delete_table_line() { # 表名
  printf '_tsm_out=$(nft list table inet %s 2>&1); _tsm_rc=$?; if [ "$_tsm_rc" -eq 0 ]; then nft delete table inet %s; elif printf %%s "$_tsm_out" | grep -q "No such file or directory"; then :; else echo "错误：nft list table inet %s 失败，无法判定表状态：$_tsm_out" >&2; return 1; fi\n' \
    "$1" "$1" "$1"
}

# dormant tsm 表删除计划行（第十三轮 H1）：本机 nft(8) 手册
# Table flags 一节：dormant 表示表不再求值（基链未注册）；
# 示例以 add table inet <name> { flags dormant; } 停用、再以
# 不带 flags 的 add table inet <name> 重新激活。故锁网计划的
# nft add table inet tsm 本身即去 dormant。但 dormant 表内容
# 未经求值、可能含未知 hook 链，直接 add 激活会在 flush
# input/forward 前短暂挂上全部旧链（hold 只罩 input/forward
# filter），且未知链删不掉、lock_intact 恒假。故重应用在
# hold（priority -20 policy drop）立好后、锁网计划前，若
# tsm 表带 flags dormant 先整表删除再由计划重建：删表失败
# 整行失败、hold 留位 fail-closed，下次重应用重试可恢复；
# 表不存在/非 dormant 不动（非 dormant 的 add 激活语义作
# 双保险）；list 失败无法判定报错不假成功。真机验证项：
# 各 nft 版本 flags dormant 的 list 渲染形态（flags dormant
# 或带分号）与 add table 去 dormant 语义，样本按手册形态。
# 多 flag 口径与 audit 对齐（第十四轮 8）：audit 已认
# flags dormant, owner / flags owner, dormant 为假锁，
# 此处删表判定同样认 dormant 在 flags 列表任意位置，
# 否则重应用不删表、lock_intact 恒假楔死。dormantx 等
# 同名前缀 flag 不误认。
#
# 漂移整表重建（第十八轮 9 + 第十九轮 9）：未知链、
# input/forward 链内 flags offload; 等结构漂移审计判 BAD，
# 但锁网计划只 flush 两链，删不掉未知链/链 flags，
# lock_intact 恒假无限退避。第十九轮补全同类枚举：链
# comment "mine";（链属性，flush 只清规则删不掉）、
# regular chain（input/forward 无 type/hook 行）、错 hook、
# priority/policy 异常（add chain 对已存在链的更新语义
# 真机未验，保守按需重建，不赌 add 能改 hook/priority/
# policy）。与 dormant 同出口：hold 罩护下整表删除再由
# 计划重建，给确定性收敛。只删自有 table inet tsm；
# foreign 保护不削弱——重应用入口（guard）已以快照核查
# 锁前他人同名表并给确定性终局码，状态确认为本项目锁定
# 才走到本计划，他人表不碰。结构完好（仅规则漂移，含
# 规则尾 comment）不删表，flush 路径不变；set/map 等
# 对象内的 flags/comment 行不是链属性，不触发；链缺失
# 由计划 add chain 补建，不触发。forward policy 非
# accept 审计不判 BAD（更严），重应用时一并重建规范化。
# 第二十轮中10/11：表级 comment "mine";（depth1，规则
# 集审计不判 BAD 但摘要交叉校验 fail）同整表重建给出口；
# 引号剥除认转义引号 "([^"\\]|\\.)*"，链/表 comment
# 含 \" 不再残留误判深度与 comment 形态。
# awk 单一来源：计划行内嵌同一份。退出 0=有漂移须删表。
_TSM_NFT_TSM_DRIFT_AWK=$(cat <<'AWKEOF'
BEGIN { depth = 0; drift = 0; cur = ""; type_ok = 0 }
{
  line = $0; gsub(/"([^"\\]|\\.)*"/, "", line);
  gsub(/^[ \t]+|[ \t]+$/, "", line); gsub(/[ \t]+/, " ", line);
  if (line == "") next;
  if (depth == 1) {
    if (line ~ /^comment ;$/ || line ~ /^comment;$/) drift = 1;
    if (line ~ /^flags / && line ~ /(^|[, ])dormant([,; ]|$)/) drift = 1;
    if (line ~ /^chain /) {
      cur = line; sub(/^chain /, "", cur); sub(/ \{.*/, "", cur);
      type_ok = 0;
      if (cur != "input" && cur != "forward") drift = 1;
    }
  }
  if (depth == 2 && cur != "" && line ~ /^flags /) drift = 1;
  if (depth == 2 && (cur == "input" || cur == "forward")) {
    if (line ~ /^comment ;$/ || line ~ /^comment;$/) drift = 1;
    if (line ~ /^type /) {
      if (cur == "input" && line ~ /^type filter hook input priority (filter - ?10|- ?10); policy drop;?$/) type_ok = 1;
      else if (cur == "forward" && line ~ /^type filter hook forward priority (filter - ?10|- ?10); policy accept;?$/) type_ok = 1;
      else drift = 1;
    }
  }
  was = depth;
  opens = gsub(/\{/, "{", line); closes = gsub(/\}/, "}", line);
  depth += opens - closes; if (depth < 0) depth = 0;
  if (was == 2 && depth == 1 && (cur == "input" || cur == "forward") && !type_ok) drift = 1;
  if (depth <= 1) cur = "";
}
END {
  if ((cur == "input" || cur == "forward") && !type_ok) drift = 1;
  exit drift ? 0 : 1
}
AWKEOF
)

_tsm_nft_delete_drifted_tsm_line() {
  local drift_awk_oneline
  drift_awk_oneline=$(printf '%s' "$_TSM_NFT_TSM_DRIFT_AWK" | tr '\n' ' ')
  printf '_tsm_out=$(nft list table inet tsm 2>&1); _tsm_rc=$?; if [ "$_tsm_rc" -eq 0 ] && printf %%s "$_tsm_out" | awk %s; then nft delete table inet tsm; elif [ "$_tsm_rc" -ne 0 ] && ! printf %%s "$_tsm_out" | grep -q "No such file or directory"; then echo "错误：nft list table inet tsm 失败，无法判定表状态：$_tsm_out" >&2; return 1; fi\n' \
    "'$drift_awk_oneline'"
}

# 重应用计划：hold -> 正常锁网计划 -> 撤 hold。执行中途失败时
# hold 留在位（fail-closed），下次重应用/恢复负责清理。
tsm_fw_reapply_plan() {
  local backend=$1
  case $backend in
    iptables)
      # IPv6 启用但 ip6tables 缺失时重应用必须失败（审计 H1）：
      # 只生成 v4 计划返回 0 是静默假成功，IPv6 裸奔且不再重试。
      # 与锁网快照同等校验；IPv6 禁用且无 ip6tables 才合法跳过 v6。
      if tsm_ipv6_enabled && ! tsm_have ip6tables; then
        printf '错误：本机启用了 IPv6 但无 ip6tables，无法重应用 IPv6 锁定，拒绝假成功。\n' >&2
        return 1
      fi
      _tsm_fw_hold_lines_family iptables
      # if 结构：无 ip6tables 时末尾 && 短路返回 1 会让整个计划
      # 生成被判失败、重启后锁定不恢复（审计 H1）。
      if tsm_have ip6tables; then
        _tsm_fw_hold_lines_family ip6tables
      fi
      tsm_fw_plan iptables || return 1
      _tsm_fw_unhold_lines_family iptables
      if tsm_have ip6tables; then
        _tsm_fw_unhold_lines_family ip6tables
      fi
      ;;
    nftables)
      # hold 表结构化白名单校验后复用（审计 M1，awk 与
      # tsm_nft_hold_valid 同源）；残缺/被改则删表重建，forward
      # 链先建（M3）；list 失败无法判定直接报错。nft 侧无第九轮
      # 7 的激活窗口：坏表先整表删除、新链以 policy drop 创建，
      # 不存在先把坏内容挂到 hook 再 flush 的顺序。
      local hold_awk_oneline _br _br_cmds="" _br_expected="docker0"
      hold_awk_oneline=$(printf '%s' "$_TSM_NFT_HOLD_AWK" | tr '\n' ' ')
      while IFS= read -r _br; do
        if [[ -n $_br ]]; then
          _br_cmds+=" && nft add rule inet tsmhold forward iifname \"$_br\" accept"
          _br_expected+=" $_br"
        fi
      done <<<"$(tsm_docker_bridges)"
      printf '_tsm_out=$(nft list table inet tsmhold 2>&1); _tsm_rc=$?; if [ "$_tsm_rc" -eq 0 ] && printf %%s "$_tsm_out" | awk -v expected=%s %s; then :; elif [ "$_tsm_rc" -ne 0 ] && ! printf %%s "$_tsm_out" | grep -q %s; then echo "错误：nft list table inet tsmhold 失败，无法判定 hold 表状态：$_tsm_out" >&2; return 1; else { [ "$_tsm_rc" -ne 0 ] || nft delete table inet tsmhold; } && nft add table inet tsmhold && nft %s && nft add rule inet tsmhold forward iifname "lo" accept && nft add rule inet tsmhold forward ct state established,related accept && nft add rule inet tsmhold forward iifname "tailscale0" accept && nft add rule inet tsmhold forward iifname "docker0" accept%s && nft %s && nft add rule inet tsmhold input iifname "lo" accept && nft add rule inet tsmhold input ct state established,related accept && nft add rule inet tsmhold input iifname "tailscale0" accept && nft add rule inet tsmhold input udp sport 67 udp dport 68 accept && nft add rule inet tsmhold input udp sport 547 udp dport 546 accept && nft add rule inet tsmhold input meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept && nft add rule inet tsmhold input ip6 saddr fe80::/10 meta l4proto ipv6-icmp icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept; fi\n' \
        "'$_br_expected'" "'$hold_awk_oneline'" "'No such file or directory'" \
        "'add chain inet tsmhold forward { type filter hook forward priority -20; policy drop; }'" "$_br_cmds" \
        "'add chain inet tsmhold input { type filter hook input priority -20; policy drop; }'"
      # dormant/结构漂移 tsm 表在 hold 罩护下先删后建（第十三
      # 轮 H1、第十八轮 9，见 _tsm_nft_delete_drifted_tsm_line）；
      # hold 表自身 dormant 时上方白名单 awk 已判无效走删表
      # 重建，口径对齐。
      _tsm_nft_delete_drifted_tsm_line
      tsm_fw_plan nftables || return 1
      _tsm_nft_delete_table_line tsmhold
      ;;
    *)
      printf '错误：未知防火墙后端：%s\n' "$backend" >&2
      return 1
      ;;
  esac
  return 0
}

# 规则文本是否含未闭合引号/comment 续行或游离引号关键行
# （第八轮 + 第十五轮 H3/中危 7，统一检测见 audit.sh，
# audit 先于 firewall 加载）。残留/快照/恢复/foreign goto
# 共用：含引号自有链引用行按无法判定 fail-closed，不假
# 干净、不假残留成功。返回 0=可疑，1=干净。
_tsm_ipt_rules_suspect() { # iptables -S 全量文本
  local _l _qrc=0
  _TSM_QSTATE=""
  while IFS= read -r _l; do
    _qrc=0
    _tsm_quote_scan_line "$_l" || _qrc=$?
    if ((_qrc != 0)) || ! _tsm_ipt_line_shape_ok "$_l"; then
      return 0
    fi
    if declare -F _tsm_ipt_critical_stray_suspect >/dev/null &&
       _tsm_ipt_critical_stray_suspect "$_l"; then
      return 0
    fi
  done <<<"$1"
  return 1
}

_tsm_nft_rules_suspect() { # nft list 文本
  local _l _qrc=0 _depth=0 _extra=0 _count _opens _closes
  _TSM_QSTATE=""
  while IFS= read -r _l; do
    _qrc=0
    _tsm_quote_scan_line "$_l" || _qrc=$?
    ((_qrc == 0)) || return 0
    _extra=0
    ((_depth > 2)) && _extra=$((_depth - 2))
    if declare -F _tsm_nft_critical_stray_suspect >/dev/null &&
       _tsm_nft_critical_stray_suspect "$_l" "$_extra"; then
      return 0
    fi
    _count=$_l
    if declare -F _tsm_strip_quoted >/dev/null &&
       [[ $_count == *'"'* ]]; then
      _count=$(_tsm_strip_quoted "$_count")
    fi
    _opens=$(printf '%s' "$_count" | tr -cd '{' | wc -c)
    _closes=$(printf '%s' "$_count" | tr -cd '}' | wc -c)
    _depth=$((_depth + _opens - _closes))
    ((_depth < 0)) && _depth=0
  done <<<"$1"
  return 1
}

# filter 表第二数据源交叉校验（第九轮 5，与 audit 同源）：
# 平衡引号换行 comment 可在 -S 里藏伪造段/藏残留跳转，残留
# 检测、快照、恢复校验的 -S 采集都必须与 iptables-save 对照。
# 0=一致；1=采集失败或不一致（原因打 stderr），调用方按
# 无法判定 fail-closed，绝不退回单数据源报干净。
_tsm_fw_ipt_crosscheck_ok() { # ipt -S文本
  local save_text reason
  if ! save_text=$(_tsm_ipt_save_collect "$1" filter); then
    printf '提示：%s-save -t filter -c 采集失败，无法交叉校验规则集。\n' "$1" >&2
    return 1
  fi
  if ! reason=$(_tsm_ipt_save_crosscheck filter "$2" "$save_text"); then
    printf '提示：%s filter 表 -S 与 iptables-save 交叉校验不一致（疑似平衡引号换行 comment 伪造段）：%s\n' \
      "$1" "$reason" >&2
    return 1
  fi
  return 0
}

# 残留锁定规则检测（审计 H2/M6）：0=有 TSM 链/跳转残留，
# 3=仅 INPUT 策略 DROP（链已删，可能是残留也可能是管理员策略），
# 1=无，2=无法判定。
tsm_fw_residual_present() {
  local backend=$1
  case $backend in
    iptables)
      tsm_have iptables || return 2
      if tsm_ipv6_enabled && ! tsm_have ip6tables; then return 2; fi
      local ipt rules raw_rules policy_drop=0
      for ipt in iptables ip6tables; do
        tsm_have "$ipt" || continue
        raw_rules=$(tsm_timeout 15 "$ipt" -w 5 -S 2>/dev/null) || return 2
        # 未闭合 comment/续行可藏 -j TSM-LOCK（第八轮）：无法判定，
        # 绝不报无残留。平衡引号伪造段靠 save 交叉校验（第九轮 5）。
        if _tsm_ipt_rules_suspect "$raw_rules"; then return 2; fi
        _tsm_fw_ipt_crosscheck_ok "$ipt" "$raw_rules" || return 2
        rules=$(while IFS= read -r _l; do tsm_strip_ipt_comment "$_l"; printf '\n'; done <<<"$raw_rules")
        if grep -Eq '(^| )-[jg] TSM-(LOCK|FWD)( |$)|^-N TSM-(LOCK|FWD)$' <<<"$rules"; then
          # 空链仅他人引用豁免（第八轮，与 hold 同等）：unlock 后
          # -X 失败保留的空 TSM-LOCK/TSM-FWD 无锁定效果，不计
          # 残留并提示；链非空/关键跳转/无引用仍算残留。
          local exempt_lock=0 exempt_fwd=0 non_exempt=0 _rl
          printf '%s\n' "$raw_rules" | _tsm_ipt_empty_chain_exempt TSM-LOCK && exempt_lock=1
          printf '%s\n' "$raw_rules" | _tsm_ipt_empty_chain_exempt TSM-FWD && exempt_fwd=1
          while IFS= read -r _rl; do
            if ((exempt_lock)) && { [[ $_rl == "-N TSM-LOCK" ]] ||
                 [[ $_rl =~ (^|[[:space:]])-[jg][[:space:]]TSM-LOCK([[:space:]]|$) ]]; }; then
              continue
            fi
            if ((exempt_fwd)) && { [[ $_rl == "-N TSM-FWD" ]] ||
                 [[ $_rl =~ (^|[[:space:]])-[jg][[:space:]]TSM-FWD([[:space:]]|$) ]]; }; then
              continue
            fi
            non_exempt=1
          done <<<"$(grep -E '(^| )-[jg] TSM-(LOCK|FWD)( |$)|^-N TSM-(LOCK|FWD)$' <<<"$rules")"
          if ((non_exempt)); then return 0; fi
          ((exempt_lock)) &&
            printf '提示：%s 存在保留的空 TSM-LOCK 链（他人规则引用，无锁定效果），不计残留。\n' "$ipt" >&2
          ((exempt_fwd)) &&
            printf '提示：%s 存在保留的空 TSM-FWD 链（他人规则引用，无锁定效果），不计残留。\n' "$ipt" >&2
        fi
        if grep -qx -- '-N DOCKER-USER' <<<"$rules" &&
           printf '%s\n' "$raw_rules" | _tsm_ipt_empty_chain_exempt DOCKER-USER; then
          printf '提示：%s 存在保留的空 DOCKER-USER 链（他人规则引用，无锁定效果），不计残留。\n' "$ipt" >&2
        fi
        # 活动 hold（有规则/无条件跳转）算残留；保留的空 hold 链
        # 无锁定效果，不算残留（审计 M4）。
        if grep -Eq '^-A TSM-HOLD(-FWD)? |^-A INPUT -j TSM-HOLD$|^-A FORWARD -j TSM-HOLD-FWD$' <<<"$rules"; then
          return 0
        fi
        # goto 判定贯通残留侧（第十轮 3）：goto 空 HOLD/DOCKER-USER
        # 隐含 RETURN 落 policy，与 audit BAD 口径一致，算残留；
        # 此前只认无条件 -j，空 hold + 条件 goto 报无残留。
        if grep -Eq '(^| )-g (TSM-HOLD-FWD|TSM-HOLD|DOCKER-USER)( |$)' <<<"$rules"; then
          return 0
        fi
        if grep -qx -- '-P INPUT DROP' <<<"$rules"; then policy_drop=1; fi
      done
      if ((policy_drop)); then return 3; fi
      return 1
      ;;
    nftables)
      local st rc=1
      for st in tsm tsmhold; do
        rc=0
        tsm_nft_table_state "$st" || rc=$?
        if ((rc == 0)); then return 0; fi
        if ((rc == 2)); then return 2; fi
      done
      return 1
      ;;
    *) return 2 ;;
  esac
}

# 残留锁定是否仍有实际锁定效果：0=仍锁定（本项目跳转在关键链上、
# 自有链非空、INPUT 策略 DROP，或 nft 表存在），1=无效果（至多
# 空链被他人条件跳转引用，跳转落入空链即返回，无害），2=无法判定。
# 残留清理后以此判定成功，他人引用不删（审计 M7）。
tsm_fw_residual_active() {
  local backend=$1
  case $backend in
    iptables)
      tsm_have iptables || return 2
      if tsm_ipv6_enabled && ! tsm_have ip6tables; then return 2; fi
      local ipt rules raw_rules
      for ipt in iptables ip6tables; do
        tsm_have "$ipt" || continue
        raw_rules=$(tsm_timeout 15 "$ipt" -w 5 -S 2>/dev/null) || return 2
        # 未闭合 comment/续行无法判定（第八轮），不报无效果；
        # 平衡引号伪造段靠 save 交叉校验（第九轮 5）。
        if _tsm_ipt_rules_suspect "$raw_rules"; then return 2; fi
        _tsm_fw_ipt_crosscheck_ok "$ipt" "$raw_rules" || return 2
        rules=$(while IFS= read -r _l; do tsm_strip_ipt_comment "$_l"; printf '\n'; done <<<"$raw_rules")
        if grep -qx -- '-P INPUT DROP' <<<"$rules"; then return 0; fi
        if grep -Eq '^-A (INPUT|FORWARD|DOCKER-USER) -j TSM-(LOCK|FWD|HOLD|HOLD-FWD)$' <<<"$rules"; then
          return 0
        fi
        if grep -Eq '^-A TSM-(LOCK|FWD|HOLD|HOLD-FWD) ' <<<"$rules"; then
          return 0
        fi
        # goto 自有链仍有实际效果（第十轮 3）：goto 空链跳过父链
        # 其后规则落 policy，残留清理后仍在即未清理完成，不报
        # 无效果。清理计划不删他人 goto，unlock 据此明确失败。
        if grep -Eq '(^| )-g (TSM-LOCK|TSM-FWD|TSM-HOLD-FWD|TSM-HOLD|DOCKER-USER)( |$)' <<<"$rules"; then
          return 0
        fi
        # 空链仅他人引用无实际效果（第八轮）：提示后继续判定。
        local _chain
        for _chain in TSM-LOCK TSM-FWD DOCKER-USER; do
          if grep -qx -- "-N $_chain" <<<"$rules" &&
             printf '%s\n' "$raw_rules" | _tsm_ipt_empty_chain_exempt "$_chain"; then
            printf '提示：%s 存在保留的空 %s 链（他人规则引用，无锁定效果）。\n' "$ipt" "$_chain" >&2
          fi
        done
      done
      return 1
      ;;
    nftables)
      local st rc=1
      for st in tsm tsmhold; do
        rc=0
        tsm_nft_table_state "$st" || rc=$?
        if ((rc == 0)); then return 0; fi
        if ((rc == 2)); then return 2; fi
      done
      return 1
      ;;
    *) return 2 ;;
  esac
}

# foreign goto 引用自有链检测（第十轮 3）：0=存在，1=不存在，
# 2=无法判定。重应用计划不删他人 goto 规则，goto 在位时
# lock_intact 恒假、反复重应用也修不好，guard 据此给确定性
# 失败出口（终局码 2）而非退避重试楔死。nft goto 只能指向
# 同表链，foreign 表无法 goto tsm 链，恒不存在。
tsm_fw_foreign_goto_present() {
  local backend=$1
  case $backend in
    nftables) return 1 ;;
    iptables) ;;
    *) return 2 ;;
  esac
  tsm_have iptables || return 2
  if tsm_ipv6_enabled && ! tsm_have ip6tables; then return 2; fi
  local ipt raw_rules rules
  for ipt in iptables ip6tables; do
    tsm_have "$ipt" || continue
    raw_rules=$(tsm_timeout 15 "$ipt" -w 5 -S 2>/dev/null) || return 2
    if _tsm_ipt_rules_suspect "$raw_rules"; then return 2; fi
    _tsm_fw_ipt_crosscheck_ok "$ipt" "$raw_rules" || return 2
    rules=$(while IFS= read -r _l; do tsm_strip_ipt_comment "$_l"; printf '\n'; done <<<"$raw_rules")
    if grep -Eq '(^| )-g (TSM-LOCK|TSM-FWD|TSM-HOLD-FWD|TSM-HOLD|DOCKER-USER)( |$)' <<<"$rules"; then
      return 0
    fi
  done
  return 1
}

# 无快照残留清理计划（审计 H2/M7）：删本项目无条件跳转、清空自有
# 链、尝试删链；他人条件跳转引用自有链时保留空链（落入即返回，
# 无锁定效果），不删他人规则。INPUT 策略无快照可考，恢复 ACCEPT
# （调用方必须在确认提示中明说）。DOCKER-USER 链本身保留。
_tsm_fw_cleanup_chain_line() { # ipt 链名
  local ipt=$1 chain=$2
  printf '_tsm_out=$(%s -w 5 -S %s 2>&1); _tsm_rc=$?; if [ "$_tsm_rc" -eq 0 ]; then %s -w 5 -F %s && { %s -w 5 -X %s 2>/dev/null || { %s -w 5 -S 2>/dev/null | grep -Eq %s && echo "提示：%s 仍被他人规则引用，保留空链（无锁定效果），可经救援控制台核查后手动删除。" >&2; }; }; elif printf %%s "$_tsm_out" | grep -q "No chain/target/match"; then :; else echo "错误：%s -S %s 失败，无法判定链状态：$_tsm_out" >&2; return 1; fi\n' \
    "$ipt" "$chain" "$ipt" "$chain" "$ipt" "$chain" "$ipt" \
    "'(^| )-[jg] $chain( |\$)'" "$chain" "$ipt" "$chain"
}

tsm_fw_residual_cleanup_plan() {
  local backend=$1 ipt
  case $backend in
    iptables)
      for ipt in iptables ip6tables; do
        tsm_have "$ipt" || continue
        _tsm_fw_unhold_lines_family "$ipt"
        # 引号 LOCK/FWD 跳转按位置清理（第二十二轮 9）：
        # 此前按位置删除只接锁网三跳与撤 hold，残留清理
        # 精确 -D 删不掉带 comment 的引号跳转、-X 被其
        # 引用保留链，unlock 报成功后引号跳转留存、再锁
        # 被残留门拒绝、重复 unlock 清不掉无出口。残留
        # 清理本就是解锁，先按位置删引号无条件跳转再删
        # 精确跳转/清链，他人条件引用不碰。
        _tsm_fw_delete_quoted_jump_line "$ipt" INPUT TSM-LOCK
        _tsm_fw_delete_quoted_jump_line "$ipt" DOCKER-USER TSM-FWD
        cat <<EOF
while $ipt -w 5 -C INPUT -j TSM-LOCK 2>/dev/null; do $ipt -w 5 -D INPUT -j TSM-LOCK || return 1; done
while $ipt -w 5 -C DOCKER-USER -j TSM-FWD 2>/dev/null; do $ipt -w 5 -D DOCKER-USER -j TSM-FWD || return 1; done
EOF
        _tsm_fw_cleanup_chain_line "$ipt" TSM-LOCK
        _tsm_fw_cleanup_chain_line "$ipt" TSM-FWD
        echo "$ipt -w 5 -P INPUT ACCEPT"
      done
      ;;
    nftables)
      _tsm_nft_delete_table_line tsm
      _tsm_nft_delete_table_line tsmhold
      ;;
    *)
      printf '错误：未知防火墙后端：%s\n' "$backend" >&2
      return 1
      ;;
  esac
  return 0
}

# 快照元数据读取：tsm_fw_snapshot_meta 键。只认快照头段（第八轮
# 低危）：头段 = 文件开头连续 # 行、且在首个取证段标题
# （# --- ... ---）之前。证据段里 comment 换行伪造的
# "# input_policy_v4=..." 行不采信，防冒充元数据。
_TSM_FW_SNAPSHOT_META_AWK='
  /^# --- / { exit }
  /^#/ {
    if (index($0, k) == 1) { print substr($0, length(k) + 1); found = 1; exit }
    next
  }
  /^[[:space:]]*$/ { next }
  { exit }
  END { if (want_present) exit(found ? 0 : 1) }
'
tsm_fw_snapshot_meta() {
  [[ -f $TSM_FW_SNAPSHOT ]] || return 1
  awk -v k="# $1=" -v want_present=0 "$_TSM_FW_SNAPSHOT_META_AWK" "$TSM_FW_SNAPSHOT"
}

# 元数据键是否在快照头段存在（值可为空，与缺失区分）。
_tsm_fw_snapshot_meta_present() {
  [[ -f $TSM_FW_SNAPSHOT ]] || return 1
  awk -v k="# $1=" -v want_present=1 "$_TSM_FW_SNAPSHOT_META_AWK" "$TSM_FW_SNAPSHOT" >/dev/null
}

# 快照记录的后端：优先元数据行，回退首行头 backend=（旧快照）。
tsm_fw_snapshot_backend() {
  [[ -f $TSM_FW_SNAPSHOT ]] || return 1
  local backend
  backend=$(tsm_fw_snapshot_meta backend || true)
  backend=${backend%$'\r'}
  if [[ $backend == iptables || $backend == nftables ]]; then
    printf '%s' "$backend"
    return 0
  fi
  backend=$(head -1 "$TSM_FW_SNAPSHOT" | sed -n 's/.*backend=\(iptables\|nftables\).*/\1/p')
  [[ -n $backend ]] || return 1
  printf '%s' "$backend"
}


# 恢复插入跳转的计划行：位置 clamp 到当前链长+1（锁网期间规则
# 被删导致原位置越界时不半失败，审计 M8）。单行复合命令，eval 执行。
_tsm_fw_insert_clamped() { # ipt 链 位置 目标
  local ipt=$1 chain=$2 pos=$3 target=$4
  printf '_tsm_n=$(%s -w 5 -S %s 2>/dev/null | grep -c %s || true); _tsm_pos=%s; if [ "$_tsm_pos" -gt $((_tsm_n + 1)) ]; then _tsm_pos=$((_tsm_n + 1)); fi; %s -w 5 -I %s "$_tsm_pos" -j %s\n' \
    "$ipt" "$chain" "'^-A $chain '" "$pos" "$ipt" "$chain" "$target"
}

# 单个地址族的恢复计划（只撤销本项目改动，重复跳转全删，
# 跳转原位置按快照元数据恢复）。$1=iptables|ip6tables $2=v4|v6
_tsm_fw_restore_plan_family() {
  local ipt=$1 fam=$2 policy existed jump pos
  policy=$(tsm_fw_snapshot_meta "input_policy_$fam" || true)
  existed=$(tsm_fw_snapshot_meta "docker_user_existed_$fam" || true)
  jump=$(tsm_fw_snapshot_meta "docker_user_jump_existed_$fam" || true)
  local input_positions fwd_positions du_positions
  input_positions=$(tsm_fw_snapshot_meta "input_lock_jump_positions_$fam" || true)
  fwd_positions=$(tsm_fw_snapshot_meta "forward_docker_user_jump_positions_$fam" || true)
  du_positions=$(tsm_fw_snapshot_meta "docker_user_fwd_jump_positions_$fam" || true)
  _tsm_fw_unhold_lines_family "$ipt"
  # 引号 LOCK/FWD 跳转按位置清理（第二十二轮 9）：恢复
  # 计划此前只有精确 -D，带 comment 的引号跳转删不掉、
  # unlock 后留存楔死（见残留清理同注）。先按位置删
  # 引号无条件跳转再删精确跳转；快照原位置恢复的精确
  # 跳转在此之后重插，不受影响，他人条件引用不碰。
  _tsm_fw_delete_quoted_jump_line "$ipt" INPUT TSM-LOCK
  if [[ $existed != 0 ]]; then
    # 链锁前存在（或旧快照未知）：锁定期间链被删时先重建
    # 空链（第二十三轮中危 2），否则后续 DOCKER-USER 内
    # 插入与 FORWARD 跳转重插跳向不存在的链、恢复半失败
    # 进 rollback-failed 无自愈。链尚在时 -N 失败吞掉。
    echo "$ipt -w 5 -N DOCKER-USER 2>/dev/null || $ipt -w 5 -S DOCKER-USER >/dev/null"
  fi
  _tsm_fw_delete_quoted_jump_line "$ipt" DOCKER-USER TSM-FWD
  echo "while $ipt -w 5 -C INPUT -j TSM-LOCK 2>/dev/null; do $ipt -w 5 -D INPUT -j TSM-LOCK || return 1; done"
  if [[ -n $input_positions ]]; then
    # 锁前已有残留跳转（旧快照/异常状态）：不删链，重建空链后
    # 再按原位置恢复跳转，避免跳向已删除的链导致半回滚停摆。
    echo "$ipt -w 5 -N TSM-LOCK 2>/dev/null || $ipt -w 5 -F TSM-LOCK"
    local IFS=','
    for pos in $input_positions; do
      [[ $pos =~ ^[1-9][0-9]*$ ]] && _tsm_fw_insert_clamped "$ipt" INPUT "$pos" TSM-LOCK
    done
    unset IFS
  else
    cat <<EOF
$ipt -w 5 -F TSM-LOCK 2>/dev/null || true
$ipt -w 5 -X TSM-LOCK 2>/dev/null || true
EOF
  fi
  if [[ $policy == ACCEPT || $policy == DROP ]]; then
    echo "$ipt -w 5 -P INPUT $policy"
  fi
  echo "while $ipt -w 5 -C DOCKER-USER -j TSM-FWD 2>/dev/null; do $ipt -w 5 -D DOCKER-USER -j TSM-FWD || return 1; done"
  if [[ -n $du_positions ]]; then
    echo "$ipt -w 5 -N TSM-FWD 2>/dev/null || $ipt -w 5 -F TSM-FWD"
    IFS=','
    for pos in $du_positions; do
      [[ $pos =~ ^[1-9][0-9]*$ ]] && _tsm_fw_insert_clamped "$ipt" DOCKER-USER "$pos" TSM-FWD
    done
    unset IFS
  else
    cat <<EOF
$ipt -w 5 -F TSM-FWD 2>/dev/null || true
$ipt -w 5 -X TSM-FWD 2>/dev/null || true
EOF
  fi
  if [[ $existed == 0 ]]; then
    # DOCKER-USER 是锁网时本项目创建的：仅当链内只剩本项目残留
    # （TSM-FWD 跳转已在上面删除）才连跳转与空链一并撤销；锁定
    # 期间 Docker 已创建/填充该链时保留链与 FORWARD 跳转（M8）。
    # 引号 FORWARD->DOCKER-USER 跳转同按位置清理（第
    # 二十二轮 9）：只在确认删链分支内删（链已有他人
    # 规则时保留链与跳转口径不变），否则 -X 被引号跳
    # 转引用、空链与跳转留存无出口。
    local du_quoted_delete
    du_quoted_delete=$(_tsm_fw_delete_quoted_jump_line "$ipt" FORWARD DOCKER-USER)
    printf 'if %s -w 5 -S DOCKER-USER >/dev/null 2>&1; then _tsm_du_n=$(%s -w 5 -S DOCKER-USER 2>/dev/null | grep -cvE %s || true); if [ "$_tsm_du_n" -eq 0 ]; then %s; while %s -w 5 -C FORWARD -j DOCKER-USER 2>/dev/null; do %s -w 5 -D FORWARD -j DOCKER-USER || return 1; done; %s -w 5 -F DOCKER-USER 2>/dev/null || true; %s -w 5 -X DOCKER-USER 2>/dev/null || true; else echo "提示：DOCKER-USER 已有非本项目规则（Docker 可能已在锁定期间创建），保留该链与 FORWARD 跳转。" >&2; fi; fi\n' \
      "$ipt" "$ipt" "'^-N DOCKER-USER$|^-A DOCKER-USER -j TSM-FWD$'" "$du_quoted_delete" "$ipt" "$ipt" "$ipt" "$ipt"
  else
    # 链原本存在：删掉本项目置于首位的跳转，按快照原位置恢复。
    # 引号 FORWARD 跳转先按位置删（第二十二轮 9），再删
    # 精确跳转并按原位置重插。
    _tsm_fw_delete_quoted_jump_line "$ipt" FORWARD DOCKER-USER
    echo "while $ipt -w 5 -C FORWARD -j DOCKER-USER 2>/dev/null; do $ipt -w 5 -D FORWARD -j DOCKER-USER || return 1; done"
    if [[ $jump == 1 && -z $fwd_positions ]]; then
      # 旧版快照未记录位置：近似恢复到 FORWARD 第 1 位（Docker 默认位置）
      echo "$ipt -w 5 -I FORWARD 1 -j DOCKER-USER"
    elif [[ $jump == 1 ]]; then
      IFS=','
      for pos in $fwd_positions; do
        [[ $pos =~ ^[1-9][0-9]*$ ]] && _tsm_fw_insert_clamped "$ipt" FORWARD "$pos" DOCKER-USER
      done
      unset IFS
    fi
  fi
}

# 解锁/恢复计划：按快照元数据生成（无快照时只删自有链，策略不动）。
tsm_fw_unlock_plan() {
  local backend=$1
  case $backend in
    iptables)
      _tsm_fw_restore_plan_family iptables v4
      # 快照记录 v6 absent（无 ip6tables 且 IPv6 禁用）时不生成
      # 注定失败的 ip6tables 命令（审计 M4）。
      if [[ $(tsm_fw_snapshot_meta input_policy_v6 || true) != absent ]]; then
        _tsm_fw_restore_plan_family ip6tables v6
      fi
      ;;
    nftables)
      _tsm_nft_delete_table_line tsm
      _tsm_nft_delete_table_line tsmhold
      ;;
    *)
      printf '错误：未知防火墙后端：%s\n' "$backend" >&2
      return 1
      ;;
  esac
  return 0
}

# IPv6 是否在本机启用（决定 ip6tables 缺失时是否拒绝锁网）。
# 计划生成函数在运行时调用本函数，定义顺序无碍。
tsm_ipv6_enabled() {
  [[ -e /proc/net/if_inet6 ]]
}

# 快照当前规则到 $TSM_FW_SNAPSHOT。任一必需查询失败即拒绝（不吞错）：
# 快照不完整就不锁网。快照含元数据（策略、DOCKER-USER 存在性）与
# 全量 save（仅作取证/手动恢复依据，自动恢复走部分撤销）。
# v4 格式带完整标记（末行 tsm-snapshot-complete=1），恢复前校验
# 头/backend/必需元数据/完整标记，截断快照绝不报恢复成功（M4）。
tsm_fw_snapshot() {
  local backend=$1 generation=${2:-}
  tsm_state_init || return 1
  if [[ -L $TSM_FW_SNAPSHOT || -d $TSM_FW_SNAPSHOT ]]; then
    printf '错误：快照路径 %s 是符号链接或目录，拒绝写入。\n' "$TSM_FW_SNAPSHOT" >&2
    return 1
  fi
  local tmp
  tmp=$(mktemp "$TSM_STATE/.firewall.snapshot.XXXXXX") || return 1
  if ! TSM_SNAPSHOT_GENERATION=$generation \
      _tsm_fw_snapshot_generate "$backend" >"$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  if ! { chmod 600 "$tmp" && tsm_fsync_path "$tmp" &&
    mv -f "$tmp" "$TSM_FW_SNAPSHOT"; }; then
    rm -f "$tmp"
    return 1
  fi
  # mv 已成功后目录 fsync 失败只警告：快照已落盘，报错与事实不符
  tsm_fsync_path "$TSM_STATE" ||
    log_warn "快照目录 fsync 失败（快照已写入，断电时可能丢失）。"
}

_tsm_fw_snapshot_generate() {
  local backend=$1
  printf '# tsm firewall snapshot v4 backend=%s time=%s\n' "$backend" "$(date -Is)"
  printf '# state=pre-lock\n'
  printf '# backend=%s\n' "$backend"
  # 代次绑定（第二十八轮中危）：快照与 guard 状态
  # 同代次才互认，旧周期快照冒充本周期恢复依据
  # 在 confirm/repair 证据校验被拒。旧快照无此行，
  # 按 legacy 口径只验完整性（状态亦无代次时）。
  if [[ ${TSM_SNAPSHOT_GENERATION:-} =~ ^[A-Za-z0-9._-]+$ ]]; then
    printf '# generation=%s\n' "$TSM_SNAPSHOT_GENERATION"
  fi
  case $backend in
    iptables)
      tsm_have iptables || return 1
      if tsm_ipv6_enabled && ! tsm_have ip6tables; then
        printf '错误：本机启用了 IPv6 但无 ip6tables，无法锁定 IPv6 入站，拒绝锁网。\n' >&2
        return 1
      fi
      local fam ipt policy existed jump
      for fam in v4 v6; do
        if [[ $fam == v4 ]]; then ipt=iptables; else ipt=ip6tables; fi
        if [[ $fam == v6 ]] && ! tsm_have ip6tables; then
          printf '# input_policy_v6=absent\n# docker_user_existed_v6=0\n# docker_user_jump_existed_v6=0\n'
          printf '# input_lock_jump_positions_v6=\n# forward_docker_user_jump_positions_v6=\n# docker_user_fwd_jump_positions_v6=\n'
          continue
        fi
        local input_rules forward_rules du_rules full_rules residual
        input_rules=$(tsm_timeout 15 "$ipt" -w 5 -S INPUT 2>/dev/null) || return 1
        forward_rules=$(tsm_timeout 15 "$ipt" -w 5 -S FORWARD 2>/dev/null) || return 1
        full_rules=$(tsm_timeout 15 "$ipt" -w 5 -S 2>/dev/null) || return 1
        # 未闭合 comment/续行可藏残留跳转（第八轮）：无法判定，
        # 拒绝锁网，绝不把藏起来的 -j TSM-LOCK 当干净。
        if _tsm_ipt_rules_suspect "$full_rules"; then
          printf '错误：%s 规则含未闭合/内嵌引号或 comment 续行，无法判定 TSM 残留，拒绝锁网。请经救援控制台核查含换行 comment 的规则后重试。\n' "$ipt" >&2
          return 1
        fi
        # 平衡引号换行 comment 伪造段（第九轮 5）：-S 与 save
        # 交叉校验不一致/采集失败，无法判定残留，拒绝锁网。
        if ! _tsm_fw_ipt_crosscheck_ok "$ipt" "$full_rules"; then
          printf '错误：%s 规则集交叉校验失败，无法判定 TSM 残留，拒绝锁网。请经救援控制台核查含换行 comment 的规则后重试。\n' "$ipt" >&2
          return 1
        fi
        # 残留检测（审计 M9）：任意链、任意条件引用 TSM-LOCK/TSM-FWD
        # 的跳转/goto，或自有链本身残留，全部拒绝锁网。只认精确
        # 无条件跳转会让恢复删链失败、半回滚楔死。
        local stripped_rules
        stripped_rules=$(while IFS= read -r _l; do tsm_strip_ipt_comment "$_l"; printf '\n'; done <<<"$full_rules")
        residual=$(printf '%s\n' "$stripped_rules" |
          grep -E '(^| )-[jg] TSM-(LOCK|FWD)( |$)|^-N TSM-(LOCK|FWD)$|^-A TSM-HOLD(-FWD)? |^-A INPUT -j TSM-HOLD$|^-A FORWARD -j TSM-HOLD-FWD$|(^| )-g (TSM-HOLD-FWD|TSM-HOLD|DOCKER-USER)( |$)' || true)
        # 保留的空 hold 链（无规则、仅他人条件引用）不拒绝锁网：
        # 重应用 hold 重建会临时填充、撤 hold 后恢复空链（M4）。
        # 空 TSM-LOCK/TSM-FWD 仅他人引用同等豁免（第八轮）：
        # unlock 后 -X 失败保留的空链不拒绝再锁，提示后放行；
        # 链非空/关键跳转/无引用仍拒绝。锁网计划会 flush 复用
        # 该链，他人引用随之落入锁定链（与 hold 复用同理）。
        if [[ -n $residual ]]; then
          local exempt_lock=0 exempt_fwd=0 filtered_residual="" _rl
          printf '%s\n' "$full_rules" | _tsm_ipt_empty_chain_exempt TSM-LOCK && exempt_lock=1
          printf '%s\n' "$full_rules" | _tsm_ipt_empty_chain_exempt TSM-FWD && exempt_fwd=1
          while IFS= read -r _rl; do
            [[ -n $_rl ]] || continue
            if ((exempt_lock)) && { [[ $_rl == "-N TSM-LOCK" ]] ||
                 [[ $_rl =~ (^|[[:space:]])-[jg][[:space:]]TSM-LOCK([[:space:]]|$) ]]; }; then
              continue
            fi
            if ((exempt_fwd)) && { [[ $_rl == "-N TSM-FWD" ]] ||
                 [[ $_rl =~ (^|[[:space:]])-[jg][[:space:]]TSM-FWD([[:space:]]|$) ]]; }; then
              continue
            fi
            filtered_residual+="$_rl"$'\n'
          done <<<"$residual"
          residual=${filtered_residual%$'\n'}
          ((exempt_lock)) &&
            printf '提示：%s 存在保留的空 TSM-LOCK 链（他人规则引用，无锁定效果），不拒绝再锁。\n' "$ipt" >&2
          ((exempt_fwd)) &&
            printf '提示：%s 存在保留的空 TSM-FWD 链（他人规则引用，无锁定效果），不拒绝再锁。\n' "$ipt" >&2
        fi
        if grep -qx -- '-N DOCKER-USER' <<<"$stripped_rules" &&
           printf '%s\n' "$full_rules" | _tsm_ipt_empty_chain_exempt DOCKER-USER; then
          printf '提示：%s 存在保留的空 DOCKER-USER 链（他人规则引用，无锁定效果），不拒绝再锁。\n' "$ipt" >&2
        fi
        if [[ -n $residual ]]; then
          printf '错误：%s 存在残留的 TSM 链/跳转，拒绝锁网：\n%s\n' \
            "$ipt" "$(tsm_strip_ctrl "$residual")" >&2
          printf '这通常是上次锁网崩溃/手工清理不净的残留。请先 tvm unlock，或经救援控制台核查后手动删除 TSM-LOCK/TSM-FWD 跳转与链，再重试。\n' >&2
          return 1
        fi
        policy=$(printf '%s\n' "$input_rules" | awk '$1=="-P"{print $3}')
        [[ $policy == ACCEPT || $policy == DROP ]] || return 1
        printf '# input_policy_%s=%s\n' "$fam" "$policy"
        # DOCKER-USER 存在性：区分「链不存在」与「命令失败」
        # （锁冲突/权限），后者拒绝锁网，不误判 existed=0。
        local du_err
        if du_rules=$(tsm_timeout 15 "$ipt" -w 5 -S DOCKER-USER 2>&1); then
          existed=1
        elif [[ $du_rules == *"No chain/target/match by that name"* ]]; then
          existed=0; du_rules=""
        else
          du_err=$(tsm_strip_ctrl "$du_rules")
          printf '错误：%s -S DOCKER-USER 查询失败（非链不存在）：%s，拒绝锁网。\n' "$ipt" "$du_err" >&2
          return 1
        fi
        printf '# docker_user_existed_%s=%s\n' "$fam" "$existed"
        # 记录 FORWARD 跳转原位置（逗号分隔），恢复时按原位放回。
        # TSM 跳转位置恒为空（残留已在上面拒绝），保留键兼容旧格式。
        local pos_fwd
        pos_fwd=$(printf '%s\n' "$forward_rules" | awk '$1=="-A"&&$2=="FORWARD"{n++; if($3=="-j"&&$4=="DOCKER-USER") printf "%s%d", (c++?",":""), n}')
        if [[ -n $pos_fwd ]]; then jump=1; else jump=0; fi
        printf '# docker_user_jump_existed_%s=%s\n' "$fam" "$jump"
        printf '# input_lock_jump_positions_%s=\n' "$fam"
        printf '# forward_docker_user_jump_positions_%s=%s\n' "$fam" "$pos_fwd"
        printf '# docker_user_fwd_jump_positions_%s=\n' "$fam"
      done
      echo '# --- iptables -w 5 -S ---'
      tsm_timeout 15 iptables -w 5 -S 2>/dev/null || return 1
      echo '# --- iptables -w 5 -t nat -S ---'
      tsm_timeout 15 iptables -w 5 -t nat -S 2>/dev/null || return 1
      echo '# --- iptables-save ---'
      tsm_timeout 15 iptables-save 2>/dev/null || return 1
      if tsm_have ip6tables; then
        echo '# --- ip6tables -w 5 -S ---'
        tsm_timeout 15 ip6tables -w 5 -S 2>/dev/null || return 1
        echo '# --- ip6tables -w 5 -t nat -S ---'
        tsm_timeout 15 ip6tables -w 5 -t nat -S 2>/dev/null || return 1
        echo '# --- ip6tables-save ---'
        tsm_timeout 15 ip6tables-save 2>/dev/null || return 1
      fi
      ;;
    nftables)
      tsm_have nft || return 1
      local ruleset
      ruleset=$(tsm_timeout 15 nft list ruleset 2>/dev/null) || return 1
      # 未闭合 comment/续行可藏 table 行（第八轮）：无法判定
      # 是否已有 tsm/tsmhold 表，拒绝锁网。
      if _tsm_nft_rules_suspect "$ruleset"; then
        printf '错误：nft 规则含未闭合/内嵌引号或 comment 续行，无法判定残留表，拒绝锁网。请经救援控制台核查后重试。\n' >&2
        return 1
      fi
      # 残留/foreign 表检测（审计 M3）：inet tsm/tsmhold 已存在时
      # 拒绝锁网，绝不 flush/整表删除他人同名表。
      if grep -Eq '^table inet (tsm|tsmhold) ' <<<"$ruleset"; then
        printf '错误：nft 已存在 table inet tsm/tsmhold（残留锁定或他人同名表），拒绝锁网。\n' >&2
        printf '请先 tvm unlock 清理残留；若是他人表，请改名或经救援控制台核查后再试。\n' >&2
        return 1
      fi
      echo '# --- nft list ruleset ---'
      printf '%s\n' "$ruleset"
      ;;
    *) return 1 ;;
  esac
  printf '# tsm-snapshot-complete=1\n'
}

# 快照文件信任（第二十八轮中危）：符号链接/非普通
# 文件、属主非当前 euid（生产 root）、他人可写或
# 非属主组可写一律不采信——快照决定恢复的策略与
# 跳转位置，他人可改即恢复依据可伪造。
_tsm_fw_snapshot_trusted() {
  [[ -f $TSM_FW_SNAPSHOT && ! -L $TSM_FW_SNAPSHOT ]] ||
    return 1
  local owner group mode
  read -r owner group mode <<<"$(stat -c '%u %g %a' \
    -- "$TSM_FW_SNAPSHOT" 2>/dev/null)" || return 1
  [[ $owner == "$(id -u)" ]] || return 1
  [[ $mode =~ ^[0-7]{3,4}$ ]] || return 1
  (( (8#$mode & 8#002) == 0 )) || return 1
  if (( (8#$mode & 8#020) != 0 )); then
    [[ $group == "$(id -g)" ]] || return 1
  fi
  return 0
}

# 快照完整性校验（审计 M4）：头、backend、state、必需元数据、
# 取证段、v4 完整标记。任一缺失返回 1，恢复绝不报成功。
# 旧版 v2/v3 快照无完整标记与 backend 元数据行，按核心元数据校验
# 兼容（位置键可缺），不让存量快照变砖。
tsm_fw_snapshot_validate() {
  local backend=$1 header version snap_backend
  [[ -f $TSM_FW_SNAPSHOT ]] || {
    printf '错误：无防火墙快照（%s），无法自动恢复。\n' "$TSM_FW_SNAPSHOT" >&2
    return 1
  }
  _tsm_fw_snapshot_trusted || {
    printf '错误：快照文件不信任（符号链接/属主/mode 异常：%s），拒绝自动恢复。请经救援控制台核查。\n' "$TSM_FW_SNAPSHOT" >&2
    return 1
  }
  header=$(head -1 "$TSM_FW_SNAPSHOT")
  # 版本限定（第二十八轮中危）：只认已知 v2/v3/v4，
  # 未来/伪造高版本不按旧解析口径放行。
  if [[ ! $header =~ ^#\ tsm\ firewall\ snapshot\ v(2|3|4)\ backend=(iptables|nftables)([[:space:]]|$) ]]; then
    printf '错误：快照头损坏或未知格式，拒绝自动恢复。请经救援控制台手动检查。\n' >&2
    return 1
  fi
  version=${BASH_REMATCH[1]}
  snap_backend=${BASH_REMATCH[2]}
  if [[ $snap_backend != "$backend" ]]; then
    printf '错误：快照后端为 %s，与当前后端 %s 不一致，拒绝自动恢复。\n' "$snap_backend" "$backend" >&2
    return 1
  fi
  if [[ $(tsm_fw_snapshot_meta state || true) != pre-lock ]]; then
    printf '错误：快照缺少 state=pre-lock 标记，可能不是锁前快照，拒绝自动恢复。\n' >&2
    return 1
  fi
  local meta_backend
  meta_backend=$(tsm_fw_snapshot_meta backend || true)
  if [[ -n $meta_backend && $meta_backend != "$backend" ]]; then
    printf '错误：快照 backend 元数据不一致，拒绝自动恢复。\n' >&2
    return 1
  fi
  # 完整标记须为末个非空行（第八轮低危）：证据段 comment 换行
  # 伪造的同名行不算数，截断快照绝不报完整。
  if ((10#$version >= 4)) &&
     [[ $(awk 'NF{last=$0} END{print last}' "$TSM_FW_SNAPSHOT") != '# tsm-snapshot-complete=1' ]]; then
    printf '错误：快照缺少完整标记（可能截断），拒绝自动恢复。请经救援控制台手动检查。\n' >&2
    return 1
  fi
  case $backend in
    iptables)
      local fam key value
      for fam in v4 v6; do
        for key in "input_policy_$fam" "docker_user_existed_$fam" "docker_user_jump_existed_$fam"; do
          _tsm_fw_snapshot_meta_present "$key" || {
            printf '错误：快照缺少必需元数据 %s，拒绝自动恢复。\n' "$key" >&2
            return 1
          }
        done
        if ((10#$version >= 4)); then
          for key in "input_lock_jump_positions_$fam" \
            "forward_docker_user_jump_positions_$fam" \
            "docker_user_fwd_jump_positions_$fam"; do
            _tsm_fw_snapshot_meta_present "$key" || {
              printf '错误：快照缺少必需元数据 %s，拒绝自动恢复。\n' "$key" >&2
              return 1
            }
          done
        fi
        value=$(tsm_fw_snapshot_meta "input_policy_$fam" || true)
        case $value in
          ACCEPT|DROP) ;;
          absent) [[ $fam == v6 ]] || { printf '错误：快照 input_policy_v4 异常，拒绝自动恢复。\n' >&2; return 1; } ;;
          *) printf '错误：快照 input_policy_%s=%s 异常，拒绝自动恢复。\n' "$fam" "$value" >&2; return 1 ;;
        esac
        for key in "docker_user_existed_$fam" "docker_user_jump_existed_$fam"; do
          value=$(tsm_fw_snapshot_meta "$key" || true)
          [[ $value == 0 || $value == 1 ]] || {
            printf '错误：快照 %s=%s 异常，拒绝自动恢复。\n' "$key" "$value" >&2
            return 1
          }
        done
      done
      local section
      for section in '# --- iptables -w 5 -S ---' '# --- iptables -w 5 -t nat -S ---' '# --- iptables-save ---'; do
        grep -qxF "$section" "$TSM_FW_SNAPSHOT" || {
          printf '错误：快照缺少取证段 %s（可能截断），拒绝自动恢复。\n' "$section" >&2
          return 1
        }
      done
      if [[ $(tsm_fw_snapshot_meta input_policy_v6 || true) != absent ]]; then
        for section in '# --- ip6tables -w 5 -S ---' '# --- ip6tables -w 5 -t nat -S ---' '# --- ip6tables-save ---'; do
          grep -qxF "$section" "$TSM_FW_SNAPSHOT" || {
            printf '错误：快照缺少取证段 %s（可能截断），拒绝自动恢复。\n' "$section" >&2
            return 1
          }
        done
      fi
      ;;
    nftables)
      grep -qxF '# --- nft list ruleset ---' "$TSM_FW_SNAPSHOT" || {
        printf '错误：快照缺少 nft 取证段（可能截断），拒绝自动恢复。\n' >&2
        return 1
      }
      ;;
    *) return 1 ;;
  esac
  return 0
}

# 执行计划文本（逐行 eval 仅限本项目生成的固定命令）。
# 假执行器注入仅在有效测试模式下允许，生产模式出现即拒绝。
tsm_fw_exec_plan() {
  local plan=$1 line
  if [[ -n ${TSM_FW_EXEC:-} ]] && ! tsm_test_mode; then
    printf '错误：TSM_FW_EXEC 是测试注入钩子，生产模式下拒绝执行。\n' >&2
    return 1
  fi
  local plan_timeout=${TSM_PLAN_TIMEOUT:-30}
  # 数值环境变量白名单校验后才用（防算术注入/超大值，审计 M11）
  _tsm_uint_in_range "$plan_timeout" 1 3600 || plan_timeout=30
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    if [[ -n ${TSM_FW_EXEC:-} ]]; then
      "$TSM_FW_EXEC" "$line" || return 1
    elif tsm_have timeout; then
      # 逐行超时（nft/iptables 内核侧挂起不持锁死等）且关闭单实例
      # 锁 fd 9（子进程不继承锁，审计 M8）。计划行含 return，
      # 包进函数 eval 保持原语义。
      timeout --kill-after=2 "$plan_timeout" \
        bash -c '_tsm_plan_line() { eval "$1"; }; _tsm_plan_line "$1"' _ "$line" 9>&- || return 1
    else
      ( exec 9>&-; eval "$line" ) || return 1
    fi
  done <<<"$plan"
}

# 从快照恢复：只撤销本项目改动（删自有链/跳转、恢复 INPUT 策略、
# 按元数据处理 DOCKER-USER），不全量覆盖。任一族失败明确报错，
# 返回非零表示半回滚，调用方必须留状态并提示救援控制台。
tsm_fw_restore() {
  local backend=$1
  [[ -f $TSM_FW_SNAPSHOT ]] || {
    printf '错误：无防火墙快照（%s），无法自动恢复。请经救援控制台手动检查。\n' "$TSM_FW_SNAPSHOT" >&2
    return 1
  }
  # 快照完整性先行（M4）：截断/元数据缺失绝不执行恢复计划、
  # 绝不报成功，调用方据此留 rollback-failed。
  tsm_fw_snapshot_validate "$backend" || return 1
  if [[ $backend == nftables ]] && grep -Eq '^table inet (tsm|tsmhold) ' "$TSM_FW_SNAPSHOT"; then
    printf '错误：快照显示锁前已存在 table inet tsm/tsmhold（他人同名表），拒绝自动整表删除。请经救援控制台手动核查。\n' >&2
    return 1
  fi
  # 恢复前留一份当前规则取证（失败仅警告，不阻断恢复）。
  if [[ -z ${TSM_FW_EXEC:-} ]]; then
    local evidence
    evidence=$(mktemp "$TSM_STATE/firewall.before-restore.$(date +%Y%m%d%H%M%S).XXXXXX") || evidence=""
    [[ -n $evidence ]] || { log_warn "恢复前规则取证文件创建失败（不阻断恢复）。"; evidence=/dev/null; }
    case $backend in
      iptables)
        { tsm_timeout 15 iptables-save 2>/dev/null; tsm_timeout 15 ip6tables-save 2>/dev/null; } \
          >"$evidence" 2>/dev/null && chmod 600 "$evidence" \
          || log_warn "恢复前规则取证失败（不阻断恢复）。"
        ;;
      nftables)
        tsm_timeout 15 nft list ruleset >"$evidence" 2>/dev/null && chmod 600 "$evidence" \
          || log_warn "恢复前规则取证失败（不阻断恢复）。"
        ;;
    esac
  fi
  local plan
  plan=$(tsm_fw_unlock_plan "$backend") || return 1
  if ! tsm_fw_exec_plan "$plan"; then
    printf '错误：防火墙恢复部分失败（半回滚）。请立即经救援控制台检查 INPUT/FORWARD 规则。\n' >&2
    return 1
  fi
  if [[ -z ${TSM_FW_EXEC:-} ]] && ! tsm_fw_restore_verify "$backend"; then
    printf '错误：防火墙恢复校验未通过（半回滚）。请立即经救援控制台检查。\n' >&2
    return 1
  fi
  return 0
}

# 恢复后校验：自有链按快照期望消失（残留场景期望空链，M10）、
# 无残留跳转、INPUT 策略与跳转位置与快照一致（位置 clamp 到链尾
# 视为一致，M8）。计划行多带 || true（幂等），靠这里判定半回滚。
_tsm_positions_match() { # want got chain_len
  local want=$1 got=$2 chain_len=$3
  [[ $want == "$got" ]] && return 0
  local -a w=() g=()
  local IFS=','
  # shellcheck disable=SC2206
  w=($want)
  # shellcheck disable=SC2206
  g=($got)
  unset IFS
  ((${#w[@]} == ${#g[@]})) || return 1
  local i
  for ((i = 0; i < ${#w[@]}; i++)); do
    [[ ${w[i]} =~ ^[1-9][0-9]*$ && ${g[i]} =~ ^[1-9][0-9]*$ ]] || return 1
    if ((10#${w[i]} == 10#${g[i]})); then
      continue
    fi
    # clamp：原位置越界时插入链尾，got 应落在链尾段
    if ((10#${w[i]} > 10#${g[i]} && 10#${g[i]} >= chain_len - (${#g[@]} - 1 - i))); then
      continue
    fi
    return 1
  done
  return 0
}

tsm_fw_restore_verify() {
  local backend=$1 fam ipt policy want rules
  case $backend in
    iptables)
      tsm_have iptables || {
        printf '错误：未找到 iptables，无法校验恢复。\n' >&2
        return 1
      }
      if tsm_ipv6_enabled && ! tsm_have ip6tables; then
        printf '错误：本机启用了 IPv6 但未找到 ip6tables，无法校验 IPv6 恢复。\n' >&2
        return 1
      fi
      for fam in v4 v6; do
        if [[ $fam == v4 ]]; then ipt=iptables; else ipt=ip6tables; fi
        tsm_have "$ipt" || continue
        rules=$(tsm_timeout 15 "$ipt" -w 5 -S 2>/dev/null) || {
          printf '错误：%s -S 执行失败，无法校验恢复。\n' "$ipt" >&2
          return 1
        }
        # 未闭合 comment/续行可藏残留跳转（第八轮）：无法判定
        # 恢复是否完成，不报成功。
        if _tsm_ipt_rules_suspect "$rules"; then
          printf '错误：%s 规则含未闭合/内嵌引号或 comment 续行，无法判定恢复是否完成（不报成功）。\n' "$ipt" >&2
          return 1
        fi
        # 平衡引号伪造段（第九轮 5）：交叉校验不一致无法判定
        # 恢复是否完成，不报成功。
        if ! _tsm_fw_ipt_crosscheck_ok "$ipt" "$rules"; then
          printf '错误：%s 规则集交叉校验失败，无法判定恢复是否完成（不报成功）。\n' "$ipt" >&2
          return 1
        fi
        local want_input want_fwd want_du got_input got_fwd got_du
        want_input=$(tsm_fw_snapshot_meta "input_lock_jump_positions_$fam" || true)
        want_fwd=$(tsm_fw_snapshot_meta "forward_docker_user_jump_positions_$fam" || true)
        want_du=$(tsm_fw_snapshot_meta "docker_user_fwd_jump_positions_$fam" || true)
        got_input=$(printf '%s\n' "$rules" | awk '$1=="-A"&&$2=="INPUT"{n++; if($3=="-j"&&$4=="TSM-LOCK") printf "%s%d", (c++?",":""), n}')
        got_fwd=$(printf '%s\n' "$rules" | awk '$1=="-A"&&$2=="FORWARD"{n++; if($3=="-j"&&$4=="DOCKER-USER") printf "%s%d", (c++?",":""), n}')
        got_du=$(printf '%s\n' "$rules" | awk '$1=="-A"&&$2=="DOCKER-USER"{n++; if($3=="-j"&&$4=="TSM-FWD") printf "%s%d", (c++?",":""), n}')
        local len_input len_fwd len_du
        len_input=$(printf '%s\n' "$rules" | grep -c '^-A INPUT ' || true)
        len_fwd=$(printf '%s\n' "$rules" | grep -c '^-A FORWARD ' || true)
        len_du=$(printf '%s\n' "$rules" | grep -c '^-A DOCKER-USER ' || true)
        # hold 残留校验：活动 hold（有规则/无条件跳转）必须消失；
        # 他人引用保留的空 hold 链无锁定效果，不判恢复失败（M4）。
        local stripped_verify
        stripped_verify=$(while IFS= read -r _l; do tsm_strip_ipt_comment "$_l"; printf '\n'; done <<<"$rules")
        if grep -Eq '^-A TSM-HOLD(-FWD)? |^-A INPUT -j TSM-HOLD$|^-A FORWARD -j TSM-HOLD-FWD$' <<<"$stripped_verify"; then
          printf '错误：%s 仍有活动 TSM-HOLD 残留，恢复未完成。\n' "$ipt" >&2
          return 1
        fi
        # goto 判定贯通恢复侧（第十轮 3）：goto 自有链（尤其空
        # HOLD）与 audit BAD 口径一致，恢复后仍在即未完成，
        # 不报成功；须人工核查删除该 goto 规则。
        if grep -Eq '(^| )-g (TSM-LOCK|TSM-FWD|TSM-HOLD-FWD|TSM-HOLD|DOCKER-USER)( |$)' <<<"$stripped_verify"; then
          printf '错误：%s 仍有 goto (-g) 引用自有链，恢复未完成。请核查后删除该 goto 规则再重试。\n' "$ipt" >&2
          return 1
        fi
        # 自有链期望：快照有残留跳转位置时恢复计划重建空链，
        # 校验期望空链存在；否则链必须消失（M10）。
        local chain want_pos chain_rules
        for chain in TSM-LOCK TSM-FWD; do
          if [[ $chain == TSM-LOCK ]]; then want_pos=$want_input; else want_pos=$want_du; fi
          chain_rules=$(printf '%s\n' "$rules" | grep -c "^-A $chain " || true)
          if [[ -n $want_pos ]]; then
            if ! grep -qx -- "-N $chain" <<<"$rules" || ((chain_rules > 0)); then
              printf '错误：%s %s 应为恢复的空链（快照残留位置 [%s]），恢复未完成。\n' "$ipt" "$chain" "$want_pos" >&2
              return 1
            fi
          elif grep -qx -- "-N $chain" <<<"$rules" || ((chain_rules > 0)); then
            # 空链仅他人引用豁免（第八轮，与 hold 同等）：-X 失败
            # 保留的空链无锁定效果，不判半回滚并提示；链非空或
            # 关键跳转仍在则严格报错。
            if ((chain_rules == 0)) &&
               printf '%s\n' "$rules" | _tsm_ipt_empty_chain_exempt "$chain"; then
              printf '提示：%s %s 为保留的空链（他人规则引用，无锁定效果），不判恢复失败；重新锁网前请核查后手动删除。\n' \
                "$ipt" "$chain" >&2
            else
              printf '错误：%s %s 链仍存在，恢复未完成。\n' "$ipt" "$chain" >&2
              return 1
            fi
          fi
        done
        if ! _tsm_positions_match "$want_input" "$got_input" "$len_input"; then
          printf '错误：%s INPUT->TSM-LOCK 跳转位置为 [%s]，快照为 [%s]，恢复未完成。\n' "$ipt" "$got_input" "$want_input" >&2
          return 1
        fi
        if ! _tsm_positions_match "$want_du" "$got_du" "$len_du"; then
          printf '错误：%s DOCKER-USER->TSM-FWD 跳转位置为 [%s]，快照为 [%s]，恢复未完成。\n' "$ipt" "$got_du" "$want_du" >&2
          return 1
        fi
        local existed du_retained=0
        existed=$(tsm_fw_snapshot_meta "docker_user_existed_$fam" || true)
        if [[ $existed == 0 ]] && grep -qx -- '-N DOCKER-USER' <<<"$rules"; then
          local foreign
          foreign=$(printf '%s\n' "$rules" | grep -cE '^-A DOCKER-USER ' || true)
          local tsm_jumps
          tsm_jumps=$(printf '%s\n' "$rules" | grep -cE '^-A DOCKER-USER -j TSM-FWD$' || true)
          if ((foreign > tsm_jumps)); then
            # Docker 在锁定期间创建/填充：保留链与跳转属预期（M8）
            du_retained=1
          elif ((foreign == 0)) &&
               printf '%s\n' "$rules" | _tsm_ipt_empty_chain_exempt DOCKER-USER; then
            # 空 DOCKER-USER 仅他人引用豁免（第八轮）：-X 失败
            # 保留的空链无锁定效果，不判半回滚并提示；FORWARD
            # 跳转位置仍在下面严格校验。
            printf '提示：%s DOCKER-USER 为保留的空链（他人规则引用，无锁定效果），不判恢复失败；重新锁网前请核查后手动删除。\n' \
              "$ipt" >&2
          else
            printf '错误：%s DOCKER-USER 链仍存在且只剩本项目残留（锁前不存在），恢复未完成。\n' "$ipt" >&2
            return 1
          fi
        fi
        if ((du_retained == 0)); then
          if [[ -z $want_fwd && $(tsm_fw_snapshot_meta "docker_user_jump_existed_$fam" || true) == 1 ]]; then
            [[ -n $got_fwd ]] || { printf '错误：%s FORWARD->DOCKER-USER 跳转丢失，恢复未完成。\n' "$ipt" >&2; return 1; }
          elif ! _tsm_positions_match "$want_fwd" "$got_fwd" "$len_fwd"; then
            printf '错误：%s FORWARD->DOCKER-USER 跳转位置为 [%s]，快照为 [%s]，恢复未完成。\n' "$ipt" "$got_fwd" "$want_fwd" >&2
            return 1
          fi
        fi
        want=$(tsm_fw_snapshot_meta "input_policy_$fam" || true)
        if [[ $want == ACCEPT || $want == DROP ]]; then
          policy=$(printf '%s\n' "$rules" | awk '$1=="-P"&&$2=="INPUT"{print $3}')
          if [[ $policy != "$want" ]]; then
            printf '错误：%s INPUT 策略为 %s，快照为 %s，恢复未完成。\n' "$ipt" "${policy:-未知}" "$want" >&2
            return 1
          fi
        fi
      done
      ;;
    nftables)
      tsm_have nft || {
        printf '错误：未找到 nft，无法校验恢复。\n' >&2
        return 1
      }
      local tbl st=1
      for tbl in tsm tsmhold; do
        st=0
        tsm_nft_table_state "$tbl" || st=$?
        if ((st == 0)); then
          printf '错误：nft table inet %s 仍存在，恢复未完成。\n' "$tbl" >&2
          return 1
        elif ((st == 2)); then
          printf '错误：nft list table inet %s 失败，无法判定恢复是否完成（不报成功）。\n' "$tbl" >&2
          return 1
        fi
      done
      ;;
    *) return 1 ;;
  esac
  return 0
}
