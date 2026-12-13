# shellcheck shell=bash
# 状态体检：Tailscale / cloudflared / WebDAV 的只读状态读取。
# 工具不存在时明确报「未安装」，不崩溃。由 tvm-common.sh 加载。

# 输出 TSV 键值：installed, backend_state, dns_name, tailnet_ip, tags,
# key_expiry, magic_dns。tailscale 不存在时 installed=0。
tsm_tailscale_facts() {
  if ! tsm_have tailscale; then
    printf 'installed\t0\n'
    return 0
  fi
  printf 'installed\t1\n'
  local json
  json=$(tsm_timeout 10 tailscale status --json 2>/dev/null) || json=""
  if [[ -z $json ]]; then
    printf 'backend_state\tunknown\n'
    return 0
  fi
  if tsm_have python3; then
    # 严格类型校验（审计 M12）：畸形 JSON/字段类型错误一律
    # facts_error=1 + backend_state=unknown，绝不 fail-open 报
    # 密钥过期已关闭；所有值剥控制字符，DNSName 换行不能伪造
    # TSV 行（online/IP/expiry）。
    printf '%s' "$json" | python3 -c '
import ipaddress, json, sys
def clean(v):
    return "".join(c for c in v if c >= " " and c != "\x7f")
def fail():
    print("backend_state\tunknown")
    print("facts_error\t1")
    raise SystemExit
try:
    d = json.load(sys.stdin)
except Exception:
    fail()
if not isinstance(d, dict):
    fail()
self_ = d.get("Self")
if not isinstance(self_, dict):
    fail()
state = d.get("BackendState", "unknown")
dns = self_.get("DNSName", "")
# falsy 畸形值（false/0/""）不许 or 兜底成合法空值（低危）：
# 键存在时类型必须正确，仅缺失/None 按空处理。
addrs = self_.get("TailscaleIPs")
if addrs is None: addrs = []
tags = self_.get("Tags")
if tags is None: tags = []
expiry = self_.get("KeyExpiry")
if expiry is None: expiry = ""
online = self_.get("Online", False)
magic = d.get("MagicDNSSuffix")
if magic is None: magic = ""
if not isinstance(state, str) or not isinstance(dns, str):
    fail()
if not isinstance(addrs, list) or not all(isinstance(a, str) for a in addrs):
    fail()
if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
    fail()
if not isinstance(expiry, str) or not isinstance(online, bool):
    fail()
if not isinstance(magic, str):
    fail()
if "KeyExpiry" not in self_ and state == "Running" and online and addrs:
    try:
        addresses = [ipaddress.ip_address(addr) for addr in addrs]
    except ValueError:
        fail()
    networks = (ipaddress.ip_network("100.64.0.0/10"),
                ipaddress.ip_network("fd7a:115c:a1e0::/48"))
    if any(address in network for address in addresses for network in networks):
        expiry = "0001-01-01T00:00:00Z"
print("backend_state\t%s" % clean(state))
print("dns_name\t%s" % clean(dns.rstrip(".")))
print("tailnet_ip\t%s" % clean(addrs[0] if addrs else ""))
print("tags\t%s" % clean(",".join(tags)))
print("key_expiry\t%s" % clean(expiry))
print("magic_dns\t%s" % ("1" if magic else "0"))
print("online\t%s" % ("1" if online else "0"))
' || printf 'backend_state\tunknown\nfacts_error\t1\n'
  else
    # 无 python3 时的粗粒度回退：只报在线与地址，地址形状校验
    local ip
    ip=$(tsm_timeout 10 tailscale ip -4 2>/dev/null | head -1 || true)
    ip=$(tsm_strip_ctrl "$ip")
    if [[ ! $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then ip=""; fi
    printf 'backend_state\t%s\n' "$([[ -n $ip ]] && echo Running || echo unknown)"
    printf 'tailnet_ip\t%s\n' "$ip"
  fi
}

tsm_fact_get() { # tsm_fact_get 键 <<< "$facts"
  local key=$1 k v
  while IFS=$'\t' read -r k v; do
    [[ $k == "$key" ]] && { printf '%s' "$v"; return 0; }
  done
  return 1
}

# tailscale0 接口是否存在（可被测试覆写）。
tsm_tailscale0_exists() {
  [[ -d /sys/class/net/tailscale0 ]]
}

# 密钥过期判定：只接受已关闭（零时间）。未关闭一律拒绝锁网，
# 与文档「服务器节点必须关闭密钥过期」对齐，不做剩余天数放行：
# 锁定后密钥过期即管理通道断裂且公网已锁，只能走救援控制台。
tsm_key_expiry_ok() { # $1=KeyExpiry 原始值
  local expiry=$1
  if [[ $expiry == 0001-01-01T00:00:00Z ]]; then
    return 0
  fi
  if [[ -z $expiry ]]; then
    printf '未取得节点密钥过期信息，无法确认已关闭密钥过期。拒绝锁网；请在管理控制台确认已 Disable key expiry。\n' >&2
    return 1
  fi
  printf '节点密钥过期未关闭（将于 %s 过期）。请先在管理控制台关闭密钥过期（Disable key expiry），再锁网。\n' "$expiry" >&2
  return 1
}

# Tailscale SSH 是否启用（tailscaled 直接在 tailnet 地址上应答 SSH）。
tsm_tailscale_ssh_enabled() {
  tsm_have tailscale || return 1
  tsm_timeout 10 tailscale debug prefs 2>/dev/null |
    grep -Eq '"RunSSH"[[:space:]]*:[[:space:]]*true'
}

# 锁网前置条件（加厚版）：已安装、Running、Online、有 tailnet 地址、
# tailscale0 接口存在、密钥过期已关闭、sshd 至少监听一个 tailnet
# 地址（或 Tailscale SSH 已启用）。任一不满足返回 1。
tsm_tailscale_lock_preconditions() {
  # python3 是锁网硬依赖（解析 tailscale status --json 的
  # online/key_expiry）；缺失时明确报缺依赖，不误导为节点不在线。
  if ! tsm_have python3; then
    printf '缺少依赖 python3：锁网前置校验需要它解析 Tailscale 状态（online/密钥过期）。请先安装 python3 再锁网。\n' >&2
    return 1
  fi
  local facts installed state ip online expiry facts_error
  facts=$(tsm_tailscale_facts || true)
  facts_error=$(tsm_fact_get facts_error <<<"$facts" || true)
  if [[ $facts_error == 1 ]]; then
    printf 'Tailscale 状态数据畸形（JSON/字段类型异常），无法确认管理通道。拒绝锁网。\n' >&2
    return 1
  fi
  installed=$(tsm_fact_get installed <<<"$facts" || true)
  if [[ $installed != 1 ]]; then
    printf 'Tailscale 未安装。锁网前必须先安装并登录，否则锁网后无路可进。\n' >&2
    return 1
  fi
  state=$(tsm_fact_get backend_state <<<"$facts" || true)
  if [[ $state != Running ]]; then
    printf 'Tailscale 未处于运行状态（BackendState=%s）。请先 tailscale up 并验证 tailnet SSH 能通。\n' "$state" >&2
    return 1
  fi
  online=$(tsm_fact_get online <<<"$facts" || true)
  if [[ $online != 1 ]]; then
    printf 'Tailscale 节点未报告 Online（online=%s），管理通道不可靠。拒绝锁网。\n' "${online:-未知}" >&2
    return 1
  fi
  ip=$(tsm_fact_get tailnet_ip <<<"$facts" || true)
  if [[ -z $ip ]] || [[ $(tsm_addr_class "$ip") != tailnet ]]; then
    printf '未取得有效 tailnet 地址（%s），无法确认管理通道。拒绝锁网。\n' "${ip:-空}" >&2
    return 1
  fi
  if ! tsm_tailscale0_exists; then
    printf 'tailscale0 接口不存在，锁网规则放行的管理通道不存在。拒绝锁网。\n' >&2
    return 1
  fi
  expiry=$(tsm_fact_get key_expiry <<<"$facts" || true)
  tsm_key_expiry_ok "$expiry" || return 1
  if tsm_tailscale_ssh_enabled; then
    printf '检测到 Tailscale SSH 已启用，管理通道由 tailscaled 在 tailnet 地址上应答。\n' >&2
  elif tsm_have sshd; then
    if ! tsm_sshd_bind_check; then
      printf 'sshd 绑定校验未通过：锁网前须 sshd 至少监听一个 tailnet 地址（仅 loopback 不算）并验证能通（在 vhm 里操作）。拒绝锁网。\n' >&2
      return 1
    fi
  else
    printf '未检测到 sshd 且 Tailscale SSH 未启用：锁网后无 SSH 管理通道。拒绝锁网。\n' >&2
    return 1
  fi
  printf '%s' "$ip"
}

tsm_tailscale_report() {
  local facts installed
  facts=$(tsm_tailscale_facts || true)
  installed=$(tsm_fact_get installed <<<"$facts" || true)
  printf '== Tailscale ==\n'
  if [[ $installed != 1 ]]; then
    printf '未安装。安装引导：https://tailscale.com/download （官方脚本或发行版包），装后 tailscale up 登录。\n'
    return 1
  fi
  local state dns ip tags expiry magic online facts_error
  facts_error=$(tsm_fact_get facts_error <<<"$facts" || true)
  if [[ $facts_error == 1 ]]; then
    printf '[错误] Tailscale 状态数据畸形（JSON/字段类型异常），无法判定节点状态。\n'
    return 1
  fi
  state=$(tsm_fact_get backend_state <<<"$facts" || true)
  dns=$(tsm_fact_get dns_name <<<"$facts" || true)
  ip=$(tsm_fact_get tailnet_ip <<<"$facts" || true)
  tags=$(tsm_fact_get tags <<<"$facts" || true)
  expiry=$(tsm_fact_get key_expiry <<<"$facts" || true)
  magic=$(tsm_fact_get magic_dns <<<"$facts" || true)
  online=$(tsm_fact_get online <<<"$facts" || true)
  state=$(tsm_strip_ctrl "$state"); dns=$(tsm_strip_ctrl "$dns"); ip=$(tsm_strip_ctrl "$ip")
  tags=$(tsm_strip_ctrl "$tags"); expiry=$(tsm_strip_ctrl "$expiry")
  if [[ -z $state || $state == unknown ]]; then
    printf '[错误] tailscaled 未运行或无法连接（BackendState=%s）。请检查 systemctl status tailscaled，修复后 tailscale up。\n' "${state:-未知}"
    return 1
  fi
  local rc=0
  [[ $state == Running ]] || rc=1
  [[ $online == 1 ]] || rc=1
  if [[ -z $ip ]] || [[ $(tsm_addr_class "$ip") != tailnet ]]; then rc=1; fi
  [[ $expiry == 0001-01-01T00:00:00Z ]] || rc=1
  printf '状态：%s（在线=%s）\n' "$state" "${online:-?}"
  printf 'tailnet 地址：%s\n' "${ip:-无}"
  printf 'MagicDNS 名：%s（MagicDNS=%s）\n' "${dns:-无}" "$([[ $magic == 1 ]] && echo 开 || echo 关/未知)"
  printf '节点 tag：%s\n' "${tags:-无（建议打 tag:vps 并在 ACL 中引用）}"
  if [[ $expiry == 0001-01-01T00:00:00Z ]]; then
    printf '密钥过期：已关闭。\n'
  elif [[ -n $expiry ]]; then
    printf '[警告] 节点密钥将于 %s 过期。服务器节点必须在管理控制台关闭密钥过期，否则过期后被锁在门外。\n' "$expiry"
  else
    printf '[警告] 未报告密钥过期信息，不能确认已关闭。请在管理控制台确认 Disable key expiry。\n'
  fi
  # 直连/中继粗查：有对端时 tailscale ping 需指定目标，这里只提示命令
  printf '直连检查：tailscale ping <对端名> 显示 via DERP 即走中继，显示对端公网 IP 即直连。\n'
  # 降级退出码非零（审计 M13）：Running 但离线/无 tailnet 地址/
  # 密钥过期未关闭时自动化不能误报健康。
  return $rc
}
