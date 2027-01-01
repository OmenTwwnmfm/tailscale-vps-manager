# shellcheck shell=bash
# shellcheck disable=SC2034
# tailscale-vps-manager 公共库：bootstrap 信任检查、配置、日志、通用助手。
# 由 tvm-manager.sh 加载，不要单独执行。
#
# 安全红线：本项目会改防火墙。任何真实改动必须显式确认 + 可回滚；
# 绝不把维护者锁在门外是第一原则。默认只读，写操作一律走 guard。

# 版本单一数据源（第二十五轮开源就绪）：只读仓库根
# VERSION 文件，脚本内不再硬编码第二份。VERSION 仅作
# 显示与发布校验，不参与任何安全判定，故不做信任检查；
# 缺失/畸形时显示 unknown 并在 version 子命令明说，
# 不假报版本号。
# 版本解析（第二十九轮低危）：恰一行、无 BOM/空格/
# 多余行、拒前导零与超大分量；允许可选 LF/CRLF
# 结尾或无尾换行。CI/release 同口径（见 workflow）。
# 入参为文件路径，输出版本或返回 1。
_tsm_version_parse() { # VERSION 文件路径
  local f=$1 size content
  [[ -f $f && ! -L $f ]] || return 1
  size=$(stat -c %s -- "$f" 2>/dev/null) || return 1
  [[ $size =~ ^[0-9]+$ ]] && ((size >= 5 && size <= 32)) ||
    return 1
  content=$(cat -- "$f" 2>/dev/null) || return 1
  # $(...) 已剥尾部换行；内部仍有换行/回车即多余行
  # （CRLF 的 \r 在行尾，单独剥一次）。
  content=${content%$'\r'}
  [[ $content != *$'\n'* && $content != *$'\r'* ]] ||
    return 1
  [[ $content =~ ^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]] ||
    return 1
  printf '%s' "$content"
}
TSM_VERSION="unknown"
# 脚本目录以参数展开求得（第四十八轮 M-A′），
# 不调用外部目录名工具。
_tsm_self=${BASH_SOURCE[0]}
case $_tsm_self in
  */*)
    _tsm_self_dir=${_tsm_self%/*}
    [[ -n $_tsm_self_dir ]] || _tsm_self_dir=/
    ;;
  *) _tsm_self_dir=. ;;
esac
TSM_SCRIPTS_DIR=$(cd -- "$_tsm_self_dir" && pwd -P)
TSM_ROOT=$(cd -- "$TSM_SCRIPTS_DIR/.." && pwd -P)
TSM_LIB_DIR=$TSM_SCRIPTS_DIR/lib
unset _tsm_self _tsm_self_dir
TSM_VERSION=$(_tsm_version_parse "$TSM_ROOT/VERSION") ||
  TSM_VERSION="unknown"
# 发布通道（第二十九轮低危）：真机验证完成前整品
# experimental，CLI 各入口统一标注；摘标须与文档
# 同批改，不按版本号自动摘。
TSM_RELEASE_CHANNEL="experimental"
TSM_VERSION_LABEL="v$TSM_VERSION experimental（预发布，未真机验证）"
[[ $TSM_VERSION == unknown ]] &&
  TSM_VERSION_LABEL="unknown experimental（预发布，未真机验证）"

# --- 路径（bootstrap 前先定，测试模式判定依赖状态目录位置）---
tsm_default_conf_path() {
  local conf_dir=$1
  local conf_path=$conf_dir/tvm.conf
  if [[ ! -e $conf_path && ! -L $conf_path &&
        ( -e $conf_dir/tsm.conf || -L $conf_dir/tsm.conf ) ]]; then
    conf_path=$conf_dir/tsm.conf
  fi
  printf '%s' "$conf_path"
}
TSM_CONF=${TSM_CONF:-$(tsm_default_conf_path /etc/tailscale-vps-manager)}
TSM_STATE=${TSM_STATE:-/var/lib/tailscale-vps-manager}
# 配置/环境路径尾斜杠规范化接受（第十四轮低危）：信任检查
# （trust.sh）拒绝尾斜杠形态，此前生产模式只报笼统的属主/
# 权限/符号链接错误，定位不到真因。尾斜杠不改变路径语义，
# 在派生路径与信任检查之前剥掉（根目录 / 除外）；双斜杠/
# 点段等其余形态仍由信任检查拒绝，不在此放宽。
for _tsm_pvar in TSM_CONF TSM_STATE; do
  while [[ ${!_tsm_pvar} == */ && ${!_tsm_pvar} != / ]]; do
    printf -v "$_tsm_pvar" '%s' "${!_tsm_pvar%/}"
  done
done
unset _tsm_pvar
TSM_LOG=${TSM_LOG:-$TSM_STATE/manager.log}
TSM_LOCK=${TSM_LOCK:-$TSM_STATE/manager.lock}
TSM_GUARD_STATE=${TSM_GUARD_STATE:-$TSM_STATE/guard.state}
TSM_FW_SNAPSHOT=${TSM_FW_SNAPSHOT:-$TSM_STATE/firewall.snapshot}
TSM_TRUST_FILE=${TSM_TRUST_FILE:-/etc/tailscale-vps-manager/allowed_signers}

# 路径规范化：优先 realpath -m（解析 . / .. 与已有段符号链接），
# 无 realpath 时词法规范化。输出规范化绝对路径。
tsm_canon_path() {
  local p=$1
  [[ $p == /* ]] || return 1
  if command -v realpath >/dev/null 2>&1; then
    # realpath 失败回退词法规范化（第二十四轮低危），
    # 不把空结果交给调用方当判定依据。
    realpath -m -- "$p" 2>/dev/null && return 0
  fi
  # 词法回退：read 切分不做 glob 展开（此前
  # for part in $p 会把 * 段展开成当前目录文件名）。
  local part out=()
  local -a parts=()
  IFS=/ read -ra parts <<<"$p"
  for part in "${parts[@]}"; do
    case $part in
      ''|.) ;;
      ..) ((${#out[@]})) && unset 'out[-1]' ;;
      *) out+=("$part") ;;
    esac
  done
  local IFS='/'
  printf '/%s' "${out[*]}"
  ((${#out[@]})) || printf '/'
  printf '\n'
}

# 测试模式仅当状态目录规范化后位于 /tmp 或 /var/tmp 之下才生效。
# TMPDIR 不参与判定（任意用户目录如 /home/user、/srv 不算临时根），
# 路径穿越（/tmp/../var/...）规范化后自然落到根外，一律忽略并警告，
# 防止一键关掉全部信任检查。
_TSM_TEST_MODE_CACHE_KEY=""
_TSM_TEST_MODE_CACHE_VAL=1
tsm_test_mode() {
  local key="${TSM_TEST_MODE:-0}|${TSM_STATE:-}"
  if [[ $key == "$_TSM_TEST_MODE_CACHE_KEY" ]]; then
    return "$_TSM_TEST_MODE_CACHE_VAL"
  fi
  _TSM_TEST_MODE_CACHE_KEY=$key
  _TSM_TEST_MODE_CACHE_VAL=1
  if [[ ${TSM_TEST_MODE:-0} == 1 && $TSM_STATE == /* ]]; then
    local state_canon root root_canon
    state_canon=$(tsm_canon_path "$TSM_STATE") || state_canon=""
    if [[ -n $state_canon ]]; then
      for root in /tmp /var/tmp; do
        root_canon=$(tsm_canon_path "$root") || continue
        if [[ $state_canon == "$root_canon"/* ]]; then
          _TSM_TEST_MODE_CACHE_VAL=0
          break
        fi
      done
    fi
  fi
  return "$_TSM_TEST_MODE_CACHE_VAL"
}
if [[ ${TSM_TEST_MODE:-0} == 1 ]] && ! tsm_test_mode; then
  printf '警告：TSM_TEST_MODE=1 但状态目录 %s 规范化后不在 /tmp 或 /var/tmp 下，测试模式已忽略，按生产模式运行。\n' "$TSM_STATE" >&2
fi

# 外部文本打印前剥控制字符（含 ESC），防终端转义注入。
tsm_strip_ctrl() {
  printf '%s' "$1" | tr -d '\000-\010\012-\037\177'
}

# 剥 iptables -S 行中的 comment 段（审计 M2）：comment 内容可伪造
# -i tailscale0 / -j TSM-LOCK 等判定关键词，解析前必须先剥。
# 认 -m comment --comment "..." 与裸 --comment 两种形态。
tsm_strip_ipt_comment() {
  local s=$1
  while [[ $s =~ ^(.*)[[:space:]]-m[[:space:]]+comment[[:space:]]+--comment[[:space:]]+(\"(\\.|[^\"\\])*\"|\'[^\']*\'|[^[:space:]]+)(.*)$ ]]; do
    s="${BASH_REMATCH[1]}${BASH_REMATCH[4]}"
  done
  while [[ $s =~ ^(.*)[[:space:]]--comment[[:space:]]+(\"(\\.|[^\"\\])*\"|\'[^\']*\'|[^[:space:]]+)(.*)$ ]]; do
    s="${BASH_REMATCH[1]}${BASH_REMATCH[4]}"
  done
  printf '%s' "$s"
}

# 剥 nft 规则行中的 comment "..." 段（审计 M2）：comment 可伪造
# hook output 判定、花括号破坏深度计数，解析前必须先剥。
tsm_strip_nft_comment() {
  local s=$1
  while [[ $s =~ ^(.*)[[:space:]]comment[[:space:]]+(\"(\\.|[^\"\\])*\"|[^[:space:]]+)(.*)$ ]]; do
    s="${BASH_REMATCH[1]}${BASH_REMATCH[4]}"
  done
  if [[ $s =~ ^comment[[:space:]]+(\"(\\.|[^\"\\])*\"|[^[:space:]]+)[[:space:]]*(.*)$ ]]; then
    s=${BASH_REMATCH[3]}
  fi
  printf '%s' "$s"
}

# --- bootstrap：先校验入口/自身/trust.sh，再 source 任何模块 ---
# 内联最小校验（不依赖尚未加载的 trust.sh）：文件非符号链接，
# 本体与每个祖先目录 root 所有、不可被他人写入。
_tsm_bootstrap_path_ok() {
  local p=$1 owner mode
  [[ -f $p && ! -L $p ]] || return 1
  while :; do
    [[ ! -L $p ]] || return 1
    owner=$(stat -c '%u' -- "$p" 2>/dev/null) || return 1
    mode=$(stat -c '%a' -- "$p" 2>/dev/null) || return 1
    [[ $owner == 0 ]] || return 1
    [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) || return 1
    [[ $p != / ]] || break
    p=${p%/*}
    [[ -n $p ]] || p=/
  done
}

tsm_bootstrap_check() {
  tsm_test_mode && return 0
  local f
  for f in "$TSM_SCRIPTS_DIR/tvm-manager.sh" "$TSM_SCRIPTS_DIR/tvm-common.sh" "$TSM_LIB_DIR/trust.sh"; do
    _tsm_bootstrap_path_ok "$f" || {
      printf '错误：%s 未通过受信任加载检查（须 root 所有、不可被他人写入、非符号链接）。\n' "$f" >&2
      printf '请将仓库放到 /opt 下（root 所有、755）后以 root 运行。\n' >&2
      return 1
    }
  done
}

# 校验通过才加载 trust.sh；校验失败直接终止，绝不先执行后检查。
if ! tsm_bootstrap_check; then
  return 1 2>/dev/null || exit 1
fi
# shellcheck source=lib/trust.sh
source "$TSM_LIB_DIR/trust.sh"

tsm_load_lib() { # tsm_load_lib 模块名（不带 .sh）
  local file=$TSM_LIB_DIR/$1.sh
  [[ -f $file && ! -L $file ]] || { printf '错误：模块不存在：%s\n' "$file" >&2; return 1; }
  if ! tsm_test_mode; then
    tsm_path_trusted "$file" file || {
      printf '错误：模块 %s 未通过受信任加载检查。\n' "$file" >&2
      return 1
    }
  fi
  # shellcheck disable=SC1090
  source "$file"
}

# 配置默认值（可被 $TSM_CONF 覆盖；配置文件只接受白名单键=值，不执行任意代码）
TSM_FW_BACKEND=${TSM_FW_BACKEND:-auto}   # auto | iptables | nftables
TSM_GUARD_TIMEOUT=180        # 锁网确认窗口秒数，超时自动回滚
TSM_WEBDAV_PORT=8081
TSM_WEBDAV_DIR=/srv/tsm-webdav
TSM_CLOUDFLARED_CONF=${TSM_CLOUDFLARED_CONF:-/etc/cloudflared/config.yml}
while [[ $TSM_CLOUDFLARED_CONF == */ && $TSM_CLOUDFLARED_CONF != / ]]; do
  TSM_CLOUDFLARED_CONF=${TSM_CLOUDFLARED_CONF%/}
done
TSM_VW_PORTS=""              # Vaultwarden 本地端口（空格分隔），用于隧道暴露检测
TSM_TAILNET_PORTS=${TSM_TAILNET_PORTS:-} # tailnet 来源 TCP 端口白名单（空格分隔）；空=旧形态 tailnet 全端口（迁移默认）
TSM_SSH_PORT=${TSM_SSH_PORT:-22}        # SSH 端口，白名单非空时必须包含（防锁死管理通道）
TSM_UPDATE_REQUIRE_SIGNED=1  # 签名发布版更新默认开；0 停用，不提供免签更新

# 配置值校验：拼进命令/systemd 单元的值必须先过白名单形状，
# 防止空格/引号注入与无意义数值。
# 无符号整数范围校验：先限长度再算术，防 2^64+180 类溢出回绕通过。
_tsm_uint_in_range() { # 值 下限 上限
  local value=$1 min=$2 max=$3
  [[ $value =~ ^(0|[1-9][0-9]*)$ ]] || return 1
  ((${#value} <= ${#max})) || return 1
  ((10#$value >= min && 10#$value <= max))
}

# tailnet 端口白名单（第四十一轮/0.2.0）：空=旧形态
# （tailnet 全端口放行，迁移默认，已锁机器升级不
# 改变规则）；非空=锁网规则只放行列出的 TCP 端口
# （INPUT 与 FORWARD 同集），其余 tailnet 入站 DROP。
# 防锁死：非空必须包含 SSH 端口（TSM_SSH_PORT）；
# established 放行保护当前会话；白名单变更只经
# unlock->lock 的 pending/confirm 流程生效（生效集
# 落 guard 状态，repair/bootcheck 按状态集重应用，
# 改配置不直接改已锁规则）。UDP tailnet 服务在白
# 名单开启时不放行（DHCP/ICMPv6 必需集不变）。
tsm_tailnet_ports_normalize() { # 端口串 -> 去重保序规范串
  # 变量名避开全文件 out 数组用法（第四十五轮
  # 追加9：SC2178/SC2128 五条 warning 改名消警）。
  local p normalized_ports=""
  for p in $1; do
    case " $normalized_ports " in
      *" $p "*) ;;
      *) normalized_ports="${normalized_ports:+$normalized_ports }$p" ;;
    esac
  done
  printf '%s' "$normalized_ports"
}
# 形态校验（第四十五轮追加1/4）：只验 token 为
# 合法 TCP 端口且数量有界，不要求含当前配置 SSH
# 端口——guard 状态旧集以落盘集/实际端口为准，
# 配置端口变更不得砖 confirm/repair 恢复路径。
tsm_tailnet_ports_shape_validate() { # 端口串；空合法
  local p count=0
  for p in $1; do
    _tsm_uint_in_range "$p" 1 65535 || return 1
    count=$((count + 1))
    ((count <= 64)) || return 1
  done
  return 0
}
tsm_tailnet_ports_validate() { # 端口串；空合法，非空须含配置 SSH 端口
  local p ssh_found=0
  tsm_tailnet_ports_shape_validate "$1" || return 1
  for p in $1; do
    [[ $p == "${TSM_SSH_PORT:-22}" ]] && ssh_found=1
  done
  [[ -z $1 || $ssh_found == 1 ]]
}
# 生效白名单（第四十五轮追加1 读路径校验）：
# pending/confirmed/rollback-failed 时以 guard
# 状态落盘集为准并做形态校验，伪造/畸形集
# fail-closed 返回非零且无输出，不直达 firewall
# eval 落规则、审计不自证；否则配置值做完整
# 校验（含配置 SSH 端口）。旧状态无字段=空=
# 旧形态迁移（字段剥离由证据完整性判定，见
# guard.sh，bootcheck 仍重应用全端口锁定保公网
# 关闭并红字报证据不足）。
tsm_tailnet_ports_effective() {
  local status="" ports=""
  if declare -F tsm_guard_status >/dev/null 2>&1 &&
     declare -F tsm_guard_read >/dev/null 2>&1; then
    status=$(tsm_guard_status 2>/dev/null) || status=""
    case $status in
      pending|confirmed|rollback-failed)
        ports=$(tsm_guard_read tailnet_ports 2>/dev/null) || ports=""
        ports=$(tsm_tailnet_ports_normalize "$ports")
        if ! tsm_tailnet_ports_shape_validate "$ports"; then
          printf '错误：guard 状态 tailnet_ports 畸形（%s），拒绝使用该白名单集（fail-closed，不落规则）。经救援控制台核查后 tvm unlock/重新 lock。\n' \
            "$(tsm_strip_ctrl "$ports")" >&2
          return 1
        fi
        printf '%s' "$ports"
        return 0 ;;
    esac
  fi
  ports=$(tsm_tailnet_ports_normalize "${TSM_TAILNET_PORTS:-}")
  if ! tsm_tailnet_ports_validate "$ports"; then
    printf '错误：配置白名单 TSM_TAILNET_PORTS 畸形或不含 SSH 端口 %s（%s），拒绝使用（fail-closed，不落规则）。\n' \
      "${TSM_SSH_PORT:-22}" "$(tsm_strip_ctrl "$ports")" >&2
    return 1
  fi
  printf '%s' "$ports"
}

# WebDAV 数据目录护栏（第九轮审计 11）：部署计划会对该目录
# install -d -o tsm-webdav -m 700（改属主改权限），指向家目录
# 及其下、.ssh、容器数据树、系统目录子树会砖掉 SSH 公钥登录
# 或容器运行时。此前只挡宽目录本身，/home/user、/home/user/.ssh、
# /var/lib/docker 全放行。敏感子树一律拒绝，合理专用目录
# （/srv/tsm-webdav、/var/lib/tsm-webdav、/data/webdav 等）放行。
# 比较前先规范化：尾斜杠/点/双斜杠/已有段符号链接不得绕过。
#
# denylist 范围与局限（第十二轮中危 9、第十三轮 7/8、第十四
# 轮 11）：这是枚举式名单，不是完备判定——只认下方列出的
# 系统/宽目录、已知敏感路径、敏感 token 名（备份/数据库/
# Vaultwarden/1Panel/Tailscale/容器运行时/secrets/vw/bw 等
# 缩写）与敏感文件名（authorized_keys/私钥/.env/*.key/
# *.pem/token*/vault.db/*.sql/wallet*/certs 等）及其大小写
# 变体。判定分两层：词法层（tsm_webdav_dir_ok，只看路径
# 本身）每次配置校验都做；内容层（tsm_webdav_dir_scan_ok，
# 扫已存在目录子项与子项符号链接的目标子树，深度/条目/
# 清单字节/时限上限内、防环）只在 webdav plan（部署前，
# 计划含改属主命令）与显式 webdav check 时做。数据目录
# 正常增长（文件数超上限、存了 backup.zip、嵌套变深）不
# 得砖掉 status/audit/confirm/tunnel/vhm 等与部署无关的
# 命令——它们只过词法层与信任检查。名单外的新应用数据
# 目录、改名/拼写变体（如 backupx、myvault）、超过扫描
# 上限后未扫到的子项都可能漏检；内容扫描超限/超时/出错
# 时 fail-closed 拒绝生成计划，但「通过」只表示未命中
# 已知敏感项，不证明该目录可安全改属主并经 WebDAV 暴露，
# 仍须人工确认是专用目录。
#
# 别名局限（第十三轮 8）：判定以名字与符号链接目标为准，
# bind mount 与硬链接不在可识别范围——bind mount 进来的子树
# 会被 find 遍历、按子项名扫描，但挂载源本身与无害命名的
# 敏感内容无法从名字识别；硬链接到敏感文件的无害命名子项
# 同样无法靠名字识别（不做 inode 比对）。扫描也是时点判定：
# 校验后新增子项/改挂载不在本次结论内。专用目录须人工确认
# 无此类别名（findmnt 核对挂载、ls -li 核对硬链接）。

# 敏感文件名/目录名判定（第十三轮 7）：顶层 basename、任一
# 路径段、已存在子项、符号链接目标共用同一名单，此前子项只
# 查 token 名，authorized_keys/id_rsa/.env 等子项全漏检。
# 大小写不敏感（先小写化）。*.key/*.pem/*.sql 等扩展名与
# token*/wallet* 前缀一律命中：宁可误拒专用目录里的同名
# 普通文件，也不放行私钥/令牌/数据库导出。token 另认
# access_token/auth-token 等分隔符形态。第十四轮低危补
# 文件名变体：id_rsa_old/authorized_keys.bak 等任意后缀、
# .envrc（direnv）、*.db-wal/*.sqlite3-shm 等数据库伴随
# 文件、*.ppk/*.keytab/*.ovpn 等凭据载体、password*/
# secret* 分隔符形态、.npmrc/.pypirc 等包管理器凭据文件。
# 第十五轮低危补连写形态 kubeconfig/sshkey（含分隔符
# 前后缀，sshkeyboard 等普通词不误拒）。第十七轮低危补
# vault-warden（连字符形态，token 切分后 vault/warden
# 均不在名单）与 service-account.json（云服务账号密钥
# 常见文件名，含分隔符前缀与 .json 后缀变体，
# service-accountant.json 等普通词不误拒）；wireguard/
# headscale 在下方 token 名单补。第十八轮低危补同族
# bit-warden 与连写 serviceaccount.json（含复数/分隔符
# 前后缀变体，serviceaccountant.json 不误拒）；既有
# service-account/service_account/service.account 变体
# 由 [-_.] 一并覆盖。第十九轮低危补云 CLI 凭据目录
# gcloud（~/.config/gcloud）/.azure（~/.azure）与
# rclone.conf（rclone 远程凭据文件），含分隔符前后缀
# 与备份后缀变体，gcloudy/azure-data/rclone.txt 等
# 普通名不误拒。第二十一轮低危补云 CLI 凭据目录
# gh（~/.config/gh）/doctl（~/.config/doctl）/fly
# （~/.fly）与凭据文件名 deploy_key（部署私钥，含
# .pub/分隔符变体）、wg0.conf（WireGuard 配置，含
# wgN.conf 与备份后缀）、keyfile（通用密钥文件，含
# key-file 分隔符形态）、age-identity.txt（age 身份
# 文件，含分隔符前后缀）；butterfly/right/high、
# deploy-keyboard、keyfiles 等普通名不误拒。第二十二
# 轮低危补 api-key/apikey（API 密钥文件，含复数与
# 分隔符前后缀，api-keyboard 不误拒）、auth.json
# （Docker/Codex 等凭据文件，含分隔符前缀与备份
# 后缀，author.json 不误拒）；clash/mihomo 段名在
# 下方 token 名单补（代理核心配置目录含 secret，
# clashroyale 等普通名不误拒）。路径段与已存在子项
# 共用本名单与 token 名单，口径一致。
_tsm_webdav_basename_sensitive() { # $1=单个路径段或子项名
  local lower=${1,,}
  # token 空格（第二十九轮低危）：空白归一为分隔符，
  # "api key.txt"/"secret file" 不绕敏感名判定。
  lower=${lower//[[:space:]]/-}
  case $lower in
    authorized_keys*|\
    passwd*|shadow*|gshadow*|sudoers*|htpasswd*|.htpasswd*|\
    *[-_.]passwd*|*[-_.]password*|password*|\
    id_rsa*|id_dsa*|id_ecdsa*|id_ed25519*|id_xmss*|\
    .env|.env.*|*.env|.envrc|.envrc.*|*.envrc|\
    private.key|private_key*|privkey*|private[-_.]*|\
    *.key|*.key.*|*.pem|*.pem.*|*.p12|*.p12.*|*.pfx|*.pkcs12|\
    *.keystore|*.jks|*.kdbx|*.kdb|*.keytab|*.keyring|*.ppk|\
    *.gpg|*.asc|*.ovpn|\
    *.crt|*.cer|*.der|\
    token*|*[-_.]token|*[-_.]token[-_.]*|*.token|\
    *[-_.]tokens|*[-_.]tokens[-_.]*|\
    secret|secret[-_.]*|secrets|secrets[-_.]*|*[-_.]secret|*[-_.]secret[-_.]*|*[-_.]secrets|*[-_.]secrets[-_.]*|\
    vault.db|vault*.db|*.db|*.db-wal|*.db-shm|*.db-journal|\
    db.sqlite3|*.sqlite|*.sqlite3|*.sqlite-wal|*.sqlite-shm|\
    *.sqlite-journal|*.sqlite3-wal|*.sqlite3-shm|\
    *.sqlite3-journal|*.mdb|*.accdb|\
    dump.sql|*.sql|*.sql.gz|*.sql.xz|*.sql.bz2|*.dump|\
    wallet*|*.wallet|\
    certs|certs[-_.]*|cert|certificates|certificate|private|\
    credentials|.git-credentials|.netrc|.pgpass|.npmrc|.pypirc|\
    .dockercfg|tailscaled.state|\
    kubeconfig|kubeconfig[-_.]*|*[-_.]kubeconfig|\
    *[-_.]kubeconfig[-_.]*|\
    sshkey|sshkey[-_.]*|*[-_.]sshkey|*[-_.]sshkey[-_.]*|\
    vault[-_.]warden|vault[-_.]warden[-_.]*|\
    *[-_.]vault[-_.]warden|*[-_.]vault[-_.]warden[-_.]*|\
    bit[-_.]warden|bit[-_.]warden[-_.]*|\
    *[-_.]bit[-_.]warden|*[-_.]bit[-_.]warden[-_.]*|\
    service[-_.]account.json*|service[-_.]accounts.json*|\
    service[-_.]account[-_.]*.json*|\
    *[-_.]service[-_.]account.json*|\
    *[-_.]service[-_.]accounts.json*|\
    *[-_.]service[-_.]account[-_.]*.json*|\
    serviceaccount|serviceaccount[-_.]*|\
    *[-_.]serviceaccount|*[-_.]serviceaccount[-_.]*|\
    serviceaccounts|serviceaccounts[-_.]*|\
    *[-_.]serviceaccounts|*[-_.]serviceaccounts[-_.]*|\
    gcloud|gcloud[-_.]*|*[-_.]gcloud|*[-_.]gcloud[-_.]*|\
    .azure|.azure[-_.]*|*[-_.].azure|*[-_.].azure[-_.]*|\
    rclone.conf|rclone.conf[-_.]*|\
    *[-_.]rclone.conf|*[-_.]rclone.conf[-_.]*|\
    gh|gh[-_.]*|*[-_.]gh|*[-_.]gh[-_.]*|\
    doctl|doctl[-_.]*|*[-_.]doctl|*[-_.]doctl[-_.]*|\
    fly|fly[-_.]*|*[-_.]fly|*[-_.]fly[-_.]*|\
    deploy[-_.]key|deploy[-_.]key[-_.]*|\
    *[-_.]deploy[-_.]key|*[-_.]deploy[-_.]key[-_.]*|\
    wg[0-9]*.conf|wg[0-9]*.conf[-_.]*|\
    *[-_.]wg[0-9]*.conf|*[-_.]wg[0-9]*.conf[-_.]*|\
    keyfile|keyfile[-_.]*|*[-_.]keyfile|*[-_.]keyfile[-_.]*|\
    key[-_.]file|key[-_.]file[-_.]*|\
    *[-_.]key[-_.]file|*[-_.]key[-_.]file[-_.]*|\
    age[-_.]identity|age[-_.]identity[-_.]*|\
    *[-_.]age[-_.]identity|*[-_.]age[-_.]identity[-_.]*|\
    api[-_.]key|api[-_.]key[-_.]*|\
    *[-_.]api[-_.]key|*[-_.]api[-_.]key[-_.]*|\
    api[-_.]keys|api[-_.]keys[-_.]*|\
    *[-_.]api[-_.]keys|*[-_.]api[-_.]keys[-_.]*|\
    apikey|apikey[-_.]*|*[-_.]apikey|*[-_.]apikey[-_.]*|\
    apikeys|apikeys[-_.]*|*[-_.]apikeys|*[-_.]apikeys[-_.]*|\
    auth.json|auth.json[-_.]*|\
    *[-_.]auth.json|*[-_.]auth.json[-_.]*|\
    .git|.git[-_.]*|.svn|.svn[-_.]*|.hg|.hg[-_.]*|\
    .terraform|.terraform[-_.]*|*.tfstate|*.tfstate.*|\
    1[-_.]panel|1[-_.]panel[-_.]*|\
    *[-_.]1[-_.]panel|*[-_.]1[-_.]panel[-_.]*)
      return 0 ;;
  esac
  return 1
}

# 单个路径段/子项名是否命中敏感 token（第十二轮中危 9）：
# 先小写化，再按 [-_.] 切分 token 逐个匹配，token 剥离首/尾
# 数字后再匹配——Backups、1Panel、vaultwarden.db、backup2024、
# 2024backup、vw-data、secrets 此前全漏检。token 精确匹配而非
# 子串匹配，my..dir、tsm-webdav、webdav2024 等专用名不误拒。
_tsm_webdav_name_sensitive() { # $1=单个路径段或子项名
  local lower=${1,,} token cand
  lower=${lower//[[:space:]]/-}
  # 快速预筛：不含任一敏感子串直接放行，子项扫描量大时省切分。
  case $lower in
    *backup*|*vaultwarden*|*bitwarden*|*tailscale*|*cloudflared*|\
    *postgres*|*pgdata*|*mysql*|*mariadb*|*redis*|*mongodb*|*etcd*|\
    *1panel*|*docker*|*containerd*|*kubelet*|*nextcloud*|*owncloud*|\
    *seafile*|*secret*|*credential*|*vw*|*bw*|*ssh*|*gnupg*|*aws*|\
    *kube*|*wireguard*|*headscale*|*gh*|*doctl*|*fly*|\
    *clash*|*mihomo*) ;;
    *) return 1 ;;
  esac
  local -a tokens=()
  IFS='-_.' read -ra tokens <<<"$lower"
  for token in "${tokens[@]}"; do
    [[ -n $token ]] || continue
    # 数字后缀/前缀剥离后再匹配：backup2024、2024backup、
    # 2024backup2024 的词干都是 backup；1panel 本身在名单内。
    local -a cands=("$token" "${token%%[0-9]*}")
    if [[ $token =~ ^[0-9]+(.+)$ ]]; then
      cands+=("${BASH_REMATCH[1]}" "${BASH_REMATCH[1]%%[0-9]*}")
    fi
    for cand in "${cands[@]}"; do
      case $cand in
        backup|backups|vaultwarden|bitwarden|tailscale|cloudflared|\
        postgresql|postgres|pgdata|mysql|mariadb|redis|mongodb|\
        etcd|1panel|docker|containerd|kubelet|nextcloud|owncloud|\
        seafile|secret|secrets|credential|credentials|vw|bw|ssh|\
        gnupg|aws|kube|wireguard|headscale|gh|doctl|fly|\
        clash|mihomo) return 0 ;;
      esac
    done
  done
  return 1
}

# 规范化绝对路径的词法敏感判定（不扫子项）：系统关键/宽目录/
# 家目录/已知敏感子树/敏感 token 段/敏感文件名，以及本项目
# 状态与仓库目录本身、其下、其祖先。主目录与子项符号链接
# 目标共用；路径模式按小写副本比较，大小写变体不绕过。
_tsm_webdav_path_sensitive() { # $1=规范化绝对路径
  local canon=$1 lower=${1,,} seg protected protected_canon
  tsm_path_system_critical "$canon" && return 0
  case $lower in
    /|/var|/var/lib|/home|/srv|/opt|/tmp|/var/tmp|/mnt|/media|/data|\
    /var/log|/var/cache|/var/spool|/run|/var/run|/snap) return 0 ;;
    /home/*|/users/*|/run/*|/var/run/*|/snap/*|/var/www|/var/www/*) return 0 ;;
    /var/lib/docker|/var/lib/docker/*|/var/lib/containerd|/var/lib/containerd/*|\
    /var/lib/containers|/var/lib/containers/*|/var/lib/kubelet|/var/lib/kubelet/*|\
    /var/lib/systemd|/var/lib/systemd/*|/var/lib/dpkg|/var/lib/dpkg/*|\
    /var/lib/apt|/var/lib/apt/*|/var/lib/snapd|/var/lib/snapd/*|\
    /var/lib/cloud|/var/lib/cloud/*) return 0 ;;
    # 敏感子树（第十轮 5）：tailscaled 状态含节点私钥、本项目
    # 状态/仓库、cloudflared 凭据、数据库数据、Vaultwarden/
    # 1Panel 常见路径、备份目录——部署计划会 chown 并经
    # WebDAV 暴露，管理员误配时必须拒绝而非生成命令。
    /var/lib/tailscale|/var/lib/tailscale/*|\
    /var/lib/tailscale-vps-manager|/var/lib/tailscale-vps-manager/*|\
    /var/lib/cloudflared|/var/lib/cloudflared/*|\
    /etc/tsm-webdav|/etc/tsm-webdav/*|\
    /var/backups|/var/backups/*|/var/lib/backups|/var/lib/backups/*) return 0 ;;
  esac
  # 敏感段名（第十一轮中危 3、第十二轮中危 9、第十三轮 7）：
  # 任一路径段命中敏感 token 名或敏感文件名名单即拒绝——
  # 顶层 basename 与子项共用同一名单（见
  # _tsm_webdav_basename_sensitive），/srv/certs/webdav、
  # /srv/.env/webdav 等中间段同样拒绝，不只看最后一段。
  local -a segs=()
  IFS=/ read -ra segs <<<"$canon"
  for seg in "${segs[@]}"; do
    [[ -n $seg ]] || continue
    _tsm_webdav_name_sensitive "$seg" && return 0
    _tsm_webdav_basename_sensitive "$seg" && return 0
  done
  # 祖先方向（第十一轮中危 3）：指向敏感子树的父目录同样会
  # chown 并暴露整棵子树，已知敏感路径的祖先一律拒绝。
  for protected in /var/lib/tailscale /var/lib/tailscale-vps-manager \
                   /var/lib/cloudflared /var/lib/docker \
                   /var/lib/containerd /var/lib/kubelet /var/backups; do
    [[ $protected == "$lower"/* ]] && return 0
  done
  # 动态保护本项目状态目录与仓库目录本身及祖先（自定义路径同理）。
  for protected in "${TSM_STATE:-}" "${TSM_ROOT:-}"; do
    [[ -n $protected ]] || continue
    protected_canon=$(tsm_canon_path "$protected" 2>/dev/null) || continue
    [[ -n $protected_canon && $protected_canon != / ]] || continue
    if [[ $canon == "$protected_canon" || $canon == "$protected_canon"/* ||
          $protected_canon == "$canon"/* ]]; then
      return 0
    fi
  done
  return 1
}

# 子项符号链接目标判定（第十二轮中危 9）：解析目标（相对目标
# 按链接所在目录拼、已有段符号链接由规范化跟随），目标敏感
# 即拒绝。悬空链接按词法目标判定；目标实存却解析失败（链接
# 环、权限）fail-closed 拒绝，不当作无害放行。
_tsm_webdav_symlink_sensitive() { # $1=符号链接路径
  local link=$1 raw target
  raw=$(readlink -- "$link" 2>/dev/null) || return 0
  [[ -n $raw ]] || return 0
  case $raw in
    /*) target=$raw ;;
    *) target=${link%/*}/$raw ;;
  esac
  target=$(tsm_canon_path "$target" 2>/dev/null) || return 0
  [[ -n $target ]] || return 0
  _tsm_webdav_path_sensitive "$target" && return 0
  if [[ -e $target || -L $target ]]; then
    readlink -f -- "$link" >/dev/null 2>&1 || return 0
  fi
  return 1
}

# 子项树扫描（第十一轮中危 3、第十二轮中危 9、第十三轮 7/8、
# 第十四轮 11）：扫一棵已存在目录树（主目录或子项符号链接的
# 目标子树）的全部子项名——敏感 token 名与敏感文件名名单都
# 查；子项符号链接先查目标路径本身，目标是目录时再递归扫
# 其子树（此前只查目标路径词法，链接指向无害名目录、内含
# vaultwarden/id_rsa 全漏检）。上限：每棵树深度 6 层、全部
# 树合计条目 10000、符号链接递归跳数 8、find 清单临时文件
# 字节上限（默认 1MiB）、整场扫描时限（默认 30 秒）；已扫
# 目录按 device:inode 去重防环（链接指回祖先/自身/已扫子树
# 不重复扫，内容已在首次扫描内判定）。深度/条目/跳数/清单
# 字节超限、超时、find 出错（不可读子目录等）、stat/mktemp
# 失败都说明未扫全，fail-closed 拒绝并说明。清单字节与时限
# 上限可经内部变量 _TSM_WEBDAV_SCAN_MAX_BYTES（钳制
# 1024..16MiB）/_TSM_WEBDAV_SCAN_TIMEOUT（钳制 1..120 秒）
# 调整（测试注入用），钳制后仍有界，环境变量放大不了上限。
# 返回：0 通过，3 超限/超时/扫描失败，4 命中敏感子项。
# bind mount/硬链接别名局限见上方 denylist 注释。
_TSM_WEBDAV_SCAN_COUNT=0
_TSM_WEBDAV_SCAN_VISITED=""
_TSM_WEBDAV_SCAN_DEADLINE=0
_TSM_WEBDAV_SCAN_TIMEOUT_EFF=30
_TSM_WEBDAV_SCAN_MAX_BYTES_EFF=1048576

# 带时限与清单字节上限跑 find（第十四轮 11）：此前 find 输出
# 无界写临时文件、且无超时，巨型/慢速（NFS、bind mount 环）
# 目录树能填满 /tmp 或挂死 plan。子 shell 内 ulimit -f 把
# 临时文件硬限在上限附近（超限 find 收 SIGXFSZ），外层轮询
# deadline 超时杀子进程；两条都 fail-closed 并由调用方说明。
# 不用 timeout 命令包装：它 exec 外部 find，绕不过也测不了
# shell 函数形态，且缺 timeout 时退化无界。$1=目录 $2=临时文件
# 返回 find 退出码；超时返回 124 并置 _TSM_WEBDAV_SCAN_TIMED_OUT。
_TSM_WEBDAV_SCAN_TIMED_OUT=0
_tsm_webdav_scan_find() {
  local canon=$1 tmp=$2 pid rc=0 blocks
  _TSM_WEBDAV_SCAN_TIMED_OUT=0
  # ulimit -f 单位 1024 字节：多给一块，清单大小由调用方
  # 与字节上限精确比对，内核只负责兜底不让文件无界增长。
  blocks=$((_TSM_WEBDAV_SCAN_MAX_BYTES_EFF / 1024 + 1))
  (
    ulimit -f "$blocks" 2>/dev/null || exit 3
    find "$canon" -maxdepth 7 -mindepth 1 -print0 >"$tmp" 2>/dev/null &
    _child=$!
    trap 'kill -TERM "$_child" 2>/dev/null; exit 124' TERM
    wait "$_child"
    exit $?
  ) &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if ((SECONDS >= _TSM_WEBDAV_SCAN_DEADLINE)); then
      _TSM_WEBDAV_SCAN_TIMED_OUT=1
      kill -TERM "$pid" 2>/dev/null || true
      break
    fi
    sleep 0.05 2>/dev/null || sleep 1
  done
  wait "$pid" 2>/dev/null || rc=$?
  if ((_TSM_WEBDAV_SCAN_TIMED_OUT)); then
    return 124
  fi
  return "$rc"
}

_tsm_webdav_scan_tree() { # $1=目录（规范化绝对路径） $2=符号链接跳数
  local root=$1 hops=${2:-0} canon key tmp find_rc child rel rc=0
  local raw target sub_rc list_bytes
  canon=$(tsm_canon_path "$root" 2>/dev/null) || return 3
  [[ -n $canon && -d $canon ]] || return 3
  key=$(stat -c '%d:%i' -- "$canon" 2>/dev/null) || {
    printf '错误：WEBDAV_DIR 子项扫描失败（无法 stat %s），无法确认不含敏感子项，拒绝使用。\n' \
      "$canon" >&2
    return 3
  }
  case $'\n'"$_TSM_WEBDAV_SCAN_VISITED"$'\n' in
    *$'\n'"$key"$'\n'*) return 0 ;;
  esac
  if [[ -n $_TSM_WEBDAV_SCAN_VISITED ]]; then
    _TSM_WEBDAV_SCAN_VISITED+=$'\n'"$key"
  else
    _TSM_WEBDAV_SCAN_VISITED=$key
  fi
  # 临时文件固定 /tmp（mktemp O_EXCL 建 600 文件），不认
  # 环境 TMPDIR，避免 root 把扫描清单写进用户可控目录。
  tmp=$(mktemp /tmp/tsm-webdav-scan.XXXXXX 2>/dev/null) || {
    printf '错误：WEBDAV_DIR 子项扫描失败（无法创建临时文件），无法确认不含敏感子项，拒绝使用。\n' >&2
    return 3
  }
  find_rc=0
  _tsm_webdav_scan_find "$canon" "$tmp" || find_rc=$?
  list_bytes=$(stat -c '%s' -- "$tmp" 2>/dev/null) || list_bytes=""
  if [[ ! $list_bytes =~ ^[0-9]+$ ]]; then
    printf '错误：WEBDAV_DIR 子项扫描失败（无法 stat 扫描清单），无法确认不含敏感子项，拒绝使用。\n' >&2
    rm -f -- "$tmp"
    return 3
  fi
  if ((list_bytes > _TSM_WEBDAV_SCAN_MAX_BYTES_EFF)); then
    printf '错误：WEBDAV_DIR %s 子项清单超过扫描上限 %s 字节，无法确认不含敏感子项，拒绝使用；请改用空的专用目录。\n' \
      "$canon" "$_TSM_WEBDAV_SCAN_MAX_BYTES_EFF" >&2
    rm -f -- "$tmp"
    return 3
  fi
  if ((_TSM_WEBDAV_SCAN_TIMED_OUT)); then
    printf '错误：WEBDAV_DIR %s 子项扫描超过时限 %s 秒（目录过大或存储过慢），无法确认不含敏感子项，拒绝使用；请改用空的专用目录。\n' \
      "$canon" "$_TSM_WEBDAV_SCAN_TIMEOUT_EFF" >&2
    rm -f -- "$tmp"
    return 3
  fi
  while IFS= read -r -d '' child; do
    if ((SECONDS >= _TSM_WEBDAV_SCAN_DEADLINE)); then
      printf '错误：WEBDAV_DIR %s 子项扫描超过时限 %s 秒，无法确认不含敏感子项，拒绝使用；请改用空的专用目录。\n' \
        "$canon" "$_TSM_WEBDAV_SCAN_TIMEOUT_EFF" >&2
      rc=3
      break
    fi
    _TSM_WEBDAV_SCAN_COUNT=$((_TSM_WEBDAV_SCAN_COUNT + 1))
    if ((_TSM_WEBDAV_SCAN_COUNT > 10000)); then
      printf '错误：WEBDAV_DIR %s 子项超过扫描上限 10000 条，无法确认不含敏感子项，拒绝使用；请改用空的专用目录。\n' \
        "$canon" >&2
      rc=3
      break
    fi
    rel=${child#"$canon"/}
    case $rel in
      */*/*/*/*/*/*)
        printf '错误：WEBDAV_DIR %s 子项深度超过扫描上限 6 层，无法确认不含敏感子项，拒绝使用；请改用空的专用目录。\n' \
          "$canon" >&2
        rc=3
        break ;;
    esac
    if _tsm_webdav_name_sensitive "${child##*/}" ||
       _tsm_webdav_basename_sensitive "${child##*/}"; then
      rc=4
      break
    fi
    if [[ -L $child ]]; then
      if _tsm_webdav_symlink_sensitive "$child"; then
        rc=4
        break
      fi
      raw=$(readlink -- "$child" 2>/dev/null) || { rc=3; break; }
      case $raw in
        /*) target=$raw ;;
        *) target=${child%/*}/$raw ;;
      esac
      target=$(tsm_canon_path "$target" 2>/dev/null) || { rc=3; break; }
      if [[ -d $target ]]; then
        if ((hops >= 8)); then
          printf '错误：WEBDAV_DIR %s 子项符号链接嵌套超过扫描上限 8 跳，无法确认不含敏感子项，拒绝使用；请改用空的专用目录。\n' \
            "$canon" >&2
          rc=3
          break
        fi
        _tsm_webdav_scan_tree "$target" $((hops + 1))
        sub_rc=$?
        if ((sub_rc != 0)); then
          rc=$sub_rc
          break
        fi
      fi
    fi
  done <"$tmp"
  rm -f -- "$tmp"
  if ((rc == 0 && find_rc != 0)); then
    printf '错误：WEBDAV_DIR %s 子项扫描失败（不可读子目录等），无法确认不含敏感子项，拒绝使用。\n' \
      "$canon" >&2
    rc=3
  fi
  return "$rc"
}

# 词法层判定（第十四轮 11）：只看路径形状与 denylist，不扫
# 已存在目录内容。每次配置校验都做，数据目录正常增长不砖
# 无关命令。已存在却不是目录仍拒绝（stat 一次，非内容扫描）：
# 部署计划的 install -d 对其无意义，配置写错须当场报出。
tsm_webdav_dir_ok() { # $1=TSM_WEBDAV_DIR
  local canon
  # 只拒精确 .. 路径段（第十轮低危）：my..dir 是合法目录名，
  # 不误拒；穿越段规范化后仍由下方 denylist 兜底。
  [[ $1 =~ ^/[A-Za-z0-9/._-]+$ && ! $1 =~ /(\.\.)(/|$) ]] || return 1
  canon=$(tsm_canon_path "$1" 2>/dev/null) || return 1
  [[ -n $canon ]] || return 1
  _tsm_webdav_path_sensitive "$canon" && return 1
  if [[ -e $canon && ! -d $canon ]]; then
    return 1
  fi
  return 0
}

# 内容层判定（第十四轮 11）：词法层复检 + 已存在目录子项
# 全深度扫描（见 _tsm_webdav_scan_tree）。只由 webdav plan
# （部署前）与显式 webdav check 调用，不进每次配置校验。
# 目录尚不存在时无内容可扫，通过（部署计划负责创建）。
tsm_webdav_dir_scan_ok() { # $1=TSM_WEBDAV_DIR
  local canon
  tsm_webdav_dir_ok "$1" || return 1
  canon=$(tsm_canon_path "$1" 2>/dev/null) || return 1
  [[ -n $canon ]] || return 1
  [[ -d $canon ]] || return 0
  _TSM_WEBDAV_SCAN_COUNT=0
  _TSM_WEBDAV_SCAN_VISITED=""
  _TSM_WEBDAV_SCAN_TIMEOUT_EFF=${_TSM_WEBDAV_SCAN_TIMEOUT:-30}
  _tsm_uint_in_range "$_TSM_WEBDAV_SCAN_TIMEOUT_EFF" 1 120 ||
    _TSM_WEBDAV_SCAN_TIMEOUT_EFF=30
  _TSM_WEBDAV_SCAN_MAX_BYTES_EFF=${_TSM_WEBDAV_SCAN_MAX_BYTES:-1048576}
  _tsm_uint_in_range "$_TSM_WEBDAV_SCAN_MAX_BYTES_EFF" 1024 16777216 ||
    _TSM_WEBDAV_SCAN_MAX_BYTES_EFF=1048576
  _TSM_WEBDAV_SCAN_DEADLINE=$((SECONDS + _TSM_WEBDAV_SCAN_TIMEOUT_EFF))
  # 对外只返回 0/1（扫描树内部 3=超限/失败、4=命中敏感，
  # 递归传播用），调用方按通过/拒绝二值处理。
  if _tsm_webdav_scan_tree "$canon" 0; then
    return 0
  fi
  return 1
}

tsm_conf_validate() {
  local ok=1 p
  # 配置路径尾斜杠规范化接受（第十四轮低危）：配置文件给出
  # /srv/tsm-webdav/ 时词法层本可通过，却被下方 dedicated
  # trust 检查（trust.sh 拒绝尾斜杠形态）以笼统的属主/权限
  # 错误拒绝。尾斜杠不改变语义，先剥掉再校验，后续 plan/
  # status 用的也是规范化值；双斜杠/点段仍被信任检查拒绝。
  while [[ $TSM_WEBDAV_DIR == */ && $TSM_WEBDAV_DIR != / ]]; do
    TSM_WEBDAV_DIR=${TSM_WEBDAV_DIR%/}
  done
  while [[ $TSM_CLOUDFLARED_CONF == */ && $TSM_CLOUDFLARED_CONF != / ]]; do
    TSM_CLOUDFLARED_CONF=${TSM_CLOUDFLARED_CONF%/}
  done
  case $TSM_FW_BACKEND in
    auto|iptables|nftables) ;;
    *) printf '错误：TSM_FW_BACKEND=%s 无效（auto|iptables|nftables）。\n' "$TSM_FW_BACKEND" >&2; ok=0 ;;
  esac
  if ! _tsm_uint_in_range "$TSM_GUARD_TIMEOUT" 10 86400; then
    printf '错误：TSM_GUARD_TIMEOUT=%s 无效（须为 10..86400 的正整数秒）。\n' "$TSM_GUARD_TIMEOUT" >&2; ok=0
  fi
  if ! _tsm_uint_in_range "$TSM_WEBDAV_PORT" 1 65535; then
    printf '错误：TSM_WEBDAV_PORT=%s 无效（须为 1..65535）。\n' "$TSM_WEBDAV_PORT" >&2; ok=0
  fi
  # 宽目录/敏感子树判定见 tsm_webdav_dir_ok（第八轮 11 规范化
  # 防绕过，第九轮 11 敏感子目录集）。只做词法层（第十四轮
  # 11）：已存在目录内容扫描移至 webdav plan/check，数据
  # 目录正常增长不砖 status/audit/confirm/tunnel/vhm。
  if ! tsm_webdav_dir_ok "$TSM_WEBDAV_DIR"; then
    printf '错误：TSM_WEBDAV_DIR=%s 无效（须为无空格/引号的绝对路径，且不得指向系统关键/宽目录/家目录/敏感子目录，部署计划会改其属主）。\n' "$TSM_WEBDAV_DIR" >&2; ok=0
  fi
  if [[ ! $TSM_CLOUDFLARED_CONF =~ ^/[A-Za-z0-9/._-]+$ || $TSM_CLOUDFLARED_CONF =~ /(\.\.)(/|$) ]]; then
    printf '错误：TSM_CLOUDFLARED_CONF=%s 无效（须为无空格/引号的绝对路径）。\n' "$TSM_CLOUDFLARED_CONF" >&2; ok=0
  elif [[ -e $TSM_CLOUDFLARED_CONF && ! -f $TSM_CLOUDFLARED_CONF ]]; then
    printf '错误：TSM_CLOUDFLARED_CONF=%s 已存在但不是普通文件，拒绝使用。\n' "$TSM_CLOUDFLARED_CONF" >&2; ok=0
  fi
  # 配置给出的路径重做 dedicated trust 检查（第十三轮 9）：
  # 环境变量路径在 tsm_validate_environment 已过
  # tsm_path_trusted_dedicated（属主 root/专用用户、不可被
  # 组/他人写入、非符号链接，含每个已存在祖先），但配置
  # 文件在那之后才加载并覆盖 TSM_WEBDAV_DIR/
  # TSM_CLOUDFLARED_CONF，此前只查形状与 denylist，配置
  # 指向普通用户属主/宽权限/符号链接路径即可绕过。本校验
  # 由 tsm_conf_load 在解析后调用，生产模式对最终值重做
  # 同一检查；测试模式豁免（与环境路径口径一致）。
  if ! tsm_test_mode; then
    if ! tsm_path_trusted_dedicated "$TSM_WEBDAV_DIR" tsm-webdav ||
       { [[ -e $TSM_WEBDAV_DIR ]] && [[ ! -d $TSM_WEBDAV_DIR ]]; }; then
      printf '错误：TSM_WEBDAV_DIR=%s 未通过 root/tsm-webdav 属主、权限或符号链接检查，拒绝使用。\n' \
        "$TSM_WEBDAV_DIR" >&2; ok=0
    fi
    if ! tsm_path_trusted_dedicated "$TSM_CLOUDFLARED_CONF" cloudflared ||
       { [[ -e $TSM_CLOUDFLARED_CONF ]] && [[ ! -f $TSM_CLOUDFLARED_CONF ]]; }; then
      printf '错误：TSM_CLOUDFLARED_CONF=%s 未通过 root/cloudflared 属主、权限或符号链接检查，拒绝使用。\n' \
        "$TSM_CLOUDFLARED_CONF" >&2; ok=0
    fi
  fi
  for p in $TSM_VW_PORTS; do
    if ! _tsm_uint_in_range "$p" 1 65535; then
      printf '错误：TSM_VW_PORTS 含无效端口 %s。\n' "$p" >&2; ok=0
    fi
  done
  case $TSM_UPDATE_REQUIRE_SIGNED in
    0|1) ;;
    *) printf '错误：TSM_UPDATE_REQUIRE_SIGNED=%s 无效（0|1）。\n' "$TSM_UPDATE_REQUIRE_SIGNED" >&2; ok=0 ;;
  esac
  if ! _tsm_uint_in_range "$TSM_SSH_PORT" 1 65535; then
    printf '错误：TSM_SSH_PORT=%s 无效（须为 1..65535）。\n' "$TSM_SSH_PORT" >&2; ok=0
  fi
  if ! tsm_tailnet_ports_validate "$TSM_TAILNET_PORTS" >/dev/null; then
    printf '错误：TSM_TAILNET_PORTS=%s 无效（空格分隔 TCP 端口，非空时必须包含 SSH 端口 %s，防锁死管理通道）。\n' \
      "$TSM_TAILNET_PORTS" "$TSM_SSH_PORT" >&2; ok=0
  else
    TSM_TAILNET_PORTS=$(tsm_tailnet_ports_normalize "$TSM_TAILNET_PORTS")
  fi
  ((ok == 1))
}

tsm_conf_load() {
  if [[ -L $TSM_CONF && ! -e $TSM_CONF ]]; then
    # 悬空符号链接（第二十三轮低危）：此前静默按无
    # 配置走默认值，旧 tsm.conf 也被吞掉不读。
    printf '错误：配置文件 %s 是悬空符号链接，拒绝加载（请修复链接或删除后改用 tsm.conf）。\n' "$TSM_CONF" >&2
    return 1
  fi
  if [[ -e $TSM_CONF && ! -f $TSM_CONF ]]; then
    printf '错误：配置文件 %s 不是普通文件（目录/特殊文件），拒绝加载。\n' "$TSM_CONF" >&2
    return 1
  fi
  if [[ -f $TSM_CONF && ! -r $TSM_CONF ]]; then
    printf '错误：配置文件 %s 不可读，拒绝加载。\n' "$TSM_CONF" >&2
    return 1
  fi
  if [[ -f $TSM_CONF ]]; then
    if ! tsm_test_mode; then
      tsm_path_trusted "$TSM_CONF" file || {
        printf '错误：配置文件 %s 未通过信任检查，已拒绝加载。\n' "$TSM_CONF" >&2
        return 1
      }
    fi
    local line key value
    while IFS= read -r line || [[ -n $line ]]; do
      # 配置 BOM 首键（第二十四轮低危）：UTF-8 BOM
      # 在文件首使首键被判畸形行静默忽略，剥掉再解析。
      line=${line#$'\xef\xbb\xbf'}
      line=${line%%#*}
      if [[ ! $line =~ ^[[:space:]]*([A-Z_][A-Z0-9_]*)[[:space:]]*=[[:space:]]*(.*[^[:space:]])?[[:space:]]*$ ]]; then
        # 畸形行不静默忽略：形似键写错（如小写键）须警告维护者
        [[ $line =~ ^[[:space:]]*$ ]] ||
          printf '警告：忽略畸形配置行：%s\n' "$(tsm_strip_ctrl "$line")" >&2
        continue
      fi
      key=${BASH_REMATCH[1]} value=${BASH_REMATCH[2]:-}
      value=${value%\"} value=${value#\"} value=${value%\'} value=${value#\'}
      case $key in
        TSM_FW_BACKEND|TSM_GUARD_TIMEOUT|TSM_WEBDAV_PORT|TSM_WEBDAV_DIR|\
        TSM_CLOUDFLARED_CONF|TSM_VW_PORTS|TSM_UPDATE_REQUIRE_SIGNED|TSM_TAILNET_PORTS|TSM_SSH_PORT)
          printf -v "$key" '%s' "$value" ;;
        *) printf '警告：忽略未知配置键 %s\n' "$key" >&2 ;;
      esac
    done <"$TSM_CONF"
  fi
  tsm_conf_validate
}

# --- 日志与输出 ---
# 日志轮转（第九轮 4）：无限重试下日志无界增长会填满磁盘、
# 连带状态写入失败。主日志达上限（默认 1MiB，
# TSM_LOG_MAX_BYTES 可调 1024..64MiB）时轮转，保留 .1/.2/.3
# 三代，总量有界。调用方已做符号链接/信任检查；轮转目标是
# 目录等异常形态时截断主日志保界，不把日志 mv 进目录。
_tsm_log_rotate() {
  [[ -f $TSM_LOG && ! -L $TSM_LOG ]] || return 0
  local max_bytes=${TSM_LOG_MAX_BYTES:-1048576} size i
  _tsm_uint_in_range "$max_bytes" 1024 67108864 || max_bytes=1048576
  size=$(stat -c '%s' -- "$TSM_LOG" 2>/dev/null) || return 0
  [[ $size =~ ^[0-9]+$ ]] || return 0
  ((size >= 10#$max_bytes)) || return 0
  for i in 1 2 3; do
    if [[ -d $TSM_LOG.$i && ! -L $TSM_LOG.$i ]]; then
      : >"$TSM_LOG" 2>/dev/null || true
      return 0
    fi
  done
  rm -f -- "$TSM_LOG.3" 2>/dev/null || true
  [[ ! -e $TSM_LOG.2 && ! -L $TSM_LOG.2 ]] || mv -f -- "$TSM_LOG.2" "$TSM_LOG.3" 2>/dev/null || true
  [[ ! -e $TSM_LOG.1 && ! -L $TSM_LOG.1 ]] || mv -f -- "$TSM_LOG.1" "$TSM_LOG.2" 2>/dev/null || true
  if ! mv -f -- "$TSM_LOG" "$TSM_LOG.1" 2>/dev/null; then
    : >"$TSM_LOG" 2>/dev/null || true
    return 0
  fi
  : >"$TSM_LOG" 2>/dev/null && chmod 600 "$TSM_LOG" 2>/dev/null || true
  return 0
}

tsm_log() { # tsm_log 级别 消息...
  local level=$1; shift
  local msg log_dir
  msg="[$(date '+%F %T')] [$level] $*"
  printf '%s\n' "$msg" >&2
  log_dir=${TSM_LOG%/*}
  [[ $log_dir == "$TSM_LOG" ]] && log_dir=.
  [[ -n $log_dir ]] || log_dir=/
  # 日志不跟随符号链接（第八轮 2）：日志本体或父目录是符号链接、
  # 本体是目录/特殊文件时只打 stderr，不写文件，防 root 追加写
  # 进用户文件。生产模式再过路径信任检查（属主/权限/祖先链）；
  # 测试模式豁免信任检查，但符号链接一律不跟随。
  [[ -L $TSM_LOG || -L $log_dir ]] && return 0
  [[ ! -e $TSM_LOG || -f $TSM_LOG ]] || return 0
  if ! tsm_test_mode && ! tsm_path_trusted "$TSM_LOG" target; then
    return 0
  fi
  if [[ -d $log_dir && -w $log_dir ]]; then
    _tsm_log_rotate
    printf '%s\n' "$msg" >>"$TSM_LOG" 2>/dev/null || true
  fi
}
log_info() { tsm_log 信息 "$@"; }
log_warn() { tsm_log 警告 "$@"; }
log_error() { tsm_log 错误 "$@"; }
log_ok() { tsm_log 完成 "$@"; }

# --- 通用助手 ---
tsm_have() { command -v "$1" >/dev/null 2>&1; }

# 外部命令封装（第四十轮配置向导）：tailscale/
# cloudflared/systemctl/apt-get/dnf/curl/sshd 一律
# 经 tsm_cmd 执行。测试模式可用 TSM_<NAME>_CMD
# 环境变量覆盖命令路径（stub fixture）；生产模式
# 设了覆盖一律拒绝执行（与 TSM_FW_EXEC 同口径，
# 防环境注入把 root 操作导向任意程序）。
_tsm_cmd_override_var() { # 命令名 -> 覆盖变量名
  case $1 in
    tailscale) printf 'TSM_TAILSCALE_CMD' ;;
    cloudflared) printf 'TSM_CLOUDFLARED_CMD' ;;
    systemctl) printf 'TSM_SYSTEMCTL_CMD' ;;
    apt-get) printf 'TSM_APT_GET_CMD' ;;
    dnf) printf 'TSM_DNF_CMD' ;;
    curl) printf 'TSM_CURL_CMD' ;;
    sshd) printf 'TSM_SSHD_CMD' ;;
    sysctl) printf 'TSM_SYSCTL_CMD' ;;
    *) return 1 ;;
  esac
}
tsm_cmd_path() { # 命令名 -> 实际路径/名字，未装返回 1
  local name=$1 var override
  var=$(_tsm_cmd_override_var "$name") || {
    tsm_have "$name" && { printf '%s' "$name"; return 0; }
    return 1
  }
  override=${!var:-}
  if [[ -n $override ]]; then
    tsm_test_mode || return 2
    [[ -x $override ]] || return 1
    printf '%s' "$override"
    return 0
  fi
  tsm_have "$name" || return 1
  printf '%s' "$name"
}
tsm_have_cmd() { tsm_cmd_path "$1" >/dev/null 2>&1; }

# 生产环境白名单（第四十七轮 M-A′）：逐命令
# env -i + 必要集，不再逐变量枚举中和——枚举
# 永远漏下一类（curl 的 CURL_CA_BUNDLE/
# SSL_CERT_*/SSLKEYLOGFILE、cloudflared 的
# SSL/proxy/NO_AUTOUPDATE、apt 的 proxy/SSL、
# dnf 的 DNF_VAR_*/DNF0-9/proxy、systemctl 的
# DBUS_SYSTEM_BUS_ADDRESS/XDG_RUNTIME_DIR/
# SYSTEMD_*、python3 的 PYTHONPATH/PYTHONHOME
# 均曾残留）。白名单外一律不进子进程：proxy
# 环境变量不保留（取舍：调用者环境 proxy 可
# 改向下载/隧道连接并泄漏元数据；确需代理时
# 写 root 所有的系统配置——apt.conf.d/dnf.conf
# 的代理项仍生效，curl/cloudflared 直连失败
# 明说不静默绕行；自定义 CA 同理装系统信任库，
# 不认 SSL_CERT_FILE 等环境指向）。必要集：
# PATH 钉死系统目录、HOME=/root（与 cert 判定
# 一致）、LANG/LC_ALL 固定；apt-get 另钉
# DEBIAN_FRONTEND=noninteractive 防交互挂起，
# cloudflared 另钉 NO_AUTOUPDATE=true 防调用
# 期间自更新换二进制。测试模式保留继承环境与
# TSM_<NAME>_CMD 覆盖（stub fixture）。
TSM_PINNED_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
_tsm_env_bin() {
  if [[ -x /usr/bin/env ]]; then printf '/usr/bin/env'
  elif [[ -x /bin/env ]]; then printf '/bin/env'
  else return 1; fi
}
# $1=命令名；输出白名单赋值（每行一条）
_tsm_cmd_env_assignments() { # 命令名
  printf 'PATH=%s\nHOME=/root\nLANG=C.UTF-8\nLC_ALL=C.UTF-8\n' \
    "$TSM_PINNED_PATH"
  case $1 in
    apt-get) printf 'DEBIAN_FRONTEND=noninteractive\n' ;;
    cloudflared) printf 'NO_AUTOUPDATE=true\n' ;;
    python3) printf 'PYTHONDONTWRITEBYTECODE=1\nPYTHONNOUSERSITE=1\n' ;;
  esac
}
tsm_cmd() { # tsm_cmd 命令名 参数...
  local name=$1; shift
  local path rc=0
  path=$(tsm_cmd_path "$name") || rc=$?
  if ((rc == 2)); then
    printf '[错误] %s 是测试注入钩子，生产模式下拒绝执行。\n' \
      "$(_tsm_cmd_override_var "$name")" >&2
    return 1
  fi
  ((rc == 0)) || return 127
  if tsm_test_mode; then
    "$path" "$@"
    return $?
  fi
  # 解析为绝对路径再 env -i：env 的 PATH 搜索用
  # 白名单 PATH，裸名会绕开入口已钉死的解析
  # 结果；入口（tvm-manager.sh）生产模式已把
  # 全局 PATH 钉死为同一串，command -v 只命中
  # 系统目录。
  if [[ $path != */* ]]; then
    path=$(command -v "$path") || return 127
  fi
  local env_bin
  env_bin=$(_tsm_env_bin) || return 127
  local -a assignments=()
  local line
  while IFS= read -r line; do
    assignments+=("$line")
  done < <(_tsm_cmd_env_assignments "$name")
  if [[ $name == systemctl && ${1:-} == list-timers ]]; then
    assignments+=(TZ=UTC)
  fi
  "$env_bin" -i "${assignments[@]}" "$path" "$@"
}

# python3 统一封装（第四十七轮 M-A′）：生产
# env -i 白名单 + -I 隔离模式（忽略
# PYTHONPATH/PYTHONHOME/用户 site，sys.path
# 不含 cwd/脚本目录）；测试模式保留继承环境
# 但同样 -I，fixture 的 PYTHONPATH 不得注入
# 解析代码。全部 python3 调用点经此，不裸调。
tsm_python3() { # tsm_python3 参数...
  local path
  path=$(command -v python3) || return 127
  if tsm_test_mode; then
    "$path" -I "$@"
    return $?
  fi
  local env_bin
  env_bin=$(_tsm_env_bin) || return 127
  local -a assignments=()
  local line
  while IFS= read -r line; do
    assignments+=("$line")
  done < <(_tsm_cmd_env_assignments python3)
  "$env_bin" -i "${assignments[@]}" "$path" -I "$@"
}

# unit 启用/运行状态（第二十八轮中危，第二十九轮
# 移入 common 供 ssh.socket 判定共用，第三十一轮
# A1 收紧，第三十三轮 A1 两阶段退出码守卫）：输出
# active|enabled|disabled|not-found|unknown。
# active 即使 disabled 也算运行中；enabled 未启动
# 仍按声明判；disabled 含 masked（未启用未运行）。
# 两阶段都核对输出与退出码一致（真实 systemctl
# 口径）：is-active 只认 active/0 与
# inactive|failed/3 及不存在 unit 的 inactive/4
# （第三十四轮：真实 systemd 对不存在 unit 打印
# inactive 退出码 4，须落 is-enabled 双重确认，
# 否则未装 nftables 等机器恒 unknown 假阳性警告；
# failed/4 等未实测组合仍 unknown），
# activating/deactivating/
# reloading/unknown/空输出/多行/输出与退出码矛盾
# （active/3、inactive/0）/超时（124/137）/异常
# 退出码一律 unknown fail-closed，不落 is-enabled
# ——停用但被依赖拉起（activating）或查询抖动时，
# disabled/masked 不得让声明被忽略、共存判定假
# 阴性。只有明确 inactive/failed 才继续看
# is-enabled：enabled 家族（enabled/enabled-
# runtime/static/indirect/generated）只认退出码
# 0，disabled/masked 家族只认 1，not-found 只认
# 打印 not-found 且退出码 1（旧版）/4（新版）；
# 空输出是查询失败/报错/超时，不是 not-found
# （真 not-found 会打印 not-found），超时/异常
# 退出码/输出与退出码矛盾/未列形态（linked/
# alias/transient/bad 等）一律 unknown。
# systemctl 缺失同样 unknown（与查询失败同为
# 判不出，消费端文案须区分缺失与查询失败，
# 见 _tsm_systemd_unavailable_reason）。
# 测试模式可用 TSM_TEST_UNIT_STATES=
# "ufw.service=disabled ssh.socket=active" 注入，
# 不读宿主 systemd；无注入按 unknown（fail-safe）。
_tsm_unit_state() { # unit
  local unit=$1 pair
  if tsm_test_mode; then
    for pair in ${TSM_TEST_UNIT_STATES:-}; do
      if [[ ${pair%%=*} == "$unit" ]]; then
        printf '%s' "${pair#*=}"
        return 0
      fi
    done
    printf 'unknown'
    return 0
  fi
  tsm_have systemctl || { printf 'unknown'; return 0; }
  local _unit_out="" _unit_rc=0
  _unit_out=$(tsm_timeout 5 tsm_cmd systemctl is-active "$unit" \
    2>/dev/null) || _unit_rc=$?
  case "$_unit_out/$_unit_rc" in
    active/0) printf 'active'; return 0 ;;
    inactive/3|failed/3|inactive/4) ;;
    *) printf 'unknown'; return 0 ;;
  esac
  _unit_out="" _unit_rc=0
  _unit_out=$(tsm_timeout 5 tsm_cmd systemctl is-enabled "$unit" \
    2>/dev/null) || _unit_rc=$?
  case "$_unit_out/$_unit_rc" in
    enabled/0|enabled-runtime/0|static/0|indirect/0|\
    generated/0)
      printf 'enabled' ;;
    disabled/1|masked/1|masked-runtime/1)
      printf 'disabled' ;;
    not-found/1|not-found/4)
      printf 'not-found' ;;
    *) printf 'unknown' ;;
  esac
}

# systemd unit 搜索路径全集（systemd.unit 的 system
# 实例顺序，第三十一轮 A2 单一数据源）：guard 开机
# unit 核对与 ssh.socket 监听解析共用同一份清单，
# 不得各维护一份——只查 /etc + /run + /usr/lib +
# /lib 会漏掉更高优先级的 system.control
# （set-property 持久 drop-in 落点）、transient、
# generator 输出目录与 system.attached，在高优先
# 级目录放同名 unit/drop-in 即遮蔽被解析的那份。
_tsm_systemd_prod_search_dirs() {
  printf '%s\n' \
    /etc/systemd/system.control \
    /run/systemd/system.control \
    /run/systemd/transient \
    /run/systemd/generator.early \
    /etc/systemd/system \
    /etc/systemd/system.attached \
    /run/systemd/system \
    /run/systemd/system.attached \
    /run/systemd/generator \
    /usr/local/lib/systemd/system \
    /usr/lib/systemd/system \
    /lib/systemd/system \
    /run/systemd/generator.late
}

# 外部命令超时包装：挂起即失败，不挂死菜单/体检。
tsm_timeout() { # tsm_timeout 秒 命令...
  local secs=$1; shift
  # shell 函数（如 tsm_cmd 封装）不能被 timeout(1)
  # exec：子 shell 后台跑 + 看门狗超时杀，语义同
  # timeout --kill-after（先 TERM 后 KILL）。
  if declare -F "$1" >/dev/null 2>&1; then
    local pid waited=0 rc=0 limit=$((secs * 20))
    "$@" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
      if ((waited >= limit)); then
        kill -TERM "$pid" 2>/dev/null || true
        sleep 2
        kill -KILL "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null
        return 124
      fi
      sleep 0.05 2>/dev/null || sleep 1
      waited=$((waited + 1))
    done
    wait "$pid" || rc=$?
    return $rc
  fi
  if tsm_have timeout; then
    timeout --kill-after=2 "$secs" "$@"
  else
    "$@"
  fi
}

# 关键文件 fsync（状态/快照）：断电截断不能让恢复误报成功（M4）。
# 优先 python3 精确 fsync 文件/目录；无 python3 时退化 sync。
tsm_fsync_path() { # tsm_fsync_path 路径（文件或目录）
  local path=$1
  if tsm_have python3; then
    tsm_python3 -c 'import os,sys; fd=os.open(sys.argv[1], os.O_RDONLY); os.fsync(fd); os.close(fd)' \
      "$path" 2>/dev/null
    return $?
  fi
  if tsm_have sync; then
    sync
    return 0
  fi
  return 1
}

tsm_require_root() {
  tsm_test_mode && return 0
  [[ ${EUID:-$(id -u)} -eq 0 ]] || {
    printf '错误：此操作需要 root，请用 sudo 运行。\n' >&2
    return 1
  }
}

# 显式确认：必须在交互式终端输入 yes，管道 echo yes 不能绕过。
tsm_confirm_yes() { # tsm_confirm_yes 提示语
  local prompt=$1 answer
  if [[ ! -t 0 ]]; then
    printf '错误：确认操作必须在交互式终端进行，拒绝非终端输入。\n' >&2
    return 1
  fi
  printf '%s\n输入 yes 继续，其他任意输入取消：' "$prompt" >&2
  IFS= read -r answer || return 1
  [[ $answer == yes ]]
}

# 系统关键目录判定：状态/锁/快照等可写路径不得指向这些目录本身
# 或其下（TSM_STATE=/etc 会 chmod 700 /etc，TSM_LOCK=/etc/passwd
# 会截断系统文件）。配置文件/信任文件在 /etc 下属正常，不在此列。
tsm_path_system_critical() {
  local canon
  canon=$(tsm_canon_path "$1") || return 1
  case $canon in
    /|/etc|/etc/*|/usr|/usr/*|/bin|/bin/*|/sbin|/sbin/*|/lib|/lib/*|\
    /lib64|/lib64/*|/boot|/boot/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/root|/root/*)
      return 0 ;;
    *) return 1 ;;
  esac
}

# 可写路径白名单（审计 M9）：宽目录本身（/var、/home、/srv、/opt
# 等）不许作状态目录被 chmod 700；敏感文件（authorized_keys 等）
# 不许作锁/状态文件被截断；.ssh 目录下一律拒绝。子目录如
# /srv/tsm-state、/opt/tsm/state 属合理自定义路径，放行。
# $1=路径 $2=state|file
tsm_path_writable_ok() {
  local canon base depth
  [[ $1 == /* ]] || return 1
  canon=$(tsm_canon_path "$1") || return 1
  tsm_path_system_critical "$canon" && return 1
  case $canon in
    /|/var|/var/lib|/home|/srv|/opt|/tmp|/var/tmp|/mnt|/media|/data) return 1 ;;
    */.ssh|*/.ssh/*) return 1 ;;
  esac
  base=${canon##*/}
  # 与 WebDAV denylist 共用敏感文件名名单（第十三轮 7），
  # 大小写不敏感：状态/锁/日志路径不得叫 .env/token*/*.key 等。
  if _tsm_webdav_basename_sensitive "$base"; then
    return 1
  fi
  depth=$(awk -F/ '{print NF-1}' <<<"$canon")
  if [[ ${2:-file} == state ]]; then
    # 状态目录至少两级（/srv/tsm-state 合理）；/home 下须三级，
    # 不许把用户家目录本身 chmod 700。
    ((depth >= 2)) || return 1
    if [[ $canon == /home/* ]] && ((depth < 3)); then return 1; fi
  else
    ((depth >= 3)) || return 1
  fi
  return 0
}

# 恢复路径单路径判定（第八轮 2）：白名单之外再过路径信任检查
# （已存在文件的属主/权限/非符号链接、父目录链，见 trust.sh），
# 且已存在时类型须对（状态是目录、其余是普通文件）。尚不存在
# 的路径只查已存在祖先，默认 /var/lib/... 不误拒。
# $1=路径 $2=state|file
tsm_path_recovery_ok() {
  local path=$1 kind=${2:-file}
  [[ -n $path ]] || return 1
  tsm_path_writable_ok "$path" "$kind" || return 1
  tsm_path_trusted "$path" target || return 1
  if [[ $kind == state ]]; then
    [[ ! -e $path || -d $path ]] || return 1
  else
    [[ ! -e $path || -f $path ]] || return 1
  fi
  return 0
}

# guard 恢复路径（bootcheck/rollback/unlock）降级前逐个净化路径
# 变量（第八轮 2）：只过白名单时 TSM_LOCK=/home/user/x.lock 会被
# root 截断、状态/快照 mv 覆盖用户文件、日志跟随符号链接。
# 不过信任检查者重置为默认值并警告，恢复本身不被坏路径砖掉。
# 测试模式豁免。顺序先 TSM_STATE，其余默认值以（可能已重置的）
# TSM_STATE 为准。
tsm_recovery_sanitize_paths() {
  tsm_test_mode && return 0
  local _pname _pvalue _pkind
  for _pname in TSM_STATE TSM_LOG TSM_LOCK TSM_GUARD_STATE TSM_FW_SNAPSHOT; do
    _pvalue=${!_pname:-}
    _pkind="file"
    [[ $_pname == TSM_STATE ]] && _pkind=state
    if ! tsm_path_recovery_ok "$_pvalue" "$_pkind"; then
      printf '警告：恢复路径拒绝不可信路径 %s=%s（宽目录/系统关键/属主或权限异常/符号链接/类型不对），已重置为默认值。\n' \
        "$_pname" "${_pvalue:-（空）}" >&2
      case $_pname in
        TSM_STATE) TSM_STATE=/var/lib/tailscale-vps-manager ;;
        TSM_LOG) TSM_LOG=$TSM_STATE/manager.log ;;
        TSM_LOCK) TSM_LOCK=$TSM_STATE/manager.lock ;;
        TSM_GUARD_STATE) TSM_GUARD_STATE=$TSM_STATE/guard.state ;;
        TSM_FW_SNAPSHOT) TSM_FW_SNAPSHOT=$TSM_STATE/firewall.snapshot ;;
      esac
    fi
  done
}

tsm_state_init() {
  if ! tsm_test_mode; then
    # 可写路径一律过白名单（TSM_LOCK=/etc/passwd 会被 exec 9>
    # 截断、TSM_STATE=/home 会被 chmod，恢复降级路径同样生效）
    local _pname _pvalue _pkind
    for _pname in TSM_STATE TSM_LOG TSM_LOCK TSM_GUARD_STATE TSM_FW_SNAPSHOT; do
      _pvalue=${!_pname:-}
      [[ -n $_pvalue ]] || continue
      _pkind="file"
      [[ $_pname == TSM_STATE ]] && _pkind=state
      if ! tsm_path_writable_ok "$_pvalue" "$_pkind"; then
        printf '错误：路径 %s=%s 不是合理的可写路径（宽目录/系统关键/敏感文件），拒绝使用。\n' "$_pname" "$_pvalue" >&2
        return 1
      fi
    done
    # 本函数实际创建/chmod 的状态目录与随后被截断打开的锁文件
    # 再过信任检查（第八轮 2 第二道）：恢复入口已把坏值重置为
    # 默认值，这里拦的是默认值本身被换成符号链接/用户文件等
    # 情形。日志/状态/快照不硬拦：日志由 tsm_log 自行拒写符号
    # 链接，状态/快照写入侧已有符号链接/目录拒绝，读侧按未知
    # 报错，不因日志问题砖掉回滚。
    for _pname in TSM_STATE TSM_LOCK; do
      _pvalue=${!_pname:-}
      _pkind="file"
      [[ $_pname == TSM_STATE ]] && _pkind=state
      if ! tsm_path_recovery_ok "$_pvalue" "$_pkind"; then
        printf '错误：路径 %s=%s 未通过信任检查（属主/权限/符号链接/类型不对），拒绝使用。\n' "$_pname" "$_pvalue" >&2
        return 1
      fi
    done
  fi
  if [[ -L $TSM_STATE ]] || { [[ -e $TSM_STATE ]] && [[ ! -d $TSM_STATE ]]; }; then
    printf '错误：状态目录 %s 是符号链接或非目录，拒绝使用。\n' "$TSM_STATE" >&2
    return 1
  fi
  mkdir -p "$TSM_STATE" 2>/dev/null || return 1
  local owner
  owner=$(stat -c '%u' -- "$TSM_STATE" 2>/dev/null) || return 1
  if tsm_test_mode; then
    [[ $owner == "$EUID" ]] || {
      printf '错误：状态目录 %s 属主异常，拒绝使用。\n' "$TSM_STATE" >&2
      return 1
    }
  else
    [[ $owner == 0 ]] || {
      printf '错误：状态目录 %s 非 root 所有，拒绝使用。\n' "$TSM_STATE" >&2
      return 1
    }
  fi
  chmod 700 "$TSM_STATE" 2>/dev/null || return 1
}

# 单实例锁（非阻塞，拿不到锁退出 75，与 vhm 约定一致）。
# 引用计数：同一进程嵌套 acquire/release 配对（lock 内调用 bootcheck
# 不提前释放外层锁）；最外层操作返回前必须 release，否则菜单进程
# 永久持锁、新连接 confirm 被拒（审计 H2）。
TSM_LOCK_HELD=0
TSM_LOCK_DEPTH=0
tsm_lock_acquire() {
  if ((TSM_LOCK_HELD == 1)); then
    TSM_LOCK_DEPTH=$((TSM_LOCK_DEPTH + 1))
    return 0
  fi
  # flock 缺失明确报错（第十五轮低危）：不伪装成锁忙 75，
  # 免得回滚 worker 无限退避等一个不存在的工具。
  if ! tsm_have flock; then
    printf '错误：缺少 flock（util-linux），无法获取单实例锁。请安装 util-linux 后重试。\n' >&2
    return 1
  fi
  tsm_state_init || return 1
  exec 9>"$TSM_LOCK" || return 1
  if ! flock -n 9; then
    printf '错误：已有另一个 tvm 进程在运行。\n' >&2
    exec 9>&-
    return 75
  fi
  TSM_LOCK_HELD=1
  TSM_LOCK_DEPTH=1
}

# 等待版（回滚 worker 用）：确认操作进行中时等其结束再判定。
tsm_lock_acquire_wait() { # tsm_lock_acquire_wait 最多等秒数
  if ((TSM_LOCK_HELD == 1)); then
    TSM_LOCK_DEPTH=$((TSM_LOCK_DEPTH + 1))
    return 0
  fi
  if ! tsm_have flock; then
    printf '错误：缺少 flock（util-linux），无法获取单实例锁。请安装 util-linux 后重试。\n' >&2
    return 1
  fi
  tsm_state_init || return 1
  exec 9>"$TSM_LOCK" || return 1
  if ! flock -w "${1:-30}" 9; then
    printf '错误：等待单实例锁超时。\n' >&2
    exec 9>&-
    return 75
  fi
  TSM_LOCK_HELD=1
  TSM_LOCK_DEPTH=1
}

tsm_lock_release() {
  ((TSM_LOCK_HELD == 1)) || return 0
  TSM_LOCK_DEPTH=$((TSM_LOCK_DEPTH - 1))
  ((TSM_LOCK_DEPTH > 0)) && return 0
  TSM_LOCK_HELD=0
  TSM_LOCK_DEPTH=0
  flock -u 9 2>/dev/null || true
  exec 9>&-
}
