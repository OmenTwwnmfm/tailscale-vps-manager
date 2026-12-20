# shellcheck shell=bash
# tailnet 通用 WebDAV 助手：只绑 tailnet 地址的 WebDAV 部署计划文本（打印，不执行、不生成文件）、
# 配置生成、ACL 模板、磁盘检查。不联动任何备份工具，输出通用地址。
# 凭据走 htpasswd 文件（独立目录 /etc/tsm-webdav，640
# root:tsm-webdav），不进进程参数、不写明文进仓库。
# 由 tvm-common.sh 加载。

# ACL 模板：管理面 + WebDAV。合并进 tailnet 策略前按实际端口调整。
tsm_acl_templates() {
  cat <<EOF
Tailscale ACL 模板（合并进 tailnet 策略，按实际端口调整）：
  {
    "tagOwners": { "tag:vps": ["autogroup:admin"] },
    "acls": [
      { "action": "accept", "src": ["autogroup:admin"], "dst": ["tag:vps:22"] },
      { "action": "accept", "src": ["autogroup:admin"], "dst": ["tag:vps:22,80,443"] },
      { "action": "accept", "src": ["tag:vps"], "dst": ["tag:vps:$TSM_WEBDAV_PORT"] }
    ],
    "ssh": [
      { "action": "accept", "src": ["autogroup:admin"], "dst": ["tag:vps"], "users": ["autogroup:nonroot", "root"] }
    ]
  }
说明：管理面（SSH/面板）只许 admin 设备连 tag:vps；WebDAV 只许 tag:vps 节点互连。
面板端口非 80/443 时把第二条改成实际面板端口。ACL 是第二道防线，
本机防火墙锁定是第一道，两者都要。
EOF
}

# 显式内容检查（第十四轮 11）：词法 denylist + dedicated
# trust + 已存在目录子项内容扫描，三层全查。内容扫描只在
# 本命令与 webdav plan（部署前）做，不进每次配置校验，
# 数据目录正常增长不砖无关命令。返回 0 通过、1 拒绝。
tsm_webdav_check() {
  printf '== WebDAV 数据目录检查 ==\n'
  while [[ $TSM_WEBDAV_DIR == */ && $TSM_WEBDAV_DIR != / ]]; do
    TSM_WEBDAV_DIR=${TSM_WEBDAV_DIR%/}
  done
  if ! tsm_webdav_dir_ok "$TSM_WEBDAV_DIR"; then
    printf '[拒绝] TSM_WEBDAV_DIR=%s 指向系统关键/宽目录/家目录/敏感子目录，或形状无效。请改用专用目录（如 /srv/tsm-webdav）。\n' \
      "$(tsm_strip_ctrl "$TSM_WEBDAV_DIR")" >&2
    return 1
  fi
  if ! tsm_test_mode &&
     ! tsm_path_trusted_dedicated "$TSM_WEBDAV_DIR" tsm-webdav; then
    printf '[拒绝] TSM_WEBDAV_DIR=%s 未通过 root/tsm-webdav 属主、权限或符号链接检查。\n' \
      "$(tsm_strip_ctrl "$TSM_WEBDAV_DIR")" >&2
    return 1
  fi
  if ! tsm_webdav_dir_scan_ok "$TSM_WEBDAV_DIR"; then
    printf '[拒绝] TSM_WEBDAV_DIR=%s 内容扫描未通过（见上）：目录内含敏感子项，或子项深度/条目/清单/时限超限无法确认。部署前请改用空的专用目录。\n' \
      "$(tsm_strip_ctrl "$TSM_WEBDAV_DIR")" >&2
    return 1
  fi
  printf '[正常] TSM_WEBDAV_DIR=%s 词法、信任与内容扫描均通过（未命中已知敏感项；仍须人工确认是专用目录）。\n' \
    "$(tsm_strip_ctrl "$TSM_WEBDAV_DIR")"
  return 0
}

# 选型：rclone serve webdav（单二进制、--addr 绑定指定地址、
# --htpasswd 文件认证，密码不进 argv）。以专用系统用户运行，不用 root。
tsm_webdav_plan() {
  local ip=${1:-} facts facts_error
  printf '== tailnet WebDAV 部署计划（不执行）==\n'
  # 直调本函数时尾斜杠同样规范化（第十四轮低危），不让
  # dedicated trust 检查报笼统错误；配置路径已在
  # tsm_conf_validate 规范化，此处兜底直调形态。
  while [[ $TSM_WEBDAV_DIR == */ && $TSM_WEBDAV_DIR != / ]]; do
    TSM_WEBDAV_DIR=${TSM_WEBDAV_DIR%/}
  done
  # 数据目录护栏复检（第九轮审计 11）：计划文本含改属主/权限
  # 命令，配置校验被绕过或直调本函数时也不许对敏感目录生成。
  if ! tsm_webdav_dir_ok "$TSM_WEBDAV_DIR"; then
    printf '拒绝生成计划：TSM_WEBDAV_DIR=%s 指向系统关键/宽目录/家目录/敏感子目录，部署计划会改其属主与权限。请改用专用目录（如 /srv/tsm-webdav）。\n' \
      "$(tsm_strip_ctrl "$TSM_WEBDAV_DIR")" >&2
    return 1
  fi
  # dedicated trust 复检（第十三轮 9）：配置加载后已在
  # tsm_conf_validate 对最终值重做检查，直调本函数绕过配置
  # 校验时同样不许对普通用户属主/宽权限/符号链接路径生成
  # 改属主命令。生产模式才查，测试模式豁免。
  if ! tsm_test_mode &&
     ! tsm_path_trusted_dedicated "$TSM_WEBDAV_DIR" tsm-webdav; then
    printf '拒绝生成计划：TSM_WEBDAV_DIR=%s 未通过 root/tsm-webdav 属主、权限或符号链接检查。请改用专用目录（如 /srv/tsm-webdav）。\n' \
      "$(tsm_strip_ctrl "$TSM_WEBDAV_DIR")" >&2
    return 1
  fi
  # 内容扫描（第十四轮 11）：部署前最后一道，计划会对该
  # 目录 install -d 改属主并经 WebDAV 暴露，已存在子项含
  # 敏感文件/超限无法确认时拒绝生成计划。日常命令不扫，
  # 只在此与显式 webdav check 扫。
  if ! tsm_webdav_dir_scan_ok "$TSM_WEBDAV_DIR"; then
    printf '拒绝生成计划：TSM_WEBDAV_DIR=%s 内容扫描未通过（见上）：目录内含敏感子项，或子项深度/条目/清单/时限超限无法确认。请改用空的专用目录（如 /srv/tsm-webdav）。\n' \
      "$(tsm_strip_ctrl "$TSM_WEBDAV_DIR")" >&2
    return 1
  fi
  facts=$(tsm_tailscale_facts || true)
  facts_error=$(tsm_fact_get facts_error <<<"$facts" || true)
  if [[ $facts_error == 1 ]]; then
    printf 'Tailscale 状态数据畸形，无法确认 tailnet 地址，拒绝生成 WebDAV 计划。\n'
    return 1
  fi
  # 节点在线检查（第九轮低危）：地址取自 facts 时节点未 Running/
  # 未 Online 说明地址可能已失效，拒绝按失效地址生成绑定计划；
  # 显式传地址时只警告不拦截（可能为预先规划）。无 python3 的
  # 回退 facts 无 online 键，此时以 backend_state 为准不误拒。
  local backend_state online installed
  backend_state=$(tsm_fact_get backend_state <<<"$facts" || true)
  online=$(tsm_fact_get online <<<"$facts" || true)
  installed=$(tsm_fact_get installed <<<"$facts" || true)
  if [[ -z $ip ]]; then
    if [[ $installed == 1 && -n $backend_state && $backend_state != Running ]]; then
      printf '未取得 tailnet 地址：Tailscale 节点未处于运行状态（BackendState=%s），拒绝生成 WebDAV 计划。请先 tailscale up 并确认节点在线。\n' \
        "$(tsm_strip_ctrl "$backend_state")"
      return 1
    fi
    if [[ $installed == 1 && -n $online && $online != 1 ]]; then
      printf '未取得 tailnet 地址：Tailscale 节点未在线（online=%s），拒绝生成 WebDAV 计划。请确认节点在线后再生成。\n' \
        "$(tsm_strip_ctrl "$online")"
      return 1
    fi
    ip=$(tsm_fact_get tailnet_ip <<<"$facts" || true)
  elif [[ $installed == 1 && ( $online == 0 || ( -n $backend_state && $backend_state != Running ) ) ]]; then
    printf '[注意] Tailscale 节点当前未在线（BackendState=%s，online=%s），以下计划按显式地址生成，部署前请确认节点在线且地址仍属本机。\n' \
      "$(tsm_strip_ctrl "${backend_state:-未知}")" "$(tsm_strip_ctrl "${online:-未知}")"
  fi
  if [[ -z $ip ]]; then
    printf '未取得 tailnet 地址：请先安装并登录 Tailscale。WebDAV 必须只绑 tailnet 地址，绝不绑 0.0.0.0。\n'
    return 1
  fi
  # 地址类别校验（审计 M11）：facts 给出公网 IP 时绝不打印
  # 「仅 tailnet」并绑公网；字符白名单防 ExecStart 参数注入。
  if [[ ! $ip =~ ^[0-9A-Fa-f:.]+$ ]] || [[ $(tsm_addr_class "$ip") != tailnet ]]; then
    printf '拒绝生成计划：地址 %s 不是 tailnet 地址。WebDAV 必须只绑 tailnet 地址。\n' "$(tsm_strip_ctrl "$ip")" >&2
    return 1
  fi
  local dns ip_host
  dns=$(tsm_fact_get dns_name <<<"$facts" || true)
  dns=$(tsm_strip_ctrl "$dns")
  if [[ ! $dns =~ ^[A-Za-z0-9.-]+$ ]]; then dns=""; fi
  # IPv6 地址在 URL 与 --addr 中须加方括号（第八轮审计低危）：
  # http://[fd7a:...]:port，裸写会被解析成主机名加多段端口。
  ip_host=$ip
  if [[ $ip == *:* ]]; then ip_host="[$ip]"; fi
  cat <<EOF
数据目录：$TSM_WEBDAV_DIR（部署前创建，属主为专用用户 tsm-webdav，权限 700）
绑定地址：$ip_host:$TSM_WEBDAV_PORT（仅 tailnet，公网无监听）
通用地址：http://${dns:-$ip_host}:$TSM_WEBDAV_PORT/

部署步骤（维护者当场执行，密码不写进仓库或脚本）：
  useradd --system --no-create-home --shell /usr/sbin/nologin tsm-webdav
  install -d -o tsm-webdav -g tsm-webdav -m 700 "$TSM_WEBDAV_DIR"
  install -d -o root -g root -m 700 /etc/tailscale-vps-manager
  install -d -o root -g tsm-webdav -m 750 /etc/tsm-webdav
  htpasswd -B -c /etc/tsm-webdav/webdav.htpasswd <用户名>
  chown root:tsm-webdav /etc/tsm-webdav/webdav.htpasswd
  chmod 640 /etc/tsm-webdav/webdav.htpasswd
  # htpasswd 不放 /etc/tailscale-vps-manager（第八轮审计 10）：
  # 该目录是 allowed_signers 与 tvm.conf（兼容 tsm.conf）所在，须保持 root:700
  # （信任文件父目录要求），改 750 会让签名更新信任检查失败，
  # 保持 700 时专用用户又无法穿越到其子目录读 htpasswd。
  # 独立目录 /etc/tsm-webdav 750 root:tsm-webdav、文件 640
  # root:tsm-webdav：专用用户能穿越并只读 htpasswd，不能改
  # 凭据，也读不到 allowed_signers 与管理器配置。

systemd 单元示例（/etc/systemd/system/tsm-webdav.service）：
  [Unit]
  Description=tailnet-only WebDAV (tailscale-vps-manager)
  After=network-online.target tailscaled.service
  Wants=network-online.target
  [Service]
  User=tsm-webdav
  Group=tsm-webdav
  ExecStart=/usr/bin/rclone serve webdav "$TSM_WEBDAV_DIR" --addr "$ip_host:$TSM_WEBDAV_PORT" --htpasswd /etc/tsm-webdav/webdav.htpasswd
  Restart=on-failure
  NoNewPrivileges=true
  ProtectSystem=strict
  ReadWritePaths=$TSM_WEBDAV_DIR
  [Install]
  WantedBy=multi-user.target

注意：WebDAV 只在 tailnet 内可达；存什么、谁来存由使用方决定。
若此 VPS 同时是 Vaultwarden 本体，备份与本体同机有整机丢失风险，建议异地再留一份。
EOF
  echo
  tsm_acl_templates
}

# 返回：2 暴露在非 tailnet 地址，1 未部署/注意，0 正常。
tsm_webdav_status() {
  printf '== WebDAV 状态 ==\n'
  local data proto addr port class process found=0 rc=0
  data=$(tsm_audit_collect) || return 1
  while IFS=$'\t' read -r proto addr port class process; do
    [[ $port == "$TSM_WEBDAV_PORT" ]] || continue
    addr=$(tsm_strip_ctrl "$addr"); process=$(tsm_strip_ctrl "$process")
    if [[ $proto != tcp ]]; then
      # WebDAV 是 TCP 服务；同端口 UDP 监听不是 WebDAV，不报正常
      printf '[注意] 端口 %s 有 %s 监听 %s（进程=%s），非 WebDAV 的 TCP 监听。\n' \
        "$port" "$proto" "$addr" "$process"
      ((rc < 1)) && rc=1
      continue
    fi
    found=1
    case $class in
      loopback)
        # loopback 口径（第二十四轮低危）：只绑本机
        # 时其他 tailnet 节点连不上，不算部署正常，
        # 报注意不报正常（与 plan 只绑 tailnet 对齐）。
        printf '[注意] WebDAV 端口 %s 只监听 %s（仅本机），其他 tailnet 节点无法访问；应绑 tailnet 地址。\n' \
          "$port" "$addr"
        ((rc < 1)) && rc=1 ;;
      tailnet)
        # 验进程（第八轮审计低危）：同端口被别的进程监听时不报
        # 正常；进程名取不到时明说无法核实，不假装是 WebDAV。
        # 进程名精确匹配（第十轮低危）：rclone-evil/mywebdav
        # 子串命中不算本项目 WebDAV，不报正常。第十二轮：ss
        # 多进程名逗号拼接，任一精确命中即算；全不可见才无法核实。
        local _pname _pverdict=other
        local -a _pnames=()
        IFS=',' read -ra _pnames <<<"${process,,}"
        for _pname in "${_pnames[@]}"; do
          case $_pname in
            rclone|webdav) _pverdict=ok; break ;;
            ''|'-'|'unknown') [[ $_pverdict == other ]] && _pverdict=unknown ;;
          esac
        done
        case $_pverdict in
          ok)
            printf '[正常] WebDAV 端口 %s 监听 %s（%s，进程=%s）\n' "$port" "$addr" "$(tsm_class_label "$class")" "$process" ;;
          unknown)
            printf '[无法核实] 端口 %s 监听 %s（%s），取不到监听进程名，无法核实是否为 WebDAV（rclone）。\n' \
              "$port" "$addr" "$(tsm_class_label "$class")"
            ((rc < 1)) && rc=1 ;;
          *)
            printf '[注意] 端口 %s 监听 %s（%s，进程=%s）——监听进程非 rclone/WebDAV，无法核实为本项目 WebDAV，可能端口被其他服务占用。\n' \
              "$port" "$addr" "$(tsm_class_label "$class")" "$process"
            ((rc < 1)) && rc=1 ;;
        esac ;;
      private|bridge)
        printf '[注意] 端口 %s 监听 %s（%s，进程=%s）——WebDAV 应只绑 tailnet 地址\n' "$port" "$addr" "$(tsm_class_label "$class")" "$process"
        ((rc < 1)) && rc=1 ;;
      *)
        printf '[暴露] 端口 %s 监听 %s（%s，进程=%s）——WebDAV 不应暴露在此地址\n' "$port" "$addr" "$(tsm_class_label "$class")" "$process"
        rc=2 ;;
    esac
  done <<<"$data"
  if ((found == 0)); then
    printf 'WebDAV 端口 %s 无监听（未部署或未运行）。部署计划见 webdav plan。\n' "$TSM_WEBDAV_PORT"
    ((rc < 1)) && rc=1
  fi
  if [[ -d $TSM_WEBDAV_DIR ]]; then
    printf '数据目录 %s 磁盘：%s\n' "$TSM_WEBDAV_DIR" "$(tsm_timeout 10 df -hP "$TSM_WEBDAV_DIR" 2>/dev/null | awk 'NR==2{print "可用 "$4" / 共 "$2"（已用 "$5"）"}')"
  else
    printf '数据目录 %s 不存在。\n' "$TSM_WEBDAV_DIR"
    ((rc < 1)) && rc=1
  fi
  return $rc
}
