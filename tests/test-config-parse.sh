#!/usr/bin/env bash
# shellcheck disable=SC2034
# 配置解析测试：cloudflared ingress、sshd listenaddress、tvm.conf 白名单。
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE
webdav_root=$(mktemp -d /tmp/tvm-fixtureXXXXXX)
trap 'rm -rf -- "$TSM_STATE" "$webdav_root"' EXIT
webdav_fixture_dir() { mktemp -d "$webdav_root/caseXXXXXX"; }
# shellcheck source=../scripts/tvm-common.sh
source scripts/tvm-common.sh
for m in status audit vhm-link tunnel webdav update; do tsm_load_lib "$m"; done
# 第十五轮中危 9：面板校验隔离真实 cloudflared 配置
TSM_CLOUDFLARED_CONF=$TSM_STATE/no-cloudflared.yml

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}

# --- cloudflared ingress ---
conf=$TSM_STATE/cloudflared.yml
cat >"$conf" <<'EOF'
tunnel: 00000000-0000-0000-0000-000000000000
credentials-file: /etc/cloudflared/cred.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  - hostname: vault.example.com
    service: http://localhost:8080
  - service: http_status:404
EOF
routes=$(tsm_tunnel_ingress_parse "$conf")
check "ingress 条数" 2 "$(printf '%s\n' "$routes" | grep -c .)"
check "ingress blog" "blog.example.com	http://localhost:2368" "$(printf '%s\n' "$routes" | sed -n 1p)"

TSM_VW_PORTS=""
rc=0; tsm_tunnel_is_vaultwarden vault.example.com http://localhost:8080 || rc=$?
check "域名识别 Vaultwarden" 0 "$rc"
rc=0; tsm_tunnel_is_vaultwarden blog.example.com http://localhost:2368 || rc=$?
check "普通服务不误报" 1 "$rc"
TSM_VW_PORTS="8080"
rc=0; tsm_tunnel_is_vaultwarden app.example.com http://localhost:8080 || rc=$?
check "端口识别 Vaultwarden" 0 "$rc"

# --- sshd listenaddress ---
addrs=$(printf 'port 22\nlistenaddress 100.101.102.103:22\nlistenaddress 127.0.0.1:22\n' | tsm_sshd_listen_parse)
check "sshd 解析条数" 2 "$(printf '%s\n' "$addrs" | grep -c .)"
check "sshd 解析首行" "100.101.102.103:22" "$(printf '%s\n' "$addrs" | sed -n 1p)"

# --- tvm.conf 白名单 ---
export TSM_CONF=$TSM_STATE/tvm.conf
cat >"$TSM_CONF" <<'EOF'
TSM_FW_BACKEND=nftables
TSM_GUARD_TIMEOUT=300
EVIL_KEY=pwned
TSM_WEBDAV_PORT="9090"
# 注释行
EOF
tsm_conf_load 2>/dev/null
check "conf 后端" nftables "$TSM_FW_BACKEND"
check "conf 超时" 300 "$TSM_GUARD_TIMEOUT"
check "conf 端口去引号" 9090 "$TSM_WEBDAV_PORT"
check "conf 未知键不注入" "" "${EVIL_KEY:-}"

# --- update 缺少信任配置：未启用必须明说 ---
output_text=$(TSM_TRUST_FILE="$TSM_STATE/no-signers" tsm_update_status || true)
case $output_text in
  *未启用*) echo "ok - update 未启用明说" ;;
  *) echo "FAIL - update 未启用明说"; fail=1 ;;
esac

# --- webdav plan 无 tailnet 地址时报错不生成危险配置 ---
# 无论宿主机是否装有 Tailscale，都验证无地址和显式地址两条路径。
webdav_without_node() (
  tsm_tailscale_facts() { printf 'installed\t0\n'; }
  TSM_WEBDAV_DIR=$webdav_root/empty
  tsm_webdav_plan "$@"
)
rc=0; webdav_without_node "" >/dev/null 2>&1 || rc=$?
check "webdav 无地址拒绝" 1 "$rc"
output_text=$(webdav_without_node 100.101.102.103)
case $output_text in
  *"100.101.102.103:$TSM_WEBDAV_PORT"*) echo "ok - webdav 绑 tailnet 地址" ;;
  *) echo "FAIL - webdav 绑 tailnet 地址"; fail=1 ;;
esac
case $output_text in
  *"0.0.0.0"*) echo "FAIL - webdav 不应绑 0.0.0.0"; fail=1 ;;
  *) echo "ok - webdav 不绑 0.0.0.0" ;;
esac

# --- ingress 解析：注释 / path / service 在前 ---
cat >"$conf" <<'EOF'
ingress:
  - hostname: app.example.com # 公开应用
    path: /api
    service: http://localhost:3000
  - service: http://localhost:4000
    hostname: svc-first.example.com
  - hostname: "quoted.example.com"
    service: "http://localhost:5000"
  - service: http_status:404
EOF
routes=$(tsm_tunnel_ingress_parse "$conf")
check "ingress 容错条数" 3 "$(printf '%s\n' "$routes" | grep -c .)"
check "ingress 注释与 path" $'app.example.com\thttp://localhost:3000' "$(printf '%s\n' "$routes" | sed -n 1p)"
check "ingress service 在前" $'svc-first.example.com\thttp://localhost:4000' "$(printf '%s\n' "$routes" | sed -n 2p)"
rc=0; tsm_tunnel_is_vaultwarden bw.example.com http://localhost:8080 || rc=$?
check "bw 域名识别 Vaultwarden" 0 "$rc"

# --- webdav plan：密码不进 argv、专用用户、ACL 模板 ---
output_text=$(tsm_webdav_plan 100.101.102.103)
case $output_text in
  *"--pass"*) echo "FAIL - webdav 密码不应进 argv"; fail=1 ;;
  *) echo "ok - webdav 密码不进 argv" ;;
esac
case $output_text in
  *"User=tsm-webdav"*"--htpasswd"*) echo "ok - webdav htpasswd 与专用用户" ;;
  *) echo "FAIL - webdav htpasswd 与专用用户"; fail=1 ;;
esac
case $output_text in
  *"tag:vps:22"*) echo "ok - 管理面 ACL 模板" ;;
  *) echo "FAIL - 管理面 ACL 模板"; fail=1 ;;
esac

# --- 配置值校验：非法值必须拒绝 ---
for bad in "TSM_GUARD_TIMEOUT=abc" "TSM_GUARD_TIMEOUT=0" "TSM_WEBDAV_PORT=99999" \
           "TSM_WEBDAV_DIR=/srv/my dir" "TSM_FW_BACKEND=bogus" "TSM_VW_PORTS=80x" "TSM_GUARD_TIMEOUT=08" "TSM_WEBDAV_PORT=08081" "TSM_VW_PORTS=08080" "TSM_GUARD_TIMEOUT=18446744073709551796" "TSM_WEBDAV_PORT=18446744073709551616" "TSM_VW_PORTS=99999999999999999999"; do
  printf '%s\n' "$bad" >"$TSM_CONF"
  TSM_FW_BACKEND=auto TSM_GUARD_TIMEOUT=180 TSM_WEBDAV_PORT=8081 \
  TSM_WEBDAV_DIR=/srv/tsm-webdav TSM_VW_PORTS=""
  rc=0; tsm_conf_load 2>/dev/null || rc=$?
  check "非法配置拒绝 [$bad]" 1 "$rc"
done
TSM_FW_BACKEND=auto TSM_GUARD_TIMEOUT=180 TSM_WEBDAV_PORT=8081 \
TSM_WEBDAV_DIR=/srv/tsm-webdav TSM_VW_PORTS=""
printf 'TSM_GUARD_TIMEOUT=300\n' >"$TSM_CONF"
tsm_conf_load 2>/dev/null
check "合法配置通过" 300 "$TSM_GUARD_TIMEOUT"

# --- M11 facts JSON 解析与锁前前置条件本体 ---
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "status --json") cat "$FAKE_TS_JSON" ;;
  "debug prefs") printf '{"RunSSH":%s}\n' "${FAKE_RUNSSH:-false}" ;;
  "ip -4") echo "100.101.102.104" ;;
  *) exit 1 ;;
esac
EOF
cat >"$TSM_STATE/bin/sshd" <<'EOF'
#!/usr/bin/env bash
echo "listenaddress ${FAKE_SSHD_ADDR:-100.101.102.104:22}"
EOF
cat >"$TSM_STATE/bin/ss" <<'EOF'
#!/usr/bin/env bash
printf 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
printf 'tcp LISTEN 0 128 %s 0.0.0.0:* users:(("sshd",pid=100,fd=3))\n' "${FAKE_SSHD_ADDR:-100.101.102.104:22}"
EOF
# 同时模拟接口来源，不能让宿主 tailscale0 地址影响双来源校验。
cat >"$TSM_STATE/bin/ip" <<'EOF'
#!/usr/bin/env bash
[[ $* == '-o addr show dev tailscale0' ]] || exit 1
printf '3: tailscale0 inet %s/32 scope global tailscale0\n' "${FAKE_IFACE_ADDR:-100.101.102.104}"
EOF
chmod +x "$TSM_STATE/bin/tailscale" "$TSM_STATE/bin/sshd" "$TSM_STATE/bin/ss" "$TSM_STATE/bin/ip"
export FAKE_TS_JSON=$TSM_STATE/ts.json
write_ts_json() { # backend online expiry
  cat >"$FAKE_TS_JSON" <<EOF
{"BackendState":"$1","MagicDNSSuffix":"tail1234.ts.net","Self":{"DNSName":"vps.tail1234.ts.net.","TailscaleIPs":["100.101.102.104","fd7a:115c:a1e0::104"],"Tags":["tag:vps"],"KeyExpiry":"$3","Online":$2}}
EOF
}
write_ts_json Running true "0001-01-01T00:00:00Z"
facts=$(PATH="$TSM_STATE/bin:$PATH" tsm_tailscale_facts)
check "M11 facts backend" "Running" "$(tsm_fact_get backend_state <<<"$facts")"
check "M11 facts tailnet_ip" "100.101.102.104" "$(tsm_fact_get tailnet_ip <<<"$facts")"
check "M11 facts dns" "vps.tail1234.ts.net" "$(tsm_fact_get dns_name <<<"$facts")"
check "M11 facts tags" "tag:vps" "$(tsm_fact_get tags <<<"$facts")"
check "M11 facts online" "1" "$(tsm_fact_get online <<<"$facts")"
check "M11 facts magic_dns" "1" "$(tsm_fact_get magic_dns <<<"$facts")"
printf 'not json\n' >"$FAKE_TS_JSON"
facts=$(PATH="$TSM_STATE/bin:$PATH" tsm_tailscale_facts)
check "M11 facts 坏 JSON unknown" "unknown" "$(tsm_fact_get backend_state <<<"$facts")"

tsm_tailscale0_exists() { return 0; }
write_ts_json Running true "0001-01-01T00:00:00Z"
rc=0; precond_out=$(PATH="$TSM_STATE/bin:$PATH" FAKE_RUNSSH=false tsm_tailscale_lock_preconditions 2>/dev/null) || rc=$?
check "M11 前置条件全满足通过" 0 "$rc"
case $precond_out in
  *100.101.102.104*) echo "ok - M11 前置条件输出 tailnet 地址" ;;
  *) echo "FAIL - M11 前置条件输出 tailnet 地址: $precond_out"; fail=1 ;;
esac
write_ts_json NeedsLogin true "0001-01-01T00:00:00Z"
rc=0; PATH="$TSM_STATE/bin:$PATH" tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "M11 前置条件未 Running 拒绝" 1 "$rc"
write_ts_json Running false "0001-01-01T00:00:00Z"
rc=0; PATH="$TSM_STATE/bin:$PATH" tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "M11 前置条件未 Online 拒绝" 1 "$rc"
write_ts_json Running true "2030-01-01T00:00:00Z"
rc=0; PATH="$TSM_STATE/bin:$PATH" tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "M11 前置条件密钥过期未关拒绝" 1 "$rc"
write_ts_json Running true "0001-01-01T00:00:00Z"
tsm_tailscale0_exists() { return 1; }
rc=0; PATH="$TSM_STATE/bin:$PATH" tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "M11 前置条件无 tailscale0 拒绝" 1 "$rc"
tsm_tailscale0_exists() { return 0; }
rc=0; PATH="$TSM_STATE/bin:$PATH" FAKE_RUNSSH=false FAKE_SSHD_ADDR=127.0.0.1:22 \
  tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "M11 前置条件 sshd 仅 loopback 拒绝" 1 "$rc"
rc=0; PATH="$TSM_STATE/bin:$PATH" FAKE_RUNSSH=true FAKE_SSHD_ADDR=127.0.0.1:22 \
  tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "M11 前置条件 Tailscale SSH 放行" 0 "$rc"
rc=0; PATH="$TSM_STATE/bin:$PATH" FAKE_IFACE_ADDR=100.101.102.105 \
  tsm_tailscale_lock_preconditions >/dev/null 2>&1 || rc=$?
check "M11 前置条件接口与自报地址不一致拒绝" 1 "$rc"
rm -f "$TSM_STATE/bin/ss" "$TSM_STATE/bin/ip"

# --- 第六轮 M13：flow 式 ingress 解析与部分漏检 ---
flow_conf=$TSM_STATE/cloudflared-flow.yml
cat >"$flow_conf" <<'EOF'
tunnel: 00000000-0000-0000-0000-000000000000
ingress: [{hostname: blog.example.com, service: http://localhost:2368}, {hostname: vault.example.com, service: http://localhost:8080}]
EOF
flow_routes=$(tsm_tunnel_ingress_parse "$flow_conf")
check "M13 flow ingress 条数" 2 "$(printf '%s\n' "$flow_routes" | grep -c .)"
check "M13 flow vault 路由" "vault.example.com	http://localhost:8080" "$(printf '%s\n' "$flow_routes" | sed -n 2p)"
rc=0; TSM_VW_PORTS="" tsm_tunnel_report "$flow_conf" >/dev/null 2>&1 || rc=$?
check "M13 flow Vaultwarden 暴露警告 rc" 2 "$rc"
# 跨行 flow 条目解析不全时报无法判定而非正常
cat >"$flow_conf" <<'EOF'
ingress:
  - {hostname: blog.example.com,
     service: http://localhost:2368}
EOF
rc=0; out_flow=$(tsm_tunnel_report "$flow_conf" 2>&1) || rc=$?
check "M13 跨行 flow 部分漏检 rc" 1 "$rc"
case $out_flow in *"无法判定"*) check "M13 跨行 flow 明说无法判定" 1 1 ;; *) check "M13 跨行 flow 明说无法判定" 1 0 ;; esac

# --- 第六轮 M12：facts 畸形 JSON/类型 fail-closed ---
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
if [[ $1 == status ]]; then printf '%s' "$FAKE_TS_JSON"; exit 0; fi
exit 1
EOF
chmod +x "$TSM_STATE/bin/tailscale"
export PATH="$TSM_STATE/bin:$PATH"
facts_bad=$(FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":"yes","KeyExpiry":123,"DNSName":"x\nonline\t1"}}' tsm_tailscale_facts)
check "M12 畸形类型 facts_error" "1" "$(tsm_fact_get facts_error <<<"$facts_bad" || true)"
check "M12 畸形类型 backend unknown" "unknown" "$(tsm_fact_get backend_state <<<"$facts_bad" || true)"
facts_inject=$(FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"evil\nonline\t0","TailscaleIPs":["100.101.102.103"],"Tags":[]}}' tsm_tailscale_facts)
check "M12 DNSName 换行不伪造 online" "1" "$(tsm_fact_get online <<<"$facts_inject" || true)"
check "M12 DNSName 剥换行" "evil" "$(tsm_fact_get dns_name <<<"$facts_inject" | cut -c1-4)"
facts_notdict=$(FAKE_TS_JSON='["Running"]' tsm_tailscale_facts)
check "M12 非对象 JSON facts_error" "1" "$(tsm_fact_get facts_error <<<"$facts_notdict" || true)"
rm -f "$TSM_STATE/bin/tailscale"

# --- 第六轮低危：WebDAV 同端口 UDP 不报正常 ---
tsm_audit_collect() { printf 'udp\t100.101.102.103\t%s\ttailnet\tsomeproc\n' "$TSM_WEBDAV_PORT"; }
rc=0; out_wd=$(tsm_webdav_status 2>&1) || rc=$?
case $out_wd in *"[正常] WebDAV"*) check "低危 WebDAV UDP 不报正常" 1 0 ;; *) check "低危 WebDAV UDP 不报正常" 1 1 ;; esac


# --- 第七轮 M10：tunnel 引号键/冒号前空格不漏检 ---
quoted_conf=$TSM_STATE/cloudflared-quoted.yml
cat >"$quoted_conf" <<'EOF'
ingress:
  - "hostname": vault.example.com
    "service": http://localhost:8080
  - 'hostname' : blog.example.com
    service : http://localhost:2368
  - { "hostname": bw.example.com, "service": http://localhost:8080 }
  - service: http_status:404
EOF
routes_q=$(tsm_tunnel_ingress_parse "$quoted_conf")
check "M10 引号键 ingress 条数" 3 "$(printf '%s\n' "$routes_q" | grep -c .)"
rc=0; out_q=$(TSM_VW_PORTS="" tsm_tunnel_report "$quoted_conf" 2>&1) || rc=$?
check "M10 引号键 Vaultwarden 警告 rc" 2 "$rc"
case $out_q in *"vault.example.com"*"警告"*|*"警告"*"vault.example.com"*) check "M10 引号键明说警告" 1 1 ;; *) check "M10 引号键明说警告" 1 0 ;; esac

# --- 第七轮 M11/M12：WebDAV plan 地址校验与 htpasswd 布局 ---
rc=0; tsm_webdav_plan 203.0.113.7 >/dev/null 2>&1 || rc=$?
check "M11 webdav plan 公网地址拒绝" 1 "$rc"
rc=0; tsm_webdav_plan '100.101.102.103" --pass evil' >/dev/null 2>&1 || rc=$?
check "M11 webdav plan 地址注入拒绝" 1 "$rc"
# facts 路径：facts_error 时拒绝（真断言 facts 地址路径分支）
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
if [[ $1 == status ]]; then printf '%s' "$FAKE_TS_JSON"; exit 0; fi
exit 1
EOF
chmod +x "$TSM_STATE/bin/tailscale"
export PATH="$TSM_STATE/bin:$PATH"
rc=0; FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":"yes"}}' tsm_webdav_plan >/dev/null 2>&1 || rc=$?
check "M11 webdav plan facts_error 拒绝" 1 "$rc"
rc=0; out_wd_pub=$(FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"vps.example.ts.net.","TailscaleIPs":["203.0.113.7"],"Tags":[]}}' tsm_webdav_plan 2>&1) || rc=$?
check "M11 webdav plan facts 公网地址拒绝" 1 "$rc"
out_wd_ok=$(FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"vps.example.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[]}}' tsm_webdav_plan)
case $out_wd_ok in *"100.101.102.103:$TSM_WEBDAV_PORT"*) check "M11 webdav plan facts tailnet 地址生成" 1 1 ;; *) check "M11 webdav plan facts tailnet 地址生成" 1 0 ;; esac
case $out_wd_ok in *"install -d -o root -g tsm-webdav -m 750 /etc/tsm-webdav"*) check "M12 htpasswd 目录 750 专用组" 1 1 ;; *) check "M12 htpasswd 目录 750 专用组" 1 0 ;; esac
case $out_wd_ok in *"chown root:tsm-webdav /etc/tsm-webdav/webdav.htpasswd"*"chmod 640"*) check "M12 htpasswd 640 专用组只读" 1 1 ;; *) check "M12 htpasswd 640 专用组只读" 1 0 ;; esac
rm -f "$TSM_STATE/bin/tailscale"

# --- 第七轮 M13：Tailscale 体检降级退出码 ---
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
if [[ $1 == status ]]; then printf '%s' "$FAKE_TS_JSON"; exit 0; fi
exit 1
EOF
chmod +x "$TSM_STATE/bin/tailscale"
export PATH="$TSM_STATE/bin:$PATH"
rc=0; FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":false,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"vps.example.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[]}}' tsm_tailscale_report >/dev/null 2>&1 || rc=$?
check "M13 Running 离线 rc 非零" 1 "$rc"
rc=0; FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":"2030-01-01T00:00:00Z","DNSName":"vps.example.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[]}}' tsm_tailscale_report >/dev/null 2>&1 || rc=$?
check "M13 密钥过期未关闭 rc 非零" 1 "$rc"
rc=0; FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"vps.example.ts.net.","TailscaleIPs":[],"Tags":[]}}' tsm_tailscale_report >/dev/null 2>&1 || rc=$?
check "M13 无 tailnet 地址 rc 非零" 1 "$rc"
rc=0; FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"vps.example.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[]}}' tsm_tailscale_report >/dev/null 2>&1 || rc=$?
check "M13 健康 rc 零" 0 "$rc"
# facts falsy 畸形不兜底
facts_falsy=$(FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":true,"KeyExpiry":false,"TailscaleIPs":false,"Tags":0}}' tsm_tailscale_facts)
check "低危 facts falsy 类型 facts_error" "1" "$(tsm_fact_get facts_error <<<"$facts_falsy" || true)"
rm -f "$TSM_STATE/bin/tailscale"

# --- 第七轮低危：flow 部分漏检分支真断言、WebDAV UDP rc、配置畸形警告 ---
flow_partial=$TSM_STATE/cloudflared-flow-partial.yml
cat >"$flow_partial" <<'EOF'
ingress:
  - {hostname: blog.example.com, service: http://localhost:2368}
  - hostname: vault.example.com
    service: http://localhost:8080
    originRequest:
      noTLSVerify: true
  - {hostname: hidden.example.com,
     service: http://localhost:9999}
EOF
rc=0; out_fp=$(TSM_VW_PORTS="" tsm_tunnel_report "$flow_partial" 2>&1) || rc=$?
# vault 路由已解析出警告 rc=2，同时跨行 flow 部分漏检明说无法判定
check "低危 flow 部分漏检+警告 rc" 2 "$rc"
case $out_fp in *"无法判定"*"hostname"*) check "低危 flow 部分漏检分支明说" 1 1 ;; *) check "低危 flow 部分漏检分支明说" 1 0 ;; esac
tsm_audit_collect() { printf 'udp\t100.101.102.103\t%s\ttailnet\tsomeproc\n' "$TSM_WEBDAV_PORT"; }
rc=0; tsm_webdav_status >/dev/null 2>&1 || rc=$?
check "低危 WebDAV UDP rc 非零" 1 "$rc"
export TSM_CONF=$TSM_STATE/tsm-malformed.conf
cat >"$TSM_CONF" <<'EOF'
tsm_fw_backend=nftables
TSM_GUARD_TIMEOUT=300
EOF
warn_out=$(tsm_conf_load 2>&1 >/dev/null)
case $warn_out in *"畸形配置行"*) check "低危 配置畸形行警告" 1 1 ;; *) check "低危 配置畸形行警告" 1 0 ;; esac
rc=0; ( TSM_WEBDAV_DIR=/etc tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
check "低危 TSM_WEBDAV_DIR=/etc 拒绝" 1 "$rc"
rc=0; ( TSM_WEBDAV_DIR=/srv tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
check "低危 TSM_WEBDAV_DIR=/srv 宽目录拒绝" 1 "$rc"

# --- 第八轮 8：tunnel 合法 YAML 静默漏检报无法判定 ---
# stub cloudflared 使正常形态 rc 真为 0，与无法判定 rc=1 可区分
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/cloudflared" <<'EOF'
#!/usr/bin/env bash
echo "cloudflared version 2026.1.0"
EOF
chmod +x "$TSM_STATE/bin/cloudflared"
export PATH="$TSM_STATE/bin:$PATH"
TSM_VW_PORTS=""
yaml_conf=$TSM_STATE/cloudflared-yaml.yml
check_yaml_unparsable() { # 名称
  local rc=0 out
  out=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
  check "8 $1 rc 非零" 1 "$rc"
  case $out in *"无法判定"*) check "8 $1 明说无法判定" 1 1 ;; *) check "8 $1 明说无法判定" 1 0 ;; esac
}
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  - "host\u006eame": vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "转义引号键"
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  - ? hostname
    : vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "显式键"
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  - hostname: >-
      vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "block scalar 值"
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  - Hostname: vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "大小写键"
# 正常形态不受影响：rc=0、无无法判定、注释提到 Hostname 不误报
cat >"$yaml_conf" <<'EOF'
# Hostname: 只是注释
ingress:
  - hostname: blog.example.com # 公开应用
    service: http://localhost:2368
  - service: http_status:404
EOF
rc=0; out_yaml=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "8 正常形态 rc 零" 0 "$rc"
case $out_yaml in *"无法判定"*) check "8 正常形态无无法判定" 1 0 ;; *) check "8 正常形态无无法判定" 1 1 ;; esac

# --- 第八轮 9：service 指向 Vaultwarden 容器名识别 ---
rc=0; tsm_tunnel_is_vaultwarden app.example.com http://vaultwarden:8080 || rc=$?
check "9 service vaultwarden 容器名" 0 "$rc"
rc=0; tsm_tunnel_is_vaultwarden app.example.com http://Bitwarden:8080 || rc=$?
check "9 service bitwarden 大小写不敏感" 0 "$rc"
rc=0; tsm_tunnel_is_vaultwarden app.example.com http://localhost:9999/vaultwarden || rc=$?
check "9 service 路径含 vaultwarden 不误报" 1 "$rc"
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: "*.example.com"
    service: http://vaultwarden:8080
EOF
rc=0; out_yaml=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "9 通配 hostname 指向 vaultwarden 警告 rc" 2 "$rc"
case $out_yaml in *"警告"*) check "9 通配 hostname 明说警告" 1 1 ;; *) check "9 通配 hostname 明说警告" 1 0 ;; esac

# --- 第八轮 10：htpasswd 独立目录与信任父目录不冲突 ---
out_wd_plan=$(tsm_webdav_plan 100.101.102.103)
case $out_wd_plan in *"install -d -o root -g root -m 700 /etc/tailscale-vps-manager"*) check "10 父目录保持 root:700" 1 1 ;; *) check "10 父目录保持 root:700" 1 0 ;; esac
case $out_wd_plan in *"-m 750 /etc/tailscale-vps-manager"*) check "10 父目录不改 750" 1 0 ;; *) check "10 父目录不改 750" 1 1 ;; esac
case $out_wd_plan in *"htpasswd -B -c /etc/tsm-webdav/webdav.htpasswd"*"--htpasswd /etc/tsm-webdav/webdav.htpasswd"*) check "10 htpasswd 独立目录且 unit 同步" 1 1 ;; *) check "10 htpasswd 独立目录且 unit 同步" 1 0 ;; esac
case $out_wd_plan in *"/etc/tailscale-vps-manager/webdav.htpasswd"*) check "10 htpasswd 不在信任目录" 1 0 ;; *) check "10 htpasswd 不在信任目录" 1 1 ;; esac

# --- 第八轮低危：v6 tailnet plan 地址方括号 ---
out_wd_v6=$(tsm_webdav_plan fd7a:115c:a1e0::103)
case $out_wd_v6 in *"[fd7a:115c:a1e0::103]:$TSM_WEBDAV_PORT"*) check "低危 v6 plan 地址加方括号" 1 1 ;; *) check "低危 v6 plan 地址加方括号" 1 0 ;; esac
case $out_wd_v6 in *"http://fd7a:"*) check "低危 v6 URL 不裸写" 1 0 ;; *) check "低危 v6 URL 不裸写" 1 1 ;; esac

# --- 第八轮低危：WebDAV 状态验进程 ---
mkdir -p "$TSM_STATE/webdav-data"
TSM_WEBDAV_DIR=$TSM_STATE/webdav-data
tsm_audit_collect() { printf 'tcp\t100.101.102.103\t%s\ttailnet\trclone\n' "$TSM_WEBDAV_PORT"; }
rc=0; out_wd_proc=$(tsm_webdav_status 2>&1) || rc=$?
check "低危 WebDAV rclone 监听 rc 零" 0 "$rc"
case $out_wd_proc in *"[正常] WebDAV"*) check "低危 WebDAV rclone 监听报正常" 1 1 ;; *) check "低危 WebDAV rclone 监听报正常" 1 0 ;; esac
tsm_audit_collect() { printf 'tcp\t100.101.102.103\t%s\ttailnet\tpython3\n' "$TSM_WEBDAV_PORT"; }
rc=0; out_wd_proc=$(tsm_webdav_status 2>&1) || rc=$?
check "低危 WebDAV 非 rclone 进程 rc 非零" 1 "$rc"
case $out_wd_proc in *"[正常] WebDAV"*) check "低危 WebDAV 非 rclone 进程不报正常" 1 0 ;; *) check "低危 WebDAV 非 rclone 进程不报正常" 1 1 ;; esac
tsm_audit_collect() { printf 'tcp\t100.101.102.103\t%s\ttailnet\t-\n' "$TSM_WEBDAV_PORT"; }
rc=0; out_wd_proc=$(tsm_webdav_status 2>&1) || rc=$?
check "低危 WebDAV 进程未知 rc 非零" 1 "$rc"
case $out_wd_proc in *"无法核实"*) check "低危 WebDAV 进程未知明说无法核实" 1 1 ;; *) check "低危 WebDAV 进程未知明说无法核实" 1 0 ;; esac
TSM_WEBDAV_DIR=/srv/tsm-webdav

# --- update 状态：无效公钥/切换点不假报已启用，真实公钥可用 ---
mkdir -p "$TSM_STATE/trust"
chmod 700 "$TSM_STATE/trust"
printf 'maintainer ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTestOnly0000000000 tsm-maintainer\n' \
  >"$TSM_STATE/trust/allowed_signers"
chmod 600 "$TSM_STATE/trust/allowed_signers"
saved_trust_file=$TSM_TRUST_FILE
TSM_TRUST_FILE=$TSM_STATE/trust/allowed_signers
TSM_UPDATE_CUTOVER=$(printf 'a%.0s' $(seq 40))
TSM_UPDATE_REQUIRE_SIGNED=1
rc=0; out_upd=$(tsm_update_status 2>&1) || rc=$?
check "低危 update 无效公钥 rc 非零" 1 "$rc"
case $out_upd in *"状态：未启用"*) check "低危 update 无效公钥明说未启用" 1 1 ;; *) check "低危 update 无效公钥明说未启用" 1 0 ;; esac
case $out_upd in *"状态：已启用"*) check "低危 update 不假报已启用" 1 0 ;; *) check "低危 update 不假报已启用" 1 1 ;; esac
: >"$TSM_TRUST_FILE"
chmod 600 "$TSM_TRUST_FILE"
rc=0; out_upd=$(tsm_update_status 2>&1) || rc=$?
check "低危 update 信任文件无公钥 rc 非零" 1 "$rc"
case $out_upd in *"状态：未启用"*"无签名公钥"*) check "低危 update 无公钥明说未启用" 1 1 ;; *) check "低危 update 无公钥明说未启用" 1 0 ;; esac
cat docs/maintainer-allowed-signers >"$TSM_TRUST_FILE"
chmod 600 "$TSM_TRUST_FILE"
TSM_UPDATE_CUTOVER=abc
rc=0; out_upd=$(tsm_update_status 2>&1) || rc=$?
check "低危 update cutover 格式无效 rc 非零" 1 "$rc"
case $out_upd in *"状态：未启用"*) check "低危 update cutover 无效明说未启用" 1 1 ;; *) check "低危 update cutover 无效明说未启用" 1 0 ;; esac
TSM_UPDATE_CUTOVER=$(printf 'a%.0s' $(seq 40))
rc=0; out_upd=$(tsm_update_status 2>&1) || rc=$?
check "update 真实公钥和切换点状态可用" 0 "$rc"
case $out_upd in *"状态：已启用"*) check "update 状态提示 yes/0" 1 1 ;; *) check "update 状态提示 yes/0" 1 0 ;; esac
TSM_UPDATE_REQUIRE_SIGNED=0
rc=0; out_upd=$(tsm_update_status 2>&1) || rc=$?
check "低危 update 签名校验关闭 rc 非零" 1 "$rc"
case $out_upd in *"状态：未启用"*) check "低危 update 签名校验关闭明说未启用" 1 1 ;; *) check "低危 update 签名校验关闭明说未启用" 1 0 ;; esac
TSM_UPDATE_CUTOVER=""
TSM_UPDATE_REQUIRE_SIGNED=1
TSM_TRUST_FILE=$saved_trust_file

# --- 第九轮 8：catch-all/path-only 不静默丢弃 ---
TSM_VW_PORTS=""
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  - service: http://vaultwarden:8080
EOF
rc=0; out9=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "9-8 catch-all 指向 Vaultwarden 警告 rc" 2 "$rc"
case $out9 in *"无 hostname 的 ingress 条目：1 条"*"[警告] catch-all"*) check "9-8 catch-all 计数展示并警告" 1 1 ;; *) check "9-8 catch-all 计数展示并警告" 1 0 ;; esac
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  - service: http_status:404
EOF
rc=0; out9=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "9-8 catch-all http_status 标准形态 rc 零" 0 "$rc"
case $out9 in *"[正常] catch-all -> http_status:404"*) check "9-8 catch-all http_status 展示" 1 1 ;; *) check "9-8 catch-all http_status 展示" 1 0 ;; esac
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  - service: http://localhost:3000
EOF
rc=0; out9=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "9-8 catch-all 指向真实服务 rc 非零" 1 "$rc"
case $out9 in *"白名单"*"[未核实] catch-all -> http://localhost:3000"*) check "9-8 catch-all 真实服务白名单未核实" 1 1 ;; *) check "9-8 catch-all 真实服务白名单未核实" 1 0 ;; esac
cat >"$yaml_conf" <<'EOF'
ingress:
  - path: /vault
    service: http://localhost:9999
EOF
rc=0; out9=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "9-8 path-only 指向 Vaultwarden 路径警告 rc" 2 "$rc"
case $out9 in *"[警告] path-only（path=/vault）"*) check "9-8 path-only 明说警告" 1 1 ;; *) check "9-8 path-only 明说警告" 1 0 ;; esac
cat >"$yaml_conf" <<'EOF'
ingress: [{path: /api, service: http://localhost:3000}, {service: http://vaultwarden:8080}]
EOF
rc=0; out9=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "9-8 flow catch-all/path-only 警告 rc" 2 "$rc"
case $out9 in *"无 hostname 的 ingress 条目：2 条"*) check "9-8 flow 无 hostname 计数" 1 1 ;; *) check "9-8 flow 无 hostname 计数" 1 0 ;; esac

# --- 第九轮 9：合法 YAML 形态报无法判定、不捏造正常行 ---
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: &a
      vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "9-9 hostname 锚点换行值"
rc=0; out9=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
case $out9 in *"[正常] &a"*) check "9-9 锚点值不捏造正常行" 1 0 ;; *) check "9-9 锚点值不捏造正常行" 1 1 ;; esac
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: app.example.com
    service: &s
      http://vaultwarden:8080
EOF
check_yaml_unparsable "9-9 service 锚点换行值"
rc=0; out9=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
case $out9 in *"[正常] app.example.com -> &s"*) check "9-9 service 锚点不捏造正常行" 1 0 ;; *) check "9-9 service 锚点不捏造正常行" 1 1 ;; esac
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: !!str
      vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "9-9 !!str 标签换行值"
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: !!str vault.example.com
    service: http://localhost:9999
EOF
rc=0; out9=$(tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
if ((rc != 0)); then check "9-9 !!str 同行标签 rc 非零" 1 1; else check "9-9 !!str 同行标签 rc 非零" 1 0; fi
case $out9 in *"无法判定"*) check "9-9 !!str 同行标签明说无法判定" 1 1 ;; *) check "9-9 !!str 同行标签明说无法判定" 1 0 ;; esac
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://localhost:2368
  -
    "host\u006eame": vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "9-9 缩进续行转义键"
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname:
      vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "9-9 hostname 空值缩进续行"
cat >"$yaml_conf" <<'EOF'
ingress:
  - !!str hostname: vault.example.com
    service: http://localhost:9999
EOF
check_yaml_unparsable "9-9 标签在键之前"

# --- 第九轮低危：localhost 型 Vaultwarden 能查的查 ---
cat >"$yaml_conf" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://localhost:8080
  - service: http_status:404
EOF
rc=0; out9=$(TSM_VW_PORTS="" tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "9-低 localhost:8080 未配 VW_PORTS rc 非零" 1 "$rc"
case $out9 in *"[注意]"*"TSM_VW_PORTS"*) check "9-低 localhost:8080 明说无法排除" 1 1 ;; *) check "9-低 localhost:8080 明说无法排除" 1 0 ;; esac
rc=0; out9=$(TSM_VW_PORTS="9999" tsm_tunnel_report "$yaml_conf" 2>&1) || rc=$?
check "9-低 已配 VW_PORTS 以清单为准 rc 零" 0 "$rc"
rc=0; tsm_tunnel_is_vaultwarden app.example.com http://vw:9999 || rc=$?
check "9-低 service vw 容器名识别" 0 "$rc"
rc=0; tsm_tunnel_is_vaultwarden app.example.com http://bw.internal:9999 || rc=$?
check "9-低 service bw 容器名识别" 0 "$rc"
TSM_VW_PORTS=""

# --- 第九轮 11：WEBDAV_DIR 敏感子目录集拒绝、专用目录放行 ---
TSM_FW_BACKEND=auto TSM_GUARD_TIMEOUT=180 TSM_WEBDAV_PORT=8081 TSM_UPDATE_REQUIRE_SIGNED=1
for bad_dir in /home/user /home/user/.ssh /home/user/webdav /var/lib/docker \
               /var/lib/docker/volumes/data /srv/.ssh /srv/app/.gnupg \
               /var/www/html /run/webdav /var/lib/kubelet/pods; do
  rc=0; ( TSM_WEBDAV_DIR=$bad_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "9-11 WEBDAV_DIR 敏感目录拒绝 [$bad_dir]" 1 "$rc"
done
for good_dir in /srv/tsm-webdav /var/lib/tsm-webdav /data/webdav /opt/tsm-webdav /mnt/data/webdav; do
  rc=0; ( TSM_WEBDAV_DIR=$good_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "9-11 WEBDAV_DIR 专用目录放行 [$good_dir]" 0 "$rc"
done
ln -s /home/user/.ssh "$TSM_STATE/wd-link"
rc=0; ( TSM_WEBDAV_DIR=$TSM_STATE/wd-link/sub tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
check "9-11 WEBDAV_DIR 符号链接指向 .ssh 拒绝" 1 "$rc"
TSM_WEBDAV_DIR=/home/user/.ssh
rc=0; out9=$(tsm_webdav_plan 100.101.102.103 2>&1) || rc=$?
check "9-11 webdav plan 敏感目录拒绝 rc" 1 "$rc"
case $out9 in *"拒绝生成计划"*) check "9-11 webdav plan 敏感目录明说拒绝" 1 1 ;; *) check "9-11 webdav plan 敏感目录明说拒绝" 1 0 ;; esac
TSM_WEBDAV_DIR=/srv/tsm-webdav

# --- 第九轮 10：生产模式专用用户属主合法（非测试模式路径）---
# stat/getent 打桩模拟部署后属主（tsm-webdav=999、cloudflared=998），
# TSM_TEST_MODE=0 且状态目录不在临时目录下，validate 走生产分支。
prod_base=$TSM_STATE
mkdir -p "$prod_base/prod-webdav" "$prod_base/prod-cloudflared"
: >"$prod_base/prod-cloudflared/config.yml"
prod_validate() { # webdav属主 webdav权限 cloudflared属主 cloudflared用户存在
  (
    unset TSM_FW_EXEC TSM_GUARD_TIMER_CMD
    TSM_TEST_MODE=0 TSM_STATE=/var/lib/tsm-prod-test-state
    TSM_CONF='' TSM_LOG='' TSM_LOCK='' TSM_GUARD_STATE='' TSM_FW_SNAPSHOT='' TSM_TRUST_FILE=''
    TSM_WEBDAV_DIR=$prod_base/prod-webdav
    TSM_CLOUDFLARED_CONF=$prod_base/prod-cloudflared/config.yml
    FAKE_WD_OWNER=$1 FAKE_WD_MODE=$2 FAKE_CF_OWNER=$3 FAKE_CF_USER=$4
    getent() {
      case $2 in
        tsm-webdav) echo "tsm-webdav:x:999:999::/nonexistent:/usr/sbin/nologin" ;;
        cloudflared)
          [[ $FAKE_CF_USER == 1 ]] &&
            echo "cloudflared:x:998:998::/nonexistent:/usr/sbin/nologin" || return 2 ;;
      esac
    }
    stat() {
      local a
      for a in "$@"; do
        case $a in
          -c|'%u %a'|--) ;;
          */prod-webdav) echo "$FAKE_WD_OWNER $FAKE_WD_MODE" ;;
          */prod-cloudflared|*/prod-cloudflared/config.yml) echo "$FAKE_CF_OWNER 750" ;;
          *) echo "0 755" ;;
        esac
      done
    }
    if tsm_test_mode; then echo "仍是测试模式" >&2; exit 9; fi
    tsm_validate_environment
  )
}
rc=0; prod_validate 999 700 998 1 >/dev/null 2>&1 || rc=$?
check "9-10 生产模式专用用户属主放行" 0 "$rc"
rc=0; prod_validate 0 700 0 1 >/dev/null 2>&1 || rc=$?
check "9-10 生产模式 root 属主放行" 0 "$rc"
rc=0; prod_validate 1000 700 998 1 >/dev/null 2>&1 || rc=$?
check "9-10 生产模式 webdav 普通用户属主拒绝" 1 "$rc"
rc=0; prod_validate 999 777 998 1 >/dev/null 2>&1 || rc=$?
check "9-10 生产模式 webdav 宽权限拒绝" 1 "$rc"
rc=0; prod_validate 999 700 1000 1 >/dev/null 2>&1 || rc=$?
check "9-10 生产模式 cloudflared 普通用户属主拒绝" 1 "$rc"
rc=0; prod_validate 999 700 998 0 >/dev/null 2>&1 || rc=$?
check "9-10 生产模式 cloudflared 用户不存在非 root 拒绝" 1 "$rc"

# --- 第九轮低危：纯 Tailscale SSH 部署 vhm 不误诊 ---
rc=0; out9=$(
  (
    tsm_have() { [[ $1 != sshd ]]; }
    tsm_tailscale_ssh_enabled() { return 0; }
    tsm_sshd_bind_check
  ) 2>&1
) || rc=$?
check "9-低 无 sshd+Tailscale SSH rc 零" 0 "$rc"
case $out9 in *"[正常]"*"Tailscale SSH"*) check "9-低 无 sshd+Tailscale SSH 报正常" 1 1 ;; *) check "9-低 无 sshd+Tailscale SSH 报正常" 1 0 ;; esac
rc=0; out9=$(
  (
    tsm_have() { [[ $1 != sshd ]]; }
    tsm_tailscale_ssh_enabled() { return 1; }
    tsm_sshd_bind_check
  ) 2>&1
) || rc=$?
check "9-低 无 sshd 无 Tailscale SSH rc 为注意" 1 "$rc"
case $out9 in *"默认全地址监听"*) check "9-低 无 sshd 不误诊默认全监听" 1 0 ;; *) check "9-低 无 sshd 不误诊默认全监听" 1 1 ;; esac
# sshd 仅 loopback + Tailscale SSH：管理通道实存不误诊（fake sshd 在 bin）
rc=0; out9=$(
  (
    tsm_tailscale_ssh_enabled() { return 0; }
    FAKE_SSHD_ADDR=127.0.0.1:22 tsm_sshd_bind_check
  ) 2>&1
) || rc=$?
check "9-低 sshd 仅 loopback+Tailscale SSH rc 零" 0 "$rc"

# --- 第九轮低危：webdav plan 查节点在线 ---
mkdir -p "$TSM_STATE/bin"
cat >"$TSM_STATE/bin/tailscale" <<'EOF'
#!/usr/bin/env bash
if [[ $1 == status ]]; then printf '%s' "$FAKE_TS_JSON"; exit 0; fi
exit 1
EOF
chmod +x "$TSM_STATE/bin/tailscale"
export PATH="$TSM_STATE/bin:$PATH"
rc=0; out9=$(FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":false,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"vps.example.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[]}}' tsm_webdav_plan 2>&1) || rc=$?
check "9-低 webdav plan 节点离线拒绝 rc" 1 "$rc"
case $out9 in *"未在线"*) check "9-低 webdav plan 节点离线明说" 1 1 ;; *) check "9-低 webdav plan 节点离线明说" 1 0 ;; esac
rc=0; out9=$(FAKE_TS_JSON='{"BackendState":"NeedsLogin","Self":{"Online":false,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"","TailscaleIPs":["100.101.102.103"],"Tags":[]}}' tsm_webdav_plan 2>&1) || rc=$?
check "9-低 webdav plan 未 Running 拒绝 rc" 1 "$rc"
rc=0; out9=$(FAKE_TS_JSON='{"BackendState":"Running","Self":{"Online":false,"KeyExpiry":"0001-01-01T00:00:00Z","DNSName":"vps.example.ts.net.","TailscaleIPs":["100.101.102.103"],"Tags":[]}}' tsm_webdav_plan 100.101.102.103 2>&1) || rc=$?
check "9-低 webdav plan 显式地址离线仍生成 rc" 0 "$rc"
case $out9 in *"[注意] Tailscale 节点当前未在线"*) check "9-低 webdav plan 显式地址离线警告" 1 1 ;; *) check "9-低 webdav plan 显式地址离线警告" 1 0 ;; esac
rm -f "$TSM_STATE/bin/tailscale"

# --- 第十轮 4/5/低危：tunnel null、WEBDAV_DIR 敏感子树、进程精确名 ---
cat >"$TSM_STATE/tunnel-null.yml" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://localhost:3000
  - hostname: null
    service: http://vaultwarden:8080
EOF
rc=0; out10=$(tsm_tunnel_report "$TSM_STATE/tunnel-null.yml" 2>&1) || rc=$?
check "第十轮4 hostname null catch-all Vaultwarden 警告 rc" 2 "$rc"
case $out10 in *"catch-all"*"vaultwarden"*) check "第十轮4 hostname null 按 catch-all 列出" 1 1 ;; *) check "第十轮4 hostname null 按 catch-all 列出" 1 0 ;; esac
case $out10 in *"[正常] null"*) check "第十轮4 hostname null 不捏造正常行" 1 0 ;; *) check "第十轮4 hostname null 不捏造正常行" 1 1 ;; esac
cat >"$TSM_STATE/tunnel-tilde.yml" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://localhost:3000
  - hostname: ~
    service: http_status:404
EOF
rc=0; out10=$(tsm_tunnel_report "$TSM_STATE/tunnel-tilde.yml" 2>&1) || rc=$?
case $out10 in *"白名单"*"[未核实] catch-all -> http_status:404"*) check "第十轮4 hostname ~ 白名单未核实" 1 1 ;; *) check "第十轮4 hostname ~ 白名单未核实" 1 0 ;; esac
cat >"$TSM_STATE/tunnel-quoted-null.yml" <<'EOF'
ingress:
  - hostname: "null"
    service: http://localhost:3000
  - service: http_status:404
EOF
rc=0; out10=$(tsm_tunnel_report "$TSM_STATE/tunnel-quoted-null.yml" 2>&1) || rc=$?
case $out10 in *"[正常] null -> http://localhost:3000"*) check "第十轮4 引号 null 字面主机名正常" 1 1 ;; *) check "第十轮4 引号 null 字面主机名正常" 1 0 ;; esac
cat >"$TSM_STATE/tunnel-flow-null.yml" <<'EOF'
ingress: [{hostname: Null, service: http://vaultwarden:8080}]
EOF
rc=0; out10=$(tsm_tunnel_report "$TSM_STATE/tunnel-flow-null.yml" 2>&1) || rc=$?
check "第十轮4 flow hostname Null 警告 rc" 2 "$rc"
cat >"$TSM_STATE/tunnel-null-nosvc.yml" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://localhost:3000
  - hostname: NULL
EOF
rc=0; out10=$(tsm_tunnel_report "$TSM_STATE/tunnel-null-nosvc.yml" 2>&1) || rc=$?
check "第十轮4 hostname null 无 service 非零" 1 "$rc"
case $out10 in *"无法判定"*"null"*) check "第十轮4 hostname null 无 service 明说无法判定" 1 1 ;; *) check "第十轮4 hostname null 无 service 明说无法判定" 1 0 ;; esac
# WEBDAV_DIR 敏感子树拒绝、专用/my..dir 放行
for bad_dir in /var/lib/tailscale /var/lib/tailscale/state \
               /var/lib/tailscale-vps-manager /var/lib/cloudflared \
               /var/lib/postgresql/data /var/lib/mysql /var/lib/redis \
               /srv/vaultwarden /opt/1panel /var/backups/webdav \
               "$TSM_STATE" "$TSM_STATE/webdav" "$TSM_ROOT" "$TSM_ROOT/webdav"; do
  rc=0; ( TSM_WEBDAV_DIR=$bad_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第十轮5 WEBDAV_DIR 敏感子树拒绝 [$bad_dir]" 1 "$rc"
done
for good_dir in /srv/tsm-webdav /srv/my..dir /data/webdav; do
  rc=0; ( TSM_WEBDAV_DIR=$good_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第十轮5/低危 WEBDAV_DIR 专用目录放行 [$good_dir]" 0 "$rc"
done
# WebDAV 状态进程名精确匹配
mkdir -p "$TSM_STATE/webdav-data2"
TSM_WEBDAV_DIR=$TSM_STATE/webdav-data2
tsm_audit_collect() { printf 'tcp\t100.101.102.103\t%s\ttailnet\trclone-evil\n' "$TSM_WEBDAV_PORT"; }
rc=0; out10=$(tsm_webdav_status 2>&1) || rc=$?
check "第十轮低危 WebDAV rclone-evil 不报正常 rc" 1 "$rc"
case $out10 in *"[正常] WebDAV"*) check "第十轮低危 WebDAV 子串进程名不报正常" 1 0 ;; *) check "第十轮低危 WebDAV 子串进程名不报正常" 1 1 ;; esac
TSM_WEBDAV_DIR=/srv/tsm-webdav

# --- 第十一轮中危3：WEBDAV_DIR 通用备份/后缀变体/祖先方向 ---
for bad_dir in /srv/backups /data/backups /srv/backup /srv/my-backup \
               /srv/vaultwarden-data /data/pgdata /srv/tailscale-state \
               /var/lib/etcd /srv/apps/vaultwarden /var/lib \
               "$(dirname "$TSM_STATE")" "$(dirname "$TSM_ROOT")"; do
  rc=0; ( TSM_WEBDAV_DIR=$bad_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第十一轮3 WEBDAV_DIR 备份/变体/祖先拒绝 [$bad_dir]" 1 "$rc"
done
# 已存在目录含敏感子目录（祖先含 vaultwarden 子树）拒绝
wd_base=$(webdav_fixture_dir)
mkdir -p "$wd_base/apps/vaultwarden" "$wd_base/apps/webdav"
rc=0; ( tsm_webdav_dir_scan_ok "$wd_base/apps" ) >/dev/null 2>&1 || rc=$?
check "第十一轮3 WEBDAV_DIR 含敏感子目录拒绝" 1 "$rc"
rc=0; ( tsm_webdav_dir_scan_ok "$wd_base/apps/webdav" ) >/dev/null 2>&1 || rc=$?
check "第十一轮3 WEBDAV_DIR 专用子目录仍放行" 0 "$rc"
# tunnel path-only 无 service 不静默丢弃
cat >"$TSM_STATE/tunnel-path-only.yml" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://localhost:3000
  - path: /vault
  - service: http_status:404
EOF
rc=0; out11=$(tsm_tunnel_report "$TSM_STATE/tunnel-path-only.yml" 2>&1) || rc=$?
check "第十一轮低危 tunnel path-only 无 service 非零" 1 "$rc"
case $out11 in *"path-only"*"/vault"*) check "第十一轮低危 tunnel path-only 明说列出" 1 1 ;; *) check "第十一轮低危 tunnel path-only 明说列出" 1 0 ;; esac

# --- 第十二轮中危9：WEBDAV_DIR denylist 大小写/后缀/缩写/token ---
for bad_dir in /srv/Backups /srv/1Panel /srv/BACKUP /data/VaultWarden \
               /srv/vaultwarden.db /srv/backup2024 /srv/backup-2024 \
               /srv/2024backup /srv/vw-data /srv/secrets /srv/my-secrets \
               /srv/bw-data /home/user/.SSH /srv/Docker; do
  rc=0; ( TSM_WEBDAV_DIR=$bad_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第十二轮9 WEBDAV_DIR 大小写/后缀/缩写拒绝 [$bad_dir]" 1 "$rc"
done
for good_dir in /srv/tsm-webdav /srv/my..dir /data/webdav /srv/webdav2024; do
  rc=0; ( TSM_WEBDAV_DIR=$good_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第十二轮9 WEBDAV_DIR 专用目录不误拒 [$good_dir]" 0 "$rc"
done
# 深层子项（深度 3 与 6）敏感拒绝、深度 6 无害放行、深度 7 超限拒绝
wd12=$(webdav_fixture_dir)
mkdir -p "$wd12/a/b/vaultwarden"
rc=0; ( tsm_webdav_dir_scan_ok "$wd12" ) >/dev/null 2>&1 || rc=$?
check "第十二轮9 WEBDAV_DIR 深度3敏感子项拒绝" 1 "$rc"
wd12=$(webdav_fixture_dir)
mkdir -p "$wd12/a/b/c/d/e"
: >"$wd12/a/b/c/d/e/vaultwarden.db"
rc=0; ( tsm_webdav_dir_scan_ok "$wd12" ) >/dev/null 2>&1 || rc=$?
check "第十二轮9 WEBDAV_DIR 深度6敏感文件拒绝" 1 "$rc"
wd12=$(webdav_fixture_dir)
mkdir -p "$wd12/a/b/c/d/e/f"
rc=0; ( tsm_webdav_dir_scan_ok "$wd12" ) >/dev/null 2>&1 || rc=$?
check "第十二轮9 WEBDAV_DIR 深度6无害子项放行" 0 "$rc"
wd12=$(webdav_fixture_dir)
mkdir -p "$wd12/a/b/c/d/e/f/g"
rc=0; out12=$( ( tsm_webdav_dir_scan_ok "$wd12" ) 2>&1 ) || rc=$?
check "第十二轮9 WEBDAV_DIR 深度7超限拒绝" 1 "$rc"
case $out12 in *"扫描上限"*) check "第十二轮9 WEBDAV_DIR 深度超限明说" 1 1 ;; *) check "第十二轮9 WEBDAV_DIR 深度超限明说" 1 0 ;; esac
wd12=$(webdav_fixture_dir)
scan_after_9999() (
  _TSM_WEBDAV_SCAN_COUNT=9999
  _TSM_WEBDAV_SCAN_VISITED=''
  _TSM_WEBDAV_SCAN_TIMEOUT_EFF=30
  _TSM_WEBDAV_SCAN_MAX_BYTES_EFF=1048576
  _TSM_WEBDAV_SCAN_DEADLINE=$((SECONDS + 30))
  _tsm_webdav_scan_tree "$wd12" 0
)
: >"$wd12/first"
rc=0; scan_after_9999 || rc=$?
check "WEBDAV_DIR 累计 10000 条放行" 0 "$rc"
: >"$wd12/second"
rc=0; out12=$(scan_after_9999 2>&1) || rc=$?
check "WEBDAV_DIR 累计 10001 条拒绝" 3 "$rc"
case $out12 in *"超过扫描上限 10000 条"*) check "WEBDAV_DIR 条目超限明说" 1 1 ;; *) check "WEBDAV_DIR 条目超限明说" 1 0 ;; esac
# 子项符号链接：目标敏感（绝对/相对）拒绝，无害目标放行，链接环拒绝
wd12=$(webdav_fixture_dir)
mkdir -p "$wd12/sub"
ln -s /home/user/.ssh "$wd12/sub/link"
rc=0; ( tsm_webdav_dir_scan_ok "$wd12" ) >/dev/null 2>&1 || rc=$?
check "第十二轮9 WEBDAV_DIR 子项符号链接指向 .ssh 拒绝" 1 "$rc"
wd12=$(webdav_fixture_dir)
mkdir -p "$wd12/sub"
ln -s ../../vaultwarden "$wd12/sub/link"
rc=0; ( tsm_webdav_dir_scan_ok "$wd12" ) >/dev/null 2>&1 || rc=$?
check "第十二轮9 WEBDAV_DIR 子项相对符号链接指向敏感拒绝" 1 "$rc"
wd12=$(webdav_fixture_dir)
mkdir -p "$wd12/sub"
ln -s sub "$wd12/link"
rc=0; ( tsm_webdav_dir_scan_ok "$wd12" ) >/dev/null 2>&1 || rc=$?
check "第十二轮9 WEBDAV_DIR 子项无害符号链接放行" 0 "$rc"
ln -s loop2 "$wd12/loop1"
ln -s loop1 "$wd12/loop2"
rc=0; ( tsm_webdav_dir_scan_ok "$wd12" ) >/dev/null 2>&1 || rc=$?
check "第十二轮9 WEBDAV_DIR 子项符号链接环拒绝" 1 "$rc"
# 不可读子目录 / find 出错 fail-closed（root 下 chmod 000 仍可读，
# 用 find 打桩真断言错误路径，非 root 再加 chmod 实测）
wd12=$(webdav_fixture_dir)
mkdir -p "$wd12/sub"
rc=0; out12=$(
  (
    find() { return 1; }
    tsm_webdav_dir_scan_ok "$wd12"
  ) 2>&1
) || rc=$?
check "第十二轮9 WEBDAV_DIR find 出错拒绝" 1 "$rc"
case $out12 in *"子项扫描失败"*) check "第十二轮9 WEBDAV_DIR find 出错明说" 1 1 ;; *) check "第十二轮9 WEBDAV_DIR find 出错明说" 1 0 ;; esac
if ((EUID != 0)); then
  chmod 000 "$wd12/sub"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd12" ) >/dev/null 2>&1 || rc=$?
  check "第十二轮9 WEBDAV_DIR 不可读子目录拒绝" 1 "$rc"
  chmod 755 "$wd12/sub"
else
  echo "skip - root 下 chmod 000 仍可遍历，跳过不可读子目录断言"
fi

# --- 第十二轮中危10：面板已发现+proxy、多进程名、大小写 ---
panel12=$TSM_STATE/panel12.tsv
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t8888\twildcard\tdocker-proxy\n' >"$panel12"
rc=0; out12=$(tsm_panel_bind_check "$panel12" 2>&1) || rc=$?
check "第十二轮10 面板合规+docker-proxy公网无法判定 rc" 1 "$rc"
case $out12 in *"无法判定"*"docker-proxy"*) check "第十二轮10 面板合规+proxy 明说无法判定" 1 1 ;; *) check "第十二轮10 面板合规+proxy 明说无法判定" 1 0 ;; esac
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1Panel\ntcp\t100.101.102.103\t8888\ttailnet\tdocker-proxy\n' >"$panel12"
rc=0; tsm_panel_bind_check "$panel12" >/dev/null 2>&1 || rc=$?
check "第十二轮10 面板合规+proxy非公网 rc 零" 0 "$rc"
printf 'tcp\t0.0.0.0\t9999\twildcard\t1PANEL\n' >"$panel12"
rc=0; tsm_panel_bind_check "$panel12" >/dev/null 2>&1 || rc=$?
check "第十二轮10 面板名 1PANEL 大小写不敏感 rc" 2 "$rc"
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1pAnEl\n' >"$panel12"
rc=0; tsm_panel_bind_check "$panel12" >/dev/null 2>&1 || rc=$?
check "第十二轮10 面板名混合大小写合规 rc 零" 0 "$rc"
# 多进程名任一命中（逗号分隔与 ss users 原始形态）
printf 'tcp\t0.0.0.0\t9999\twildcard\tevil,1panel\n' >"$panel12"
rc=0; tsm_panel_bind_check "$panel12" >/dev/null 2>&1 || rc=$?
check "第十二轮10 多进程名逗号分隔命中面板 rc" 2 "$rc"
printf 'tcp\t0.0.0.0\t9999\twildcard\tusers:(("evil",pid=1,fd=3),("1PANEL",pid=2,fd=4))\n' >"$panel12"
rc=0; tsm_panel_bind_check "$panel12" >/dev/null 2>&1 || rc=$?
check "第十二轮10 ss users 多进程名命中面板 rc" 2 "$rc"
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t8888\twildcard\tevil,Docker-Proxy\n' >"$panel12"
rc=0; tsm_panel_bind_check "$panel12" >/dev/null 2>&1 || rc=$?
check "第十二轮10 多进程名命中 docker-proxy 大小写 rc" 1 "$rc"

# --- 第十三轮 7：denylist 子项敏感文件名补全（与顶层同一名单）---
for child_name in authorized_keys AUTHORIZED_KEYS authorized_keys2 \
                  id_rsa id_ed25519 id_ecdsa id_dsa id_ecdsa_sk \
                  ID_RSA .env .ENV .env.production prod.env \
                  private.key server.key cert.pem TLS.PEM \
                  token.txt TOKEN access_token.txt auth-token \
                  vault.db dump.sql backup.sql DUMP.SQL \
                  wallet.dat WALLET certs CERTS private \
                  credentials .netrc htpasswd db.sqlite3; do
  wd13=$(webdav_fixture_dir)
  mkdir -p "$wd13/sub"
  : >"$wd13/sub/$child_name" 2>/dev/null || mkdir -p "$wd13/sub/$child_name"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd13" ) >/dev/null 2>&1 || rc=$?
  check "第十三轮7 WEBDAV_DIR 敏感子项拒绝 [$child_name]" 1 "$rc"
done
# 子项是敏感名目录（内含无害文件）同样拒绝
wd13=$(webdav_fixture_dir)
mkdir -p "$wd13/certs"
: >"$wd13/certs/notes.txt"
rc=0; ( tsm_webdav_dir_scan_ok "$wd13" ) >/dev/null 2>&1 || rc=$?
check "第十三轮7 WEBDAV_DIR certs 子目录拒绝" 1 "$rc"
# 无害子项不误拒
wd13=$(webdav_fixture_dir)
mkdir -p "$wd13/docs"
touch -- "$wd13/docs/notes.txt" "$wd13/photo.jpg" "$wd13/monkey.txt" \
  "$wd13/keyboard.txt" "$wd13/envelope.txt" "$wd13/certification.txt"
rc=0; ( tsm_webdav_dir_scan_ok "$wd13" ) >/dev/null 2>&1 || rc=$?
check "第十三轮7 WEBDAV_DIR 无害子项放行" 0 "$rc"
# 顶层/中间段与子项同一名单、大小写不敏感
for bad_dir in /srv/certs /srv/CERTS /srv/.env /srv/app/.env/webdav \
               /srv/token-data /srv/app/wallet /srv/private.key \
               /srv/ID_RSA /srv/app/dump.sql; do
  rc=0; ( TSM_WEBDAV_DIR=$bad_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第十三轮7 WEBDAV_DIR 敏感段拒绝 [$bad_dir]" 1 "$rc"
done

# --- 第十三轮 8：子项符号链接扫目标子树 ---
# 链接指向无害名目录、内含敏感文件/子目录：拒绝
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd" "$wd13_base/appdata/sub"
: >"$wd13_base/appdata/sub/id_rsa"
ln -s "$wd13_base/appdata" "$wd13_base/wd/link"
rc=0; ( tsm_webdav_dir_scan_ok "$wd13_base/wd" ) >/dev/null 2>&1 || rc=$?
check "第十三轮8 链接目标子树含 id_rsa 拒绝" 1 "$rc"
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd" "$wd13_base/appdata/vaultwarden"
ln -s "$wd13_base/appdata" "$wd13_base/wd/link"
rc=0; ( tsm_webdav_dir_scan_ok "$wd13_base/wd" ) >/dev/null 2>&1 || rc=$?
check "第十三轮8 链接目标子树含 vaultwarden 拒绝" 1 "$rc"
# 嵌套链接：目标子树里的链接再指向含敏感文件的目录
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd" "$wd13_base/appdata" "$wd13_base/other"
: >"$wd13_base/other/dump.sql"
ln -s "$wd13_base/other" "$wd13_base/appdata/inner"
ln -s "$wd13_base/appdata" "$wd13_base/wd/link"
rc=0; ( tsm_webdav_dir_scan_ok "$wd13_base/wd" ) >/dev/null 2>&1 || rc=$?
check "第十三轮8 嵌套链接目标含 dump.sql 拒绝" 1 "$rc"
# 链接指向无害子树放行；链接回祖先（防环）不挂死不误拒
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd/sub" "$wd13_base/appdata/docs"
touch -- "$wd13_base/appdata/docs/notes.txt" "$wd13_base/wd/sub/notes.txt"
ln -s "$wd13_base/appdata" "$wd13_base/wd/link"
ln -s .. "$wd13_base/wd/sub/up"
rc=0; ( tsm_webdav_dir_scan_ok "$wd13_base/wd" ) >/dev/null 2>&1 || rc=$?
check "第十三轮8 链接无害子树+回祖先防环放行" 0 "$rc"
# 链接指向敏感文件（链接名无害）拒绝
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd" "$wd13_base/appdata"
: >"$wd13_base/appdata/vault.db"
ln -s "$wd13_base/appdata/vault.db" "$wd13_base/wd/data"
rc=0; ( tsm_webdav_dir_scan_ok "$wd13_base/wd" ) >/dev/null 2>&1 || rc=$?
check "第十三轮8 链接指向 vault.db 拒绝" 1 "$rc"
# 目标子树深度超限 fail-closed 并明说
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd" "$wd13_base/appdata/a/b/c/d/e/f/g"
ln -s "$wd13_base/appdata" "$wd13_base/wd/link"
rc=0; out13=$( ( tsm_webdav_dir_scan_ok "$wd13_base/wd" ) 2>&1 ) || rc=$?
check "第十三轮8 链接目标深度超限拒绝" 1 "$rc"
case $out13 in *"扫描上限"*) check "第十三轮8 链接目标深度超限明说" 1 1 ;; *) check "第十三轮8 链接目标深度超限明说" 1 0 ;; esac
# 条目上限为全部树合计：主目录 6000 + 目标子树 6000 超限
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd" "$wd13_base/appdata"
touch "$wd13_base/wd"/f{1..6000} "$wd13_base/appdata"/g{1..6000}
ln -s "$wd13_base/appdata" "$wd13_base/wd/link"
rc=0; out13=$( ( tsm_webdav_dir_scan_ok "$wd13_base/wd" ) 2>&1 ) || rc=$?
check "第十三轮8 主目录+目标子树条目合计超限拒绝" 1 "$rc"
case $out13 in *"扫描上限"*) check "第十三轮8 条目合计超限明说" 1 1 ;; *) check "第十三轮8 条目合计超限明说" 1 0 ;; esac
# 目标子树 find 出错 fail-closed（打桩只让目标树 find 失败）
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd" "$wd13_base/appdata"
: >"$wd13_base/appdata/notes.txt"
ln -s "$wd13_base/appdata" "$wd13_base/wd/link"
rc=0; out13=$(
  (
    find() {
      case $1 in
        *appdata*) return 1 ;;
        *) command find "$@" ;;
      esac
    }
    tsm_webdav_dir_scan_ok "$wd13_base/wd"
  ) 2>&1
) || rc=$?
check "第十三轮8 链接目标 find 出错拒绝" 1 "$rc"
case $out13 in *"子项扫描失败"*) check "第十三轮8 链接目标 find 出错明说" 1 1 ;; *) check "第十三轮8 链接目标 find 出错明说" 1 0 ;; esac
# 符号链接嵌套跳数超限 fail-closed
wd13_base=$(webdav_fixture_dir)
mkdir -p "$wd13_base/wd"
for i in 0 1 2 3 4 5 6 7 8 9; do mkdir -p "$wd13_base/app$i"; done
for i in 0 1 2 3 4 5 6 7 8; do ln -s "$wd13_base/app$((i + 1))" "$wd13_base/app$i/next"; done
ln -s "$wd13_base/app0" "$wd13_base/wd/link"
rc=0; out13=$( ( tsm_webdav_dir_scan_ok "$wd13_base/wd" ) 2>&1 ) || rc=$?
check "第十三轮8 链接嵌套跳数超限拒绝" 1 "$rc"
case $out13 in *"扫描上限"*"跳"*) check "第十三轮8 链接跳数超限明说" 1 1 ;; *) check "第十三轮8 链接跳数超限明说" 1 0 ;; esac

# --- 第十三轮 9：配置给出的路径加载后重做 dedicated trust 检查 ---
# stat/getent 打桩模拟部署属主（tsm-webdav=999、cloudflared=998），
# 配置文件给出路径、生产模式 tsm_conf_load 必须重查，不能绕过
# 环境变量路径的 tsm_path_trusted_dedicated 检查。
prod13_base=$TSM_STATE
mkdir -p "$prod13_base/prod13-webdav" "$prod13_base/prod13-cloudflared"
: >"$prod13_base/prod13-cloudflared/config.yml"
ln -sfn "$prod13_base/prod13-webdav" "$prod13_base/prod13-webdav-link"
ln -sfn "$prod13_base/prod13-cloudflared/config.yml" "$prod13_base/prod13-cloudflared-link.yml"
prod13_conf=$prod13_base/prod13.conf
prod_conf_load() { # webdav属主 webdav权限 cf属主 cf权限 webdav路径 cf路径
  printf 'TSM_WEBDAV_DIR=%s\nTSM_CLOUDFLARED_CONF=%s\n' "$5" "$6" >"$prod13_conf"
  (
    unset TSM_FW_EXEC TSM_GUARD_TIMER_CMD
    TSM_TEST_MODE=0 TSM_STATE=/var/lib/tsm-prod-test-state
    TSM_CONF=$prod13_conf
    TSM_FW_BACKEND=auto TSM_GUARD_TIMEOUT=180 TSM_WEBDAV_PORT=8081
    TSM_VW_PORTS="" TSM_UPDATE_REQUIRE_SIGNED=1
    TSM_WEBDAV_DIR=/srv/tsm-webdav
    TSM_CLOUDFLARED_CONF=/etc/cloudflared/config.yml
    FAKE13_WD_OWNER=$1 FAKE13_WD_MODE=$2 FAKE13_CF_OWNER=$3 FAKE13_CF_MODE=$4
    getent() {
      case $2 in
        tsm-webdav) echo "tsm-webdav:x:999:999::/nonexistent:/usr/sbin/nologin" ;;
        cloudflared) echo "cloudflared:x:998:998::/nonexistent:/usr/sbin/nologin" ;;
      esac
    }
    stat() {
      local a fmt=owner
      for a in "$@"; do
        case $a in
          -c|-- ) ;;
          '%u %a') fmt=owner ;;
          '%d:%i') fmt=inode ;;
          */prod13-webdav)
            if [[ $fmt == inode ]]; then echo "1:13001"; else echo "$FAKE13_WD_OWNER $FAKE13_WD_MODE"; fi ;;
          */prod13-cloudflared|*/prod13-cloudflared/config.yml)
            if [[ $fmt == inode ]]; then echo "1:13002"; else echo "$FAKE13_CF_OWNER $FAKE13_CF_MODE"; fi ;;
          *)
            if [[ $fmt == inode ]]; then echo "1:1"; else echo "0 755"; fi ;;
        esac
      done
    }
    if tsm_test_mode; then echo "仍是测试模式" >&2; exit 9; fi
    tsm_conf_load
  )
}
rc=0; prod_conf_load 999 700 998 750 \
  "$prod13_base/prod13-webdav" "$prod13_base/prod13-cloudflared/config.yml" >/dev/null 2>&1 || rc=$?
check "第十三轮9 配置路径专用用户属主放行" 0 "$rc"
rc=0; prod_conf_load 0 700 0 640 \
  "$prod13_base/prod13-webdav" "$prod13_base/prod13-cloudflared/config.yml" >/dev/null 2>&1 || rc=$?
check "第十三轮9 配置路径 root 属主放行" 0 "$rc"
rc=0; out13=$(prod_conf_load 1000 700 998 750 \
  "$prod13_base/prod13-webdav" "$prod13_base/prod13-cloudflared/config.yml" 2>&1) || rc=$?
check "第十三轮9 配置 webdav 普通用户属主拒绝" 1 "$rc"
case $out13 in *"TSM_WEBDAV_DIR"*"未通过 root/tsm-webdav"*) check "第十三轮9 配置 webdav 属主拒绝明说" 1 1 ;; *) check "第十三轮9 配置 webdav 属主拒绝明说" 1 0 ;; esac
rc=0; prod_conf_load 999 777 998 750 \
  "$prod13_base/prod13-webdav" "$prod13_base/prod13-cloudflared/config.yml" >/dev/null 2>&1 || rc=$?
check "第十三轮9 配置 webdav 宽权限拒绝" 1 "$rc"
rc=0; out13=$(prod_conf_load 999 700 1000 750 \
  "$prod13_base/prod13-webdav" "$prod13_base/prod13-cloudflared/config.yml" 2>&1) || rc=$?
check "第十三轮9 配置 cloudflared 普通用户属主拒绝" 1 "$rc"
case $out13 in *"TSM_CLOUDFLARED_CONF"*"未通过 root/cloudflared"*) check "第十三轮9 配置 cloudflared 属主拒绝明说" 1 1 ;; *) check "第十三轮9 配置 cloudflared 属主拒绝明说" 1 0 ;; esac
rc=0; prod_conf_load 999 700 998 666 \
  "$prod13_base/prod13-webdav" "$prod13_base/prod13-cloudflared/config.yml" >/dev/null 2>&1 || rc=$?
check "第十三轮9 配置 cloudflared 宽权限拒绝" 1 "$rc"
rc=0; prod_conf_load 999 700 998 750 \
  "$prod13_base/prod13-webdav-link" "$prod13_base/prod13-cloudflared/config.yml" >/dev/null 2>&1 || rc=$?
check "第十三轮9 配置 webdav 符号链接拒绝" 1 "$rc"
rc=0; prod_conf_load 999 700 998 750 \
  "$prod13_base/prod13-webdav" "$prod13_base/prod13-cloudflared-link.yml" >/dev/null 2>&1 || rc=$?
check "第十三轮9 配置 cloudflared 符号链接拒绝" 1 "$rc"

# --- 第十三轮 10：面板经反向代理暴露降级无法判定 ---
panel13=$TSM_STATE/panel13.tsv
# 同端口形态：面板 loopback 9999 + openresty 公网 9999
printf 'tcp\t127.0.0.1\t9999\tloopback\t1panel\ntcp\t0.0.0.0\t9999\twildcard\topenresty\n' >"$panel13"
rc=0; out13=$(tsm_panel_bind_check "$panel13" 2>&1) || rc=$?
check "第十三轮10 面板+openresty同端口无法判定 rc" 1 "$rc"
case $out13 in *"无法判定"*"反向代理"*"同端口"*) check "第十三轮10 同端口形态明说" 1 1 ;; *) check "第十三轮10 同端口形态明说" 1 0 ;; esac
case $out13 in *"面板绑定合规"*) check "第十三轮10 同端口不报干净" 1 0 ;; *) check "第十三轮10 同端口不报干净" 1 1 ;; esac
# 异端口公网代理：ss 看不到上游，证据不足同样降级
for proxy13 in nginx caddy socat OpenResty haproxy; do
  printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t443\twildcard\t%s\n' "$proxy13" >"$panel13"
  rc=0; out13=$(tsm_panel_bind_check "$panel13" 2>&1) || rc=$?
  check "第十三轮10 面板+公网代理无法判定 rc [$proxy13]" 1 "$rc"
  case $out13 in *"无法判定"*"反向代理"*) check "第十三轮10 公网代理明说无法判定 [$proxy13]" 1 1 ;; *) check "第十三轮10 公网代理明说无法判定 [$proxy13]" 1 0 ;; esac
done
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t203.0.113.7\t8443\tpublic\tcaddy\n' >"$panel13"
rc=0; tsm_panel_bind_check "$panel13" >/dev/null 2>&1 || rc=$?
check "第十三轮10 面板+caddy公网地址无法判定 rc" 1 "$rc"
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t443\twildcard\tevil,nginx\n' >"$panel13"
rc=0; tsm_panel_bind_check "$panel13" >/dev/null 2>&1 || rc=$?
check "第十三轮10 多进程名命中公网代理 rc" 1 "$rc"
# 代理只绑 loopback/tailnet、或仅 UDP：不降级
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t443\tloopback\tnginx\ntcp\t100.101.102.103\t8443\ttailnet\tcaddy\n' >"$panel13"
rc=0; tsm_panel_bind_check "$panel13" >/dev/null 2>&1 || rc=$?
check "第十三轮10 代理非公网不降级 rc 零" 0 "$rc"
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\nudp\t0.0.0.0\t9999\twildcard\tsocat\n' >"$panel13"
rc=0; tsm_panel_bind_check "$panel13" >/dev/null 2>&1 || rc=$?
check "第十三轮10 UDP 代理不降级 rc 零" 0 "$rc"
# 未发现面板+公网强代理降级无法判定（第十四轮 12，推翻第十三
# 轮「无面板可转发不降级」：面板可能藏在容器 netns 后）；
# 面板本体公网仍 rc=2
printf 'tcp\t0.0.0.0\t443\twildcard\tnginx\n' >"$panel13"
rc=0; out13=$(tsm_panel_bind_check "$panel13" 2>&1) || rc=$?
check "第十四轮12 未发现面板+公网代理无法判定 rc" 1 "$rc"
case $out13 in *"无法判定"*"未发现面板"*) check "第十四轮12 未发现+代理明说无法判定" 1 1 ;; *) check "第十四轮12 未发现+代理明说无法判定" 1 0 ;; esac
printf 'tcp\t0.0.0.0\t9999\twildcard\t1panel\ntcp\t0.0.0.0\t443\twildcard\tnginx\n' >"$panel13"
rc=0; out13=$(tsm_panel_bind_check "$panel13" 2>&1) || rc=$?
check "第十三轮10 面板公网+代理仍 rc=2" 2 "$rc"
case $out13 in *"反向代理"*) check "第十三轮10 面板公网时附带代理注意" 1 1 ;; *) check "第十三轮10 面板公网时附带代理注意" 1 0 ;; esac
# --- 第十四轮 11：内容扫描移出配置校验，只在 plan/check 做 ---
# 数据目录正常增长（存 backup.zip、嵌套超深）：
# 配置校验（词法+信任）必须通过，不砖无关命令；plan 与显式
# check 必须拒绝。
wd14=$(webdav_fixture_dir)
mkdir -p "$wd14/a/b/c/d/e/f/g"
: >"$wd14/backup.zip"
rc=0; ( TSM_WEBDAV_DIR=$wd14 tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
check "第十四轮11 数据目录增长配置校验不砖" 0 "$rc"
rc=0; ( tsm_webdav_dir_ok "$wd14" ) >/dev/null 2>&1 || rc=$?
check "第十四轮11 词法层不扫内容" 0 "$rc"
rc=0; out14=$( ( TSM_WEBDAV_DIR=$wd14 tsm_webdav_check ) 2>&1 ) || rc=$?
check "第十四轮11 webdav check 内容拒绝 rc" 1 "$rc"
case $out14 in *"内容扫描未通过"*) check "第十四轮11 check 明说内容扫描" 1 1 ;; *) check "第十四轮11 check 明说内容扫描" 1 0 ;; esac
rc=0; out14=$( ( TSM_WEBDAV_DIR=$wd14 tsm_webdav_plan 100.101.102.103 ) 2>&1 ) || rc=$?
check "第十四轮11 webdav plan 内容拒绝 rc" 1 "$rc"
case $out14 in *"拒绝生成计划"*"内容扫描"*) check "第十四轮11 plan 明说内容扫描拒绝" 1 1 ;; *) check "第十四轮11 plan 明说内容扫描拒绝" 1 0 ;; esac
# 干净专用目录 check 通过、plan 正常生成
wd14=$(webdav_fixture_dir)
mkdir -p "$wd14/docs"
: >"$wd14/docs/notes.txt"
rc=0; out14=$( ( TSM_WEBDAV_DIR=$wd14 tsm_webdav_check ) 2>&1 ) || rc=$?
check "第十四轮11 干净目录 check 通过 rc" 0 "$rc"
case $out14 in *"[正常]"*"内容扫描均通过"*) check "第十四轮11 check 通过明说" 1 1 ;; *) check "第十四轮11 check 通过明说" 1 0 ;; esac
# 扫描清单字节上限 fail-closed 并明说（内部变量调小上限注入）
wd14=$(webdav_fixture_dir)
touch "$wd14"/file-with-a-fairly-long-name-{1..200}
rc=0; out14=$( ( _TSM_WEBDAV_SCAN_MAX_BYTES=1024 tsm_webdav_dir_scan_ok "$wd14" ) 2>&1 ) || rc=$?
check "第十四轮11 清单字节超限拒绝 rc" 1 "$rc"
case $out14 in *"清单超过扫描上限"*"字节"*) check "第十四轮11 清单超限明说" 1 1 ;; *) check "第十四轮11 清单超限明说" 1 0 ;; esac
# 扫描超时 fail-closed 并明说（find 打桩慢速、时限调小注入）
wd14=$(webdav_fixture_dir)
rc=0; out14=$(
  (
    find() { sleep 3; }
    _TSM_WEBDAV_SCAN_TIMEOUT=1 tsm_webdav_dir_scan_ok "$wd14"
  ) 2>&1
) || rc=$?
check "第十四轮11 扫描超时拒绝 rc" 1 "$rc"
case $out14 in *"超过时限"*) check "第十四轮11 扫描超时明说" 1 1 ;; *) check "第十四轮11 扫描超时明说" 1 0 ;; esac

# --- 第十四轮低危：denylist 文件名变体 ---
for child_name in id_rsa_old id_ed25519.bak authorized_keys.bak \
                  .envrc prod.envrc app.db-wal app.db-shm \
                  vault.sqlite3-wal server.key.bak cert.pem.old \
                  my-password.txt app-secret.json secret.key \
                  .npmrc .pypirc client.ovpn putty.ppk; do
  wd14=$(webdav_fixture_dir)
  : >"$wd14/$child_name"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd14" ) >/dev/null 2>&1 || rc=$?
  check "第十四轮低危 敏感文件名变体拒绝 [$child_name]" 1 "$rc"
done
wd14=$(webdav_fixture_dir)
touch -- "$wd14/notes.txt" "$wd14/photo.jpg" "$wd14/report.pdf"
rc=0; ( tsm_webdav_dir_scan_ok "$wd14" ) >/dev/null 2>&1 || rc=$?
check "第十四轮低危 无害子项仍放行" 0 "$rc"

# --- 第十四轮 12：面板反代名单扩 + 未知进程原则化 ---
panel14=$TSM_STATE/panel14.tsv
for proxy14 in envoy kong apisix varnish varnishd squid stunnel \
               ngrok cloudflared nc ncat python3 python3.11 node \
               deno bun Envoy Cloudflared; do
  printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t443\twildcard\t%s\n' "$proxy14" >"$panel14"
  rc=0; out14=$(tsm_panel_bind_check "$panel14" 2>&1) || rc=$?
  check "第十四轮12 面板+公网代理/运行时无法判定 rc [$proxy14]" 1 "$rc"
  case $out14 in *"无法判定"*) check "第十四轮12 明说无法判定 [$proxy14]" 1 1 ;; *) check "第十四轮12 明说无法判定 [$proxy14]" 1 0 ;; esac
done
# 未知进程公网监听：面板已发现时一律无法判定（ss 证明不了不转发）
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t8443\twildcard\tmyapp\n' >"$panel14"
rc=0; out14=$(tsm_panel_bind_check "$panel14" 2>&1) || rc=$?
check "第十四轮12 面板+未知公网进程无法判定 rc" 1 "$rc"
case $out14 in *"未知进程"*"不能排除"*) check "第十四轮12 未知进程明说" 1 1 ;; *) check "第十四轮12 未知进程明说" 1 0 ;; esac
# sshd/tailscaled 认证管理通道豁免，不降级
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t22\twildcard\tsshd\ntcp\t0.0.0.0\t41641\twildcard\ttailscaled\n' >"$panel14"
rc=0; tsm_panel_bind_check "$panel14" >/dev/null 2>&1 || rc=$?
check "第十四轮12 sshd/tailscaled 豁免 rc 零" 0 "$rc"
# 代理绑 private/bridge 同样降级（LAN/容器网可达）
for class14 in private bridge; do
  printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t172.17.0.1\t443\t%s\tnginx\n' "$class14" >"$panel14"
  rc=0; out14=$(tsm_panel_bind_check "$panel14" 2>&1) || rc=$?
  check "第十四轮12 面板+代理绑 $class14 无法判定 rc" 1 "$rc"
done
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t192.168.1.5\t8888\tprivate\tdocker-proxy\n' >"$panel14"
rc=0; tsm_panel_bind_check "$panel14" >/dev/null 2>&1 || rc=$?
check "第十四轮12 面板+docker-proxy 绑 private 无法判定 rc" 1 "$rc"
# 未发现面板：强代理（公网/private）降级；通用运行时/未知不降级
for proxy14 in envoy cloudflared ngrok; do
  printf 'tcp\t0.0.0.0\t443\twildcard\t%s\n' "$proxy14" >"$panel14"
  rc=0; tsm_panel_bind_check "$panel14" >/dev/null 2>&1 || rc=$?
  check "第十四轮12 未发现面板+强代理无法判定 rc [$proxy14]" 1 "$rc"
done
printf 'tcp\t192.168.1.5\t443\tprivate\tsquid\n' >"$panel14"
rc=0; tsm_panel_bind_check "$panel14" >/dev/null 2>&1 || rc=$?
check "第十四轮12 未发现面板+代理绑 private 无法判定 rc" 1 "$rc"
printf 'tcp\t0.0.0.0\t8080\twildcard\tpython3\n' >"$panel14"
rc=0; tsm_panel_bind_check "$panel14" >/dev/null 2>&1 || rc=$?
check "第十四轮12 未发现面板+python3 公网不降级 rc 零" 0 "$rc"
printf 'tcp\t0.0.0.0\t8443\twildcard\tmyapp\n' >"$panel14"
rc=0; tsm_panel_bind_check "$panel14" >/dev/null 2>&1 || rc=$?
check "第十四轮12 未发现面板+未知公网不降级 rc 零" 0 "$rc"

# --- 第十四轮 13：tunnel 本地/内网形态补全 ---
TSM_VW_PORTS=""
for svc14 in http://0.0.0.0:8080 http://0:8080 \
             http://2130706433:8080 http://0177.0.0.1:8080 \
             http://0x7f000001:8080 http://127.1:8080 \
             "http://[::ffff:127.0.0.1]:8080" \
             "http://[::ffff:7f00:1]:8080" \
             "http://[0:0:0:0:0:ffff:127.0.0.1]:8080" \
             http://host.docker.internal:8080 \
             http://172.17.0.1:8080 http://100.101.102.103:8080 \
             "http://[fd7a:115c:a1e0::1]:8080" \
             http://192.168.1.5:8080 http://app:8080 \
             http://localhost:8080/path:9999; do
  rc=0; tsm_tunnel_suspect_local_vw "$svc14" || rc=$?
  check "第十四轮13 本地形态 8080 报注意 [$svc14]" 0 "$rc"
done
for svc14 in http://example.com:8080 http://8.8.8.8:8080 \
             "http://[2606:4700:4700::1111]:8080" \
             http://localhost:2368 http://example.com:9999/path:8080; do
  rc=0; tsm_tunnel_suspect_local_vw "$svc14" || rc=$?
  check "第十四轮13 公网/非 8080 不误报 [$svc14]" 1 "$rc"
done
# 配了端口清单命中报警告：路径带冒号不错位、端口前导零归一、
# http_status 尾数不误命中
TSM_VW_PORTS="8080"
for svc14 in http://0.0.0.0:8080/path:9999 \
             "http://[::ffff:127.0.0.1]:08080" \
             http://host.docker.internal:8080?x=:9999; do
  rc=0; tsm_tunnel_is_vaultwarden app.example.com "$svc14" || rc=$?
  check "第十四轮13 端口清单命中警告 [$svc14]" 0 "$rc"
done
for svc14 in http://example.com:9999/path:8080 http_status:8080; do
  rc=0; tsm_tunnel_is_vaultwarden app.example.com "$svc14" || rc=$?
  check "第十四轮13 端口提取不错位 [$svc14]" 1 "$rc"
done
TSM_VW_PORTS=""
# 报告层：0.0.0.0:8080 未配清单报注意不报正常
cat >"$TSM_STATE/tunnel14.yml" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://0.0.0.0:8080
  - service: http_status:404
EOF
rc=0; out14=$(tsm_tunnel_report "$TSM_STATE/tunnel14.yml" 2>&1) || rc=$?
check "第十四轮13 报告层 0.0.0.0:8080 注意 rc" 1 "$rc"
case $out14 in *"[注意]"*"TSM_VW_PORTS"*) check "第十四轮13 报告层明说无法排除" 1 1 ;; *) check "第十四轮13 报告层明说无法排除" 1 0 ;; esac
case $out14 in *"[正常] app.example.com"*) check "第十四轮13 报告层不报正常" 1 0 ;; *) check "第十四轮13 报告层不报正常" 1 1 ;; esac

# --- 第十四轮低危：tunnel 重复键 / tab 缩进无法判定 ---
cat >"$TSM_STATE/tunnel14-dup.yml" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://vaultwarden:8080
    service: http://localhost:3000
  - service: http_status:404
EOF
rc=0; out14=$(tsm_tunnel_report "$TSM_STATE/tunnel14-dup.yml" 2>&1) || rc=$?
check "第十四轮低危 重复 service 键非零" 1 "$rc"
case $out14 in *"无法判定"*"白名单"*"重复"*) check "第十四轮低危 重复键明说无法判定" 1 1 ;; *) check "第十四轮低危 重复键明说无法判定" 1 0 ;; esac
case $out14 in *"[正常] app.example.com"*) check "第十四轮低危 重复键不报正常" 1 0 ;; *) check "第十四轮低危 重复键不报正常" 1 1 ;; esac
cat >"$TSM_STATE/tunnel14-dupflow.yml" <<'EOF'
ingress: [{hostname: app.example.com, service: http://localhost:3000, service: http://vaultwarden:8080}]
EOF
rc=0; out14=$(tsm_tunnel_report "$TSM_STATE/tunnel14-dupflow.yml" 2>&1) || rc=$?
check "第十四轮低危 flow 重复 service 键非零" 1 "$rc"
case $out14 in *"无法判定"*"白名单"*) check "第十四轮低危 flow 白名单明说" 1 1 ;; *) check "第十四轮低危 flow 白名单明说" 1 0 ;; esac
printf 'ingress:\n\t- hostname: app.example.com\n\t  service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_STATE/tunnel14-tab.yml"
rc=0; out14=$(tsm_tunnel_report "$TSM_STATE/tunnel14-tab.yml" 2>&1) || rc=$?
check "第十四轮低危 tab 缩进非零" 1 "$rc"
case $out14 in *"无法判定"*"tab"*) check "第十四轮低危 tab 明说无法判定" 1 1 ;; *) check "第十四轮低危 tab 明说无法判定" 1 0 ;; esac

# --- 第十四轮低危：配置路径尾斜杠规范化接受 ---
wd14=$(webdav_fixture_dir)
rc=0; out14=$(
  (
    TSM_WEBDAV_DIR=$wd14/
    TSM_CLOUDFLARED_CONF=/etc/cloudflared/config.yml/
    tsm_conf_validate && printf 'wd=%s cf=%s\n' "$TSM_WEBDAV_DIR" "$TSM_CLOUDFLARED_CONF"
  ) 2>&1
) || rc=$?
check "第十四轮低危 尾斜杠配置校验通过 rc" 0 "$rc"
case $out14 in *"wd=$wd14 cf=/etc/cloudflared/config.yml"*) check "第十四轮低危 尾斜杠已规范化" 1 1 ;; *) check "第十四轮低危 尾斜杠已规范化" 1 0 ;; esac
# 生产模式（dedicated trust 打桩）尾斜杠同样通过，不报笼统错误
rc=0; prod_conf_load 999 700 998 750 \
  "$prod13_base/prod13-webdav/" "$prod13_base/prod13-cloudflared/config.yml/" >/dev/null 2>&1 || rc=$?
check "第十四轮低危 生产模式尾斜杠放行" 0 "$rc"
TSM_WEBDAV_DIR=/srv/tsm-webdav



# --- 第十五轮中危9：面板端口×ingress 交叉核对 ---
panel15=$TSM_STATE/panel15.tsv
cf15=$TSM_STATE/cf15.yml
printf 'tcp\t127.0.0.1\t9999\tloopback\t1panel\n' >"$panel15"
cat >"$cf15" <<'EOF'
ingress:
  - hostname: panel.example.com
    service: http://127.0.0.1:9999
  - service: http_status:404
EOF
rc=0; out15=$(tsm_panel_bind_check "$panel15" "$cf15" 2>&1) || rc=$?
check "第十五轮中危9 ingress指向面板端口rc2" 2 "$rc"
case $out15 in *"ingress 指向 1Panel 面板端口"*) check "第十五轮中危9 明说ingress指向面板" 1 1 ;; *) check "第十五轮中危9 明说ingress指向面板" 1 0 ;; esac
case $out15 in *"面板绑定合规"*) check "第十五轮中危9 不报合规" 1 0 ;; *) check "第十五轮中危9 不报合规" 1 1 ;; esac
# catch-all 前导零端口命中
cat >"$cf15" <<'EOF'
ingress:
  - service: http://localhost:09999
EOF
rc=0; tsm_panel_bind_check "$panel15" "$cf15" >/dev/null 2>&1 || rc=$?
check "第十五轮中危9 catch-all指向面板rc2" 2 "$rc"
# 指向其他服务但运行进程未与被核对配置绑定：无法判定
# （第十七轮中危 11 修订第十五轮固化 rc=0：监听数据只
# 证明 cloudflared 在运行，证明不了它用这份配置；绑定
# 成功指向其他服务不降级见第十七轮回归）
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t443\tloopback\tcloudflared\n' >"$panel15"
cat >"$cf15" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
rc=0; out15=$(tsm_panel_bind_check "$panel15" "$cf15" 2>&1) || rc=$?
check "第十七轮中危11 ingress指向其他服务但未绑定 rc1" 1 "$rc"
case $out15 in *"无法判定"*"无法枚举其进程 cmdline"*) check "第十七轮中危11 未绑定明说无法判定" 1 1 ;; *) check "第十七轮中危11 未绑定明说无法判定" 1 0 ;; esac
# 公网主机名同端口不命中（无 cloudflared 运行证据，
# 单独验证公网主机不命中口径）
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel15"
cat >"$cf15" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://example.com:9999
  - service: http_status:404
EOF
rc=0; tsm_panel_bind_check "$panel15" "$cf15" >/dev/null 2>&1 || rc=$?
check "第十五轮中危9 公网主机同端口不命中" 0 "$rc"
# 配置不存在且 cloudflared 未运行不降级面板段（第十六轮
# 中危 6 修订：监听数据含 cloudflared 时缺失配置改判无法
# 判定，见第十六轮回归）
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel15"
rc=0; tsm_panel_bind_check "$panel15" "$TSM_STATE/nope.yml" >/dev/null 2>&1 || rc=$?
check "第十五轮中危9 配置不存在且未运行不降级" 0 "$rc"
# 重复键藏匿：无法判定不假干净
printf 'tcp\t127.0.0.1\t9999\tloopback\t1panel\n' >"$panel15"
cat >"$cf15" <<'EOF'
ingress: [{hostname: app.example.com, service: http://localhost:3000, service: http://127.0.0.1:9999}]
EOF
rc=0; out15=$(tsm_panel_bind_check "$panel15" "$cf15" 2>&1) || rc=$?
check "第十五轮中危9 重复键无法判定rc1" 1 "$rc"
# 未发现面板但 cloudflared 在运行且未与被核对配置绑定：
# 无法判定（第十七轮中危 11/12 修订第十五轮固化 rc=0；
# 绑定成功时未发现面板不猜测端口见第十七轮回归）
printf 'tcp\t127.0.0.1\t443\tloopback\tcloudflared\n' >"$panel15"
cat >"$cf15" <<'EOF'
ingress:
  - hostname: panel.example.com
    service: http://127.0.0.1:9999
EOF
rc=0; out15=$(tsm_panel_bind_check "$panel15" "$cf15" 2>&1) || rc=$?
check "第十七轮中危11 未发现面板+运行未绑定 rc1" 1 "$rc"
case $out15 in *"未发现面板进程"*"无法枚举其进程 cmdline"*) check "第十七轮中危11 未发现+未绑定明说" 1 1 ;; *) check "第十七轮中危11 未发现+未绑定明说" 1 0 ;; esac
# 面板公网 + ingress 命中：rc2 且附警告
printf 'tcp\t0.0.0.0\t9999\twildcard\t1panel\n' >"$panel15"
rc=0; out15=$(tsm_panel_bind_check "$panel15" "$cf15" 2>&1) || rc=$?
check "第十五轮中危9 面板公网加ingress rc2" 2 "$rc"
case $out15 in *"ingress 指向 1Panel 面板端口"*) check "第十五轮中危9 公网面板附ingress警告" 1 1 ;; *) check "第十五轮中危9 公网面板附ingress警告" 1 0 ;; esac
# 强代理名单补 pomerium/oauth2-proxy
for proxy15 in pomerium oauth2-proxy Pomerium; do
  printf 'tcp\t0.0.0.0\t443\twildcard\t%s\n' "$proxy15" >"$panel15"
  rc=0; out15=$(tsm_panel_bind_check "$panel15" 2>&1) || rc=$?
  check "第十五轮低危 强代理未发现面板无法判定 [$proxy15]" 1 "$rc"
  printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t0.0.0.0\t443\twildcard\t%s\n' "$proxy15" >"$panel15"
  rc=0; out15=$(tsm_panel_bind_check "$panel15" 2>&1) || rc=$?
  check "第十五轮低危 强代理面板合规无法判定 [$proxy15]" 1 "$rc"
  case $out15 in *"未知进程"*) check "第十五轮低危 强代理不报未知 [$proxy15]" 1 0 ;; *) check "第十五轮低危 强代理不报未知 [$proxy15]" 1 1 ;; esac
done
# denylist 补 kubeconfig/sshkey
for child_name in kubeconfig KUBECONFIG my-kubeconfig.yaml kubeconfig.bak \
                  sshkey my-sshkey sshkey_old; do
  wd15=$(webdav_fixture_dir)
  : >"$wd15/$child_name"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd15" ) >/dev/null 2>&1 || rc=$?
  check "第十五轮低危 denylist拒绝 [$child_name]" 1 "$rc"
done
for bad_dir in /srv/kubeconfig /srv/app/sshkey/webdav; do
  rc=0; ( TSM_WEBDAV_DIR=$bad_dir tsm_conf_validate ) >/dev/null 2>&1 || rc=$?
  check "第十五轮低危 denylist路径段拒绝 [$bad_dir]" 1 "$rc"
done
wd15=$(webdav_fixture_dir)
touch -- "$wd15/keynote.txt" "$wd15/keyboard.txt" "$wd15/sshkeyboard.txt"
rc=0; ( tsm_webdav_dir_scan_ok "$wd15" ) >/dev/null 2>&1 || rc=$?
check "第十五轮低危 denylist无害名放行" 0 "$rc"
# flock 缺失明确报错不伪装锁忙
rc=0
out15=$(
  tsm_have() { [[ $1 != flock ]]; }
  TSM_LOCK_HELD=0 TSM_LOCK_DEPTH=0
  tsm_lock_acquire 2>&1
) || rc=$?
check "第十五轮低危 flock缺失rc1非75" 1 "$rc"
case $out15 in *"缺少 flock"*) check "第十五轮低危 flock缺失明说" 1 1 ;; *) check "第十五轮低危 flock缺失明说" 1 0 ;; esac

# --- 第十六轮中危7：ingress 无显式端口按 scheme 补默认端口 ---
# TSM_VW_PORTS 命中 80/443：http/ws=80、https/wss=443
TSM_VW_PORTS="80 443"
for svc16 in http://localhost https://localhost ws://localhost \
             wss://localhost http://127.0.0.1/path "https://[::1]" \
             http://user@localhost https://localhost?x=1; do
  rc=0; tsm_tunnel_is_vaultwarden app.example.com "$svc16" || rc=$?
  check "第十六轮中危7 默认端口命中 VW 清单 [$svc16]" 0 "$rc"
done
# 显式非法端口不补、裸 IPv6 不补、tcp/ssh 无默认、空主机不补
for svc16 in http://localhost:abc https://localhost:0 \
             http://localhost:65536 http://localhost: \
             "https://[::1]:abc" "http://[::1]:" \
             "http://::1" "https://::1" \
             tcp://localhost ssh://localhost "http:///path"; do
  rc=0; tsm_tunnel_is_vaultwarden app.example.com "$svc16" || rc=$?
  check "第十六轮中危7 不补默认端口 [$svc16]" 1 "$rc"
done
# 显式端口优先于 scheme 默认：https 明写 80 按 80 判
TSM_VW_PORTS="80"
rc=0; tsm_tunnel_is_vaultwarden app.example.com https://localhost:80 || rc=$?
check "第十六轮中危7 显式端口优先于默认" 0 "$rc"
rc=0; tsm_tunnel_is_vaultwarden app.example.com https://localhost || rc=$?
check "第十六轮中危7 https 默认 443 不误命中 80 清单" 1 "$rc"
TSM_VW_PORTS=""
# 面板 80/443 交叉核对：无显式端口 ingress 同样命中
panel16=$TSM_STATE/panel16.tsv
cf16=$TSM_STATE/cf16.yml
printf 'tcp\t127.0.0.1\t80\tloopback\t1panel\n' >"$panel16"
cat >"$cf16" <<'EOF'
ingress:
  - hostname: panel.example.com
    service: http://127.0.0.1
  - service: http_status:404
EOF
rc=0; out16=$(tsm_panel_bind_check "$panel16" "$cf16" 2>&1) || rc=$?
check "第十六轮中危7 面板80+http无端口ingress rc2" 2 "$rc"
case $out16 in *"ingress 指向 1Panel 面板端口"*) check "第十六轮中危7 面板80明说ingress指向面板" 1 1 ;; *) check "第十六轮中危7 面板80明说ingress指向面板" 1 0 ;; esac
printf 'tcp\t127.0.0.1\t443\tloopback\t1panel\n' >"$panel16"
cat >"$cf16" <<'EOF'
ingress:
  - hostname: panel.example.com
    service: https://localhost
  - service: http_status:404
EOF
rc=0; tsm_panel_bind_check "$panel16" "$cf16" >/dev/null 2>&1 || rc=$?
check "第十六轮中危7 面板443+https无端口ingress rc2" 2 "$rc"
# catch-all ws/wss 默认端口同样命中
printf 'tcp\t127.0.0.1\t80\tloopback\t1panel\n' >"$panel16"
cat >"$cf16" <<'EOF'
ingress:
  - service: ws://localhost
EOF
rc=0; tsm_panel_bind_check "$panel16" "$cf16" >/dev/null 2>&1 || rc=$?
check "第十六轮中危7 面板80+catch-all ws rc2" 2 "$rc"
# 默认端口与面板端口不一致 / 非法显式端口 / tcp 无默认：不命中
cat >"$cf16" <<'EOF'
ingress:
  - hostname: app.example.com
    service: https://127.0.0.1
  - service: http_status:404
EOF
rc=0; tsm_panel_bind_check "$panel16" "$cf16" >/dev/null 2>&1 || rc=$?
check "第十六轮中危7 面板80+https默认443不命中 rc0" 0 "$rc"
cat >"$cf16" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://127.0.0.1:abc
  - service: http_status:404
EOF
rc=0; tsm_panel_bind_check "$panel16" "$cf16" >/dev/null 2>&1 || rc=$?
check "第十六轮中危7 面板80+非法显式端口不补 rc0" 0 "$rc"
cat >"$cf16" <<'EOF'
ingress:
  - hostname: app.example.com
    service: tcp://127.0.0.1
  - service: http_status:404
EOF
rc=0; tsm_panel_bind_check "$panel16" "$cf16" >/dev/null 2>&1 || rc=$?
check "第十六轮中危7 面板80+tcp无默认不命中 rc0" 0 "$rc"

# --- 第十六轮中危6：cloudflared 配置缺失不假干净 ---
# 测试模式只查 fixture 相邻路径：cf16_dir 下暂无任何候选配置
cf16_dir=$TSM_STATE/cf16-missing
mkdir -p "$cf16_dir"
# 运行（监听数据进程名）+ 配置缺失：无法判定 rc1 明说原因
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel16"
rc=0; out16=$(tsm_panel_bind_check "$panel16" "$cf16_dir/missing.yml" 2>&1) || rc=$?
check "第十六轮中危6 运行+配置缺失无法判定 rc1" 1 "$rc"
case $out16 in *"无法判定"*"非默认路径"*"远程管理"*) check "第十六轮中危6 明说非默认路径/远程管理" 1 1 ;; *) check "第十六轮中危6 明说非默认路径/远程管理" 1 0 ;; esac
case $out16 in *"面板绑定合规"*) check "第十六轮中危6 运行+缺失不报合规" 1 0 ;; *) check "第十六轮中危6 运行+缺失不报合规" 1 1 ;; esac
# 运行（/proc 扫描函数覆写注入）+ 配置缺失：同样无法判定
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel16"
rc=0; out16=$(
  _tsm_cloudflared_running() { return 0; }
  tsm_panel_bind_check "$panel16" "$cf16_dir/missing.yml" 2>&1
) || rc=$?
check "第十六轮中危6 注入运行+配置缺失 rc1" 1 "$rc"
case $out16 in *"无法判定"*"远程管理"*) check "第十六轮中危6 注入运行明说无法判定" 1 1 ;; *) check "第十六轮中危6 注入运行明说无法判定" 1 0 ;; esac
# 未运行 + 配置缺失：不降级
rc=0; out16=$(
  _tsm_cloudflared_running() { return 1; }
  tsm_panel_bind_check "$panel16" "$cf16_dir/missing.yml" 2>&1
) || rc=$?
check "第十六轮中危6 未运行+配置缺失不降级 rc0" 0 "$rc"
case $out16 in *"面板绑定合规"*) check "第十六轮中危6 未运行报合规" 1 1 ;; *) check "第十六轮中危6 未运行报合规" 1 0 ;; esac
# 默认路径探测命中（fixture 相邻 .cloudflared/config.yml）：
# 核对该配置，ingress 指向面板 rc2
mkdir -p "$cf16_dir/.cloudflared"
cat >"$cf16_dir/.cloudflared/config.yml" <<'EOF'
ingress:
  - hostname: panel.example.com
    service: http://127.0.0.1:9999
  - service: http_status:404
EOF
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel16"
rc=0; out16=$(tsm_panel_bind_check "$panel16" "$cf16_dir/missing.yml" 2>&1) || rc=$?
check "第十六轮中危6 默认路径探测命中指向面板 rc2" 2 "$rc"
case $out16 in *"ingress 指向 1Panel 面板端口"*) check "第十六轮中危6 探测命中明说ingress指向面板" 1 1 ;; *) check "第十六轮中危6 探测命中明说ingress指向面板" 1 0 ;; esac
# 探测命中的配置指向其他服务但运行进程未与之绑定：
# 无法判定（第十七轮中危 11 修订第十六轮固化 rc=0；
# 绑定到探测配置时不降级见第十七轮回归）
cat >"$cf16_dir/.cloudflared/config.yml" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
rc=0; out16=$(tsm_panel_bind_check "$panel16" "$cf16_dir/missing.yml" 2>&1) || rc=$?
check "第十七轮中危11 探测命中指向其他服务但未绑定 rc1" 1 "$rc"
case $out16 in *"无法判定"*"无法枚举其进程 cmdline"*) check "第十七轮中危11 探测未绑定明说" 1 1 ;; *) check "第十七轮中危11 探测未绑定明说" 1 0 ;; esac
# 相邻 config.yaml 同样探测命中
cf16_dir2=$TSM_STATE/cf16-yaml
mkdir -p "$cf16_dir2"
cat >"$cf16_dir2/config.yaml" <<'EOF'
ingress:
  - hostname: panel.example.com
    service: http://localhost:9999
  - service: http_status:404
EOF
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel16"
rc=0; tsm_panel_bind_check "$panel16" "$cf16_dir2/missing.yml" >/dev/null 2>&1 || rc=$?
check "第十六轮中危6 相邻config.yaml探测命中 rc2" 2 "$rc"

# --- 第十七轮中危10：配置不可读/空/无 ingress 降级无法判定 ---
panel17=$TSM_STATE/panel17.tsv
cf17=$TSM_STATE/cf17.yml
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel17"
# 直接核对入口返回口径：不存在=1（调用方判缺失），
# 存在但不可核实=2，无命中且可核实=1
rc=0; tsm_tunnel_panel_ingress_hits "$TSM_STATE/cf17-missing.yml" 9999 >/dev/null 2>&1 || rc=$?
check "第十七轮中危10 hits配置不存在 rc1" 1 "$rc"
: >"$cf17"
rc=0; tsm_tunnel_panel_ingress_hits "$cf17" 9999 >/dev/null 2>&1 || rc=$?
check "第十七轮中危10 hits空配置双空 rc2" 2 "$rc"
rc=0; out17=$(tsm_panel_bind_check "$panel17" "$cf17" 2>&1) || rc=$?
check "第十七轮中危10 面板+空配置无法判定 rc1" 1 "$rc"
case $out17 in *"无法判定"*"为空"*) check "第十七轮中危10 空配置明说无法判定" 1 1 ;; *) check "第十七轮中危10 空配置明说无法判定" 1 0 ;; esac
case $out17 in *"面板绑定合规"*) check "第十七轮中危10 空配置不报合规" 1 0 ;; *) check "第十七轮中危10 空配置不报合规" 1 1 ;; esac
cat >"$cf17" <<'EOF'
tunnel: 00000000-0000-0000-0000-000000000000
credentials-file: /etc/cloudflared/cred.json
EOF
rc=0; tsm_tunnel_panel_ingress_hits "$cf17" 9999 >/dev/null 2>&1 || rc=$?
check "第十七轮中危10 hits无ingress段双空 rc2" 2 "$rc"
rc=0; out17=$(tsm_panel_bind_check "$panel17" "$cf17" 2>&1) || rc=$?
check "第十七轮中危10 面板+无ingress无法判定 rc1" 1 "$rc"
cat >"$cf17" <<'EOF'
ingress:
  - hostname: panel.example.com
EOF
rc=0; tsm_panel_bind_check "$panel17" "$cf17" >/dev/null 2>&1 || rc=$?
check "第十七轮中危10 面板+ingress无service无法判定 rc1" 1 "$rc"
# 配置路径是目录：实存但非普通文件，不回退默认路径假干净
mkdir -p "$TSM_STATE/cf17-dir.yml"
rc=0; tsm_tunnel_panel_ingress_hits "$TSM_STATE/cf17-dir.yml" 9999 >/dev/null 2>&1 || rc=$?
check "第十七轮中危10 hits配置为目录 rc2" 2 "$rc"
rc=0; tsm_panel_bind_check "$panel17" "$TSM_STATE/cf17-dir.yml" >/dev/null 2>&1 || rc=$?
check "第十七轮中危10 面板+配置为目录无法判定 rc1" 1 "$rc"
# 不可读（root 下 chmod 000 仍可读，跳过）
cat >"$cf17" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
if ((EUID != 0)); then
  chmod 000 "$cf17"
  rc=0; tsm_tunnel_panel_ingress_hits "$cf17" 9999 >/dev/null 2>&1 || rc=$?
  check "第十七轮中危10 hits配置不可读 rc2" 2 "$rc"
  rc=0; out17=$(tsm_panel_bind_check "$panel17" "$cf17" 2>&1) || rc=$?
  check "第十七轮中危10 面板+配置不可读无法判定 rc1" 1 "$rc"
  case $out17 in *"无法判定"*"不可读"*) check "第十七轮中危10 不可读明说无法判定" 1 1 ;; *) check "第十七轮中危10 不可读明说无法判定" 1 0 ;; esac
  rc=0; out17=$(tsm_tunnel_report "$cf17" 2>&1) || rc=$?
  check "第十七轮中危10 tunnel_report不可读 rc1" 1 "$rc"
  case $out17 in *"无法判定"*"不可读"*) check "第十七轮中危10 tunnel_report不可读明说" 1 1 ;; *) check "第十七轮中危10 tunnel_report不可读明说" 1 0 ;; esac
  chmod 644 "$cf17"
else
  echo "skip - root 下 chmod 000 仍可读，跳过不可读断言"
fi
# tunnel_report 空/无 ingress 与面板核对一致无法判定
: >"$cf17"
rc=0; out17=$(tsm_tunnel_report "$cf17" 2>&1) || rc=$?
check "第十七轮中危10 tunnel_report空配置 rc1" 1 "$rc"
case $out17 in *"无法判定"*"白名单"*"为空"*) check "第十七轮中危10 tunnel_report空配置明说" 1 1 ;; *) check "第十七轮中危10 tunnel_report空配置明说" 1 0 ;; esac

# --- 第十七轮中危11：运行进程与被核对配置绑定 ---
# cmdline fixture：<fixture>/<pid>/{comm,cmdline[,cwd]}，
# 测试模式只读 fixture，不读宿主 /proc
cf17_proc=$TSM_STATE/cf17-proc
# 第十九轮中危 11：fixture 注入进程启动时刻
# （<fixture>/stat 的 btime + <pid>/stat 第 22 字段
# starttime ticks + clk_tck）。默认启动时刻在配置
# mtime 之后，隔离绑定语义本身；新鲜度用例显式改写。
cf17_btime=1700000000
write_cf17_proc_start() { # pid 启动 epoch 秒
  printf '%s (cloudflared) S 1 1 1 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 %s 1000000 100\n' \
    "$1" $((($2 - cf17_btime) * 100)) >"$cf17_proc/$1/stat"
}
make_cf17_proc() { # pid 参数...
  local pid17=$1; shift
  mkdir -p "$cf17_proc/$pid17"
  printf 'cloudflared\n' >"$cf17_proc/$pid17/comm"
  printf '%s\0' "$@" >"$cf17_proc/$pid17/cmdline"
  # 第十九轮低危：environ 缺失/不可读降级，默认给空
  # environ（可读、无 token/url 变量）
  : >"$cf17_proc/$pid17/environ"
  write_cf17_proc_start "$pid17" $(($(date +%s) + 3600))
}
reset_cf17_proc() {
  rm -rf "$cf17_proc"
  mkdir -p "$cf17_proc"
  printf 'btime %s\n' "$cf17_btime" >"$cf17_proc/stat"
  printf '100\n' >"$cf17_proc/clk_tck"
}
cat >"$cf17" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel17"
# 绑定成功（--config 指向被核对文件）：指向其他服务不降级
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf17" run
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 绑定成功指向其他服务 rc0" 0 "$rc"
case $out17 in *"面板绑定合规"*) check "第十七轮中危11 绑定成功报合规" 1 1 ;; *) check "第十七轮中危11 绑定成功报合规" 1 0 ;; esac
# --config= 形态与相对路径（按进程 cwd 解析）同样绑定
reset_cf17_proc
make_cf17_proc 101 cloudflared --config="$cf17" tunnel run
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 --config=形态绑定 rc0" 0 "$rc"
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config cf17.yml run
ln -sfn "$TSM_STATE" "$cf17_proc/101/cwd"
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 相对--config按cwd绑定 rc0" 0 "$rc"
# 符号链接指向同一文件（同 inode）绑定
ln -sfn "$cf17" "$TSM_STATE/cf17-link.yml"
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$TSM_STATE/cf17-link.yml" run
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 符号链接同文件绑定 rc0" 0 "$rc"
# 容器 mount namespace 同路径字符串异文件：经进程 root
# 核对 inode，不误绑定
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf17" run
mkdir -p "$cf17_proc/101/root$TSM_STATE"
cp "$cf17" "$cf17_proc/101/root$cf17"
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 容器root同路径异文件 rc1" 1 "$rc"
case $out17 in *"实际 --config 与被核对配置不一致"*) check "第十七轮中危11 容器异文件明说不一致" 1 1 ;; *) check "第十七轮中危11 容器异文件明说不一致" 1 0 ;; esac
# 实际 --config 是另一份文件：无法判定
cf17_other=$TSM_STATE/cf17-other.yml
cp "$cf17" "$cf17_other"
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf17_other" run
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 实际配置不一致 rc1" 1 "$rc"
case $out17 in *"无法判定"*"实际 --config 与被核对配置不一致"*) check "第十七轮中危11 配置不一致明说" 1 1 ;; *) check "第十七轮中危11 配置不一致明说" 1 0 ;; esac
# token 远程管理：无法判定且不泄露 token 值
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --token SECRET17TOKEN
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 token远程管理 rc1" 1 "$rc"
case $out17 in *"无法判定"*"远程管理"*) check "第十七轮中危11 token明说远程管理" 1 1 ;; *) check "第十七轮中危11 token明说远程管理" 1 0 ;; esac
case $out17 in *SECRET17TOKEN*) check "第十七轮中危11 不泄露token值" 1 0 ;; *) check "第十七轮中危11 不泄露token值" 1 1 ;; esac
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --token-file "$TSM_STATE/token.txt"
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 token-file远程管理 rc1" 1 "$rc"
# 环境变量 token（cmdline 有 --config 也远程管理优先）
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf17" run
printf 'TUNNEL_TOKEN=SECRET17TOKEN\0PATH=/usr/bin\0' >"$cf17_proc/101/environ"
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 环境token远程管理 rc1" 1 "$rc"
case $out17 in *SECRET17TOKEN*) check "第十七轮中危11 环境token不泄露" 1 0 ;; *) check "第十七轮中危11 环境token不泄露" 1 1 ;; esac
# 未显式 --config（默认配置/环境 token 均无法确认）
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run example-tunnel
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 未显式--config rc1" 1 "$rc"
case $out17 in *"无法判定"*"未显式指定"*) check "第十七轮中危11 未显式明说" 1 1 ;; *) check "第十七轮中危11 未显式明说" 1 0 ;; esac
# cmdline 缺失/为空：无法判定
reset_cf17_proc
mkdir -p "$cf17_proc/101"
printf 'cloudflared\n' >"$cf17_proc/101/comm"
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 cmdline缺失 rc1" 1 "$rc"
case $out17 in *"无法判定"*"无法读取运行中 cloudflared 的 cmdline"*) check "第十七轮中危11 cmdline缺失明说" 1 1 ;; *) check "第十七轮中危11 cmdline缺失明说" 1 0 ;; esac
: >"$cf17_proc/101/cmdline"
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 cmdline为空 rc1" 1 "$rc"
# 多进程任一未绑定即无法判定；全部绑定才干净
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf17" run
make_cf17_proc 102 cloudflared tunnel run --token SECRET17TOKEN
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 多进程一未绑定 rc1" 1 "$rc"
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf17" run
make_cf17_proc 102 cloudflared tunnel --config "$cf17" run
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 多进程全绑定 rc0" 0 "$rc"
# fixture 指向宿主 /proc：拒绝读取，无法判定
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=/proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 fixture指宿主proc拒绝 rc1" 1 "$rc"
case $out17 in *"fixture 无效"*) check "第十七轮中危11 fixture无效明说" 1 1 ;; *) check "第十七轮中危11 fixture无效明说" 1 0 ;; esac
# tunnel_report 同样绑定：绑定报正常，token 只标未核实
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf17" run
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  TSM_VW_PORTS="" tsm_tunnel_report "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 tunnel_report绑定 rc0" 0 "$rc"
case $out17 in *"[正常] blog.example.com"*) check "第十七轮中危11 tunnel_report绑定报正常" 1 1 ;; *) check "第十七轮中危11 tunnel_report绑定报正常" 1 0 ;; esac
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --token SECRET17TOKEN
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  TSM_VW_PORTS="" tsm_tunnel_report "$cf17" 2>&1
) || rc=$?
check "第十七轮中危11 tunnel_report token rc1" 1 "$rc"
case $out17 in *"无法判定"*"远程管理"*) check "第十七轮中危11 tunnel_report token明说" 1 1 ;; *) check "第十七轮中危11 tunnel_report token明说" 1 0 ;; esac
case $out17 in *"[正常]"*) check "第十七轮中危11 tunnel_report token不报正常" 1 0 ;; *) check "第十七轮中危11 tunnel_report token不报正常" 1 1 ;; esac
case $out17 in *SECRET17TOKEN*) check "第十七轮中危11 tunnel_report不泄露token" 1 0 ;; *) check "第十七轮中危11 tunnel_report不泄露token" 1 1 ;; esac

# --- 第十七轮中危12：未发现面板同样查运行+配置缺失 ---
cf17_missing_dir=$TSM_STATE/cf17-missing
mkdir -p "$cf17_missing_dir"
printf 'tcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel17"
rc=0; out17=$(tsm_panel_bind_check "$panel17" "$cf17_missing_dir/missing.yml" 2>&1) || rc=$?
check "第十七轮中危12 未发现+运行+配置缺失 rc1" 1 "$rc"
case $out17 in *"未发现面板进程"*"远程管理"*) check "第十七轮中危12 未发现+缺失明说" 1 1 ;; *) check "第十七轮中危12 未发现+缺失明说" 1 0 ;; esac
case $out17 in *"未发现 1Panel 面板监听（未安装或未运行）"*) check "第十七轮中危12 未发现+缺失不报干净" 1 0 ;; *) check "第十七轮中危12 未发现+缺失不报干净" 1 1 ;; esac
# 无监听证据但 fixture 进程在运行（token）+ 配置缺失
printf 'tcp\t127.0.0.1\t443\tloopback\tnginx\n' >"$panel17"
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --token SECRET17TOKEN
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17_missing_dir/missing.yml" 2>&1
) || rc=$?
check "第十七轮中危12 未发现+fixture运行+缺失 rc1" 1 "$rc"
# 未发现+绑定成功：不猜测端口，报未发现 rc0
cat >"$cf17" <<'EOF'
ingress:
  - hostname: panel.example.com
    service: http://127.0.0.1:9999
  - service: http_status:404
EOF
printf 'tcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel17"
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf17" run
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危12 未发现+绑定成功不猜测 rc0" 0 "$rc"
case $out17 in *"未发现 1Panel 面板监听"*) check "第十七轮中危12 未发现+绑定报未发现" 1 1 ;; *) check "第十七轮中危12 未发现+绑定报未发现" 1 0 ;; esac
# 未发现+运行+绑定空配置：配置不可核实无法判定
: >"$cf17"
rc=0; out17=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel17" "$cf17" 2>&1
) || rc=$?
check "第十七轮中危12 未发现+运行+空配置 rc1" 1 "$rc"
# 未发现+配置缺失+未运行：不降级
printf 'tcp\t127.0.0.1\t443\tloopback\tnginx\n' >"$panel17"
rc=0; out17=$(tsm_panel_bind_check "$panel17" "$cf17_missing_dir/missing.yml" 2>&1) || rc=$?
check "第十七轮中危12 未发现+缺失+未运行 rc0" 0 "$rc"
unset _TSM_CLOUDFLARED_PROC_FIXTURE

# --- 第十七轮低危：denylist 补 vault-warden/wireguard/
# headscale/service-account.json（子项与路径段同口径）---
for child_name in vault-warden VAULT-WARDEN my-vault-warden-data \
                  vault_warden wireguard wireguard-data \
                  my-headscale headscale.db \
                  service-account.json prod-service-account.json \
                  service-account-key.json service_account.json; do
  wd17=$(webdav_fixture_dir)
  : >"$wd17/$child_name"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd17" ) >/dev/null 2>&1 || rc=$?
  check "第十七轮低危 denylist子项拒绝 [$child_name]" 1 "$rc"
done
for bad_dir in /srv/vault-warden/webdav /srv/app/wireguard/webdav \
               /srv/headscale/webdav /srv/service-account.json/webdav \
               /srv/app/my-vault-warden/webdav \
               /srv/prod-service-account.json/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$bad_dir" ) >/dev/null 2>&1 || rc=$?
  check "第十七轮低危 denylist路径段拒绝 [$bad_dir]" 1 "$rc"
done
wd17=$(webdav_fixture_dir)
touch -- "$wd17/vault-wardrobe.txt" "$wd17/wireguardian.txt" \
  "$wd17/headscaler.txt" "$wd17/service-accountant.json"
rc=0; ( tsm_webdav_dir_scan_ok "$wd17" ) >/dev/null 2>&1 || rc=$?
check "第十七轮低危 denylist无害名放行" 0 "$rc"
for ok_dir in /srv/wireguardian/webdav /srv/service-accountant.json/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$ok_dir" ) >/dev/null 2>&1 || rc=$?
  check "第十七轮低危 denylist无害路径段放行 [$ok_dir]" 0 "$rc"
done


# --- 第十八轮中危10：cloudflared 绑定只认 tunnel … run 形态 ---
cf18=$TSM_STATE/cf18.yml
panel18=$TSM_STATE/panel18.tsv
cat >"$cf18" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel18"
# 正常 tunnel run --config 指向被核对配置仍合规不误报
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 tunnel run --config绑定 rc0" 0 "$rc"
case $out18 in *"面板绑定合规"*) check "第十八轮中危10 tunnel run --config报合规" 1 1 ;; *) check "第十八轮中危10 tunnel run --config报合规" 1 0 ;; esac
# 全局布尔/取值 flag 混排不误报；取值位置的 --token 不算远程管理
reset_cf17_proc
make_cf17_proc 101 cloudflared --no-autoupdate --loglevel info \
  tunnel --logfile --token --metrics 127.0.0.1:20241 run --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 全局flag混排绑定 rc0" 0 "$rc"
# ingress validate 子命令不算绑定（--config 指向被核对也不算）
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf18" ingress validate
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 ingress validate不绑定 rc1" 1 "$rc"
case $out18 in *"无法判定"*"不是 tunnel"*) check "第十八轮中危10 ingress validate明说非run形态" 1 1 ;; *) check "第十八轮中危10 ingress validate明说非run形态" 1 0 ;; esac
case $out18 in *"面板绑定合规"*) check "第十八轮中危10 ingress validate不报合规" 1 0 ;; *) check "第十八轮中危10 ingress validate不报合规" 1 1 ;; esac
# access tcp 子命令不算绑定
reset_cf17_proc
make_cf17_proc 101 cloudflared access tcp --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 access tcp不绑定 rc1" 1 "$rc"
case $out18 in *"面板绑定合规"*) check "第十八轮中危10 access tcp不报合规" 1 0 ;; *) check "第十八轮中危10 access tcp不报合规" 1 1 ;; esac
# --url 指向面板端口：即使 --config 绑定也无法判定
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run \
  --url http://127.0.0.1:9999 --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 --url面板端口无法判定 rc1" 1 "$rc"
case $out18 in *"无法判定"*"--url/--hostname"*) check "第十八轮中危10 --url明说无法判定" 1 1 ;; *) check "第十八轮中危10 --url明说无法判定" 1 0 ;; esac
case $out18 in *"面板绑定合规"*) check "第十八轮中危10 --url不报合规" 1 0 ;; *) check "第十八轮中危10 --url不报合规" 1 1 ;; esac
# --hostname 同样一律无法判定
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run \
  --hostname panel.example.com --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 --hostname无法判定 rc1" 1 "$rc"
# flag 取值位置的 --config 不计数：--logfile 的值是
# 字面 --config，其后路径只是隧道名，无实际 --config
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --logfile --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 --logfile取值--config不计数 rc1" 1 "$rc"
case $out18 in *"面板绑定合规"*) check "第十八轮中危10 取值--config不报合规" 1 0 ;; *) check "第十八轮中危10 取值--config不报合规" 1 1 ;; esac
# 取值位置的 tunnel 不算子命令
reset_cf17_proc
make_cf17_proc 101 cloudflared --logfile tunnel run --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 取值tunnel不算子命令 rc1" 1 "$rc"
# 未知 flag 语义无法确认 fail-closed
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --frobnicate x --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 未知flag无法判定 rc1" 1 "$rc"
case $out18 in *"无法确认语义的 flag"*) check "第十八轮中危10 未知flag明说" 1 1 ;; *) check "第十八轮中危10 未知flag明说" 1 0 ;; esac
# 隧道名之后的 --config 是否生效无法确认，不绑定
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run example-tunnel --config "$cf18"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 隧道名后--config不绑定 rc1" 1 "$rc"
# 环境变量 TUNNEL_URL 与 --url 同口径无法判定
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf18"
printf 'TUNNEL_URL=http://127.0.0.1:9999\0' >"$cf17_proc/101/environ"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危10 TUNNEL_URL环境无法判定 rc1" 1 "$rc"

# --- 第十八轮中危11：进程枚举完整性 ---
# 绑定进程 + comm 为空的 token 进程 + 监听证据：不报干净
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf18"
mkdir -p "$cf17_proc/102"
: >"$cf17_proc/102/comm"
printf '%s\0' cloudflared tunnel run --token SECRET18TOKEN \
  >"$cf17_proc/102/cmdline"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危11 绑定+空comm+证据无法判定 rc1" 1 "$rc"
case $out18 in *"无法判定"*"comm 不可读或为空"*) check "第十八轮中危11 空comm明说" 1 1 ;; *) check "第十八轮中危11 空comm明说" 1 0 ;; esac
case $out18 in *"面板绑定合规"*) check "第十八轮中危11 空comm不报合规" 1 0 ;; *) check "第十八轮中危11 空comm不报合规" 1 1 ;; esac
case $out18 in *SECRET18TOKEN*) check "第十八轮中危11 不泄露token值" 1 0 ;; *) check "第十八轮中危11 不泄露token值" 1 1 ;; esac
# comm 不可读（comm 是目录模拟读不到）同口径
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf18"
mkdir -p "$cf17_proc/102/comm"
printf '%s\0' cloudflared tunnel run --token SECRET18TOKEN \
  >"$cf17_proc/102/cmdline"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危11 绑定+comm不可读+证据无法判定 rc1" 1 "$rc"
# 改名 comm 的 token 隧道 + 监听证据、无绑定进程承接：不报干净
reset_cf17_proc
mkdir -p "$cf17_proc/101"
printf 'renamed-cf\n' >"$cf17_proc/101/comm"
printf '%s\0' cloudflared tunnel run --token SECRET18TOKEN \
  >"$cf17_proc/101/cmdline"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危11 改名comm token+证据无法判定 rc1" 1 "$rc"
case $out18 in *"面板绑定合规"*) check "第十八轮中危11 改名comm不报合规" 1 0 ;; *) check "第十八轮中危11 改名comm不报合规" 1 1 ;; esac
case $out18 in *SECRET18TOKEN*) check "第十八轮中危11 改名comm不泄露token" 1 0 ;; *) check "第十八轮中危11 改名comm不泄露token" 1 1 ;; esac
# 无任何运行证据时 unknown comm 不误报：无 cloudflared
# 监听、只有空 comm 进程，面板合规结论不降级
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel18"
reset_cf17_proc
mkdir -p "$cf17_proc/102"
: >"$cf17_proc/102/comm"
printf '%s\0' cloudflared tunnel run --token SECRET18TOKEN \
  >"$cf17_proc/102/cmdline"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮中危11 无证据unknown comm不误报 rc0" 0 "$rc"
case $out18 in *"面板绑定合规"*) check "第十八轮中危11 无证据报合规" 1 1 ;; *) check "第十八轮中危11 无证据报合规" 1 0 ;; esac
# tunnel_report 传真实运行证据：绑定进程在场（证据=1）
# + 空 comm 进程 -> 无法判定，不再恒传 0 假干净
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel18"
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf18"
mkdir -p "$cf17_proc/102"
: >"$cf17_proc/102/comm"
printf '%s\0' cloudflared tunnel run --token SECRET18TOKEN \
  >"$cf17_proc/102/cmdline"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  TSM_VW_PORTS="" tsm_tunnel_report "$cf18" 2>&1
) || rc=$?
check "第十八轮中危11 tunnel_report真实证据+空comm rc1" 1 "$rc"
case $out18 in *"无法判定"*"comm 不可读或为空"*) check "第十八轮中危11 tunnel_report空comm明说" 1 1 ;; *) check "第十八轮中危11 tunnel_report空comm明说" 1 0 ;; esac
case $out18 in *"[正常]"*) check "第十八轮中危11 tunnel_report不报正常" 1 0 ;; *) check "第十八轮中危11 tunnel_report不报正常" 1 1 ;; esac
# tunnel_report 无证据 unknown comm 不误报
reset_cf17_proc
mkdir -p "$cf17_proc/102"
: >"$cf17_proc/102/comm"
printf '%s\0' cloudflared tunnel run --token SECRET18TOKEN \
  >"$cf17_proc/102/cmdline"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  TSM_VW_PORTS="" tsm_tunnel_report "$cf18" 2>&1
) || rc=$?
check "第十八轮中危11 tunnel_report无证据不误报 rc0" 0 "$rc"
case $out18 in *"[正常] blog.example.com"*) check "第十八轮中危11 tunnel_report无证据报正常" 1 1 ;; *) check "第十八轮中危11 tunnel_report无证据报正常" 1 0 ;; esac

# --- 第十八轮低危(a)：environ 扫描超 4096 条截断 fail-closed ---
# 恰好 4096 条无 token：扫全，放行绑定
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf18"
{ for ((i18 = 0; i18 < 4096; i18++)); do printf 'FILLER=x\0'; done; } \
  >"$cf17_proc/101/environ"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮低危a environ恰4096条绑定 rc0" 0 "$rc"
# 4097 条无 token：截断无法确认，无法判定
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf18"
{ for ((i18 = 0; i18 < 4097; i18++)); do printf 'FILLER=x\0'; done; } \
  >"$cf17_proc/101/environ"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮低危a environ超4096条截断 rc1" 1 "$rc"
case $out18 in *"无法判定"*"environ"*"扫描上限"*) check "第十八轮低危a 截断明说无法判定" 1 1 ;; *) check "第十八轮低危a 截断明说无法判定" 1 0 ;; esac
case $out18 in *"面板绑定合规"*) check "第十八轮低危a 截断不报合规" 1 0 ;; *) check "第十八轮低危a 截断不报合规" 1 1 ;; esac
# token 藏在截断点之后：同样无法判定且不泄露
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf18"
{
  for ((i18 = 0; i18 < 5000; i18++)); do printf 'FILLER=x\0'; done
  printf 'TUNNEL_TOKEN=SECRET18TOKEN\0'
} >"$cf17_proc/101/environ"
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18" 2>&1
) || rc=$?
check "第十八轮低危a token藏截断后无法判定 rc1" 1 "$rc"
case $out18 in *SECRET18TOKEN*) check "第十八轮低危a 不泄露token值" 1 0 ;; *) check "第十八轮低危a 不泄露token值" 1 1 ;; esac

# --- 第十八轮低危(c)：顶层 url: 与干净 ingress 并存降级 ---
cf18_url=$TSM_STATE/cf18-url.yml
cat >"$cf18_url" <<'EOF'
url: http://127.0.0.1:9999
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
rc=0; tsm_tunnel_panel_ingress_hits "$cf18_url" 9999 >/dev/null 2>&1 || rc=$?
check "第十八轮低危c hits顶层url+干净ingress rc2" 2 "$rc"
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel18"
reset_cf17_proc
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel18" "$cf18_url" 2>&1
) || rc=$?
check "第十八轮低危c 面板+顶层url无法判定 rc1" 1 "$rc"
case $out18 in *"面板绑定合规"*) check "第十八轮低危c 顶层url不报合规" 1 0 ;; *) check "第十八轮低危c 顶层url不报合规" 1 1 ;; esac
rc=0; out18=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  TSM_VW_PORTS="" tsm_tunnel_report "$cf18_url" 2>&1
) || rc=$?
check "第十八轮低危c tunnel_report顶层url rc1" 1 "$rc"
case $out18 in *"无法判定"*"顶层 url:"*) check "第十八轮低危c tunnel_report明说顶层url" 1 1 ;; *) check "第十八轮低危c tunnel_report明说顶层url" 1 0 ;; esac
case $out18 in *"[正常]"*) check "第十八轮低危c tunnel_report不报正常" 1 0 ;; *) check "第十八轮低危c tunnel_report不报正常" 1 1 ;; esac
# 引号键 "url": 同样降级；url: null 不降级
cat >"$cf18_url" <<'EOF'
"url": http://127.0.0.1:9999
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
rc=0; tsm_tunnel_panel_ingress_hits "$cf18_url" 9999 >/dev/null 2>&1 || rc=$?
check "第十八轮低危c hits引号顶层url rc2" 2 "$rc"
cat >"$cf18_url" <<'EOF'
url: null
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
rc=0; tsm_tunnel_panel_ingress_hits "$cf18_url" 9999 >/dev/null 2>&1 || rc=$?
check "第十八轮低危c hits顶层url未知键白名单 rc2" 2 "$rc"
unset _TSM_CLOUDFLARED_PROC_FIXTURE

# --- 第十八轮低危(b)：denylist 补 bit-warden/serviceaccount.json ---
for child_name in bit-warden BIT-WARDEN my-bit-warden-data \
                  bit_warden serviceaccount.json \
                  prod-serviceaccount.json serviceaccount-key.json \
                  serviceaccounts.json service.account.json \
                  serviceaccount; do
  wd18=$(webdav_fixture_dir)
  : >"$wd18/$child_name"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd18" ) >/dev/null 2>&1 || rc=$?
  check "第十八轮低危b denylist子项拒绝 [$child_name]" 1 "$rc"
done
for bad_dir in /srv/bit-warden/webdav /srv/serviceaccount.json/webdav \
               /srv/app/my-bit-warden/webdav \
               /srv/prod-serviceaccount.json/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$bad_dir" ) >/dev/null 2>&1 || rc=$?
  check "第十八轮低危b denylist路径段拒绝 [$bad_dir]" 1 "$rc"
done
wd18=$(webdav_fixture_dir)
touch -- "$wd18/bit-wardrobe.txt" "$wd18/serviceaccountant.json"
rc=0; ( tsm_webdav_dir_scan_ok "$wd18" ) >/dev/null 2>&1 || rc=$?
check "第十八轮低危b denylist无害名放行" 0 "$rc"
for ok_dir in /srv/bit-wardrobe/webdav /srv/serviceaccountant.json/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$ok_dir" ) >/dev/null 2>&1 || rc=$?
  check "第十八轮低危b denylist无害路径段放行 [$ok_dir]" 0 "$rc"
done

# --- 第十九轮中危10：顶层 token/token-file/url 与干净
# ingress 并存一律无法判定（含换行值、flow 顶层、引号键）---
cf19=$TSM_STATE/cf19.yml
panel19=$TSM_STATE/panel19.tsv
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel19"
cf19_hits_rc() {
  local hits_rc=0
  tsm_tunnel_panel_ingress_hits "$cf19" 9999 >/dev/null 2>&1 || hits_rc=$?
  printf '%s' "$hits_rc"
}
# token: 与干净 ingress 并存：hits 无法判定、report 明说且不泄露
cat >"$cf19" <<'EOF'
token: SECRET19TOKEN
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第十九轮中危10 hits顶层token+干净ingress rc2" 2 "$(cf19_hits_rc)"
rc=0; out19=$(TSM_VW_PORTS="" tsm_tunnel_report "$cf19" 2>&1) || rc=$?
check "第十九轮中危10 tunnel_report顶层token rc1" 1 "$rc"
case $out19 in *"无法判定"*"顶层 token:"*) check "第十九轮中危10 tunnel_report明说顶层token" 1 1 ;; *) check "第十九轮中危10 tunnel_report明说顶层token" 1 0 ;; esac
case $out19 in *"[正常]"*) check "第十九轮中危10 tunnel_report顶层token不报正常" 1 0 ;; *) check "第十九轮中危10 tunnel_report顶层token不报正常" 1 1 ;; esac
case $out19 in *SECRET19TOKEN*) check "第十九轮中危10 tunnel_report不泄露token值" 1 0 ;; *) check "第十九轮中危10 tunnel_report不泄露token值" 1 1 ;; esac
# 引号键 "token-file": 同样降级
cat >"$cf19" <<'EOF'
"token-file": /etc/cloudflared/token.txt
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第十九轮中危10 hits引号顶层token-file rc2" 2 "$(cf19_hits_rc)"
# url:/token: 换行值（值在下一行缩进续行）同样降级
cat >"$cf19" <<'EOF'
url:
  http://127.0.0.1:9999
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第十九轮中危10 hits顶层url换行值 rc2" 2 "$(cf19_hits_rc)"
rc=0; out19=$(TSM_VW_PORTS="" tsm_tunnel_report "$cf19" 2>&1) || rc=$?
check "第十九轮中危10 tunnel_report顶层url换行值 rc1" 1 "$rc"
case $out19 in *"无法判定"*"顶层 url:"*) check "第十九轮中危10 tunnel_report明说url换行值" 1 1 ;; *) check "第十九轮中危10 tunnel_report明说url换行值" 1 0 ;; esac
cat >"$cf19" <<'EOF'
token:
  SECRET19TOKEN
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第十九轮中危10 hits顶层token换行值 rc2" 2 "$(cf19_hits_rc)"
# flow 顶层：url 在前、token 在 ingress 之后、跨行引号键换行值
cat >"$cf19" <<'EOF'
{url: http://127.0.0.1:9999, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第十九轮中危10 hits flow顶层url rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}], token: SECRET19TOKEN}
EOF
check "第十九轮中危10 hits flow顶层token在ingress后 rc2" 2 "$(cf19_hits_rc)"
rc=0; out19=$(TSM_VW_PORTS="" tsm_tunnel_report "$cf19" 2>&1) || rc=$?
check "第十九轮中危10 tunnel_report flow顶层token rc1" 1 "$rc"
case $out19 in *SECRET19TOKEN*) check "第十九轮中危10 flow顶层不泄露token值" 1 0 ;; *) check "第十九轮中危10 flow顶层不泄露token值" 1 1 ;; esac
cat >"$cf19" <<'EOF'
{
  ingress: [
    {hostname: blog.example.com, service: http://blog:2368},
    {service: http_status:404}
  ],
  "token-file":
    /etc/cloudflared/token.txt
}
EOF
check "第十九轮中危10 hits flow跨行引号token-file换行值 rc2" 2 "$(cf19_hits_rc)"
# token/url 为 null 或空值（下一行即 ingress）不降级
cat >"$cf19" <<'EOF'
token: null
url:
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第十九轮中危10 hits顶层token/url未知键白名单 rc2" 2 "$(cf19_hits_rc)"
# ingress 条目内的缩进 url: 字段不是顶层，不降级
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
    url: http://127.0.0.1:9999
  - service: http_status:404
EOF
check "第十九轮中危10 hits条目内url未知字段白名单 rc2" 2 "$(cf19_hits_rc)"

# --- 第十九轮低危：warp-routing 存在降级、显式关闭不降级 ---
cat >"$cf19" <<'EOF'
warp-routing:
  enabled: true
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第十九轮低危 hits warp-routing开启 rc2" 2 "$(cf19_hits_rc)"
rc=0; out19=$(TSM_VW_PORTS="" tsm_tunnel_report "$cf19" 2>&1) || rc=$?
check "第十九轮低危 tunnel_report warp-routing rc1" 1 "$rc"
case $out19 in *"无法判定"*"warp-routing:"*"WARP"*) check "第十九轮低危 tunnel_report明说warp-routing" 1 1 ;; *) check "第十九轮低危 tunnel_report明说warp-routing" 1 0 ;; esac
case $out19 in *"[正常]"*) check "第十九轮低危 tunnel_report warp不报正常" 1 0 ;; *) check "第十九轮低危 tunnel_report warp不报正常" 1 1 ;; esac
cat >"$cf19" <<'EOF'
warp-routing:
  enabled: false
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第十九轮低危 hits warp-routing关闭不降级 rc1" 1 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{warp-routing: {enabled: true}, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第十九轮低危 hits flow warp-routing开启 rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{warp-routing: {enabled: false}, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第十九轮低危 hits flow warp-routing白名单 rc2" 2 "$(cf19_hits_rc)"
# --- 第十九轮中危11：配置 mtime 晚于进程启动降级 ---
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
# 改配置（mtime=1700002000）未重启（启动=1700001000）：
# 面板与 tunnel_report 都无法判定，不按新文件报合规
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf19" run
write_cf17_proc_start 101 1700001000
touch -d @1700002000 "$cf19"
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>&1
) || rc=$?
check "第十九轮中危11 配置晚于启动面板无法判定 rc1" 1 "$rc"
case $out19 in *"无法判定"*"修改时间晚于"*"启动时间"*) check "第十九轮中危11 面板明说配置晚于启动" 1 1 ;; *) check "第十九轮中危11 面板明说配置晚于启动" 1 0 ;; esac
case $out19 in *"面板绑定合规"*) check "第十九轮中危11 配置晚于启动不报合规" 1 0 ;; *) check "第十九轮中危11 配置晚于启动不报合规" 1 1 ;; esac
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  TSM_VW_PORTS="" tsm_tunnel_report "$cf19" 2>&1
) || rc=$?
check "第十九轮中危11 配置晚于启动tunnel_report rc1" 1 "$rc"
case $out19 in *"无法判定"*"修改时间晚于"*"启动时间"*) check "第十九轮中危11 tunnel_report明说配置晚于启动" 1 1 ;; *) check "第十九轮中危11 tunnel_report明说配置晚于启动" 1 0 ;; esac
case $out19 in *"[正常]"*) check "第十九轮中危11 tunnel_report不报正常" 1 0 ;; *) check "第十九轮中危11 tunnel_report不报正常" 1 1 ;; esac
# 配置早于启动（重启后）：绑定合规不误报
touch -d @1700000500 "$cf19"
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>&1
) || rc=$?
check "第十九轮中危11 配置早于启动绑定 rc0" 0 "$rc"
case $out19 in *"面板绑定合规"*) check "第十九轮中危11 配置早于启动报合规" 1 1 ;; *) check "第十九轮中危11 配置早于启动报合规" 1 0 ;; esac
# 配置 mtime 与启动时刻相等：不算晚于，不降级
touch -d @1700001000 "$cf19"
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>&1
) || rc=$?
check "第十九轮中危11 配置与启动同时刻绑定 rc0" 0 "$rc"
# 启动时刻取不到（stat 缺失）：fail-closed 无法判定
rm -f "$cf17_proc/101/stat"
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>&1
) || rc=$?
check "第十九轮中危11 启动时刻取不到无法判定 rc1" 1 "$rc"
case $out19 in *"无法判定"*"启动时间"*"修改时间"*) check "第十九轮中危11 启动时刻取不到明说" 1 1 ;; *) check "第十九轮中危11 启动时刻取不到明说" 1 0 ;; esac
case $out19 in *"面板绑定合规"*) check "第十九轮中危11 启动时刻取不到不报合规" 1 0 ;; *) check "第十九轮中危11 启动时刻取不到不报合规" 1 1 ;; esac
# 多进程任一过期即降级（新进程绑定不能掩盖旧进程）
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel --config "$cf19" run
make_cf17_proc 102 cloudflared tunnel --config "$cf19" run
write_cf17_proc_start 101 1700003000
write_cf17_proc_start 102 1700001000
touch -d @1700002000 "$cf19"
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>&1
) || rc=$?
check "第十九轮中危11 多进程一过期无法判定 rc1" 1 "$rc"
case $out19 in *"面板绑定合规"*) check "第十九轮中危11 多进程一过期不报合规" 1 0 ;; *) check "第十九轮中危11 多进程一过期不报合规" 1 1 ;; esac
touch -d @1700000500 "$cf19"

# --- 第十九轮中危12：--help/--version 形态不算绑定 ---
cf19_panel_case() { # cloudflared 参数...
  reset_cf17_proc
  make_cf17_proc 101 "$@"
  rc=0; out19=$(
    _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
    tsm_panel_bind_check "$panel19" "$cf19" 2>&1
  ) || rc=$?
}
cf19_panel_case cloudflared tunnel --config "$cf19" run --help
check "第十九轮中危12 run后--help不绑定 rc1" 1 "$rc"
case $out19 in *"无法判定"*"--help/-h/--version/-v"*"不是隧道进程"*) check "第十九轮中危12 --help明说非隧道进程" 1 1 ;; *) check "第十九轮中危12 --help明说非隧道进程" 1 0 ;; esac
case $out19 in *"面板绑定合规"*) check "第十九轮中危12 --help不报合规" 1 0 ;; *) check "第十九轮中危12 --help不报合规" 1 1 ;; esac
cf19_panel_case cloudflared tunnel --config "$cf19" run -h
check "第十九轮中危12 run后-h不绑定 rc1" 1 "$rc"
cf19_panel_case cloudflared tunnel run --config "$cf19" --version
check "第十九轮中危12 run后--version不绑定 rc1" 1 "$rc"
cf19_panel_case cloudflared --version tunnel --config "$cf19" run
check "第十九轮中危12 全局--version不绑定 rc1" 1 "$rc"
cf19_panel_case cloudflared tunnel --help --config "$cf19" run
check "第十九轮中危12 run前--help不绑定 rc1" 1 "$rc"
cf19_panel_case cloudflared tunnel run example-tunnel --help
check "第十九轮中危12 隧道名后--help不绑定 rc1" 1 "$rc"
# --help=false 显式关、隧道名 help、取值位置 --help 不误报
cf19_panel_case cloudflared tunnel run --config "$cf19" --help=false
check "第十九轮中危12 --help=false绑定 rc0" 0 "$rc"
cf19_panel_case cloudflared tunnel run --config "$cf19" help
check "第十九轮中危12 隧道名help绑定 rc0" 0 "$rc"
cf19_panel_case cloudflared tunnel run --logfile --help --config "$cf19"
check "第十九轮中危12 取值位置--help绑定 rc0" 0 "$rc"

# --- 第十九轮低危：已知 flag 表补官方现行 run 参数 ---
cf19_panel_case cloudflared tunnel \
  --disable-path-normalization=false \
  --edge-bind-address 192.0.2.10 \
  --log-directory /var/log/cloudflared \
  --output json \
  run --dns-resolver-addrs 1.1.1.1:53 --config "$cf19"
check "第十九轮低危 官方现行flag绑定 rc0" 0 "$rc"
case $out19 in *"面板绑定合规"*) check "第十九轮低危 官方现行flag报合规" 1 1 ;; *) check "第十九轮低危 官方现行flag报合规" 1 0 ;; esac
cf19_panel_case cloudflared tunnel \
  --disable-path-normalization run --config "$cf19"
check "第十九轮低危 disable-path-normalization布尔不吞run rc0" 0 "$rc"
# 新取值 flag 同样消费值：--output 的值是字面 --config，
# 其后路径只是隧道名，无实际 --config 不绑定
cf19_panel_case cloudflared tunnel run --output --config "$cf19"
check "第十九轮低危 --output取值--config不计数 rc1" 1 "$rc"
case $out19 in *"面板绑定合规"*) check "第十九轮低危 --output取值不报合规" 1 0 ;; *) check "第十九轮低危 --output取值不报合规" 1 1 ;; esac

# --- 第十九轮低危：environ 不可读明说无法判定 ---
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf19"
rm -f "$cf17_proc/101/environ"
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>&1
) || rc=$?
check "第十九轮低危 environ缺失无法判定 rc1" 1 "$rc"
case $out19 in *"无法判定"*"environ"*) check "第十九轮低危 environ缺失明说无法判定" 1 1 ;; *) check "第十九轮低危 environ缺失明说无法判定" 1 0 ;; esac
case $out19 in *"面板绑定合规"*) check "第十九轮低危 environ缺失不报合规" 1 0 ;; *) check "第十九轮低危 environ缺失不报合规" 1 1 ;; esac
mkdir -p "$cf17_proc/101/environ"
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>&1
) || rc=$?
check "第十九轮低危 environ非普通文件无法判定 rc1" 1 "$rc"
reset_cf17_proc
make_cf17_proc 101 cloudflared tunnel run --config "$cf19"
rc=0; out19=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>&1
) || rc=$?
check "第十九轮低危 environ空可读绑定 rc0" 0 "$rc"
unset _TSM_CLOUDFLARED_PROC_FIXTURE
# --- 第十九轮低危：denylist 补 gcloud/.azure/rclone.conf ---
for child_name in gcloud .azure rclone.conf prod-gcloud \
                  .azure.bak prod-rclone.conf.bak; do
  wd19=$(webdav_fixture_dir)
  : >"$wd19/$child_name"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd19" ) >/dev/null 2>&1 || rc=$?
  check "第十九轮低危 denylist子项拒绝 [$child_name]" 1 "$rc"
done
for bad_dir in /srv/gcloud/webdav /srv/.azure/webdav \
               /srv/rclone.conf/webdav \
               /srv/app/prod-gcloud/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$bad_dir" ) >/dev/null 2>&1 || rc=$?
  check "第十九轮低危 denylist路径段拒绝 [$bad_dir]" 1 "$rc"
done
wd19=$(webdav_fixture_dir)
touch -- "$wd19/gcloudy.txt" "$wd19/azure-data" "$wd19/rclone.txt"
rc=0; ( tsm_webdav_dir_scan_ok "$wd19" ) >/dev/null 2>&1 || rc=$?
check "第十九轮低危 denylist无害名放行" 0 "$rc"
for ok_dir in /srv/gcloudy/webdav /srv/azure-data/webdav \
              /srv/rclone.txt/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$ok_dir" ) >/dev/null 2>&1 || rc=$?
  check "第十九轮低危 denylist无害路径段放行 [$ok_dir]" 0 "$rc"
done

# --- 第十九轮低危：菜单 WebDAV 项（原 [8]，第三十八轮重编号 [05]）退出码聚合不被 plan 覆写 ---
# status 暴露 rc=2、plan 拒绝 rc=1，菜单退出码须为 2
cf19_bin=$TSM_STATE/cf19-bin
# 数据目录须在状态目录之外（状态子树本身在 denylist 内）
wd19=$(webdav_fixture_dir)
mkdir -p "$cf19_bin" "$wd19/menu-webdav"
cat >"$cf19_bin/ss" <<'EOF'
#!/usr/bin/env bash
printf 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
printf 'tcp LISTEN 0 4096 0.0.0.0:18081 0.0.0.0:* users:(("rclone",pid=1,fd=3))\n'
EOF
cat >"$cf19_bin/tailscale" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$cf19_bin/ss" "$cf19_bin/tailscale"
cat >"$TSM_STATE/cf19-menu.conf" <<EOF
TSM_WEBDAV_PORT=18081
TSM_WEBDAV_DIR=$wd19/menu-webdav
TSM_CLOUDFLARED_CONF=$TSM_STATE/no-cloudflared.yml
EOF
rc=0; out19=$(printf '05\n00\n' |
  TSM_CONF="$TSM_STATE/cf19-menu.conf" \
  PATH="$cf19_bin:$PATH" \
  bash scripts/tvm-manager.sh 2>&1) || rc=$?
check "第十九轮低危 菜单05退出码取最大值 rc2" 2 "$rc"
case $out19 in *"[暴露]"*"WebDAV 不应暴露"*) check "第十九轮低危 菜单05明说WebDAV暴露" 1 1 ;; *) check "第十九轮低危 菜单05明说WebDAV暴露" 1 0 ;; esac

# --- 第二十轮中危12：顶层起始形态分类（BOM/统一缩进/
# 锚点标签 flow/缩进 flow/flow 合并键/平标量撇号）---
cf20_report() {
  rc20=0
  out20=$(TSM_VW_PORTS="" tsm_tunnel_report "$cf19" 2>&1) || rc20=$?
}
# BOM 首行 token
printf '\357\273\277token: SECRET20TOKEN\ningress:\n  - hostname: blog.example.com\n    service: http://blog:2368\n  - service: http_status:404\n' >"$cf19"
check "第二十轮中危12 hits BOM首行token rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十轮中危12 tunnel_report BOM token rc1" 1 "$rc20"
case $out20 in *"无法判定"*"顶层 token:"*) check "第二十轮中危12 BOM明说顶层token" 1 1 ;; *) check "第二十轮中危12 BOM明说顶层token" 1 0 ;; esac
case $out20 in *SECRET20TOKEN*) check "第二十轮中危12 BOM不泄露token值" 1 0 ;; *) check "第二十轮中危12 BOM不泄露token值" 1 1 ;; esac
case $out20 in *"[正常]"*) check "第二十轮中危12 BOM不报正常" 1 0 ;; *) check "第二十轮中危12 BOM不报正常" 1 1 ;; esac
# 顶层映射统一缩进 1 空格
cat >"$cf19" <<'EOF'
 token: SECRET20TOKEN
 ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第二十轮中危12 hits统一缩进token rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十轮中危12 tunnel_report统一缩进 rc1" 1 "$rc20"
case $out20 in *"[正常]"*) check "第二十轮中危12 统一缩进不报正常" 1 0 ;; *) check "第二十轮中危12 统一缩进不报正常" 1 1 ;; esac
# 锚点/标签 flow、缩进 flow、--- 后锚点 flow
cat >"$cf19" <<'EOF'
&a {token: SECRET20TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮中危12 hits锚点flow token rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
!!map {token: SECRET20TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮中危12 hits标签flow token rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
  {token: SECRET20TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮中危12 hits缩进flow token rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
--- &a {token: SECRET20TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮中危12 hits文档锚点flow token rc2" 2 "$(cf19_hits_rc)"
# 锚点单独占行后接块映射
cat >"$cf19" <<'EOF'
&a
token: SECRET20TOKEN
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第二十轮中危12 hits锚点占行token rc2" 2 "$(cf19_hits_rc)"
# flow 合并键藏 token
cat >"$cf19" <<'EOF'
{<<: {token: SECRET20TOKEN}, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮中危12 hits flow合并键 rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十轮中危12 tunnel_report flow合并键 rc1" 1 "$rc20"
case $out20 in *"无法判定"*) check "第二十轮中危12 flow合并键明说无法判定" 1 1 ;; *) check "第二十轮中危12 flow合并键明说无法判定" 1 0 ;; esac
case $out20 in *"[正常]"*) check "第二十轮中危12 flow合并键不报正常" 1 0 ;; *) check "第二十轮中危12 flow合并键不报正常" 1 1 ;; esac
# flow 平标量含撇号/引号不吞后续 token 段
cat >"$cf19" <<'EOF'
{tunnel: abc'def, token: SECRET20TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮中危12 hits flow平标量撇号token rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{tunnel: abc"def, token: SECRET20TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮中危12 hits flow平标量引号token rc2" 2 "$(cf19_hits_rc)"
# 根序列无法归类
cat >"$cf19" <<'EOF'
- hostname: blog.example.com
  service: http://blog:2368
EOF
check "第二十轮中危12 hits根序列无法归类 rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十轮中危12 tunnel_report根序列 rc1" 1 "$rc20"
case $out20 in *"无法判定"*"白名单"*) check "第二十轮中危12 根序列明说白名单" 1 1 ;; *) check "第二十轮中危12 根序列明说白名单" 1 0 ;; esac
# 正常块式/flow/中文注释/引号值含撇号不误报
cat >"$cf19" <<'EOF'
# 中文注释
tunnel: 00000000-0000-0000-0000-000000000000
credentials-file: /etc/cloudflared/cred.json
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第二十轮中危12 hits正常块式不误报 rc1" 1 "$(cf19_hits_rc)"
cf20_report
check "第二十轮中危12 tunnel_report正常块式 rc0" 0 "$rc20"
case $out20 in *"[正常] blog.example.com"*) check "第二十轮中危12 正常块式报正常" 1 1 ;; *) check "第二十轮中危12 正常块式报正常" 1 0 ;; esac
cat >"$cf19" <<'EOF'
{tunnel: "abc'def", ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮中危12 hits flow白名单 rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十轮中危12 tunnel_report flow白名单 rc1" 1 "$rc20"

# --- 第二十轮中危13：bastion/socks/hello-world/
# quick-tunnel 模式同 --url 降级（=false 除外）---
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
for mode_flag20 in bastion socks5 hello-world quick-tunnel; do
  cf19_panel_case cloudflared tunnel run --config "$cf19" \
    "--$mode_flag20"
  check "第二十轮中危13 cmdline --$mode_flag20无法判定 rc1" 1 "$rc"
  case $out19 in *"无法判定"*"--bastion/--socks5/--hello-world/--quick-tunnel"*) check "第二十轮中危13 --$mode_flag20明说模式flag" 1 1 ;; *) check "第二十轮中危13 --$mode_flag20明说模式flag" 1 0 ;; esac
  case $out19 in *"面板绑定合规"*) check "第二十轮中危13 --$mode_flag20不报合规" 1 0 ;; *) check "第二十轮中危13 --$mode_flag20不报合规" 1 1 ;; esac
  cf19_panel_case cloudflared tunnel run --config "$cf19" \
    "--$mode_flag20=false"
  check "第二十轮中危13 cmdline --$mode_flag20=false绑定 rc0" 0 "$rc"
done
cf19_panel_case cloudflared tunnel run --config "$cf19" \
  --quick-tunnel=0
check "第二十轮中危13 cmdline --quick-tunnel=0绑定 rc0" 0 "$rc"
# 取值位置的 --bastion 是 --logfile 的值，不误报
cf19_panel_case cloudflared tunnel run --logfile --bastion \
  --config "$cf19"
check "第二十轮中危13 取值位置--bastion绑定 rc0" 0 "$rc"
# 布尔 flag 不消费下一个参数：--bastion false 模式仍开启
cf19_panel_case cloudflared tunnel run --config "$cf19" \
  --bastion false
check "第二十轮中危13 --bastion空格false不关闭 rc1" 1 "$rc"
# 配置顶层同名键：true 降级、false 豁免
for mode_key20 in bastion socks5 hello-world quick-tunnel; do
  printf '%s: true\ningress:\n  - hostname: blog.example.com\n    service: http://blog:2368\n  - service: http_status:404\n' \
    "$mode_key20" >"$cf19"
  check "第二十轮中危13 hits顶层$mode_key20开启 rc2" 2 "$(cf19_hits_rc)"
  printf '%s: false\ningress:\n  - hostname: blog.example.com\n    service: http://blog:2368\n  - service: http_status:404\n' \
    "$mode_key20" >"$cf19"
  check "第二十轮中危13 hits顶层$mode_key20未知键白名单 rc2" 2 "$(cf19_hits_rc)"
done
# ingress service: bastion / socks-proxy
cat >"$cf19" <<'EOF'
ingress:
  - hostname: bastion.example.com
    service: bastion
  - service: http_status:404
EOF
check "第二十轮中危13 hits ingress service bastion rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十轮中危13 tunnel_report service bastion rc1" 1 "$rc20"
case $out20 in *"无法判定"*"bastion/socks5/hello-world/quick-tunnel 模式"*) check "第二十轮中危13 service bastion明说模式" 1 1 ;; *) check "第二十轮中危13 service bastion明说模式" 1 0 ;; esac
case $out20 in *"[正常]"*) check "第二十轮中危13 service bastion不报正常" 1 0 ;; *) check "第二十轮中危13 service bastion不报正常" 1 1 ;; esac
cat >"$cf19" <<'EOF'
ingress:
  - hostname: socks.example.com
    service: socks-proxy
  - service: http_status:404
EOF
check "第二十轮中危13 hits ingress service socks-proxy rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: bastion
EOF
check "第二十轮中危13 hits catch-all service bastion rc2" 2 "$(cf19_hits_rc)"
# originRequest bastionMode：flow/块式 true 降级，false 豁免
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
    originRequest: {bastionMode: true}
  - service: http_status:404
EOF
check "第二十轮中危13 hits originRequest flow bastionMode rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
    originRequest:
      bastionMode: true
  - service: http_status:404
EOF
check "第二十轮中危13 hits originRequest块式bastionMode rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十轮中危13 tunnel_report bastionMode rc1" 1 "$rc20"
case $out20 in *"[正常]"*) check "第二十轮中危13 bastionMode不报正常" 1 0 ;; *) check "第二十轮中危13 bastionMode不报正常" 1 1 ;; esac
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
    originRequest:
      bastionMode: false
  - service: http_status:404
EOF
check "第二十轮中危13 hits bastionMode false不降级 rc1" 1 "$(cf19_hits_rc)"

# --- 第二十轮低危：HOME 未设守卫 ---
rc=0; out20=$( (unset HOME; tsm_vhm_detect) 2>&1 ) || rc=$?
case $out20 in *"unbound variable"*) check "第二十轮低危 HOME未设detect不崩溃" 1 0 ;; *) check "第二十轮低危 HOME未设detect不崩溃" 1 1 ;; esac
case $rc in 0|1) check "第二十轮低危 HOME未设detect退出码正常" 1 1 ;; *) check "第二十轮低危 HOME未设detect退出码正常" 1 0 ;; esac
rc=0; out20=$( (HOME=""; tsm_vhm_detect) 2>&1 ) || rc=$?
case $out20 in *"unbound variable"*) check "第二十轮低危 HOME为空detect不崩溃" 1 0 ;; *) check "第二十轮低危 HOME为空detect不崩溃" 1 1 ;; esac

# --- 第二十轮低危：warp 嵌套 foo.enabled: false 不算关闭 ---
cat >"$cf19" <<'EOF'
warp-routing:
  foo:
    enabled: false
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第二十轮低危 hits warp嵌套foo.enabled关闭不豁免 rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{warp-routing: {foo: {enabled: false}}, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮低危 hits flow warp嵌套enabled关闭不豁免 rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{warp-routing: {enabled: false, foo: {enabled: true}}, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十轮低危 hits flow warp白名单 rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
warp-routing:
  enabled: true
  enabled: false
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第二十轮低危 hits warp重复enabled不豁免 rc2" 2 "$(cf19_hits_rc)"
# ingress 序列与顶层键同缩进是正常块式形态，不误报
cat >"$cf19" <<'EOF'
ingress:
- hostname: blog.example.com
  service: http://blog:2368
- service: http_status:404
EOF
check "第二十轮中危12 hits ingress序列同缩进白名单 rc2" 2 "$(cf19_hits_rc)"

# --- 第二十轮低危：含 NUL 配置降级且 stderr 无噪声 ---
err20=$TSM_STATE/err20.txt
printf 'ingress:\n  - hostname: blog.example.com\n    service: http://blog:2368\n  - service: http_status:404\n\000junk\n' >"$cf19"
check "第二十轮低危 hits含NUL配置 rc2" 2 "$(cf19_hits_rc)"
rc20=0
out20=$(TSM_VW_PORTS="" tsm_tunnel_report "$cf19" 2>"$err20") || rc20=$?
check "第二十轮低危 tunnel_report含NUL rc1" 1 "$rc20"
case $out20 in *"无法判定"*"NUL"*) check "第二十轮低危 含NUL明说无法判定" 1 1 ;; *) check "第二十轮低危 含NUL明说无法判定" 1 0 ;; esac
case $out20 in *"[正常]"*) check "第二十轮低危 含NUL不报正常" 1 0 ;; *) check "第二十轮低危 含NUL不报正常" 1 1 ;; esac
if [[ -s $err20 ]]; then
  check "第二十轮低危 含NUL tunnel_report stderr无噪声" 1 0
else
  check "第二十轮低危 含NUL tunnel_report stderr无噪声" 1 1
fi
reset_cf17_proc
rc=0; out20=$(
  _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
  tsm_panel_bind_check "$panel19" "$cf19" 2>"$err20"
) || rc=$?
check "第二十轮低危 面板含NUL配置无法判定 rc1" 1 "$rc"
case $out20 in *"面板绑定合规"*) check "第二十轮低危 含NUL面板不报合规" 1 0 ;; *) check "第二十轮低危 含NUL面板不报合规" 1 1 ;; esac
if [[ -s $err20 ]]; then
  check "第二十轮低危 含NUL面板 stderr无噪声" 1 0
else
  check "第二十轮低危 含NUL面板 stderr无噪声" 1 1
fi
unset _TSM_CLOUDFLARED_PROC_FIXTURE

# --- 第二十一轮中危7：顶层键锚点/标签/转义修饰形态 ---
# 合法 YAML 六例此前 panel hits 无命中且可核实、隧道报告
# 标 [正常]：flow 段不剥锚点/标签前缀、转义引号键检测
# 不容忍修饰前缀。全部须降级无法判定（hits rc2）。
cat >"$cf19" <<'EOF'
{&a token: SECRET21TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow锚点token rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十一轮中危7 tunnel_report flow锚点token rc1" 1 "$rc20"
case $out20 in *"[正常]"*) check "第二十一轮中危7 flow锚点token不报正常" 1 0 ;; *) check "第二十一轮中危7 flow锚点token不报正常" 1 1 ;; esac
case $out20 in *SECRET21TOKEN*) check "第二十一轮中危7 不泄露token值" 1 0 ;; *) check "第二十一轮中危7 不泄露token值" 1 1 ;; esac
cat >"$cf19" <<'EOF'
{!!str token: SECRET21TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow标签token rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{? !!str token: SECRET21TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow显式标签token rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{? &a token: SECRET21TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow显式锚点token rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
&a "\u0074oken": SECRET21TOKEN
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第二十一轮中危7 hits块式锚点转义token rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十一轮中危7 tunnel_report块式锚点转义 rc1" 1 "$rc20"
case $out20 in *"[正常]"*) check "第二十一轮中危7 块式锚点转义不报正常" 1 0 ;; *) check "第二十一轮中危7 块式锚点转义不报正常" 1 1 ;; esac
cat >"$cf19" <<'EOF'
{&a "\u0074oken": SECRET21TOKEN, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow锚点转义token rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
!!str "\u0074oken": SECRET21TOKEN
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
check "第二十一轮中危7 hits块式标签转义token rc2" 2 "$(cf19_hits_rc)"
# 同一修法覆盖全部 wanted 键（url/warp-routing/bastion）
cat >"$cf19" <<'EOF'
{&a url: http://127.0.0.1:9999, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow锚点url rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{!!str warp-routing: true, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow标签warp-routing rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
{? &a bastion: true, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow显式锚点bastion rc2" 2 "$(cf19_hits_rc)"
# 修饰键显式关闭不误报：锚点 warp-routing: false 豁免
cat >"$cf19" <<'EOF'
{&a warp-routing: false, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits锚点warp白名单 rc2" 2 "$(cf19_hits_rc)"
# 解析失败的顶层 flow 段无法归类，不静默放弃
cat >"$cf19" <<'EOF'
{my.key: abc, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits flow段解析失败无法归类 rc2" 2 "$(cf19_hits_rc)"
# 正常配置不误报：锚点在值侧、flow 尾逗号
cat >"$cf19" <<'EOF'
{tunnel: &a abc, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}
EOF
check "第二十一轮中危7 hits锚点值侧白名单 rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十一轮中危7 tunnel_report锚点值侧白名单 rc1" 1 "$rc20"
case $out20 in *"白名单"*"[未核实] blog.example.com"*) check "第二十一轮中危7 锚点值侧未核实" 1 1 ;; *) check "第二十一轮中危7 锚点值侧未核实" 1 0 ;; esac
cat >"$cf19" <<'EOF'
{tunnel: abc, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}],}
EOF
check "第二十一轮中危7 hits flow尾逗号白名单 rc2" 2 "$(cf19_hits_rc)"

# --- 第二十一轮中危8：链式代理与 unix socket 身份 ---
panel21=$TSM_STATE/panel21.tsv
# 面板 tailnet + nginx loopback + ingress 指向该代理：
# 代理经隧道公网可达、上游不可见，降级无法判定 rc1
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t8080\tloopback\tnginx\n' >"$panel21"
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://127.0.0.1:8080
  - service: http_status:404
EOF
rc=0; out20=$(tsm_panel_bind_check "$panel21" "$cf19" 2>&1) || rc=$?
check "第二十一轮中危8 面板+loopback代理链式无法判定 rc1" 1 "$rc"
case $out20 in *"无法判定"*"强代理/docker-proxy"*) check "第二十一轮中危8 链式代理明说无法判定" 1 1 ;; *) check "第二十一轮中危8 链式代理明说无法判定" 1 0 ;; esac
case $out20 in *"面板绑定合规"*) check "第二十一轮中危8 链式代理不报合规" 1 0 ;; *) check "第二十一轮中危8 链式代理不报合规" 1 1 ;; esac
# 未发现面板、仅 docker-proxy loopback + ingress 指向
printf 'tcp\t127.0.0.1\t8080\tloopback\tdocker-proxy\n' >"$panel21"
rc=0; out20=$(tsm_panel_bind_check "$panel21" "$cf19" 2>&1) || rc=$?
check "第二十一轮中危8 未发现+docker-proxy链式无法判定 rc1" 1 "$rc"
case $out20 in *"无法判定"*"未发现面板进程"*"强代理/docker-proxy"*) check "第二十一轮中危8 docker-proxy链式明说" 1 1 ;; *) check "第二十一轮中危8 docker-proxy链式明说" 1 0 ;; esac
case $out20 in *"未发现 1Panel 面板监听（未安装或未运行）"*) check "第二十一轮中危8 docker-proxy链式不报干净" 1 0 ;; *) check "第二十一轮中危8 docker-proxy链式不报干净" 1 1 ;; esac
# 正常 ingress 不误报：指向普通应用进程端口（公开应用
# 走隧道是既定架构），nginx loopback 异端口不降级
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t443\tloopback\tnginx\ntcp\t127.0.0.1\t3000\tloopback\tnode\n' >"$panel21"
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://127.0.0.1:3000
  - service: http_status:404
EOF
rc=0; out20=$(tsm_panel_bind_check "$panel21" "$cf19" 2>&1) || rc=$?
check "第二十一轮中危8 ingress指向应用端口不误报 rc0" 0 "$rc"
case $out20 in *"面板绑定合规"*) check "第二十一轮中危8 应用端口报合规" 1 1 ;; *) check "第二十一轮中危8 应用端口报合规" 1 0 ;; esac
# ingress 指向公网主机名同端口不是本地目标，不降级
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t8080\tloopback\tnginx\n' >"$panel21"
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://app.example.com:8080
  - service: http_status:404
EOF
rc=0; tsm_panel_bind_check "$panel21" "$cf19" >/dev/null 2>&1 || rc=$?
check "第二十一轮中危8 ingress公网主机同端口不降级 rc0" 0 "$rc"
# unix socket 路径含 1panel：面板校验警告 rc2
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: unix:/run/1panel.sock
  - service: http_status:404
EOF
rc=0; out20=$(tsm_panel_bind_check "$panel19" "$cf19" 2>&1) || rc=$?
check "第二十一轮中危8 unix 1panel面板警告 rc2" 2 "$rc"
case $out20 in *"警告"*"unix socket 路径含 1panel"*) check "第二十一轮中危8 unix 1panel明说警告" 1 1 ;; *) check "第二十一轮中危8 unix 1panel明说警告" 1 0 ;; esac
case $out20 in *"面板绑定合规"*) check "第二十一轮中危8 unix 1panel不报合规" 1 0 ;; *) check "第二十一轮中危8 unix 1panel不报合规" 1 1 ;; esac
cf20_report
check "第二十一轮中危8 tunnel_report unix 1panel rc2" 2 "$rc20"
case $out20 in *"[正常] app.example.com"*) check "第二十一轮中危8 unix 1panel不报正常" 1 0 ;; *) check "第二十一轮中危8 unix 1panel不报正常" 1 1 ;; esac
# 未发现面板 + unix 1panel ingress 同样警告 rc2
printf 'tcp\t127.0.0.1\t20241\tloopback\tcloudflared\n' >"$panel21"
rc=0; out20=$(tsm_panel_bind_check "$panel21" "$cf19" 2>&1) || rc=$?
check "第二十一轮中危8 未发现+unix 1panel警告 rc2" 2 "$rc"
case $out20 in *"警告"*"未发现面板进程"*) check "第二十一轮中危8 未发现+unix 1panel明说" 1 1 ;; *) check "第二十一轮中危8 未发现+unix 1panel明说" 1 0 ;; esac
# unix socket 路径含 vaultwarden/bitwarden：隧道报告警告
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: unix:/run/vaultwarden.sock
  - service: http_status:404
EOF
cf20_report
check "第二十一轮中危8 tunnel_report unix vaultwarden rc2" 2 "$rc20"
case $out20 in *"[警告] app.example.com"*"Vaultwarden"*) check "第二十一轮中危8 unix vaultwarden明说警告" 1 1 ;; *) check "第二十一轮中危8 unix vaultwarden明说警告" 1 0 ;; esac
case $out20 in *"[正常] app.example.com"*) check "第二十一轮中危8 unix vaultwarden不报正常" 1 0 ;; *) check "第二十一轮中危8 unix vaultwarden不报正常" 1 1 ;; esac
cat >"$cf19" <<'EOF'
ingress:
  - service: unix:/run/bitwarden.sock
EOF
cf20_report
check "第二十一轮中危8 tunnel_report catch-all unix bitwarden rc2" 2 "$rc20"
# 普通 unix socket 应用不误报（panel21 无 cloudflared
# 监听证据，绑定不降级，单看 unix 身份判定）
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel21"
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: unix:/run/blog.sock
  - service: http_status:404
EOF
rc=0; out20=$(tsm_panel_bind_check "$panel21" "$cf19" 2>&1) || rc=$?
check "第二十一轮中危8 unix普通应用面板不误报 rc0" 0 "$rc"
cf20_report
check "第二十一轮中危8 tunnel_report unix普通应用 rc0" 0 "$rc20"
case $out20 in *"[正常] app.example.com"*) check "第二十一轮中危8 unix普通应用报正常" 1 1 ;; *) check "第二十一轮中危8 unix普通应用报正常" 1 0 ;; esac

# --- 第二十一轮低危：service hello-world 连字符形态 ---
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: hello-world
  - service: http_status:404
EOF
check "第二十一轮低危 hits service hello-world rc2" 2 "$(cf19_hits_rc)"
cf20_report
check "第二十一轮低危 tunnel_report hello-world rc1" 1 "$rc20"
case $out20 in *"[正常]"*) check "第二十一轮低危 hello-world不报正常" 1 0 ;; *) check "第二十一轮低危 hello-world不报正常" 1 1 ;; esac

# --- 第二十一轮低危：denylist 补 gh/doctl/fly/
# deploy_key/wg0.conf/keyfile/age-identity.txt ---
for child_name in gh doctl fly .fly prod-gh my-doctl-data \
                  fly-data deploy_key deploy_key.pub \
                  prod-deploy_key wg0.conf wg1.conf.bak \
                  my-wg0.conf keyfile key-file \
                  age-identity.txt prod-age-identity.txt; do
  wd21=$(webdav_fixture_dir)
  : >"$wd21/$child_name"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd21" ) >/dev/null 2>&1 || rc=$?
  check "第二十一轮低危 denylist子项拒绝 [$child_name]" 1 "$rc"
done
for bad_dir in /srv/gh/webdav /srv/doctl/webdav \
               /srv/.fly/webdav /srv/deploy_key/webdav \
               /srv/wg0.conf/webdav /srv/keyfile/webdav \
               /srv/age-identity.txt/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$bad_dir" ) >/dev/null 2>&1 || rc=$?
  check "第二十一轮低危 denylist路径段拒绝 [$bad_dir]" 1 "$rc"
done
wd21=$(webdav_fixture_dir)
touch -- "$wd21/butterfly.txt" "$wd21/right.txt" "$wd21/high.txt" \
  "$wd21/deploy-keyboard.txt" "$wd21/keyfiles.txt"
rc=0; ( tsm_webdav_dir_scan_ok "$wd21" ) >/dev/null 2>&1 || rc=$?
check "第二十一轮低危 denylist无害名放行" 0 "$rc"
for ok_dir in /srv/butterfly/webdav /srv/high/webdav \
              /srv/right/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$ok_dir" ) >/dev/null 2>&1 || rc=$?
  check "第二十一轮低危 denylist无害路径段放行 [$ok_dir]" 0 "$rc"
done

# --- 第二十二轮中危10：强代理名单补 clash/mihomo/ssh/
# autossh/nps/npc 等，链式代理两分支同判 ---
panel22=$TSM_STATE/panel22.tsv
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://127.0.0.1:8080
  - service: http_status:404
EOF
# ingress 指向 loopback 强代理端口：面板已发现与未发现
# 两分支均无法判定 rc1（此前 clash/ssh 等 rc0 假干净）。
# sing-box/xray/v2ray/trojan/hysteria/frpc 此前已在名单，
# 一并回归同口径。
for proxy22 in clash clash-meta mihomo ssh autossh nps npc \
               ssserver sslocal trojan-go sing-box xray \
               v2ray trojan hysteria frpc Clash SSH; do
  printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t8080\tloopback\t%s\n' \
    "$proxy22" >"$panel22"
  rc=0; out20=$(tsm_panel_bind_check "$panel22" "$cf19" 2>&1) || rc=$?
  check "第二十二轮中危10 面板+loopback强代理链式无法判定 rc1 [$proxy22]" 1 "$rc"
  case $out20 in *"面板绑定合规"*) check "第二十二轮中危10 链式不报合规 [$proxy22]" 1 0 ;; *) check "第二十二轮中危10 链式不报合规 [$proxy22]" 1 1 ;; esac
  printf 'tcp\t127.0.0.1\t8080\tloopback\t%s\n' "$proxy22" >"$panel22"
  rc=0; out20=$(tsm_panel_bind_check "$panel22" "$cf19" 2>&1) || rc=$?
  check "第二十二轮中危10 未发现+loopback强代理链式无法判定 rc1 [$proxy22]" 1 "$rc"
  case $out20 in *"未发现 1Panel 面板监听（未安装或未运行）"*) check "第二十二轮中危10 未发现链式不报干净 [$proxy22]" 1 0 ;; *) check "第二十二轮中危10 未发现链式不报干净 [$proxy22]" 1 1 ;; esac
done
# 非管理网监听同判：未发现面板 + 公网 clash/ssh 无法判定
for proxy22 in clash mihomo ssh autossh nps; do
  printf 'tcp\t0.0.0.0\t7890\twildcard\t%s\n' "$proxy22" >"$panel22"
  rc=0; tsm_panel_bind_check "$panel22" "$cf19" >/dev/null 2>&1 || rc=$?
  check "第二十二轮中危10 未发现+公网强代理无法判定 rc1 [$proxy22]" 1 "$rc"
done
# ssh 与 sshd 区分：正常 sshd/sshd-session 监听不误判为
# 代理，ingress 指向其端口不触发链式降级
for sshd22 in sshd sshd-session; do
  printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t8080\tloopback\t%s\n' \
    "$sshd22" >"$panel22"
  rc=0; out20=$(tsm_panel_bind_check "$panel22" "$cf19" 2>&1) || rc=$?
  check "第二十二轮中危10 $sshd22不误判代理 rc0" 0 "$rc"
  case $out20 in *"面板绑定合规"*) check "第二十二轮中危10 $sshd22报合规" 1 1 ;; *) check "第二十二轮中危10 $sshd22报合规" 1 0 ;; esac
done
printf 'tcp\t0.0.0.0\t22\twildcard\tsshd\n' >"$panel22"
rc=0; tsm_panel_bind_check "$panel22" "$cf19" >/dev/null 2>&1 || rc=$?
check "第二十二轮中危10 未发现+sshd公网不算强代理 rc0" 0 "$rc"
# loopback 强代理但 ingress 指向异端口应用：不降级
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: http://127.0.0.1:3000
  - service: http_status:404
EOF
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\ntcp\t127.0.0.1\t8080\tloopback\tclash\ntcp\t127.0.0.1\t3000\tloopback\tnode\n' >"$panel22"
rc=0; tsm_panel_bind_check "$panel22" "$cf19" >/dev/null 2>&1 || rc=$?
check "第二十二轮中危10 ingress异端口不误报 rc0" 0 "$rc"

# --- 第二十二轮低危：unix socket 变体 1-panel.sock/
# vw.sock 身份判定 ---
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel22"
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: unix:/run/1-panel.sock
  - service: http_status:404
EOF
rc=0; out20=$(tsm_panel_bind_check "$panel22" "$cf19" 2>&1) || rc=$?
check "第二十二轮低危 unix 1-panel面板警告 rc2" 2 "$rc"
case $out20 in *"警告"*"unix socket 路径含 1panel/1-panel"*) check "第二十二轮低危 unix 1-panel明说警告" 1 1 ;; *) check "第二十二轮低危 unix 1-panel明说警告" 1 0 ;; esac
cf20_report
check "第二十二轮低危 tunnel_report unix 1-panel rc2" 2 "$rc20"
case $out20 in *"[正常] app.example.com"*) check "第二十二轮低危 unix 1-panel不报正常" 1 0 ;; *) check "第二十二轮低危 unix 1-panel不报正常" 1 1 ;; esac
# 未发现面板 + 1-panel socket 同样警告；catch-all 变体
printf 'tcp\t127.0.0.1\t3000\tloopback\tnode\n' >"$panel22"
rc=0; out20=$(tsm_panel_bind_check "$panel22" "$cf19" 2>&1) || rc=$?
check "第二十二轮低危 未发现+unix 1-panel警告 rc2" 2 "$rc"
cat >"$cf19" <<'EOF'
ingress:
  - service: unix:/run/1_panel.sock
EOF
cf20_report
check "第二十二轮低危 tunnel_report catch-all unix 1_panel rc2" 2 "$rc20"
# vw.sock/bw.sock 缩写身份：隧道报告警告
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: unix:/run/vw.sock
  - service: http_status:404
EOF
cf20_report
check "第二十二轮低危 tunnel_report unix vw rc2" 2 "$rc20"
case $out20 in *"[警告] app.example.com"*"Vaultwarden"*) check "第二十二轮低危 unix vw明说警告" 1 1 ;; *) check "第二十二轮低危 unix vw明说警告" 1 0 ;; esac
case $out20 in *"[正常] app.example.com"*) check "第二十二轮低危 unix vw不报正常" 1 0 ;; *) check "第二十二轮低危 unix vw不报正常" 1 1 ;; esac
cat >"$cf19" <<'EOF'
ingress:
  - service: unix:/run/my-bw.sock
EOF
cf20_report
check "第二十二轮低危 tunnel_report catch-all unix my-bw rc2" 2 "$rc20"
# 无害 socket 名不误报：preview/dev-web 含字母序列、
# 21-panel 非 1/panel 相邻、panel 单独出现
printf 'tcp\t100.101.102.103\t9999\ttailnet\t1panel\n' >"$panel22"
for sock22 in preview dev-web 21-panel panel blog; do
  cat >"$cf19" <<EOF
ingress:
  - hostname: app.example.com
    service: unix:/run/$sock22.sock
  - service: http_status:404
EOF
  rc=0; tsm_panel_bind_check "$panel22" "$cf19" >/dev/null 2>&1 || rc=$?
  check "第二十二轮低危 unix无害socket面板不误报 rc0 [$sock22]" 0 "$rc"
  cf20_report
  check "第二十二轮低危 tunnel_report unix无害socket rc0 [$sock22]" 0 "$rc20"
done

# --- 第二十二轮低危：denylist 补 api-key/auth.json/
# clash/mihomo 段名 ---
for child_name in api-key api-key.txt prod-api-key api_keys.json \
                  apikey.txt my-apikey auth.json prod-auth.json \
                  auth.json.bak clash mihomo clash-config \
                  my-clash .clash clash.yaml; do
  wd22=$(webdav_fixture_dir)
  : >"$wd22/$child_name"
  rc=0; ( tsm_webdav_dir_scan_ok "$wd22" ) >/dev/null 2>&1 || rc=$?
  check "第二十二轮低危 denylist子项拒绝 [$child_name]" 1 "$rc"
done
for bad_dir in /srv/api-key/webdav /srv/auth.json/webdav \
               /srv/clash/webdav /srv/mihomo/webdav \
               /srv/prod-clash/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$bad_dir" ) >/dev/null 2>&1 || rc=$?
  check "第二十二轮低危 denylist路径段拒绝 [$bad_dir]" 1 "$rc"
done
wd22=$(webdav_fixture_dir)
touch -- "$wd22/api-keyboard.txt" "$wd22/author.json" \
  "$wd22/clashroyale.txt" "$wd22/authors.json"
rc=0; ( tsm_webdav_dir_scan_ok "$wd22" ) >/dev/null 2>&1 || rc=$?
check "第二十二轮低危 denylist无害名放行" 0 "$rc"
for ok_dir in /srv/clashroyale/webdav /srv/author/webdav; do
  rc=0; ( tsm_webdav_dir_ok "$ok_dir" ) >/dev/null 2>&1 || rc=$?
  check "第二十二轮低危 denylist无害路径段放行 [$ok_dir]" 0 "$rc"
done

# --- 第二十三轮中危 3：unix-socket 三形态同 --url ---
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
  - service: http_status:404
EOF
for us_arg in "--unix-socket /run/1panel.sock" \
              "--unix-socket=/run/1panel.sock" \
              "-unix-socket /run/x.sock" "--unix-socket="; do
  # shellcheck disable=SC2086
  cf19_panel_case cloudflared tunnel run --config "$cf19" $us_arg
  check "第二十三轮3 cmdline $us_arg 无法判定 rc1" 1 "$rc"
  case $out19 in *"面板绑定合规"*) check "第二十三轮3 $us_arg 不报合规" 1 0 ;; *) check "第二十三轮3 $us_arg 不报合规" 1 1 ;; esac
done
cf19_panel_case cloudflared tunnel run --config "$cf19" --unix-socket
check "第二十三轮3 cmdline --unix-socket缺值 rc1" 1 "$rc"
cf19_panel_case cloudflared --unix-socket /run/x.sock tunnel run \
  --config "$cf19"
check "第二十三轮3 cmdline tunnel前--unix-socket rc1" 1 "$rc"
# 取值位置的 --unix-socket 是 --logfile 的值，不误报
cf19_panel_case cloudflared tunnel run --logfile --unix-socket \
  --config "$cf19"
check "第二十三轮3 取值位置--unix-socket绑定 rc0" 0 "$rc"
# environ 三形态 + 布尔 false 豁免 + 空值不触发
for env23 in "TUNNEL_UNIX_SOCKET=/run/1panel.sock" \
             "TUNNEL_BASTION=true" "TUNNEL_HELLO_WORLD=true" \
             "TUNNEL_HOSTNAME=panel.example.com"; do
  reset_cf17_proc
  make_cf17_proc 101 cloudflared tunnel run --config "$cf19"
  printf '%s\0' "$env23" >"$cf17_proc/101/environ"
  rc=0; out19=$(
    _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
    tsm_panel_bind_check "$panel19" "$cf19" 2>&1
  ) || rc=$?
  check "第二十三轮3 environ $env23 无法判定 rc1" 1 "$rc"
done
for env23 in "TUNNEL_BASTION=false" "TUNNEL_HELLO_WORLD=0" \
             "TUNNEL_UNIX_SOCKET="; do
  reset_cf17_proc
  make_cf17_proc 101 cloudflared tunnel run --config "$cf19"
  printf '%s\0' "$env23" >"$cf17_proc/101/environ"
  rc=0; out19=$(
    _TSM_CLOUDFLARED_PROC_FIXTURE=$cf17_proc
    tsm_panel_bind_check "$panel19" "$cf19" 2>&1
  ) || rc=$?
  check "第二十三轮3 environ $env23 不误报 rc0" 0 "$rc"
done
# 顶层 unix-socket:/hostname: 键与 ingress 并存降级
for top23 in "unix-socket: /run/1panel.sock" \
             '"unix-socket": /run/x.sock' \
             "Unix-Socket: /run/x.sock" \
             "unix-socket: false" \
             "hostname: panel.example.com"; do
  printf '%s\ningress:\n  - hostname: blog.example.com\n    service: http://blog:2368\n  - service: http_status:404\n' \
    "$top23" >"$cf19"
  check "第二十三轮3 hits顶层[$top23] rc2" 2 "$(cf19_hits_rc)"
  cf20_report
  check "第二十三轮3 report顶层[$top23] rc1" 1 "$rc20"
  case $out20 in *"[正常]"*) check "第二十三轮3 顶层[$top23]不报正常" 1 0 ;; *) check "第二十三轮3 顶层[$top23]不报正常" 1 1 ;; esac
done
printf 'unix-socket:\n  /run/x.sock\ningress:\n  - hostname: blog.example.com\n    service: http://blog:2368\n  - service: http_status:404\n' >"$cf19"
check "第二十三轮3 hits顶层unix-socket换行值 rc2" 2 "$(cf19_hits_rc)"
printf '{unix-socket: /run/x.sock, ingress: [{hostname: blog.example.com, service: http://blog:2368}, {service: http_status:404}]}\n' >"$cf19"
check "第二十三轮3 hits flow顶层unix-socket rc2" 2 "$(cf19_hits_rc)"
printf 'unix-socket: null\ningress:\n  - hostname: blog.example.com\n    service: http://blog:2368\n  - service: http_status:404\n' >"$cf19"
check "第二十三轮3 hits顶层unix-socket未知键白名单 rc2" 2 "$(cf19_hits_rc)"
# originRequest proxyType: socks 同 --socks5 降级
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
    originRequest:
      proxyType: socks
  - service: http_status:404
EOF
check "第二十三轮3 hits proxyType socks rc2" 2 "$(cf19_hits_rc)"
cat >"$cf19" <<'EOF'
ingress:
  - hostname: blog.example.com
    service: http://blog:2368
    originRequest:
      proxyType: ""
  - service: http_status:404
EOF
check "第二十三轮3 hits proxyType空不降级 rc1" 1 "$(cf19_hits_rc)"
# service unix+tls: 身份判定同 unix:
cat >"$cf19" <<'EOF'
ingress:
  - hostname: app.example.com
    service: unix+tls:/run/vaultwarden.sock
  - service: http_status:404
EOF
cf20_report
check "第二十三轮3 report unix+tls vaultwarden rc2" 2 "$rc20"

exit $fail
