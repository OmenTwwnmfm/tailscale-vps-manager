#!/usr/bin/env bash
# 第五十一轮回归：第50轮再审计2条中危
# （面板键侧 tab 与 flow port 尾随 tab 被
# [[:space:]] 放行采信、flow_value_depth
# 双前缀/verbatim 标签跨行 flow 漏检）+
# 附带顶层 originRequest bastionMode/
# proxyType 四门（代码注释称顶层可写）。
# 全部 stub fixture，不碰真机。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
source tests/tunnel-fixture.sh || exit 1
source tests/tunnel-forms.sh || exit 1

# --- M-1′ 面板键侧 tab ---
# 键与冒号之间 tab（裸键/引号键/空格后 tab/
# tab 后空格，块式/序列项/flow/list 段/合并键/
# 嵌套 flow port/server 键本身）面板自身不可
# 解析，整文件作废不采信端口，known 为空常见
# 端口 fail-closed 不关。
panel_key_tab_bad=(
  'note\t: test\nserver:\n  port: 18080\n'
  'note \t: test\nserver:\n  port: 18080\n'
  'note\t : test\nserver:\n  port: 18080\n'
  '"note"\t: test\nserver:\n  port: 18080\n'
  "'note' \\t: test\nserver:\n  port: 18080\n"
  'server\t:\n  port: 18080\n'
  'server \t:\n  port: 18080\n'
  'server:\n  port\t: 18080\n'
  'server:\n  port \t: 18080\n'
  'server:\n  "port"\t: 18080\n'
  "server:\n  'port' \\t: 18080\n"
  'server:\n  note\t: test\n  port: 18080\n'
  'other:\n  - name\t: test\nserver:\n  port: 18080\n'
  'other:\n  - "name" \t: test\nserver:\n  port: 18080\n'
  'other: {name\t: test}\nserver:\n  port: 18080\n'
  'other: {name \t: test}\nserver:\n  port: 18080\n'
  'other: {"name"\t: test}\nserver:\n  port: 18080\n'
  "other: {'name' \\t: test}\nserver:\n  port: 18080\n"
  'server: {port\t: 18080}\n'
  'server: {port \t: 18080}\n'
  'server: {"port"\t: 18080}\n'
  'other: [{name\t: test}]\nserver:\n  port: 18080\n'
  'other: [name\t: test]\nserver:\n  port: 18080\n'
  'other:\n  <<\t: {x: 1}\nserver:\n  port: 18080\n'
  'server: {<<\t: {x: 1}, port: 18080}\n'
  'server: {port\t= 18080}\n'
  'server:\n  tls: {port\t: 9999}\n  port: 18080\n'
  'server: {tls: {port\t: 9999}, port: 18080}\n'
  'server: {\tport: 18080}\n'
  'server: {port: 18080,\tnote: test}\n'
)
form_no=0
for form in "${panel_key_tab_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "M-1′ 键侧tab$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "M-1′ 键侧tab$form_no reason只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
  check "M-1′ 键侧tab$form_no known为空" "" \
    "$(tsm_setup_panel_known_ports)"
  check "M-1′ 键侧tab$form_no 常见端口fail-closed" 0 \
    "$(blocked_rc app.example.com 10086)"
done
reset_base

# --- M-1′ flow port 尾随 tab ---
panel_flow_trail_bad=(
  'server: {port: 18080\t}\n'
  'server: {port: 18080 \t}\n'
  'server: {port: 18080\t }\n'
  'server: {port: "18080"\t}\n'
  "server: {port: '18080' \\t}\n"
  'server: {note: test, port: 18080\t}\n'
  'server: {port: 18080\t, note: test}\n'
  'server: {server_port: 18080\t}\n'
  'server: {port:\t18080}\n'
)
form_no=0
for form in "${panel_flow_trail_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "M-1′ flow尾随tab$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "M-1′ flow尾随tab$form_no reason只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
  check "M-1′ flow尾随tab$form_no known为空" "" \
    "$(tsm_setup_panel_known_ports)"
  check "M-1′ flow尾随tab$form_no 常见端口fail-closed" 0 \
    "$(blocked_rc app.example.com 10086)"
done
reset_base

# 正向：键冒号前空格合法、flow 空格合法、
# 引号/block scalar/注释内 tab 不误杀。
panel_good51=(
  'note : test\nserver :\n  port : 18080\n'
  'server:\n  "port" : 18080\n'
  'server: { port : 18080 }\n'
  'server: {port: 18080, note: test }\n'
  'other: {name : test}\nserver:\n  port: 18080\n'
  'note: "a\tb"\nserver:\n  port: 18080\n'
  "note: 'a\\tb'\nserver:\n  port: 18080\n"
  'server: {note: "a\tb", port: 18080}\n'
  'note: |\n  foo\tbar\nserver:\n  port: 18080\n'
  'note: |\n  \tfoo\nserver:\n  port: 18080\n'
  '# a\tb\nserver:\n  port: 18080\n'
  'note: foo # a\tb\nserver:\n  port: 18080\n'
  'server:\n  port: 18080 # a\tb\n'
)
form_no=0
for form in "${panel_good51[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "M-1′ 正向$form_no 仍采信" 18080 \
    "$(tsm_setup_panel_config_ports)"
  check "M-1′ 正向$form_no 无reason" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
reset_base

# --- M-2′ flow_value_depth 双前缀/verbatim ---
# 条目字段 flow 值锚点+标签双属性（两序）、
# verbatim 标签（含逗号 URI）单/双前缀、粘连
# 前缀后 flow，跨行时分类器无法判定四门同
# 口径，且 bastionMode/proxyType 跨行检出
# （top_keys），add 不丢条目。
double_prefix_forms=(
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: &a !tag {noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: !tag &a {noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: &a !<tag:example.com,2020:foo> {noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: !<tag:example.com,2020:foo> &a {noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: !<tag:example.com,2020:foo> {noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - originRequest: &a !tag {noTLSVerify: true,\n      bastionMode: true}\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: &a !tag {noTLSVerify: true,\n      proxyType: socks}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: &a{noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: !tag{noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: !<tag:example.com,2020:foo>{noTLSVerify: true,\n      bastionMode: true}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: &a !tag {x: 1,\n      y: 2}\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: &a !tag [{bastionMode: true},\n      {x: 1}]\n  - service: http_status:404\n'
)
form_no=0
for form in "${double_prefix_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\n%b' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  four_gates_reject "M-2′ 双前缀$form_no"
  if ((form_no == 7)); then
    has "M-2′ 双前缀$form_no proxyType跨行检出" \
      "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")" \
      "socks-proxy"
  elif ((form_no != 11)); then
    has "M-2′ 双前缀$form_no bastionMode跨行检出" \
      "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")" \
      "bastion"
  fi
done
# 双前缀单独占行尾、真值块式续行：模式键检出
prefix_alone_forms=(
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: &a !tag\n      bastionMode: true\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: !<tag:example.com,2020:foo> &a\n      bastionMode: true\n  - service: http_status:404\n'
  'ingress:\n  - originRequest: &a !tag\n      bastionMode: true\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
)
form_no=0
for form in "${prefix_alone_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  has "M-2′ 前缀单独$form_no bastionMode检出" \
    "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")" \
    "bastion"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "M-2′ 前缀单独$form_no 面板交叉无法判定" 2 "$rc"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "M-2′ 前缀单独$form_no 危险门拒绝" 0 "$rc"
done
# 正向：双前缀/verbatim 单行闭合 flow 无模式
# 键不误报分类器/top_keys/面板交叉；双前缀后
# 引号/平标量含 { 不误判 flow 跨行；他段双
# 前缀跨行 flow 惰性不误报。
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
    originRequest: &a !tag {noTLSVerify: true}
  - service: http_status:404
EOF
has "M-2′ 双前缀单行白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
check "M-2′ 正向双前缀单行top_keys干净" "" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
  >/dev/null 2>&1; rc=$?
check "M-2′ 双前缀单行面板白名单无法判定" 2 "$rc"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
    originRequest: !<tag:example.com,2020:foo> {noTLSVerify: true}
  - service: http_status:404
EOF
has "M-2′ verbatim单行白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
check "M-2′ 正向verbatim单行top_keys干净" "" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
    note: &a !tag "{"
  - service: http_status:404
EOF
has "M-2′ 双前缀引号花括号白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
other:
  originRequest: &a !tag {x: 1,
    bastionMode: true}
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
has "M-2′ 他段未知键白名单拒绝" \
  "$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")" \
  "白名单外形态"
check "M-2′ 他段双前缀跨行top_keys干净" "" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
  >/dev/null 2>&1; rc=$?
check "M-2′ 他段双前缀跨行面板白名单无法判定" 2 "$rc"
reset_base

# --- 附带：顶层 originRequest 模式键四门 ---
# proxyType 注释明说顶层与条目内均可写，
# bastionMode 同 struct 顶层默认同口径：
# 块式/flow/跨行/大小写/双前缀/verbatim/
# 前缀单独/flow 根/引号键/键前修饰全形态
# top_keys 检出，no_public/危险/unsupported/
# 面板交叉四门同拒绝，add 文件不变。
top_origin_forms=(
  'originRequest:\n  bastionMode: true\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'originRequest: {bastionMode: true}\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'originRequest: {noTLSVerify: true,\n  bastionMode: true}\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'OriginRequest:\n  bastionMode: true\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'originRequest: &a !tag {noTLSVerify: true,\n  bastionMode: true}\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'originRequest: !<tag:example.com,2020:foo> {bastionMode: true}\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'originRequest: &a !tag\n  bastionMode: true\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  '{originRequest: {bastionMode: true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {noTLSVerify: true,\n  bastionMode: true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '"originRequest":\n  bastionMode: true\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  '&a originRequest:\n  bastionMode: true\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  '&a !tag originRequest:\n  bastionMode: true\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\noriginRequest:\n  bastionMode: true\n'
  'originRequest:\n  proxyType: socks\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
  'originRequest: {noTLSVerify: true,\n  proxyType: socks}\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n'
)
form_no=0
for form in "${top_origin_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\ncredentials-file: /tmp/x.json\n%b' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  # flow 根形态 tunnel: 前置行使其非根，单独处理
  if ((form_no == 8 || form_no == 9)); then
    printf '%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  fi
  if ((form_no >= 14)); then
    has "附带 顶层origin$form_no proxyType检出" \
      "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")" \
      "socks-proxy"
  else
    has "附带 顶层origin$form_no bastionMode检出" \
      "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")" \
      "bastion"
  fi
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "附带 顶层origin$form_no no_public拒绝" 1 \
    "$((rc != 0))"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "附带 顶层origin$form_no 危险门拒绝" 0 "$rc"
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "附带 顶层origin$form_no unsupported拒绝" 0 "$rc"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "附带 顶层origin$form_no 面板交叉无法判定" 2 "$rc"
  before=$(cat "$TSM_CLOUDFLARED_CONF")
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "附带 顶层origin$form_no add拒绝" 1 "$((rc != 0))"
  check "附带 顶层origin$form_no add文件不变" "$before" \
    "$(cat "$TSM_CLOUDFLARED_CONF")"
done
# 顶层 bastionMode + 仅 404：no_public 不假干净
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
originRequest:
  bastionMode: true
ingress:
  - service: http_status:404
EOF
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "附带 顶层bastion仅404 no_public拒绝" 1 "$((rc != 0))"
tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
  >/dev/null 2>&1; rc=$?
check "附带 顶层bastion仅404 unsupported拒绝" 0 "$rc"
tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
  >/dev/null 2>&1; rc=$?
check "附带 顶层bastion仅404 面板交叉无法判定" 2 "$rc"
# 正向：顶层 originRequest 无模式键/false
# 不误报，no_public/unsupported/面板干净；
# 他段嵌套 originRequest 惰性不误报。
reset_base
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
originRequest:
  noTLSVerify: true
  bastionMode: false
ingress:
  - service: http_status:404
EOF
check "附带 正向顶层origin无模式top_keys干净" "" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
check "附带 正向顶层origin无模式no_public" 0 "$rc"
tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
  >/dev/null 2>&1; rc=$?
check "附带 正向顶层origin无模式unsupported干净" 1 "$rc"
tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
  >/dev/null 2>&1; rc=$?
check "附带 正向顶层origin无模式面板可核实" 1 "$rc"
cat >"$TSM_CLOUDFLARED_CONF" <<'EOF'
tunnel: 1111
other:
  originRequest:
    bastionMode: true
ingress:
  - hostname: blog.example.com
    service: http://localhost:3000
  - service: http_status:404
EOF
check "附带 他段origin惰性top_keys干净" "" \
  "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
  >/dev/null 2>&1; rc=$?
check "附带 他段origin面板白名单无法判定" 2 "$rc"
reset_base

tunnel_test_finish
