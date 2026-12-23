#!/usr/bin/env bash
# 第五十七轮回归：第56轮复审0高1中
# （整段剥离引入 block scalar 内容未闭合
# 引号误杀：内容行冒号+空白置 scalar_start，
# 引号误开永不闭合，keys=[unclassified]
# 四门拒绝）。全部 stub fixture，不碰真机。
cd "$(dirname "$0")/.." || exit 1
source tests/tunnel-fixture.sh || exit 1
source tests/tunnel-forms.sh || exit 1

ING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
TAIL='  - service: http_status:404\n'

# --- M-1′ originRequest 内 block scalar ---
# 头形态（|/>/chomping/显式缩进/注释尾随/
# 锚点标签前缀/引号键/锚点键）× 内容形态
# （未闭合单双引号/模式合并 hostname 字样/
# # 行/括号/空行/缩进变化/先配对后未闭合/
# 日志式两行/行首未闭合）× 任意层级。
origin_good=(
  "originRequest:\n  note: |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: >\n    key: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |-\n    - key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |+\n    {key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: >-\n    2026-01-01 \"start\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |2\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: >2-\n    key: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |-2\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: | # comment \"x\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: &a |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: !tag >\n    key: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: &a !tag |-\n    proxyType: socks\n    bastionMode: true\n    <<: *a\n    hostname: panel.example.com\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: !tag &a >\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: !<tag:x> |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  \"note\": |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  &a note: |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    a: \"paired\" b: 'paired' don't\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    \"unclosed at line start\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    'unclosed at line start\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    # proxyType: socks \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    { [ ( key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n\n    key: \"unclosed\n\n    more: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    a: \"ok\"\n    b: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"unclosed\n      deeper: 'unclosed\n    more text\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  tls:\n    note: |\n      key: \"unclosed\n    noTLSVerify: true\n$ING$TAIL"
  "originRequest:\n  x:\n    y:\n      note: >\n        key: 'unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note:\n    |\n    key: \"unclosed\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n  tls: {note: \"a # b\", connectTimeout: 30s}\n$ING$TAIL"
  "originRequest:\n  note: |\n    # first content\n      key: \"unclosed\n    proxyType: socks\n  connectTimeout: 30s\n$ING$TAIL"
)
run_clean "M-1′ origin block" 'tunnel: 1111\n' \
  "${origin_good[@]}"

# --- 顶层/他段 block scalar ---
top_good=(
  "note: |\n  key: \"unclosed\n$ING$TAIL"
  "note: >\n  key: 'unclosed\n$ING$TAIL"
  "note: |-\n  - key: \"unclosed\n$ING$TAIL"
  "note: |2\n  key: \"unclosed\n$ING$TAIL"
  "note: >2- # c\n  key: \"unclosed\n$ING$TAIL"
  "note: &a !tag | # c\n  url: http://localhost:9999\n  token: x\n  proxyType: socks\n  hostname: panel.example.com\n$ING$TAIL"
  "note: |\n\n  # comment \"x\n  {key: \"unclosed\n\n$ING$TAIL"
  "other:\n  note: |\n    key: \"unclosed\n$ING$TAIL"
  "defaults: &a\n  note: |\n    key: \"unclosed\n$ING$TAIL"
  "warp-routing:\n  note: |\n    key: \"unclosed\n  enabled: false\n$ING$TAIL"
  "$ING$TAIL"'note: |\n  key: "unclosed\n'
  "note:\n  |\n  key: \"unclosed\n$ING$TAIL"
  "note: |\n  a: \"ok\"\n  b: 'unclosed\ncredentials-file: /tmp/x.json\n$ING$TAIL"
)
run_clean "M-1′ 顶层 block" 'tunnel: 1111\n' \
  "${top_good[@]}"

# --- 条目内 block scalar：仅 unsup=0 ---
entry_good=(
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: |\n      key: \"unclosed\n$TAIL"
  "ingress:\n  - note: |\n      key: \"unclosed\n    hostname: blog.example.com\n    service: http://localhost:3000\n$TAIL"
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: >2-\n      key: 'unclosed\n$TAIL"'credentials-file: /tmp/x.json\n'
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: &a !tag | # c\n      proxyType: socks\n      hostname: panel.example.com\n$TAIL"
  "$ING    originRequest:\n      note: |\n        key: \"unclosed\n      connectTimeout: 30s\n$TAIL"
  "$ING    originRequest:\n      tls:\n        note: >\n          key: 'unclosed\n      connectTimeout: 30s\n$TAIL"
  "$ING    originRequest: {connectTimeout: 30s}\n    note: |\n      key: \"unclosed\n$TAIL"
)
run_clean "M-1′ 条目 block" 'tunnel: 1111\n' \
  "${entry_good[@]}"
# hostname 计数/路由解析不提升 block 内容
reset_base
printf 'tunnel: 1111\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: |\n      hostname: panel.example.com\n      service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1′ 条目 block 路由不提升" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
reset_base

# --- 防反向藏匿：block 后真危险内容 ---
reject_forms=(
  "originRequest:\n  note: |\n    key: \"literal\n  tls: {note: \"a # b\", proxyType: socks}\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n  tls: {note: \"a # b\", bastionMode: true}\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: >\n    key: 'literal\n  bastionMode: true\n$ING$TAIL"
  "note: |\n  key: \"literal\nurl: http://localhost:3000\n$ING$TAIL"
  "note: |\n  key: \"literal\ntoken: x\n$ING$TAIL"
  "$ING    originRequest:\n      note: |\n        key: \"literal\n      proxyType: socks\n$TAIL"
  "originRequest:\n  note: |x\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |2x\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |-foo\n  bastionMode: true\n$ING$TAIL"
  "originRequest:\n  note: |0\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |10\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: >+-\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: &a |x\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |\n  proxyType: socks\n$ING$TAIL"
  "note: |\nkey: \"unclosed\n$ING$TAIL"
  "originRequest:\n  note: |2\n   proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |\n      key: \"literal\n    proxyType: socks\n$ING$TAIL"
  "originRequest: {note: |, proxyType: socks}\n$ING$TAIL"
  "originRequest: {note: |\n  key: \"unclosed\n, proxyType: socks}\n$ING$TAIL"
  "$ING    originRequest: {note: |, bastionMode: true}\n$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n  <<: *a\n$ING$TAIL"
  "originRequest:\n  note: |\n  tls:\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\n# comment\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: |\n    key: \"literal\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n      proxyType: socks\n$TAIL"
)
run_forms "M-1′ 防藏匿" 'tunnel: 1111\n' \
  "${reject_forms[@]}"
reject_root=(
  '{note: |, url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {note: |, proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1′ 防藏匿 flow根" '' "${reject_root[@]}"

# block 后管理路由面板命中（分类器/top_keys
# 干净亦不得假干净）
reset_base
printf 'tunnel: 1111\nnote: |\n  key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1′ block后管理路由"
reset_base
printf 'tunnel: 1111\noriginRequest:\n  note: |\n    key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1′ origin block后管理路由"
reset_base
printf 'tunnel: 1111\ningress:\n  - hostname: blog.example.com\n    note: |\n      key: "literal\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1′ 条目 block后管理服务"
check "M-1′ 条目 block后管理服务 unsup" 0 \
  "$(unsupported_rc)"
reset_base

# --- setup 面板扫描同口径 ---
panel_good=(
  'note: |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'note: >2- # c\n  key: "unclosed\nserver:\n  port: 18080\n'
  'note: &a |\n  port: 9999\nserver:\n  port: 18080\n'
  'note: !tag |-\n  key: '\''unclosed\nserver:\n  port: 18080\n'
  'other:\n  note: |\n    key: "unclosed\nserver:\n  port: 18080\n'
  'other:\n  - note: |\n      key: "unclosed\n    name: x\nserver:\n  port: 18080\n'
  'note: |\n\n  # x "unclosed\n    deeper\n  more\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "面板 block正向$form_no 端口采信" "18080" \
    "$(tsm_setup_panel_config_ports)"
  check "面板 block正向$form_no 无作废原因" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
panel_bad=(
  'note: |x\n  key: "unclosed\nserver:\n  port: 18080\n'
  'note: |\n    x\n  port: 18081\nserver:\n  port: 18080\n'
  'other: {note: |, port: 18081}\nserver:\n  port: 18080\n'
  'server:\n  note: |\n    key: "unclosed\n  port: 18080\n'
)
form_no=0
for form in "${panel_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "面板 block防藏匿$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "面板 block防藏匿$form_no reason" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
done
reset_base

# --- 改写门/config 回读/add 正向 ---
reset_base
printf 'tunnel: 1111\nnote: |\n  key: "unclosed\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
_tsm_cf_ingress_top_key_problem "$TSM_CLOUDFLARED_CONF" \
  >/dev/null 2>&1; rc=$?
check "改写门 顶层 block 白名单问题" 0 "$rc"
tsm_cf_config_tunnel >/dev/null 2>&1; rc=$?
check "config回读 block后白名单拒绝" 1 "$((rc != 0))"
printf 'yes\nno\n' | \
  tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
check "add 顶层 block 白名单拒绝" 1 "$((rc != 0))"
case $(cat "$TSM_CLOUDFLARED_CONF") in
  *shop.example.com*) check "add 拒绝 shop 未写入" 1 0 ;;
  *) check "add 拒绝 shop 未写入" 1 1 ;;
esac
has "add 拒绝 block 内容保留" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" 'key: "unclosed'
reset_base
printf 'tunnel: 1111\noriginRequest:\n  note: |\n    proxyType: socks\n    key: "unclosed\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
printf 'yes\nno\n' | \
  tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
check "add origin block 白名单拒绝" 1 "$((rc != 0))"
has "add 拒绝 origin block 内容保留" \
  "$(cat "$TSM_CLOUDFLARED_CONF")" 'proxyType: socks'
reset_base
printf 'note: |\n  key: "unclosed\ntunnel: 1111\ningress:\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
tsm_cf_config_tunnel >/dev/null 2>&1; rc=$?
check "config回读 block在 tunnel 前白名单拒绝" 1 "$((rc != 0))"
reset_base

tunnel_test_finish
