#!/usr/bin/env bash
# 第五十六轮回归：第55轮复审0高3中
# （注释/引号状态机整类：跨行引号闭合行
# # 吞模式键、注释-only 值误杀、平标量
# 中段指示符误开引号）。全部 stub fixture，
# 不碰真机。
# stub fixture，不碰真机。
cd "$(dirname "$0")/.." || exit 1
source tests/tunnel-fixture.sh || exit 1
source tests/tunnel-forms.sh || exit 1

ING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
TAIL='  - service: http_status:404\n'
DEF='defaults: &a {proxyType: socks}\n'

# --- M-1 跨行引号闭合行 # 吞模式键 ---
# 子键层级（tls/caPool/任意嵌套/直属）×
# 引号类型 × 闭合行形态（# 后模式键/合并
# 键/转义键/普通键后模式键/显式键/引号键）
# × 模式键位置（闭合行后/前/同行）× 位置
# （顶层块子树/顶层 flow/条目块子树/flow
# 条目/ingress flow 数组/flow 根）。
m1_forms=(
  "originRequest:\n  tls: {note: \"a\n # b\", proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\", bastionMode: true\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: 'a\n # b', proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  caPool: {note: \"a\n # b\", proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  x: {y: {note: \"a\n # b\", proxyType: socks\n  }}\n$ING$TAIL"
  "originRequest: {note: \"a\n # b\", proxyType: socks\n}\n$ING$TAIL"
  "originRequest: {note: 'a\n # b', bastionMode: true\n}\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\", connectTimeout: 30s, proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {proxyType: socks, note: \"a\n # b\"\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\", proxyType: socks, x: \"c\n # d\"\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\", ? proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\", \"proxyType\": socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: \"a \\\" # b\n # c\", proxyType: socks\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: 'a '' # b\n # c', bastionMode: true\n  }\n$ING$TAIL"
  "$ING    originRequest:\n      tls: {note: \"a\n # b\", proxyType: socks\n      }\n$TAIL"
  "$ING    originRequest: {note: \"a\n # b\", bastionMode: true\n    }\n$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {tls: {note: "a\n # b", proxyType: socks\n}}}, {service: http_status:404}]\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {note: "a\n # b", proxyType: socks\n}}, {service: http_status:404}]\n'
)
run_forms "M-1 跨行引号闭合" 'tunnel: 1111\n' \
  "${m1_forms[@]}"
m1_indirect_forms=(
  "originRequest:\n  tls: {note: \"a\n # b\", <<: *a\n  }\n$ING$TAIL"
  'originRequest:\n  tls: {note: "a\n # b", "proxy\\u0054ype": socks\n  }\n'"$ING$TAIL"
)
run_forms "M-1 闭合行合并转义" "tunnel: 1111\n$DEF" \
  "${m1_indirect_forms[@]}"
m1_root_forms=(
  '{originRequest: {note: "a\n # b", proxyType: socks\n}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {tls: {note: "a\n # b", bastionMode: true\n}}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {note: "a\n # b", proxyType: socks\n}}, {service: http_status:404}]}\n'
)
run_forms "M-1 flow根跨行引号" '' "${m1_root_forms[@]}"

# M-1 防误杀：跨行引号 note 含 # 与模式
# 字样但无真模式键、block scalar 内字样
# 惰性、闭合行只有普通键，均干净。
m1_good_forms=(
  "originRequest:\n  tls: {note: \"a\n # proxyType: socks bastionMode: true\", connectTimeout: 30s\n  }\n$ING$TAIL"
  "originRequest:\n  tls: {note: 'a\n # proxyType: socks', connectTimeout: 30s\n  }\n$ING$TAIL"
  "originRequest: {note: \"a\n # b\", connectTimeout: 30s\n}\n$ING$TAIL"
  "originRequest:\n  note: |\n    # proxyType: socks\n    bastionMode: true\n  connectTimeout: 30s\n$ING$TAIL"
  "$ING    originRequest:\n      note: |\n        # proxyType: socks\n      connectTimeout: 30s\n$TAIL"
  "originRequest:\n  tls: {note: \"a\n # b\"\n  }\n$ING$TAIL"
  "note: \"a\n # b\"\n$ING$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}]\n'
)
run_clean "M-1正向" 'tunnel: 1111\n' "${m1_good_forms[@]}"
m1_good_root=(
  '{originRequest: {note: "a\n # proxyType: socks", connectTimeout: 30s\n}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_clean "M-1正向 flow根" '' "${m1_good_root[@]}"

# --- M-2 注释-only 值误杀残余 ---
# 顶层各键/条目 - 后/条目字段值后/flow 内
# 逗号后注释行，注释-only 按空处理。
m2_good_forms=(
  "ingress: # routes\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "ingress: #routes\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - # route\n    service: http_status:404\n"
  "ingress:\n  - # route\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "ingress: # routes\n  - # first\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - # last\n    service: http_status:404\n"
  "tunnel: # c\ncredentials-file: # c\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "warp-routing: # c\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "originRequest: # c\n  connectTimeout: 30s\ningress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n"
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    note: # c\n    originRequest: # c\n      connectTimeout: # c\n      noTLSVerify: true\n  - service: http_status:404\n"
  "originRequest: {connectTimeout: 30s, # c\n  noTLSVerify: true}\n$ING$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000}, # c\n  {service: http_status:404}]\n'
)
run_clean "M-2正向" 'tunnel: 1111\n' "${m2_good_forms[@]}"
m2_good_root=(
  '{tunnel: x, # c\n  ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {connectTimeout: 30s, # c\n  noTLSVerify: true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_clean "M-2正向 flow根" '' "${m2_good_root[@]}"
# ingress 注释-only 段 unsupported 亦干净
reset_base
printf 'tunnel: 1111\ningress: # routes\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-2 ingress注释 unsupported干净" 1 "$(unsupported_rc)"
reset_base
printf 'tunnel: 1111\ningress:\n  - # route\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-2 条目注释 unsupported白名单拒绝" 0 "$(unsupported_rc)"
reset_base

# M-2 防漏：注释-only 后真危险内容仍检出
reset_base
printf 'tunnel: 1111\ningress: # c\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-2 ingress注释后管理路由"
reset_base
printf 'tunnel: 1111\ningress:\n  - # route\n    hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-2 条目注释后管理路由"
reset_base
m2_reject_forms=(
  "ingress: # c\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n      proxyType: socks\n  - service: http_status:404\n"
  "warp-routing: # c\n  enabled: true\n$ING$TAIL"
  "url: # c\n  http://localhost:3000\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s, # c\n  proxyType: socks}\n$ING$TAIL"
  "ingress:\n  - # route\n    hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest: # c\n      bastionMode: true\n  - service: http_status:404\n"
)
run_forms "M-2防漏" 'tunnel: 1111\n' "${m2_reject_forms[@]}"

# --- M-3 平标量中段指示符误开引号 ---
# 指示符 × 位置（块式平标量中段/flow 内
# 中段/顶层值/条目 origin）× 引号类型：
# 中段引号是字面，# 后模式字样在注释内，
# 不误报。块式变体整类枚举。
m3_block_notes=(
  'a- "b' 'a{ "b' 'a[ "b' 'a, "b' 'a? "b'
  'hello - "x' 'a-"b' 'a:"b' '?foo "b' '-foo "b'
  'a} "b' 'a] "b' 'a& "b' 'a! "b' 'a* "b'
  "a- 'b" "a{ 'b" "hello - 'x" "a:'b"
)
m3_good_forms=()
for _n in "${m3_block_notes[@]}"; do
  m3_good_forms+=("originRequest:\n  note: $_n # , proxyType: socks\n  connectTimeout: 30s\n$ING$TAIL")
done
m3_good_forms+=(
  "originRequest: {note: a- \"b # , proxyType: socks\n}\n$ING$TAIL"
  "originRequest: {note: a:\"b # , proxyType: socks\n}\n$ING$TAIL"
  "originRequest: {note: hello - \"x # , bastionMode: true\n}\n$ING$TAIL"
  "originRequest: {note: a-\"b # , proxyType: socks\n}\n$ING$TAIL"
  "originRequest: {note: a- 'b # , proxyType: socks\n}\n$ING$TAIL"
  "$ING    originRequest:\n      note: a- \"b # , proxyType: socks\n      connectTimeout: 30s\n$TAIL"
  "originRequest: {note: a- \"b # , <<: *a\n}\n$ING$TAIL"
  "$ING    originRequest:\n      note: a- \"b # , <<: *a\n      connectTimeout: 30s\n$TAIL"
  "note: a{ \"b # c\n$ING$TAIL"
  "note: a[ \"b # c\n$ING$TAIL"
  "note: a- \"b # , url: http://localhost:3000\n$ING$TAIL"
)
run_clean "M-3正向" 'tunnel: 1111\n' "${m3_good_forms[@]}"
m3_good_root=(
  '{note: a- "b # , url: http://localhost:3000\n, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{note: a:"b # , token: x\n, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{note: hello - "x # , warp-routing: true\n, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_clean "M-3正向 flow根" '' "${m3_good_root[@]}"
# 顶层平标量中段 { 不吞后续管理路由
reset_base
printf 'tunnel: 1111\nnote: a{ "b # c\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-3 顶层中段括号后管理路由"
reset_base

# M-3 防反向藏匿：真标量起始引号内 # 不
# 剥、注释外真模式键/顶层键仍检出、引号
# 反转藏匿保持拒绝。
m3_reject_forms=(
  'originRequest: {note: "a # b", proxyType: socks}\n'"$ING$TAIL"
  "originRequest: {note: 'a # b', bastionMode: true}\n$ING$TAIL"
  'originRequest: {note: &a "x # y", proxyType: socks}\n'"$ING$TAIL"
  'originRequest: {note: !mytag "x # y", proxyType: socks}\n'"$ING$TAIL"
  "originRequest:\n  note: a- \"b # c\n  proxyType: socks\n$ING$TAIL"
  'originRequest: {note: a- "b", proxyType: socks}\n'"$ING$TAIL"
  "originRequest:\n  - {note: \"a # b\", proxyType: socks}\n$ING$TAIL"
  'originRequest: {? "proxyType": socks}\n'"$ING$TAIL"
  'originRequest: {note: "a, proxyType: socks, b: "c"}\n'"$ING$TAIL"
  "$ING    originRequest: &a{noTLSVerify: true,\n      bastionMode: true}\n$TAIL"
  "$ING    originRequest: !tag{noTLSVerify: true,\n      bastionMode: true}\n$TAIL"
  "$ING    originRequest: !<tag:example.com,2020:foo>{noTLSVerify: true,\n      bastionMode: true}\n$TAIL"
)
run_forms "M-3防藏匿" 'tunnel: 1111\n' \
  "${m3_reject_forms[@]}"
m3_reject_root=(
  '{note: a"b, url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{note: "a # b", url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{a: b"c, url: http://localhost:3000, d: e"f, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  "{a: b'c, token: y, d: e'f, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n"
)
run_forms "M-3防藏匿 flow根" '' "${m3_reject_root[@]}"

# --- 低危：originRequest flow 闭合+注释后
# 缩进 garbage 尾随（非法配置）fail-closed
low_forms=(
  "originRequest: {connectTimeout: 30s} # c\n  garbage\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s}\n  garbage\n$ING$TAIL"
  "originRequest: {\n  connectTimeout: 30s} # c\n  garbage\n$ING$TAIL"
  "$ING    originRequest: {connectTimeout: 30s} # c\n      garbage\n$TAIL"
  "originRequest:\n  tls: {connectTimeout: 30s} # c\n    garbage\n$ING$TAIL"
)
run_forms "低危 flow闭合尾随" 'tunnel: 1111\n' \
  "${low_forms[@]}"
low_good_forms=(
  "originRequest: {connectTimeout: 30s} # c\n$ING$TAIL"
  "originRequest:\n  tls: {connectTimeout: 30s} # c\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note: hello\n    world\n  connectTimeout: 30s\n$ING$TAIL"
)
run_clean "低危正向" 'tunnel: 1111\n' "${low_good_forms[@]}"

tunnel_test_finish
