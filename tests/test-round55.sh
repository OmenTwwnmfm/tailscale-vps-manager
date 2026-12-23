#!/usr/bin/env bash
# 第五十五轮回归：第54轮复审0高2中
# （跨行 flow 缓冲注释处理同根：合并键/
# 显式键分行/转义键 token 间注释漏检，
# 引号内 # 被行式剥离截断同类）。全部
# stub fixture，不碰真机。
cd "$(dirname "$0")/.." || exit 1
source tests/tunnel-fixture.sh || exit 1
source tests/tunnel-forms.sh || exit 1

ING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
TAIL='  - service: http_status:404\n'
DEF='defaults: &a {proxyType: socks}\n'

# --- M-1′′ 合并键注释形 ---
# ?/修饰/<< 与冒号之间注释（? 后、修饰后、
# 修饰间、<< 后、冒号前独立行、值前、闭合
# 前）× 注释形态（# 后无空格/制表符/CRLF/
# 含引号括号冒号字样）：顶层 origin 跨行
# flow、嵌套 tls、第二字段、块式子树 tls、
# 条目内、flow 条目、flow 根同口径拒绝。
m1_forms=(
  "originRequest: {?<< # c\n  : *a}\n$ING$TAIL"
  "originRequest: {? << # c\n  : *a}\n$ING$TAIL"
  "originRequest: {? &b << # c\n  : *a}\n$ING$TAIL"
  "originRequest: {? !mytag << # c\n  : *a}\n$ING$TAIL"
  "originRequest: {?<<\n  # c\n  : *a}\n$ING$TAIL"
  "originRequest: {? # c\n  <<: *a}\n$ING$TAIL"
  "originRequest: {? &b # c\n  <<: *a}\n$ING$TAIL"
  "originRequest: {? &b # c\n  !mytag << # c\n  : *a}\n$ING$TAIL"
  "originRequest: {?<< #c\n  : *a}\n$ING$TAIL"
  "originRequest: {?<< #\tc\n  : *a}\n$ING$TAIL"
  "originRequest: {?<< # c\r\n  : *a}\n$ING$TAIL"
  'originRequest: {?<< # " } : proxyType: socks\n  : *a}\n'"$ING$TAIL"
  "originRequest: {?<<: # c\n  *a}\n$ING$TAIL"
  "originRequest: {?<<: *a # c\n  }\n$ING$TAIL"
  "originRequest: {tls: {?<< # c\n    : *a}}\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s, x: {?<< # c\n    : *a}}\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s, ?<< # c\n    : *a}\n$ING$TAIL"
  "originRequest:\n  tls: {?<< # c\n    : *a}\n$ING$TAIL"
  "originRequest:\n  tls: # c\n    {?<< # c\n      : *a}\n$ING$TAIL"
  "$ING    originRequest: {?<< # c\n      : *a}\n$TAIL"
  "$ING    originRequest:\n      tls: {?<< # c\n        : *a}\n$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {?<< # c\n    : *a}}, {service: http_status:404}]\n'
  "originRequest:\n  ? << # c\n  : *a\n$ING$TAIL"
)
run_forms "M-1′′ 合并注释" "tunnel: 1111\n$DEF" \
  "${m1_forms[@]}"
m1_root_forms=(
  '{originRequest: {?<< # c\n    : *a}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{defaults: &a {proxyType: socks}, ?<< # c\n    : *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ # c\n  originRequest: {?<< # c\n    : *a}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1′′ flow根合并注释" '' "${m1_root_forms[@]}"

# --- M-2′′ 显式键分行注释形 ---
# ?/修饰与键之间、键与冒号之间注释 ×
# proxyType/bastionMode/普通字段/转义键，
# 顶层/嵌套/第二字段/块式子树/条目/flow
# 条目/flow 根同口径整段无法判定。
m2_forms=(
  "originRequest: {? # c\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? &b # c\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? !mytag # c\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? &b # c\n  !mytag proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? !mytag # c\n  &b bastionMode\n  : true}\n$ING$TAIL"
  "originRequest: {? # c\n  bastionMode\n  : true}\n$ING$TAIL"
  "originRequest: {? # c\n  connectTimeout\n  : 30s}\n$ING$TAIL"
  "originRequest: {? proxyType\n  # c\n  : socks}\n$ING$TAIL"
  "originRequest: {? proxyType # c\n  : socks}\n$ING$TAIL"
  'originRequest: {? "proxy\\u0054ype" # c\n  : socks}\n'"$ING$TAIL"
  'originRequest: {? # c\n  "proxy\\u0054ype": socks}\n'"$ING$TAIL"
  'originRequest: {? &b # c\n  "proxy\\u0054ype"\n  : socks}\n'"$ING$TAIL"
  "originRequest: {?#c\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? #\tc\n  proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {? # c\r\n  proxyType\r\n  : socks}\n$ING$TAIL"
  'originRequest: {? # " } : bastionMode: true\n  proxyType\n  : socks}\n'"$ING$TAIL"
  "originRequest: {connectTimeout: 30s, ? # c\n    proxyType\n    : socks}\n$ING$TAIL"
  "originRequest: {tls: {? # c\n    proxyType\n    : socks}}\n$ING$TAIL"
  "originRequest:\n  tls: {? # c\n    bastionMode\n    : true}\n$ING$TAIL"
  "$ING    originRequest: {? # c\n      proxyType\n      : socks}\n$TAIL"
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {? # c\n    proxyType\n    : socks}}, {service: http_status:404}]\n'
  "originRequest: {proxyType: # c\n  socks}\n$ING$TAIL"
  "originRequest: {bastionMode: # c\n  true}\n$ING$TAIL"
  "originRequest: {? proxyType: socks # c\n  }\n$ING$TAIL"
)
run_forms "M-2′′ 分行注释" 'tunnel: 1111\n' \
  "${m2_forms[@]}"
m2_root_forms=(
  '{originRequest: {? # c\n    proxyType\n    : socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{? # c\n  originRequest\n  : {proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-2′′ flow根分行注释" '' "${m2_root_forms[@]}"
# originRequest 键本身值前注释：值在续行
# （flow/块式/别名），顶层与条目同口径。
m2_value_forms=(
  "originRequest: # c\n  {proxyType: socks}\n$ING$TAIL"
  "originRequest: #c\n  proxyType: socks\n$ING$TAIL"
  "originRequest: # c\n  *a\n$ING$TAIL"
  "$ING    originRequest: # c\n      {proxyType: socks}\n$TAIL"
  "$ING    originRequest: # c\n      proxyType: socks\n$TAIL"
)
run_forms "M-2′′ origin值前注释" "tunnel: 1111\n$DEF" \
  "${m2_value_forms[@]}"

# --- 同根：引号内 # 不得截断后续检测 ---
# note 引号值含 " # " 后跟模式键/顶层键，
# 行式注释剥离引号感知后仍检出拒绝。
hash_quote_forms=(
  'originRequest: {note: "a # b", proxyType: socks}\n'"$ING$TAIL"
  "originRequest: {note: 'a # b', bastionMode: true}\n$ING$TAIL"
  'originRequest: {note: "a \\" # b", proxyType: socks}\n'"$ING$TAIL"
  "originRequest: {note: 'a '' # b', proxyType: socks}\n$ING$TAIL"
  'originRequest:\n  note: "a # b"\n  proxyType: socks\n'"$ING$TAIL"
)
run_forms "同根 引号#后模式" 'tunnel: 1111\n' \
  "${hash_quote_forms[@]}"
hash_root_forms=(
  '{note: "a # b", url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{note: "a # b", originRequest: {proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "同根 flow根引号#" '' "${hash_root_forms[@]}"

# --- 低危顺手：修饰+? 非法形 ---
low_forms=(
  "originRequest:\n  &b ? <<: *a\n$ING$TAIL"
  "originRequest:\n  !mytag ? <<: *a\n$ING$TAIL"
  "&b ? originRequest: {proxyType: socks}\n$ING$TAIL"
  "!mytag ? originRequest: {proxyType: socks}\n$ING$TAIL"
  "&b ? <<: *a\n$ING$TAIL"
  "$ING    originRequest:\n      &b ? <<: *a\n$TAIL"
)
run_forms "低危 修饰问号" "tunnel: 1111\n$DEF" \
  "${low_forms[@]}"

# --- 防误杀对照 ---
# 引号值含 #、平标量 URL fragment、正常
# 跨行 origin 带行尾/整行注释、注释内模式
# 字样、平标量撇号+注释，均干净可核实。
good_forms=(
  'originRequest: {note: "a # b", proxyType: direct}\n'"$ING$TAIL"
  "originRequest: {note: 'a # b', connectTimeout: 30s}\n$ING$TAIL"
  'ingress:\n  - {hostname: "blog # x.example.com", service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: "http://localhost:3000/ #frag"}\n  - service: http_status:404\n'
  "ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000/#frag}\n  - service: http_status:404\n"
  "ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000/path#frag}\n  - service: http_status:404\n"
  "originRequest: {note: http://example.com/#frag, connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: {\n  connectTimeout: 30s # timeout\n  }\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s, # timeout\n  noTLSVerify: true}\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s # timeout\n  , noTLSVerify: true}\n$ING$TAIL"
  "originRequest:\n  connectTimeout: 30s # timeout\n$ING$TAIL"
  "originRequest: {\n  # proxyType: socks\n  connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: {connectTimeout: 30s # proxyType: socks\n  }\n$ING$TAIL"
  'originRequest: {note: "proxyType: socks # x", connectTimeout: 30s}\n'"$ING$TAIL"
  "originRequest: {note: don't # comment\n  , connectTimeout: 30s}\n$ING$TAIL"
  "originRequest: # c\n  connectTimeout: 30s\n$ING$TAIL"
  "originRequest: {tls: {connectTimeout: 30s # timeout\n    }}\n$ING$TAIL"
)
run_clean "正向" 'tunnel: 1111\n' "${good_forms[@]}"
good_root_forms=(
  '{note: "a # b", ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ # comment, } "\n  ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_clean "正向 flow根" '' "${good_root_forms[@]}"

tunnel_test_finish
