#!/usr/bin/env bash
# 第五十三轮回归：第52轮复审0高2中2低
# （flow 条目显式键 originRequest/合并键；
# origin 子树模式键显式键分行与转义键；
# 面板 C1/U+FFFE/U+FFFF/无效 UTF-8 整
# 文件作废；非法锚点名/序列显式合并分行/
# flow 闭合尾随垃圾 fail-closed）。
# 全部 stub fixture，不碰真机。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
source tests/tunnel-fixture.sh || exit 1
source tests/tunnel-forms.sh || exit 1

ING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
TAIL='  - service: http_status:404\n'

# --- M-1 flow 条目显式键 originRequest/合并 ---
m1_forms=(
  'ingress:\n  - {? originRequest : *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {? << : *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress: [{? originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n'
  'ingress: [{? <<: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n'
  'ingress:\n  - {?originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {?<<: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, ? originRequest: *a}\n  - service: http_status:404\n'
  'ingress:\n  - {? originRequest: {<<: *a}, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {? originRequest: {proxyType: socks}, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {? originRequest: {bastionMode: true}, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {? &b originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
)
run_forms "M-1 flow条目显式" 'tunnel: 1111\n' "${m1_forms[@]}"
m1_root_forms=(
  '{ingress: [{? originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ingress: [{? <<: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  # 对照已挡：flow 根显式键 originRequest
  '{? originRequest : *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1 flow根显式" '' "${m1_root_forms[@]}"
# 对照已挡：块式条目显式键分行、flow 条目
# 锚点/标签键 originRequest
m1_blocked_forms=(
  "$ING    ? originRequest\n    : *a\n$TAIL"
  'ingress:\n  - {&b originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {!tag originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
)
run_forms "M-1 对照已挡" 'tunnel: 1111\n' "${m1_blocked_forms[@]}"
# 显式键 path/可见 originRequest：unsupported
# 认显式键形态拒绝，分类器/面板不误报
reset_base
printf 'tunnel: 1111\ningress:\n  - {? path: /x, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1 显式path unsupported拒绝" 0 "$(unsupported_rc)"
clean_form "M-1 显式path"
reset_base
printf 'tunnel: 1111\ningress:\n  - {? originRequest: {noTLSVerify: true}, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1 显式origin可见 unsupported拒绝" 0 "$(unsupported_rc)"
clean_form "M-1 显式origin可见"
reset_base
printf 'tunnel: 1111\ningress: [{?path: /x, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1 显式path无空格 unsupported拒绝" 0 "$(unsupported_rc)"
clean_form "M-1 显式path无空格"
# 正向：值含 ?（URL query/引号）不误剥误杀；
# 显式键 hostname/service 正常解析
m1_good_forms=(
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000/?x=1&y=2}\n  - service: http_status:404\n'
  'ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000/path?next=/a?b\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: "blog.example.com", service: "http://localhost:3000/?a=b"}\n  - service: http_status:404\n'
  'ingress:\n  - {? hostname: blog.example.com, ? service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress:\n  - {hostname: "blog?.example.com", service: http://localhost:3000}\n  - service: http_status:404\n'
)
form_no=0
for form in "${m1_good_forms[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  expected=outside
  if ((form_no == 2)); then expected=inside; fi
  clean_form "M-1 正向$form_no" "$expected"
done
reset_base
printf 'tunnel: 1111\ningress:\n  - {? hostname: blog.example.com, ? service: http://localhost:3000/?x=1}\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
has "M-1 显式键路由解析" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")" \
  "blog.example.com"
reset_base

# --- M-2 origin 子树显式键分行（模式键） ---
m2_entry_split=(
  "$ING    originRequest:\n      ? proxyType\n      : socks\n$TAIL"
  "$ING    originRequest:\n      ? proxyType\n      : *a\n$TAIL"
  "$ING    originRequest:\n      ? proxyType\n      :\n$TAIL"
  "$ING    originRequest:\n      ? bastionMode\n      : true\n$TAIL"
  "$ING    originRequest:\n      ? bastionMode\n      : *a\n$TAIL"
  "$ING    originRequest:\n      ? bastionMode\n      :\n$TAIL"
)
run_forms "M-2 条目显式分行" 'tunnel: 1111\n' "${m2_entry_split[@]}"
m2_top_split=(
  "originRequest:\n  ? proxyType\n  : socks\n$ING$TAIL"
  "originRequest:\n  ? proxyType\n  :\n$ING$TAIL"
  "originRequest:\n  ? bastionMode\n  : true\n$ING$TAIL"
  "originRequest:\n  ? bastionMode\n  : *a\n$ING$TAIL"
  "originRequest: {? proxyType\n  : socks}\n$ING$TAIL"
  "originRequest: {\n  ? bastionMode\n  : true}\n$ING$TAIL"
  "$ING    originRequest:\n      list:\n        - ? proxyType\n          : socks\n$TAIL"
)
run_forms "M-2 顶层显式分行" 'tunnel: 1111\n' "${m2_top_split[@]}"
m2_root_split=(
  '{originRequest: {? proxyType\n  : socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-2 flow根显式分行" '' "${m2_root_split[@]}"
# --- M-2 origin 子树转义键（模式键） ---
# 注意：printf %b 会把 \u0054 展开成 T，须
# 双写反斜杠让文件里留下字面转义序列。
m2_entry_esc=(
  "$ING"'    originRequest:\n      "proxy\\u0054ype": socks\n'"$TAIL"
  "$ING"'    originRequest:\n      "proxy\\u0054ype": *a\n'"$TAIL"
  "$ING"'    originRequest:\n      "bastion\\u004dode": true\n'"$TAIL"
  "$ING"'    originRequest: {"proxy\\u0054ype": socks}\n'"$TAIL"
  "$ING"'    originRequest: {"bastion\\u004dode": true}\n'"$TAIL"
  "$ING"'    originRequest:\n      tls:\n        "proxy\\u0054ype": socks\n'"$TAIL"
)
run_forms "M-2 条目转义键" 'tunnel: 1111\n' "${m2_entry_esc[@]}"
m2_top_esc=(
  'originRequest:\n  "proxy\\u0054ype": socks\n'"$ING$TAIL"
  'originRequest:\n  "proxy\\u0054ype": *a\n'"$ING$TAIL"
  'originRequest:\n  "bastion\\u004dode": true\n'"$ING$TAIL"
  'originRequest: {"proxy\\u0054ype": socks}\n'"$ING$TAIL"
  'originRequest: {"bastion\\u004dode": true}\n'"$ING$TAIL"
  'originRequest:\n  "proxy\\x54ype": socks\n'"$ING$TAIL"
)
run_forms "M-2 顶层转义键" 'tunnel: 1111\n' "${m2_top_esc[@]}"
m2_flow_esc=(
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000, originRequest: {"proxy\\u0054ype": socks}}\n  - service: http_status:404\n'
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {"bastion\\u004dode": true}}, {service: http_status:404}]\n'
)
run_forms "M-2 flow转义键" 'tunnel: 1111\n' "${m2_flow_esc[@]}"
m2_root_esc=(
  '{originRequest: {"proxy\\u0054ype": socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000, originRequest: {"proxy\\u0054ype": socks}}, {service: http_status:404}]}\n'
)
run_forms "M-2 flow根转义键" '' "${m2_root_esc[@]}"
# 对照已挡：显式键同行、引号键、锚点键空值
# 跨行、转义 originRequest 键本身
m2_blocked=(
  "$ING    originRequest:\n      ? proxyType : *a\n$TAIL"
  "$ING    originRequest:\n      \"proxyType\": *a\n$TAIL"
  "$ING    originRequest:\n      &x proxyType:\n        socks\n$TAIL"
  "$ING"'    "origin\\u0052equest": *a\n'"$TAIL"
  'originRequest:\n  ? bastionMode : true\n'"$ING$TAIL"
  '"origin\\u0052equest": *a\n'"$ING$TAIL"
)
run_forms "M-2 对照已挡" 'tunnel: 1111\n' "${m2_blocked[@]}"
# 正向：正常 origin 子树不打标记
m2_good=(
  "$ING    originRequest:\n      proxyType: \"\"\n      connectTimeout: 30s\n      noTLSVerify: true\n$TAIL"
  "originRequest:\n  proxyType: http\n  connectTimeout: 30s\n$ING$TAIL"
  "$ING    originRequest: {connectTimeout: 30s, noTLSVerify: true}\n$TAIL"
  "originRequest: {proxyType: \"\", bastionMode: false}\n$ING$TAIL"
  "$ING    originRequest:\n      note: \"proxyType: socks\"\n$TAIL"
  "originRequest:\n  bastionMode: false\n  connectTimeout: 30s\n$ING$TAIL"
)
form_no=0
for form in "${m2_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  case $form_no in
    1|2|6) expected=inside ;;
    *) expected=outside ;;
  esac
  clean_form "M-2 正向$form_no" "$expected"
done
reset_base

# --- L-1 面板 C1/非字符/无效 UTF-8 ---
# 真实字节构造（printf 八进制转义）：C1
# U+0080/U+0085(NEL)/U+009F、U+FFFE/
# U+FFFF、LS/PS、\xff、裸续字节、overlong、
# 代理区编码、超范围、截断序列，整文件
# 作废+reason，known 为空 fail-closed 不关。
panel_utf8_bad=(
  'note: a\302\200b\nserver:\n  port: 18080\n'
  'note: a\302\205b\nserver:\n  port: 18080\n'
  'note: a\302\237b\nserver:\n  port: 18080\n'
  '# a\302\205b\nserver:\n  port: 18080\n'
  'note: "a\302\237b"\nserver:\n  port: 18080\n'
  'note: |\n  a\302\200b\nserver:\n  port: 18080\n'
  'note: a\357\277\276b\nserver:\n  port: 18080\n'
  'note: a\357\277\277b\nserver:\n  port: 18080\n'
  'note: a\342\200\250b\nserver:\n  port: 18080\n'
  'note: a\342\200\251b\nserver:\n  port: 18080\n'
  'note: a\377b\nserver:\n  port: 18080\n'
  'note: a\200b\nserver:\n  port: 18080\n'
  'note: a\300\257b\nserver:\n  port: 18080\n'
  'note: a\301\277b\nserver:\n  port: 18080\n'
  'note: a\340\200\257b\nserver:\n  port: 18080\n'
  'note: a\355\240\200b\nserver:\n  port: 18080\n'
  'note: a\364\220\200\200b\nserver:\n  port: 18080\n'
  'note: a\365\200\200\200b\nserver:\n  port: 18080\n'
  'note: a\344\270\nserver:\n  port: 18080\n'
  'server:\n  port: 18080\nnote: a\344'
  'server:\n  port: 18080 # a\377b\n'
  'server: {note: "a\302\205b", port: 18080}\n'
)
form_no=0
for form in "${panel_utf8_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "L-1 坏字节$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "L-1 坏字节$form_no reason只认生成器" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
  check "L-1 坏字节$form_no known为空" "" \
    "$(tsm_setup_panel_known_ports)"
  check "L-1 坏字节$form_no 常见端口fail-closed" 0 \
    "$(blocked_rc app.example.com 10086)"
done
# 多文件任一坏整集作废（两序）
reset_base; panel_stopped
printf 'server:\n  port: 18080\n' >"$TSM_STATE/panel/good.yaml"
printf 'note: a\302\205b\nserver:\n  port: 18081\n' \
  >"$TSM_STATE/panel/bad.yaml"
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/good.yaml:$TSM_STATE/panel/bad.yaml
check "L-1 多文件好坏整集作废" "" "$(tsm_setup_panel_config_ports)"
export TSM_SETUP_PANEL_CONF_FILES=$TSM_STATE/panel/bad.yaml:$TSM_STATE/panel/good.yaml
check "L-1 多文件坏好整集作废" "" "$(tsm_setup_panel_config_ports)"
rm -f "$TSM_STATE/panel/good.yaml" "$TSM_STATE/panel/bad.yaml"
# 正向：中文/emoji/NBSP/U+FFFD/省略号/
# 文件头与中间 BOM/CRLF 不误杀
panel_utf8_good=(
  '# 中文注释\nserver:\n  port: 18080\n'
  'note: "中文 \360\237\230\200"\nserver:\n  port: 18080\n'
  'note: "a\302\240b"\nserver:\n  port: 18080\n'
  'note: "a\357\277\275b"\nserver:\n  port: 18080\n'
  'note: "a\342\200\246b"\nserver:\n  port: 18080\n'
  '\357\273\277server:\n  port: 18080\n'
  'note: a\357\273\277b\nserver:\n  port: 18080\n'
  'note: test\n\357\273\277server:\n  port: 18080\n'
  'server:\r\n  port: 18080\r\n'
)
form_no=0
for form in "${panel_utf8_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "L-1 正向$form_no 仍采信" 18080 \
    "$(tsm_setup_panel_config_ports)"
  check "L-1 正向$form_no 无reason" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
reset_base
panel_stopped
printf 'server:\n  port: 18080\n' >"$TSM_STATE/panel/app.yaml"
check "L-1 分段字节流不漏判" "" "$(
  od() { printf '194 128\n'; sleep 0.05; printf '10\n'; }
  tsm_setup_panel_config_ports
)"
rc=0
(od() { return 2; }; _panel_utf8_bad "$TSM_STATE/panel/app.yaml") || rc=$?
check "L-1 字节读取失败不采信" 0 "$rc"
rc=0
(awk() { return 2; }; _panel_utf8_bad "$TSM_STATE/panel/app.yaml") || rc=$?
check "L-1 字节校验失败不采信" 0 "$rc"
reset_base

# --- L-2 非法锚点名（origin 相关形态） ---
l2_anchor_forms=(
  "originRequest: &b.x *a\n$ING$TAIL"
  "$ING    originRequest: &b.x *a\n$TAIL"
  "originRequest: &b.x\n  proxyType: socks\n$ING$TAIL"
  "$ING    originRequest: &b.x\n      proxyType: socks\n$TAIL"
  "originRequest: &b.x\n  noTLSVerify: true\n$ING$TAIL"
  "$ING    originRequest:\n      &b.x <<: *a\n$TAIL"
  "originRequest:\n  &b.x <<: *a\n$ING$TAIL"
  'ingress:\n  - {&b.x originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}\n  - service: http_status:404\n'
  'ingress: [{&b.x originRequest: *a, hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]\n'
  "originRequest: &b*x *a\n$ING$TAIL"
  "originRequest: !tag &b.x *a\n$ING$TAIL"
  "originRequest: &b.x !tag *a\n$ING$TAIL"
  "$ING    originRequest:\n      &b.x proxyType: socks\n$TAIL"
  "&b.x originRequest: *a\n$ING$TAIL"
  "$ING    originRequest: &b.x {noTLSVerify: true}\n$TAIL"
)
run_forms "L-2 非法锚点" 'tunnel: 1111\n' "${l2_anchor_forms[@]}"
# 非 ASCII 锚点名（go-yaml 只许 [A-Za-z0-9_-]）
reset_base
printf 'tunnel: 1111\noriginRequest: &锚点 *a\n%b%b' \
  "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
four_gates_reject_indirect "L-2 非ASCII锚点"
l2_root_anchor=(
  '{&b.x originRequest: *a, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{&b.x originRequest: {noTLSVerify: true}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "L-2 flow根非法锚点" '' "${l2_root_anchor[@]}"
# --- L-2 origin 子树序列显式合并 ---
l2_seq_merge=(
  "$ING    originRequest:\n      list:\n        - ? <<\n          : *a\n$TAIL"
  "$ING    originRequest:\n      list:\n        - ? <<: *a\n$TAIL"
  "originRequest:\n  list:\n    - ? <<\n      : *a\n$ING$TAIL"
)
run_forms "L-2 序列显式合并" 'tunnel: 1111\n' "${l2_seq_merge[@]}"
# --- L-2 flow 闭合后尾随垃圾 ---
l2_trailing_root=(
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}garbage\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]} garbage\n'
  '{ingress: [{hostname: blog.example.com, service: http://localhost:3000},\n  {service: http_status:404}]}garbage\n'
  '&a {ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}garbage\n'
)
run_forms "L-2 flow根尾随" '' "${l2_trailing_root[@]}"
l2_trailing_forms=(
  'ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]garbage\n'
  'ingress:\n  - {hostname: blog.example.com, service: http://localhost:3000}garbage\n  - service: http_status:404\n'
)
run_forms "L-2 flow尾随" 'tunnel: 1111\n' "${l2_trailing_forms[@]}"
# 正向：合法锚点名/尾随注释不误杀
l2_good=(
  "$ING    originRequest: &b {noTLSVerify: true}\n$TAIL"
  "originRequest: &my-anchor_1\n  connectTimeout: 30s\n$ING$TAIL"
  "$ING    originRequest: &my-anchor_1\n      connectTimeout: 30s\n$TAIL"
  "$ING    originRequest:\n      note: &b hello\n$TAIL"
)
form_no=0
for form in "${l2_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base
  printf 'tunnel: 1111\n%b' "$form" >"$TSM_CLOUDFLARED_CONF"
  clean_form "L-2 正向$form_no"
done
reset_base
printf '{ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]} # comment\n' \
  >"$TSM_CLOUDFLARED_CONF"
clean_form "L-2 flow根尾随注释"
reset_base
printf 'tunnel: 1111\ningress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}] # comment\n' \
  >"$TSM_CLOUDFLARED_CONF"
clean_form "L-2 ingress flow尾随注释"
check "L-2 ingress flow尾随注释 unsupported白名单拒绝" 0 \
  "$(unsupported_rc)"
reset_base

tunnel_test_finish
