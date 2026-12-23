#!/usr/bin/env bash
# 第五十八轮回归：第57轮复审0高1中
# （origin 扫描器 block 武装文法落后
# bk_parse：裸头父缩进/序列项键/-头/
# 双 dash/引号点空格冒号键内容模式字样
# 泄漏误报 socks-proxy 四门拒绝）。
# 全部 stub fixture，不碰真机。
cd "$(dirname "$0")/.." || exit 1
source tests/tunnel-fixture.sh || exit 1
source tests/tunnel-forms.sh || exit 1

ING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
TAIL='  - service: http_status:404\n'
C2='  proxyType: socks\n  bastionMode: true\n  <<: *a\n  hostname: panel.example.com\n'
C3='   proxyType: socks\n   bastionMode: true\n   <<: *a\n   hostname: panel.example.com\n'
C4='    proxyType: socks\n    bastionMode: true\n    <<: *a\n    hostname: panel.example.com\n'
C5='     proxyType: socks\n     bastionMode: true\n     <<: *a\n     hostname: panel.example.com\n'
C6='      proxyType: socks\n      bastionMode: true\n      <<: *a\n      hostname: panel.example.com\n'
C7='       proxyType: socks\n       bastionMode: true\n       <<: *a\n       hostname: panel.example.com\n'
C8='        proxyType: socks\n        bastionMode: true\n        <<: *a\n        hostname: panel.example.com\n'
C9='         proxyType: socks\n         bastionMode: true\n         <<: *a\n         hostname: panel.example.com\n'
C10='          proxyType: socks\n          bastionMode: true\n          <<: *a\n          hostname: panel.example.com\n'
C11='           proxyType: socks\n           bastionMode: true\n           <<: *a\n           hostname: panel.example.com\n'
C12='            proxyType: socks\n            bastionMode: true\n            <<: *a\n            hostname: panel.example.com\n'
C14='              proxyType: socks\n              bastionMode: true\n              <<: *a\n              hostname: panel.example.com\n'

# --- 顶层 originRequest：全部头形 ---
top_origin_good=(
  # 键值头 / chomping / 显式数字 / 锚点标签
  "originRequest:\n  note: |\n$C4$ING$TAIL"
  "originRequest:\n  note: >-\n$C4$ING$TAIL"
  "originRequest:\n  note: |+\n$C4$ING$TAIL"
  "originRequest:\n  note: >2-\n$C4$ING$TAIL"
  "originRequest:\n  note: |-2\n$C4$ING$TAIL"
  "originRequest:\n  note: |1\n$C3$ING$TAIL"
  "originRequest:\n  note: &a !tag | # c\n$C4$ING$TAIL"
  "originRequest:\n  &a note: |\n$C4$ING$TAIL"
  # 裸头：父缩进=note 键列，显式数字相对父
  "originRequest:\n  note:\n    |\n$C4  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note:\n    |2\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    |1\n$C3$ING$TAIL"
  "originRequest:\n  note:\n    >-\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  # comment\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note: # comment\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    &a |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    !tag |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    &a !tag >2- # c\n$C4$ING$TAIL"
  "originRequest:\n  note: &a\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note: &a\n    |1\n$C3$ING$TAIL"
  "originRequest:\n  note: !tag\n    |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    &a\n    |\n$C4$ING$TAIL"
  # originRequest 值本身裸头
  "originRequest:\n  |\n$C2$ING$TAIL"
  "originRequest: &a\n  |2\n$C2$ING$TAIL"
  # 序列项键头：父缩进=键列（dash 前缀后）
  "originRequest:\n  notes:\n    - note: |\n$C8  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |2\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |1\n$C7$ING$TAIL"
  "originRequest:\n  notes:\n    - note: &a |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - &a note: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - !tag note: >-\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n        |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n        |2\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: &a\n        |1\n$C7$ING$TAIL"
  # - 头 / 锚点标签 - 头 / 双 dash / 三 dash
  "originRequest:\n  notes:\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - &a |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - !tag >-\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - &a |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - |1\n$C5$ING$TAIL"
  "originRequest:\n  notes:\n    - - |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - - |2\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - - &a |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - - - |\n$C10$ING$TAIL"
  # - 独占行后裸头：父缩进=dash 列
  "originRequest:\n  notes:\n    -\n      |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      |1\n$C5$ING$TAIL"
  "originRequest:\n  notes:\n    - &a\n      |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - &a\n      |1\n$C5$ING$TAIL"
  "originRequest:\n  notes:\n    - -\n        |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - -\n        |1\n$C7$ING$TAIL"
  "originRequest:\n  notes:\n    -\n    # comment\n      |\n$C6$ING$TAIL"
  # 键形：引号空格/点/空格/冒号/flow 中段
  "originRequest:\n  \"my note\": |\n$C4$ING$TAIL"
  "originRequest:\n  'my note': |\n$C4$ING$TAIL"
  "originRequest:\n  my.note: |\n$C4$ING$TAIL"
  "originRequest:\n  my note: |\n$C4$ING$TAIL"
  "originRequest:\n  a:b: |\n$C4$ING$TAIL"
  "originRequest:\n  a{b: |\n$C4$ING$TAIL"
  "originRequest:\n  a,b: |\n$C4$ING$TAIL"
  "originRequest:\n  my note: &a >2-\n$C4$ING$TAIL"
  "originRequest:\n  a:b:\n    |\n$C4$ING$TAIL"
  "originRequest:\n  my note:\n    |1\n$C3$ING$TAIL"
  "originRequest:\n  \"my note\":\n    |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - \"my note\": |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - my.note: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - my note: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - a:b: |\n$C8$ING$TAIL"
  # tls 嵌套：键值/裸头/序列项键/-头/双 dash/键形
  "originRequest:\n  tls:\n    note: |\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    note:\n      |\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    note:\n      |2\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    notes:\n      - note: |\n$C10$ING$TAIL"
  "originRequest:\n  tls:\n    notes:\n      - &a |\n$C8$ING$TAIL"
  "originRequest:\n  tls:\n    notes:\n      - - |\n$C10$ING$TAIL"
  "originRequest:\n  tls:\n    my note: |\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    a:b: >-\n$C6$ING$TAIL"
)
run_clean "M-1 顶层origin头形" 'tunnel: 1111\n' \
  "${top_origin_good[@]}"

# --- 条目 originRequest：同头形（unsup=0 既有） ---
EING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n'
entry_origin_good=(
  "${EING}      note: |\n$C8$TAIL"
  "${EING}      note: >2-\n$C8$TAIL"
  "${EING}      note:\n        |\n$C8$TAIL"
  "${EING}      note:\n        |2\n$C8$TAIL"
  "${EING}      note:\n        |1\n$C7$TAIL"
  "${EING}      note:\n      # comment\n        |\n$C8$TAIL"
  "${EING}      note:\n        &a |\n$C8$TAIL"
  "${EING}      note: &a\n        |\n$C8$TAIL"
  "${EING}      notes:\n        - note: |\n$C12$TAIL"
  "${EING}      notes:\n        - note: |1\n$C11$TAIL"
  "${EING}      notes:\n        - &a note: |\n$C12$TAIL"
  "${EING}      notes:\n        - note: &a |\n$C12$TAIL"
  "${EING}      notes:\n        - |\n$C10$TAIL"
  "${EING}      notes:\n        - &a |\n$C10$TAIL"
  "${EING}      notes:\n        - - |\n$C12$TAIL"
  "${EING}      notes:\n        -\n          |\n$C10$TAIL"
  "${EING}      notes:\n        -\n          |1\n$C9$TAIL"
  "${EING}      \"my note\": |\n$C8$TAIL"
  "${EING}      my.note: |\n$C8$TAIL"
  "${EING}      my note: |\n$C8$TAIL"
  "${EING}      a:b: |\n$C8$TAIL"
  "${EING}      tls:\n        note: |\n$C10$TAIL"
  "${EING}      tls:\n        note:\n          |\n$C10$TAIL"
  "${EING}      tls:\n        notes:\n          - note: |\n$C14$TAIL"
  "${EING}      tls:\n        notes:\n          - &a |\n$C12$TAIL"
  "${EING}      tls:\n        my note: |\n$C10$TAIL"
  # origin 在字段前，block 后 hostname/service
  "ingress:\n  - originRequest:\n      note:\n        |\n$C8    hostname: blog.example.com\n    service: http://localhost:3000\n$TAIL"
  "ingress:\n  - originRequest:\n      notes:\n        - note: |\n$C12    hostname: blog.example.com\n    service: http://localhost:3000\n$TAIL"
)
run_clean "M-1 条目origin头形" 'tunnel: 1111\n' \
  "${entry_origin_good[@]}"
# 条目 origin block 内容不提升为路由
reset_base
printf 'tunnel: 1111\ningress:\n  - originRequest:\n      note:\n        |\n        hostname: panel.example.com\n        service: http://localhost:9999\n    hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
check "M-1 条目origin裸头路由不提升" \
  "blog.example.com	http://localhost:3000" \
  "$(tsm_tunnel_ingress_parse "$TSM_CLOUDFLARED_CONF")"
reset_base

# --- 内容字样逐个 × 代表头形 × 位置 ---
for word in 'proxyType: socks' 'bastionMode: true' \
  '<<: *a' 'hostname: panel.example.com' \
  'key: "unclosed'; do
  reset_base
  printf 'tunnel: 1111\noriginRequest:\n  note:\n    |\n    %s\n%b%b' \
    "$word" "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-1 内容字样顶层裸头[$word]"
  check "M-1 内容字样顶层裸头[$word] unsup白名单拒绝" 0 \
    "$(unsupported_rc)"
  reset_base
  printf 'tunnel: 1111\noriginRequest:\n  notes:\n    - note: |\n        %s\n%b%b' \
    "$word" "$ING" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-1 内容字样顶层seqkey[$word]"
  reset_base
  printf 'tunnel: 1111\n%b      my note: |\n        %s\n%b' \
    "$EING" "$word" "$TAIL" >"$TSM_CLOUDFLARED_CONF"
  clean_form "M-1 内容字样条目空格键[$word]"
  check "M-1 内容字样条目空格键[$word] unsup" 0 \
    "$(unsupported_rc)"
done
reset_base

# --- 顶层（非 origin）键形对齐 bk/parse_kv ---
# 内容含未闭合引号+模式/顶层键字样：整文件
# 剥离与 top_keys 须武装；unsupported 按列 0
# 非生成器键形既有口径拒绝（仅此一项）。
top_key_good=(
  "my note: |\n  key: \"unclosed\n  proxyType: socks\n  url: http://localhost:3000\n$ING$TAIL"
  "my.note: |\n  key: \"unclosed\n$ING$TAIL"
  "\"my note\": |\n  key: \"unclosed\n$ING$TAIL"
)
run_clean "M-1 顶层键形" 'tunnel: 1111\n' \
  "${top_key_good[@]}"
top_key_good2=(
  "a:b: |\n  key: \"unclosed\n  token: x\n$ING$TAIL"
  "notes:\n  - note: |\n      key: \"unclosed\n$ING$TAIL"
  "notes:\n  - - |\n      key: \"unclosed\n$ING$TAIL"
  "note:\n  |\n  key: \"unclosed\n$ING$TAIL"
  "notes:\n  -\n    |1\n   key: \"unclosed\n$ING$TAIL"
)
run_clean "M-1 顶层键形二" 'tunnel: 1111\n' \
  "${top_key_good2[@]}"

# --- 防藏匿：假头后真模式键 ---
reject_forms=(
  "originRequest:\n  note:\n    |x\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n    |0\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |x\n      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |10\n      bastionMode: true\n$ING$TAIL"
  "originRequest:\n  notes:\n    - &a |x\n      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - - |x\n      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  my note: |x\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  a:b: |-foo\n  bastionMode: true\n$ING$TAIL"
  "originRequest:\n  \"my note\": >+-\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      |x\n      proxyType: socks\n$ING$TAIL"
  # 缩进边界真键：与父同缩进/介于父与内容之间
  "originRequest:\n  note:\n    |2\n$C4   proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n    |\n$C4  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |\n$C8      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |2\n$C8       bastionMode: true\n$ING$TAIL"
  "originRequest:\n  notes:\n    - - |2\n$C8      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      |2\n$C6    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  my note: |2\n$C4   proxyType: socks\n$ING$TAIL"
  "${EING}      note:\n        |2\n$C8       proxyType: socks\n$TAIL"
  "${EING}      notes:\n        - note: |\n$C12          proxyType: socks\n$TAIL"
  # block 后真模式键/合并键
  "originRequest:\n  note:\n    |\n$C4  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |\n$C8  bastionMode: true\n$ING$TAIL"
  "originRequest:\n  my note: |\n$C4  <<: *a\n$ING$TAIL"
  "originRequest:\n  notes:\n    - - |\n$C8  proxyType: socks\n$ING$TAIL"
  "${EING}      note:\n        |\n$C8      proxyType: socks\n$TAIL"
  # dedent 注释结束 block 后中间缩进真键
  "originRequest:\n  note:\n    |\n$C4# comment\n    proxyType: socks\n$ING$TAIL"
  # prev-key 不得跨非空值行误武装裸头
  "originRequest:\n  note: foo\n    |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n  other: x\n    |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: foo: |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  my #note: |\n    proxyType: socks\n$ING$TAIL"
  "originRequest:\n  a:b:|\n    proxyType: socks\n$ING$TAIL"
  # flow 内非法 block 头仍拒绝
  "originRequest: {note: |, proxyType: socks}\n$ING$TAIL"
  "originRequest:\n  tls: {note: |, bastionMode: true}\n$ING$TAIL"
  "${EING}      tls: {note: |, proxyType: socks}\n$TAIL"
  "originRequest: {notes: [{note: |, proxyType: socks}]}\n$ING$TAIL"
)
run_forms "M-1 防藏匿" 'tunnel: 1111\n' \
  "${reject_forms[@]}"
reject_root=(
  '{note: |, url: http://localhost:3000, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
  '{originRequest: {note: |, proxyType: socks}, ingress: [{hostname: blog.example.com, service: http://localhost:3000}, {service: http_status:404}]}\n'
)
run_forms "M-1 防藏匿flow根" '' "${reject_root[@]}"

# block 后管理路由面板命中
reset_base
printf 'tunnel: 1111\noriginRequest:\n  note:\n    |\n    key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1 裸头block后管理路由"
reset_base
printf 'tunnel: 1111\noriginRequest:\n  notes:\n    - note: |\n        key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1 seqkey block后管理路由"
reset_base
printf 'tunnel: 1111\nmy note: |\n  key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1 空格键block后管理路由"
reset_base

# --- setup 面板口径：不做同等对齐 ---
# 裸头/点键/空格键/冒号键/双 dash/序列空格键
# 非生成器形态整文件不采信（fail-closed）；
# 序列项键/-头/-锚点头既有武装保持采信。
panel_bad=(
  'note:\n  |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'my.note: |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'my note: |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'a:b: |\n  key: "unclosed\nserver:\n  port: 18080\n'
  'notes:\n  - - |\n      key: "unclosed\nserver:\n  port: 18080\n'
  'notes:\n  - my note: |\n      key: "unclosed\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_bad[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "面板非生成器头形$form_no 整文件不采信" "" \
    "$(tsm_setup_panel_config_ports)"
  has "面板非生成器头形$form_no reason" \
    "$(tsm_setup_panel_config_unrecognized)" "只认生成器形态"
done
panel_good=(
  'notes:\n  - note: |\n      key: "unclosed\nserver:\n  port: 18080\n'
  'notes:\n  - |\n    key: "unclosed\nserver:\n  port: 18080\n'
  'notes:\n  - &a |\n    key: "unclosed\nserver:\n  port: 18080\n'
)
form_no=0
for form in "${panel_good[@]}"; do
  form_no=$((form_no + 1))
  reset_base; panel_stopped
  printf '%b' "$form" >"$TSM_STATE/panel/app.yaml"
  check "面板既有头形$form_no 端口采信" "18080" \
    "$(tsm_setup_panel_config_ports)"
  check "面板既有头形$form_no 无作废原因" "" \
    "$(tsm_setup_panel_config_unrecognized)"
done
reset_base

# --- add 正向：顶层 origin 新头形 + 公开路由 ---
for form in \
  'originRequest:\n  note:\n    |\n    proxyType: socks\n' \
  'originRequest:\n  notes:\n    - note: |\n        proxyType: socks\n' \
  'originRequest:\n  my note: |\n    proxyType: socks\n'; do
  reset_base
  printf 'tunnel: 1111\n%bingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "add origin新头形白名单拒绝[$form]" 1 "$((rc != 0))"
  case $(cat "$TSM_CLOUDFLARED_CONF") in
    *shop.example.com*)
      check "add origin新头形拒绝未写入[$form]" 1 0 ;;
    *) check "add origin新头形拒绝未写入[$form]" 1 1 ;;
  esac
  has "add origin新头形拒绝内容保留[$form]" \
    "$(cat "$TSM_CLOUDFLARED_CONF")" 'proxyType: socks'
done
reset_base

has "文档58 CHANGELOG面板口径" "$(cat CHANGELOG.md)" "面板扫描不做同等对齐"

tunnel_test_finish
