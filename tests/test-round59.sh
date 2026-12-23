#!/usr/bin/env bash
# 第五十九轮回归：第58轮复审0高2中，
# 同根于 block 武装上下文判定——M-1 裸头
# 与 prev-key 同列合法形态误杀；M-2 非空
# 标量后更深缩进头形无上下文守卫假干净
# +add 可写；联动 A15 伪空值键同列裸头、
# 低危双锚点独占行后裸头。全部 stub。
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
C10='          proxyType: socks\n          bastionMode: true\n          <<: *a\n          hostname: panel.example.com\n'
C12='            proxyType: socks\n            bastionMode: true\n            <<: *a\n            hostname: panel.example.com\n'
EING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n'

# --- M-1 顶层 origin：裸头与 prev-key 同列 ---
m1_top_good=(
  "originRequest:\n  note:\n  |\n$C4  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  note:\n  |1\n$C3$ING$TAIL"
  "originRequest:\n  note:\n  |2\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  >-\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  &a |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  !tag |\n$C4$ING$TAIL"
  "originRequest:\n  note: # comment\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n  # comment\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n\n  |\n$C4$ING$TAIL"
  # seqkey 空值后同列裸头（键列 6）
  "originRequest:\n  notes:\n    - note:\n      |2\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n      |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n      |1\n$C7$ING$TAIL"
  # - 独占行后同列裸头（dash 列 4）
  "originRequest:\n  notes:\n    -\n    |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    -\n    |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - &a\n    |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - -\n      |2\n$C8$ING$TAIL"
  # 锚点/标签独占行后同列裸头
  "originRequest:\n  note:\n    &a\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    !tag\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    &a !tag\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    !tag &a\n  |1\n$C3$ING$TAIL"
  "originRequest:\n  note: &a\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note: &a !tag\n  |\n$C4$ING$TAIL"
  # tls 嵌套同列
  "originRequest:\n  tls:\n    note:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  tls:\n    note:\n    |1\n$C5$ING$TAIL"
)
run_clean "M-1 顶层origin同列裸头" 'tunnel: 1111\n' \
  "${m1_top_good[@]}"
# originRequest 值本身同列裸头（列 0 裸头
# unsupported 按非生成器顶层形态拒绝）
m1_top_good2=(
  "originRequest:\n|\n$C2$ING$TAIL"
  "originRequest:\n|2\n$C2$ING$TAIL"
)
run_clean "M-1 origin同列裸头列0" 'tunnel: 1111\n' \
  "${m1_top_good2[@]}"

# --- M-1 条目 origin：同列裸头（unsup=0 既有） ---
m1_entry_good=(
  "${EING}      note:\n      |\n$C8$TAIL"
  "${EING}      note:\n      |1\n$C7$TAIL"
  "${EING}      note:\n      |2\n$C8$TAIL"
  "${EING}      notes:\n        - note:\n          |2\n$C12$TAIL"
  "${EING}      notes:\n        -\n        |2\n$C10$TAIL"
  "${EING}      note:\n        &a\n      |\n$C8$TAIL"
  "${EING}      note: &a\n      |\n$C8$TAIL"
  "ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n    |\n$C6$TAIL"
  "${EING}      tls:\n        note:\n        |\n$C10$TAIL"
)
run_clean "M-1 条目origin同列裸头" 'tunnel: 1111\n' \
  "${m1_entry_good[@]}"

# --- M-1 顶层非 origin：同列裸头未闭合引号 ---
m1_top_key_good=(
  "notes:\n  - note:\n    |2\n      key: \"unclosed\n$ING$TAIL"
  "notes:\n  -\n  |2\n    key: \"unclosed\n$ING$TAIL"
)
run_clean "M-1 顶层非origin同列裸头" 'tunnel: 1111\n' \
  "${m1_top_key_good[@]}"
m1_top_key_good2=(
  "note:\n|\n  key: \"unclosed\n$ING$TAIL"
  "note:\n|1\n key: \"unclosed\n$ING$TAIL"
  "note:\n|2\n  key: \"unclosed\n$ING$TAIL"
  "note:\n  &a\n|\n  key: \"unclosed\n$ING$TAIL"
)
run_clean "M-1 顶层非origin同列裸头列0" 'tunnel: 1111\n' \
  "${m1_top_key_good2[@]}"

# 同列武装后真兄弟键/中间列键仍检出
m1_reject=(
  "originRequest:\n  note:\n  |\n$C4  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n  |2\n$C4   proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note:\n  |1\n$C3  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n      |2\n$C8      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    -\n    |2\n$C6  proxyType: socks\n$ING$TAIL"
  "${EING}      note:\n      |\n$C8      proxyType: socks\n$TAIL"
  "originRequest:\n  note:\n  |\n$C4  <<: *a\n$ING$TAIL"
)
run_forms "M-1 同列后真键" 'tunnel: 1111\n' "${m1_reject[@]}"

# 同列裸头 block 后管理路由面板命中
reset_base
printf 'tunnel: 1111\noriginRequest:\n  note:\n  |\n    key: "literal\ningress:\n  - hostname: panel.example.com\n    service: http://localhost:9999\n  - service: http_status:404\n' \
  >"$TSM_CLOUDFLARED_CONF"
panel_hit_form "M-1 同列裸头block后管理路由"
reset_base

# --- M-2 顶层 origin：非空 plain 后更深头形整类 ---
m2_heads=(
  "originRequest:\n  note: foo\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    my note: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    my.note: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    \"my note\": |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    'my note': |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    a:b: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    &a other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - note: |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n    - my note: |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - &a |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - !tag >-\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - - |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n    : |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    ? other: |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n      other: |2\n$C8$ING$TAIL"
)
run_forms "M-2 plain后更深头" 'tunnel: 1111\n' "${m2_heads[@]}"

# --- M-2 上下文整类 × 键头/dash 头 ---
m2_ctx=(
  "originRequest:\n  note: \"foo\"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: \"foo\"\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  note: 'foo'\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b}\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b}\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  note: [a, b]\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: *a\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: &a foo\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: !tag foo\n    - note: |\n$C8$ING$TAIL"
  "originRequest:\n  note: ~\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: 123\n    my note: |\n$C6$ING$TAIL"
  # 序列非空项 / seqkey 非空
  "originRequest:\n  notes:\n    - foo\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n      - |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n      - note: |\n$C10$ING$TAIL"
  "originRequest:\n  notes:\n    - \"foo\"\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n        other: |\n$C10$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n      - |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n     other: |\n$C8$ING$TAIL"
  # 裸标量节点后同列/更深头
  "originRequest:\n  note:\n    foo\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    \"foo\"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    {a: b}\n    other: |\n$C6$ING$TAIL"
  # plain/引号/flow 多行续行后更深头
  "originRequest:\n  note: foo\n    continuation text\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    continuation text\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  note: \"foo\n    bar\"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b,\n    c: d}\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b} # comment\n    other: |\n$C6$ING$TAIL"
  # block 头后中间列头（内容缩进更深）
  "originRequest:\n  note: |\n      text\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - note: |\n          text\n        other: |\n$C10$ING$TAIL"
)
run_forms "M-2 上下文" 'tunnel: 1111\n' "${m2_ctx[@]}"

# --- M-2 条目 origin / 顶层非 origin / 条目字段 ---
m2_pos=(
  "${EING}      note: foo\n        other: |\n$C10$TAIL"
  "${EING}      note: foo\n        my note: |\n$C10$TAIL"
  "${EING}      note: \"foo\"\n        - |\n$C10$TAIL"
  "${EING}      notes:\n        - foo\n          other: |\n$C12$TAIL"
  "note: foo\n  other: |\n$C4$ING$TAIL"
  "note: foo\n  my note: |\n$C4$ING$TAIL"
  "note: \"foo\"\n  - |\n$C4$ING$TAIL"
  "note: {a: b}\n  other: |\n    key: \"unclosed\n$ING$TAIL"
  "ingress:\n  - hostname: blog.example.com\n      note: |\n$C8    service: http://localhost:3000\n$TAIL"
  "ingress:\n  - hostname: blog.example.com\n    note: foo\n      other: |\n$C8    service: http://localhost:3000\n$TAIL"
)
run_forms "M-2 位置" 'tunnel: 1111\n' "${m2_pos[@]}"

# --- 联动 A15：伪空值键后同列裸头不武装 ---
a15_forms=(
  "originRequest:\n  note: foo\n    bar:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    bar:\n    |2\n$C6$ING$TAIL"
  "originRequest:\n  note: \"foo\"\n    bar:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: {a: b}\n    bar:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    continuation\n    bar:\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n    - bar:\n      |\n$C8$ING$TAIL"
  "originRequest:\n  note: foo\n    -\n    |2\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n      bar:\n      |\n$C8$ING$TAIL"
  "${EING}      note: foo\n        bar:\n        |\n$C10$TAIL"
  "note: foo\n  bar:\n  |\n$C4$ING$TAIL"
)
run_forms "A15 伪空值同列裸头" 'tunnel: 1111\n' "${a15_forms[@]}"

# --- 低危：双锚点/双标签独占与前缀 ---
dup_forms=(
  "originRequest:\n  note:\n    &a &b\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    &a &b\n  |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    !a !b\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: &a &b\n    |\n$C6$ING$TAIL"
  "originRequest:\n  note: &a &b foo\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  &a &b other: |\n$C4$ING$TAIL"
  "originRequest:\n  other: &a &b |\n$C4$ING$TAIL"
  "${EING}      note:\n        &a &b\n        |\n$C10$TAIL"
  "note:\n  &a &b\n  |\n    key: \"unclosed\n$ING$TAIL"
)
run_forms "低危双属性" 'tunnel: 1111\n' "${dup_forms[@]}"

# --- 合法同形不误杀：兄弟同列/空值嵌套/序列兄弟 ---
legal_top=(
  "originRequest:\n  note: foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: \"foo\"\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: {a: b}\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: {a: b} # comment\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    - note: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n    - other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    -\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note:\n        other: |\n$C10$ING$TAIL"
  # plain/引号/flow 多行续行后兄弟头；引号内头形字样
  "originRequest:\n  note: foo\n    continuation text\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: \"foo\n    other: |\n    bar\"\n  x: |\n$C4$ING$TAIL"
  "originRequest:\n  note: {a: b,\n    c: d}\n  x: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    foo\n    bar\n  other: |\n$C4$ING$TAIL"
  # dedent 头 / block 后兄弟头 / 显式键 / 锚点映射
  "originRequest:\n  tls:\n    note: foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: |\n$C4  other: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - |\n$C6    - |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n  &a !tag other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: &a\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: http://localhost:3000/path\n  other: |\n$C4$ING$TAIL"
)
run_clean "M-2 合法同形顶层origin" 'tunnel: 1111\n' \
  "${legal_top[@]}"

legal_entry=(
  "${EING}      note: foo\n      other: |\n$C8$TAIL"
  "${EING}      notes:\n        - foo\n        - |\n$C10$TAIL"
  "${EING}      note:\n        other: |\n$C10$TAIL"
)
run_clean "M-2 合法同形条目origin" 'tunnel: 1111\n' \
  "${legal_entry[@]}"

legal_top_key=(
  "note: foo\nother: |\n  key: \"unclosed\n$ING$TAIL"
  "note: &a\n  other: |\n    key: \"unclosed\n$ING$TAIL"
  "note: !tag foo\nother: |\n  key: \"unclosed\n$ING$TAIL"
  "note:\n  other: |\n    key: \"unclosed\n$ING$TAIL"
)
run_clean "M-2 合法同形顶层非origin" 'tunnel: 1111\n' \
  "${legal_top_key[@]}"
# 同列序列值后顶层键头合法（unsupported 按
# 既有非生成器顶层形态口径拒绝，仅此一项）
legal_top_key2=(
  "notes:\n- note: foo\nother: |\n  key: \"unclosed\n$ING$TAIL"
  "notes:\n- foo\nother: |\n  key: \"unclosed\n$ING$TAIL"
)
run_clean "M-2 合法同列序列" 'tunnel: 1111\n' \
  "${legal_top_key2[@]}"

# --- add 正向：同列裸头 / 标量后兄弟头 ---
for form in \
  'originRequest:\n  note:\n  |\n    proxyType: socks\n' \
  'originRequest:\n  note: foo\n  other: |\n    proxyType: socks\n' \
  'originRequest:\n  notes:\n    - note:\n      |2\n        proxyType: socks\n'; do
  reset_base
  printf 'tunnel: 1111\n%bingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "add 第59轮头形白名单拒绝[$form]" 1 "$((rc != 0))"
  case $(cat "$TSM_CLOUDFLARED_CONF") in
    *shop.example.com*)
      check "add 第59轮头形拒绝未写入[$form]" 1 0 ;;
    *) check "add 第59轮头形拒绝未写入[$form]" 1 1 ;;
  esac
  has "add 第59轮头形拒绝内容保留[$form]" \
    "$(cat "$TSM_CLOUDFLARED_CONF")" 'proxyType: socks'
done
reset_base

tunnel_test_finish
