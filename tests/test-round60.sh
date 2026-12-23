#!/usr/bin/env bash
# 第六十轮回归：第59轮复审0高2中——
# M-1 非空节点后 dedent 到非祖先中间列
# 头形武装藏匿（祖先列集合缺失）；
# M-2 多行引号/flow 独立闭合行后兄弟头
# 被拒误杀（段集副本喂 bk_parse 替换
# ctx）。全部 stub。
cd "$(dirname "$0")/.." || exit 1
source tests/tunnel-fixture.sh || exit 1
source tests/tunnel-forms.sh || exit 1

ING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n'
TAIL='  - service: http_status:404\n'
C4='    proxyType: socks\n    bastionMode: true\n    <<: *a\n    hostname: panel.example.com\n'
C6='      proxyType: socks\n      bastionMode: true\n      <<: *a\n      hostname: panel.example.com\n'
C8='        proxyType: socks\n        bastionMode: true\n        <<: *a\n        hostname: panel.example.com\n'
C10='          proxyType: socks\n          bastionMode: true\n          <<: *a\n          hostname: panel.example.com\n'
C12='            proxyType: socks\n            bastionMode: true\n            <<: *a\n            hostname: panel.example.com\n'
EING='ingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n    originRequest:\n'

# --- M-1 顶层 origin：非祖先中间列头形 ---
m1_reject=(
  "originRequest:\n  note: foo\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  tls:\n    note: foo\n   other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: *a\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: !tag foo\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: &a foo\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n\n  # comment\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n - |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n - note: |\n$C6$ING$TAIL"
  "originRequest:\n  note: foo\n : |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n  - |\n$C4$ING$TAIL"
  # 嵌套序列 - - foo 后列5 dash 头
  "originRequest:\n  notes:\n    - - foo\n     - |\n$C8$ING$TAIL"
  # block 序列项后列3/2 dash 头
  "originRequest:\n  notes:\n    - |\n$C6   - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - |\n$C6  - |\n$C4$ING$TAIL"
  # seqkey 非空后列3/4 键头（列4=dash 列）
  "originRequest:\n  notes:\n    - note: foo\n   other: |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n    other: |\n$C6$ING$TAIL"
  # 序列非空项后列3/4 键头
  "originRequest:\n  notes:\n    - foo\n   other: |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    other: |\n$C6$ING$TAIL"
  # block 节点后列1 / 裸标量节点后列3
  "originRequest:\n  note: |\n$C4 other: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    foo\n   other: |\n$C6$ING$TAIL"
  # A15 伪空值键中间列：bar 列1 置 prev
  # +同列裸头；及中间列伪空值/节点后兄弟
  # 头（block-context 标记拒绝）
  "originRequest:\n  note: foo\n bar:\n |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n bar:\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n bar\n  other: |\n$C4$ING$TAIL"
  # 空值后中间列（非祖先）头
  "originRequest:\n  note:\n other: |\n$C4$ING$TAIL"
  # 显式 seqkey 后中间列键头（帧列6）
  "originRequest:\n  notes:\n    - ? note: foo\n     other: |\n$C8$ING$TAIL"
  # 条目 origin 同形（note 列6，头列5）
  "${EING}      note: foo\n     other: |\n$C8$TAIL"
  "${EING}      notes:\n        - foo\n       other: |\n$C10$TAIL"
)
run_forms "M-1 中间列头" 'tunnel: 1111\n' "${m1_reject[@]}"
# 显式键 origin 子树按既有 indirect 口径
# 拒绝（round53），冒号头武装不藏匿内容
m1_explicit=(
  "originRequest:\n  ? other\n  : |\n$C4  x: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - ? other\n      : |\n$C8      x: |\n$C8$ING$TAIL"
)
run_forms "M-1 显式键既有口径" 'tunnel: 1111\n' "${m1_explicit[@]}"

# --- M-1 合法对照：祖先兄弟列/空值中间
# 列嵌套/序列兄弟/同列不误杀 ---
m1_legal=(
  "originRequest:\n  tls:\n    note: foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n   other: |\n$C6  connectTimeout: 30s\n$ING$TAIL"
  "originRequest:\n  notes:\n    -\n     other: |\n$C8    - foo\n$ING$TAIL"
  "originRequest:\n  notes:\n    - foo\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: foo\n    - other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - - foo\n      - |\n$C8    - foo\n$ING$TAIL"
  "originRequest:\n  notes:\n  - foo\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n  - |\n$C4  - |\n$C4  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note:\n    foo\n    bar\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: foo\n    continuation text\n  other: |\n$C4$ING$TAIL"
)
run_clean "M-1 合法对照顶层origin" 'tunnel: 1111\n' \
  "${m1_legal[@]}"
m1_legal_entry=(
  "${EING}      tls:\n        note: foo\n      other: |\n$C8$TAIL"
  "${EING}      note:\n       other: |\n$C10      connectTimeout: 30s\n$TAIL"
)
run_clean "M-1 合法对照条目origin" 'tunnel: 1111\n' \
  "${m1_legal_entry[@]}"

# --- M-2 独立闭合行后兄弟头不误杀 ---
m2_legal=(
  "originRequest:\n  note: \"foo\n    bar\n  \"\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  note: 'foo\n    bar\n  '\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  tls:\n    note: \"foo\n      bar\n    \"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - \"foo\n    \"\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  notes:\n    - note: {\n        a: b\n      }\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  notes:\n    - note: \"foo\n        bar\n      \"\n      other: |\n$C8$ING$TAIL"
  "originRequest:\n  note: {\n      a: b\n    }\n  other: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - {a: b,\n        c: d\n      }\n    - |\n$C6$ING$TAIL"
  "originRequest:\n  note:\n    \"foo\n    \"\n  other: |\n$C4$ING$TAIL"
)
run_clean "M-2 闭合行后兄弟头顶层origin" 'tunnel: 1111\n' \
  "${m2_legal[@]}"
m2_legal_entry=(
  "${EING}      note: \"foo\n        bar\n      \"\n      other: |\n$C8$TAIL"
  "${EING}      note: 'foo\n        bar\n      '\n      other: |\n$C8$TAIL"
  "${EING}      notes:\n        - \"foo\n        \"\n        - |\n$C10$TAIL"
  "${EING}      notes:\n        - note: {\n            a: b\n          }\n          other: |\n$C12$TAIL"
)
run_clean "M-2 闭合行后兄弟头条目origin" 'tunnel: 1111\n' \
  "${m2_legal_entry[@]}"

# --- M-2 防藏匿：闭合行后真模式键/更深
# 头/中间列头仍拒绝（round59 对照保持）---
m2_reject=(
  "originRequest:\n  note: \"foo\n    bar\n  \"\n    other: |\n$C6$ING$TAIL"
  "originRequest:\n  note: \"foo\n    bar\n  \"\n  proxyType: socks\n$ING$TAIL"
  "originRequest:\n  note: \"foo\n    bar\n  \"\n other: |\n$C4$ING$TAIL"
  "originRequest:\n  notes:\n    - note: {\n        a: b\n      }\n        other: |\n$C10$ING$TAIL"
  "originRequest:\n  notes:\n    - note: {\n        a: b\n      }\n      proxyType: socks\n$ING$TAIL"
  "originRequest:\n  notes:\n    - \"foo\n    \"\n      - |\n$C8$ING$TAIL"
  "${EING}      note: \"foo\n        bar\n      \"\n        other: |\n$C10$TAIL"
)
run_forms "M-2 闭合后藏匿" 'tunnel: 1111\n' "${m2_reject[@]}"

# --- add 正向：闭合行后兄弟头 ---
for form in \
  'originRequest:\n  note: "foo\n    bar\n  "\n  other: |\n    proxyType: socks\n' \
  'originRequest:\n  notes:\n    - note: {\n        a: b\n      }\n      other: |\n        proxyType: socks\n'; do
  reset_base
  printf 'tunnel: 1111\n%bingress:\n  - hostname: blog.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' \
    "$form" >"$TSM_CLOUDFLARED_CONF"
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "add 第60轮闭合行形态白名单拒绝[$form]" 1 "$((rc != 0))"
  case $(cat "$TSM_CLOUDFLARED_CONF") in
    *shop.example.com*)
      check "add 第60轮闭合行拒绝未写入[$form]" 1 0 ;;
    *) check "add 第60轮闭合行拒绝未写入[$form]" 1 1 ;;
  esac
  has "add 第60轮闭合行拒绝内容保留[$form]" \
    "$(cat "$TSM_CLOUDFLARED_CONF")" 'proxyType: socks'
done
reset_base

tunnel_test_finish
