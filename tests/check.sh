#!/usr/bin/env bash
# 全套测试入口：逐个运行 tests/test-*.sh，汇总结果。
# 逐文件计数 ok/FAIL 断言行并汇总打印（第十六轮低危）：
# 只看退出码会漏掉提前 exit 0 静默的测试文件——退出 0 但
# 零 ok 断言判失败；退出 0 却有 FAIL 断言行同样判失败。
# 总量下限/skip 上限/文件数下限/逐文件下限（第二
# 十六轮低危，第二十九轮中危 11 逐文件）：删文件、
# 大批断言被注释、单文件被掏空靠下限兜住；新增
# 文件/skip 出口须同步登记（有意摩擦，未登记文件
# 判失败）。逐文件下限按绿跑计数留环境余量标定
# （root/普通用户、tailscale 有无）；有意删断言
# 同步改下限并在提交信息说明。总量下限可用
# TVM_MIN_OK 覆盖（CI 不设），逐文件下限无覆盖。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
pass=0 fail=0 failed=()
total_ok=0 total_fail=0 total_skip=0 file_count=0
declare -A min_ok_file=(
  [test-audit-fixes.sh]=58
  [test-audit-parse.sh]=620
  [test-cli-naming.sh]=17
  [test-cli-smoke.sh]=47
  [test-config-parse.sh]=1000
  [test-firewall-guard.sh]=1380
  [test-menu-preview.sh]=9
  [test-round25.sh]=42
  [test-round26.sh]=75
  [test-round27.sh]=160
  [test-round28.sh]=50
  [test-round29.sh]=42
  [test-round31.sh]=175
  [test-round33.sh]=290
  [test-round34.sh]=65
  [test-round35.sh]=80
  [test-round36.sh]=30
  [test-round37.sh]=35
  [test-round38.sh]=20
  [test-round39.sh]=7
  [test-round40.sh]=90
  [test-round41.sh]=30
  [test-round42.sh]=15
  [test-round43.sh]=25
  [test-round44.sh]=70
  [test-round45.sh]=100
  [test-round46.sh]=120
  [test-round47.sh]=320
  [test-round48.sh]=260
  [test-round49.sh]=380
  [test-round50.sh]=230
  [test-round51.sh]=380
  [test-round52.sh]=820
  [test-round53.sh]=680
  [test-round54.sh]=500
  [test-round55.sh]=500
  [test-round56.sh]=500
  [test-round57.sh]=420
  [test-round58.sh]=800
  [test-round59.sh]=850
  [test-round60.sh]=340
  [test-trust-gating.sh]=20
  [test-whitelist.sh]=1000
)
declare -A seen_file=()
out_file=$(mktemp) || exit 1
trap 'rm -f "$out_file"' EXIT
for t in tests/test-*.sh; do
  file_count=$((file_count + 1))
  echo "=== $t ==="
  bash "$t" 2>&1 | tee "$out_file"
  rc=${PIPESTATUS[0]}
  ok_count=$(grep -acE '^ok - ' "$out_file" || true)
  fail_count=$(grep -acE '^FAIL - ' "$out_file" || true)
  skip_count=$(grep -acE '^skip - ' "$out_file" || true)
  total_ok=$((total_ok + ok_count))
  total_fail=$((total_fail + fail_count))
  total_skip=$((total_skip + skip_count))
  echo "--- $t：ok $ok_count，FAIL $fail_count，skip $skip_count（退出码 $rc）"
  base=${t##*/}
  seen_file[$base]=1
  if [[ -z ${min_ok_file[$base]:-} ]]; then
    echo "失败：$t 未登记逐文件下限（新增测试文件须同步登记 check.sh），判失败"
    fail=$((fail + 1)); failed+=("$t-unregistered")
  elif ((ok_count < min_ok_file[$base])); then
    echo "失败：$t ok 断言 $ok_count < 逐文件下限 ${min_ok_file[$base]}（疑似断言被删/掏空），判失败"
    fail=$((fail + 1)); failed+=("$t-floor")
  fi
  if ((rc != 0)); then
    fail=$((fail + 1))
    failed+=("$t")
  elif ((ok_count == 0)); then
    echo "失败：$t 退出码为 0 但零 ok 断言（疑似提前 exit 静默），判失败"
    fail=$((fail + 1))
    failed+=("$t")
  elif ((fail_count > 0)); then
    echo "失败：$t 退出码为 0 但有 $fail_count 条 FAIL 断言，判失败"
    fail=$((fail + 1))
    failed+=("$t")
  else
    pass=$((pass + 1))
  fi
done
echo
echo "测试文件：通过 $pass，失败 $fail"
echo "断言：ok $total_ok，FAIL $total_fail，skip $total_skip"
min_ok=${TVM_MIN_OK:-3900}
max_skip=${TVM_MAX_SKIP:-2}
for base in "${!min_ok_file[@]}"; do
  if [[ -z ${seen_file[$base]:-} ]]; then
    echo "失败：登记的测试文件 tests/$base 未出现（疑似删文件），判失败"
    fail=$((fail + 1)); failed+=("$base-missing")
  fi
done
if ((file_count < 42)); then
  echo "失败：测试文件数 $file_count < 42（疑似删文件），判失败"
  fail=$((fail + 1)); failed+=("file-count-floor")
fi
if ((total_ok < min_ok)); then
  echo "失败：ok 断言总数 $total_ok < 下限 $min_ok（疑似大批断言被删/注释），判失败"
  fail=$((fail + 1)); failed+=("assertion-floor")
fi
if ((total_skip > max_skip)); then
  echo "失败：skip 总数 $total_skip > 上限 $max_skip（新增 skip 须同步改上限并说明），判失败"
  fail=$((fail + 1)); failed+=("skip-ceiling")
fi
if ((fail > 0)); then
  printf '失败：%s\n' "${failed[@]}"
  exit 1
fi
