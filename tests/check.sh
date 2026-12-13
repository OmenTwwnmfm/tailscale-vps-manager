#!/usr/bin/env bash
# 全套测试入口：逐个运行 tests/test-*.sh，汇总结果。
# 逐文件计数 ok/FAIL 断言行并汇总打印（第十六轮低危）：
# 只看退出码会漏掉提前 exit 0 静默的测试文件——退出 0 但
# 零 ok 断言判失败；退出 0 却有 FAIL 断言行同样判失败。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
pass=0 fail=0 failed=()
total_ok=0 total_fail=0
out_file=$(mktemp) || exit 1
trap 'rm -f "$out_file"' EXIT
for t in tests/test-*.sh; do
  echo "=== $t ==="
  bash "$t" 2>&1 | tee "$out_file"
  rc=${PIPESTATUS[0]}
  ok_count=$(grep -acE '^ok - ' "$out_file" || true)
  fail_count=$(grep -acE '^FAIL - ' "$out_file" || true)
  total_ok=$((total_ok + ok_count))
  total_fail=$((total_fail + fail_count))
  echo "--- $t：ok $ok_count，FAIL $fail_count（退出码 $rc）"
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
echo "断言：ok $total_ok，FAIL $total_fail"
if ((fail > 0)); then
  printf '失败：%s\n' "${failed[@]}"
  exit 1
fi
