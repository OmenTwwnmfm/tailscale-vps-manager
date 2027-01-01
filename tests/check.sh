#!/usr/bin/env bash
# 全套测试入口：并行运行 tests/test-*.sh，按文件名汇总结果。
# 逐文件计数 ok/FAIL 断言行并汇总打印（第十六轮低危）：
# 只看退出码会漏掉提前 exit 0 静默的测试文件——退出 0 但
# 零 ok 断言判失败；退出 0 却有 FAIL 断言行同样判失败。
# 全套核对登记文件、逐文件下限和跳过原因。TVM_MIN_OK / TVM_MAX_SKIP 仅能收紧总量。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
suite=quick
if (($# > 1)); then
  printf '用法：bash tests/check.sh [--quick|--full]\n' >&2
  exit 64
fi
case ${1:-} in
  ''|--quick) ;;
  --full) suite=full ;;
  -h|--help)
    printf '用法：bash tests/check.sh [--quick|--full]\n默认与 --quick 执行冒烟；提交、CI 和发布验收用 --full。\n'
    exit 0 ;;
  *)
    printf '用法：bash tests/check.sh [--quick|--full]\n' >&2
    exit 64 ;;
esac
pass=0 fail=0 failed=()
total_ok=0 total_fail=0 total_skip=0 file_count=0
declare -A min_ok_file=(
  [test-audit-fixes.sh]=62
  [test-audit-parse.sh]=646
  [test-check-runner.sh]=16
  [test-cli-naming.sh]=19
  [test-cli-smoke.sh]=56
  [test-config-parse.sh]=1081
  [test-exit-node.sh]=30
  [test-firewall-guard.sh]=1447
  [test-menu-preview.sh]=28
  [test-program-update.sh]=40
  [test-round25.sh]=48
  [test-round26.sh]=84
  [test-round27.sh]=179
  [test-round28.sh]=54
  [test-round29.sh]=46
  [test-round31.sh]=194
  [test-round33.sh]=311
  [test-round34.sh]=68
  [test-round35.sh]=95
  [test-round36.sh]=37
  [test-round37.sh]=38
  [test-round40.sh]=112
  [test-round41.sh]=37
  [test-round42.sh]=17
  [test-round43.sh]=43
  [test-round44.sh]=79
  [test-round45.sh]=108
  [test-round46.sh]=143
  [test-round47.sh]=381
  [test-round48.sh]=323
  [test-round49.sh]=386
  [test-round50.sh]=255
  [test-round51.sh]=400
  [test-round52.sh]=394
  [test-round53.sh]=385
  [test-round54.sh]=243
  [test-round55.sh]=147
  [test-round56.sh]=197
  [test-round57.sh]=132
  [test-round58.sh]=269
  [test-round59.sh]=225
  [test-round60.sh]=96
  [test-trust-gating.sh]=27
  [test-whitelist.sh]=610
)
declare -A seen_file=()
# 仅 root 无法用 chmod 000 制造不可读文件或子目录。两个样本分别记账。
max_skip=0
if ((EUID == 0)); then max_skip=2; fi
min_ok=9638
for setting in TVM_MIN_OK TVM_MAX_SKIP; do
  if [[ -n ${!setting:-} && ! ${!setting} =~ ^(0|[1-9][0-9]{0,7})$ ]]; then
    printf '失败：%s 须为 0-99999999 的整数\n' "$setting" >&2
    exit 1
  fi
done
if ((${TVM_MAX_SKIP:-2} < max_skip)); then max_skip=$TVM_MAX_SKIP; fi
tests=(tests/test-*.sh)
if [[ $suite == quick ]]; then
  tests=(
    tests/test-check-runner.sh
    tests/test-cli-naming.sh
    tests/test-cli-smoke.sh
    tests/test-menu-preview.sh
    tests/test-trust-gating.sh
  )
  printf '快速冒烟：不包含完整配置矩阵与防火墙/回滚回归，不可作为发布验收。\n'
fi
jobs=${TVM_JOBS:-}
if [[ -z $jobs ]]; then
  jobs=$(nproc 2>/dev/null) || jobs=2
  [[ $jobs =~ ^[1-9][0-9]*$ ]] || jobs=2
  ((jobs > 8)) && jobs=8
fi
if [[ ! $jobs =~ ^[1-9][0-9]{0,2}$ ]] || ((jobs > 256)); then
  printf '失败：TVM_JOBS=%s 须为 1-256 的整数\n' "$jobs" >&2
  exit 1
fi
((jobs > ${#tests[@]})) && jobs=${#tests[@]}
printf '测试文件：%s，并行度：%s（TVM_JOBS=1 可串行执行）\n' "${#tests[@]}" "$jobs"
report_dir=${TVM_REPORT_DIR:-}
if [[ -n $report_dir ]]; then
  mkdir -p -- "$report_dir" || exit 1
  work_dir=$(mktemp -d "${report_dir%/}/run.XXXXXXXX") || exit 1
  printf '测试报告：%s\n' "$work_dir"
else
  work_dir=$(mktemp -d) || exit 1
fi
declare -A workers=()
progress_pid=""
stop_progress() {
  if [[ -n $progress_pid ]]; then
    kill -TERM -- "-$progress_pid" 2>/dev/null || true
    wait "$progress_pid" 2>/dev/null || true
    progress_pid=""
  fi
}
cleanup() {
  local worker_pid
  stop_progress
  for worker_pid in "${!workers[@]}"; do
    kill -TERM -- "-$worker_pid" 2>/dev/null || true
  done
  for worker_pid in "${!workers[@]}"; do
    wait "$worker_pid" 2>/dev/null || true
  done
  if [[ -z $report_dir ]]; then
    rm -rf -- "$work_dir"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
set -m
run_one() {
  local index=$1 test_path=$2 test_rc=0 started=$SECONDS
  printf '%s\n' "--- $test_path 开始"
  bash "$test_path" >"$work_dir/$index.out" 2>&1 || test_rc=$?
  printf '%s\n' "$((SECONDS - started))" >"$work_dir/$index.seconds"
  printf '%s\n' "$test_rc" >"$work_dir/$index.rc"
  printf '%s\n' "--- $test_path 完成（退出码 $test_rc，耗时 $((SECONDS - started)) 秒）"
}
progress() {
  local completed result_file assertions
  while sleep 30; do
    completed=0
    for result_file in "$work_dir"/*.rc; do
      [[ -f $result_file ]] && completed=$((completed + 1))
    done
    assertions=$(grep -ahcE '^ok - ' "$work_dir"/*.out 2>/dev/null | awk '{total += $1} END {print total + 0}')
    printf '%s\n' "--- 进度：$completed/${#tests[@]} 文件完成，已记录 $assertions 条通过断言，已用 $SECONDS 秒"
  done
}
progress &
progress_pid=$!
order=()
while IFS= read -r index; do order+=("$index"); done < <(
  for index in "${!tests[@]}"; do
    printf '%s %s\n' "${min_ok_file[${tests[$index]##*/}]:-0}" "$index"
  done | sort -k1,1nr -k2,2n | awk '{print $2}'
)
for index in "${order[@]}"; do
  run_one "$index" "${tests[$index]}" &
  workers[$!]=1
  while ((${#workers[@]} >= jobs)); do
    finished_pid=""
    wait -n -p finished_pid "${!workers[@]}" 2>/dev/null || true
    if [[ -n ${finished_pid:-} ]]; then
      unset 'workers[$finished_pid]'
    else
      for worker_pid in "${!workers[@]}"; do
        if ! kill -0 "$worker_pid" 2>/dev/null; then
          wait "$worker_pid" 2>/dev/null || true
          unset 'workers[$worker_pid]'
        fi
      done
    fi
  done
done
for worker_pid in "${!workers[@]}"; do
  wait "$worker_pid" 2>/dev/null || true
  unset 'workers[$worker_pid]'
done
stop_progress
printf 'file\tseconds\texit_code\tok\tfail\tskip\n' >"$work_dir/results.tsv" || exit 1
for index in "${!tests[@]}"; do
  t=${tests[$index]}
  file_count=$((file_count + 1))
  out_file=$work_dir/$index.out
  rc=125
  result_missing=0
  if [[ -f $out_file && -f $work_dir/$index.rc ]]; then
    read -r rc <"$work_dir/$index.rc" || result_missing=1
    [[ $rc =~ ^(0|[1-9][0-9]{0,2})$ ]] && ((rc <= 255)) || result_missing=1
  else
    result_missing=1
  fi
  if [[ -f $out_file ]]; then
    ok_count=$(grep -acE '^ok - ' "$out_file" || true)
    fail_count=$(grep -acE '^(FAIL([[:space:]]|$)|not ok([[:space:]]|$))' "$out_file" || true)
    skip_count=$(grep -acE '^skip - ' "$out_file" || true)
  else
    ok_count=0 fail_count=0 skip_count=0
  fi
  if ((result_missing)); then
    rc=125
    fail_count=$((fail_count + 1))
    printf 'FAIL - %s 输出或退出码缺失或异常\n' "$t"
  fi
  elapsed=0
  if [[ -f $work_dir/$index.seconds ]]; then
    read -r elapsed <"$work_dir/$index.seconds" || elapsed=0
    [[ $elapsed =~ ^[0-9]+$ ]] || elapsed=0
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$t" "$elapsed" "$rc" "$ok_count" "$fail_count" "$skip_count" >>"$work_dir/results.tsv" || exit 1
  base=${t##*/}
  if [[ -f $out_file ]]; then
    if ((rc != 0 || fail_count || ok_count < ${min_ok_file[$base]:-1})); then
      grep -av '^ok - ' "$out_file" || tail -n 8 "$out_file"
    elif ((skip_count)); then
      grep -a '^skip - ' "$out_file"
    fi
  fi
  total_ok=$((total_ok + ok_count))
  total_fail=$((total_fail + fail_count))
  total_skip=$((total_skip + skip_count))
  echo "--- $t：ok $ok_count，FAIL $fail_count，skip $skip_count（退出码 $rc）"
  seen_file[$base]=1
  if [[ -n $report_dir && -f $out_file ]]; then
    mv -- "$out_file" "$work_dir/$base.log" || exit 1
    out_file=$work_dir/$base.log
  fi
  if ((skip_count)); then
    # 仅允许本文件的两个已知原因，重复同一项也不能代替另一项。
    if [[ $base != test-config-parse.sh ]] || ((EUID != 0 || skip_count > 2)) ||
        ! awk '/^skip - / {
          if ($0 != "skip - root 下 chmod 000 仍可读，跳过不可读断言" &&
              $0 != "skip - root 下 chmod 000 仍可遍历，跳过不可读子目录断言") exit 1
          if (++seen[$0] > 1) exit 1
        }' "$out_file"; then
      echo "失败：$t 存在未登记或重复的 skip，判失败"
      fail=$((fail + 1)); failed+=("$t-skip")
      continue
    fi
  fi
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
  elif [[ -n ${min_ok_file[$base]:-} ]] && ((ok_count >= min_ok_file[$base])); then
    pass=$((pass + 1))
  fi
done
echo
echo "测试文件：通过 $pass，失败 $((file_count - pass))"
echo "断言：ok $total_ok，FAIL $total_fail，skip $total_skip；耗时 $SECONDS 秒"
if [[ $suite == quick ]]; then
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    printf '### TVM quick smoke\n\nThis is not the full safety regression suite.\n\n' >>"$GITHUB_STEP_SUMMARY"
  fi
  min_ok=0
  max_skip=0
  for test_path in "${tests[@]}"; do
    min_ok=$((min_ok + min_ok_file[${test_path##*/}]))
  done
fi
if ((${TVM_MIN_OK:-0} > min_ok)); then min_ok=$TVM_MIN_OK; fi
for base in "${!min_ok_file[@]}"; do
  [[ $suite == full ]] || break
  if [[ -z ${seen_file[$base]:-} ]]; then
    echo "失败：登记的测试文件 tests/$base 未出现（疑似删文件），判失败"
    fail=$((fail + 1)); failed+=("$base-missing")
  fi
done
if [[ $suite == full ]] && ((file_count < 44)); then
  echo "失败：测试文件数 $file_count < 44（疑似删文件），判失败"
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
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
  {
    printf '### TVM tests\n\nFiles: %s; passed: %s; failures: %s; assertions: %s; failed assertions: %s; skipped: %s.\n\n' "$file_count" "$pass" "$fail" "$total_ok" "$total_fail" "$total_skip"
    printf '| File | Seconds | Exit | Pass | Fail | Skip |\n| --- | ---: | ---: | ---: | ---: | ---: |\n'
    tail -n +2 "$work_dir/results.tsv" | sort -t $'\t' -k2,2nr | awk -F '\t' '{printf "| %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6}'
  } >>"$GITHUB_STEP_SUMMARY"
fi
if ((fail > 0)); then
  printf '失败：%s\n' "${failed[@]}"
  exit 1
fi
