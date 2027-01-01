#!/usr/bin/env bash
# 测试模式门控与注入钩子门控：生产路径下 TEST_MODE 被忽略，
# 注入钩子在生产模式被拒绝。
set -Eeuo pipefail
cd "$(dirname "$0")/.."

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}

state=$(mktemp -d)

# 状态目录在 tmp 下 + TEST_MODE=1 -> 测试模式生效
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" bash -c 'source scripts/tvm-common.sh; tsm_test_mode' || rc=$?
check "tmp 状态目录测试模式生效" 0 "$rc"

# 状态目录在生产路径 + TEST_MODE=1 -> 被忽略
rc=0
TSM_TEST_MODE=1 TSM_STATE=/var/lib/tailscale-vps-manager \
  bash -c 'source scripts/tvm-common.sh 2>/dev/null; tsm_test_mode' || rc=$?
check "生产路径测试模式被忽略" 1 "$rc"

# 生产模式下注入钩子被拒绝
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" TSM_FW_EXEC=/bin/true \
  bash -c 'source scripts/tvm-common.sh; unset TSM_TEST_MODE; tsm_validate_environment' 2>/dev/null || rc=$?
check "生产模式拒绝 TSM_FW_EXEC" 1 "$rc"

rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" TSM_GUARD_TIMER_CMD=/bin/true \
  bash -c 'source scripts/tvm-common.sh; unset TSM_TEST_MODE; tsm_validate_environment' 2>/dev/null || rc=$?
check "生产模式拒绝 TSM_GUARD_TIMER_CMD" 1 "$rc"

for hook in TSM_SYSCTL_CMD TSM_SETUP_EXIT_SYSCTL; do
  rc=0
  env TSM_TEST_MODE=1 TSM_STATE="$state" "$hook=/bin/true" \
    bash -c 'source scripts/tvm-common.sh; unset TSM_TEST_MODE; tsm_validate_environment' 2>/dev/null || rc=$?
  check "生产模式拒绝 $hook" 1 "$rc"
  rc=0
  env TSM_TEST_MODE=1 TSM_STATE="$state" "$hook=/bin/true" \
    bash -c 'source scripts/tvm-common.sh; tsm_validate_environment' || rc=$?
  check "测试模式放行 $hook" 0 "$rc"
done

# 有效测试模式下注入钩子放行
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" TSM_FW_EXEC=/bin/true \
  bash -c 'source scripts/tvm-common.sh; tsm_validate_environment' || rc=$?
check "测试模式放行注入钩子" 0 "$rc"

# N4 绕过样本：TMPDIR=/ 与路径穿越都不得让测试模式在生产路径生效
rc=0
TMPDIR=/ TSM_TEST_MODE=1 TSM_STATE=/var/lib/tailscale-vps-manager \
  bash -c 'source scripts/tvm-common.sh 2>/dev/null; tsm_test_mode' || rc=$?
check "N4 TMPDIR=/ 绕过拒绝" 1 "$rc"
rc=0
TSM_TEST_MODE=1 TSM_STATE=/tmp/../var/lib/tailscale-vps-manager \
  bash -c 'source scripts/tvm-common.sh 2>/dev/null; tsm_test_mode' || rc=$?
check "N4 路径穿越绕过拒绝" 1 "$rc"
rc=0
TMPDIR=/var TSM_TEST_MODE=1 TSM_STATE=/var/lib/tailscale-vps-manager \
  bash -c 'source scripts/tvm-common.sh 2>/dev/null; tsm_test_mode' || rc=$?
check "N4 TMPDIR=/var 过宽拒绝" 1 "$rc"
rc=0
TMPDIR="$state" TSM_TEST_MODE=1 TSM_STATE="$state/sub" \
  bash -c 'source scripts/tvm-common.sh; tsm_test_mode' || rc=$?
check "合法 TMPDIR 测试模式生效" 0 "$rc"

# R4 攻击样本：任意用户目录作 TMPDIR 不得让测试模式生效
for evil in /home/user /srv /home/user/state /srv/state; do
  rc=0
  TMPDIR=/home/user TSM_TEST_MODE=1 TSM_STATE="$evil" \
    bash -c 'source scripts/tvm-common.sh 2>/dev/null; tsm_test_mode' || rc=$?
  check "R4 TMPDIR 用户目录绕过拒绝 $evil" 1 "$rc"
done
rc=0
TMPDIR=/srv TSM_TEST_MODE=1 TSM_STATE=/srv/state \
  bash -c 'source scripts/tvm-common.sh 2>/dev/null; tsm_test_mode' || rc=$?
check "R4 TMPDIR=/srv 绕过拒绝" 1 "$rc"
rc=0
TSM_TEST_MODE=1 TSM_STATE=/var/tmp/tsm-test-state \
  bash -c 'source scripts/tvm-common.sh; tsm_test_mode' || rc=$?
check "R4 /var/tmp 下测试模式生效" 0 "$rc"
rc=0
TSM_TEST_MODE=1 TSM_STATE=/tmp \
  bash -c 'source scripts/tvm-common.sh 2>/dev/null; tsm_test_mode' || rc=$?
check "R4 状态目录为 /tmp 本身拒绝" 1 "$rc"

# --- M11 受信任加载本体：tsm_path_trusted / bootstrap / 入口自校验 ---
printf 'x\n' >"$state/trusted.txt"
chmod 644 "$state/trusted.txt"
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" bash -c \
  'source scripts/tvm-common.sh; tsm_path_trusted "$1" file' _ "$state/trusted.txt" || rc=$?
check "M11 path_trusted 正常文件通过" 0 "$rc"
chmod 666 "$state/trusted.txt"
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" bash -c \
  'source scripts/tvm-common.sh; tsm_path_trusted "$1" file' _ "$state/trusted.txt" || rc=$?
check "M11 path_trusted 他人可写拒绝" 1 "$rc"
chmod 644 "$state/trusted.txt"
ln -s "$state/trusted.txt" "$state/link.txt"
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" bash -c \
  'source scripts/tvm-common.sh; tsm_path_trusted "$1" file' _ "$state/link.txt" || rc=$?
check "M11 path_trusted 符号链接拒绝" 1 "$rc"
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" bash -c \
  'source scripts/tvm-common.sh; tsm_path_trusted "$1" file' _ "$state/../trusted.txt" || rc=$?
check "M11 path_trusted 路径穿越拒绝" 1 "$rc"
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" bash -c \
  'source scripts/tvm-common.sh; tsm_path_trusted "$1" file' _ "$state/missing.txt" || rc=$?
check "M11 path_trusted 缺失文件拒绝" 1 "$rc"

# bootstrap 本体：假脚本目录在 tmp 下，生产模式必须拒绝
mkdir -p "$state/fake-scripts/lib"
cp scripts/tvm-manager.sh scripts/tvm-common.sh "$state/fake-scripts/"
cp scripts/lib/trust.sh "$state/fake-scripts/lib/"
chmod 644 "$state/fake-scripts/tvm-manager.sh" "$state/fake-scripts/tvm-common.sh" \
  "$state/fake-scripts/lib/trust.sh"
rc=0
TSM_TEST_MODE=1 TSM_STATE="$state" bash -c \
  'source scripts/tvm-common.sh; unset TSM_TEST_MODE; TSM_SCRIPTS_DIR=$1; TSM_LIB_DIR=$1/lib; tsm_bootstrap_check' \
  _ "$state/fake-scripts" 2>/dev/null || rc=$?
check "M11 bootstrap 生产模式拒绝 tmp 脚本" 1 "$rc"
# 入口自校验：直接 bash 假入口（无测试模式）必须 fail-closed
rc=0
env -u TSM_TEST_MODE TSM_STATE=/var/lib/tailscale-vps-manager \
  bash "$state/fake-scripts/tvm-manager.sh" version >/dev/null 2>&1 || rc=$?
check "M11 入口自校验 fail-closed" 1 "$rc"

rm -rf "$state"
exit $fail
