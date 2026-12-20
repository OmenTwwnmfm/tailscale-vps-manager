#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export TSM_TEST_MODE=1
TSM_STATE=$(mktemp -d)
export TSM_STATE TSM_CONF=$TSM_STATE/custom.conf
trap 'rm -f "$TSM_STATE/tvm.conf" "$TSM_STATE/tsm.conf" "$TSM_STATE/custom.conf" "$TSM_STATE/systemd/transient/tsm-guard-rollback-window-123-456.service"; rmdir "$TSM_STATE/systemd/transient" "$TSM_STATE/systemd" "$TSM_STATE"' EXIT
# shellcheck source=../scripts/tvm-common.sh
source scripts/tvm-common.sh
tsm_load_lib guard

fail=0
check() {
  if [[ $2 == "$3" ]]; then echo "ok - $1"; else echo "FAIL - $1: 期望[$2] 实际[$3]"; fail=1; fi
}

for manager in tvm-manager.sh tsm-manager.sh; do
  cli_output=$(bash "scripts/$manager" help)
  case $cli_output in
    *"用法：tvm [子命令]"*) echo "ok - $manager 帮助使用 tvm" ;;
    *) echo "FAIL - $manager 帮助使用 tvm"; fail=1 ;;
  esac
  check "$manager version 首行" "tailscale-vps-manager $(cat VERSION)" \
    "$(bash "scripts/$manager" version | head -n 1)"
  rc=0; bash "scripts/$manager" help extra >/dev/null 2>&1 || rc=$?
  check "$manager 转发参数与退出码" 64 "$rc"
done

check "无配置时使用 tvm.conf" "$TSM_STATE/tvm.conf" "$(tsm_default_conf_path "$TSM_STATE")"
printf 'TSM_GUARD_TIMEOUT=240\n' >"$TSM_STATE/tsm.conf"
check "旧配置继续读取" "$TSM_STATE/tsm.conf" "$(tsm_default_conf_path "$TSM_STATE")"
TSM_CONF=$(tsm_default_conf_path "$TSM_STATE") tsm_conf_load
check "旧配置值保留" 240 "$TSM_GUARD_TIMEOUT"
printf 'TSM_GUARD_TIMEOUT=300\n' >"$TSM_STATE/tvm.conf"
check "新配置优先" "$TSM_STATE/tvm.conf" "$(tsm_default_conf_path "$TSM_STATE")"
TSM_CONF=$(tsm_default_conf_path "$TSM_STATE") tsm_conf_load
check "新配置值生效" 300 "$TSM_GUARD_TIMEOUT"
printf 'TSM_GUARD_TIMEOUT=360\n' >"$TSM_STATE/custom.conf"
TSM_CONF=$TSM_STATE/custom.conf tsm_conf_load
check "显式配置仍生效" 360 "$TSM_GUARD_TIMEOUT"
check "加载库保留显式 TSM_CONF" "$TSM_STATE/custom.conf" \
  "$(TSM_CONF="$TSM_STATE/custom.conf" bash -c 'source scripts/tvm-common.sh; printf %s "$TSM_CONF"')"

service=$(_tsm_guard_boot_service_text)
case $service in
  *"$TSM_SCRIPTS_DIR/tvm-manager.sh\" _guard-bootcheck"*) echo "ok - 开机服务使用新主入口" ;;
  *) echo "FAIL - 开机服务使用新主入口"; fail=1 ;;
esac
mkdir -p "$TSM_STATE/systemd/transient"
unit=tsm-guard-rollback-window-123-456.service
for manager in tvm-manager.sh tsm-manager.sh; do
  rc=0; _tsm_guard_exec_refs_bootcheck "/opt/scripts/$manager _guard-bootcheck" || rc=$?
  check "$manager guard 触发识别" 0 "$rc"
  printf '[Service]\nExecStart=/usr/bin/env -i %s bash %s/%s _guard-bootcheck\n' \
    "$(_tsm_guard_exec_env_assignments | tr '\n' ' ')" "$TSM_SCRIPTS_DIR" "$manager" >"$TSM_STATE/systemd/transient/$unit"
  rc=0; _tsm_guard_own_transient_window "$TSM_STATE/systemd/transient" "$unit" || rc=$?
  check "$manager 自有 transient 兼容" 0 "$rc"
done
ln -s "$TSM_STATE/missing-target.conf" "$TSM_STATE/dangling.conf"
rc=0; TSM_CONF=$TSM_STATE/dangling.conf tsm_conf_load 2>/dev/null || rc=$?
check "第二十三轮低危 悬空配置符号链接拒绝加载" 1 "$rc"
rm -f "$TSM_STATE/dangling.conf"
exit "$fail"
