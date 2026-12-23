#!/usr/bin/env bash
blocked_rc() { tsm_cf_ingress_blocked "$1" "$2" >/dev/null 2>&1; echo $?; }
panel_stopped() {
  export FAKE_SS='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 100.101.102.103:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
  export TSM_SETUP_PANEL_PATHS=$TSM_STATE/panel-install
}

reject_gates() {
  local rc before
  tsm_cf_no_public_routes >/dev/null 2>&1; rc=$?
  check "$1 no_public拒绝" 1 "$((rc != 0))"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 危险门拒绝" 0 "$rc"
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 unsupported拒绝" 0 "$rc"
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "$1 面板交叉无法判定" 2 "$rc"
  before=$(<"$TSM_CLOUDFLARED_CONF")
  printf 'yes\nno\n' | \
    tsm_cf_ingress_add shop.example.com 3001 >/dev/null 2>&1; rc=$?
  check "$1 add不越预检拒绝" 1 "$((rc != 0))"
  check "$1 add文件不变" "$before" \
    "$(<"$TSM_CLOUDFLARED_CONF")"
}
four_gates_reject() {
  local reason
  reason=$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")
  check "$1 分类器无法判定" 1 "$((${#reason} > 0))"
  reject_gates "$1"
}
four_gates_reject_indirect() {
  local reason
  reason=$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")
  if [[ -z $reason ]]; then
    reason=$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")
  fi
  check "$1 无法判定或模式存在" 1 "$((${#reason} > 0))"
  if [[ $reason == *白名单外形态* && ${group_rejected:-0} == 1 ]]; then
    return
  fi
  reject_gates "$1"
  if [[ $reason == *白名单外形态* && -v group_rejected ]]; then group_rejected=1; fi
}
unsupported_rc() {
  tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; echo $?
}
clean_form() { # 白名单口径：内干净、外全门拒绝
  local wl cls rc expected=${2:-}
  wl=$(_tsm_tunnel_whitelist_problem "$TSM_CLOUDFLARED_CONF")
  cls=$(tsm_tunnel_yaml_unparsable "$TSM_CLOUDFLARED_CONF")
  if [[ -n $expected ]]; then
    local actual=inside
    if [[ -n $wl ]]; then actual=outside; fi
    check "$1 白名单边界" "$expected" "$actual"
  fi
  if [[ -n $wl ]]; then
    if [[ $cls == *白名单外形态* && $wl == 第*行* ]]; then
      check "$1 白名单外拒绝并定位" 1 1
    else
      check "$1 白名单外拒绝并定位" '白名单外形态及行号' "$cls $wl"
    fi
    if [[ ${group_rejected:-0} == 1 ]]; then return; fi
    if [[ -v group_rejected ]]; then group_rejected=1; fi
    tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
      >/dev/null 2>&1; rc=$?
    check "$1 白名单外面板不干净" 1 "$((rc != 1))"
    tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
      >/dev/null 2>&1; rc=$?
    check "$1 白名单外危险门拒绝" 0 "$rc"
    tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
      >/dev/null 2>&1; rc=$?
    check "$1 白名单外unsupported拒绝" 0 "$rc"
  else
    check "$1 分类器干净" "" "$cls"
    check "$1 top_keys干净" "" \
      "$(_tsm_tunnel_top_keys_present "$TSM_CLOUDFLARED_CONF")"
    tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
      >/dev/null 2>&1; rc=$?
    check "$1 面板可核实" 1 "$rc"
    tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
      >/dev/null 2>&1; rc=$?
    check "$1 危险门干净" 1 "$rc"
    tsm_cf_ingress_rewrite_unsupported "$TSM_CLOUDFLARED_CONF" \
      >/dev/null 2>&1; rc=$?
    check "$1 unsupported干净" 1 "$rc"
  fi
}
panel_hit_form() { # $1=标签：面板命中 rc=0 且危险门拒绝
  local rc
  tsm_tunnel_panel_ingress_hits "$TSM_CLOUDFLARED_CONF" 9999 \
    >/dev/null 2>&1; rc=$?
  check "$1 面板命中" 0 "$rc"
  tsm_cf_existing_dangerous_routes "$TSM_CLOUDFLARED_CONF" \
    >/dev/null 2>&1; rc=$?
  check "$1 危险门拒绝" 0 "$rc"
}
run_group() {
  local verify=$1 label=$2 prefix=$3 form form_no=0 group_rejected=0
  shift 3
  reset_base
  for form in "$@"; do
    form_no=$((form_no + 1))
    printf '%b%b' "$prefix" "$form" >"$TSM_CLOUDFLARED_CONF" || exit 1
    "$verify" "$label$form_no"
  done
  reset_base
}
run_clean() { run_group clean_form "$@"; }
run_forms() { run_group four_gates_reject_indirect "$@"; }
