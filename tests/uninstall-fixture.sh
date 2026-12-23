#!/usr/bin/env bash
tsm_test_mode || {
  printf 'FAIL - uninstall fixture requires an isolated test state directory\n' >&2
  return 1
}
mkdir -p -- "$TSM_STATE/uninstall-fixture"
export TSM_SYSTEMCTL_CMD=$TSM_STATE/uninstall-fixture/systemctl
: >"$TSM_STATE/uninstall-systemctl.log"
cat >"$TSM_SYSTEMCTL_CMD" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$TSM_STATE/uninstall-systemctl.log"
case "$*" in
  'stop tsm-guard-rollback-window*.timer tsm-guard-rollback-window*.service tsm-guard-rollback.timer' | \
  'list-units tsm-guard-rollback-window*.service --all --no-legend --no-pager' | \
  'list-timers tsm-guard-rollback*.timer --no-legend --no-pager') exit 0 ;;
  *)
    printf '%s\n' "$*" >>"$TSM_STATE/uninstall-systemctl-unexpected.log"
    exit 64 ;;
esac
EOF
chmod 700 -- "$TSM_SYSTEMCTL_CMD"
tsm_systemd_available() { return 0; }
