"""Exercise exit-node changes with isolated commands, prefs and sysctl files."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = os.environ.get('TVM_TEST_BASH') or shutil.which('bash') or 'bash'
SCRIPT = r'''
set -uo pipefail
source "$TVM_EXIT_SOURCE"
tsm_test_mode() { [[ ${PRODUCTION:-0} == 0 ]]; }
tsm_require_root() { return "${ROOT_RC:-0}"; }
tsm_python3() { "$TVM_EXIT_PYTHON" "$@"; }
tsm_timeout() { shift; "$@"; }
tsm_guard_status() { printf '%s' "${GUARD:-none}"; }
tsm_tailnet_ports_effective() { printf '%s' "${PORTS:-}"; return "${PORT_RC:-0}"; }
tsm_ts_verify_online() { return "${ONLINE_RC:-0}"; }
tsm_lock_acquire() { printf 'acquire\n' >>"$FIXTURE/locks"; return "${LOCK_RC:-0}"; }
tsm_lock_release() { printf 'release\n' >>"$FIXTURE/locks"; }
tsm_path_trusted() { return 1; }
tsm_confirm_yes() { return 1; }
tsm_cmd() {
  printf '%s\n' "$*" >>"$FIXTURE/calls"
  case $1 in
    tailscale)
      if [[ $2 == debug ]]; then
        [[ ${PREF_FAIL:-0} == 0 ]] || return 1
        cat "$FIXTURE/prefs"
      elif [[ $2 == set ]]; then
        [[ ${SET_FAIL:-0} == 0 ]] || return 1
        [[ ${MISMATCH:-0} == 0 ]] || return 0
        tsm_python3 - "$3" <<'PYSTUB'
import json, os, pathlib, sys
p = pathlib.Path(os.environ['FIXTURE']) / 'prefs'
d = json.loads(p.read_text())
r = [x for x in d['AdvertiseRoutes'] or [] if x not in ('0.0.0.0/0', '::/0')]
if sys.argv[1] == '--advertise-exit-node=true': r += ['0.0.0.0/0', '::/0']
d['AdvertiseRoutes'] = r
p.write_text(json.dumps(d))
PYSTUB
      else return 1; fi ;;
    sysctl)
      if [[ $2 == -n ]]; then
        [[ ${SYSCTL_READ_FAIL:-0} == 0 ]] || return 1
        case $3 in
          net.ipv4.ip_forward) cat "$FIXTURE/v4" ;;
          net.ipv6.conf.all.forwarding) cat "$FIXTURE/v6" ;;
          *) return 1 ;;
        esac
      elif [[ $2 == -w ]]; then
        [[ ${SYSCTL_WRITE_FAIL:-0} == 0 ]] || return 1
        [[ ${SYSCTL_MISMATCH:-0} == 0 ]] || return 0
        printf '1' >"$FIXTURE/v4"; printf '1' >"$FIXTURE/v6"
      else return 1; fi ;;
    *) return 1 ;;
  esac
}
case $ACTION in
  status) tsm_ts_exit_status ;;
  prefs) tsm_ts_exit_advertised ;;
  wizard) tsm_ts_exit_wizard ;;
  *) tsm_ts_exit_change "$ACTION" ;;
esac
'''


class ExitNodeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='tvm-exit-')
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.config = self.path / 'sysctl.d' / '99-tvm-exit-node.conf'
        self.prefs = {'AdvertiseRoutes': ['192.168.40.0/24'], 'CorpDNS': False,
                      'RouteAll': True, 'Hostname': 'keep-host'}
        self.write_prefs(self.prefs)
        for name in ('v4', 'v6'):
            (self.path / name).write_text('0')

    def write_prefs(self, prefs):
        (self.path / 'prefs').write_text(json.dumps(prefs), encoding='utf-8')

    def run_action(self, action='on', answer='yes\n', **env):
        result = subprocess.run(
            [BASH, '--noprofile', '--norc', '-c', SCRIPT],
            input=answer.encode(), capture_output=True, timeout=15,
            env={**os.environ, 'FIXTURE': self.path.as_posix(),
                 'TVM_EXIT_SOURCE': (ROOT / 'scripts/lib/setup.sh').as_posix(),
                 'TVM_EXIT_PYTHON': sys.executable.replace('\\', '/'),
                 'TSM_SETUP_EXIT_SYSCTL': self.config.as_posix(), 'ACTION': action,
                 **{k: str(v) for k, v in env.items()}},
        )
        result.stdout = result.stdout.decode('utf-8')
        result.stderr = result.stderr.decode('utf-8')
        return result

    def calls(self):
        p = self.path / 'calls'
        return p.read_text() if p.exists() else ''

    def assert_no_change(self):
        self.assertFalse(self.config.exists())
        self.assertNotIn('tailscale set', self.calls())
        self.assertNotIn('sysctl -w', self.calls())

    def assert_failed(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('本机出口通告已设置为', result.stdout)

    def test_enable_persists_forwarding_and_preserves_other_preferences(self):
        r = self.run_action()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        prefs = json.loads((self.path / 'prefs').read_text())
        self.assertEqual(set(prefs['AdvertiseRoutes']),
                         {'192.168.40.0/24', '0.0.0.0/0', '::/0'})
        for key in ('CorpDNS', 'RouteAll', 'Hostname'):
            self.assertEqual(prefs[key], self.prefs[key])
        self.assertIn('net.ipv4.ip_forward = 1', self.config.read_text())
        self.assertIn('net.ipv6.conf.all.forwarding = 1', self.config.read_text())
        self.assertEqual((self.path / 'locks').read_text(), 'acquire\nrelease\n')
        self.assertIn('客户端', r.stdout)
        self.assertIn('后台已批准', r.stdout)

    def test_disable_withdraws_only_default_routes_and_keeps_forwarding(self):
        self.assertEqual(self.run_action().returncode, 0)
        before = self.config.read_bytes()
        r = self.run_action('off')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads((self.path / 'prefs').read_text()), self.prefs)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual((self.path / 'v4').read_text(), '1')

    def test_enable_is_repeatable_with_owned_config(self):
        self.assertEqual(self.run_action().returncode, 0)
        self.assertEqual(self.run_action().returncode, 0)

    def test_cancel_does_not_mutate_or_acquire_lock(self):
        self.assert_failed(self.run_action(answer='0\n'))
        self.assert_no_change()
        self.assertFalse((self.path / 'locks').exists())

    def test_whitespace_yes_is_not_confirmation(self):
        self.assert_failed(self.run_action(answer=' yes \n'))
        self.assert_no_change()

    def test_eof_does_not_mutate(self):
        self.assert_failed(self.run_action(answer=''))
        self.assert_no_change()

    def test_nonroot_does_not_mutate(self):
        self.assert_failed(self.run_action(ROOT_RC=1))
        self.assert_no_change()

    def test_offline_enable_is_rejected(self):
        self.assert_failed(self.run_action(ONLINE_RC=1))
        self.assert_no_change()

    def test_pending_and_untrusted_guard_states_are_rejected(self):
        for guard in ('pending', 'unknown', 'rollback-failed', 'broken'):
            with self.subTest(guard=guard):
                self.assert_failed(self.run_action(GUARD=guard))
                self.assert_no_change()

    def test_confirmed_guard_allows_enable_without_whitelist(self):
        self.assertEqual(self.run_action(GUARD='confirmed').returncode, 0)

    def test_forward_whitelist_blocks_enable(self):
        self.assert_failed(self.run_action(PORTS='22,10099'))
        self.assert_no_change()

    def test_unreadable_whitelist_blocks_enable(self):
        self.assert_failed(self.run_action(PORT_RC=1))
        self.assert_no_change()

    def test_disable_is_allowed_with_whitelist(self):
        self.assertEqual(self.run_action('off', PORTS='22,10099').returncode, 0)
        self.assertFalse(self.config.exists())

    def test_busy_lock_is_propagated(self):
        r = self.run_action(LOCK_RC=75)
        self.assertEqual(r.returncode, 75, r.stdout + r.stderr)
        self.assert_no_change()

    def test_invalid_prefs_are_rejected_before_mutation(self):
        (self.path / 'prefs').write_text('not json')
        self.assert_failed(self.run_action())
        self.assert_no_change()
        self.assertIn('release', (self.path / 'locks').read_text())

    def test_route_value_must_be_an_array_of_strings(self):
        for value in ('0.0.0.0/0', [1], {}, False):
            with self.subTest(value=value):
                self.write_prefs({'AdvertiseRoutes': value})
                self.assert_failed(self.run_action())
                self.assert_no_change()

    def test_partial_advertisement_is_not_overwritten(self):
        self.write_prefs({'AdvertiseRoutes': ['::/0']})
        self.assert_failed(self.run_action())
        self.assert_no_change()

    def test_null_routes_can_be_enabled(self):
        self.write_prefs({'AdvertiseRoutes': None})
        self.assertEqual(self.run_action().returncode, 0)

    def test_existing_foreign_config_is_preserved(self):
        self.config.parent.mkdir()
        self.config.write_text('net.ipv4.ip_forward=0\n')
        self.assert_failed(self.run_action())
        self.assertEqual(self.config.read_text(), 'net.ipv4.ip_forward=0\n')
        self.assertNotIn('sysctl -w', self.calls())

    @unittest.skipUnless(os.name == 'posix', 'symlink checks require Linux')
    def test_symlink_target_and_parent_are_rejected(self):
        target = self.path / 'other'
        target.write_text('keep')
        self.config.parent.mkdir()
        self.config.symlink_to(target)
        self.assert_failed(self.run_action())
        self.assertEqual(target.read_text(), 'keep')
        self.config.unlink()
        self.config.parent.rmdir()
        other = self.path / 'other-dir'
        other.mkdir()
        self.config.parent.symlink_to(other, target_is_directory=True)
        self.assert_failed(self.run_action())
        self.assertEqual(list(other.iterdir()), [])

    def test_missing_ipv6_key_does_not_write_persistent_config(self):
        self.assert_failed(self.run_action(SYSCTL_READ_FAIL=1))
        self.assert_no_change()

    def test_forwarding_write_failure_stops_advertisement(self):
        r = self.run_action(SYSCTL_WRITE_FAIL=1)
        self.assert_failed(r)
        self.assertTrue(self.config.exists())
        self.assertNotIn('tailscale set', self.calls())
        self.assertIn('保留转发配置', r.stderr)

    def test_forwarding_readback_failure_stops_advertisement(self):
        self.assert_failed(self.run_action(SYSCTL_MISMATCH=1))
        self.assertNotIn('tailscale set', self.calls())

    def test_tailscale_command_failure_is_not_success(self):
        r = self.run_action(SET_FAIL=1)
        self.assert_failed(r)
        self.assertIn('可能部分生效', r.stderr)
        self.assertIn('release', (self.path / 'locks').read_text())

    def test_tailscale_readback_mismatch_is_not_success(self):
        self.assert_failed(self.run_action(MISMATCH=1))

    def test_status_requires_forwarding_for_advertised_node(self):
        self.write_prefs({'AdvertiseRoutes': ['0.0.0.0/0', '::/0']})
        r = self.run_action('status')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('IPv4=0 IPv6=0', r.stdout)
        self.assert_no_change()

    def test_status_reports_unknown_prefs_without_success(self):
        r = self.run_action('status', PREF_FAIL=1)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('无法判定', r.stdout)
        self.assert_no_change()

    def test_status_warns_about_whitelist(self):
        self.assertEqual(self.run_action().returncode, 0)
        r = self.run_action('status', PORTS='22')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('FORWARD', r.stdout)

    def test_wizard_zero_only_reads(self):
        self.assertEqual(self.run_action('wizard', answer='0\n').returncode, 0)
        self.assert_no_change()

    def test_invalid_action_does_not_mutate(self):
        self.assertEqual(self.run_action('choose-peer').returncode, 64)
        self.assert_no_change()


if __name__ == '__main__':
    from assertion_lines import run_tests
    run_tests()
