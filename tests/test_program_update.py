"""Real Git/SSH fixtures and program-only install regression tests."""
import importlib.util
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('program', ROOT / 'scripts/tvm-program.py')
program = importlib.util.module_from_spec(spec)
spec.loader.exec_module(program)
BASH = os.environ.get('TVM_TEST_BASH', 'bash')


class ProgramTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory(prefix='tvm-signed-fixture.')
        cls.base = Path(cls.fixture.name)
        cls.base.chmod(0o700)
        cls.repo = cls.base / 'source'
        cls.repo.mkdir()
        cls.env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        cls.env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
        cls.command('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(cls.base / 'key'))
        cls.trust = cls.base / 'allowed_signers'
        cls.trust.write_text('fixture ' + (cls.base / 'key.pub').read_text())
        cls.trust.chmod(0o600)
        cls.git('init', '-q', '-b', 'main')
        for key, value in {'user.name': 'Fixture', 'user.email': 'fixture@example.invalid',
                           'gpg.format': 'ssh', 'user.signingkey': str(cls.base / 'key'),
                           'commit.gpgsign': 'true'}.items():
            cls.git('config', key, value)
        for name, content in {'VERSION': '1.0.0\n', 'run.sh': '#!/bin/bash\necho INSTALLED-MENU\n',
                              'scripts/tvm-manager.sh': 'old\n', 'scripts/tvm-common.sh': 'common\n',
                              'scripts/retired.sh': 'retired\n', '.gitignore': '/.tvm-program.json\n'}.items():
            path = cls.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        cls.git('add', '.')
        cls.git('commit', '-qm', 'first')
        cls.first = cls.git('rev-parse', 'HEAD').strip()
        cls.git('tag', '-s', 'v1.0.0', '-m', 'first')
        (cls.repo / 'VERSION').write_text('1.1.0\n')
        (cls.repo / 'scripts/tvm-manager.sh').write_text('new\n')
        (cls.repo / 'scripts/retired.sh').unlink()
        (cls.repo / 'scripts/new.sh').write_text('new program\n')
        cls.git('add', '-A')
        cls.git('commit', '-qm', 'second')
        cls.second = cls.git('rev-parse', 'HEAD').strip()
        cls.git('tag', '-s', 'v1.1.0', '-m', 'second')

    @classmethod
    def tearDownClass(cls):
        cls.fixture.cleanup()

    @classmethod
    def command(cls, *args, **kwargs):
        return subprocess.check_output(args, env=cls.env, stderr=subprocess.PIPE, **kwargs).decode()

    @classmethod
    def git(cls, *args):
        return cls.command('git', '-C', str(cls.repo), *args)

    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix='tvm-update-case.')
        self.base_case = Path(self.work.name)
        self.base_case.chmod(0o700)
        self.target = self.base_case / 'installed'
        self.command('git', 'clone', '-q', '--no-hardlinks', str(self.repo), str(self.target))
        self.command('git', '-C', str(self.target), 'switch', '--detach', '-q', self.first)
        self.stage = self.base_case / 'stage'
        self.stage.mkdir(mode=0o700)
        self.command('git', 'clone', '-q', '--bare', '--no-hardlinks', str(self.repo), str(self.stage / 'repository'))
        self.data = {'local.conf': b'user settings\0data', 'data/backup.db': b'backup-data',
                     'scripts/private.conf': b'secret', 'docs/local-notes.md': b'notes'}
        for name, content in self.data.items():
            path = self.target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)

    def tearDown(self):
        self.work.cleanup()

    def prepare(self, commit=None, tag='v1.1.0'):
        return program.prepare(self.stage / 'repository', commit or self.second, tag, self.target, self.stage)

    def apply(self, protected=()):
        program.apply(self.target, self.stage, self.second, 'v1.1.0', protected)

    def unchanged_data(self):
        for name, content in self.data.items():
            self.assertEqual((self.target / name).read_bytes(), content, name)

    def test_existing_install_preserves_data_and_removes_retired_program(self):
        self.assertEqual(self.prepare(), 0)
        self.apply()
        self.unchanged_data()
        self.assertFalse((self.target / 'scripts/retired.sh').exists())
        self.assertEqual((self.target / 'scripts/tvm-manager.sh').read_text(), 'new\n')
        self.assertEqual(self.command('git', '-C', str(self.target), 'rev-parse', 'HEAD').strip(), self.second)
        self.assertEqual(self.command('git', '-C', str(self.target), 'diff', '--name-only'), '')
        self.assertTrue(list(self.target.parent.glob('.tvm-backup.*/.git')))

    def test_first_install_and_repeat_are_idempotent(self):
        self.target = self.base_case / 'fresh'
        self.assertEqual(self.prepare(), 0)
        self.apply()
        again = self.base_case / 'again'
        again.mkdir()
        self.assertEqual(program.prepare(self.stage / 'repository', self.second, 'v1.1.0',
                                         self.target, again), 3)

    def test_partial_directory_without_git_preserves_extra_files(self):
        shutil.rmtree(self.target / '.git')
        self.prepare()
        self.apply()
        self.unchanged_data()
        self.assertTrue((self.target / 'scripts/retired.sh').exists())

    def test_protected_data_collision_refuses_before_writes(self):
        self.prepare()
        before = program.fingerprint(self.target)
        with self.assertRaisesRegex(ValueError, 'overlaps runtime data'):
            self.apply([self.target / 'scripts/tvm-manager.sh'])
        self.assertEqual(program.fingerprint(self.target), before)
        self.unchanged_data()

    def test_changed_program_during_confirmation_is_rejected(self):
        self.prepare()
        (self.target / 'scripts/tvm-manager.sh').write_text('local change')
        with self.assertRaisesRegex(ValueError, 'changed during confirmation'):
            self.apply()

    def test_new_candidate_path_changed_during_confirmation_is_rejected(self):
        self.prepare()
        (self.target / 'scripts/new.sh').write_text('new local data')
        with self.assertRaisesRegex(ValueError, 'changed during confirmation'):
            self.apply()

    def test_staged_content_change_is_rejected(self):
        self.prepare()
        (self.stage / 'program/run.sh').write_text('altered')
        with self.assertRaisesRegex(ValueError, 'staged program changed'):
            self.apply()

    def test_downgrade_is_rejected(self):
        (self.target / 'VERSION').write_text('9.0.0\n')
        with self.assertRaisesRegex(ValueError, 'downgrade'):
            self.prepare()

    def test_malformed_manifest_is_rejected_before_writes(self):
        before_manager = (self.target / 'scripts/tvm-manager.sh').read_bytes()
        before_data = dict(self.data)
        (self.target / program.MANIFEST).write_text(json.dumps({
            'format': 1,
            'commit': self.first,
            'tag': 'v1.0.0',
            'files': {'scripts/tvm-manager.sh': 'not-a-sha256'},
        }))
        with self.assertRaisesRegex(ValueError, 'invalid installed program manifest'):
            self.prepare()
        self.assertEqual((self.target / 'scripts/tvm-manager.sh').read_bytes(), before_manager)
        self.assertEqual({name: (self.target / name).read_bytes() for name in before_data}, before_data)

    def test_manifest_metadata_and_required_files_are_strict(self):
        self.prepare()
        self.apply()
        manifest = self.target / program.MANIFEST
        data = json.loads(manifest.read_text())
        data['tag'] = 'v1.0.0'
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'version mismatch'):
            program.old_paths(self.target)
        data = json.loads(manifest.read_text())
        data['tag'] = 'v1.1.0'
        del data['files']['run.sh']
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'missing required files'):
            program.old_paths(self.target)

    def installed_record(self):
        files = self.command('git', '-C', str(self.target), 'ls-files', '-z').split('\0')
        return {'format': 1, 'tag': 'v1.0.0', 'commit': self.first,
                'files': {name: program.digest(self.target / name) for name in files if name}}

    def test_manifest_rejects_ambiguous_json_and_invalid_types(self):
        record = self.installed_record()
        manifest = self.target / program.MANIFEST
        invalid = [json.dumps({**record, key: value}) for key, value in (
            ('format', True), ('format', 1.0), ('format', 2), ('commit', 'xyz'),
            ('tag', 'v01.0.0'), ('files', list(record['files'])), ('extra', None))]
        invalid += ['{"format":2,' + json.dumps(record)[1:],
                    json.dumps(record).replace('"files": {', '"files": {"run.sh":0,'),
                    json.dumps({**record, 'files': {**record['files'], program.MANIFEST: 'a' * 64}})]
        for index, document in enumerate(invalid):
            with self.subTest(index=index):
                manifest.write_text(document)
                with self.assertRaises(ValueError):
                    program.old_paths(self.target)
        self.unchanged_data()

    def test_manifest_cannot_claim_local_notes_or_wrong_hash(self):
        record = self.installed_record()
        for name, digest in (('docs/local-notes.md', program.digest(self.target / 'docs/local-notes.md')),
                             ('run.sh', '0' * 64)):
            with self.subTest(name=name):
                files = {**record['files'], name: digest}
                (self.target / program.MANIFEST).write_text(json.dumps({**record, 'files': files}))
                with self.assertRaisesRegex(ValueError, 'manifest.*tree'):
                    self.prepare()
                self.assertFalse((self.stage / 'program').exists())
                self.unchanged_data()

    def test_manifest_without_git_still_validates_and_preserves_local_changes_in_backup(self):
        (self.target / program.MANIFEST).write_text(json.dumps(self.installed_record()))
        shutil.rmtree(self.target / '.git')
        (self.target / 'run.sh').write_text('local edits')
        self.assertEqual(self.prepare(), 0)
        self.apply()
        self.assertEqual(next(self.target.parent.glob('.tvm-backup.*/run.sh')).read_text(), 'local edits')
        self.assertFalse((self.target / 'scripts/retired.sh').exists())
        self.unchanged_data()

    def test_oversized_or_linked_version_rejected_before_read(self):
        (self.target / program.MANIFEST).write_text(json.dumps(self.installed_record()))
        path = self.target / 'VERSION'
        path.write_bytes(b'1.0.0' + b' ' * 100)
        with self.assertRaisesRegex(ValueError, 'VERSION'):
            program.old_paths(self.target)
        path.unlink()
        path.symlink_to(self.repo / 'VERSION')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            program.old_paths(self.target)

    def test_changed_plan_release_identity_is_rejected_before_backup(self):
        self.prepare()
        path = self.stage / 'plan.json'
        plan = json.loads(path.read_text())
        for key, value in (('tag', 'v1.0.0'), ('commit', self.first), ('format', True)):
            with self.subTest(field=key):
                path.write_text(json.dumps({**plan, key: value}))
                with self.assertRaisesRegex(ValueError, 'program plan'):
                    self.apply()
                self.assertFalse(list(self.target.parent.glob('.tvm-backup.*')))
                self.unchanged_data()

    def test_plan_paths_hashes_modes_and_types_must_match_the_release(self):
        self.prepare()
        path = self.stage / 'plan.json'
        plan = json.loads(path.read_bytes())
        for key, value in (('previous', plan['previous'] + ['docs/local-notes.md']),
                           ('files', {**plan['files'], 'run.sh': 'a' * 64}),
                           ('modes', {**plan['modes'], 'run.sh': 0o755}),
                           ('modes', {**plan['modes'], 'run.sh': float(plan['modes']['run.sh'])}),
                           ('target', str(self.base_case)), ('extra', 0)):
            with self.subTest(key=key, value=value):
                path.write_text(json.dumps({**plan, key: value}))
                with self.assertRaisesRegex(ValueError, 'program plan'):
                    self.apply()
        self.assertFalse(list(self.target.parent.glob('.tvm-backup.*')))
        self.unchanged_data()

    def test_staged_permissions_must_match_git(self):
        self.prepare()
        (self.stage / 'program/run.sh').chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'staged program changed'):
            self.apply()
        self.assertFalse(list(self.target.parent.glob('.tvm-backup.*')))
        self.unchanged_data()

    def test_apply_uses_verified_bytes_after_preflight(self):
        self.prepare()
        real_install = program.install_file
        def change_stage(content, mode, destination):
            (self.stage / 'program/run.sh').write_text('late edit')
            real_install(content, mode, destination)
        with patch.object(program, 'install_file', change_stage):
            self.apply()
        self.assertEqual((self.target / 'run.sh').read_bytes(), (self.repo / 'run.sh').read_bytes())
        self.unchanged_data()

    def test_symlink_is_rejected(self):
        path = self.target / 'scripts/new.sh'
        path.symlink_to(self.target / 'local.conf')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.prepare()
        self.unchanged_data()

    def test_mid_apply_failure_restores_old_program_and_git(self):
        self.prepare()
        before = program.fingerprint(self.target)
        real_install = program.install_file
        calls = []
        def fail_once(content, mode, destination):
            calls.append(str(destination))
            if len(calls) == 3:
                raise OSError('injected write failure')
            real_install(content, mode, destination)
        with patch.object(program, 'install_file', fail_once):
            with self.assertRaisesRegex(OSError, 'injected'):
                self.apply()
        self.assertEqual(program.fingerprint(self.target), before)
        self.assertFalse((self.target / 'scripts/new.sh').exists())
        self.unchanged_data()

    def shell(self, body, tty_input=None):
        prefix = f'''
set -euo pipefail
tsm_test_mode() {{ return 0; }}
source '{ROOT}/scripts/lib/trust.sh'
source '{ROOT}/scripts/lib/update.sh'
TSM_UPDATE_CUTOVER={self.first}
TSM_TRUST_FILE='{self.trust}'
TSM_ROOT='{self.repo}'
TSM_SCRIPTS_DIR='{ROOT}/scripts'
TSM_VERSION=1.1.0
TSM_VERSION_LABEL='fixture 1.1.0'
TSM_UPDATE_REQUIRE_SIGNED=1
tsm_python3() {{ python3 -I "$@"; }}
tsm_require_root() {{ return 0; }}
GUARD=none
tsm_guard_status() {{ printf '%s\n' "$GUARD"; }}
tsm_lock_acquire() {{ return 0; }}
tsm_lock_release() {{ return 0; }}
TSM_STATE='' TSM_CONF='' TSM_LOG='' TSM_GUARD_STATE='' TSM_FW_SNAPSHOT=''
TSM_LOCK='' TSM_CLOUDFLARED_CONF='' TSM_WEBDAV_DIR=''
'''
        script = prefix + body
        if tty_input is None:
            return subprocess.run([BASH, '-c', script], capture_output=True, encoding='utf-8',
                                  env=self.env, timeout=35)
        import pty
        master, slave = pty.openpty()
        child = subprocess.Popen([BASH, '-c', script], stdin=slave, stdout=slave, stderr=slave, env=self.env)
        os.close(slave)
        output = bytearray()
        try:
            os.write(master, tty_input)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if select.select([master], [], [], 0.1)[0]:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                elif child.poll() is not None:
                    break
            code = child.wait(timeout=2)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            os.close(master)
        return subprocess.CompletedProcess([], code, output.decode('utf-8'), '')

    def verify(self, tag='v1.1.0', commit=None):
        return self.shell(f'tsm_update_verify \'{self.stage / "repository"}\' {tag} {commit or self.second} \'{self.trust}\'')

    def test_real_ssh_signed_tag_and_commit_chain(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unsigned_tag_is_rejected(self):
        self.command('git', '-C', str(self.stage / 'repository'), '-c', 'user.name=Fixture',
                 '-c', 'user.email=fixture@example.invalid', '-c', 'tag.gpgsign=false',
                 'tag', '-fa', 'v1.1.0', self.second, '-m', 'unsigned')
        self.assertNotEqual(self.verify().returncode, 0)

    def test_lightweight_tag_is_rejected(self):
        self.command('git', '-C', str(self.stage / 'repository'), '-c', 'tag.gpgsign=false',
                 'tag', '-f', 'v1.1.0', self.second)
        self.assertNotEqual(self.verify().returncode, 0)

    def test_wrong_commit_and_version_are_rejected(self):
        self.assertNotEqual(self.verify(commit=self.first).returncode, 0)
        self.assertNotEqual(self.verify(tag='v9.9.9').returncode, 0)

    def test_wrong_trust_key_is_rejected(self):
        key = self.base_case / 'wrong-key'
        self.command('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key))
        trust = self.base_case / 'wrong-signers'
        trust.write_text('wrong ' + key.with_suffix('.pub').read_text())
        trust.chmod(0o600)
        result = self.shell(f'tsm_update_verify \'{self.stage / "repository"}\' v1.1.0 {self.second} \'{trust}\'')
        self.assertNotEqual(result.returncode, 0)

    def test_unsigned_intermediate_commit_is_rejected(self):
        self.command('git', '-C', str(self.target), '-c', 'user.name=Fixture',
                 '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false',
                 'commit', '--allow-empty', '-qm', 'unsigned middle')
        self.command('git', '-C', str(self.target), '-c', 'gpg.format=ssh',
                 '-c', f'user.signingkey={self.base / "key"}', '-c', 'user.name=Fixture',
                 '-c', 'user.email=fixture@example.invalid', 'tag', '-fs', 'v1.0.0', '-m', 'signed')
        commit = self.command('git', '-C', str(self.target), 'rev-parse', 'HEAD').strip()
        result = self.shell(f'git -C \'{self.target}\' update-ref refs/heads/main {commit}\n'
                            f'tsm_update_verify \'{self.target}\' v1.0.0 {commit} \'{self.trust}\'')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('未通过 SSH 签名', result.stderr)

    def test_active_guard_refuses_without_touching_program(self):
        before = program.fingerprint(self.target)
        for state in ('pending', 'confirmed', 'rollback-failed', 'unknown'):
            result = self.shell(f'GUARD={state}; tsm_update_apply')
            self.assertNotEqual(result.returncode, 0, state)
        self.assertEqual(program.fingerprint(self.target), before)

    def test_non_tty_never_prompts_or_applies(self):
        result = self.shell('tsm_update_prompt')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('不是交互终端', result.stdout)

    def test_tty_zero_skip_and_yes_confirmation(self):
        body = 'if tsm_update_prompt; then echo APPLY; else echo SKIP; fi'
        for text, expected in ((b'0\n', 'SKIP'), (b'yes\n', 'APPLY'), (b'bad\n0\n', 'SKIP')):
            result = self.shell(body, text)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn(expected, result.stdout)
        result = self.shell(body, b'\x04')
        self.assertIn('SKIP', result.stdout)

    def test_startup_failure_or_skip_still_enters_menu(self):
        for preparation in ('return 1', 'return 3', 'TSM_UPDATE_TAG=v1.1.0; return 0'):
            result = self.shell('tsm_update_prepare() { ' + preparation + '; }\n'
                                'tsm_update_startup; echo ENTER-MENU', b'0\n')
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn('ENTER-MENU', result.stdout)

    def test_signed_install_over_existing_directory(self):
        self.command('git', '-C', str(self.target), 'tag', '-d', 'v1.0.0', 'v1.1.0')
        result = self.shell(f'''
tsm_path_trusted() {{ [[ ! -L $1 ]]; }}
tsm_update_install '{self.target}'
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('INSTALLED-MENU', result.stdout)
        self.unchanged_data()

    def test_manager_routes_startup_once_and_keeps_cli_offline(self):
        source = (ROOT / 'scripts/tvm-manager.sh').read_text()
        main = 'main() {' + source.split('\nmain() {', 1)[1]
        prefix = '''
tsm_test_mode() { return 0; }
tsm_update_startup() { echo CHECK; }
tsm_menu() { echo MENU; }
tsm_status_all() { echo STATUS; }
'''
        for args, expected in (([], 'CHECK\nMENU\n'), (['menu'], 'CHECK\nMENU\n'),
                               (['_updated-menu'], 'MENU\n'), (['status'], 'STATUS\n')):
            result = subprocess.run([BASH, '-c', prefix + main, 'fixture', *args],
                                    capture_output=True, encoding='utf-8', env=self.env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected)

    def test_network_timeout_leaves_program_and_data_unchanged(self):
        before = program.fingerprint(self.target)
        result = self.shell(f'''
tsm_have() {{ return 0; }}
tsm_update_new_work() {{ TSM_UPDATE_WORK='{self.stage}/network'; mkdir "$TSM_UPDATE_WORK"; }}
timeout() {{ return 124; }}
tsm_update_prepare 1
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('继续使用本地程序', result.stderr)
        self.assertEqual(program.fingerprint(self.target), before)
        self.unchanged_data()

    def test_confirmation_rechecks_trust_file_hash(self):
        self.prepare()
        result = self.shell(f'''
TSM_ROOT='{self.target}'
TSM_UPDATE_WORK='{self.stage}'
TSM_UPDATE_TRUST_HASH=changed
TSM_UPDATE_PROGRAM_HASH=$(tsm_update_helper fingerprint --target "$TSM_ROOT")
tsm_update_apply
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('发生变化', result.stderr)
        self.unchanged_data()

    def test_yes_offer_applies_verified_release_and_reopens_menu_once(self):
        self.prepare()
        result = self.shell(f'''
TSM_ROOT='{self.target}'
TSM_UPDATE_WORK='{self.stage}'
TSM_UPDATE_TARGET={self.second}
TSM_UPDATE_TAG=v1.1.0
TSM_UPDATE_TRUST_HASH=$(sha256sum "$TSM_TRUST_FILE")
TSM_UPDATE_PROGRAM_HASH=$(tsm_update_helper fingerprint --target "$TSM_ROOT")
tsm_update_prepare() {{ return 0; }}
tsm_update_cleanup() {{ :; }}
exec() {{ printf 'REOPEN %s\\n' "$*"; }}
tsm_update_offer startup
''', b'yes\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('_updated-menu', result.stdout)
        self.assertEqual(result.stdout.count('REOPEN '), 1)
        self.assertEqual((self.target / 'VERSION').read_text(), '1.1.0\n')
        self.unchanged_data()

    def test_permissions_of_trust_file_are_enforced(self):
        trust = self.base_case / 'unsafe-signers'
        trust.write_bytes(self.trust.read_bytes())
        trust.chmod(0o644)
        result = self.shell(f'tsm_update_verify \'{self.stage / "repository"}\' v1.1.0 {self.second} \'{trust}\'')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('信任文件', result.stderr)

    def test_bootstrap_trust_uses_private_parent_and_never_overwrites(self):
        trust = self.base_case / 'trust' / 'allowed_signers'
        result = self.shell(f'''
TSM_TRUST_FILE='{trust}'
tsm_path_trusted() {{ [[ ! -L $1 ]]; }}
tsm_update_bootstrap_trust '{self.trust}'
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(trust.read_bytes(), self.trust.read_bytes())
        self.assertEqual(trust.stat().st_mode & 0o777, 0o600)
        self.assertEqual(trust.parent.stat().st_mode & 0o777, 0o700)
        trust.write_text('existing trust must survive')
        result = self.shell(f"TSM_TRUST_FILE='{trust}'; tsm_update_bootstrap_trust '{self.trust}'")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(trust.read_text(), 'existing trust must survive')

    def test_bootstrap_trust_does_not_chmod_shared_parent(self):
        parent = self.base_case / 'shared'
        parent.mkdir(mode=0o755)
        parent.chmod(0o755)
        trust = parent / 'allowed_signers'
        result = self.shell(f'''
TSM_TRUST_FILE='{trust}'
tsm_path_trusted() {{ [[ ! -L $1 ]]; }}
tsm_update_bootstrap_trust '{self.trust}'
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(parent.stat().st_mode & 0o777, 0o755)
        self.assertFalse(trust.exists())

    def test_installer_rejects_trust_inside_target_program_tree(self):
        result = self.shell(f'''
TSM_TRUST_FILE='{self.target}/trust/allowed_signers'
tsm_update_install '{self.target}'
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('目标程序目录之外', result.stderr)
        self.unchanged_data()

    def test_installer_rejects_overlapping_or_unlaunchable_target(self):
        for target in (self.repo, self.repo / 'nested', self.repo.parent):
            result = self.shell(f'tsm_update_install \'{target}\'')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('目录不能重叠', result.stderr)
        target = self.base_case / "can't-launch"
        result = self.shell(f'tsm_update_install "{target}"')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('单引号', result.stderr)
        self.assertFalse(target.exists())
        self.unchanged_data()


if __name__ == "__main__":
    from assertion_lines import run_tests
    run_tests()
