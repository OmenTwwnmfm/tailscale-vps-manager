#!/usr/bin/env python3
"""Install an already verified Git tree, preserving files outside the program manifest.

Signature and guard checks belong to update.sh. This helper never runs downloaded code,
Git hooks, archive extractors, or package installation commands.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT_FILES = {
    'VERSION', 'run.sh', 'README.md', 'README.en.md', 'CHANGELOG.md',
    'CONTRIBUTING.md', 'SECURITY.md', 'LICENSE', '.gitignore', '.gitattributes',
}
MANIFEST = '.tvm-program.json'
MAX_BYTES = 64 * 1024 * 1024


def program_path(name):
    path = PurePosixPath(name)
    if (not name or path.is_absolute() or str(path) != name
            or any(part in ('.', '..', '.git') for part in path.parts)
            or '\\' in name or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        return False
    if len(path.parts) == 1:
        return name in ROOT_FILES
    if path.parts[0] == 'scripts':
        return path.suffix in ('.sh', '.py') or name == 'scripts/tvm.conf.example'
    if path.parts[0] == 'docs':
        return path.suffix in ('.md', '.svg', '.pub') or name == 'docs/maintainer-allowed-signers'
    if path.parts[0] in ('tests', 'tools'):
        return path.suffix in ('.sh', '.py')
    if path.parts[0] == '.github':
        return path.suffix in ('.sh', '.md', '.yml', '.yaml')
    return False


def safe_path(path):
    path = Path(os.path.abspath(path))
    if path == Path(path.anchor):
        raise ValueError('refusing a filesystem root')
    for entry in (*reversed(path.parents), path):
        if entry.is_symlink():
            raise ValueError(f'symlink in program path: {entry}')
        if entry.exists() and os.name == 'posix':
            info = entry.stat()
            # /tmp is permitted only as an ancestor; the shell checks production trust.
            if entry != Path('/tmp') and info.st_mode & 0o022:
                raise ValueError(f'program path is writable by other users: {entry}')
            if info.st_uid not in (0, os.geteuid()):
                raise ValueError(f'untrusted owner: {entry}')
    return path


def git(repo, *arguments):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT='0')
    return subprocess.check_output(
        ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
         '--git-dir', str(repo), *arguments], env=env, stderr=subprocess.PIPE,
    )


def old_paths(target):
    manifest = target / MANIFEST
    if manifest.exists() or manifest.is_symlink():
        safe_path(manifest)
        if manifest.stat().st_size > 1024 * 1024:
            raise ValueError('oversized installed program manifest')
        data = json.loads(manifest.read_text(encoding='utf-8'))
        paths = set(data['files'])
        if not all(program_path(name) for name in paths):
            raise ValueError('invalid installed program manifest')
        return paths
    metadata = target / '.git'
    if metadata.exists() or metadata.is_symlink():
        safe_path(metadata)
        if not metadata.is_dir():
            raise ValueError('linked worktrees are not supported by the installer')
        names = git(metadata, 'ls-tree', '-rz', '--name-only', 'HEAD').decode('utf-8').split('\0')
        return {name for name in names if program_path(name)}
    # Partial installations have no deletion manifest; extra files remain untouched.
    return set()


def digest(path):
    safe_path(path)
    if not path.exists():
        return None
    if not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError(f'not a reasonable program file: {path}')
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fingerprint(target, names=None):
    target = safe_path(target)
    names = old_paths(target) if names is None else names
    # Include the bootstrap files even when the existing directory has no Git metadata.
    names = sorted(set(names) | {'VERSION', 'run.sh', MANIFEST})
    records = [(name, digest(target / name),
                stat.S_IMODE((target / name).stat().st_mode) if (target / name).exists() else None)
               for name in names]
    metadata = target / '.git'
    if metadata.exists():
        safe_path(metadata)
        records.append(('.git/HEAD', git(metadata, 'rev-parse', 'HEAD').decode().strip()))
    return hashlib.sha256(json.dumps(records, ensure_ascii=False).encode()).hexdigest()


def read_release(repo, commit):
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('invalid target commit')
    # Read literal Git blobs: archive export filters cannot change the signed tree.
    entries = git(repo, 'ls-tree', '-rzl', commit).split(b'\0')
    files, total = {}, 0
    for entry in filter(None, entries):
        metadata, encoded_name = entry.split(b'\t', 1)
        mode, kind, oid, size = metadata.split()
        name = encoded_name.decode('utf-8')
        if kind != b'blob' or mode not in (b'100644', b'100755') or not program_path(name):
            raise ValueError(f'release contains an unsupported program path: {name}')
        total += int(size)
        if total > MAX_BYTES or len(files) >= 4096:
            raise ValueError('release size limit exceeded')
        content = git(repo, 'cat-file', 'blob', oid.decode('ascii'))
        if len(content) != int(size):
            raise ValueError('incomplete release file')
        files[name] = (content, 0o755 if mode == b'100755' else 0o644)
    for required in ('VERSION', 'run.sh', 'scripts/tvm-manager.sh', 'scripts/tvm-common.sh'):
        if required not in files:
            raise ValueError(f'release is missing {required}')
    return files


def version(content):
    text = content.decode('ascii')
    text = text[:-2] if text.endswith('\r\n') else text.removesuffix('\n')
    if not re.fullmatch(r'(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})', text):
        raise ValueError('invalid release version')
    return tuple(map(int, text.split('.')))


def prepare(repo, commit, tag, target, stage):
    target, stage = safe_path(target), safe_path(stage)
    files = read_release(repo, commit)
    candidate = version(files['VERSION'][0])
    if tag != 'v' + '.'.join(map(str, candidate)):
        raise ValueError('tag does not match VERSION')
    current_version = target / 'VERSION'
    if current_version.exists():
        safe_path(current_version)
        if version(current_version.read_bytes()) > candidate:
            raise ValueError('refusing a version downgrade')
    previous = old_paths(target)
    metadata = target / '.git'
    if metadata.exists():
        current = git(metadata, 'rev-parse', 'HEAD').decode().strip()
        git(repo, 'merge-base', '--is-ancestor', current, commit)
    export = stage / 'program'
    export.mkdir(mode=0o700)
    hashes = {}
    changed = bool(previous - files.keys())
    for name, (content, mode) in files.items():
        hashes[name] = hashlib.sha256(content).hexdigest()
        if (digest(target / name) != hashes[name] or
                (os.name == 'posix' and (target / name).exists()
                 and stat.S_IMODE((target / name).stat().st_mode) != mode)):
            changed = True
        output = export / name
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(content)
        output.chmod(mode)
    plan = dict(format=1, commit=commit, tag=tag, files=hashes,
                modes={name: value[1] for name, value in files.items()},
                previous=sorted(previous), before=fingerprint(target, previous | files.keys()),
                target=str(target))
    (stage / 'plan.json').write_text(json.dumps(plan, ensure_ascii=False), encoding='utf-8')
    return 0 if changed else 3


def install_file(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    descriptor, name = tempfile.mkstemp(prefix='.tvm-file.', dir=destination.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(source.read_bytes())
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, stat.S_IMODE(source.stat().st_mode))
        os.replace(name, destination)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def apply(target, stage, protected=()):
    target, stage = safe_path(target), safe_path(stage)
    plan = json.loads((stage / 'plan.json').read_text(encoding='utf-8'))
    files = plan['files']
    previous = set(plan['previous'])
    if not all(program_path(name) for name in set(files) | previous):
        raise ValueError('invalid program plan')
    if (plan['target'] != str(target) or old_paths(target) != previous or
            plan['before'] != fingerprint(target, previous | files.keys())):
        raise ValueError('installed program changed during confirmation')
    names = sorted(set(files) | previous | {MANIFEST})
    protected = [Path(os.path.abspath(path)) for path in protected if path]
    for name in (*names, '.git'):
        path = safe_path(target / name)
        if any(path == data or data in path.parents or path in data.parents for data in protected):
            raise ValueError(f'program path overlaps runtime data: {path}')
        if path.exists() and name != '.git' and not path.is_file():
            raise ValueError(f'program file collides with a directory: {path}')
    # Rebuild from the verified Git objects after the user's confirmation.
    verified = read_release(stage / 'repository', plan['commit'])
    if {name: hashlib.sha256(value[0]).hexdigest() for name, value in verified.items()} != files:
        raise ValueError('release objects changed during confirmation')
    if {name: value[1] for name, value in verified.items()} != plan['modes']:
        raise ValueError('release permissions changed during confirmation')
    for name, checksum in files.items():
        path = stage / 'program' / name
        if (digest(path) != checksum or (os.name == 'posix' and
                stat.S_IMODE(path.stat().st_mode) != plan['modes'][name])):
            raise ValueError(f'staged program changed: {name}')
    target.mkdir(parents=True, exist_ok=True, mode=0o755)
    backup = Path(tempfile.mkdtemp(prefix='.tvm-backup.', dir=target.parent))
    backup.chmod(0o700)
    for name in names:
        path = target / name
        if path.exists():
            copy = backup / name
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, copy)
    new_git = stage / 'new-git'
    shutil.copytree(stage / 'repository', new_git)
    git(new_git, 'config', 'core.bare', 'false')
    git(new_git, 'config', 'core.hooksPath', '/dev/null')
    git(new_git, 'config', 'remote.origin.url', 'https://github.com/OmenTwwnmfm/tailscale-vps-manager.git')
    (new_git / 'HEAD').write_text(plan['commit'] + '\n', encoding='ascii')
    git(new_git, 'read-tree', plan['commit'])
    changed = []
    old_git_moved = new_git_moved = False
    try:
        for name in names:
            path = target / name
            changed.append(name)
            if name == MANIFEST:
                record = stage / MANIFEST
                record.write_text(json.dumps({key: plan[key] for key in ('format', 'commit', 'tag', 'files')},
                                             ensure_ascii=False), encoding='utf-8')
                record.chmod(0o644)
                install_file(record, path)
            elif name in files:
                install_file(stage / 'program' / name, path)
            elif path.exists():
                path.unlink()
        if (target / '.git').exists():
            os.replace(target / '.git', backup / '.git')
            old_git_moved = True
        os.replace(new_git, target / '.git')
        new_git_moved = True
    except BaseException:
        if new_git_moved:
            shutil.rmtree(target / '.git')
        if old_git_moved:
            os.replace(backup / '.git', target / '.git')
        for name in reversed(changed):
            saved = backup / name
            if saved.exists():
                install_file(saved, target / name)
            elif (target / name).exists():
                (target / name).unlink()
        print(f'[更新] 替换失败，已恢复旧程序；备份：{backup}', file=sys.stderr)
        raise
    print(f'[更新] 已安装 {plan["tag"]}；旧程序备份：{backup}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('fingerprint', 'prepare', 'apply'))
    parser.add_argument('--target', required=True, type=Path)
    parser.add_argument('--stage', type=Path)
    parser.add_argument('--repo', type=Path)
    parser.add_argument('--commit')
    parser.add_argument('--tag')
    parser.add_argument('--protect', action='append', default=[])
    args = parser.parse_args()
    try:
        if args.action == 'fingerprint':
            print(fingerprint(args.target))
        elif args.action == 'prepare':
            return prepare(args.repo, args.commit, args.tag, args.target, args.stage)
        else:
            apply(args.target, args.stage, args.protect)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f'[更新] {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
