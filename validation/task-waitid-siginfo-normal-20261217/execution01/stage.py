"""Stage a fresh source copy and invoke the frozen formatter driver once."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback

packet = json.load(sys.stdin)
assert packet['schema'] == 'heptakernel.waitid-siginfo-normal-execution-input.v1'
# These guards precede all filesystem writes, including work-directory creation.
assert packet['publication_verified'] is True
assert re.fullmatch(r'[0-9a-f]{40}', packet['source_commit'])
assert re.fullmatch(r'[0-9a-f]{40}', packet['source_tree'])
assert packet['optional_linux_comparison_report'] is None
assert packet['full_git_checkout'] is packet['full_tree_executed'] is False
assert packet['original_component']['commit'] == '12b767e7423a5e103d250c1b0d7b027d105e691e'
assert packet['work_directory'] == '/data/heptakernel-284970-build/waitid-siginfo-normal-native01-107'
W = Path(packet['work_directory'])
BASE = Path('/data/heptakernel-284970-build/waitid-normal-step-native01-100/source')
assert packet['original_component']['source_root'] == str(BASE)
assert packet['original_component']['file_count'] == 3050
assert len(packet['files']) == 6 and len(packet['original_component']['dependencies']) == 190
assert len(packet['available_source_superset']) == len(packet['published_leaf_git']) == 196
assert packet['actual_dependency_count_must_be_discovered'] is True
assert hashlib.sha256(packet['driver'].encode()).hexdigest() == packet['driver_sha256']


def identity(path):
    path = Path(path)
    details = path.lstat()
    assert stat.S_ISREG(details.st_mode) and not path.is_symlink(), str(path)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.new')
    with temporary.open('w') as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2) + '\n')
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def inventory(root):
    result = {}
    for path in sorted(root.rglob('*')):
        details = path.lstat()
        assert not path.is_symlink(), str(path)
        if stat.S_ISDIR(details.st_mode):
            continue
        assert stat.S_ISREG(details.st_mode), str(path)
        result[str(path.relative_to(root))] = identity(path)
    return result


def matches(actual, expected):
    for name in ('bytes', 'sha256', 'git_blob'):
        if name in expected:
            assert actual[name] == expected[name], (actual['path'], name)


assert BASE.is_dir() and not BASE.is_symlink()
before = inventory(BASE)
assert len(before) == 3050
for name, expected in packet['original_component']['dependencies'].items():
    matches(before[name], expected)
    assert before[name]['git_blob'] == packet['published_leaf_git'][name], name
matches(identity(packet['original_component']['native_report']['path']), packet['original_component']['native_report'])
for row in packet['compilers'].values():
    matches(identity(row['path']), row)
assert identity(packet['python']['source_executable'])['sha256'] == packet['python']['sha256']
seen = set()
for item in packet['files']:
    relative = Path(item['path'])
    assert not relative.is_absolute() and '..' not in relative.parts and str(relative) == item['path']
    assert item['path'] not in before and item['path'] not in seen
    seen.add(item['path'])
    raw = item['content'].encode()
    assert len(raw) == item['bytes'] and hashlib.sha256(raw).hexdigest() == item['sha256']
    git = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    assert git == item['git_blob'] == packet['published_leaf_git'][item['path']]

W.mkdir(exist_ok=False)
(W / 'tmp').mkdir()
(W / 'source').mkdir()
save(W / 'inputs.json', packet)
save(W / 'staging-original-sources-before.json', before)
started = time.monotonic()
staging = dict(schema='heptakernel.waitid-siginfo-normal-staging.v1', status='STARTED',
               source_commit=packet['source_commit'], source_tree=packet['source_tree'],
               original_source_root=str(BASE), original_files=3050, new_files=6,
               full_git_checkout=False, full_tree_executed=False,
               original_source_written=False, original_native_report_written=False,
               isolated_process_start_attempted=False, isolated_process_return_observed=False)
save(W / 'staging.json', staging)
returncode = 1
try:
    for name, expected in before.items():
        original = BASE / name
        matches(identity(original), expected)
        destination = W / 'source' / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        raw = original.read_bytes()
        assert len(raw) == expected['bytes'] and hashlib.sha256(raw).hexdigest() == expected['sha256']
        with destination.open('xb') as stream:
            assert stream.write(raw) == len(raw)
        destination.chmod(stat.S_IMODE(original.stat().st_mode))
        matches(identity(destination), expected)
    for item in packet['files']:
        destination = W / 'source' / item['path']
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as stream:
            assert stream.write(item['content'].encode()) == item['bytes']
        destination.chmod(0o444)
        matches(identity(destination), item)
    copied = inventory(W / 'source')
    assert len(copied) == 3056 and set(copied) == set(before) | seen
    for name, expected in before.items():
        matches(copied[name], expected)
    assert inventory(BASE) == before
    with (W / 'driver.py').open('x') as stream:
        stream.write(packet['driver'])
    assert identity(W / 'driver.py')['sha256'] == packet['driver_sha256']
    save(W / 'staged-sources.json', copied)
    staging.update(status='SOURCE_COPY_VERIFIED', staged_files=3056,
                   source_copy=identity(W / 'staged-sources.json'), driver=identity(W / 'driver.py'),
                   original_sources_unchanged_after_copy=True)
    save(W / 'staging.json', staging)
    argv = ['/usr/bin/bwrap', '--die-with-parent', '--ro-bind', '/', '/', '--dev', '/dev',
            '--bind', str(W), str(W), '--bind', str(W / 'tmp'), '/tmp',
            '--ro-bind', str(W / 'source'), str(W / 'source'),
            '--ro-bind', packet['python']['source_executable'], '/usr/bin/python3.12',
            '--ro-bind', packet['python']['source_library'], '/usr/lib/python3.12',
            '--unsetenv', 'LD_PRELOAD', '--unsetenv', 'LD_LIBRARY_PATH',
            '--setenv', 'PATH', '/usr/sbin:/usr/bin:/sbin:/bin',
            '--setenv', 'LC_ALL', 'C', '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
            '--setenv', 'TMPDIR', str(W / 'tmp'), '--chdir', str(W / 'source'),
            '--', '/usr/bin/python3.12', '-I', '-S', '-B', str(W / 'driver.py')]
    save(W / 'isolated-command.json', dict(argv=argv, timeout_seconds=15900))
    staging['isolated_process_start_attempted'] = True
    save(W / 'staging.json', staging)
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, timeout=15900, check=False)
    returncode = result.returncode
    save(W / 'isolated-status.json', dict(exit_code=result.returncode, timed_out=False))
    staging.update(status='ISOLATED_PROCESS_RETURNED', isolated_exit_code=result.returncode,
                   isolated_process_return_observed=True)
except BaseException as error:
    staging.update(status='FAIL', error=repr(error), traceback=traceback.format_exc(),
                   timed_out=isinstance(error, subprocess.TimeoutExpired))
    save(W / 'isolated-status.json', dict(status='ERROR', error=repr(error),
                                         timed_out=isinstance(error, subprocess.TimeoutExpired)))
    traceback.print_exc()
finally:
    try:
        after = inventory(BASE)
        save(W / 'staging-original-sources-after.json', after)
        staging['original_sources_unchanged'] = after == before
        if not staging['original_sources_unchanged']:
            staging['status'] = 'FAIL'
            returncode = 1
    except BaseException as error:
        staging.update(status='FAIL', original_source_readback_error=repr(error))
        returncode = 1
    staging['duration_seconds'] = time.monotonic() - started
    save(W / 'staging.json', staging)
    print(json.dumps(staging, sort_keys=True), flush=True)

raise SystemExit(returncode)
