import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback

candidate = 'b9ba901bedd10af6bb16a160f890a91eb9500f7b'
root = Path('/home/qq/heptakernel-retirement-owner-v2-r1-951e7f116f9f')
original = root / 'build/retirement-owner-v2-ai395-r1-20261219'
output = root / 'build/retirement-owner-v2-replay-ai395-r2-20261219'
scratch = output / 'private-tmp'
original_job = '1a291771157-774e-ad48'
pins = {
    'native/report.json': (1401013, '1f601915923b97a10a09642e915101e245238665d074ee32b10425a30f3af9d2'),
    'host/report.json': (195238, '36f00bd0718385e6a9c2df800317b697c000719240aa7cab172939d04789aa96'),
    'prepared/report.json': (308660, '5ec5ae045b606bdb757591209d6095090fded13d14fdfc6055f7120d95fbdeb9'),
    'source-closure.json': (62049, '9c3e4d5392a81f42e7e6d00f0ec6698db9a65fe9e4381205216e982ce59caeb4'),
    'driver-failure.json': (14352, '4782dad6459101ed81c8e18e53daba6d10a89e8dcba1740d603f9e85d619db90'),
    'saved-replay.stderr': (3317, '3dc280a6938e585862011f58232242e973ad9aa169ad6a8b4097c1b41e866e4f'),
    'saved-replay.stdout': (0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
    'host.stdout': (170590, '12dbf8545cdb8d8214b21c87f9e8ff2ac8bd85ecd2ed1f768fd5433068b5b213'),
    'host-command.json': (1310, '625f77883667f47675b8dc1608cbb3634e9c38d88160412f11f0d1047bf86da4'),
}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    before = path.stat()
    h, size = hashlib.sha256(), 0
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
            size += len(block)
    after = path.stat()
    assert (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    assert size == before.st_size
    return dict(path=str(path), bytes=size, sha256=h.hexdigest())

def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')

def storage(path):
    s, v, d = path.stat(), os.statvfs(path), shutil.disk_usage(path)
    matches = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        left, right = line.split(' - ', 1)
        a, b = left.split(), right.split()
        mountpoint = a[4].replace('\\040', ' ')
        if str(path) == mountpoint or str(path).startswith(mountpoint.rstrip('/') + '/'):
            matches.append(dict(mountpoint=mountpoint, device=a[2],
                filesystem=b[0], options=a[5], super_options=b[2]))
    return dict(path=str(path), uid=s.st_uid, gid=s.st_gid, mode=s.st_mode,
        device=s.st_dev, total_bytes=d.total, free_bytes=d.free,
        available_inodes=v.f_favail, mount=max(matches, key=lambda m: len(m['mountpoint'])))

def check_frozen():
    assert subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip() == candidate
    assert subprocess.check_output(['git', '-C', str(root), 'status', '--porcelain', '--untracked-files=no'], text=True) == ''
    original_identities = {}
    for name, (size, digest) in pins.items():
        row = identity(original / name)
        assert (row['bytes'], row['sha256']) == (size, digest), name
        original_identities[name] = row
    closure = json.loads((original / 'source-closure.json').read_bytes())
    assert closure['candidate'] == candidate and closure['all_sources_match_candidate'] is True
    assert closure['native_source_count'] == 218
    assert closure['host_source_count'] == closure['union_source_count'] == 246
    assert len(closure['source_paths']) == 246
    for name, expected in closure['source_paths'].items():
        raw = (root / name).read_bytes()
        assert dict(bytes=len(raw), sha256=sha(raw)) == expected, name
        assert subprocess.check_output(['git', '-C', str(root), 'show', candidate + ':' + name]) == raw, name
    return original_identities

os.chdir(root)
assert not output.exists(), str(output)
output.mkdir(mode=0o700)
scratch.mkdir(mode=0o700)
assert scratch.stat().st_uid == os.getuid() and scratch.stat().st_mode & 0o777 == 0o700
command = None
try:
    before = check_frozen()
    write(output / 'original-identities-before.json', before)
    environment = dict(schema='heptakernel.retirement-replay-storage.v1',
        selected_tmpdir=str(scratch), default_tmpdir='/tmp',
        original_mount=storage(Path('/tmp')), selected_mount=storage(scratch),
        user_quota_limit='UNKNOWN; quota executable unavailable during prior diagnostic',
        no_quota_or_mount_policy_changes=True, no_old_files_deleted=True,
        original_job=original_job, original_job_state='failed',
        original_failure='OSError(122, Disk quota exceeded) during stack decoder temporary file open',
        compiler_executions=0, additional_subject_calls=0, guest_executions=0)
    write(output / 'environment.json', environment)
    # Verify only ordinary writable storage in this newly created private directory.
    probe = scratch / 'storage-probe.bin'
    payload = bytes(range(256)) * 1024
    with probe.open('xb') as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    assert probe.read_bytes() == payload
    probe.unlink()
    environment['storage_probe_bytes'] = len(payload)
    environment['storage_probe_sha256'] = sha(payload)
    environment['storage_probe_removed'] = True
    write(output / 'environment.json', environment)
    print(json.dumps(dict(stage='source-and-storage-preflight', status='PASS',
        candidate=candidate, source_paths=246, private_tmpdir=str(scratch))), flush=True)
    args = [sys.executable, str(root / 'tests/test_default_task_workspace_retirement_owner_v2.py'),
            '--output', str(original / 'host'), '--replay-only']
    env = dict(os.environ)
    env['TMPDIR'] = str(scratch)
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    out, err = output / 'saved-replay.stdout', output / 'saved-replay.stderr'
    started = time.monotonic()
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    timed_out, returncode, raised = False, None, None
    try:
        with out.open('xb') as stdout, err.open('xb') as stderr:
            completed = subprocess.run(args, cwd=root, env=env, stdout=stdout, stderr=stderr, timeout=900)
        returncode = completed.returncode
    except subprocess.TimeoutExpired as error:
        timed_out, raised = True, error
    command = dict(label='independent-saved-replay-r2', args=args, candidate=candidate,
        started_utc=stamp, elapsed_seconds=time.monotonic()-started,
        timeout_seconds=900, returncode=returncode, timed_out=timed_out,
        explicit_environment={'TMPDIR': str(scratch), 'PYTHONDONTWRITEBYTECODE': '1'},
        stdout=identity(out), stderr=identity(err), additional_subject_calls=0,
        compiler_executions=0, guest_executions=0)
    write(output / 'saved-replay-command.json', command)
    print(json.dumps(dict(stage='independent-saved-replay-r2', returncode=returncode,
                         timed_out=timed_out, elapsed_seconds=command['elapsed_seconds'])), flush=True)
    if raised is not None:
        raise raised
    assert returncode == 0, command
    assert err.read_bytes() == b''
    report = json.loads((original / 'host/report.json').read_bytes())
    built = json.loads((original / 'native/report.json').read_bytes())
    assert json.loads(out.read_bytes()) == report
    assert out.read_bytes() == (original / 'host.stdout').read_bytes()
    assert report['status'] == 'PASS' and report['host_qualified'] is True
    assert report['actual_subject_calls'] == report['attempted_subject_calls'] == 18849
    assert report['execution']['actual_by_entry'] == dict(check=10135, prepare=1048, validate=7666)
    assert report['execution']['actual_root_reuses'] == 800
    assert report['execution']['allocated_roots'] == 45612
    assert report['complete_readback']['status'] == 'PASS'
    assert report['complete_readback']['complete_calls'] == 18849
    assert report['complete_readback']['additional_subject_calls'] == 0
    assert report['guest_executions'] == 0 and report['runtime_qualified'] is False
    assert built['status'] == 'COMPILED' and built['stack']['status'] == 'PASS'
    assert built['stack']['complete_export_count'] == 14
    assert built['stack']['required_stack_bytes'] == 63808
    assert built['total_subject_object_compiles'] == 44
    assert built['original_native_gate_calls_with_subject_inputs'] == 8
    after = check_frozen()
    assert before == after
    assert not list(scratch.iterdir())
    write(output / 'original-identities-after.json', after)
    summary = dict(schema='heptakernel.retirement-owner-v2-independent-saved-replay.v1',
        status='PASS', candidate=candidate, original_job=original_job,
        original_job_state='failed', original_failure_preserved=True,
        original_ordinary_host_calls=18849, original_internal_complete_readback_calls=18849,
        independent_saved_replay_complete_calls=18849, additional_subject_calls=0,
        actual_by_entry=report['execution']['actual_by_entry'],
        original_compiles=44, original_native_gates=8, complete_exports=14,
        required_stack_bytes=63808, fixed_stack_bytes=65536,
        unchanged_source_paths=246, original_evidence_unchanged=True,
        compiler_executions=0, guest_executions=0, runtime_qualified=False,
        full_linux_acceptance='HOLD', command=command,
        environment=identity(output / 'environment.json'),
        native_report=before['native/report.json'], host_report=before['host/report.json'],
        prepared_report=before['prepared/report.json'], source_closure=before['source-closure.json'],
        private_tmpdir_empty_at_finish=True)
    write(output / 'summary.json', summary)
    print(json.dumps(summary, sort_keys=True), flush=True)
except BaseException as error:
    write(output / 'driver-failure.json', dict(schema='heptakernel.retirement-owner-v2-independent-saved-replay.v1',
        status='FAIL', candidate=candidate, original_job=original_job,
        original_job_state='failed', error=repr(error), command=command,
        traceback=traceback.format_exc(), additional_subject_calls=0))
    raise
