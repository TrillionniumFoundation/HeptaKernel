import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

root = Path('/home/qq/heptakernel-retirement-owner-v2-r1-951e7f116f9f')
result = dict(
    schema='heptakernel.retirement-storage-diagnostic.v1',
    unix_time=time.time(), uid=os.getuid(), gid=os.getgid(),
    source_candidate='b9ba901bedd10af6bb16a160f890a91eb9500f7b',
    subject_entry_calls=0, compiler_executions=0,
    source_files_modified=False, files_deleted=False,
)
result['temporary_environment'] = {
    name: os.environ.get(name) for name in ('TMPDIR', 'TMP', 'TEMP')
}
try:
    selected = tempfile.gettempdir()
except OSError as error:
    selected = None
    result['tempdir_selection_error'] = repr(error)
result['stdlib_tempdir'] = selected
targets = sorted(set(filter(None, [
    selected, '/tmp', '/var/tmp', '/dev/shm', '/home/qq', str(root), str(root / 'build')
])))
mounts = []
for line in Path('/proc/self/mountinfo').read_text().splitlines():
    left, right = line.split(' - ', 1)
    a, b = left.split(), right.split()
    mounts.append(dict(mountpoint=a[4].replace('\\040', ' '),
                       filesystem=b[0], device=a[2], options=a[5]))
rows = {}
for name in targets:
    try:
        p = Path(name)
        s, v, d = p.stat(), os.statvfs(p), shutil.disk_usage(p)
        candidates = [m for m in mounts if str(p) == m['mountpoint'] or
                      str(p).startswith(m['mountpoint'].rstrip('/') + '/')]
        rows[name] = dict(
            device=s.st_dev, uid=s.st_uid, gid=s.st_gid, mode=s.st_mode,
            total_bytes=d.total, free_bytes=d.free, used_bytes=d.used,
            block_size=v.f_frsize, blocks_available=v.f_bavail,
            inodes=v.f_files, inodes_available=v.f_favail,
            mount=max(candidates, key=lambda m: len(m['mountpoint'])) if candidates else None,
        )
    except OSError as error:
        rows[name] = dict(error=repr(error))
result['filesystems'] = rows
quota = shutil.which('quota')
if quota:
    try:
        p = subprocess.run([quota, '-s'], capture_output=True, text=True, timeout=20)
        result['own_quota'] = dict(executable=quota, returncode=p.returncode,
                                   stdout=p.stdout, stderr=p.stderr)
    except BaseException as error:
        result['own_quota'] = dict(executable=quota, error=repr(error))
else:
    result['own_quota'] = dict(available=False)
if selected:
    entries = []
    for p in Path(selected).glob('hepta-boot-stack-*'):
        try:
            s = p.lstat()
            if p.is_symlink() or not p.is_dir() or s.st_uid != os.getuid():
                continue
            entries.append(dict(path=str(p), mtime=s.st_mtime,
                                regular_file_bytes=sum(
                                    x.stat().st_size for x in p.iterdir()
                                    if x.is_file() and not x.is_symlink())))
        except OSError as error:
            entries.append(dict(path=str(p), error=repr(error)))
        if len(entries) >= 64:
            break
    result['bounded_existing_stack_temp_directories'] = entries
result['git_head'] = subprocess.check_output([
    'git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
result['tracked_tree_clean'] = not subprocess.check_output([
    'git', '-C', str(root), 'status', '--porcelain', '--untracked-files=no'], text=True)
reports = {}
original = root / 'build/retirement-owner-v2-ai395-r1-20261219'
for name in ('native/report.json', 'host/report.json', 'prepared/report.json',
             'host/progress.json', 'source-closure.json'):
    p = original / name
    try:
        raw = p.read_bytes()
        body = json.loads(raw)
        entry = dict(path=str(p), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        for key in ('status', 'actual_subject_calls', 'attempted_subject_calls',
                    'host_qualified', 'runtime_qualified', 'guest_executions',
                    'total_subject_object_compiles', 'original_native_gate_calls_with_subject_inputs',
                    'phase', 'completed_subject_calls', 'final_live_root_count',
                    'native_source_count', 'host_source_count', 'union_source_count'):
            if key in body:
                entry[key] = body[key]
        if 'execution' in body:
            entry['execution_counts'] = {key: body['execution'].get(key) for key in (
                'actual_calls', 'actual_by_entry', 'actual_root_reuses', 'allocated_roots')}
        if 'complete_readback' in body:
            entry['complete_readback_counts'] = {key: body['complete_readback'].get(key) for key in (
                'status', 'complete_calls', 'additional_subject_calls')}
        if 'stack' in body:
            entry['stack'] = {key: body['stack'].get(key) for key in (
                'status', 'complete_export_count', 'required_stack_bytes')}
        reports[name] = entry
    except OSError as error:
        reports[name] = dict(error=repr(error))
result['original_report_readback'] = reports
print(json.dumps(result, sort_keys=True), flush=True)
