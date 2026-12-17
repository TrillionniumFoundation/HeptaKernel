#!/usr/bin/env python3
"""Record one local run of a frozen restorer or original compilation observer."""
from pathlib import Path
import hashlib
import json
import os
import platform
import resource
import signal
import subprocess
import sys
import time

TASK = Path('/workspace/scratch/8180d1087e74/scalar-local-work')
REPO = TASK / 'repo'
RESTORED = TASK / 'restored-toolchain-02'
PHASES = {
    'restore': ('tools/restore_linux_vm_commit_policy_views_compiler.py.in', None),
    'sqrt': ('tools/check_linux_int_sqrt_objects_bound.py.in', 'compatibility/linux-int-sqrt-compile-prerequisites.json'),
    'gcd': ('tools/check_linux_gcd_objects.py.in', 'compatibility/linux-gcd-compile-prerequisites.json'),
    'pow': ('tools/check_linux_int_pow_objects.py.in', 'compatibility/linux-int-pow-compile-prerequisites.json'),
}
os.umask(0o077)
assert len(sys.argv) == 2 and sys.argv[1] in PHASES
phase = sys.argv[1]
source_name, prerequisite = PHASES[phase]
SOURCE = REPO / source_name
OUTPUT = RESTORED if phase == 'restore' else TASK / (phase + '-objects')
EVIDENCE = TASK / ('invocation-' + phase + ('-02' if phase == 'restore' else ''))

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def save(name, value):
    raw = json.dumps(value, sort_keys=True, indent=2).encode() + b'\n'
    with (EVIDENCE / name).open('xb') as f:
        f.write(raw)
    assert (EVIDENCE / name).read_bytes() == raw
    return identity(raw)

def read_files(root):
    rows = {}
    for p in sorted(root.rglob('*')):
        assert not p.is_symlink()
        if p.is_file():
            rows[str(p)] = {**identity(p.read_bytes()), 'mode': p.stat().st_mode & 0o777}
    return rows

assert not OUTPUT.exists() and not EVIDENCE.exists()
materialized = json.loads((TASK / 'source-materialization.json').read_bytes())
before = read_files(REPO)
assert len(before) == 147
for row in materialized['sources']:
    assert before[str(REPO / row['path'])] == {k: row[k] for k in ('bytes', 'sha256', 'git_blob', 'mode')}
toolchain_before = read_files(RESTORED) if phase != 'restore' else {}
if phase != 'restore':
    assert len(toolchain_before) == 49
    assert identity((RESTORED / 'ordinary/compiler-rebuilt-2').read_bytes())['git_blob'] == '56a78bd57f33313b8ecbec3a87cf10794940956f'
python = Path(sys.executable).resolve()
python_id = identity(python.read_bytes())
argv = [str(python), '-I', '-S', '-B', str(SOURCE), '--repo', str(REPO)]
if phase != 'restore':
    argv += ['--restored', str(RESTORED), '--prerequisites', str(REPO / prerequisite)]
argv += ['--output', str(OUTPUT)]
environment = {'PATH': '', 'LC_ALL': 'C'}
EVIDENCE.mkdir(mode=0o700)
start = {'schema': 'heptakernel.scalar-math-local-original-invocation.v1',
         'parent_observer': identity(Path(__file__).read_bytes()),
         'phase': phase, 'stage': 'start', 'argv': argv, 'cwd': str(TASK),
         'environment': environment, 'source': identity(SOURCE.read_bytes()),
         'python_binary': python_id, 'python_version': sys.version, 'platform': platform.platform(),
         'all147_source_inputs': before, 'original_restored_toolchain_before': toolchain_before,
         'one_parent_process_start': 1, 'retry': False, 'timeout_seconds': 600,
         'original_compiler_calls_expected': 0 if phase == 'restore' else 2,
         'official_GitHub_CI_result': None, 'same_as_CI_environment_claimed': False}
save('start.json', start)

def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (600, 600))
    resource.setrlimit(resource.RLIMIT_FSIZE, (67108864, 67108864))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))

began = time.monotonic()
timed_out = False
with (EVIDENCE / 'stdout').open('xb') as out, (EVIDENCE / 'stderr').open('xb') as err:
    child = subprocess.Popen(argv, cwd=TASK, env=environment, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=err, start_new_session=True, preexec_fn=limits)
    try:
        code = child.wait(timeout=600)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(child.pid, signal.SIGKILL)
        code = child.wait(timeout=10)
elapsed = time.monotonic() - began
after = read_files(REPO)
assert before == after and identity(python.read_bytes()) == python_id
if phase != 'restore':
    assert read_files(RESTORED) == toolchain_before
outputs = read_files(OUTPUT) if OUTPUT.exists() else {}
stdout, stderr = (EVIDENCE / 'stdout').read_bytes(), (EVIDENCE / 'stderr').read_bytes()
result = {**start, 'stage': 'result', 'exit_code': code, 'timed_out': timed_out,
          'elapsed_seconds': elapsed, 'stdout': identity(stdout), 'stderr': identity(stderr),
          'all_original_sources_and_toolchain_unchanged': True, 'outputs': outputs,
          'all_original_partial_outputs_preserved': True}
rid = save('result.json', result)
print(json.dumps({'phase': phase, 'exit_code': code, 'timed_out': timed_out, 'elapsed_seconds': elapsed,
                  'result': rid, 'output_files': len(outputs), 'stdout': stdout.decode('utf-8'),
                  'stderr': stderr.decode('utf-8')}, sort_keys=True))
sys.exit(code if 0 <= code <= 125 else 1)
