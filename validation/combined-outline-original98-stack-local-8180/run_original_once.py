#!/usr/bin/env python3
"""One recorded local invocation of the unchanged original98 stack driver."""
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import signal
import subprocess
import sys
import time

BASE = Path('/workspace/scratch/8180d1087e74')
TASK = BASE / 'stack-local-work'
INPUT = TASK / 'inputs'
ORIGINAL = INPUT / 'original-inputs'
INSPECTION = Path('/__w/_temp/heptakernel-combined-outline-original98-inspector/run/inspection')
OUT = TASK / 'actual-analysis'
EVIDENCE = TASK / 'local-invocation'
os.umask(0o077)

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def save(name, value):
    raw = json.dumps(value, sort_keys=True, indent=2).encode() + b'\n'
    with (EVIDENCE / name).open('xb') as f:
        f.write(raw)
    assert (EVIDENCE / name).read_bytes() == raw
    return identity(raw)

restored_raw = (TASK / 'input-restoration.json').read_bytes()
restored = json.loads(restored_raw)
assert restored['status'] == 'EXACT126_ORIGINAL_INPUT_BYTES_AND_MODES_RESTORED'
assert len(restored['roles']) == 126
for row in restored['roles']:
    p = Path(row['path'])
    assert p.is_file() and not p.is_symlink() and p.stat().st_mode & 0o777 == 0o600
    assert identity(p.read_bytes()) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}
assert not OUT.exists() and not EVIDENCE.exists()
EVIDENCE.mkdir(mode=0o700)
python = Path(sys.executable).resolve()
python_id = identity(python.read_bytes())
argv = [str(python), '-I', '-S', '-B', str(ORIGINAL / 'original-stack-bound.py'),
        '--link-directory', str(INPUT / 'link'),
        '--link-review', str(ORIGINAL / 'independent-image-review.json'),
        '--views-helper', str(ORIGINAL / 'original-views-stack-helper.py'),
        '--analyzer', str(ORIGINAL / 'original-Analyzer.py'),
        '--policy', str(ORIGINAL / 'original-stack-policy.json'),
        '--inspection-directory', str(INSPECTION), '--output', str(OUT)]
environment = {'PATH': '', 'LC_ALL': 'C'}
start = {'schema': 'heptakernel.original98-local-stack-invocation.v1',
         'phase': 'start', 'argv': argv, 'cwd': str(TASK), 'environment': environment,
         'input_restoration': identity(restored_raw), 'python_binary': python_id,
         'python_version': sys.version, 'platform': platform.platform(),
         'timeout_seconds': 600, 'child_process_starts': 1, 'retry_allowed': False,
         'unchanged_policy': {'boot_capacity_bytes': 65536, 'syscall_capacity_bytes': 262144,
                              'minimum_capacity_multiple': 3, 'additional_reserve_bytes': 4096},
         'GitHub_CI_result': None, 'OS_environment_equivalent_to_CI_claimed': False}
save('start.json', start)

def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (600, 600))
    resource.setrlimit(resource.RLIMIT_FSIZE, (67108864, 67108864))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))

began = time.monotonic()
timed_out = False
with (EVIDENCE / 'stdout').open('xb') as stdout, (EVIDENCE / 'stderr').open('xb') as stderr:
    proc = subprocess.Popen(argv, cwd=TASK, env=environment, stdin=subprocess.DEVNULL,
                            stdout=stdout, stderr=stderr, start_new_session=True, preexec_fn=limits)
    try:
        code = proc.wait(timeout=600)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, signal.SIGKILL)
        code = proc.wait(timeout=10)
elapsed = time.monotonic() - began
assert identity(python.read_bytes()) == python_id
for row in restored['roles']:
    p = Path(row['path'])
    assert identity(p.read_bytes()) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}
    assert p.stat().st_mode & 0o777 == row['mode']
outputs = []
if OUT.exists():
    for path in sorted(OUT.rglob('*')):
        assert not path.is_symlink()
        if path.is_file():
            outputs.append({'path': path.relative_to(OUT).as_posix(),
                            'mode': path.stat().st_mode & 0o777, **identity(path.read_bytes())})
raw_stdout = (EVIDENCE / 'stdout').read_bytes()
raw_stderr = (EVIDENCE / 'stderr').read_bytes()
result = {**start, 'phase': 'result', 'exit_code': code, 'timed_out': timed_out,
          'elapsed_seconds': elapsed, 'stdout': identity(raw_stdout), 'stderr': identity(raw_stderr),
          'all126_original_inputs_and_modes_unchanged_afterward': True,
          'complete_original_outputs': outputs, 'all_partial_outputs_preserved': True,
          'original_analyzer_source_modified': False,
          'new_compiler_linker_objdump_HIA_native_or_guest_entries': 0}
result_id = save('result.json', result)
print(json.dumps({'exit_code': code, 'timed_out': timed_out, 'elapsed_seconds': elapsed,
                  'result': result_id, 'stdout': raw_stdout.decode('utf-8'),
                  'stderr_bytes': len(raw_stderr), 'outputs': outputs}, sort_keys=True))
sys.exit(code if 0 <= code <= 125 else 1)
