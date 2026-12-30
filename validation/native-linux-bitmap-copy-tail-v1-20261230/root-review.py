#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Publication boundary: current bound source and the complete retained capsule."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def deny_execution(event, args):
    if event.startswith(('subprocess.', 'ctypes.')) or event in ('os.system', 'os.exec', 'os.posix_spawn', 'os.fork'):
        raise AssertionError(('Publication reader cannot execute', event))


def identity(path):
    raw = path.read_bytes()
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), mode=path.stat().st_mode & 0o777)


sys.addaudithook(deny_execution)
receipt = json.loads((HERE / 'receipt.json').read_text())
manifest = json.loads((HERE / 'manifest.json').read_text())
independent = json.loads((HERE / 'independent-readback.json').read_text())
assert receipt['status'] == 'NATIVE_AND_AUDITED_REPLAY_PASS'
assert independent['status'] == 'PASS'
assert manifest['status'] == 'ARCHIVE_READBACK_PASS'
assert receipt['full_linux_acceptance'] == independent['full_linux_acceptance'] == 'HOLD'
assert not receipt['default_runtime_adopted'] and not independent['default_runtime_adopted']
assert not receipt['old_reference_preflight_used_for_qualification']
archive = HERE / 'raw-evidence.tar.xz'
assert identity(archive) == receipt['archive']
seen = set()
logical = 0
with tarfile.open(archive, 'r:xz') as source:
    for member in source:
        assert member.isfile() and member.name not in seen
        assert not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
        seen.add(member.name)
        raw = source.extractfile(member).read()
        actual = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), mode=member.mode & 0o777)
        assert actual == manifest['files'][member.name], member.name
        logical += len(raw)
assert seen == set(manifest['files'])
assert len(seen) == receipt['archive_members'] == 1045
assert logical == receipt['archive_logical_bytes'] == 32443934
build_path = Path(manifest['original_roots']['build']) / 'report.json'
assert identity(build_path) == receipt['build_report']
build = json.loads(build_path.read_text())
source_bytes = 0
for relative, expected in build['source_inputs'].items():
    path = ROOT / relative
    actual = identity(path)
    assert actual['bytes'] == expected['bytes'] and actual['sha256'] == expected['sha256'], relative
    assert actual == manifest['files']['bound-source/' + relative], relative
    source_bytes += actual['bytes']
assert len(build['source_inputs']) == 114 and source_bytes == 1271717
assert receipt['hia_attempts'] == receipt['hia_returns'] == 9475
assert receipt['original_c_attempts'] == receipt['original_c_returns'] == 6670
assert receipt['actual_void_ffi_returns_none'] == 6670
assert receipt['ffi_attempt_return_events'] == 32290
assert receipt['hia_compiler_processes'] == 21 and receipt['native_gate_calls'] == 7
assert receipt['export_stack_proofs'] == 14 and receipt['maximum_export_stack_bytes'] == 18832
report = dict(schema='heptakernel.bitmap-copy-tail-publication-review.v1', status='PASS',
    parent_commit='25c788387f244f2e10ecc6be85299988117e4a26',
    archive=identity(archive), archive_members=len(seen), archive_logical_bytes=logical,
    current_bound_source_inputs=len(build['source_inputs']), current_bound_source_bytes=source_bytes,
    hia_calls=9475, original_void_c_calls=6670, ffi_attempt_return_events=32290,
    original_hia_compiler_processes=21, original_gate_calls=7, export_stack_proofs=14,
    maximum_export_stack_bytes=18832,
    receipts={name: identity(HERE / name) for name in ('receipt.json', 'manifest.json',
        'independent-readback.py', 'independent-readback.json', 'root-review.py')},
    initial_publication_reader_status_label_assumption='Expected PASS for manifest; corrected to its exact ARCHIVE_READBACK_PASS. Qualification inputs and executions unchanged.',
    new_target_calls=0, new_compilers=0, new_library_loads=0, new_decoders=0, new_guests=0,
    default_runtime_adopted=False, full_linux_acceptance='HOLD')
(HERE / 'root-review.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({k: v for k, v in report.items() if k != 'receipts'}, sort_keys=True))
