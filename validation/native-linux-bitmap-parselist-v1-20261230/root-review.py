#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Publication boundary: current bound source and complete retained evidence."""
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
assert not receipt['historical_harness_preflight_is_final_source_proof']
assert not independent['historical_harness_preflight_used_as_final_build_inputs']
archive = HERE / 'raw-evidence.tar.xz'
assert identity(archive) == receipt['archive'] == manifest['archive']
assert receipt['archive']['sha256'] == independent['archive']['sha256']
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
assert len(seen) == receipt['archive_members'] == independent['archive']['members'] == 1263
assert logical == receipt['archive_logical_bytes'] == independent['archive']['logical_bytes'] == 35715788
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
assert len(build['source_inputs']) == receipt['bound_source_inputs'] == 122
assert source_bytes == receipt['bound_source_bytes'] == 1669697
assert receipt['hia_attempts'] == receipt['hia_returns'] == independent['counts']['hia_calls'] == 3280
assert receipt['original_c_attempts'] == receipt['original_c_returns'] == independent['counts']['original_c_calls'] == 2730
assert receipt['actual_c_return_type'] == 'signed-int32'
assert receipt['signed_original_c_returns_extended_to_u64']
assert receipt['ffi_attempt_return_events'] == independent['counts']['ffi_events'] == 12020
assert receipt['hia_compiler_processes'] == 24 and receipt['native_gate_calls'] == 8
assert receipt['export_stack_proofs'] == 8 and receipt['maximum_export_stack_bytes'] == 30784
assert receipt['saved_observation_controls'] == 33
assert receipt['observed_counts']['original_c_error_calls'] == 2089
assert receipt['observed_counts']['original_c_region_preserving_error_calls'] == 259
assert receipt['workflow_dependency_filters']['event_path_entries'] == {'push': 123, 'pull_request': 123}
audit = independent['independent_reader_execution_audit']
assert not audit['rejected_attempts']
assert all(audit[key] == 0 for key in ('new_HIA_or_original_C_calls', 'new_compilers',
    'new_guests', 'new_library_loads', 'new_static_decoders', 'new_subprocesses'))
report = dict(schema='heptakernel.bitmap-parselist-publication-review.v1', status='PASS',
    parent_commit='b47b8f01d312f342c8610f5b611efaecabde9ca2',
    archive=identity(archive), archive_members=len(seen), archive_logical_bytes=logical,
    current_bound_source_inputs=len(build['source_inputs']), current_bound_source_bytes=source_bytes,
    hia_calls=3280, original_signed_int32_c_calls=2730, ffi_attempt_return_events=12020,
    original_hia_compiler_processes=24, original_gate_calls=8, export_stack_proofs=8,
    maximum_export_stack_bytes=30784, saved_observation_controls=33,
    original_c_error_calls=2089, original_c_region_preserving_error_calls=259,
    receipts={name: identity(HERE / name) for name in ('receipt.json', 'manifest.json',
        'independent-readback.py', 'independent-readback.json', 'root-review.py')},
    new_target_calls=0, new_compilers=0, new_library_loads=0, new_decoders=0, new_guests=0,
    default_runtime_adopted=False, full_linux_acceptance='HOLD')
(HERE / 'root-review.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({k: v for k, v in report.items() if k != 'receipts'}, sort_keys=True))
