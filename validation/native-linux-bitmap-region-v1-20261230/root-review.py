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
assert receipt['all_qualified_inputs_unchanged_after_first_native_build']
assert not receipt['preliminary_reference_is_campaign_proof'] and not independent['preliminary_reference_is_campaign_proof']
archive = HERE / 'raw-evidence.tar.xz'
assert identity(archive) == receipt['archive'] == manifest['archive']
assert receipt['archive']['sha256'] == independent['archive']['sha256']
seen = set()
logical = 0
build_payload = None
with tarfile.open(archive, 'r:xz') as source:
    for member in source:
        assert member.isfile() and member.name not in seen
        assert not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
        seen.add(member.name)
        raw = source.extractfile(member).read()
        actual = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), mode=member.mode & 0o777)
        assert actual == manifest['files'][member.name], member.name
        logical += len(raw)
        if member.name == 'build/report.json': build_payload = raw
assert seen == set(manifest['files'])
assert len(seen) == receipt['archive_members'] == independent['archive']['members'] == 1068
assert logical == receipt['archive_logical_bytes'] == independent['archive']['logical_bytes'] == 34729383
assert build_payload is not None
assert manifest['files']['build/report.json'] == receipt['build_report']
build = json.loads(build_payload)
source_bytes = 0
for relative, expected in build['source_inputs'].items():
    path = ROOT / relative
    actual = identity(path)
    assert actual['bytes'] == expected['bytes'] and actual['sha256'] == expected['sha256'], relative
    assert actual == manifest['files']['bound-source/' + relative], relative
    source_bytes += actual['bytes']
assert len(build['source_inputs']) == receipt['bound_source_inputs'] == 115
assert source_bytes == receipt['bound_source_bytes'] == 1643197
assert receipt['hia_attempts'] == receipt['hia_returns'] == independent['counts']['hia_calls'] == 6306
assert receipt['original_c_attempts'] == receipt['original_c_returns'] == independent['counts']['original_c_calls'] == 4368
assert sorted(receipt['actual_c_return_types'].values()) == ['signed-int32', 'signed-int32', 'void']
assert receipt['void_original_c_returns_preserved_as_none']
assert receipt['observed_counts']['integer_c_calls'] == independent['counts']['integer_c_calls'] == 2974
assert receipt['observed_counts']['void_c_calls'] == independent['counts']['void_c_calls'] == 1394
assert receipt['signed_original_c_returns_extended_to_u64']
assert receipt['ffi_attempt_return_events'] == independent['counts']['ffi_events'] == 21348
assert receipt['hia_compiler_processes'] == 24 and receipt['native_gate_calls'] == 8
assert receipt['export_stack_proofs'] == 24 and receipt['maximum_export_stack_bytes'] == 21040
assert receipt['saved_observation_controls'] == 37
assert receipt['observed_counts']['original_c_error_calls'] == 1981
assert receipt['observed_counts']['original_c_busy_calls'] == 1011
assert receipt['observed_counts']['original_c_no_memory_calls'] == 970
assert receipt['workflow_dependency_filters']['event_path_entries'] == {'push': 116, 'pull_request': 116}
audit = independent['independent_reader_execution_audit']
assert not audit['rejected_attempts']
assert all(audit[key] == 0 for key in ('new_HIA_or_original_C_calls', 'new_compilers',
    'new_guests', 'new_library_loads', 'new_static_decoders', 'new_subprocesses'))
report = dict(schema='heptakernel.bitmap-region-publication-review.v1', status='PASS',
    parent_commit='10c7af732c87d7b4048e021ffc261e8387610f1e',
    archive=identity(archive), archive_members=len(seen), archive_logical_bytes=logical,
    current_bound_source_inputs=len(build['source_inputs']), current_bound_source_bytes=source_bytes,
    hia_calls=6306, original_int32_c_calls=2974, original_void_c_calls=1394, ffi_attempt_return_events=21348,
    original_hia_compiler_processes=24, original_gate_calls=8, export_stack_proofs=24,
    maximum_export_stack_bytes=21040, saved_observation_controls=37,
    original_c_error_calls=1981, original_c_busy_calls=1011, original_c_no_memory_calls=970,
    build_report_read_from_retained_archive=True,
    receipts={name: identity(HERE / name) for name in ('receipt.json', 'manifest.json',
        'independent-readback.py', 'independent-readback.json', 'root-review.py')},
    new_target_calls=0, new_compilers=0, new_library_loads=0, new_decoders=0, new_guests=0,
    default_runtime_adopted=False, full_linux_acceptance='HOLD')
(HERE / 'root-review.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({k: v for k, v in report.items() if k != 'receipts'}, sort_keys=True))
