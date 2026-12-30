#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the frozen binary bitmap qualification and its complete archive."""
import hashlib, json, sys, tarfile
from pathlib import Path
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
assert independent['status'] == 'PASS' and manifest['status'] == 'ARCHIVE_READBACK_PASS'
assert receipt['full_linux_acceptance'] == independent['full_linux_acceptance'] == 'HOLD'
assert not receipt['default_runtime_adopted'] and not independent['default_runtime_adopted']
assert receipt['all_qualified_inputs_unchanged_after_first_native_build']
assert not receipt['preliminary_reference_is_campaign_proof'] and not independent['preliminary_reference_is_campaign_proof']
archive = HERE / 'raw-evidence.tar.xz'
assert identity(archive) == receipt['archive'] == manifest['archive']
assert receipt['archive']['bytes'] == independent['archive']['bytes'] == 6258560
assert receipt['archive']['sha256'] == independent['archive']['sha256'] == '7e3589ea311600e74d7d5ad3788684de1c227d93e992c48074eb3d904361b3fd'
assert identity(HERE / 'independent-readback.py')['sha256'] == '8a84ae4916089ffac077b64f0b5c8b7902cb290e6a09420bc704456ea8502fa2'
assert identity(HERE / 'independent-readback.json')['sha256'] == '0bc906c032d8f5c80ca8749d75064ed7ef55b18da31510243fe69494e247a81c'
selected = {'build/report.json', 'build/compiler-attempts.jsonl', 'native/report.json', 'replay/report.json',
            'historical-independent-driver/report.json', 'historical-independent-driver/reader.py',
            'independent-observations/reader.py', 'independent-observations/report.json',
            'source-preparation/source-preparation-history.json'}
seen, payloads, logical = set(), {}, 0
with tarfile.open(archive, 'r:xz') as source:
    for member in source:
        assert member.isfile() and not member.issparse() and member.name not in seen
        assert not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
        seen.add(member.name)
        raw = source.extractfile(member).read()
        actual = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), mode=member.mode & 0o777)
        assert actual == manifest['files'][member.name], member.name
        logical += len(raw)
        if member.name in selected:
            payloads[member.name] = raw
assert seen == set(manifest['files']) and set(payloads) == selected
assert len(seen) == receipt['archive_members'] == independent['archive']['members'] == 1103
assert logical == receipt['archive_logical_bytes'] == independent['archive']['logical_bytes'] == 38823537
for stage in ('build', 'native', 'replay'):
    assert manifest['files'][stage + '/report.json'] == receipt[stage + '_report']
build = json.loads(payloads['build/report.json'])
native = json.loads(payloads['native/report.json'])
replay = json.loads(payloads['replay/report.json'])
source_bytes = 0
for relative, expected in build['source_inputs'].items():
    actual = identity(ROOT / relative)
    assert actual['bytes'] == expected['bytes'] and actual['sha256'] == expected['sha256'], relative
    assert actual == manifest['files']['bound-source/' + relative], relative
    source_bytes += actual['bytes']
assert len(build['source_inputs']) == receipt['bound_source_inputs'] == independent['source_inputs'] == 114
assert source_bytes == receipt['bound_source_bytes'] == 1363021
assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
attempts = [json.loads(line) for line in payloads['build/compiler-attempts.jsonl'].splitlines()]
assert attempts == independent['observed_compiler_attempts'] and len(attempts) == 27
assert build['attempted_compiler_processes'] == build['hia_compiler_processes'] == 27
assert receipt['hia_compiler_attempts'] == receipt['hia_compiler_processes'] == 27
assert receipt['native_gate_calls'] == build['native_prelink_calls'] == 9
assert receipt['export_stack_proofs'] == 36
assert receipt['public_abi'] == independent['public_abi'] == build['public_abi']
assert {key: row['physical_words'] for key, row in receipt['public_abi']['exports'].items()} == {
    'native_linux_bitmap_and64_v2': 6, 'native_linux_bitmap_or64_v2': 6,
    'native_linux_bitmap_xor64_v2': 6, 'native_linux_bitmap_andnot64_v2': 6}
assert independent['stack_required_bytes']['correct'] == {
    'native_linux_bitmap_and64_v2': 13024, 'native_linux_bitmap_or64_v2': 12640,
    'native_linux_bitmap_xor64_v2': 12832, 'native_linux_bitmap_andnot64_v2': 13216}
assert max(v for row in independent['stack_required_bytes'].values() for v in row.values()) == receipt['maximum_export_stack_bytes'] == 14032
assert receipt['stack_policy_bytes'] == 65536
counts = independent['counts']
assert receipt['hia_attempts'] == receipt['hia_returns'] == counts['hia_calls'] == native['hia_calls'] == 13046
assert receipt['original_c_attempts'] == receipt['original_c_returns'] == counts['original_c_calls'] == native['original_c_calls'] == 5516
assert receipt['ffi_attempt_return_events'] == counts['ffi_events'] == 37124
assert receipt['actual_c_return_types'] == {'and': 'bool8', 'andnot': 'bool8', 'or': 'void', 'xor': 'void'}
assert receipt['bool_original_c_returns_preserved_as_python_bool'] and receipt['void_original_c_returns_preserved_as_none']
assert [counts[k] for k in ('boolean_c_calls', 'true_boolean_c_calls', 'false_boolean_c_calls', 'void_c_calls')] == [2757, 2136, 621, 2759]
assert receipt['saved_observation_controls'] == sum(map(len, independent['saved_observation_controls'])) == 52
assert sum(independent['replay_static_decoders'].values()) == 27
assert [counts[k] for k in ('persistent_calls', 'persistent_transitions', 'persistent_caller_byte_assignments')] == [14, 13, 5]
assert [counts[k] for k in ('readonly_exact_alias_hia_calls', 'readonly_exact_alias_c_calls', 'readonly_partial_alias_hia_calls', 'readonly_partial_alias_c_calls')] == [81, 81, 355, 279]
assert counts['c_all_three_required_view_ends_at_guard_calls'] == 56
assert [counts['c_required_view_end_at_guard/' + str(i)] for i in range(3)] == [108, 56, 108]
assert counts['one_mib_hia_calls'] == counts['one_mib_c_calls'] == 8
assert counts['group/raw-pointer'] == 6268 and independent['raw_C_pointer_calls'] == 0
assert receipt['workflow_dependency_filters']['event_path_entries'] == dict(push=115, pull_request=115)
assert receipt['original_full_files'] == independent['complete_original_C_files'] == 24
assert receipt['exact_original_regions'] == independent['unchanged_original_C_regions'] == 17
assert receipt['exact_original_region_bytes'] == independent['original_C_selected_bytes'] == 3006
assert independent['original_C_functions'] == 8 and independent['original_C_function_bytes'] == 2394
failed = json.loads(payloads['historical-independent-driver/report.json'])
assert failed['status'] == 'FAIL_DRIVER_BEFORE_READER' and not failed['standalone_reader_started']
assert failed['new_reader_processes'] == failed['new_HIA_or_C_target_calls'] == failed['new_compilers'] == 0
assert payloads['historical-independent-driver/reader.py'] == payloads['independent-observations/reader.py']
assert independent['historical_and_successful_reader_bytes_identical'] and not independent['historical_failed_driver_started_reader']
assert json.loads(payloads['independent-observations/report.json'])['status'] == 'PASS'
preparation = json.loads(payloads['source-preparation/source-preparation-history.json'])
assert preparation['compiler_calls'] == preparation['target_calls'] == 0
assert preparation['helper_creation_history']['compiler_calls'] == preparation['helper_creation_history']['target_calls'] == 0
assert receipt['historical_source_preparation_guard_failures'] == 2 and receipt['actual_c_compile_failures'] == 0
assert receipt['separate_current_reference_preflight_c_compilations'] == receipt['qualified_campaign_c_compilations'] == 2
assert receipt['total_retained_c_compile_attempts'] == 4
audit = independent['independent_reader_execution_audit']
assert not audit['rejected_attempts']
assert all(audit[key] == 0 for key in ('new_HIA_or_original_C_calls', 'new_compilers', 'new_guests', 'new_library_loads', 'new_static_decoders', 'new_subprocesses'))
assert all(replay[key] == 0 for key in ('new_compilers', 'new_guests', 'new_library_loads', 'new_original_c_calls', 'new_subject_calls'))
assert replay['replayed_hia_calls'] == 13046 and replay['replayed_original_c_calls'] == 5516
report = dict(schema='heptakernel.bitmap-binary-dynamic-publication-review.v2', status='PASS',
    review_base_commit='6d76d2a7afb2ea738060f9dddd7f09a040614d07', archive=identity(archive),
    archive_members=len(seen), archive_logical_bytes=logical, current_bound_source_inputs=114,
    current_bound_source_bytes=source_bytes, hia_calls=13046, original_c_calls=5516,
    original_bool_c_calls=2757, original_true_c_calls=2136, original_false_c_calls=621,
    original_void_c_calls=2759, ffi_attempt_return_events=37124,
    attempted_hia_compiler_processes=27, completed_hia_compiler_processes=27, original_gate_calls=9,
    export_stack_proofs=36, maximum_export_stack_bytes=14032, saved_observation_controls=52,
    one_mib_hia_calls=8, one_mib_original_c_calls=8, retained_calls=14, retained_transitions=13,
    retained_caller_updates=5, historical_failed_driver_started_reader=False,
    historical_source_creation_guard_failures=2, historical_c_compile_failures=0,
    preliminary_successful_c_compilations=2, campaign_successful_c_compilations=2,
    complete_original_c_files=24, original_c_regions=17, original_c_functions=8,
    build_native_replay_and_historical_reports_read_from_retained_archive=True,
    receipts={name: identity(HERE / name) for name in ('receipt.json', 'manifest.json', 'independent-readback.py', 'independent-readback.json', 'root-review.py')},
    new_target_calls=0, new_compilers=0, new_library_loads=0, new_decoders=0, new_guests=0,
    default_runtime_adopted=False, full_linux_acceptance='HOLD')
(HERE / 'root-review.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({k: v for k, v in report.items() if k != 'receipts'}, sort_keys=True))
