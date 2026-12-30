#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the frozen relation bitmap qualification and its complete archive."""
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
assert receipt['archive']['bytes'] == independent['archive']['bytes'] == 5580988
assert receipt['archive']['sha256'] == independent['archive']['sha256'] == '7521249dd7e0823a49fa1305b2f147600d1be2c1310fc8e326888d1b3e6a4122'
assert identity(HERE / 'independent-readback.py')['sha256'] == '52758481049a46f68aad0ba4dafb2c66a62fb69183f2732895c37753bb3b43ce'
assert identity(HERE / 'independent-readback.json')['sha256'] == 'd408cca273dfa8f2dc4169dd83d7a1ed02bd05813772bf27a8edd2b4e782a691'
selected = {'build/report.json', 'build/compiler-attempts.jsonl', 'native/report.json',
            'replay/report.json', 'independent-observations/report.json',
            'reader-preparation/reader-preparation-history.json'}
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
assert len(seen) == receipt['archive_members'] == independent['archive']['members'] == 1201
assert logical == receipt['archive_logical_bytes'] == independent['archive']['logical_bytes'] == 36677827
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
assert len(build['source_inputs']) == receipt['bound_source_inputs'] == independent['source_inputs'] == 128
assert source_bytes == receipt['bound_source_bytes'] == 1473299
assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
attempts = [json.loads(line) for line in payloads['build/compiler-attempts.jsonl'].splitlines()]
assert attempts == independent['observed_compiler_attempts'] and len(attempts) == 27
assert build['attempted_compiler_processes'] == build['hia_compiler_processes'] == 27
assert receipt['hia_compiler_attempts'] == receipt['hia_compiler_processes'] == 27
assert receipt['native_gate_calls'] == build['native_prelink_calls'] == 9
assert receipt['export_stack_proofs'] == 36
assert receipt['public_abi'] == independent['public_abi'] == build['public_abi']
assert {key: row['physical_words'] for key, row in receipt['public_abi']['exports'].items()} == {
    'native_linux_bitmap_equal64_dynamic_v1': 4, 'native_linux_bitmap_intersects64_dynamic_v1': 4,
    'native_linux_bitmap_subset64_dynamic_v1': 4, 'native_linux_bitmap_or_equal64_dynamic_v1': 5}
assert independent['stack_required_bytes']['correct'] == {
    'native_linux_bitmap_equal64_dynamic_v1': 11344, 'native_linux_bitmap_intersects64_dynamic_v1': 11344,
    'native_linux_bitmap_subset64_dynamic_v1': 11440, 'native_linux_bitmap_or_equal64_dynamic_v1': 12544}
assert max(v for row in independent['stack_required_bytes'].values() for v in row.values()) == receipt['maximum_export_stack_bytes'] == 12928
assert receipt['stack_policy_bytes'] == 65536
counts = independent['counts']
assert receipt['hia_attempts'] == receipt['hia_returns'] == counts['hia_calls'] == native['hia_calls'] == 7711
assert receipt['original_c_attempts'] == receipt['original_c_returns'] == counts['original_c_calls'] == native['original_c_calls'] == 4297
assert receipt['ffi_attempt_return_events'] == counts['ffi_events'] == 24016
assert receipt['actual_c_return_types'] == {k: 'bool8' for k in ('equal','intersects','subset','or_equal')}
assert receipt['bool_original_c_returns_preserved_as_python_bool']
assert [counts[k] for k in ('boolean_c_calls','true_boolean_c_calls','false_boolean_c_calls')] == [4297,2297,2000]
assert counts.get('void_c_calls',0) == 0
assert receipt['binary_arity_ignores_third_offset'] and receipt['single_readonly_pool_alias_pointer_deltas_checked']
assert receipt['saved_observation_controls'] == sum(map(len, independent['saved_observation_controls'])) == 56
assert sum(independent['replay_static_decoders'].values()) == 27
assert [counts[k] for k in ('persistent_calls', 'persistent_transitions', 'persistent_caller_byte_assignments')] == [14, 13, 5]
assert [counts[k] for k in ('readonly_exact_alias_hia_calls', 'readonly_exact_alias_c_calls', 'readonly_partial_alias_hia_calls', 'readonly_partial_alias_c_calls')] == [287, 247, 180, 26]
assert counts['c_all_used_required_ends_at_guard_calls'] == 56
assert [counts['c_required_view_end_at_guard/' + str(i)] for i in range(3)] == [56, 108, 40]
assert counts['one_mib_hia_calls'] == counts['one_mib_c_calls'] == 8
assert counts['group/raw-pointer'] == 1482 and independent['raw_C_pointer_calls'] == 0
assert receipt['workflow_dependency_filters']['event_path_entries'] == dict(push=129, pull_request=129)
assert receipt['original_full_files'] == independent['complete_original_C_files'] == 38
assert receipt['exact_original_regions'] == independent['unchanged_original_C_regions'] == 19
assert receipt['exact_original_region_bytes'] == independent['original_C_selected_bytes'] == 4166
assert independent['original_C_functions'] == 9 and independent['original_C_function_bytes'] == 3346
preparation = json.loads(payloads['reader-preparation/reader-preparation-history.json'])
assert preparation['status'] == 'HISTORICAL_SOURCE_PREPARATION_GUARD_ONLY'
assert preparation['failed_creation_did_not_write_reader'] and preparation['observed_exit_code'] == 1
assert preparation['new_reader_processes'] == preparation['new_HIA_or_C_target_calls'] == preparation['new_compilers'] == 0
assert not independent['historical_preparation_started_reader']
assert json.loads(payloads['independent-observations/report.json'])['status'] == 'PASS'
assert receipt['actual_c_compile_failures'] == 0
assert receipt['separate_current_reference_preflight_c_compilations'] == receipt['qualified_campaign_c_compilations'] == 2
assert receipt['total_retained_c_compile_attempts'] == 4
audit = independent['independent_reader_execution_audit']
assert not audit['rejected_attempts']
assert all(audit[key] == 0 for key in ('new_HIA_or_original_C_calls', 'new_compilers', 'new_guests', 'new_library_loads', 'new_static_decoders', 'new_subprocesses'))
assert all(replay[key] == 0 for key in ('new_compilers', 'new_guests', 'new_library_loads', 'new_original_c_calls', 'new_subject_calls'))
assert replay['replayed_hia_calls'] == 7711 and replay['replayed_original_c_calls'] == 4297
report = dict(schema='heptakernel.bitmap-relations-dynamic-publication-review.v1', status='PASS',
    review_base_commit='44cb16dbd6005a10b0b816fb2a65ee55f3df9544', archive=identity(archive),
    archive_members=len(seen), archive_logical_bytes=logical, current_bound_source_inputs=128,
    current_bound_source_bytes=source_bytes, hia_calls=7711, original_c_calls=4297,
    original_bool_c_calls=4297, original_true_c_calls=2297, original_false_c_calls=2000,
    original_void_c_calls=0, ffi_attempt_return_events=24016,
    attempted_hia_compiler_processes=27, completed_hia_compiler_processes=27, original_gate_calls=9,
    export_stack_proofs=36, maximum_export_stack_bytes=12928, saved_observation_controls=56,
    one_mib_hia_calls=8, one_mib_original_c_calls=8, retained_calls=14, retained_transitions=13,
    retained_caller_updates=5, readonly_exact_alias_hia_calls=287, readonly_exact_alias_c_calls=247,
    readonly_partial_alias_hia_calls=180, readonly_partial_alias_c_calls=26,
    c_all_used_required_ends_at_guard_calls=56, c_required_view_end_at_guard=[56,108,40],
    historical_reader_preparation_started_reader=False, historical_source_creation_guard_failures=1,
    historical_c_compile_failures=0, preliminary_successful_c_compilations=2, campaign_successful_c_compilations=2,
    complete_original_c_files=38, original_c_regions=19, original_c_functions=9,
    build_native_replay_and_historical_reports_read_from_retained_archive=True,
    receipts={name: identity(HERE / name) for name in ('receipt.json','manifest.json','independent-readback.py','independent-readback.json','root-review.py')},
    new_target_calls=0,new_compilers=0,new_library_loads=0,new_decoders=0,new_guests=0,
    default_runtime_adopted=False,full_linux_acceptance='HOLD')
(HERE / 'root-review.json').write_text(json.dumps(report, sort_keys=True, indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k != 'receipts'},sort_keys=True))
