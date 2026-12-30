#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the frozen complement qualification and every retained archive member."""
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
assert receipt['archive']['bytes'] == independent['archive']['bytes'] == 5782016
assert receipt['archive']['sha256'] == independent['archive']['sha256'] == '7bc4ee7df9efca372d533727e18f6834ac74f8584b30f94e5072cca7fbe81455'
assert identity(HERE / 'independent-readback.py')['sha256'] == 'fd9b88e41b68d3c2990066527d1abb1789e8e8ee3ce41e26f2e1b3081b395df6'
assert identity(HERE / 'independent-readback.json')['sha256'] == 'eed8f56304527b69cc5499747c6c9b875e061504ff06cf308140e05b92df761b'
selected = {'build/report.json', 'build/compiler-attempts.jsonl', 'native/report.json',
            'replay/report.json', 'independent-observations/report.json',
            'reader-preparation-r1/process.json', 'reader-preparation-r2/process.json',
            'reader-preparation-r2/report.json', 'final-source-preflight/report.json',
            'execution/build/process.json', 'execution/native/process.json', 'execution/replay/process.json'}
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
assert len(seen) == receipt['archive_members'] == independent['archive']['members'] == 1237
assert logical == receipt['archive_logical_bytes'] == independent['archive']['logical_bytes'] == 35297525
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
assert source_bytes == receipt['bound_source_bytes'] == 1314194
assert build['status'] == 'COMPILED' and native['status'] == replay['status'] == 'PASS'
attempts = [json.loads(line) for line in payloads['build/compiler-attempts.jsonl'].splitlines()]
assert attempts == independent['observed_compiler_attempts'] and len(attempts) == 27
assert build['attempted_compiler_processes'] == build['hia_compiler_processes'] == 27
assert receipt['hia_compiler_attempts'] == receipt['hia_compiler_processes'] == 27
assert receipt['native_gate_calls'] == build['native_prelink_calls'] == 9
assert receipt['export_stack_proofs'] == 18
assert receipt['public_abi'] == independent['public_abi'] == build['public_abi']
assert {key: row['physical_words'] for key, row in receipt['public_abi']['exports'].items()} == {
    'native_linux_bitmap_complement64_v2': 5, 'native_linux_bitmap_complement_inplace64_v2': 3}
assert independent['stack_required_bytes']['correct'] == {
    'native_linux_bitmap_complement64_v2': 8608, 'native_linux_bitmap_complement_inplace64_v2': 8032}
assert max(v for row in independent['stack_required_bytes'].values() for v in row.values()) == receipt['maximum_export_stack_bytes'] == 8752
assert receipt['stack_policy_bytes'] == 65536
counts = independent['counts']
assert receipt['hia_attempts'] == receipt['hia_returns'] == counts['hia_calls'] == native['hia_calls'] == 7367
assert receipt['original_c_attempts'] == receipt['original_c_returns'] == counts['original_c_calls'] == native['original_c_calls'] == 6174
assert receipt['ffi_attempt_return_events'] == counts['ffi_events'] == 27082
assert receipt['actual_c_return_types'] == dict(complement='void', inplace='void')
assert receipt['void_original_c_returns_preserved_as_none']
assert counts['void_c_calls'] == 6174
assert receipt['full_last_word_inversion_without_mask']
assert receipt['inplace_hia_and_c_abi_exclude_spectator_source']
assert receipt['original_c_inplace_internal_alias_is_source_bound_not_two_ffi_pointers']
assert receipt['saved_observation_controls'] == sum(map(len, independent['saved_observation_controls'])) == 49
assert sum(independent['replay_static_decoders'].values()) == 27
assert [counts[k] for k in ('persistent_calls', 'persistent_transitions', 'persistent_caller_byte_assignments')] == [14, 13, 5]
assert counts['c_all_active_required_ends_at_guard_calls'] == receipt['protected_original_c_calls'] == 41
assert [counts['c_required_end_at_guard/' + str(i)] for i in range(2)] == [41, 14]
assert counts['one_mib_hia_calls'] == counts['one_mib_c_calls'] == 4
assert counts['group/raw-pointer'] == 791 and independent['raw_C_pointer_calls'] == 0
assert counts['group/protected'] == 206 and counts['group/ordinary'] == 6348
assert counts['group/incorrect'] == 8
assert receipt['workflow_dependency_filters']['event_path_entries'] == dict(push=115, pull_request=115)
assert receipt['original_full_files'] == independent['complete_original_C_files'] == 24
assert receipt['exact_original_regions'] == independent['unchanged_original_C_regions'] == 10
assert receipt['exact_original_region_bytes'] == independent['original_C_selected_bytes'] == 986
assert independent['original_C_functions'] == 2 and independent['original_C_function_bytes'] == 396
assert independent['reference_source_inputs'] == 75
history = independent['historical_reader_model_preflight_failure']
assert all(history[k] == 0 for k in ('new_HIA_or_C_target_calls', 'new_compilers', 'new_decoders'))
assert json.loads(payloads['reader-preparation-r1/process.json'])['exit'] == 1
assert json.loads(payloads['reader-preparation-r2/process.json'])['exit'] == 0
model_preflight = json.loads(payloads['reader-preparation-r2/report.json'])
assert model_preflight['status'] == 'PASS_READER_MODEL_AND_EXISTING_FILE_PREFLIGHT_ONLY'
assert model_preflight['catalog_checks'] == 7367
assert all(model_preflight[k] == 0 for k in ('new_compilers', 'new_decoders', 'new_library_loads', 'new_target_calls'))
delta = json.loads(payloads['final-source-preflight/report.json'])
assert delta['status'] == 'PASS_FINAL_SOURCE_DELTA_ONLY'
assert delta['changed_paths'] == ['docs/native-linux-bitmap-complement-dynamic-v2.md']
assert all(delta[k] == 0 for k in ('new_c_compilers', 'new_guests', 'new_hia_calls', 'new_original_c_calls', 'new_subject_compilers', 'new_target_library_loads', 'new_transport_probes'))
assert json.loads(payloads['independent-observations/report.json'])['status'] == 'PASS'
assert receipt['actual_c_compile_failures'] == 0
assert receipt['separate_current_reference_preflight_c_compilations'] == receipt['qualified_campaign_c_compilations'] == 2
assert receipt['total_retained_c_compile_attempts'] == 4
audit = independent['independent_reader_execution_audit']
assert not audit['rejected_attempts']
assert all(audit[key] == 0 for key in ('new_HIA_or_original_C_calls', 'new_compilers', 'new_guests', 'new_library_loads', 'new_static_decoders', 'new_subprocesses'))
assert all(replay[key] == 0 for key in ('new_compilers', 'new_guests', 'new_library_loads', 'new_original_c_calls', 'new_subject_calls'))
assert replay['replayed_hia_calls'] == 7367 and replay['replayed_original_c_calls'] == 6174
outer = {stage: json.loads(payloads['execution/' + stage + '/process.json']) for stage in ('build', 'native', 'replay')}
assert all(row['exit'] == 0 for row in outer.values())
report = dict(schema='heptakernel.bitmap-complement-dynamic-publication-review.v1', status='PASS',
    review_base_commit='8d3a456afb1a69bccfb184be77ee5c0f8acad66a', archive=identity(archive),
    archive_members=len(seen), archive_logical_bytes=logical, current_bound_source_inputs=114,
    current_bound_source_bytes=source_bytes, hia_calls=7367, original_c_calls=6174,
    original_void_c_calls=6174, ffi_attempt_return_events=27082,
    attempted_hia_compiler_processes=27, completed_hia_compiler_processes=27, original_gate_calls=9,
    export_stack_proofs=18, maximum_export_stack_bytes=8752, saved_observation_controls=49,
    one_mib_hia_calls=4, one_mib_original_c_calls=4, retained_calls=14, retained_transitions=13,
    retained_caller_updates=5, c_all_active_required_ends_at_guard_calls=41,
    c_required_view_end_at_guard=[41,14], full_last_word_inversion_without_mask=True,
    historical_reader_model_preflight_failures=1, prebuild_documentation_attribution_corrections=1,
    historical_c_compile_failures=0, preliminary_successful_c_compilations=2, campaign_successful_c_compilations=2,
    complete_original_c_files=24, original_c_regions=10, original_c_functions=2,
    original_execution_seconds={k: v['elapsed_seconds'] for k,v in outer.items()},
    build_native_replay_and_historical_reports_read_from_retained_archive=True,
    receipts={name: identity(HERE / name) for name in ('receipt.json','manifest.json','independent-readback.py','independent-readback.json','root-review.py')},
    new_target_calls=0, new_compilers=0, new_library_loads=0, new_decoders=0, new_guests=0,
    default_runtime_adopted=False, full_linux_acceptance='HOLD')
(HERE / 'root-review.json').write_text(json.dumps(report, sort_keys=True, indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k != 'receipts'}, sort_keys=True))
