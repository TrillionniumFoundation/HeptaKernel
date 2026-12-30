#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the complete dynamic bulk archive and frozen sources before publication."""
import hashlib,json,sys,tarfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]

def deny_execution(event,args):
    if event.startswith(('subprocess.','ctypes.')) or event in ('os.system','os.exec','os.posix_spawn','os.fork'):
        raise AssertionError(('Publication reader cannot execute',event))

def identity(path):
    raw=path.read_bytes()
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=path.stat().st_mode&0o777)

sys.addaudithook(deny_execution)
receipt=json.loads((HERE/'receipt.json').read_text())
manifest=json.loads((HERE/'manifest.json').read_text())
independent=json.loads((HERE/'independent-readback.json').read_text())
assert receipt['status']=='NATIVE_AND_AUDITED_REPLAY_PASS'
assert independent['status']=='PASS' and manifest['status']=='ARCHIVE_READBACK_PASS'
assert receipt['full_linux_acceptance']==independent['full_linux_acceptance']=='HOLD'
assert not receipt['default_runtime_adopted'] and not independent['default_runtime_adopted']
assert receipt['all_qualified_inputs_unchanged_after_first_native_build']
assert not receipt['preliminary_reference_is_campaign_proof'] and not independent['preliminary_reference_is_campaign_proof']
archive=HERE/'raw-evidence.tar.xz'
assert identity(archive)==receipt['archive']==manifest['archive']
assert receipt['archive']['bytes']==independent['archive']['bytes']==5314836
assert receipt['archive']['sha256']==independent['archive']['sha256']=='a8ca031f818521b85ac1c17c8058b8fa1ce4fe94b727735c1681a2ad7c15e8cd'
assert identity(HERE/'independent-readback.py')['sha256']=='626feb633c9032605e0b93992d277cbfb87353bf3394dd0702fa152ecb99fa40'
assert identity(HERE/'independent-readback.json')['sha256']=='213c2f0dda654afb05ec66022e2b5c037291edd5fb47ebcc87f005bfcbc488b4'
selected={'build/report.json','build/compiler-attempts.jsonl','native/report.json','replay/report.json',
          'historical-reference-r1/report.json'}
seen=set();logical=0;payloads={}
with tarfile.open(archive,'r:xz') as source:
    for member in source:
        assert member.isfile() and not member.issparse() and member.name not in seen
        assert not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
        seen.add(member.name);raw=source.extractfile(member).read()
        actual=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=member.mode&0o777)
        assert actual==manifest['files'][member.name],member.name
        logical+=len(raw)
        if member.name in selected:payloads[member.name]=raw
assert seen==set(manifest['files']) and set(payloads)==selected
assert len(seen)==receipt['archive_members']==independent['archive']['members']==1203
assert logical==receipt['archive_logical_bytes']==independent['archive']['logical_bytes']==132046114
for stage in ('build','native','replay'):
    assert manifest['files'][stage+'/report.json']==receipt[stage+'_report']
build=json.loads(payloads['build/report.json']);native=json.loads(payloads['native/report.json'])
replay=json.loads(payloads['replay/report.json']);source_bytes=0
for relative,expected in build['source_inputs'].items():
    actual=identity(ROOT/relative)
    assert actual['bytes']==expected['bytes'] and actual['sha256']==expected['sha256'],relative
    assert actual==manifest['files']['bound-source/'+relative],relative
    source_bytes+=actual['bytes']
assert len(build['source_inputs'])==receipt['bound_source_inputs']==independent['source_inputs']==114
assert source_bytes==receipt['bound_source_bytes']==1304555
assert build['status']=='COMPILED' and native['status']==replay['status']=='PASS'
attempts=[json.loads(line) for line in payloads['build/compiler-attempts.jsonl'].splitlines()]
assert attempts==independent['observed_compiler_attempts'] and len(attempts)==27
assert build['attempted_compiler_processes']==build['hia_compiler_processes']==27
assert receipt['hia_compiler_attempts']==receipt['hia_compiler_processes']==27
assert receipt['native_gate_calls']==build['native_prelink_calls']==9
assert receipt['export_stack_proofs']==27 and receipt['public_abi']==independent['public_abi']==build['public_abi']
assert {key:row['physical_words'] for key,row in receipt['public_abi']['exports'].items()}=={
    'native_linux_bitmap_zero64_v2':3,'native_linux_bitmap_fill64_v2':3,'native_linux_bitmap_copy64_v2':5}
assert independent['stack_required_bytes']['correct']=={
    'native_linux_bitmap_zero64_v2':7936,'native_linux_bitmap_fill64_v2':7936,'native_linux_bitmap_copy64_v2':8464}
assert max(v for row in independent['stack_required_bytes'].values() for v in row.values())==receipt['maximum_export_stack_bytes']==8608
assert receipt['stack_policy_bytes']==65536
assert receipt['hia_attempts']==receipt['hia_returns']==independent['counts']['hia_calls']==native['hia_calls']==5508
assert receipt['original_c_attempts']==receipt['original_c_returns']==independent['counts']['original_c_calls']==native['original_c_calls']==4274
assert receipt['ffi_attempt_return_events']==independent['counts']['ffi_events']==19564
assert receipt['actual_c_return_types']=={'zero':'void','fill':'void','copy':'void'}
assert receipt['void_original_c_returns_preserved_as_none'] and independent['counts']['void_c_calls']==4274
assert receipt['saved_observation_controls']==sum(map(len,independent['saved_observation_controls']))==46
assert sum(independent['replay_static_decoders'].values())==27
assert [independent['counts'][key] for key in ('persistent_calls','persistent_transitions','persistent_caller_byte_assignments')]==[12,11,5]
assert independent['counts']['c_all_active_required_ends_at_guard_calls']==257
assert [independent['counts']['c_required_end_at_guard/'+str(i)] for i in range(2)]==[257,77]
assert independent['counts']['one_mib_hia_calls']==independent['counts']['one_mib_c_calls']==6
assert independent['counts']['group/raw-pointer']==1033 and independent['raw_C_pointer_calls']==0
assert receipt['workflow_dependency_filters']['event_path_entries']==dict(push=115,pull_request=115)
assert receipt['original_full_files']==independent['complete_original_C_files']==23
assert receipt['exact_original_regions']==independent['unchanged_original_C_regions']==13
assert receipt['exact_original_region_bytes']==independent['original_C_selected_bytes']==1460
assert independent['original_C_functions']==5 and independent['original_C_function_bytes']==882
failed=json.loads(payloads['historical-reference-r1/report.json'])
assert failed['status']=='FAIL' and failed['original_c_compiler_attempts']==1 and failed['original_c_compilations']==0
assert failed['compiler_driver_processes_started']==6
assert failed['library_loads']==failed['hia_calls']==failed['original_c_calls']==failed['guest_executions']==0
history=independent['reference_preparation_history']
assert history['failed_C_compile_attempts']==receipt['historical_failed_c_compile_attempts']==1
assert history['all_original_regions_and_original_source_locks_unchanged']
assert history['separate_preliminary_C_compilations']==receipt['separate_current_reference_preflight_c_compilations']==2
assert receipt['qualified_campaign_c_compilations']==2 and receipt['total_retained_c_compile_attempts']==5
audit=independent['independent_reader_execution_audit']
assert not audit['rejected_attempts']
assert all(audit[key]==0 for key in ('new_HIA_or_original_C_calls','new_compilers','new_guests','new_library_loads','new_static_decoders','new_subprocesses'))
assert all(replay[key]==0 for key in ('new_compilers','new_guests','new_library_loads','new_original_c_calls','new_subject_calls'))
assert replay['replayed_hia_calls']==5508 and replay['replayed_original_c_calls']==4274
report=dict(schema='heptakernel.bitmap-bulk-dynamic-publication-review.v2',status='PASS',
    parent_commit='66f981fced824660676566927eed2f95a51a0300',archive=identity(archive),
    archive_members=len(seen),archive_logical_bytes=logical,current_bound_source_inputs=len(build['source_inputs']),
    current_bound_source_bytes=source_bytes,hia_calls=5508,original_void_c_calls=4274,ffi_attempt_return_events=19564,
    attempted_hia_compiler_processes=27,completed_hia_compiler_processes=27,original_gate_calls=9,
    export_stack_proofs=27,maximum_export_stack_bytes=8608,saved_observation_controls=46,
    one_mib_hia_calls=6,one_mib_original_c_calls=6,historical_failed_c_compile_attempts=1,
    preliminary_successful_c_compilations=2,campaign_successful_c_compilations=2,
    complete_original_c_files=23,original_c_regions=13,original_c_functions=5,
    build_native_replay_and_failed_reports_read_from_retained_archive=True,
    receipts={name:identity(HERE/name) for name in ('receipt.json','manifest.json','independent-readback.py','independent-readback.json','root-review.py')},
    new_target_calls=0,new_compilers=0,new_library_loads=0,new_decoders=0,new_guests=0,
    default_runtime_adopted=False,full_linux_acceptance='HOLD')
(HERE/'root-review.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k!='receipts'},sort_keys=True))
