#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the complete remap archive and current source before publication."""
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
assert receipt['all_r2_qualified_inputs_unchanged_after_r2_native_build']
assert not receipt['preliminary_reference_is_campaign_proof'] and not independent['preliminary_reference_is_campaign_proof']
archive=HERE/'raw-evidence.tar.xz'
assert identity(archive)==receipt['archive']==manifest['archive']
assert receipt['archive']['bytes']==independent['archive']['bytes']==7831592
assert receipt['archive']['sha256']==independent['archive']['sha256']=='d2ee0b5d068f5070e0993808579dd6415f3dd845931f1a4a69b2ab3ffb0da207'
assert identity(HERE/'independent-readback.py')['sha256']=='5d624b25eaecda56233781e8df7306450d2cba5bd474cdc378f62a3a0979bd87'
assert identity(HERE/'independent-readback.json')['sha256']=='0df5c7267b3385a1d71f33242f7c4ad06226f71af2860f488075fba35be75a56'
seen=set();logical=0;payloads={}
selected={'build/report.json','build/compiler-attempts.jsonl','historical-build-r1/report.json','historical-build-r1/correct/report.json'}
with tarfile.open(archive,'r:xz') as source:
    for member in source:
        assert member.isfile() and member.name not in seen
        assert not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
        seen.add(member.name);raw=source.extractfile(member).read()
        actual=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=member.mode&0o777)
        assert actual==manifest['files'][member.name],member.name
        logical+=len(raw)
        if member.name in selected:payloads[member.name]=raw
assert seen==set(manifest['files']) and set(payloads)==selected
assert len(seen)==receipt['archive_members']==independent['archive']['members']==1590
assert logical==receipt['archive_logical_bytes']==independent['archive']['logical_bytes']==57914901
assert manifest['files']['build/report.json']==receipt['build_report']
build=json.loads(payloads['build/report.json']);source_bytes=0
for relative,expected in build['source_inputs'].items():
    actual=identity(ROOT/relative)
    assert actual['bytes']==expected['bytes'] and actual['sha256']==expected['sha256'],relative
    assert actual==manifest['files']['bound-source/'+relative],relative
    source_bytes+=actual['bytes']
assert len(build['source_inputs'])==receipt['bound_source_inputs']==independent['source_inputs']==137
assert source_bytes==receipt['bound_source_bytes']==2196321
assert build['status']=='COMPILED'
attempts=[json.loads(line) for line in payloads['build/compiler-attempts.jsonl'].splitlines()]
assert attempts==independent['observed_compiler_attempts'] and len(attempts)==24
assert build['attempted_compiler_processes']==build['hia_compiler_processes']==24
assert receipt['current_r2_attempted_hia_compiler_processes']==receipt['hia_compiler_processes']==24
assert receipt['native_gate_calls']==receipt['export_stack_proofs']==8
assert receipt['public_abi']==independent['public_abi']==build['public_abi']
assert receipt['public_abi']['exports']['native_linux_bitmap_remap64_v1']==dict(parameters=[7,6,1,1],physical_widths=[2,2,1,1],physical_words=6)
assert independent['stack_required_bytes']['correct']['native_linux_bitmap_remap64_v1']==62752
assert max(v for row in independent['stack_required_bytes'].values() for v in row.values())==receipt['maximum_export_stack_bytes']==62944
assert receipt['stack_policy_bytes']==65536
assert receipt['hia_attempts']==receipt['hia_returns']==independent['counts']['hia_calls']==9080
assert receipt['original_c_attempts']==receipt['original_c_returns']==independent['counts']['original_c_calls']==6122
assert receipt['ffi_attempt_return_events']==independent['counts']['ffi_events']==30404
assert receipt['actual_c_return_type']=='void' and receipt['void_original_c_returns_preserved_as_none']
assert receipt['observed_counts']['void_c_calls']==independent['counts']['void_c_calls']==6122
assert receipt['saved_observation_controls']==sum(map(len,independent['saved_observation_controls']))==42
assert sum(independent['replay_static_decoders'].values())==24
assert [independent['counts'][key] for key in ('persistent_calls','persistent_transitions','persistent_caller_byte_assignments')]==[12,11,7]
assert independent['counts']['c_all_four_required_view_ends_at_guard_calls']==12
assert [independent['counts']['c_required_view_end_at_guard/'+str(i)] for i in range(4)]==[23,12,12,23]
assert receipt['workflow_dependency_filters']['event_path_entries']==dict(push=138,pull_request=138)
assert receipt['original_full_files']==independent['complete_original_C_files']==41
assert receipt['exact_original_regions']==independent['unchanged_original_C_regions']==110
assert receipt['exact_original_region_bytes']==independent['original_C_selected_bytes']==22798
failed=independent['retained_failed_r1']
assert json.loads(payloads['historical-build-r1/report.json'])['status']=='FAIL'
assert json.loads(payloads['historical-build-r1/correct/report.json'])['status']=='FAIL'
assert failed['actual_subject_compiler_attempts']==receipt['historical_r1_attempted_hia_compiler_processes']==1
assert failed['subject_compiler_exit']==receipt['historical_r1_original_compiler_exit']==2
assert failed['HIA_target_calls']==failed['native_gate_calls']==failed['original_C_campaign_calls']==0
assert failed['public_physical_words']==9 and failed['original_public_limit']==6
assert not receipt['historical_r1_is_qualification'] and receipt['total_retained_hia_compiler_process_attempts']==25
audit=independent['independent_reader_execution_audit']
assert not audit['rejected_attempts']
assert all(audit[key]==0 for key in ('new_HIA_or_original_C_calls','new_compilers','new_guests','new_library_loads','new_static_decoders','new_subprocesses'))
report=dict(schema='heptakernel.bitmap-remap-publication-review.v1',status='PASS',parent_commit='ab7bb2073bbdf1e03f3462052cbdd565ca60d4be',
    archive=identity(archive),archive_members=len(seen),archive_logical_bytes=logical,current_bound_source_inputs=len(build['source_inputs']),current_bound_source_bytes=source_bytes,
    hia_calls=9080,original_void_c_calls=6122,ffi_attempt_return_events=30404,current_attempted_hia_compiler_processes=24,current_completed_hia_compiler_processes=24,
    historical_failed_r1_compiler_attempts=1,historical_failed_r1_compiler_exit=2,historical_failed_r1_gate_calls=0,historical_failed_r1_target_calls=0,
    original_gate_calls=8,public_physical_words=6,export_stack_proofs=8,correct_export_stack_bytes=62752,maximum_export_stack_bytes=62944,
    saved_observation_controls=42,complete_original_c_files=41,original_c_regions=110,original_c_functions=30,build_and_failed_reports_read_from_retained_archive=True,
    receipts={name:identity(HERE/name) for name in ('receipt.json','manifest.json','independent-readback.py','independent-readback.json','root-review.py')},
    new_target_calls=0,new_compilers=0,new_library_loads=0,new_decoders=0,new_guests=0,default_runtime_adopted=False,concurrent_atomic_equivalence_claimed=False,full_linux_acceptance='HOLD')
(HERE/'root-review.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k!='receipts'},sort_keys=True))
