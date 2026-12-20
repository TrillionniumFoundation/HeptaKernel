#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the measured five-export owner with retained pinned Linux wait records."""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,io,json,secrets,shutil,struct,sys,tarfile
from pathlib import Path,PurePosixPath
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_terminal_wait_build_support as native
import test_task_terminal_wait as ordinary
sha,identity= native.sha,native.identity
U64=(1<<64)-1;GUARD=64
PIN='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
REFERENCE_COMMIT='7ee82a9b39053e8ec4dc35565d805028d395d4d1'
REFERENCE_REPORT_SHA256='5b6d9a70e6975d4404c5aaa42cd1239f420dbe6ea35a2f011478b1697b024bc3'
ARCHIVE_MANIFEST_SHA256='234108d76cb73df71fff78223570acba575e5e382d31dfc86462a3fba44d36e6'
ARTIFACT_MANIFEST_SHA256='6c4d1fd3f22a3360bd3fd8534b028a9ed0d5e01a90da583e4ed2404186748063'
ARCHIVE_SHA256='9129ff4c051af649de1e3cb727aa0af47cc96925be848f40120d80dd24eab28b'
SOURCE_SHA256='324dac6112cd2663664f009e821ac5b874db9b4283a807c8f185a32d5d02ba3c'
OBJECT_SHA256='3a8933a52a6461baacc6491c817dedf38046f028b6ec2e807910d5fe5bab5e19'
TEXT_SHA256='030c321b4d369315feaad3609b8c441c973ea05f35f8dad75a54e174c8a0af28'
LIBRARY_SHA256='15fdc1f097dc56b99b51b2aa6ffad07d003e58f1c8c59f36c120b671178f2322'
LIBRARY_VARIANTS=(
    dict(name='gnu-and-sysv',bytes=51960,sha256=LIBRARY_SHA256),
    dict(name='gnu-only',bytes=51896,sha256='dc85c2a7cb9a4af5fff02e29e95de44dfc8bb8aa1e48b052a75caa2dc034eef6'),
)
OBSERVER_SHA256='544fc4c8bdaa4e2264ca9bc77b427c6c12e178c2f3f4a1eec0275e147234558a'
C_SOURCE_SHA256='b1f1c2042c15f4521f3d0ab7df20310f309a95fc7f487d4cc0047cf09c38599b'
SCHEMA='heptakernel.task-terminal-wait-linux-reference.v1'
WORDS=lambda *values:struct.pack('<'+'Q'*len(values),*(v&U64 for v in values))
WORD=lambda raw,at:struct.unpack_from('<Q',raw,at)[0]

def library_variant(library):
    """Select an exact reproduced container after the original native verifier."""
    assert type(library['bytes']) is int and type(library['sha256']) is str
    pair=library['bytes'],library['sha256']
    matches=[row for row in LIBRARY_VARIANTS if (row['bytes'],row['sha256'])==pair]
    assert len(matches)==1,('unqualified complete library container',pair)
    return dict(matches[0])

def reference_binding(directory):
    """Only reread fixed evidence. Never execute its C init, Linux, QEMU, or observer main."""
    directory=Path(directory).resolve()
    names=('report.json','archive-manifest.json','artifact-manifest.json','complete-evidence.tar.gz')
    inputs={name:identity(directory/name) for name in names}
    raw={name:(directory/name).read_bytes() for name in names}
    assert sha(raw['report.json'])==REFERENCE_REPORT_SHA256 and len(raw['report.json'])==119824
    assert sha(raw['complete-evidence.tar.gz'])==ARCHIVE_SHA256 and len(raw['complete-evidence.tar.gz'])==79044
    assert sha(raw['archive-manifest.json'])==ARCHIVE_MANIFEST_SHA256
    assert sha(raw['artifact-manifest.json'])==ARTIFACT_MANIFEST_SHA256
    report=json.loads(raw['report.json']);manifest=json.loads(raw['archive-manifest.json'])
    artifacts=json.loads(raw['artifact-manifest.json'])
    assert report['schema']=='heptakernel.linux-process-wait-normal-reference.v1' and report['status']=='PASS'
    assert report['linux_baseline']==PIN and report['linux_reference_only'] is True
    assert report['cases_per_execution']==64
    assert (report['pinned_linux_boots'],report['pinned_linux_fork_calls'],report['pinned_linux_wait4_calls'])==(2,128,384)
    assert (report['host_fork_calls'],report['host_wait4_calls'])==(64,192)
    assert report['native_hia_calls']==report['heptakernel_guest_executions']==report['readback_added_calls']==0
    assert report['runtime_qualified'] is report['default_wait4_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD'
    assert manifest['archive']==dict(bytes=79044,sha256=ARCHIVE_SHA256)
    assert manifest['source_candidate']=='fe54bacb2de6050126c0e4709b8a2bcd6877cf1f'
    assert manifest['all_members_roundtrip_verified'] is True
    assert manifest['external_kernel_and_qemu_distributions_embedded'] is False
    assert manifest['additional_linux_calls']==manifest['additional_native_calls']==0
    expected=manifest['members'];assert len(expected)==36
    members={}
    with tarfile.open(fileobj=io.BytesIO(raw['complete-evidence.tar.gz']),mode='r:gz') as archive:
        for entry in archive:
            name=entry.name;path=PurePosixPath(name)
            assert entry.isfile() and not path.is_absolute() and '..' not in path.parts
            assert name in expected and name not in members
            meta=expected[name];assert entry.size==meta['bytes'] and entry.size<=200000
            payload=archive.extractfile(entry).read()
            assert len(payload)==meta['bytes'] and sha(payload)==meta['sha256']
            members[name]=payload
    assert set(members)==set(expected)
    assert members['run/report.json']==raw['report.json']
    assert members['run/artifacts.json']==raw['artifact-manifest.json']
    assert len(artifacts)==report['artifact_files_reread']==33
    assert report['artifact_manifest']['bytes']==len(raw['artifact-manifest.json'])
    assert report['artifact_manifest']['sha256']==sha(raw['artifact-manifest.json'])
    assert set(members)=={'run/'+name for name in artifacts}|{'run/report.json','run/artifacts.json','prerequisites/reference-build-report.json'}
    for name,meta in artifacts.items():
        payload=members['run/'+name]
        assert len(payload)==meta['bytes'] and sha(payload)==meta['sha256']
    assert len(report['source_inputs'])==6
    for name,pair in report['source_inputs'].items():
        payload=members['run/sources/'+name]
        for meta in pair.values():assert (len(payload),sha(payload))==(meta['bytes'],meta['sha256'])
    observer=members['run/sources/tests/linux_process_wait_normal_reference.py']
    assert sha(observer)==OBSERVER_SHA256
    assert sha(members['run/sources/tests/linux_reference/process_wait_normal_init.c'])==C_SOURCE_SHA256
    # Reuse the pinned pure decoder and fixture generator, without importing its
    # module, running its main, or executing any process-producing statements.
    tree=ast.parse(observer);functions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ('cases','decode')]
    assert [n.name for n in functions]==['cases','decode']
    assert all(not n.decorator_list and not n.args.defaults and not n.args.kw_defaults for n in functions)
    namespace={'struct':struct,'sha':sha,'U64':U64}
    exec(compile(ast.Module(body=functions,type_ignores=[]),'pinned-linux-wait-pure-decoder','exec'),namespace)
    cases=namespace['cases']();assert len(cases)==64
    assert json.loads(members['run/case-inventory.json'])==[list(row) for row in cases]
    assert members['run/cases.bin']==b'WTREQ001'+WORDS(1,64,24,0)+b''.join(WORDS(*q) for q in cases)
    assert (len(members['run/cases.bin']),sha(members['run/cases.bin']))==(report['inputs']['bytes'],report['inputs']['sha256'])
    decoded={}
    for board,filename in (('pc','pc-records.bin'),('q35','q35-records.bin'),('host','host.stdout')):
        captured=members['run/'+filename];campaign=report['campaigns'][board]
        assert (len(captured),sha(captured))==(campaign['raw']['bytes'],campaign['raw']['sha256'])
        value=namespace['decode'](captured,cases)
        assert all(campaign[key]==item for key,item in value.items())
        assert campaign['pinned_linux_execution'] is (board!='host')
        assert value['kernel_release']==('6.18.64' if board=='host' else '7.3.4')
        decoded[board]=value
    assert decoded['pc']['rows']==decoded['q35']['rows']
    prerequisite=members['prerequisites/reference-build-report.json']
    assert (len(prerequisite),sha(prerequisite))==(report['reference_build_report']['bytes'],report['reference_build_report']['sha256'])
    built=json.loads(prerequisite);lock=json.loads(members['run/sources/compatibility/linux-shmem-reference-lock.json'])
    assert built['status']=='PASS' and built['linux_source']['commit']==PIN
    assert built['kernel_release']==lock['kernel_release']=='7.3.4'
    assert built['bzImage']['sha256']==report['reference_kernel']['sha256']==lock['bzImage_sha256']
    assert built['resolved_config_sha256']==report['reference_configuration']['sha256']==lock['configuration_sha256']
    assert len(report['retained_reference_artifacts'])==len(built['retained_artifacts'])==15
    for name,meta in built['retained_artifacts'].items():
        recorded=report['retained_reference_artifacts'][name]
        assert (recorded['bytes'],recorded['sha256'])==(meta['bytes'],meta['sha256'])
    assert report['tools']['qemu_binary']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
    def reread():
        for name,meta in inputs.items():assert identity(directory/name)==meta
        assert (directory/'complete-evidence.tar.gz').read_bytes()==raw['complete-evidence.tar.gz']
    reread()
    receipt=dict(reference_commit=REFERENCE_COMMIT,linux_commit=PIN,inputs=inputs,
        complete_archive_members_verified=36,complete_original_artifacts_reread=33,
        full_report_and_all_source_snapshots_verified=True,pure_original_decoder_reused=True,
        reference_build_report_bound=True,recorded_external_distribution_identities_retained=True,
        external_distribution_bytes_remeasured_here=False,external_distributions_executed_here=False,
        compared_boards=['pc','q35'],compared_pinned_cases=128,historical_pinned_wait4_calls=384,
        historical_pinned_fork_calls=128,host_release='6.18.64',host_wait4_calls_retained_but_excluded=192,
        linux_calls_added=0,linux_boots_added=0,guest_calls_added=0,source_files_modified=False)
    return receipt,members,decoded,reread


MAGIC=0x3130304c54414948;READY=0x3130505754414948
SIZES={'publish':(64,128,32),'prepare':(64,128,288),'consume':(288,128,32)}
EXPECTED_ENTRIES={'publish':128,'prepare':384,'validate':0,'consume':384}
EXPECTED_CALLS=896

def pattern(seed,name,size):
    return hashlib.shake_256(seed+name.encode()).digest(size)

def fixture_calls(seed,board,row,raw_record):
    """A format oracle driven by original Linux results; no production owner calls."""
    index=row['index'];prefix=f'{board}/{index:02d}'
    serial=index+(64 if board=='q35' else 0)
    parent,child=row['parent_pid'],row['child_pid']
    assert 1<=parent<=0x7fffffff and 1<=child<=0x7fffffff and parent!=child
    epoch=0x100000000+serial*4
    parent_inc=0x8000000000000001+serial*2
    child_inc=0x4000000000000001+serial*2
    assert row['observed_wait_status']==(row['raw_exit_code']&255)<<8
    assert row['live_wait_result']==0 and row['terminal_wait_result']==child and row['after_reap_result']==-10
    assert len(raw_record)==480 and sha(raw_record)==row['complete_record_sha256']
    fields=struct.unpack_from('<9Q',raw_record)
    assert fields==(index,row['raw_exit_code'],0 if row['select_any_child'] else 1,
        row['raw_option_high'],child,parent,0,child,(-10)&U64)
    status=row['observed_wait_status'];selector=0 if row['select_any_child'] else 1
    pid=0 if selector==0 else child
    def q(at,options):return WORDS(1,at,parent,parent_inc,selector,pid,options,0)
    def complete_plan(request,ledger,disposition,result,wait_status):
        return WORDS(READY,1,64,128,288,disposition,result,wait_status)+request+ledger+\
            WORDS(disposition==3,1,disposition==3,0)
    live=WORDS(MAGIC,1,epoch,parent,parent_inc,parent,child,child_inc,parent,parent_inc,1,0,0,0,child,0)
    event=WORDS(MAGIC,1,epoch+1,parent,parent_inc,parent,child,child_inc,parent,parent_inc,2,status,epoch+1,0,child,60)
    consumed=WORDS(MAGIC,1,epoch+2,parent,parent_inc,parent,child,child_inc,parent,parent_inc,3,status,epoch+1,epoch+2,child,60)
    requests={
        'noevent-q':q(epoch,1),
        'publish-q':WORDS(1,60,epoch,child,child_inc,parent,parent_inc,row['raw_exit_code']),
        'reap-q':q(epoch+1,0),
        'echild-q':q(epoch+2,1)}
    initial={'ledger':live,'plan':pattern(seed,prefix+'/initial-plan',288),
        'reply':pattern(seed,prefix+'/initial-reply',32),**requests}
    roots={name:raw+pattern(seed,prefix+'/'+name+'/tail',16) for name,raw in initial.items()}
    current=roots.copy();cases=[]
    def append(name,entry,keys,writes,*,stage=None,disposition=None,result=None,status_present=None):
        before=tuple(current[key] for key in keys)
        after=list(before)
        for slot,body in writes.items():
            assert len(body)==SIZES[entry][slot]
            after[slot]=body+before[slot][len(body):]
        case=dict(name=prefix+'/'+name,board=board,fixture=index,entry=entry,
            root_ids=[prefix+'/'+key for key in keys],before=before,after=tuple(after),
            lengths=SIZES[entry],component_result=0,stage=stage,
            expected_disposition=disposition,expected_linux_result=result,
            expected_status_present=status_present,raw_option_high=row['raw_option_high'],
            supplied_options=None if entry=='publish' else (0 if name.startswith('reap') else 1),
            fixed_linux_record_sha256=row['complete_record_sha256'],
            fixed_status_buffer=None)
        if stage is not None:
            offset={'noevent':72,'reap':208,'echild':344}[stage]
            case['fixed_status_buffer']=raw_record[offset:offset+136]
        cases.append(case)
        for key,raw in zip(keys,after,strict=True):current[key]=raw
    noevent=complete_plan(requests['noevent-q'],live,1,0,0)
    append('noevent-plan','prepare',('noevent-q','ledger','plan'),{2:noevent})
    append('noevent-result','consume',('plan','ledger','reply'),{2:WORDS(1,0,0,0)},
        stage='noevent',disposition=1,result=0,status_present=0)
    append('publish','publish',('publish-q','ledger','reply'),
        {1:event,2:WORDS(child,status,epoch+1,60)})
    reap=complete_plan(requests['reap-q'],event,3,child,status)
    append('reap-plan','prepare',('reap-q','ledger','plan'),{2:reap})
    append('reap-result','consume',('plan','ledger','reply'),
        {1:consumed,2:WORDS(3,child,status,1)},stage='reap',disposition=3,result=child,status_present=1)
    echild=complete_plan(requests['echild-q'],consumed,2,-10,0)
    append('echild-plan','prepare',('echild-q','ledger','plan'),{2:echild})
    append('echild-result','consume',('plan','ledger','reply'),{2:WORDS(2,-10,0,0)},
        stage='echild',disposition=2,result=(-10)&U64,status_present=0)
    assert len(cases)==7
    return cases

def campaign(seed,members,decoded):
    assert len(seed)==32
    result=[]
    for board in ('pc','q35'):
        raw=members['run/'+board+'-records.bin']
        for row in decoded[board]['rows']:
            at=438+480*row['index'];result.extend(fixture_calls(seed,board,row,raw[at:at+480]))
    assert len(result)==EXPECTED_CALLS and len({row['name'] for row in result})==EXPECTED_CALLS
    assert {name:sum(row['entry']==name for row in result) for name in EXPECTED_ENTRIES}==EXPECTED_ENTRIES
    return result

def inventory(cases):
    return [dict(name=row['name'],board=row['board'],fixture=row['fixture'],entry=row['entry'],
        root_ids=row['root_ids'],lengths=list(row['lengths']),allocation_bytes=list(map(len,row['before'])),
        before_sha256=list(map(sha,row['before'])),after_sha256=list(map(sha,row['after'])),
        component_result=row['component_result'],stage=row['stage'],
        expected_disposition=row['expected_disposition'],expected_linux_result=row['expected_linux_result'],
        expected_status_present=row['expected_status_present'],supplied_options=row['supplied_options'],
        raw_option_high=row['raw_option_high'],fixed_linux_record_sha256=row['fixed_linux_record_sha256'],
        fixed_status_buffer_sha256=None if row['fixed_status_buffer'] is None else sha(row['fixed_status_buffer']))
        for row in cases]

def status_projection(case,after,*,verify=True):
    """Python-only projection of the kernel reply, explicitly not HIA copyout."""
    if case['stage'] is None:return None
    disposition,result,status,present=struct.unpack('<4Q',after[2][:32])
    if verify:assert (disposition,result,present)==(case['expected_disposition'],case['expected_linux_result'],case['expected_status_present'])
    value=bytearray(b'\xa5'*136)
    if present:
        if verify:assert present==1 and status<=0xffffffff
        value[64:68]=struct.pack('<I',status&0xffffffff)
    if verify:assert bytes(value)==case['fixed_status_buffer']
    return dict(stage=case['stage'],disposition=disposition,linux_result=result,
        wait_status=status,wait_status_present=present,source='normal HIA kernel reply',
        projection_by_python_only=True,actual_user_copyout=False,
        complete_owned_projection_hex=bytes(value).hex(),
        complete_fixed_linux_buffer_hex=case['fixed_status_buffer'].hex(),
        complete_bytes_compared=136)

def source_paths():
    return sorted(set(ordinary.source_paths())|{
        Path(__file__).resolve(),ROOT/'docs/native-task-terminal-wait-linux-reference.md',
        ROOT/'.github/workflows/native-hia-task-terminal-wait-linux-reference.yml'})

def save_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def retain_inputs(output,evidence):
    reference,members,decoded,reread=reference_binding(evidence)
    inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
    for name,row in inputs.items():
        target=output/'sources'/name;target.parent.mkdir(parents=True,exist_ok=True)
        payload=(ROOT/name).read_bytes();assert sha(payload)==row['sha256']
        target.write_bytes(payload)
    retained=output/'linux-reference';retained.mkdir()
    for name,row in reference['inputs'].items():shutil.copyfile(row['path'],retained/name)
    snapshot,_,_,snapshot_reread=reference_binding(retained)
    def check():
        reread();snapshot_reread()
        assert set(inputs)=={str(path.relative_to(ROOT)) for path in source_paths()}
        for name,row in inputs.items():
            assert identity(ROOT/name)==row
            payload=(output/'sources'/name).read_bytes()
            assert (len(payload),sha(payload))==(row['bytes'],row['sha256'])
    check()
    return reference,snapshot,members,decoded,inputs,check

def verify_saved(output):
    """Replay full saved bytes and real allocation histories, with zero new calls."""
    output=Path(output).resolve()
    reference,members,decoded,reread=reference_binding(output/'linux-reference')
    seed=(output/'seed.bin').read_bytes();cases=campaign(seed,members,decoded)
    expected=inventory(cases);assert json.loads((output/'case-inventory.json').read_bytes())==expected
    entries=dict.fromkeys(EXPECTED_ENTRIES,0)
    prior={};addresses={};count=reused=payload_bytes=guard_bytes=projections=0
    per_board={board:dict(cases=0,entries=0,logical_events=0,logical_consumptions=0,
        noevent=0,reap=0,echild=0,complete_projected_bytes=0) for board in ('pc','q35')}
    with gzip.open(output/'calls.jsonl.gz','rt') as stream,(output/'attempts.jsonl').open() as journal:
        for case,wanted in zip(cases,expected,strict=True):
            row=json.loads(next(stream));assert {key:row[key] for key in wanted}==wanted
            assert row['normal_return'] is True and row['actual_component_result']==0
            assert json.loads(next(journal))==dict(wanted,stage_of_call='before_call')
            before_full=tuple(bytes.fromhex(raw) for raw in row['before_guarded_hex'])
            after_full=tuple(bytes.fromhex(raw) for raw in row['after_guarded_hex'])
            assert len(before_full)==len(after_full)==len(row['root_pointers'])==3
            for raw,size in zip(before_full+after_full,wanted['allocation_bytes']*2,strict=True):
                assert len(raw)==size+2*GUARD
                assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
            before=tuple(raw[GUARD:-GUARD] for raw in before_full)
            after=tuple(raw[GUARD:-GUARD] for raw in after_full)
            assert before==case['before'] and after==case['after']
            assert after[0]==before[0]
            if case['entry']=='prepare':assert after[1]==before[1]
            if case['stage'] in ('noevent','echild'):assert after[1]==before[1]
            for a,b,size in zip(before,after,case['lengths'],strict=True):assert a[size:]==b[size:]
            ranges=sorted((pointer-GUARD,pointer+size+GUARD) for pointer,size in
                zip(row['root_pointers'],wanted['allocation_bytes'],strict=True))
            assert ranges==[tuple(pair) for pair in row['allocation_ranges']]
            assert all(0<a<b for a,b in ranges) and all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
            for key,pointer,a,b in zip(wanted['root_ids'],row['root_pointers'],before,after,strict=True):
                if key in prior:
                    assert pointer==addresses[key] and a==prior[key]
                    reused+=1
                else:addresses[key]=pointer
                prior[key]=b
            projected=status_projection(case,after);assert row['status_projection']==projected
            if projected is not None:projections+=projected['complete_bytes_compared']
            assert json.loads(next(journal))==dict(wanted,stage_of_call='returned',
                actual_component_result=0,after_guarded_sha256=list(map(sha,after_full)))
            count+=1;entries[case['entry']]+=1
            payload_bytes+=sum(wanted['allocation_bytes']);guard_bytes+=6*GUARD
            board=per_board[case['board']];board['entries']+=1
            if case['entry']=='publish':board['logical_events']+=1
            if case['stage'] is not None:
                board[case['stage']]+=1;board['complete_projected_bytes']+=136
                if case['stage']=='reap':board['logical_consumptions']+=1
                if case['stage']=='echild':board['cases']+=1
        assert stream.readline()=='' and journal.readline()==''
    assert count==EXPECTED_CALLS and entries==EXPECTED_ENTRIES
    assert reused==1792 and payload_bytes==428032 and guard_bytes==344064 and projections==52224
    for board,row in per_board.items():
        assert row==dict(cases=64,entries=448,logical_events=64,logical_consumptions=64,
            noevent=64,reap=64,echild=64,complete_projected_bytes=26112)
    reread()
    return dict(status='PASS',actual_recorded_normal_returns=count,entry_counts=entries,
        complete_recorded_payload_bytes=payload_bytes,before_and_after_payload_bytes=payload_bytes*2,
        guard_extent_bytes=guard_bytes,before_and_after_guard_bytes=guard_bytes*2,
        actual_roots_reused_without_host_reset=reused,complete_python_projection_bytes=projections,
        boards=per_board,full_live_plan_and_reply_roots_compared=True,
        unused_root_tails_preserved=True,full_original_guards_preserved=True,
        same_allocations_and_prior_terminal_bytes_verified=True,
        independent_fixed_linux_result_oracle=True,recorded_component_and_syscall_results_separated=True,
        original_fixed_reference_archive_members_reread=reference['complete_archive_members_verified'],
        added_native_calls=0,added_linux_calls=0,added_guest_executions=0)

def scope():
    return dict(ordinary_fixed_reference_comparison_only=True,
        component_entry_calls=0,actual_owner_entry_calls=0,original_owner_entry_calls=0,
        attempted_owner_entry_calls=0,normal_return_calls=0,
        native_control_programs=0,compiled_control_entry_calls=0,
        provider_calls=0,new_linux_syscalls=0,new_linux_boots=0,
        privileged_executions=0,guest_executions=0,heptakernel_guest_executions=0,
        actual_task_creations=0,actual_task_terminations=0,actual_wait_syscalls=0,
        actual_scheduler_actions=0,actual_block_or_wake_actions=0,
        actual_user_copyout_calls=0,deliberate_faults=0,invalid_pointer_probes=0,
        protected_memory_probes=0,modified_machine_code_executions=0,
        raw_options_normalization_qualified=False,actual_task_authentication_qualified=False,
        physical_resource_completion_qualified=False,concurrent_ownership_qualified=False,
        runtime_qualified=False,default_wait4_qualified=False,
        actual_user_copyout_qualified=False,host_qualified=False,
        full_linux_acceptance='HOLD')

def run(output,evidence,*,native_report=None,prepare_only=False):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),**scope())
    try:
        reference,retained,members,decoded,inputs,reread_inputs=retain_inputs(output,evidence)
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        cases=campaign(seed,members,decoded);wanted=inventory(cases)
        save_json(output/'case-inventory.json',wanted)
        result.update(reference=reference,retained_reference=retained,source_inputs=inputs,
            seed=identity(output/'seed.bin'),case_inventory=identity(output/'case-inventory.json'),
            pinned_fixture_count=128,expected_entry_counts=EXPECTED_ENTRIES,
            planned_owner_entries=EXPECTED_CALLS,
            original_object_sha256=OBJECT_SHA256,original_text_sha256=TEXT_SHA256,
            historical_original_library_sha256=LIBRARY_SHA256,
            allowed_original_library_variants=list(LIBRARY_VARIANTS),selected_original_library=None,
            logical_event_authority='authored exclusive ledger/handle fixture; no physical resource evidence',
            raw_options_boundary='fixture adapter supplies canonical 0/1; owner raw-int normalization unqualified',
            status_destination_boundary='Python projects the observed kernel reply into a complete owned buffer; no HIA copyout',
            historical_reference=dict(pinned_linux_boots=2,pinned_linux_wait4_calls=384,
                pinned_linux_fork_calls=128,host_wait4_calls_excluded=192),
            preparation_is_not_native_execution=prepare_only)
        if prepare_only:
            assert native_report is None
            reread_inputs()
            result.update(schema='heptakernel.task-terminal-wait-linux-reference-prepared.v1',
                status='PREPARED',source_binding=native.source_binding(),
                all_reference_members_reread=True,all_declared_extents_fully_allocated_by_design=True,
                all_sources_reread=True)
            return result
        assert native_report is not None
        report_path=Path(native_report).resolve();report_identity=identity(report_path)
        built=json.loads(report_path.read_bytes());native.verify(built)
        assert built['binding']['source']['sha256']==SOURCE_SHA256
        assert built['caller']['object_sha256']==OBJECT_SHA256
        assert built['caller']['text_sha256']==TEXT_SHA256 and built['caller']['text_bytes']==37143
        selected_library=library_variant(built['shared_library'])
        assert built['native_text_binding']['loaded_text_sha256']==TEXT_SHA256
        assert built['native_text_binding']['all_five_exports_bound_to_same_complete_object'] is True
        assert set(built['native_text_binding']['exports'])==set(native.EXPORTS)
        assert (built['stack']['fixed_stack_bytes'],built['stack']['minimum_capacity_multiple'],
            built['stack']['additional_reserve_bytes'])==(65536,3,4096)
        assert built['stack']['required_stack_bytes']==35632
        expected_stacks=(27232,29152,31264,35632,27472)
        assert tuple(built['stack']['exports'][name]['required_stack_bytes'] for name in native.EXPORTS)==expected_stacks
        retained_native=output/'native';retained_native.mkdir()
        (retained_native/'report.json').write_bytes(report_path.read_bytes())
        original_artifacts={str(report_path):report_identity}
        copied={}
        for label,row in [('original.o',dict(path=built['caller']['path'])),
                          ('original.so',built['shared_library'])]:
            source=Path(row['path']);meta=identity(source);payload=source.read_bytes()
            assert sha(payload)==meta['sha256']
            (retained_native/label).write_bytes(payload);copied[label]=identity(retained_native/label)
            original_artifacts[str(source.resolve())]=meta
        for prefix,group in (('compile',built['compile_files']),('gate',built['gate_files'])):
            for name,meta in group.items():
                source=Path(meta['path']);assert identity(source)==meta
                destination=retained_native/prefix/name;destination.parent.mkdir(exist_ok=True)
                destination.write_bytes(source.read_bytes());copied[prefix+'/'+name]=identity(destination)
                original_artifacts[str(source.resolve())]=meta
        library,functions,reread_text=ordinary.load_library(built['shared_library']['path'])
        assert set(functions)=={'publish','prepare','validate','consume'}
        roots={};entries=dict.fromkeys(EXPECTED_ENTRIES,0)
        with gzip.open(output/'calls.jsonl.gz','wt') as stream,(output/'attempts.jsonl').open('w') as journal:
            for case,expected in zip(cases,wanted,strict=True):
                selected=[]
                for key,raw in zip(case['root_ids'],case['before'],strict=True):
                    if key not in roots:roots[key]=ordinary.Root(raw)
                    root=roots[key];assert root.read()==raw;selected.append(root)
                ranges=sorted((root.pointer-GUARD,root.pointer+len(raw)+GUARD)
                    for root,raw in zip(selected,case['before'],strict=True))
                assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
                before_full=[root.owner.raw for root in selected]
                arguments=[]
                for root,length in zip(selected,case['lengths'],strict=True):
                    assert length<=len(root.read());arguments.extend((root.pointer,length))
                journal.write(json.dumps(dict(expected,stage_of_call='before_call'),sort_keys=True)+'\n');journal.flush()
                result['attempted_owner_entry_calls']+=1
                actual=int(functions[case['entry']](*arguments))
                result['normal_return_calls']+=1;result['component_entry_calls']+=1
                result['actual_owner_entry_calls']+=1;result['original_owner_entry_calls']+=1
                entries[case['entry']]+=1
                after_full=[root.owner.raw for root in selected]
                after=tuple(raw[GUARD:-GUARD] for raw in after_full)
                projected=status_projection(case,after,verify=False)
                row=dict(expected,normal_return=True,actual_component_result=actual,
                    before_guarded_hex=[raw.hex() for raw in before_full],
                    after_guarded_hex=[raw.hex() for raw in after_full],
                    root_pointers=[root.pointer for root in selected],allocation_ranges=ranges,
                    status_projection=projected)
                stream.write(json.dumps(row,sort_keys=True)+'\n');stream.flush()
                journal.write(json.dumps(dict(expected,stage_of_call='returned',
                    actual_component_result=actual,after_guarded_sha256=list(map(sha,after_full))),sort_keys=True)+'\n');journal.flush()
                # Terminal raw bytes and journal are retained before semantic assertions.
                assert actual==case['component_result'],case['name']
                assert tuple(root.read() for root in selected)==case['after'],case['name']
                assert projected==status_projection(case,after)
                reread_text()
        assert result['actual_owner_entry_calls']==EXPECTED_CALLS and entries==EXPECTED_ENTRIES
        replay=verify_saved(output)
        native.verify(built);reread_text();reread_inputs()
        for path,meta in original_artifacts.items():assert identity(path)==meta
        for name,meta in copied.items():assert identity(retained_native/name)==meta
        assert identity(report_path)==report_identity
        result.update(status='PASS',host_qualified=True,native_report=report_identity,
            selected_original_library=selected_library,
            original_library_sha256=selected_library['sha256'],original_library_bytes=selected_library['bytes'],
            native_source_binding=built['binding'],native_text_binding=built['native_text_binding'],
            native_graph=built['graph'],standalone_stack=built['stack'],shared_library=built['shared_library'],
            original_artifacts=original_artifacts,retained_native_artifacts=copied,
            all_five_exports_same_complete_object=True,complete_loaded_text_unchanged=True,
            all_source_compiler_native_and_reference_inputs_reread=True,
            all_declared_roots_fully_allocated=True,entry_counts=entries,
            full_payload_and_guard_replay=replay,
            actual_roots_reused_without_host_reset=replay['actual_roots_reused_without_host_reset'],
            complete_python_projection_bytes=replay['complete_python_projection_bytes'],
            logical_event_publications=128,logical_event_consumptions=128,
            real_task_incarnations_not_observed=True,case_comparisons=replay['boards'],
            component_status_and_linux_result_kept_separate=True,
            qualified_owner_source_and_abi_unchanged=True,
            same_allocation_no_host_reset_histories=True,
            new_validation_export_calls=0,new_observe_export_calls=0,pure_replay_added_owner_calls=0)
        return result
    except BaseException as error:
        result['error']=repr(error)
        raise
    finally:
        files={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path not in (output/'report.json',output/'artifact-manifest.json')}
        save_json(output/'artifact-manifest.json',files)
        result['artifact_manifest']=identity(output/'artifact-manifest.json')
        for name,meta in files.items():assert identity(output/name)==meta
        result['artifact_files_reread']=len(files)
        save_json(output/'report.json',result)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--linux-evidence-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--prepare-only',action='store_true')
    args=parser.parse_args()
    if not args.prepare_only and args.native_report is None:parser.error('--native-report is required')
    if args.prepare_only and args.native_report is not None:parser.error('prepare-only must not name native execution inputs')
    result=run(args.output,args.linux_evidence_dir,native_report=args.native_report,prepare_only=args.prepare_only)
    print(json.dumps(dict(status=result['status'],fixtures=result['pinned_fixture_count'],
        original_hia_calls=result['actual_owner_entry_calls'],new_linux_calls=result['new_linux_syscalls'],
        guest_executions=result['guest_executions'],runtime_qualified=result['runtime_qualified'])))

if __name__=='__main__':main()
