#!/usr/bin/env python3
"""Audit saved CI bytes and metadata. Import and execute no project code."""
from pathlib import Path
import collections
import gzip
import hashlib
import json
import struct
import zipfile

ROOT=Path('/workspace/scratch/284970d60e09/local-toolchain113/ci-audit115')
ZIP=Path('/workspace/scratch/284970d60e09/ci-reference115/normal-waitid-reference-4a215107.zip')
PREFIX='/__w/HeptaKernel/HeptaKernel/'
COMMIT='4a215107d1fd2cc458d864a3e51d128de96087a1'
TREE='61430ae4a54024680004ffbd8094ab2a2c9743f5'
PATHS={'ci':'build/task-waitid-normal-linux-ci/report.json',
       'source':'build/task-waitid-normal-linux-source-state/report.json',
       'native':'build/task-waitid-normal-step-native/report.json',
       'linux':'build/task-waitid-normal-linux-observations/report.json',
       'prepared':'build/task-waitid-normal-linux-prepared/report.json',
       'comparison':'build/task-waitid-normal-linux-comparison/report.json',
       'admission':'build/task-waitid-normal-step-native/providers/admission/report.json',
       'owner':'build/task-waitid-normal-step-native/providers/owner/report.json',
       'core':'build/core-compiler/bootstrap-report.json',
       'kernel':'build/kernel-compiler/report.json',
       'disjoint':'build/link-disjoint-compiler/report.json'}
def sha(data): return hashlib.sha256(data).hexdigest()
def wrapped(path): return json.loads(json.loads(path.read_text())['original_content'])
inv=json.loads((ROOT/'zip-member-readback.json').read_text())
assert inv['status']=='PASS' and inv['member_count']==3677
members={m['zip_member']:m for m in inv['members']}
base=Path('/workspace/scratch/284970d60e09/recovery108')
commit=wrapped(base/'integration-commit-get-original.json');tree=wrapped(base/'integration-tree-get-original.json')
assert commit['sha']==COMMIT and commit['tree']['sha']==TREE==tree['sha'] and tree['truncated'] is False
git={e['path']:e for e in tree['tree'] if e['type']=='blob'}
archive=zipfile.ZipFile(ZIP)
def raw(name):
    data=archive.read(name);m=members[name]
    assert len(data)==m['bytes'] and sha(data)==m['sha256']
    return data
def js(name): return json.loads(raw(name))
reports={name:js(path) for name,path in PATHS.items()}
ci,source,native,linux,prep,comp=[reports[n] for n in ('ci','source','native','linux','prepared','comparison')]
assert ci['source_commit']==source['source_commit']==COMMIT
assert [r['status'] for r in (ci,source,native,linux,prep,comp)]==['PASS','SOURCE_BOUND','COMPILED','PASS','PREPARED','PASS']
assert raw('build/task-waitid-normal-linux-source-state/source-commit.txt').strip().decode()==COMMIT
assert raw('build/task-waitid-normal-linux-source-state/git-status-before.txt')==b''
assert raw('build/task-waitid-normal-linux-source-state/git-status-after.txt')==b''
source_checks=[];native_checks=[];aliases=collections.defaultdict(set)
assert len(source['source_files'])==15
for path,wanted in source['source_files'].items():
    copies=[path,'build/task-waitid-normal-linux-source-state/inputs/'+path]
    for name in copies:
        m=members[name]
        assert (m['bytes'],m['sha256'],m['git_blob_sha1'])==(wanted['bytes'],wanted['sha256'],wanted['git_blob'])
        assert m['git_blob_sha1']==git[path]['sha']
    assert raw(copies[0])==raw(copies[1]);aliases[PREFIX+path].update(copies)
    source_checks.append({'source_path':path,'git_blob':git[path]['sha'],'zip_copies':copies,'byte_equal':True})
assert len(native['source_inputs'])==190
for path,wanted in native['source_inputs'].items():
    assert wanted['path']==PREFIX+path
    copies=['build/task-waitid-normal-step-native/inputs/'+path,'build/task-waitid-normal-linux-prepared/inputs/component/'+path,'build/task-waitid-normal-linux-comparison/inputs/component/'+path]
    for name in copies:
        m=members[name];assert (m['bytes'],m['sha256'])==(wanted['bytes'],wanted['sha256'])
        assert m['git_blob_sha1']==git[path]['sha'],path
    assert raw(copies[0])==raw(copies[1])==raw(copies[2]);aliases[PREFIX+path].update(copies)
    native_checks.append({'source_path':path,'git_blob':git[path]['sha'],'sha256':wanted['sha256'],'zip_copies':copies,'byte_equal':True})
linux_primary_checks=[]
for path,wanted in source['linux_primary_sources'].items():
    copies=['build/task-waitid-normal-linux-source-state/linux-primary/'+path,'build/task-waitid-normal-linux-observations/pinned-source/'+path]
    for name in copies:
        m=members[name]
        assert (m['bytes'],m['sha256'],m['git_blob_sha1'])==(wanted['bytes'],wanted['sha256'],wanted['git_blob'])
    assert raw(copies[0])==raw(copies[1]);aliases[path].update(copies)
    linux_primary_checks.append({'source_path':path,'recorded_git_blob':wanted['git_blob'],'zip_copies':copies,'byte_equal':True})
def alias_walk(node):
    if isinstance(node,dict):
        if isinstance(node.get('original'),dict) and isinstance(node.get('preserved'),dict):
            a,b=node['original'],node['preserved']
            if 'path' in a and isinstance(b.get('path'),str) and b['path'].startswith(PREFIX):
                target=b['path'][len(PREFIX):]
                if target in members: aliases[a['path']].add(target)
        for value in node.values(): alias_walk(value)
    elif isinstance(node,list):
        for value in node: alias_walk(value)
for report in reports.values(): alias_walk(report)
identity_checks=[];external={}
def identity_walk(node,label,location=''):
    if isinstance(node,dict):
        if {'path','bytes','sha256'}<=node.keys() and isinstance(node['path'],str):
            path=node['path'];targets=set(aliases.get(path,()))
            if path.startswith(PREFIX) and path[len(PREFIX):] in members: targets.add(path[len(PREFIX):])
            if path in members: targets.add(path)
            if targets:
                for name in targets:
                    m=members[name];assert (m['bytes'],m['sha256'])==(node['bytes'],node['sha256']),(label,location,name)
                identity_checks.append({'report':label,'field':location,'original_path':path,'zip_members':sorted(targets),'bytes':node['bytes'],'sha256':node['sha256'],'status':'PASS'})
            else:
                assert path.startswith(('/usr/','/opt/',PREFIX+'.toolchain/')),(label,location,path)
                external[path]={'bytes':node['bytes'],'sha256':node['sha256'],'status':'ORIGINAL_CI_RECORDED_IDENTITY_NOT_PACKAGED'}
        for key,value in node.items(): identity_walk(value,label,location+'/'+str(key))
    elif isinstance(node,list):
        for index,value in enumerate(node): identity_walk(value,label,location+'/'+str(index))
for label,report in reports.items(): identity_walk(report,label)
command_checks=[];stdout={}
for name,streams in ci['command_receipts'].items():
    base='build/task-waitid-normal-linux-commands/'+name
    assert raw(base+'.exit')==b'0\n' and raw(base+'.stderr')==b''
    for kind in ('exit','stdout','stderr'):
        member=base+'.'+kind;wanted=streams[kind];m=members[member]
        assert wanted['path']==PREFIX+member and (wanted['bytes'],wanted['sha256'])==(m['bytes'],m['sha256'])
    data=raw(base+'.stdout')
    try: stdout[name]=json.loads(data)
    except json.JSONDecodeError: stdout[name]=[json.loads(line) for line in data.splitlines()]
    command_checks.append({'command':name,'exit':0,'stderr_bytes':0,'stdout_sha256':sha(data)})
assert len(command_checks)==10
assert stdout['linux-saved']==ci['linux_reference_readback']==linux['complete_readback']==comp['linux_reference_readback']==prep['linux_reference_readback']
assert stdout['comparison-saved']==ci['comparison_readback']==comp['complete_readback']
assert stdout['core']==reports['core'] and stdout['disjoint']==reports['disjoint']['stages']
assert stdout['author']['source_sha256']==members['src/task_waitid_normal_step.hepta']['sha256']
assert stdout['kernel']['returncode']==0 and stdout['kernel']['status']=='PASS'
assert stdout['native']['objects']==native['native_object_count']==3
assert stdout['native']['caller_text_bytes']==native['caller']['text_bytes']
assert stdout['native']['required_stack_bytes']==native['stack']['required_stack_bytes']
assert stdout['prepare']['status']==prep['status'] and stdout['prepare']['native_returns']==prep['native_entry_returns']==0
assert stdout['compare']['status']==comp['status'] and stdout['compare']['native_returns']==comp['native_entry_returns']==288
assert stdout['linux']['children']==linux['actual_children']==32
assert stdout['linux']['waitid_calls']==linux['actual_waitid_returns']==256
assert comp['source_binding']==prep['source_binding']==native['binding']
assert comp['original_graph']==native['graph'] and comp['original_native_stack']==native['stack'] and comp['original_native_text_binding']==native['native_text_binding']
for name in linux['commands']:
    base='build/task-waitid-normal-linux-observations/commands/'+name;status=js(base+'.status.json');request=js(base+'.command.json')
    assert status['status']=='RETURNED' and status['returncode']==0 and status['timeout'] is False and status['cleanup']==[]
    identity_walk(status,'linux-command-'+name)
    assert request['stdout']==PREFIX+base+'.stdout' and request['stderr']==PREFIX+base+'.stderr'
assert raw('build/task-waitid-normal-linux-observations/commands/observe-normal-children.stderr')==b'WAITID_NORMAL COMPLETE children=32 waitid=256\n'

# Compare the complete existing wire stream against its existing JSON decoding.
# No original decoder, saved verifier, executable, syscall harness, or HIA runs.
obs=js('build/task-waitid-normal-linux-observations/observations.json')
wire=raw('build/task-waitid-normal-linux-observations/commands/observe-normal-children.stdout')
assert len(wire)==obs['raw_bytes']==178790 and sha(wire)==obs['raw_sha256'] and wire[:8]==b'WIDN1001'
assert list(struct.unpack_from('<12Q',wire,8))==[1,32,8,128,64,256,390,6,4,obs['parent_pid'],obs['uid'],4]
assert wire[104:494].hex()==obs['uname_raw']
assert list(struct.unpack_from('<6Q',wire,494))==obs['siginfo_abi']['offsets']==[0,4,8,16,20,24]
cursor=542;attempts=0;kinds=collections.Counter();mask=(1<<64)-1
plans=js('build/task-waitid-normal-linux-observations/case-plan.json')
assert len(plans)==len(obs['cases'])==len({c['child_pid'] for c in obs['cases']})==32
for index,(case,plan) in enumerate(zip(obs['cases'],plans)):
    assert case['index']==index and case['raw_offset']==cursor and all(case[k]==v for k,v in plan.items())
    assert wire[cursor:cursor+8]==b'WIDCASE1'
    assert list(struct.unpack_from('<7Q',wire,cursor+8))==[index,case['which'],case['exit_code'],int(case['consume_nohang']),case['parent_pid'],case['child_pid'],1]
    cursor+=64;assert len(case['calls'])==8
    for stage,call in enumerate(case['calls']):
        attempts+=1
        assert call['stage']==stage and call['raw_offset']==cursor and call['raw_bytes']==688
        assert call['attempt_number']==call['return_number']==attempts and wire[cursor:cursor+8]==b'WIDTRY01'
        assert list(struct.unpack_from('<8Q',wire,cursor+8))==[index,stage,case['which'],call['target'],call['options'],case['child_pid'],case['parent_pid'],attempts]
        before=wire[cursor+72:cursor+328];assert before.hex()==call['before'] and sha(before)==call['before_sha256']
        assert wire[cursor+328:cursor+336]==b'WIDRET01'
        decoded=[call['decoded_siginfo'][k] for k in ('signo','errno','code','pid','uid','status')]
        expected=[index,stage,call['return_value']&mask,call['errno'],*[x&mask for x in decoded],attempts,attempts]
        assert list(struct.unpack_from('<12Q',wire,cursor+336))==expected
        after=wire[cursor+432:cursor+688];assert after.hex()==call['after'] and sha(after)==call['after_sha256']
        assert before[:64]==after[:64] and before[192:]==after[192:]
        for field,offset in enumerate(obs['siginfo_abi']['offsets']):
            assert int.from_bytes(after[64+offset:68+offset],'little',signed=field!=4)==decoded[field]
        assert call['options']==plan['options'][stage]
        kinds[call['normal']['kind']]+=1;cursor+=688
    assert cursor-case['raw_offset']==case['raw_bytes']
assert wire[cursor:cursor+8]==b'WIDEND01' and list(struct.unpack_from('<8Q',wire,cursor+8))==[32,32,256,256,32,0,0,0]
assert cursor+72==len(wire) and attempts==256
assert dict(kinds)=={'LIVE_NO_EVENT':64,'NORMAL_EVENT':128,'CONSUMED_ECHILD':64}
assert obs['uname']==linux['actual_uname']==ci['actual_linux_uname']==comp['actual_linux_uname']==prep['actual_linux_uname']

call_stream=gzip.decompress(raw('build/task-waitid-normal-linux-comparison/calls.jsonl.gz'))
calls=[json.loads(x) for x in call_stream.splitlines()]
events=[json.loads(x) for x in raw('build/task-waitid-normal-linux-comparison/attempts.jsonl').splitlines()]
case_inv=js('build/task-waitid-normal-linux-comparison/case-inventory.json')
assert raw('build/task-waitid-normal-linux-comparison/case-inventory.json')==raw('build/task-waitid-normal-linux-prepared/case-inventory.json')
assert len(calls)==len(case_inv['entries'])==288 and len(events)==576
roots={};reuses=payload_bytes=borrowed_bytes=guard_bytes=0;entry_counts=collections.Counter()
for index,(call,planned) in enumerate(zip(calls,case_inv['entries'])):
    attempt,returned=events[index*2:index*2+2]
    assert call['index']==planned['index']==attempt['index']==returned['index']==index
    assert attempt['event']=='ATTEMPT' and returned['event']=='RETURN' and attempt['attempt_number']==returned['return_number']==index+1
    for key in ('addresses','case','entry','root_ids','stage'): assert attempt[key]==returned[key]==call[key]
    for key in ('allocation_bytes','lengths','before'): assert attempt[key]==call[key]
    assert returned['result']==call['result']
    for key in ('case','entry','stage','lengths','allocation_bytes','root_ids'): assert planned[key]==call[key]
    entry_counts[call['entry']]+=1;actual_reuse=[]
    for slot,rid in enumerate(call['root_ids']):
        before,after=bytes.fromhex(call['before'][slot]),bytes.fromhex(call['after'][slot])
        length,allocated,address=call['lengths'][slot],call['allocation_bytes'][slot],call['addresses'][slot]
        assert len(before)==len(after)==allocated+128 and length<=allocated
        assert before[:64]==after[:64] and before[64+length:]==after[64+length:]
        reused=rid in roots;actual_reuse.append(reused)
        if reused:
            previous=roots[rid]
            assert previous['address']==address and previous['after']==before and previous['length']==length and previous['allocated']==allocated
            reuses+=1
        roots[rid]={'after':after,'address':address,'length':length,'allocated':allocated}
        payload_bytes+=allocated;borrowed_bytes+=length;guard_bytes+=128
    assert actual_reuse==planned['root_reused']
assert dict(entry_counts)=={'step':256,'publish':32}==case_inv['entry_counts']
assert len(roots)==case_inv['distinct_allocations']==352
assert reuses==case_inv['root_reuses_without_host_reset']==ci['actual_root_reuses_without_host_reset']==512
assert payload_bytes==case_inv['payload_bytes']==ci['comparison_readback']['complete_payload_bytes']==210272
assert guard_bytes==case_inv['guard_bytes']==ci['comparison_readback']['complete_guard_bytes']==110592
assert comp['native_entry_attempts']==comp['native_entry_returns']==ci['native_entry_attempts']==ci['native_entry_returns']==288
assert ci['owner_publish_entries']==32 and ci['normal_step_entries']==256
for report in (ci,native,linux,prep,comp): assert report['full_linux_acceptance']=='HOLD' and report['guest_executions']==0
for report in (ci,linux,prep,comp): assert report['pinned_kernel_executed'] is False
archive.close()
report_ids={k:{'zip_member':p,**{f:members[p][f] for f in ('bytes','sha256','git_blob_sha1')},'schema':reports[k].get('schema'),'status':reports[k].get('status')} for k,p in PATHS.items()}
result={'schema':'heptakernel.ci-artifact115-independent-static-evidence-audit.v1','status':'PASS','artifact_id':17207530102,'workflow_run_id':50247011571,
        'source_commit':COMMIT,'source_tree':TREE,'complete_source_tree_entries':len(tree['tree']),
        'all_3677_zip_member_crc_sha256_git_sha1':'PASS','zip_logical_bytes':inv['decoded_member_bytes'],'report_identities':report_ids,
        'source_gate_files_verified_to_full_git_tree':15,'native_source_inputs_verified_to_full_git_tree':190,'linux_primary_source_copy_pairs_verified_to_recorded_blob':len(linux_primary_checks),
        'native_and_both_prepared_comparison_copies_byte_equal':190,'original_ci_commands_exit_zero_empty_stderr':command_checks,
        'original_linux_command_status_records_returned_zero':8,'original_saved_linux_stdout_matches_reports':True,'original_saved_comparison_stdout_matches_reports':True,
        'original_ci_linux_wire_records_checked':256,'original_ci_linux_case_headers_checked':32,'original_ci_linux_complete_footer_checked':True,'original_ci_linux_case_kinds':dict(kinds),
        'original_ci_native_call_rows_checked':288,'original_ci_paired_attempt_return_rows_checked':576,'original_ci_entry_counts':dict(entry_counts),
        'original_ci_root_reuses_without_host_reset':reuses,'original_ci_distinct_roots':len(roots),'original_ci_root_address_or_between_call_content_changes':0,
        'original_ci_complete_payload_bytes':payload_bytes,'original_ci_borrowed_view_bytes':borrowed_bytes,'original_ci_complete_guard_bytes':guard_bytes,
        'original_ci_calls_stream_decoded_bytes':len(call_stream),'original_ci_calls_stream_decoded_sha256':sha(call_stream),'original_ci_linux_uname':obs['uname'],
        'identity_record_checks':len(identity_checks),'external_original_identities':external,
        'external_identity_limit':'These original CI tool/source identities are retained as records; absent external binaries/sources were not freshly rehashed on the CI host.',
        'original_reports_modified':False,'original_absolute_paths_modified':False,'path_mapping_used_for_static_zip_audit_only':True,
        'new_hia_native_entries':0,'new_linux_reference_executions':0,'new_saved_verifier_executions':0,'new_ci_runs':0,'project_code_imports_or_executions':0,
        'desktop_reference105':{'idempotency_key':'heptakernel-284970-waitid-normal-linux02-source76fa80e','status':'UNKNOWN','replaced_or_resolved_by_this_artifact':False},
        'full_linux_acceptance':'HOLD','default_waitid_qualified':False,'default_x32_waitid_qualified':False,'runtime_qualified':False,'pinned_kernel_executed':False}
for name,data in [('audit-summary.json',result),('source-git-bindings.json',{'source_gate':source_checks,'native_inputs':native_checks,'linux_primary_copy_pairs':linux_primary_checks}),('report-identity-path-map.json',identity_checks)]:
    (ROOT/name).write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:result[k] for k in ('status','source_gate_files_verified_to_full_git_tree','native_source_inputs_verified_to_full_git_tree','identity_record_checks','original_ci_linux_wire_records_checked','original_ci_native_call_rows_checked','original_ci_root_reuses_without_host_reset','new_saved_verifier_executions')}))
