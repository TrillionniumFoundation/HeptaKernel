#!/usr/bin/env python3
"""Compare a qualified ordinary waitid graph with saved own-child Linux histories."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import secrets
import struct
import sys
import traceback

HERE=Path(__file__).resolve().parent
ADDITIONAL_ROOT=HERE.parent
SCHEMA='heptakernel.task-waitid-normal-linux-reference-host.v1'
MASK=(1<<64)-1
GUARD=64
EXPECTED_ENTRIES={'publish':32,'step':256}
EXPECTED_TOTAL=288
COMPONENT_ROOT=None
native=step=original=reference=None
FROZEN_COMPONENT={
 'tests/task_waitid_normal_step_build_support.py':'a0fb6cb5caaa1a140776a3d4761d38cdf32fce392f3b05eb70d80fc0effca5c6',
 'tests/test_task_waitid_normal_step.py':'c96d3a67e677e1f468c7ed8c372ff097886b9d589aa0482caf20cf79db17f6a3',
 'tests/test_task_terminal_wait.py':'e68219ddca795427b065dc0f9276415689c2f51f36fbb32f38332805701938ce'}

def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def checked():
    if not __debug__:raise RuntimeError('Assertions must remain enabled')

def configure(component_root):
    global COMPONENT_ROOT,native,step,original,reference
    root=Path(component_root).resolve()
    if COMPONENT_ROOT is not None:
        assert COMPONENT_ROOT==root;return
    for relative,digest in FROZEN_COMPONENT.items():
        assert sha((root/relative).read_bytes())==digest
    # Explicit independent test and immutable component roots, with no rebasing.
    sys.path[:0]=[str(root/'tests'),str(root/'tools')]
    native=importlib.import_module('task_waitid_normal_step_build_support')
    step=importlib.import_module('test_task_waitid_normal_step')
    original=importlib.import_module('test_task_terminal_wait')
    for module,relative in ((native,'tests/task_waitid_normal_step_build_support.py'),
            (step,'tests/test_task_waitid_normal_step.py'),(original,'tests/test_task_terminal_wait.py')):
        assert Path(module.__file__).resolve()==root/relative
    assert native.ROOT==step.ROOT==original.ROOT==root
    assert step.native is native and step.original is original
    name='heptakernel_independent_waitid_normal_reference'
    spec=importlib.util.spec_from_file_location(name,HERE/'linux_waitid_normal_reference.py')
    assert spec is not None and spec.loader is not None
    reference=importlib.util.module_from_spec(spec);sys.modules[name]=reference;spec.loader.exec_module(reference)
    assert reference.ROOT==ADDITIONAL_ROOT
    COMPONENT_ROOT=root

def scope():
    return dict(runtime_qualified=False,default_waitid_qualified=False,
        default_x32_waitid_qualified=False,siginfo_copyout=False,rusage_copyout=False,
        caller_provides_uid=False,caller_provides_signo=False,real_task_authority=False,
        scheduler_block_wake=False,pid_or_slot_reuse_qualified=False,
        actual_task_creations_in_this_harness=0,actual_task_terminations_in_this_harness=0,
        actual_wait_syscalls_in_this_harness=0,guest_executions=0,
        pinned_kernel_executed=False,full_linux_acceptance='HOLD')

def source_paths():
    assert COMPONENT_ROOT is not None
    rows={('component/'+str(p.relative_to(COMPONENT_ROOT))):p for p in native.source_paths()}
    rows.update({'component/tests/test_task_terminal_wait.py':Path(original.__file__).resolve()})
    for path in (Path(__file__).resolve(),HERE/'linux_waitid_normal_reference.py',
            HERE/'linux_reference/waitid_normal_host.c',
            ADDITIONAL_ROOT/'docs/native-task-waitid-normal-linux-reference.md'):
        rows['additional/'+str(path.relative_to(ADDITIONAL_ROOT))]=path
    return dict(sorted(rows.items()))

def save_sources(output):
    rows={}
    for name,path in source_paths().items():
        row=identity(path);target=output/'inputs'/name
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
        rows[name]=dict(original=row,preserved=identity(target))
    verify_sources(rows);return rows

def verify_sources(rows):
    current=source_paths()
    assert set(rows)==set(current)
    for name,path in current.items():
        row=rows[name];assert identity(path)==row['original']
        assert identity(row['preserved']['path'])==row['preserved']
        assert row['original']['sha256']==row['preserved']['sha256']
        assert row['original']['bytes']==row['preserved']['bytes']
    for relative,digest in FROZEN_COMPONENT.items():
        assert identity(COMPONENT_ROOT/relative)['sha256']==digest

def pattern(seed,name,size):return hashlib.shake_256(seed+name.encode()).digest(size)
def public_expected(case,call):
    """Independent projection of actual Linux fields plus explicit logical epoch tags."""
    stage=call['stage'];normal=call['normal'];event=normal['event_present']
    disposition=1 if stage<2 else 3 if stage<6 else 2
    epoch=10 if stage<2 else 11 if stage<5 else 12
    observing=bool(call['options']&reference.WNOWAIT)
    return struct.pack('<16Q',step.READY,1,128,disposition,1,
        normal['linux_return']&MASK,int(event),normal['code'],normal['pid'],
        normal['status'],normal['status']<<8,int(stage==5),int(observing),
        epoch,11 if event else 0,0)

def assert_linux_projection(result,work,case,call):
    assert result==0
    assert len(work)>=544 and work[:128]==public_expected(case,call)
    assert call['return_value']==(0 if call['stage']<6 else -1)
    assert call['errno']==(0 if call['stage']<6 else 10)

def campaign(observations,seed):
    """Only root contents explicitly created here may be initialized by the host."""
    assert len(seed)==32 and len(observations['cases'])==32
    rows=[]
    for case in observations['cases']:
        index=case['index'];prefix=f'case-{index:02d}'
        # Parent/child identities come from Linux. Incarnations and epochs are model tags.
        live=original.ledger(1,epoch=10,parent=case['parent_pid'],child=case['child_pid'],
            parent_inc=0x100000001+index,child_inc=0x8000000000000001+index)
        live+=pattern(seed,prefix+'/ledger-tail',17)
        work=pattern(seed,prefix+'/work',544+17)
        live_id=prefix+'/ledger';work_id=prefix+'/work'
        for call in case['calls']:
            stage=call['stage']
            if stage==2:
                q=original.publish_q(live[:128],code=case['exit_code'],kind=60)
                q+=pattern(seed,prefix+'/publish-q-tail',17)
                reply=pattern(seed,prefix+'/publish-reply',32+17)
                values=(q,live,reply);lengths=(64,128,32)
                result,after,model=original.prediction('publish',values,lengths)
                assert result==0 and model['logical_event_published'] is True
                rows.append(dict(index=len(rows),case=index,stage=None,entry='publish',
                    root_ids=(prefix+'/publish-q',live_id,prefix+'/publish-reply'),
                    lengths=lengths,before=values,expected_after=after,expected_result=result,
                    model=model,linux_call=None))
                live=after[1]
            raw=step.raw_request(live[:128],which=case['which'],
                upid=case['child_pid'] if case['which']==1 else 0,options=call['options'])
            raw_id=prefix+'/raw-'+sha(raw)
            raw+=pattern(seed,raw_id+'/tail',17)
            values=(raw,live,work);lengths=(64,128,544)
            result,after,model=step.prediction(values,lengths)
            assert result==0
            assert_linux_projection(result,after[2],case,call)
            rows.append(dict(index=len(rows),case=index,stage=stage,entry='step',
                root_ids=(raw_id,live_id,work_id),lengths=lengths,before=values,
                expected_after=after,expected_result=result,model=model,linux_call=call))
            live,work=after[1:]
        assert original.word(live,80)==3 and original.word(live,16)==12
        assert original.word(live,96)==11 and original.word(live,104)==12
    assert len(rows)==EXPECTED_TOTAL
    assert {entry:sum(row['entry']==entry for row in rows) for entry in EXPECTED_ENTRIES}==EXPECTED_ENTRIES
    return rows

def inventory(rows):
    seen=set();reuses=payload=0;entries=[]
    for row in rows:
        reused=[]
        for key,raw in zip(row['root_ids'],row['before'],strict=True):
            reused.append(key in seen);reuses+=int(key in seen);seen.add(key);payload+=len(raw)
        entries.append(dict(index=row['index'],case=row['case'],stage=row['stage'],
            entry=row['entry'],root_ids=list(row['root_ids']),lengths=list(row['lengths']),
            allocation_bytes=list(map(len,row['before'])),root_reused=reused))
    assert reuses==512
    return dict(entries=entries,entry_counts=EXPECTED_ENTRIES,entries_total=EXPECTED_TOTAL,
        distinct_allocations=len(seen),root_reuses_without_host_reset=reuses,
        payload_bytes=payload,guard_bytes=EXPECTED_TOTAL*6*GUARD)

def verify_native(path):
    path=Path(path).resolve();row=identity(path);built=json.loads(path.read_bytes())
    native.verify(built)
    assert identity(path)==row
    caller=built['caller']
    assert caller['object_sha256']=='8c507ccdae1b596fda78219b6fa447748fe7d35cccda10c287a93177a5ce773e'
    assert caller['text_sha256']=='d913102086126a7688adb427dede1e956ece6a569d2564c7221ef097bf64c2c3'
    assert caller['text_bytes']==12159
    assert built['stack']['required_stack_bytes']==42496
    assert built['native_object_count']==3 and built['ordinary_export_count']==7
    return built,row

def reference_inputs(path):
    path=Path(path).resolve();row=identity(path);report=json.loads(path.read_bytes())
    saved=reference.verify_saved(path);assert report['status']=='PASS'
    assert report['complete_readback']==saved and identity(path)==row
    raw=Path(report['raw']['path']).read_bytes();observations=reference.decode(raw)
    return report,row,observations,saved

def decode_guarded(value,size):
    raw=bytes.fromhex(value)
    assert len(raw)==size+2*GUARD
    assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
    return raw[GUARD:-GUARD]

def check_planned_before(actual,spec):
    assert len(actual)==3
    for slot,(got,wanted) in enumerate(zip(actual,spec['before'],strict=True)):
        assert len(got)==len(wanted)
        if spec['entry']=='step' and slot==2:
            assert got[:128]==wanted[:128] and got[544:]==wanted[544:]
        else:assert got==wanted

def check_after(result,after,spec,case):
    assert result==spec['expected_result']==0
    if spec['entry']=='publish':assert tuple(after)==spec['expected_after']
    else:
        step.assert_after(tuple(after),spec['expected_after'],spec['model'])
        assert_linux_projection(result,after[2],case,spec['linux_call'])

def artifact_manifest(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*'))
        if p.is_file() and p!=output/'report.json'}

def verify_saved(path):
    checked();path=Path(path).resolve()
    report_path=path/'report.json' if path.is_dir() else path
    report=json.loads(report_path.read_bytes())
    configure(report['component_source_root'])
    output=Path(report['output']).resolve();assert report_path==output/'report.json'
    assert report['schema']==SCHEMA and report['status'] in ('OBSERVED_PENDING_REPLAY','PASS')
    for key,value in scope().items():assert report[key]==value
    assert report['additional_source_root']==str(ADDITIONAL_ROOT)
    assert report['native_entry_attempts']==report['native_entry_returns']==report['verified_entries']==EXPECTED_TOTAL
    assert report['attempted_entry_counts']==report['returned_entry_counts']==report['verified_entry_counts']==EXPECTED_ENTRIES
    assert artifact_manifest(output)==report['artifacts']
    verify_sources(report['source_inputs'])
    for row in report['tools'].values():assert identity(row['path'])==row
    built,native_id=verify_native(report['native_report']['path']);assert native_id==report['native_report']
    assert report['source_binding']==built['binding']
    assert report['original_graph']==built['graph']
    assert report['original_native_text_binding']==built['native_text_binding']
    assert report['original_native_stack']==built['stack']
    linux,linux_id,observations,linux_replay=reference_inputs(report['linux_reference_report']['path'])
    assert linux_id==report['linux_reference_report']
    assert report['linux_reference_readback']==linux_replay
    assert report['actual_linux_uname']==observations['uname']
    seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    rows=campaign(observations,seed);planned=inventory(rows)
    assert json.loads((output/'case-inventory.json').read_bytes())==planned
    addresses={};states={};intervals={};reuses=payload=guards=0
    counts=dict(publish=0,step=0)
    with gzip.open(output/'calls.jsonl.gz','rt') as stream,(output/'attempts.jsonl').open() as journal:
        for spec,item in zip(rows,planned['entries'],strict=True):
            line=next(stream,None);assert line is not None;record=json.loads(line)
            index=spec['index'];entry=spec['entry']
            assert record['index']==index and record['entry']==entry
            assert record['case']==spec['case'] and record['stage']==spec['stage']
            assert record['root_ids']==list(spec['root_ids']) and record['lengths']==list(spec['lengths'])
            assert record['allocation_bytes']==item['allocation_bytes']
            assert record['model']==spec['model']
            before=[];after=[]
            for slot,(key,size) in enumerate(zip(spec['root_ids'],item['allocation_bytes'],strict=True)):
                b=decode_guarded(record['before'][slot],size);a=decode_guarded(record['after'][slot],size)
                address=record['addresses'][slot]
                assert isinstance(address,int) and GUARD<address<=(1<<64)-size-GUARD
                if key in states:
                    assert address==addresses[key] and b==states[key];reuses+=1
                else:
                    assert b==spec['before'][slot]
                    interval=(address-GUARD,address+size+GUARD)
                    assert all(interval[1]<=lo or hi<=interval[0] for lo,hi in intervals.values())
                    addresses[key]=address;intervals[key]=interval
                before.append(b);after.append(a);states[key]=a;payload+=size;guards+=2*GUARD
            check_planned_before(before,spec)
            attempt=json.loads(next(journal));returned=json.loads(next(journal))
            common=dict(index=index,case=spec['case'],stage=spec['stage'],entry=entry,
                root_ids=list(spec['root_ids']),addresses=record['addresses'])
            assert attempt==dict(common,event='ATTEMPT',attempt_number=index+1,
                lengths=list(spec['lengths']),allocation_bytes=item['allocation_bytes'],before=record['before'])
            assert returned==dict(common,event='RETURN',return_number=index+1,result=record['result'])
            check_after(record['result'],after,spec,observations['cases'][spec['case']])
            counts[entry]+=1
        assert next(stream,None) is None and next(journal,None) is None
    assert counts==EXPECTED_ENTRIES and reuses==planned['root_reuses_without_host_reset']==512
    assert payload==planned['payload_bytes'] and guards==EXPECTED_TOTAL*6*GUARD
    assert len(addresses)==planned['distinct_allocations']
    answer=dict(status='SAVED_LINUX_COMPARISON_VERIFIED',complete_entries=EXPECTED_TOTAL,
        entry_counts=counts,reference_children=32,reference_waitid_records=256,
        actual_root_reuses_without_host_reset=reuses,complete_payload_bytes=payload,
        complete_before_and_after_payload_bytes=2*payload,complete_guard_bytes=guards,
        actual_linux_uname=observations['uname'],full_loaded_text_binding_preserved=True,
        all_source_tool_artifact_and_reference_inputs_rechecked=True,
        linux_pid_status_code_and_result_projection_matched=True,
        private_work_bytes_preserved_as_evidence_not_prescribed=True,
        every_wnowait_ledger_unchanged=True,consume_then_legal_epoch_refresh_verified=True,
        uid_signo_and_siginfo_padding_not_claimed_as_caller_output=True,
        synthetic_epoch_and_incarnation_tags_not_linux_authority=True,
        native_entries_added=0,linux_waitid_calls_added=0,guest_executions=0)
    if report['status']=='PASS':assert report['complete_readback']==answer
    return answer

def run(output,component_root,native_report,linux_reference_report):
    checked();configure(component_root)
    assert C.sizeof(C.c_void_p)==8 and sys.byteorder=='little'
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='STARTED',output=str(output),**scope(),
        component_source_root=str(COMPONENT_ROOT),additional_source_root=str(ADDITIONAL_ROOT),
        planned_entry_counts=EXPECTED_ENTRIES,planned_entries=EXPECTED_TOTAL,
        native_entry_attempts=0,native_entry_returns=0,verified_entries=0,
        attempted_entry_counts=dict(publish=0,step=0),
        returned_entry_counts=dict(publish=0,step=0),verified_entry_counts=dict(publish=0,step=0),
        compiler_invocations_added=0,source_control_entries_added=0,
        linux_reference_is_previous_independent_execution=True,
        synthetic_epoch_and_incarnation_tags_not_linux_authority=True)
    def save():write_json(output/'report.json',report)
    save()
    try:
        built,built_id=verify_native(native_report)
        linux,linux_id,observations,linux_replay=reference_inputs(linux_reference_report)
        sources=save_sources(output);seed=secrets.token_bytes(32)
        rows=campaign(observations,seed);planned=inventory(rows)
        (output/'seed.bin').write_bytes(seed);write_json(output/'case-inventory.json',planned)
        report.update(source_inputs=sources,native_report=built_id,source_binding=built['binding'],
            original_graph=built['graph'],original_native_text_binding=built['native_text_binding'],
            original_native_stack=built['stack'],linux_reference_report=linux_id,
            linux_reference_readback=linux_replay,actual_linux_uname=observations['uname'],
            tools=dict(python=identity(Path(sys.executable)),**built['compilers']))
        save()
        library,function,reread,exports=step.load_library(built['shared_library']['path'])
        publish=getattr(library,'native_task_normal_terminal_publish')
        publish.argtypes=[C.c_void_p,C.c_uint64]*3;publish.restype=C.c_uint64
        assert C.cast(publish,C.c_void_p).value==exports['native_task_normal_terminal_publish']
        functions={'publish':publish,'step':function};holders={};addresses={}
        with gzip.open(output/'calls.jsonl.gz','xt') as trace,(output/'attempts.jsonl').open('x') as journal:
            for spec,item in zip(rows,planned['entries'],strict=True):
                verify_sources(sources);reread()
                roots=[]
                for key,expected in zip(spec['root_ids'],spec['before'],strict=True):
                    if key not in holders:holders[key]=original.Root(expected)
                    roots.append(holders[key])
                before_raw=[root.owner.raw for root in roots]
                before=[decode_guarded(raw.hex(),size) for raw,size in
                    zip(before_raw,item['allocation_bytes'],strict=True)]
                check_planned_before(before,spec)
                current=[root.pointer for root in roots]
                for key,address in zip(spec['root_ids'],current,strict=True):
                    if key in addresses:assert address==addresses[key]
                    else:addresses[key]=address
                index=spec['index'];entry=spec['entry']
                common=dict(index=index,case=spec['case'],stage=spec['stage'],entry=entry,
                    root_ids=list(spec['root_ids']),addresses=current)
                report['native_entry_attempts']+=1;report['attempted_entry_counts'][entry]+=1
                journal.write(json.dumps(dict(common,event='ATTEMPT',attempt_number=index+1,
                    lengths=list(spec['lengths']),allocation_bytes=item['allocation_bytes'],
                    before=[raw.hex() for raw in before_raw]),sort_keys=True)+'\n')
                journal.flush();save()
                args=[value for root,length in zip(roots,spec['lengths'],strict=True)
                    for value in (root.pointer,length)]
                result=int(functions[entry](*args))
                # Count a real return before reading, decoding or checking any output buffer.
                report['native_entry_returns']+=1;report['returned_entry_counts'][entry]+=1
                journal.write(json.dumps(dict(common,event='RETURN',return_number=index+1,result=result),
                    sort_keys=True)+'\n');journal.flush();save()
                after_raw=[root.owner.raw for root in roots]
                record=dict(common,lengths=list(spec['lengths']),allocation_bytes=item['allocation_bytes'],
                    before=[raw.hex() for raw in before_raw],after=[raw.hex() for raw in after_raw],
                    result=result,model=spec['model'])
                # Persist every returned allocation, including scratch and guards, before assertions.
                trace.write(json.dumps(record,sort_keys=True)+'\n');trace.flush()
                after=[decode_guarded(raw.hex(),size) for raw,size in
                    zip(after_raw,item['allocation_bytes'],strict=True)]
                check_after(result,after,spec,observations['cases'][spec['case']])
                reread();verify_sources(sources)
                report['verified_entries']+=1;report['verified_entry_counts'][entry]+=1;save()
        assert report['native_entry_attempts']==report['native_entry_returns']==report['verified_entries']==EXPECTED_TOTAL
        assert report['attempted_entry_counts']==report['returned_entry_counts']==report['verified_entry_counts']==EXPECTED_ENTRIES
        verify_native(built_id['path']);reference_inputs(linux_id['path']);reread()
        verify_sources(sources)
        for row in report['tools'].values():assert identity(row['path'])==row
        report.update(status='OBSERVED_PENDING_REPLAY',artifacts=artifact_manifest(output),
            retained_root_allocations=len(holders))
        save()
        replay=verify_saved(output)
        report.update(status='PASS',normal_linux_projection_qualified=True,complete_readback=replay)
        save();assert verify_saved(output)==replay
        return report
    except BaseException as error:
        report.update(status='FAIL',normal_linux_projection_qualified=False,
            error=repr(error),traceback=traceback.format_exc())
        try:report['artifacts']=artifact_manifest(output);save()
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure evidence save also failed: '+repr(save_error))
        raise

def prepare(output,component_root,linux_reference_report):
    checked();configure(component_root)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    linux,linux_id,observations,linux_replay=reference_inputs(linux_reference_report)
    sources=save_sources(output);seed=secrets.token_bytes(32)
    rows=campaign(observations,seed);planned=inventory(rows)
    (output/'seed.bin').write_bytes(seed);write_json(output/'case-inventory.json',planned)
    report=dict(schema=SCHEMA+'.prepared',status='PREPARED',output=str(output),**scope(),
        component_source_root=str(COMPONENT_ROOT),additional_source_root=str(ADDITIONAL_ROOT),
        source_inputs=sources,source_binding=native.source_binding(),
        linux_reference_report=linux_id,linux_reference_readback=linux_replay,
        actual_linux_uname=observations['uname'],planned_entries=EXPECTED_TOTAL,
        planned_entry_counts=EXPECTED_ENTRIES,planned_actual_root_reuses=512,
        native_entry_attempts=0,native_entry_returns=0,compiler_invocations_added=0,
        preparation_is_not_native_execution=True,artifacts=artifact_manifest(output))
    verify_sources(sources);write_json(output/'report.json',report);return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--component-source-root',type=Path)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--linux-reference-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--verify-only',type=Path)
    args=parser.parse_args();checked()
    if args.verify_only:
        assert not args.prepare_only and args.native_report is None
        assert args.linux_reference_report is None and args.output is None
        if args.component_source_root is not None:configure(args.component_source_root)
        print(json.dumps(verify_saved(args.verify_only),sort_keys=True));return
    assert args.component_source_root is not None and args.output is not None
    assert args.linux_reference_report is not None
    if args.prepare_only:
        assert args.native_report is None
        report=prepare(args.output,args.component_source_root,args.linux_reference_report)
    else:
        assert args.native_report is not None
        report=run(args.output,args.component_source_root,args.native_report,args.linux_reference_report)
    print(json.dumps(dict(status=report['status'],report=str(args.output/'report.json'),
        planned_entries=EXPECTED_TOTAL,native_returns=report['native_entry_returns'],
        pinned_kernel_executed=False,full_linux_acceptance='HOLD'),sort_keys=True))

if __name__=='__main__':main()
