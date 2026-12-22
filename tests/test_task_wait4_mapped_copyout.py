#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded five-object host campaign, preparation and original saved readback.

The producer and output entries are counted separately.  This exercises only
ordinary retained allocations, not Linux wait4, faultable usercopy or a guest.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,io,json,struct,sys,unittest
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_wait4_mapped_copyout_build_support as native
import task_wait4_mapped_copyout_oracle as oracle
import test_task_wait4_mapped_copyout_oracle as examples
import task_wait4_rusage_step_oracle as producer
import test_task_rusage_values as retained
sha,identity,write_json=native.sha,native.identity,native.write_json
Root,envelope=retained.Root,retained.envelope
append_line,read_lines=retained.append_line,retained.read_lines
OPS=('copyout','producer')
EXPORTS=dict(copyout=native.EXPORT,producer=native.PREDECESSOR_EXPORT)
SCHEMA='heptakernel.task-wait4-mapped-copyout-host.v1'
SEED=b'heptakernel.wait4-mapped-copyout.20261222.v1'
MASK=(1<<64)-1
BASE=0x40000

def scope():
    return dict(actual_wait4_calls=0,real_scheduler_samples=0,guest_executions=0,
        default_syscalls_qualified=False,current_task_authority_authenticated=False,
        faultable_usercopy_qualified=False,cross_page_copy_qualified=False,
        linux_partial_fault_copy_qualified=False,full_linux_acceptance='HOLD')

def source_examples():
    """Capture independent hand-checked vectors; do not execute HIA or a library."""
    captured=[];original=examples.prediction
    def capture(before,lengths=(32,336,4096)):
        result=original(before,lengths)
        captured.append((tuple(before),tuple(lengths),result))
        return result
    examples.prediction=capture
    try:
        stream=io.StringIO()
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(examples.MappedCopyoutByteOracleTests)
        result=unittest.TextTestRunner(stream=stream,verbosity=0).run(suite)
        assert result.wasSuccessful(),stream.getvalue()
        assert result.testsRun==13 and len(captured)==570
    finally:examples.prediction=original
    return captured

def campaign():
    roots={};states={};calls=[];uses=collections.Counter();excluded=[]
    def add(operation,name,category,before,lengths,ids):
        assert operation in OPS and len(set(ids))==3
        code,after,detail=(oracle.prediction(before,lengths) if operation=='copyout'
                           else producer.prediction(before,lengths))
        for key,raw,wanted,length in zip(ids,before,after,lengths,strict=True):
            assert 0<=length<=len(raw) and len(raw)==len(wanted)
            if key not in roots:roots[key]=dict(id=key,bytes=len(raw),initial_hex=raw.hex());states[key]=raw
            assert states[key]==raw,(name,key)
            states[key]=wanted;uses[key]+=1
        call=dict(index=len(calls),name=name,category=category,operation=operation,roots=ids,lengths=list(lengths),
            before={key:raw.hex() for key,raw in zip(ids,before,strict=True)},
            after={key:raw.hex() for key,raw in zip(ids,after,strict=True)},expected_return=code,detail=detail)
        calls.append(call);return after,detail
    captured=source_examples()
    for index,(before,lengths,expected) in enumerate(captured):
        if any(length>len(raw) for raw,length in zip(before,lengths,strict=True)):
            excluded.append(dict(source_example=index,lengths=list(lengths),allocation_bytes=list(map(len,before)),
                reason='Logical length exceeds the retained ordinary allocation; source-only shape control'))
            continue
        name=f'independent/{index}'
        add('copyout',name,'independent-byte-oracle',before,lengths,[name+f'/root-{i}' for i in range(3)])
    assert len(excluded)==6 and len(calls)==564
    scenarios=[
        ('ordinary',2,1,BASE+5,BASE+101,BASE),
        ('status-only',2,1,BASE+4092,0,BASE),
        ('rusage-only',2,1,0,BASE+3952,BASE),
        ('both-null',2,1,0,0,MASK),
        ('same-address',2,1,BASE+48,BASE+48,BASE),
        ('overlap-left',2,1,BASE+46,BASE+48,BASE),
        ('overlap-right',2,1,BASE+190,BASE+48,BASE),
        ('status-fault',2,1,BASE+4093,BASE+48,BASE),
        ('rusage-fault',2,1,BASE+4092,BASE+3953,BASE),
        ('private-descriptor-refusal',2,1,BASE+48,BASE+96,BASE+1),
        ('nonadjacent-epoch',2,1,BASE+8,BASE+64,BASE),
        ('no-eligible-child',0,1,MASK,1,MASK),
        ('nohang-running',1,1,MASK,1,MASK),
        ('block-pending',1,0,MASK,1,MASK),
    ]
    histories=[]
    for label,state_value,options,status_address,rusage_address,page_base in scenarios:
        prefix='pipeline/'+label
        ledger=producer.owner.ledger(state_value,epoch=100,child_inc=0x8000000000000011,status=0x5a00)
        if label=='nonadjacent-epoch':ledger=producer.owner.changed(ledger,96,97)
        live=producer.state(ledger);raw=producer.raw_wait.raw_request(ledger,options=options)
        row=producer.make_case(SEED,prefix+'/wait',raw,live)
        raw_id=prefix+'/raw';live_id=prefix+'/live';work_id=prefix+'/work'
        initial_index=len(calls)
        after,detail=add('producer',prefix+'/wait','fresh-original-producer',row['before'],producer.SIZES,[raw_id,live_id,work_id])
        assert calls[-1]['expected_return']==0 and detail['committed']
        parent_after=after[1]
        request=struct.pack('<4Q',1,status_address,rusage_address,page_base)+producer.pattern(SEED,prefix+'/request-tail',16)
        page=producer.pattern(SEED,prefix+'/mapped-page',4112)
        request_id=prefix+'/copy-request';page_id=prefix+'/page'
        copied,copy_detail=add('copyout',prefix+'/copyout','producer-to-copyout/'+label,
            (request,states[work_id],page),(32,336,4096),[request_id,work_id,page_id])
        assert copied[1][:272]==after[2][:272] and states[live_id]==parent_after
        if label=='same-address':
            copied_again,_=add('copyout',prefix+'/repeat-copyout','same-public-result-reused',
                (states[request_id],states[work_id],states[page_id]),(32,336,4096),[request_id,work_id,page_id])
            assert copied_again==copied
        if state_value==2:
            assert detail['live_event_consumed'] and detail['parent_total_updated']
            replay,replay_detail=add('producer',prefix+'/stale-replay','consumed-event-does-not-roll-back',
                (states[raw_id],states[live_id],states[work_id]),producer.SIZES,[raw_id,live_id,work_id])
            assert calls[-1]['expected_return']==MASK-10 and replay[1]==parent_after
            assert not replay_detail['live_event_consumed'] and not replay_detail['parent_total_updated']
            fresh=producer.raw_wait.raw_request(states[live_id][:128],options=options)+row['before'][0][64:]
            fresh_id=prefix+'/fresh-raw'
            final,final_detail=add('producer',prefix+'/fresh-after-consumed','no-second-parent-merge',
                (fresh,states[live_id],states[work_id]),producer.SIZES,[fresh_id,live_id,work_id])
            assert calls[-1]['expected_return']==0 and final[1]==parent_after
            assert not final_detail['live_event_consumed'] and not final_detail['parent_total_updated']
            assert producer.word(final[2],24)==2 and producer.word(final[2],40)==MASK-9
            old_page=states[page_id]
            final_copy,final_copy_detail=add('copyout',prefix+'/copyout-after-consumed','no-child-result-ignores-output-addresses',
                (states[request_id],states[work_id],states[page_id]),(32,336,4096),[request_id,work_id,page_id])
            assert calls[-1]['expected_return']==0 and final_copy[2]==old_page
            assert final_copy_detail['linux_result_u64']==MASK-9
        histories.append(dict(name=label,first_entry=initial_index,last_entry=len(calls)-1,
            shared_producer_copyout_work=work_id,live_root=live_id,event_consumed=state_value==2,
            live_after_initial_producer_sha256=sha(parent_after),copyout_result=copy_detail))
    counts=dict(collections.Counter(call['operation'] for call in calls))
    assert counts==dict(copyout=590,producer=36) and len(calls)==626
    totals=dict(entries=len(calls),by_operation=counts,allocations=len(roots),root_uses=sum(uses.values()),
        reused_root_uses=sum(value-1 for value in uses.values()),journal_records=4*len(calls),
        entry_source_checks=2*len(calls),source_only_oracle_calls_available=570,bounded_independent_copyout_vectors=564,
        source_only_shape_exclusions=6,producer_to_copyout_histories=len(histories),
        by_category=dict(collections.Counter(call['category'] for call in calls)))
    return dict(schema='heptakernel.wait4-mapped-copyout-campaign.v1',seed_hex=SEED.hex(),roots=roots,calls=calls,
        final_payloads={key:raw.hex() for key,raw in states.items()},excluded_source_only_vectors=excluded,histories=histories,totals=totals)

def output_files(output):
    root=Path(output)
    return {str(path.relative_to(root)):identity(path) for path in sorted(root.rglob('*')) if path.is_file() and path!=root/'report.json'}

def prepare(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),subject_entry_calls=0,
        native_library_loaded=False,host_runtime_qualified=False,**scope())
    try:
        plan=campaign();write_json(output/'campaign.json',plan)
        result.update(binding=native.source_binding(),source_inputs=native.save_inputs(output),python=identity(Path(sys.executable)),
            campaign=identity(output/'campaign.json'),totals=plan['totals'])
        result['source_check']=native.verify_inputs(output,result['source_inputs']);result['status']='PREPARED'
    except BaseException as error:
        result.update(error=repr(error));raise
    finally:result['all_artifacts']=output_files(output);write_json(output/'report.json',result)
    return result

def initial_prefix(plan):
    return dict(schema='heptakernel.wait4-mapped-copyout-counter-prefix.v1',status='RUNNING',phase='INITIAL',
        planned_entries=plan['totals']['entries'],attempts=0,returns=0,raw_records=0,verified=0,entry_source_checks=0,
        last_entry=None,attempts_by_operation=dict.fromkeys(OPS,0),verified_by_operation=dict.fromkeys(OPS,0))

def advance(prefix,phase,call):
    result=json.loads(json.dumps(prefix));index=call['index'];operation=call['operation']
    assert result['status']=='RUNNING'
    previous={'ATTEMPT':('INITIAL','VERIFIED'),'RETURN':('ATTEMPT',),'RAW':('RETURN',),'VERIFIED':('RAW',)}[phase]
    assert result['phase'] in previous
    if phase=='ATTEMPT':
        assert index==result['verified'];result['attempts']+=1;result['entry_source_checks']+=1
        result['attempts_by_operation'][operation]+=1
    else:
        assert result['last_entry']==index
        result[{'RETURN':'returns','RAW':'raw_records','VERIFIED':'verified'}[phase]]+=1
        if phase=='VERIFIED':result['verified_by_operation'][operation]+=1;result['entry_source_checks']+=1
    result.update(phase=phase,last_entry=index);return result

def validate_prefix(prefix,plan,complete=False):
    assert set(prefix)==set(initial_prefix(plan)) and prefix['planned_entries']==plan['totals']['entries']
    for key in ('attempts','returns','raw_records','verified','entry_source_checks'):
        assert type(prefix[key]) is int and prefix[key]>=0
    a,r,w,v=(prefix[key] for key in ('attempts','returns','raw_records','verified'));total=plan['totals']['entries']
    assert 0<=v<=w<=r<=a<=total and a-v<=1 and prefix['entry_source_checks']==2*v+(a>v)
    assert sum(prefix['attempts_by_operation'].values())==a and sum(prefix['verified_by_operation'].values())==v
    for field in ('attempts_by_operation','verified_by_operation'):
        assert set(prefix[field])==set(OPS)
        assert all(type(value) is int and 0<=value<=plan['totals']['by_operation'][op] for op,value in prefix[field].items())
    if complete:
        assert prefix['status']=='PASS' and prefix['phase']=='DONE' and a==r==w==v==total
        assert prefix['last_entry']==total-1 and prefix['verified_by_operation']==plan['totals']['by_operation']
    return prefix

def check_loaded(record,text):
    assert identity(record['library']['path'])==record['library']
    assert len(text)==record['text_bytes'] and sha(text)==record['text_sha256']
    assert C.string_at(record['text_address'],len(text))==text
    return record['text_sha256']

def load_library(path):
    path=Path(path).resolve();original=identity(path);parsed=native.elf(path.read_bytes());text=parsed['sections']['.text']
    library=C.CDLL(str(path));functions={op:getattr(library,name) for op,name in EXPORTS.items()}
    for function in functions.values():function.argtypes=[C.c_void_p,C.c_size_t]*3;function.restype=C.c_uint64
    address=C.cast(functions['copyout'],C.c_void_p).value;base=address-parsed['symbols'][native.EXPORT]['value']
    addresses={name:C.cast(getattr(library,name),C.c_void_p).value for name in native.EXPORTS}
    assert addresses=={name:base+parsed['symbols'][name]['value'] for name in native.EXPORTS}
    loaded=dict(library=original,load_base=base,all_export_addresses=addresses,
        function_addresses={op:addresses[name] for op,name in EXPORTS.items()},
        text_address=base+text['address'],text_bytes=text['size'],text_sha256=sha(text['data']))
    check_loaded(loaded,text['data']);return library,functions,loaded,text['data']

def verify_loaded_record(record,built):
    assert record['library']==built['shared_library']
    parsed=native.elf(Path(record['library']['path']).read_bytes());text=parsed['sections']['.text']
    assert type(record['load_base']) is int and record['load_base']>0
    assert record['text_address']==record['load_base']+text['address']
    assert record['text_bytes']==text['size'] and record['text_sha256']==sha(text['data'])
    assert record['all_export_addresses']=={name:record['load_base']+parsed['symbols'][name]['value'] for name in native.EXPORTS}
    assert record['function_addresses']=={op:record['all_export_addresses'][name] for op,name in EXPORTS.items()}

def validate_observation(call,observed,allocations,source_check,loaded):
    assert set(observed)=={'index','name','operation','lengths','return_code','roots','source_check_before',
        'loaded_text_sha256_before','function_address'}
    for key in ('index','name','operation','lengths'):assert observed[key]==call[key]
    assert type(observed['return_code']) is int and observed['return_code']==call['expected_return']
    assert observed['source_check_before']==source_check and observed['loaded_text_sha256_before']==loaded['text_sha256']
    assert observed['function_address']==loaded['function_addresses'][call['operation']]
    assert set(observed['roots'])==set(call['roots'])
    for name,length in zip(call['roots'],call['lengths'],strict=True):
        row=observed['roots'][name];assert set(row)=={'allocation','before_hex','after_hex'}
        assert row['allocation']==allocations[name] and 0<=length<=allocations[name]['bytes']
        assert row['before_hex']==envelope(name,bytes.fromhex(call['before'][name])).hex()
        assert row['after_hex']==envelope(name,bytes.fromhex(call['after'][name])).hex()

def verify_records(plan,allocations,observations,journal,prefix,source_check,loaded,final_roots):
    retained.validate_allocations(plan,allocations);validate_prefix(prefix,plan,True)
    assert len(observations)==plan['totals']['entries'] and len(journal)==plan['totals']['journal_records']
    expected=initial_prefix(plan)
    for call,(observed,raw_sha) in zip(plan['calls'],observations,strict=True):
        validate_observation(call,observed,allocations,source_check,loaded)
        before=tuple(bytes.fromhex(call['before'][name]) for name in call['roots'])
        code,after,detail=(oracle.prediction(before,call['lengths']) if call['operation']=='copyout'
                           else producer.prediction(before,call['lengths']))
        assert code==call['expected_return'] and detail==call['detail']
        assert {name:raw.hex() for name,raw in zip(call['roots'],after,strict=True)}==call['after']
        for offset,phase in enumerate(('ATTEMPT','RETURN','RAW','VERIFIED')):
            expected=advance(expected,phase,call)
            wanted=dict(entry=call['index'],operation=call['operation'],phase=phase,counters=expected)
            if phase in ('RAW','VERIFIED'):wanted['raw_record_sha256']=raw_sha
            if phase=='VERIFIED':wanted.update(source_check_after=source_check,loaded_text_sha256_after=loaded['text_sha256'])
            assert journal[call['index']*4+offset][0]==wanted
    expected.update(status='PASS',phase='DONE');assert prefix==expected
    assert final_roots=={name:envelope(name,bytes.fromhex(raw)).hex() for name,raw in plan['final_payloads'].items()}
    return dict(plan['totals'],status='PASS',copyout_entries=plan['totals']['by_operation']['copyout'],
        original_producer_entries=plan['totals']['by_operation']['producer'],controlled_replacement_provider_entries=0,
        full_original_observations=True,four_phase_journal_equal=True,ordinary_disjoint_roots=True,
        full_current_and_saved_inputs=True,all_roots_retained_to_final_readback=True,
        producer_public_prefix_used_in_same_live_allocation=True)

def run(output,native_report):
    result=prepare(output);output=Path(result['output']);plan=json.loads((output/'campaign.json').read_bytes())
    result.update(status='STARTED',subject_entry_calls=None);write_json(output/'report.json',result);prefix=None
    try:
        report=Path(native_report).resolve();raw=report.read_bytes();built=native.verify(json.loads(raw))
        assert report==Path(built['output'])/'report.json' and report.read_bytes()==raw
        saved=output/'native-report.original.json';saved.write_bytes(raw)
        assert saved.read_bytes()==raw
        result.update(native_report=identity(report),native_saved_report=identity(saved))
        library,functions,loaded,text=load_library(built['shared_library']['path'])
        verify_loaded_record(loaded,built);result.update(native_library_loaded=True,loaded=loaded)
        roots={name:Root(row) for name,row in plan['roots'].items()};allocations={name:root.metadata for name,root in roots.items()}
        result['ownership']=retained.validate_allocations(plan,allocations);write_json(output/'allocations.json',allocations)
        prefix=initial_prefix(plan);write_json(output/'counters.json',prefix)
        (output/'observations.jsonl').write_bytes(b'');(output/'journal.jsonl').write_bytes(b'')
        def persist(phase,call,**extra):
            nonlocal prefix
            updated=advance(prefix,phase,call);validate_prefix(updated,plan)
            append_line(output/'journal.jsonl',dict(entry=call['index'],operation=call['operation'],phase=phase,counters=updated,**extra))
            write_json(output/'counters.json',updated);prefix=updated
        for call in plan['calls']:
            check=native.verify_inputs(output,result['source_inputs']);assert check==result['source_check']
            before_text=check_loaded(loaded,text);names=call['roots'];before={name:roots[name].full().hex() for name in names}
            assert before=={name:envelope(name,bytes.fromhex(call['before'][name])).hex() for name in names}
            arguments=[]
            for name,length in zip(names,call['lengths'],strict=True):
                assert 0<=length<=allocations[name]['bytes'];arguments.extend((roots[name].address,length))
            persist('ATTEMPT',call);code=functions[call['operation']](*arguments);persist('RETURN',call)
            observed=dict(index=call['index'],name=call['name'],operation=call['operation'],lengths=call['lengths'],return_code=code,
                roots={name:dict(allocation=allocations[name],before_hex=before[name],after_hex=roots[name].full().hex()) for name in names},
                source_check_before=check,loaded_text_sha256_before=before_text,function_address=loaded['function_addresses'][call['operation']])
            raw_sha=append_line(output/'observations.jsonl',observed);persist('RAW',call,raw_record_sha256=raw_sha)
            validate_observation(call,observed,allocations,result['source_check'],loaded)
            after=native.verify_inputs(output,result['source_inputs']);assert after==result['source_check']
            after_text=check_loaded(loaded,text)
            persist('VERIFIED',call,raw_record_sha256=raw_sha,source_check_after=after,loaded_text_sha256_after=after_text)
            if prefix['verified']%100==0:print(json.dumps(dict(verified=prefix['verified'],planned=plan['totals']['entries'])),flush=True)
        final={name:root.full().hex() for name,root in roots.items()};write_json(output/'final-roots.json',final)
        prefix.update(status='PASS',phase='DONE');validate_prefix(prefix,plan,True);write_json(output/'counters.json',prefix)
        verified=verify_records(plan,allocations,read_lines(output/'observations.jsonl'),read_lines(output/'journal.jsonl'),
            prefix,result['source_check'],loaded,final)
        native.verify(built);assert identity(report)==result['native_report'];check_loaded(loaded,text)
        assert native.verify_inputs(output,result['source_inputs'])==result['source_check']
        result.update(status='PASS',subject_entry_calls=plan['totals']['entries'],host_runtime_qualified=True,verification=verified,
            counters=identity(output/'counters.json'),all_roots_retained_to_final_readback=True)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),last_persisted_prefix=prefix,actual_total_known=False,
            host_runtime_qualified=False,all_roots_retained_to_final_readback=False)
        raise
    finally:result['all_artifacts']=output_files(output);write_json(output/'report.json',result)
    return result

def verify_saved(report):
    report=Path(report).resolve();raw=report.read_bytes();original=identity(report);result=json.loads(raw)
    assert result['schema']==SCHEMA and result['status']=='PASS'
    output=Path(result['output']);assert report==output/'report.json'
    assert result['binding']==native.source_binding() and result['source_check']==native.verify_inputs(output,result['source_inputs'])
    assert result['python']==identity(Path(sys.executable)) and result['campaign']==identity(output/'campaign.json')
    plan=json.loads((output/'campaign.json').read_bytes());assert plan==campaign()
    assert result['totals']==plan['totals'] and result['subject_entry_calls']==plan['totals']['entries']
    saved=output/'native-report.original.json';native_path=Path(result['native_report']['path'])
    assert identity(native_path)==result['native_report'] and identity(saved)==result['native_saved_report']
    assert native_path.read_bytes()==saved.read_bytes()
    built=native.verify(json.loads(saved.read_bytes()));verify_loaded_record(result['loaded'],built)
    assert result['ownership']==retained.validate_allocations(plan,json.loads((output/'allocations.json').read_bytes()))
    counters=json.loads((output/'counters.json').read_bytes());assert result['counters']==identity(output/'counters.json')
    verified=verify_records(plan,json.loads((output/'allocations.json').read_bytes()),read_lines(output/'observations.jsonl'),
        read_lines(output/'journal.jsonl'),counters,result['source_check'],result['loaded'],json.loads((output/'final-roots.json').read_bytes()))
    assert result['verification']==verified
    assert result['host_runtime_qualified'] is result['native_library_loaded'] is result['all_roots_retained_to_final_readback'] is True
    assert result['all_artifacts']==output_files(output)
    for key,value in scope().items():assert result[key]==value
    assert identity(report)==original and report.read_bytes()==raw
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-only',action='store_true');parser.add_argument('--native-report',type=Path)
    parser.add_argument('--verify-only',type=Path);parser.add_argument('--output',type=Path);args=parser.parse_args()
    assert sum((args.prepare_only,args.native_report is not None,args.verify_only is not None))==1
    if args.verify_only:
        assert args.output is None;result=verify_saved(args.verify_only)
    else:
        assert args.output;result=prepare(args.output) if args.prepare_only else run(args.output,args.native_report)
    print(json.dumps(dict(status=result['status'],mode='saved-readback' if args.verify_only else 'prepare' if args.prepare_only else 'native-host',
        subject_entry_calls=result['subject_entry_calls'],planned_entries=result['totals']['entries'],
        new_subject_entry_calls=0 if args.verify_only or args.prepare_only else result['subject_entry_calls'],
        by_operation=result['totals']['by_operation'],host_runtime_qualified=result['host_runtime_qualified'],
        actual_wait4_calls=0,guest_executions=0,full_linux_acceptance='HOLD'),sort_keys=True))
