#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Owned-buffer WNOWAIT observations; separate from the original four-entry campaign."""
from __future__ import annotations
import argparse,ctypes as C,gzip,json,secrets,struct,sys,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait-observe qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_terminal_wait_build_support as native
import test_task_terminal_wait as original
sha,identity=native.sha,native.identity
MASK=(1<<64)-1;WNOWAIT=0x01000000;GUARD=original.GUARD
SCHEMA='heptakernel.task-wait-observe-host.v1'
PREPARED_SCHEMA='heptakernel.task-wait-observe-prepared.v1'
SIZES=dict(original.SIZES,observe=(64,128,32))
EXPORTS=dict(original.EXPORTS,observe=native.OBSERVE_EXPORT)
EXPECTED_ENTRIES=dict(observe=1054,prepare=16,validate=8,consume=24)
EXPECTED_CALLS=1102
assert tuple(original.EXPORTS.values())==native.ORIGINAL_EXPORTS

def prediction(entry,before,lengths):
    if entry!='observe':
        return original.prediction(entry,before,lengths)
    sizes=SIZES[entry]
    assert len(before)==len(lengths)==3
    assert all(len(raw)>=max(size,length) and length>=0
        for raw,size,length in zip(before,sizes,lengths,strict=True))
    info=dict(operation='observe',logical_event_consumed=False,logical_event_published=False,
        disposition=None,return_result_present=False,wait_status_present=False)
    if tuple(lengths)!=sizes:
        return (-22)&MASK,tuple(before),dict(info,shape_refusal=True)
    q,live=before[0][:64],before[1][:128]
    version,epoch,parent,inc,selector,pid,options,reserved=struct.unpack('<8Q',q)
    if version!=1 or reserved:
        status=-22
    elif not ((selector==0 and pid==0) or (selector==1 and 1<=pid<=0x7fffffff)):
        status=-22
    elif options not in (WNOWAIT,WNOWAIT|1):
        status=-95
    elif not original.canonical(live):
        status=-5
    elif (epoch,parent,inc)!=tuple(original.word(live,at) for at in (16,24,32)):
        status=-11
    else:
        status=0
    if status:return status&MASK,tuple(before),info
    state=original.word(live,80)
    if state in (0,3) or (selector==1 and pid!=original.word(live,48)):
        disposition=2
    elif state==2:
        disposition=3
    else:
        disposition=1 if options&1 else 0
    result=original.word(live,48) if disposition==3 else (-10 if disposition==2 else 0)
    wait_status=original.word(live,88) if disposition==3 else 0
    reply=original.words(disposition,result,wait_status,disposition==3)
    info.update(disposition=disposition,return_result_present=disposition!=0,
        wait_status_present=disposition==3,epoch_max=epoch==MASK)
    return 0,(before[0],before[1],reply+before[2][32:]),info

def campaign(seed):
    assert isinstance(seed,bytes) and len(seed)==32
    rows=[];terminal={};names=set()
    def add(name,entry,bodies,*,lengths=None,reuse=None,category):
        assert name not in names;names.add(name)
        sizes=SIZES[entry];lengths=tuple(sizes if lengths is None else lengths)
        reuse={} if reuse is None else dict(reuse)
        before=[]
        for index,(body,size,length) in enumerate(zip(bodies,sizes,lengths,strict=True)):
            if index in reuse:
                previous,root=reuse[index]
                raw=terminal[previous][root]
                assert body is None or bytes(body)==raw[:len(body)],(name,index,'reuse-prefix')
                assert len(raw)>=max(size,length)
            else:
                assert body is not None
                raw=bytes(body);assert len(raw)>=size
                if len(raw)==size:
                    raw+=original.pattern(seed,name+f'/tail{index}',16)
                if len(raw)<length:
                    raw+=original.pattern(seed,name+f'/extent{index}',length-len(raw))
            before.append(raw)
        code,after,info=prediction(entry,tuple(before),lengths)
        row=dict(name=name,entry=entry,category=category,before=tuple(before),
            lengths=lengths,reuse=reuse,expected_result=code,expected_after=after,model=info)
        rows.append(row);terminal[name]=after
        return row
    def reply(name):return original.pattern(seed,name,32)
    for epoch in (2,10,MASK-1,MASK):
        for state in range(4):
            for kind in (60,231):
                for status in (0,0x2a00,0xff00):
                    live=original.ledger(state,epoch=epoch,kind=kind,status=status)
                    for select,pid in ((0,0),(1,29),(1,31)):
                        for nohang in (0,1):
                            name=f'normal/{epoch}/{state}/{kind}/{status}/{select}-{pid}/{nohang}'
                            q=original.wait_q(live,selector=select,pid=pid,options=WNOWAIT|nohang)
                            add(name,'observe',(q,live,reply(name)),category='normal')
    live=original.ledger(2);q=original.wait_q(live,options=WNOWAIT|1)
    for index,size in enumerate(SIZES['observe']):
        for declared in (0,1,size-1,size+1,size+17):
            lengths=list(SIZES['observe']);lengths[index]=declared
            name=f'shape/{index}/{declared}'
            add(name,'observe',(q,live,reply(name)),lengths=lengths,category='shape')
    for root,body in enumerate((q,live)):
        for at in range(len(body)):
            for bit in (1,128):
                bodies=[q,live,reply(f'bytes/{root}/{at}/{bit}')]
                bodies[root]=original.toggled(body,at,bit)
                add(f'bytes/{root}/{at}/{bit}','observe',bodies,category='byte-variation')
    changes=(
        ('version',0,0),('reserved',56,1),('any-nonzero',40,29),
        ('selector-unknown',32,2),('exact-zero',32,1),
        ('options-zero',48,0),('options-nohang-only',48,1),
        ('options-stopped',48,WNOWAIT|2),('options-high',48,WNOWAIT|(1<<63)),
        ('stale-epoch',8,9),('stale-parent',16,18),('stale-incarnation',24,1))
    for name,at,value in changes:
        add('request/'+name,'observe',(original.changed(q,at,value),live,reply(name)),category='request')
    bad_live=original.toggled(live,0)
    for name,bad_q in (
            ('format-before-ledger',original.changed(q,0,0)),
            ('options-before-ledger',original.changed(q,48,0)),
            ('ledger-before-authority',original.changed(q,8,9))):
        add('priority/'+name,'observe',(bad_q,bad_live,reply(name)),category='priority')
    for kind in (60,231):
        for selector in (0,1):
            for nohang in (0,1):
                tag=f'history/{kind}/{selector}/{nohang}'
                live=original.ledger(2,kind=kind,epoch=10)
                peek=original.wait_q(live,selector=selector,options=WNOWAIT|nohang)
                canonical=original.wait_q(live,selector=selector,options=nohang)
                a=tag+'/peek-1';add(a,'observe',(peek,live,reply(a)),category='history')
                b=tag+'/peek-2';add(b,'observe',(None,None,None),reuse={0:(a,0),1:(a,1),2:(a,2)},category='history')
                c=tag+'/prepare';add(c,'prepare',(canonical,None,original.pattern(seed,c,288)),
                    reuse={1:(b,1)},category='history')
                d=tag+'/validate';add(d,'validate',(None,None,None),
                    reuse={0:(c,0),1:(c,1),2:(c,2)},category='history')
                e=tag+'/peek-before-consume';add(e,'observe',(None,None,None),
                    reuse={0:(b,0),1:(d,1),2:(b,2)},category='history')
                f=tag+'/consume';add(f,'consume',(None,None,None),
                    reuse={0:(d,2),1:(e,1),2:(e,2)},category='history')
                g=tag+'/peek-stale';add(g,'observe',(None,None,None),
                    reuse={0:(e,0),1:(f,1),2:(f,2)},category='history')
                fresh=original.wait_q(terminal[g][1][:128],selector=selector,options=WNOWAIT|nohang)
                h=tag+'/peek-fresh';add(h,'observe',(fresh,None,None),
                    reuse={1:(g,1),2:(g,2)},category='history')
                i=tag+'/consume-again';add(i,'consume',(None,None,None),
                    reuse={0:(d,2),1:(h,1),2:(h,2)},category='history')
                assert terminal[e][1]==terminal[a][1]
                assert rows[-4]['expected_result']==0
                assert rows[-3]['expected_result']==((-11)&MASK)
                assert rows[-2]['expected_result']==0
                assert rows[-1]['expected_result']==((-11)&MASK)
                tag=f'epoch-max/{kind}/{selector}/{nohang}'
                live=original.ledger(2,kind=kind,epoch=MASK)
                peek=original.wait_q(live,selector=selector,options=WNOWAIT|nohang)
                canonical=original.wait_q(live,selector=selector,options=nohang)
                a=tag+'/peek-1';add(a,'observe',(peek,live,reply(a)),category='epoch-max')
                b=tag+'/peek-2';add(b,'observe',(None,None,None),
                    reuse={0:(a,0),1:(a,1),2:(a,2)},category='epoch-max')
                c=tag+'/old-prepare-refusal';add(c,'prepare',(canonical,None,original.pattern(seed,c,288)),
                    reuse={1:(b,1)},category='epoch-max')
                plan=original.words(original.READY,1,64,128,288,3,original.word(live,48),
                    original.word(live,88))+canonical+live+original.words(1,1,1,0)
                assert len(plan)==288
                d=tag+'/old-consume-refusal';add(d,'consume',(plan,None,None),
                    reuse={1:(c,1),2:(b,2)},category='epoch-max')
                e=tag+'/peek-after-refusals';add(e,'observe',(None,None,None),
                    reuse={0:(b,0),1:(d,1),2:(d,2)},category='epoch-max')
                assert rows[-5]['expected_result']==rows[-4]['expected_result']==rows[-1]['expected_result']==0
                assert rows[-3]['expected_result']==rows[-2]['expected_result']==((-75)&MASK)
                assert terminal[e][1]==terminal[a][1]
    counts={}
    for row in rows:counts[row['entry']]=counts.get(row['entry'],0)+1
    assert len(rows)==EXPECTED_CALLS and counts==EXPECTED_ENTRIES
    assert all(row['expected_after'][0]==row['before'][0] for row in rows)
    assert all(row['expected_after'][1]==row['before'][1] for row in rows if row['entry']=='observe')
    return rows

def inventory(rows):
    return [dict(name=row['name'],entry=row['entry'],category=row['category'],
        declared_lengths=list(row['lengths']),allocation_bytes=list(map(len,row['before'])),
        before_sha256=list(map(sha,row['before'])),after_sha256=list(map(sha,row['expected_after'])),
        expected_result_u64=str(row['expected_result']),model=row['model'],
        reuse={str(k):list(v) for k,v in row['reuse'].items()}) for row in rows]

def source_paths():
    return sorted(set(original.source_paths())|{Path(__file__).resolve()})

def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def save_inputs(output):
    inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
    for name,meta in inputs.items():
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert sha(raw)==meta['sha256'];target.write_bytes(raw)
    return inputs

def verify_inputs(output,inputs):
    assert set(inputs)=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,meta in inputs.items():
        assert identity(ROOT/name)==meta
        raw=(output/'inputs'/name).read_bytes()
        assert len(raw)==meta['bytes'] and sha(raw)==meta['sha256']

def scope():
    return dict(runtime_qualified=False,default_waitid_qualified=False,default_x32_waitid_qualified=False,
        actual_task_creations=0,actual_task_terminations=0,actual_wait_syscalls=0,
        host_linux_reference_syscalls=0,guest_executions=0,full_linux_acceptance='HOLD',
        full_original_four_export_campaign_run=False,original_four_export_campaign_required_separately=True,
        compiled_source_controls=0)

def prepare(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=PREPARED_SCHEMA,status='FAIL',output=str(output),**scope(),
        native_entry_attempts=0,native_entry_returns=0)
    write_json(output/'report.json',report)
    try:
        report['source_binding']=native.source_binding()
        seed=bytes(range(32));rows=campaign(seed);inputs=save_inputs(output)
        (output/'seed.bin').write_bytes(seed);write_json(output/'case-inventory.json',inventory(rows))
        report.update(status='PREPARED',planned_entry_counts=EXPECTED_ENTRIES,planned_entries=EXPECTED_CALLS,
            source_inputs=inputs,seed=identity(output/'seed.bin'),case_inventory=identity(output/'case-inventory.json'),
            preparation_is_not_native_execution=True,all_declared_extents_fully_allocated_by_design=True)
        verify_inputs(output,inputs)
        assert json.loads((output/'case-inventory.json').read_bytes())==inventory(campaign(seed))
        write_json(output/'report.json',report);return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        try:write_json(output/'report.json',report)
        except BaseException as retention:
            print('Could not save preparation failure: '+repr(retention),file=sys.stderr,flush=True)
        raise

def load_library(path):
    path=Path(path).resolve();before=identity(path);raw=path.read_bytes();parsed=native.elf(raw)
    section=parsed['sections']['.text'];library=C.CDLL(str(path));functions={}
    for entry,name in EXPORTS.items():
        function=getattr(library,name);function.argtypes=[C.c_void_p,C.c_uint64]*3
        function.restype=C.c_uint64;functions[entry]=function
    base=C.cast(functions['observe'],C.c_void_p).value-parsed['symbols'][native.OBSERVE_EXPORT]['value']
    for entry,name in EXPORTS.items():
        assert C.cast(functions[entry],C.c_void_p).value==base+parsed['symbols'][name]['value']
    def reread():
        assert identity(path)==before
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread();return library,functions,reread

def verify_saved(output):
    """Replay complete saved bytes and allocation histories; add zero native entries."""
    output=Path(output).resolve();report=json.loads((output/'report.json').read_bytes())
    assert identity(output/'seed.bin')==report['seed']
    assert identity(output/'case-inventory.json')==report['case_inventory']
    if report['status']=='PASS':
        assert identity(output/'calls.jsonl.gz')==report['trace']
        assert identity(output/'attempts.jsonl')==report['attempt_journal']
    seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    rows=campaign(seed);wanted=inventory(rows)
    assert json.loads((output/'case-inventory.json').read_bytes())==wanted
    verify_inputs(output,report['source_inputs'])
    counts={};addresses={};terminal={};payload=guards=reuses=refusals=0
    with gzip.open(output/'calls.jsonl.gz','rt') as stream,(output/'attempts.jsonl').open() as journal:
        for case,planned in zip(rows,wanted,strict=True):
            line=next(stream,None);assert line is not None;row=json.loads(line)
            assert row['case']==planned and row['normal_return'] is True
            assert json.loads(next(journal))==dict(stage='before_call',case=planned)
            before=tuple(bytes.fromhex(s) for s in row['before_guarded_hex'])
            after=tuple(bytes.fromhex(s) for s in row['after_guarded_hex'])
            assert len(before)==len(after)==3
            for old,new,raw,size in zip(before,after,case['before'],planned['allocation_bytes'],strict=True):
                assert len(old)==len(new)==size+2*GUARD
                assert old==original.Root.guarded(raw)
                assert new[:GUARD]==old[:GUARD] and new[-GUARD:]==old[-GUARD:]
            actual=int(row['actual_u64'])
            after_payload=tuple(s[GUARD:-GUARD] for s in after)
            assert actual==case['expected_result'] and after_payload==case['expected_after']
            if case['entry']=='observe':
                assert after[:2]==before[:2]
            if actual:
                assert after==before;refusals+=1
            assert json.loads(next(journal))==dict(stage='returned',name=case['name'],
                actual_u64=str(actual),after_guarded_sha256=list(map(sha,after)))
            spans=sorted([int(address)-GUARD,int(address)+size+GUARD]
                for address,size in zip(row['addresses'],planned['allocation_bytes'],strict=True))
            assert row['allocation_ranges']==spans
            assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
            for index,(previous,root) in case['reuse'].items():
                assert row['addresses'][index]==addresses[previous][root]
                assert case['before'][index]==terminal[previous][root]
                reuses+=1
            addresses[case['name']]=row['addresses'];terminal[case['name']]=after_payload
            counts[case['entry']]=counts.get(case['entry'],0)+1
            payload+=sum(planned['allocation_bytes']);guards+=6*GUARD
        assert next(stream,None) is None and next(journal,None) is None
    assert counts==EXPECTED_ENTRIES and sum(counts.values())==EXPECTED_CALLS
    return dict(status='PASS',complete_records=EXPECTED_CALLS,entry_counts=counts,
        complete_payload_bytes=payload,complete_before_and_after_payload_bytes=2*payload,
        complete_guard_bytes=guards,actual_root_reuses_without_host_reset=reuses,
        nonzero_refusals_with_all_bytes_unchanged=refusals,
        observe_request_and_entire_ledger_unchanged=True,complete_attempt_return_journal_replayed=True,
        every_case_byte_and_guard_replayed=True,native_entries_added=0,guest_executions=0)

def run(output,native_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),**scope(),
        native_entry_attempts=0,native_entry_returns=0,attempted_entry_counts={},returned_entry_counts={})
    def save():write_json(output/'report.json',report)
    save()
    try:
        report_path=Path(native_report).resolve();report_id=identity(report_path)
        built=json.loads(report_path.read_bytes());native.verify(built)
        assert built['ordinary_export_count']==5
        assert set(built['native_text_binding']['exports'])==set(native.EXPORTS)
        assert set(built['stack']['exports'])==set(native.EXPORTS)
        assert built['stack']['fixed_stack_bytes']==65536
        inputs=save_inputs(output);seed=secrets.token_bytes(32)
        rows=campaign(seed);planned=inventory(rows)
        (output/'seed.bin').write_bytes(seed);write_json(output/'case-inventory.json',planned)
        report.update(native_report=report_id,source_inputs=inputs,source_binding=built['binding'],
            seed=identity(output/'seed.bin'),
            planned_entries=EXPECTED_CALLS,planned_entry_counts=EXPECTED_ENTRIES,
            original_native_text_binding=built['native_text_binding'],original_native_stack=built['stack'],
            original_graph=built['graph'],case_inventory=identity(output/'case-inventory.json'))
        save()
        library,functions,reread=load_library(built['shared_library']['path'])
        retained={}
        with gzip.open(output/'calls.jsonl.gz','wt') as trace,(output/'attempts.jsonl').open('x') as journal:
            for case,expected in zip(rows,planned,strict=True):
                roots=[]
                for index,raw in enumerate(case['before']):
                    if index in case['reuse']:
                        previous,root=case['reuse'][index];value=retained[previous][root]
                        assert value.read()==raw
                    else:
                        value=original.Root(raw)
                    roots.append(value)
                spans=sorted([root.pointer-GUARD,root.pointer+len(raw)+GUARD]
                    for root,raw in zip(roots,case['before'],strict=True))
                assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
                before=[root.owner.raw for root in roots]
                journal.write(json.dumps(dict(stage='before_call',case=expected),sort_keys=True)+'\n');journal.flush()
                report['native_entry_attempts']+=1
                entry=case['entry'];report['attempted_entry_counts'][entry]=report['attempted_entry_counts'].get(entry,0)+1
                save()
                arguments=[value for root,length in zip(roots,case['lengths'],strict=True)
                    for value in (root.pointer,length)]
                actual=int(functions[entry](*arguments))
                report['native_entry_returns']+=1
                report['returned_entry_counts'][entry]=report['returned_entry_counts'].get(entry,0)+1
                after=[root.owner.raw for root in roots]
                record=dict(case=expected,normal_return=True,actual_u64=str(actual),
                    before_guarded_hex=[raw.hex() for raw in before],after_guarded_hex=[raw.hex() for raw in after],
                    addresses=[root.pointer for root in roots],allocation_ranges=spans)
                trace.write(json.dumps(record,sort_keys=True)+'\n');trace.flush()
                journal.write(json.dumps(dict(stage='returned',name=case['name'],actual_u64=str(actual),
                    after_guarded_sha256=list(map(sha,after))),sort_keys=True)+'\n');journal.flush()
                save()
                assert actual==case['expected_result'],(case['name'],actual,case['expected_result'])
                assert tuple(root.read() for root in roots)==case['expected_after'],case['name']
                assert tuple(after)==tuple(original.Root.guarded(raw) for raw in case['expected_after'])
                if entry=='observe':assert after[:2]==before[:2]
                if actual:assert after==before
                reread();retained[case['name']]=roots
        assert report['native_entry_attempts']==report['native_entry_returns']==EXPECTED_CALLS
        assert report['attempted_entry_counts']==report['returned_entry_counts']==EXPECTED_ENTRIES
        replay=verify_saved(output)
        native.verify(built);reread();verify_inputs(output,inputs)
        assert identity(report_path)==report_id
        report.update(status='PASS',host_qualified=True,complete_readback=replay,
            observe_entry_calls=EXPECTED_ENTRIES['observe'],auxiliary_original_export_entries=48,
            same_allocation_histories=8,epoch_max_histories=8,
            epoch_max_observation_does_not_reserve_consumption_epoch=True,
            original_consuming_epoch_max_refusals_preserved=True,all_native_and_source_inputs_reread=True,
            trace=identity(output/'calls.jsonl.gz'),attempt_journal=identity(output/'attempts.jsonl'))
        save();return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        try:save()
        except BaseException as retention:
            print('Could not save failure report: '+repr(retention),file=sys.stderr,flush=True)
        raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--verify-only',type=Path,metavar='REPORT')
    args=parser.parse_args()
    if args.verify_only is not None:
        if args.native_report is not None or args.output is not None or args.prepare_only:
            parser.error('--verify-only cannot be combined with execution arguments')
        saved=json.loads(args.verify_only.read_bytes());assert saved['schema']==SCHEMA and saved['status']=='PASS'
        assert saved['host_qualified'] is True
        for key,value in scope().items():assert saved[key]==value
        assert saved['native_entry_attempts']==saved['native_entry_returns']==EXPECTED_CALLS
        assert saved['attempted_entry_counts']==saved['returned_entry_counts']==EXPECTED_ENTRIES
        native_path=Path(saved['native_report']['path'])
        assert identity(native_path)==saved['native_report']
        built=json.loads(native_path.read_bytes());native.verify(built)
        assert saved['source_binding']==built['binding']
        assert saved['original_graph']==built['graph']
        assert saved['original_native_text_binding']==built['native_text_binding']
        assert saved['original_native_stack']==built['stack']
        replay=verify_saved(Path(saved['output']))
        assert replay==saved['complete_readback']
        print(json.dumps(dict(status='SAVED_OBSERVATIONS_VERIFIED',records=replay['complete_records'],
            native_entries_added=0,guest_executions=0,full_linux_acceptance='HOLD'),sort_keys=True))
        return
    if args.output is None:parser.error('--output is required')
    if args.prepare_only:
        if args.native_report is not None:parser.error('--prepare-only must not name native execution')
        result=prepare(args.output)
    else:
        if args.native_report is None:parser.error('--native-report is required')
        result=run(args.output,args.native_report)
    print(json.dumps({key:result[key] for key in ('schema','status','native_entry_attempts',
        'native_entry_returns','runtime_qualified','full_linux_acceptance')},sort_keys=True),flush=True)

if __name__=='__main__':main()
