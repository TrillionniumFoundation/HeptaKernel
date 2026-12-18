#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded ordinary waitid step model, allocation histories, and saved-only replay."""
from __future__ import annotations
import argparse, ctypes as C, gzip, hashlib, json, struct, sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Waitid normal-step host qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_waitid_normal_step_build_support as native
import test_task_terminal_wait as original
sha,identity=native.sha,native.identity
MASK=(1<<64)-1
GUARD=64
WNOWAIT=0x01000000
WEXITED=4
READY=int.from_bytes(b'HIAWID01','little')
SIZES=(64,128,544)
SCHEMA='heptakernel.task-waitid-normal-step-host.v1'
PREPARED='heptakernel.task-waitid-normal-step-prepared.v1'
EXPECTED_CASES=3198
EXPECTED_ROOT_REUSES=496
word,words=original.word,original.words
CONTROL_ROWS=(
    ("raw-shape-63",b"  start_raw_wanted:usize = const() {\"value\":64}",b"  start_raw_wanted:usize = const() {\"value\":63}","normal-10-2-60-255-matching-4"),
    ("ledger-shape-127",b"  start_ledger_wanted:usize = const() {\"value\":128}",b"  start_ledger_wanted:usize = const() {\"value\":127}","normal-10-2-60-255-matching-4"),
    ("workspace-shape-543",b"  start_work_wanted:usize = const() {\"value\":544}",b"  start_work_wanted:usize = const() {\"value\":543}","normal-10-2-60-255-matching-4"),
    ("raw-version-two",b"  start_one:u64 = const() {\"value\":1}\n  start_version_ok:",b"  start_one:u64 = const() {\"value\":2}\n  start_version_ok:","outer-version-2"),
    ("ignore-reserved",b"  start_reserved_ok:bool = compare.eq(start_reserved,start_zero)",b"  start_reserved_ok:bool = compare.eq(start_zero,start_zero)","outer-reserved-1"),
    ("profile-stop-event",b"  start_wexited:u64 = const() {\"value\":4}",b"  start_wexited:u64 = const() {\"value\":2}","flags-2-0"),
    ("profile-process-group",b"  start_pid_selector:u64 = const() {\"value\":1}",b"  start_pid_selector:u64 = const() {\"value\":3}","selector-2-0-4"),
    ("strip-wnowait",b"  start_owner_options_mask:u64 = const() {\"value\":16777217}",b"  start_owner_options_mask:u64 = const() {\"value\":1}","normal-10-2-60-255-matching-1000004"),
    ("reverse-observe-route",b"  stage_observation:bool = compare.ne(stage_observation_bits,stage_zero)",b"  stage_observation:bool = compare.eq(stage_observation_bits,stage_zero)","normal-10-2-60-255-matching-4"),
    ("linux-result-is-pid",b"  start_linux_result:u64 = select(start_no_child,start_no_child_result,start_zero)",b"  start_linux_result:u64 = select(start_no_child,start_no_child_result,start_owner_result)","normal-10-2-60-255-matching-4"),
    ("wrong-normal-code",b"  start_cld_exited:u64 = const() {\"value\":1}",b"  start_cld_exited:u64 = const() {\"value\":2}","normal-10-2-60-255-matching-4"),
    ("exit-shift-seven",b"  start_exit_shift:u64 = const() {\"value\":8}",b"  start_exit_shift:u64 = const() {\"value\":7}","normal-10-2-60-255-matching-4"),
    ("event-epoch-is-registry",b"  start_event_epoch_at:u64 = const() {\"value\":96}",b"  start_event_epoch_at:u64 = const() {\"value\":16}","normal-10-2-60-255-matching-4"),
    ("observation-is-consumed",b"  start_consumed:bool = bool.and(start_event,start_consuming)",b"  start_consumed:bool = bool.and(start_event,start_event)","normal-10-2-60-255-matching-1000004"),
    ("lose-observation-flag",b"  start_observation_word:u64 = select(start_observation,start_one,start_zero)",b"  start_observation_word:u64 = select(start_observation,start_zero,start_zero)","normal-10-2-60-255-matching-1000004"),
    ("block-has-result",b"  start_present:bool = compare.ne(start_disposition,start_zero)",b"  start_present:bool = compare.eq(start_zero,start_zero)","normal-10-1-60-0-all-4"),
    ("echild-is-zero",b"  start_no_child_result:u64 = const() {\"value\":18446744073709551606}",b"  start_no_child_result:u64 = const() {\"value\":0}","normal-10-0-60-0-all-4"),
)
EXPECTED_CONTROL_CALLS=len(CONTROL_ROWS)
EXPECTED_TOTAL_ENTRIES=EXPECTED_CASES+EXPECTED_CONTROL_CALLS


def raw_request(live,*,which=0,upid=0,options=4,version=1,epoch=None,
        parent=None,incarnation=None,reserved=0):
    return words(which,upid,options,version,
        word(live,16) if epoch is None else epoch,
        word(live,24) if parent is None else parent,
        word(live,32) if incarnation is None else incarnation,reserved)

def normalize_scalar(raw):
    """Independent scalar rules using explicit low32 and signed-PID domains."""
    which,upid,options=struct.unpack('<3Q',raw[:24])
    which&=0xffffffff;upid&=0xffffffff;options&=0xffffffff
    allowed={0,1,2,3,24,29,30,31}
    present={bit for bit in range(32) if options&(1<<bit)}
    if not present.issubset(allowed) or not present.intersection({1,2,3}):
        return -22,None
    if which not in (0,1,2,3):return -22,None
    signed_pid=upid if upid<(1<<31) else upid-(1<<32)
    if (which==1 and signed_pid<=0) or (which in (2,3) and signed_pid<0):
        return -22,None
    return 0,(which,0 if which==0 else upid,options)

def prediction(before,lengths):
    """No compiler/provider output is used to choose the expected public result."""
    assert len(before)==len(lengths)==3
    assert all(isinstance(length,int) and length>=0 and len(raw)>=max(size,length)
        for raw,size,length in zip(before,SIZES,lengths,strict=True))
    info=dict(operation='step',logical_event_consumed=False,disposition=None,
        event_present=False,return_result_present=False,observation_only=False,
        private_scratch_may_change=False,admission_reached=False,owner_reached=False)
    if tuple(lengths)!=SIZES:
        return (-22)&MASK,tuple(before),dict(info,refusal_stage='shape')
    raw,live,work=(raw[:size] for raw,size in zip(before,SIZES,strict=True))
    which,upid,options,version,epoch,parent,incarnation,reserved=struct.unpack('<8Q',raw)
    if version!=1 or reserved!=0:
        return (-22)&MASK,tuple(before),dict(info,refusal_stage='raw_format')
    info.update(private_scratch_may_change=True,admission_reached=True)
    status,normalized=normalize_scalar(raw)
    if status:return status&MASK,tuple(before),dict(info,refusal_stage='scalar_admission')
    which,upid,options=normalized
    info['normalized_scalar']=[1,which,upid,options]
    if which not in (0,1) or options not in (4,5,WNOWAIT|4,WNOWAIT|5):
        return (-95)&MASK,tuple(before),dict(info,refusal_stage='supported_profile')
    observing=bool(options&WNOWAIT)
    info.update(observation_only=observing,owner_reached=True)
    if not original.canonical(live):
        return (-5)&MASK,tuple(before),dict(info,refusal_stage='canonical_ledger')
    if (epoch,parent,incarnation)!=tuple(word(live,at) for at in (16,24,32)):
        return (-11)&MASK,tuple(before),dict(info,refusal_stage='authority')
    state=word(live,80)
    if state in (0,3) or (which==1 and upid!=word(live,48)):
        disposition=2
    elif state==2:
        disposition=3
    else:
        disposition=1 if options&1 else 0
    if disposition==3 and not observing and epoch==MASK:
        return (-75)&MASK,tuple(before),dict(info,refusal_stage='consume_headroom')
    new=bytearray(live);event=disposition==3;consumed=event and not observing
    if consumed:
        for at,value in ((104,epoch+1),(80,3),(16,epoch+1)):
            struct.pack_into('<Q',new,at,value)
    encoded=word(live,88) if event else 0
    public=words(READY,1,128,disposition,disposition!=0,
        -10 if disposition==2 else 0,event,1 if event else 0,
        word(live,48) if event else 0,encoded>>8,encoded,consumed,observing,
        word(new,16),word(live,96) if event else 0,0)
    assert len(public)==128
    info.update(disposition=disposition,event_present=event,
        return_result_present=disposition!=0,logical_event_consumed=consumed,
        epoch_max=epoch==MASK,refusal_stage=None)
    return 0,(before[0],bytes(new)+before[1][128:],public+before[2][128:]),info

def pattern(seed,name,size):
    assert len(seed)==32 and size>=0
    return hashlib.shake_256(seed+name.encode('utf-8')).digest(size)

def changed(raw,at,value):
    out=bytearray(raw);struct.pack_into('<Q',out,at,value&MASK);return bytes(out)

def campaign(seed):
    rows=[];by_name={}
    def add(name,raw,live,*,work=None,lengths=SIZES,reuse=None,group='standalone'):
        assert name not in by_name and len(raw)==64 and len(live)==128
        reuse={} if reuse is None else dict(reuse)
        initial_work=pattern(seed,name+'/work',544) if work is None else bytes(work)
        if work is None and len(rows)%3==0:initial_work=words(READY)+initial_work[8:]
        values=(bytes(raw),bytes(live),initial_work)
        before=[]
        for index,(value,size,length) in enumerate(zip(values,SIZES,lengths,strict=True)):
            assert len(value)==size and length>=0
            if index in reuse:
                previous,slot=reuse[index];assert previous in by_name and slot==index
                payload=by_name[previous]['expected_after'][slot]
                assert len(payload)>=max(size,length)
                if index<2:assert payload[:size]==value
                elif work is not None:assert payload[:128]==value[:128]
            else:
                extent=max(size,length)+17+(len(rows)%7)
                payload=value+pattern(seed,name+f'/tail-{index}',extent-size)
            before.append(payload)
        result,after,info=prediction(tuple(before),tuple(lengths))
        row=dict(name=name,group=group,before=tuple(before),lengths=tuple(lengths),
            expected_result=result,expected_after=after,model=info,reuse=reuse)
        rows.append(row);by_name[name]=row
        return row
    for epoch in (2,10,MASK-1,MASK):
        for state in range(4):
            for kind in (60,231):
                for code in (0,1,255):
                    live=original.ledger(state,epoch=epoch,kind=kind,status=code<<8)
                    for selector in ('all','matching','unmatched'):
                        which=0 if selector=='all' else 1
                        upid=0 if which==0 else (29 if selector=='matching' else 31)
                        for options in (4,5,WNOWAIT|4,WNOWAIT|5):
                            name=f'normal-{epoch}-{state}-{kind}-{code}-{selector}-{options:x}'
                            add(name,raw_request(live,which=which,upid=upid,options=options),live,group='normal')
    base=original.ledger(2);request=raw_request(base)
    for index,size in enumerate(SIZES):
        for wrong in (0,1,size-1,size+1,size+17):
            lengths=list(SIZES);lengths[index]=wrong
            add(f'shape-{index}-{wrong}',request,base,lengths=tuple(lengths),group='shape')
    for field in range(3):
        for high in (1,0x80000000,0xffffffff):
            for which in (0,1):
                for options in (4,5,WNOWAIT|4,WNOWAIT|5):
                    raw=raw_request(base,which=which,upid=29,options=options)
                    raw=changed(raw,field*8,word(raw,field*8)|(high<<32))
                    add(f'high32-{field}-{high:x}-{which}-{options:x}',raw,base,group='high32')
    flags=(1,2,4,8,WNOWAIT,0x20000000,0x40000000,0x80000000)
    for bits in range(256):
        options=sum(value for index,value in enumerate(flags) if bits&(1<<index))
        if bits&1:options|=0xa55a5aa5<<32
        for which in range(4):
            add(f'flags-{bits}-{which}',raw_request(base,which=which,
                upid=29 if which==1 else 0,options=options),base,group='flags')
    for bit in range(32):
        if (1<<bit) not in flags:
            for which in (0,1):
                add(f'illegal-option-{bit}-{which}',raw_request(base,which=which,
                    upid=29,options=4|(1<<bit)),base,group='illegal_options')
    selectors=(0,1,2,3,4,0x7fffffff,0x80000000,0xffffffff)
    pids=(0,1,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<32)+1,MASK)
    for which in selectors:
        for upid in pids:
            for options in (4,5,WNOWAIT|4,WNOWAIT|5):
                add(f'selector-{which:x}-{upid:x}-{options:x}',
                    raw_request(base,which=which,upid=upid,options=options),base,group='selectors')
    for root,value in enumerate((request,base)):
        for at in range(len(value)):
            for bit in (1,128):
                mutable=bytearray(value);mutable[at]^=bit
                add(f'byte-{root}-{at}-{bit}',bytes(mutable) if root==0 else request,
                    bytes(mutable) if root==1 else base,group='byte_mutations')
    for label,at,values in (
            ('version',24,(0,2,MASK)),('reserved',56,(1,MASK)),
            ('epoch',32,(0,9,11,MASK)),('parent',40,(0,18,MASK)),
            ('incarnation',48,(0,1,MASK))):
        for value in values:
            add(f'outer-{label}-{value}',changed(request,at,value),base,group='outer_fields')
    bad_ledger=changed(base,0,0)
    priorities=(
        ('version-before-options-ledger',raw_request(base,version=2,options=0),bad_ledger),
        ('reserved-before-profile-ledger',raw_request(base,which=2,reserved=1),bad_ledger),
        ('illegal-before-profile-ledger',raw_request(base,which=2,options=4|16),bad_ledger),
        ('event-profile-before-ledger',raw_request(base,options=2),bad_ledger),
        ('selector-profile-before-ledger',raw_request(base,which=2),bad_ledger),
        ('ledger-before-authority',raw_request(base,epoch=9),bad_ledger),
        ('fresh-ledger-stale-observation',raw_request(base,epoch=9,options=WNOWAIT|4),base),
        ('negative-pid-options',raw_request(base,which=1,upid=MASK,options=0),bad_ledger))
    for name,raw,live in priorities:add('priority-'+name,raw,live,group='priorities')
    for epoch in (10,MASK):
        for kind in (60,231):
            for which in (0,1):
                for code in (0,255):
                    for nohang in (0,1):
                        prefix=f'history-{epoch}-{kind}-{which}-{code}-{nohang}'
                        live=original.ledger(2,epoch=epoch,kind=kind,status=code<<8)
                        peek=raw_request(live,which=which,upid=29,options=WNOWAIT|4|nohang)
                        take=raw_request(live,which=which,upid=29,options=4|nohang)
                        a=add(prefix+'-peek1',peek,live,group='history')
                        b=add(prefix+'-peek2',peek,live,reuse={i:(a['name'],i) for i in range(3)},group='history')
                        c=add(prefix+'-consume',take,live,reuse={1:(b['name'],1),2:(b['name'],2)},group='history')
                        current=c['expected_after'][1][:128]
                        if epoch!=MASK:
                            d=add(prefix+'-stale-peek',peek,current,
                                reuse={0:(a['name'],0),1:(c['name'],1),2:(c['name'],2)},group='history')
                            fresh_peek=raw_request(current,which=which,upid=29,options=WNOWAIT|4|nohang)
                            e=add(prefix+'-fresh-peek',fresh_peek,current,
                                reuse={1:(d['name'],1),2:(d['name'],2)},group='history')
                            f=add(prefix+'-stale-consume',take,current,
                                reuse={0:(c['name'],0),1:(e['name'],1),2:(e['name'],2)},group='history')
                            add(prefix+'-fresh-consume',raw_request(current,which=which,upid=29,options=4|nohang),
                                current,reuse={1:(f['name'],1),2:(f['name'],2)},group='history')
                        else:
                            d=add(prefix+'-peek3',peek,current,
                                reuse={0:(a['name'],0),1:(c['name'],1),2:(c['name'],2)},group='history')
                            e=add(prefix+'-stale-peek',changed(peek,32,MASK-1),current,
                                reuse={1:(d['name'],1),2:(d['name'],2)},group='history')
                            f=add(prefix+'-fresh-peek',peek,current,
                                reuse={0:(a['name'],0),1:(e['name'],1),2:(e['name'],2)},group='history')
                            add(prefix+'-refused-consume-again',take,current,
                                reuse={0:(c['name'],0),1:(f['name'],1),2:(f['name'],2)},group='history')
    assert len(rows)==EXPECTED_CASES and len(by_name)==EXPECTED_CASES
    assert sum(len(row['reuse']) for row in rows)==EXPECTED_ROOT_REUSES
    return rows

CONTROL_SCHEMA='heptakernel.task-waitid-normal-step-source-control.v1'

def controlled_source(name):
    matches=[row for row in CONTROL_ROWS if row[0]==name]
    assert len(matches)==1
    _,old,new,_=matches[0];raw=native.SOURCE.read_bytes()
    assert sha(raw)==native.SOURCE_SHA256 and raw.count(old)==1
    changed=raw.replace(old,new,1)
    assert changed!=raw and changed.endswith(b'end\n') and b'\n\n' not in changed
    assert tuple(x.decode() for x in native.re.findall(rb'^fn ([A-Za-z_0-9]+)\(',changed,native.re.M))==native.FUNCTIONS
    assert tuple(x.decode() for x in native.re.findall(rb'^import ([A-Za-z_0-9]+)\(',changed,native.re.M))==native.IMPORTS
    for target in native.IMPORTS:
        assert changed.count(b'"function":"'+target.encode()+b'"')==1
    return changed

def execution_cases(seed):
    rows=campaign(seed);by_name={row['name']:row for row in rows}
    assert len({row[0] for row in CONTROL_ROWS})==EXPECTED_CONTROL_CALLS==17
    for name,old,new,witness in CONTROL_ROWS:
        case=by_name[witness];assert not case['reuse']
        rows.append(dict(case,name='control-'+name,group='source_controls',reuse={},
            source_control=name,control_witness=witness,
            controlled_source_sha256=sha(controlled_source(name))))
    assert len(rows)==EXPECTED_TOTAL_ENTRIES and len({row['name'] for row in rows})==len(rows)
    assert sum(len(row['reuse']) for row in rows)==EXPECTED_ROOT_REUSES
    return rows

def rejection_reasons(actual,after,expected,expected_after,model):
    reasons=[]
    if actual!=expected:reasons.append('return_value')
    if protected_payloads(after,model)!=protected_payloads(expected_after,model):
        reasons.append('protected_payload')
    return reasons

def verify_control(report,built,native_identity):
    assert report['schema']==CONTROL_SCHEMA and report['status']=='COMPILED_CONTROL'
    assert report['original_native_report']==native_identity==identity(native_identity['path'])
    assert report['original_provider_reports']==built['provider_reports']
    assert report['source_binding']==built['binding']==native.source_binding()
    assert report['compilers']==built['compilers']
    for value in report['compilers'].values():assert identity(value['path'])==value
    for value in report['original_provider_reports'].values():assert identity(value['path'])==value
    assert report['providers']==built['providers']
    output=Path(report['output']);name=report['name'];source=controlled_source(name)
    caller=report['caller'];obj=Path(caller['path'])
    assert obj.parent==(output/'objects').resolve()
    assert obj.with_suffix('.hepta').read_bytes()==source
    assert report['controlled_source']==identity(obj.with_suffix('.hepta'))
    assert caller['source_sha256']==sha(source)
    assert caller['compiler_sha256']==built['compilers']['disjoint']['sha256']
    assert caller['empty_PATH_identical_compiles']==2
    raw=obj.read_bytes();native.inspect_caller(caller)
    for generation in range(2):
        assert obj.with_name(f'{obj.stem}.compile-{generation}.stdout').read_bytes()==raw
        assert obj.with_name(f'{obj.stem}.compile-{generation}.stderr').read_bytes()==b''
    assert set(report['compile_files'])=={p.name for p in obj.parent.iterdir() if p.is_file()}
    for value in report['compile_files'].values():assert identity(value['path'])==value
    admit=built['providers']['admission'];terminal=built['providers']['owner']
    native.inspect_provider('admission',admit);native.inspect_provider('owner',terminal)
    rows=[caller,admit,terminal];graph=report['graph'];gate=graph['prelink']
    assert graph['object_paths']==[row['path'] for row in rows]
    assert graph['object_sha256']==[row['object_sha256'] for row in rows]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(3,11,4,24,0)
    assert gate['profile']=='heptakernel.hia-view-prelink24.v1'
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    assert gate['linux_memfd_seals']==15 and gate['output_bytes']==256
    assert set(report['gate_files'])=={'bundle.bin','gate-output.bin','gate-workspace.bin'}
    for filename,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        value=report['gate_files'][filename]
        assert value==identity(output/'admission'/filename) and value['sha256']==gate[field]
    linked=graph['linked']
    assert linked['admitted_objects_match_linked_objects'] is True
    assert linked['complete_loaded_text_unchanged'] is True
    assert linked['ctypes_result_bits']==64 and linked['undefined_symbols']==[]
    assert linked['native_observations']==[]
    assert report['shared_library']==identity(linked['path'])
    assert report['shared_library']['sha256']==linked['shared_sha256']
    assert report['native_text_binding']==native.text_bindings(caller,admit,terminal,linked['path'])
    assert report['stack']==native.measure_stack(linked['path'])
    assert report['stack']['required_stack_bytes']<=report['stack']['fixed_stack_bytes']==65536
    assert set(report['stack']['exports'])==set(native.EXPORTS)
    assert report['compiled_caller_count']==1 and report['compiler_invocations']==2
    assert report['provider_recompilations']==report['component_entry_calls']==0
    assert report['production_component_qualified'] is False
    assert report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    return report

def build_control(output,name,built,native_identity):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=CONTROL_SCHEMA,status='FAIL',name=name,output=str(output),
        original_native_report=native_identity,original_provider_reports=built['provider_reports'],
        source_binding=built['binding'],compilers=built['compilers'],providers=built['providers'],
        provider_recompilations=0,component_entry_calls=0,production_component_qualified=False,
        runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        source=controlled_source(name);objects=output/'objects';objects.mkdir()
        compiler=Path(built['compilers']['disjoint']['path'])
        assert identity(compiler)==built['compilers']['disjoint']
        caller=native.compile_source(objects,compiler,source,name='controlled-caller')
        report['caller']=caller;native.inspect_caller(caller)
        admit=built['providers']['admission'];terminal=built['providers']['owner']
        native.inspect_provider('admission',admit);native.inspect_provider('owner',terminal)
        rows=[caller,admit,terminal]
        paths=[Path(row['path']) for row in rows];hashes=[row['object_sha256'] for row in rows]
        gate_dir=output/'admission';gate_dir.mkdir()
        core=Path(built['compilers']['core']['path'])
        assert identity(core)==built['compilers']['core']
        graph=native.unified.admit_and_link(core,gate_dir,paths,
            exported=native.EXPORT,expected_object_sha256=hashes)
        report.update(status='COMPILED_CONTROL',compiled_caller_count=1,compiler_invocations=2,
            graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            controlled_source=identity(Path(caller['path']).with_suffix('.hepta')),
            shared_library=identity(graph['linked']['path']),
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            gate_files={filename:identity(gate_dir/filename) for filename in
                ('bundle.bin','gate-output.bin','gate-workspace.bin')},
            native_text_binding=native.text_bindings(caller,admit,terminal,graph['linked']['path']),
            stack=native.measure_stack(graph['linked']['path']))
        verify_control(report,built,native_identity)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        try:write_json(output/'report.json',report)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Control report save also failed: '+repr(save_error))
        raise
    write_json(output/'report.json',report)
    assert json.loads((output/'report.json').read_bytes())==report
    return report

def protected_payloads(values,info):
    raw,live,work=values
    if info['private_scratch_may_change']:
        return (raw,live,work[:128],work[544:])
    return tuple(values)

def assert_after(actual,expected,info):
    assert len(actual)==len(expected)==3
    assert all(len(a)==len(b) for a,b in zip(actual,expected,strict=True))
    assert protected_payloads(actual,info)==protected_payloads(expected,info)

def assert_before(actual,case):
    assert len(actual)==3
    for index,(got,wanted) in enumerate(zip(actual,case['before'],strict=True)):
        assert len(got)==len(wanted)
        if index==2 and index in case['reuse']:
            assert got[:128]==wanted[:128] and got[544:]==wanted[544:]
        else:
            assert got==wanted

def inventory(rows):
    return [dict(name=row['name'],group=row['group'],lengths=list(row['lengths']),
        allocation_bytes=list(map(len,row['before'])),
        before_sha256=list(map(sha,row['before'])),
        expected_u64=str(row['expected_result']),
        expected_protected_after_sha256=list(map(sha,protected_payloads(row['expected_after'],row['model']))),
        model=row['model'],reuse={str(k):list(v) for k,v in row['reuse'].items()},
        work_private_before_is_unconstrained_reuse=2 in row['reuse'],
        source_control=row.get('source_control'),control_witness=row.get('control_witness'),
        controlled_source_sha256=row.get('controlled_source_sha256'))
        for row in rows]

def source_paths():
    return sorted(set(native.source_paths())|{Path(__file__).resolve(),Path(original.__file__).resolve()})

def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def save_inputs(output):
    inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
    for name,row in inputs.items():
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        target.write_bytes(raw)
    return inputs

def verify_inputs(output,inputs):
    assert set(inputs)=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in inputs.items():
        assert identity(ROOT/name)==row
        raw=(output/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']

def scope():
    return dict(runtime_qualified=False,default_waitid_qualified=False,
        siginfo_copyout=False,rusage_copyout=False,pid_lookup=False,
        real_task_lifecycle=False,scheduler_block_wake=False,
        actual_wait_syscalls=0,actual_task_terminations=0,guest_executions=0,
        privileged_operations_executed=0,direct_provider_entry_calls=0,
        internal_provider_call_count_measured=False,
        legacy_owner_campaign_rerun=False,full_linux_acceptance='HOLD')

def planned_metrics(rows):
    groups=Counter(row['group'] for row in rows)
    return dict(planned_entries=len(rows),groups=dict(sorted(groups.items())),
        planned_baseline_entries=sum(row.get('source_control') is None for row in rows),
        planned_source_control_entries=sum(row.get('source_control') is not None for row in rows),
        planned_compiled_source_controls=EXPECTED_CONTROL_CALLS,
        planned_control_compiler_invocations=2*EXPECTED_CONTROL_CALLS,
        planned_root_reuses=sum(len(row['reuse']) for row in rows),
        planned_nonzero_refusals=sum(row['expected_result']!=0 for row in rows),
        planned_event_consumptions=sum(row['model']['logical_event_consumed'] for row in rows),
        planned_payload_bytes=sum(sum(map(len,row['before'])) for row in rows),
        planned_protected_payload_bytes=sum(sum(map(len,protected_payloads(row['expected_after'],row['model']))) for row in rows),
        planned_guard_bytes=len(rows)*6*GUARD,
        private_scratch_region=[128,416],private_scratch_is_not_public_ABI=True)

def oracle_controls(rows):
    """Exercise the exact protected-byte predicate, including its deliberate private mask."""
    success=next(row for row in rows if row['expected_result']==0 and row['model']['private_scratch_may_change'])
    failure=next(row for row in rows if row['expected_result']!=0 and row['model']['private_scratch_may_change'])
    shape=next(row for row in rows if row['model'].get('refusal_stage')=='shape')
    controls=[]
    changes=[('success',success,root,at) for root,limit in ((0,64),(1,128),(2,128)) for at in range(0,limit,8)]
    changes += [('success-tail',success,root,len(success['expected_after'][root])-1) for root in range(3)]
    changes += [('refusal',failure,root,at) for root in (1,2) for at in range(0,128,8)]
    changes += [('pre-admission-private',shape,2,at) for at in (128,543)]
    for label,row,root,at in changes:
        changed_after=list(row['expected_after']);value=bytearray(changed_after[root]);value[at]^=1
        changed_after[root]=bytes(value)
        rejected=False
        try:assert_after(tuple(changed_after),row['expected_after'],row['model'])
        except AssertionError:rejected=True
        assert rejected,(label,root,at)
        controls.append(dict(name=f'{label}-{root}-{at}',case=row['name'],root=root,offset=at,
            original_sha256=sha(row['expected_after'][root]),changed_sha256=sha(value),rejected=True))
    assert len(controls)==77
    permitted=[]
    for at in (128,543):
        changed_after=list(success['expected_after']);value=bytearray(changed_after[2]);value[at]^=1
        changed_after[2]=bytes(value)
        assert_after(tuple(changed_after),success['expected_after'],success['model'])
        permitted.append(dict(offset=at,explicit_private_scratch_variation_permitted=True))
    return dict(status='PASS',kind='pure-data-protected-byte-oracle-controls',
        refusals=controls,refusal_count=77,permitted_private_variations=permitted,
        compiler_executions=0,native_entries=0,guest_executions=0)

def prepare(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=PREPARED,status='FAIL',output=str(output),host_qualified=False,
        native_entry_attempts=0,native_entry_returns=0,**scope())
    try:
        binding=native.source_binding()
        seed=hashlib.sha256(b'HeptaKernel waitid normal step guarded histories v1').digest()
        (output/'seed.bin').write_bytes(seed)
        rows=execution_cases(seed);wanted=inventory(rows)
        write_json(output/'case-inventory.json',wanted)
        controls=oracle_controls(rows[:EXPECTED_CASES]);write_json(output/'oracle-controls.json',controls)
        inputs=save_inputs(output);verify_inputs(output,inputs)
        assert json.loads((output/'case-inventory.json').read_bytes())==inventory(execution_cases(seed))
        result.update(status='PREPARED',source_binding=binding,source_inputs=inputs,
            seed=identity(output/'seed.bin'),case_inventory=identity(output/'case-inventory.json'),
            metrics=planned_metrics(rows),oracle_controls=identity(output/'oracle-controls.json'),
            oracle_control_refusals=controls['refusal_count'],compiler_executions=0,
            model_only=True,ctypes_entries=0,compiled_source_controls=0)
    except BaseException as error:
        result['error']=repr(error)
        try:write_json(output/'report.json',result)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure report save also failed: '+repr(save_error))
        raise
    write_json(output/'report.json',result)
    return result

def load_library(path):
    path=Path(path).resolve();raw=path.read_bytes();parsed=native.elf(raw)
    section=parsed['sections']['.text'];library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    exports={}
    for name in native.EXPORTS:
        address=C.cast(getattr(library,name),C.c_void_p).value
        assert address==base+parsed['symbols'][name]['value'];exports[name]=address
    digest=sha(raw)
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread,exports

def verify_saved(output):
    """Replay exact saved bytes and control evidence; zero compiler or component entries."""
    output=Path(output).resolve();report=json.loads((output/'report.json').read_bytes())
    assert report['schema']==SCHEMA
    assert report['status'] in ('OBSERVED_PENDING_REPLAY','PASS')
    for key,value in scope().items():assert report[key]==value
    assert report['native_entry_attempts']==report['native_entry_returns']==EXPECTED_TOTAL_ENTRIES
    assert report['verified_entries']==EXPECTED_TOTAL_ENTRIES
    assert report['baseline_entries']==EXPECTED_CASES and report['source_control_entries']==EXPECTED_CONTROL_CALLS
    assert report['compiled_source_controls']==report['rejected_source_controls']==EXPECTED_CONTROL_CALLS
    assert report['control_compiler_invocations']==2*EXPECTED_CONTROL_CALLS
    native_id=report['native_report'];assert identity(native_id['path'])==native_id
    built=json.loads(Path(native_id['path']).read_bytes());native.verify(built)
    assert identity(native_id['path'])==native_id
    assert report['source_binding']==built['binding']
    assert report['original_graph']==built['graph']
    assert report['original_native_text_binding']==built['native_text_binding']
    assert report['original_native_stack']==built['stack']
    for key,name in (('seed','seed.bin'),('case_inventory','case-inventory.json'),
            ('trace','calls.jsonl.gz'),('attempt_journal','attempts.jsonl'),('counters','counters.json'),
            ('oracle_controls','oracle-controls.json')):
        assert identity(output/name)==report[key]
    counters=json.loads((output/'counters.json').read_bytes())
    assert counters['attempts']==counters['returns']==counters['verified']==EXPECTED_TOTAL_ENTRIES
    assert counters['baseline_verified']==EXPECTED_CASES
    assert counters['controls_verified']==EXPECTED_CONTROL_CALLS
    assert counters['state']=='ALL_ENTRIES_VERIFIED'
    control_libraries={}
    assert set(report['source_control_reports'])=={row[0] for row in CONTROL_ROWS}
    for name,control_id in report['source_control_reports'].items():
        assert control_id==identity(output/'source-controls'/name/'report.json')
        control=json.loads(Path(control_id['path']).read_bytes())
        verify_control(control,built,native_id)
        assert identity(control_id['path'])==control_id and control['name']==name
        control_libraries[name]=control['shared_library']
    seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    rows=execution_cases(seed);wanted=inventory(rows)
    assert json.loads((output/'case-inventory.json').read_bytes())==wanted
    verify_inputs(output,report['source_inputs'])
    assert report['metrics']==planned_metrics(rows)
    assert json.loads((output/'oracle-controls.json').read_bytes())==oracle_controls(rows[:EXPECTED_CASES])
    assert report['oracle_control_refusals']==77
    addresses={};terminal={};counts=Counter();payload=protected=guards=reuses=refusals=consumed=0
    control_rejections=[]
    with gzip.open(output/'calls.jsonl.gz','rt') as stream,(output/'attempts.jsonl').open() as journal:
        for case,planned in zip(rows,wanted,strict=True):
            line=next(stream,None);assert line is not None
            row=json.loads(line);name=case.get('source_control')
            library_id=built['shared_library'] if name is None else control_libraries[name]
            assert row['case']==planned and row['normal_return'] is True
            assert row['shared_library']==library_id
            assert json.loads(next(journal))==dict(stage='before_call',case=planned,
                shared_library=library_id)
            before=tuple(bytes.fromhex(value) for value in row['before_guarded_hex'])
            after=tuple(bytes.fromhex(value) for value in row['after_guarded_hex'])
            assert len(before)==len(after)==3
            for old,new,size in zip(before,after,planned['allocation_bytes'],strict=True):
                assert len(old)==len(new)==size+2*GUARD
                assert old[:GUARD]==new[:GUARD]==b'\x69'*GUARD
                assert old[-GUARD:]==new[-GUARD:]==b'\xb7'*GUARD
            before_payload=tuple(value[GUARD:-GUARD] for value in before)
            after_payload=tuple(value[GUARD:-GUARD] for value in after)
            assert_before(before_payload,case)
            expected,expected_after,model=prediction(before_payload,case['lengths'])
            assert expected==case['expected_result'] and model==case['model']
            actual=int(row['actual_u64']);assert 0<=actual<=MASK
            assert after_payload[0]==before_payload[0]
            assert after_payload[1][128:]==before_payload[1][128:]
            assert after_payload[2][544:]==before_payload[2][544:]
            reasons=rejection_reasons(actual,after_payload,expected,expected_after,model)
            if name is None:
                assert not reasons and actual==expected
                assert_after(after_payload,expected_after,model)
                if actual:
                    assert after_payload[1]==before_payload[1]
                    assert after_payload[2][:128]==before_payload[2][:128]
                    refusals+=1
                consumed+=bool(model['logical_event_consumed'])
            else:
                assert reasons,(name,'controlled source did not discriminate')
                control_rejections.append(dict(name=name,witness=case['control_witness'],
                    reasons=reasons,actual_u64=str(actual),expected_u64=str(expected)))
            assert json.loads(next(journal))==dict(stage='returned',name=case['name'],
                actual_u64=str(actual),after_guarded_sha256=list(map(sha,after)))
            assert json.loads(next(journal))==dict(stage='verified',name=case['name'],
                shared_library=library_id,source_control=name,
                rejected_control_reasons=reasons if name else [])
            spans=sorted([int(address)-GUARD,int(address)+size+GUARD]
                for address,size in zip(row['addresses'],planned['allocation_bytes'],strict=True))
            assert row['allocation_ranges']==spans
            assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
            for index,(previous,slot) in case['reuse'].items():
                assert row['addresses'][index]==addresses[previous][slot]
                assert before_payload[index]==terminal[previous][slot]
                reuses+=1
            addresses[case['name']]=row['addresses'];terminal[case['name']]=after_payload
            counts[case['group']]+=1;payload+=sum(planned['allocation_bytes'])
            protected+=sum(map(len,protected_payloads(expected_after,model)));guards+=6*GUARD
        assert next(stream,None) is None and next(journal,None) is None
    assert sum(counts.values())==EXPECTED_TOTAL_ENTRIES and reuses==EXPECTED_ROOT_REUSES
    assert dict(sorted(counts.items()))==report['metrics']['groups']
    assert control_rejections==report['source_control_rejections']
    assert len(control_rejections)==EXPECTED_CONTROL_CALLS
    return dict(status='PASS',complete_records=EXPECTED_TOTAL_ENTRIES,
        baseline_records=EXPECTED_CASES,source_control_records=EXPECTED_CONTROL_CALLS,
        group_counts=dict(sorted(counts.items())),source_control_rejections=control_rejections,
        complete_payload_bytes_archived=payload,
        complete_before_and_after_payload_bytes_archived=2*payload,
        protected_payload_bytes_compared=protected,complete_guard_bytes=guards,
        actual_root_reuses_without_host_reset=reuses,
        baseline_nonzero_refusals_with_ledger_and_public_unchanged=refusals,
        baseline_logical_consuming_events=consumed,
        private_scratch_region=[128,416],private_scratch_may_change_after_admission=True,
        complete_attempt_return_journal_replayed=True,every_public_and_ledger_byte_replayed=True,
        all_allocation_tails_and_guards_replayed=True,
        all_control_sources_objects_metadata_and_stack_replayed=True,
        compiler_invocations_added=0,native_entries_added=0,guest_executions=0)

def run(output,native_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    native_report=Path(native_report).resolve()
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),host_qualified=False,
        native_entry_attempts=0,native_entry_returns=0,verified_entries=0,
        baseline_entries=0,source_control_entries=0,compiled_source_controls=0,
        rejected_source_controls=0,control_compiler_invocations=0,
        control_compiler_count_scope='completed identical disjoint source-to-object pairs only',
        source_control_reports={},source_control_rejections=[],**scope())
    counts=dict(attempts=0,returns=0,verified=0,baseline_verified=0,controls_verified=0,
        state='SETUP',last_case=None)
    write_json(output/'report.json',result);write_json(output/'counters.json',counts)
    try:
        native_identity=identity(native_report)
        built=json.loads(native_report.read_bytes());native.verify(built)
        assert identity(native_report)==native_identity
        result.update(native_report=native_identity,source_binding=built['binding'],
            original_graph=built['graph'],original_native_text_binding=built['native_text_binding'],
            original_native_stack=built['stack'])
        seed=hashlib.sha256(b'HeptaKernel waitid normal step guarded histories v1').digest()
        (output/'seed.bin').write_bytes(seed)
        rows=execution_cases(seed);wanted=inventory(rows)
        write_json(output/'case-inventory.json',wanted)
        controls=oracle_controls(rows[:EXPECTED_CASES]);write_json(output/'oracle-controls.json',controls)
        inputs=save_inputs(output);verify_inputs(output,inputs)
        result.update(source_inputs=inputs,seed=identity(output/'seed.bin'),
            case_inventory=identity(output/'case-inventory.json'),metrics=planned_metrics(rows),
            oracle_controls=identity(output/'oracle-controls.json'),oracle_control_refusals=controls['refusal_count'])
        write_json(output/'report.json',result)
        original_loaded=load_library(built['shared_library']['path'])
        retained_libraries={None:original_loaded};library_ids={None:built['shared_library']}
        all_roots={};allocation_reuses=0
        with gzip.open(output/'calls.jsonl.gz','wt') as trace,(output/'attempts.jsonl').open('w') as journal:
            for case,planned in zip(rows,wanted,strict=True):
                control_name=case.get('source_control')
                if control_name is not None:
                    assert control_name not in retained_libraries
                    control_dir=output/'source-controls'/control_name
                    compiled=build_control(control_dir,control_name,built,native_identity)
                    result['source_control_reports'][control_name]=identity(control_dir/'report.json')
                    result['compiled_source_controls']+=1
                    result['control_compiler_invocations']+=2
                    write_json(output/'report.json',result)
                    retained_libraries[control_name]=load_library(compiled['shared_library']['path'])
                    library_ids[control_name]=compiled['shared_library']
                library,function,reread,export_addresses=retained_libraries[control_name]
                library_id=library_ids[control_name]
                roots=[]
                for index,payload in enumerate(case['before']):
                    if index in case['reuse']:
                        previous,slot=case['reuse'][index]
                        root=all_roots[previous][slot];allocation_reuses+=1
                    else:
                        root=original.Root(payload)
                    roots.append(root)
                all_roots[case['name']]=roots
                before=tuple(root.owner.raw for root in roots)
                before_payload=tuple(raw[GUARD:-GUARD] for raw in before)
                assert_before(before_payload,case)
                for raw,size in zip(before,planned['allocation_bytes'],strict=True):
                    assert len(raw)==size+2*GUARD
                    assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
                addresses=[str(root.pointer) for root in roots]
                spans=sorted([root.pointer-GUARD,root.pointer+size+GUARD]
                    for root,size in zip(roots,planned['allocation_bytes'],strict=True))
                assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
                reread()
                journal.write(json.dumps(dict(stage='before_call',case=planned,
                    shared_library=library_id),sort_keys=True)+'\n')
                journal.flush()
                counts.update(attempts=counts['attempts']+1,state='BEFORE_ENTRY',last_case=case['name'])
                result['native_entry_attempts']=counts['attempts']
                write_json(output/'counters.json',counts)
                args=[]
                for root,length in zip(roots,case['lengths'],strict=True):
                    args.extend((root.pointer,length))
                actual=int(function(*args))
                counts.update(returns=counts['returns']+1,state='RETURNED_NOT_YET_CHECKED')
                result['native_entry_returns']=counts['returns']
                write_json(output/'counters.json',counts)
                after=tuple(root.owner.raw for root in roots)
                trace.write(json.dumps(dict(case=planned,normal_return=True,actual_u64=str(actual),
                    shared_library=library_id,before_guarded_hex=[raw.hex() for raw in before],
                    after_guarded_hex=[raw.hex() for raw in after],
                    addresses=addresses,allocation_ranges=spans),sort_keys=True)+'\n')
                trace.flush()
                journal.write(json.dumps(dict(stage='returned',name=case['name'],
                    actual_u64=str(actual),after_guarded_sha256=list(map(sha,after))),sort_keys=True)+'\n')
                journal.flush()
                for old,new in zip(before,after,strict=True):
                    assert len(old)==len(new)
                    assert new[:GUARD]==old[:GUARD] and new[-GUARD:]==old[-GUARD:]
                expected,expected_after,model=prediction(before_payload,case['lengths'])
                assert expected==case['expected_result'] and model==case['model']
                after_payload=tuple(raw[GUARD:-GUARD] for raw in after)
                assert after_payload[0]==before_payload[0]
                assert after_payload[1][128:]==before_payload[1][128:]
                assert after_payload[2][544:]==before_payload[2][544:]
                reasons=rejection_reasons(actual,after_payload,expected,expected_after,model)
                if control_name is None:
                    assert not reasons and actual==expected,(case['name'],actual,expected,reasons)
                    assert_after(after_payload,expected_after,model)
                    if actual:
                        assert after_payload[1]==before_payload[1]
                        assert after_payload[2][:128]==before_payload[2][:128]
                    counts['baseline_verified']+=1
                    result['baseline_entries']=counts['baseline_verified']
                else:
                    assert reasons,(control_name,'controlled source did not discriminate')
                    result['source_control_rejections'].append(dict(name=control_name,
                        witness=case['control_witness'],reasons=reasons,
                        actual_u64=str(actual),expected_u64=str(expected)))
                    counts['controls_verified']+=1
                    result['source_control_entries']=counts['controls_verified']
                    result['rejected_source_controls']=counts['controls_verified']
                reread()
                journal.write(json.dumps(dict(stage='verified',name=case['name'],
                    shared_library=library_id,source_control=control_name,
                    rejected_control_reasons=reasons if control_name else []),sort_keys=True)+'\n')
                journal.flush()
                counts.update(verified=counts['verified']+1,state='ENTRY_VERIFIED')
                result['verified_entries']=counts['verified']
                write_json(output/'counters.json',counts)
        assert counts['attempts']==counts['returns']==counts['verified']==EXPECTED_TOTAL_ENTRIES
        assert counts['baseline_verified']==EXPECTED_CASES and counts['controls_verified']==EXPECTED_CONTROL_CALLS
        assert allocation_reuses==EXPECTED_ROOT_REUSES
        counts['state']='ALL_ENTRIES_VERIFIED';write_json(output/'counters.json',counts)
        verify_inputs(output,inputs);native.verify(built)
        for loaded in retained_libraries.values():loaded[2]()
        assert identity(native_report)==native_identity
        result.update(status='OBSERVED_PENDING_REPLAY',trace=identity(output/'calls.jsonl.gz'),
            attempt_journal=identity(output/'attempts.jsonl'),counters=identity(output/'counters.json'),
            export_addresses={('original' if name is None else name):
                {symbol:str(value) for symbol,value in loaded[3].items()}
                for name,loaded in retained_libraries.items()},
            complete_loaded_text_checked_before_and_after_each_entry=True,
            all_provider_objects_bound_by_native_report=True,
            actual_root_reuses_without_host_reset=allocation_reuses)
        write_json(output/'report.json',result)
        replay=verify_saved(output)
        result.update(status='PASS',host_qualified=True,complete_readback=replay)
        write_json(output/'report.json',result)
        assert verify_saved(output)==replay
    except BaseException as error:
        result.update(status='FAIL',host_qualified=False,error=repr(error),
            native_entry_attempts=counts['attempts'],native_entry_returns=counts['returns'],
            verified_entries=counts['verified'])
        for key,name in (('seed','seed.bin'),('case_inventory','case-inventory.json'),
                ('trace','calls.jsonl.gz'),('attempt_journal','attempts.jsonl'),('counters','counters.json'),
                ('oracle_controls','oracle-controls.json')):
            try:
                if (output/name).is_file():result[key]=identity(output/name)
            except BaseException as capture_error:
                result.setdefault('failure_capture_errors',[]).append(dict(file=name,error=repr(capture_error)))
        try:write_json(output/'report.json',result)
        except BaseException as save_error:
            if hasattr(error,'add_note'):error.add_note('Failure report save also failed: '+repr(save_error))
        raise
    return result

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
        saved=json.loads(args.verify_only.read_bytes())
        assert saved['schema']==SCHEMA and saved['status']=='PASS' and saved['host_qualified'] is True
        for key,value in scope().items():assert saved[key]==value
        assert saved['native_entry_attempts']==saved['native_entry_returns']==saved['verified_entries']==EXPECTED_TOTAL_ENTRIES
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

if __name__=='__main__':
    main()
