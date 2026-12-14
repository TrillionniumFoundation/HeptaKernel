#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal owned-buffer raw wait4 qualification, preserving the original owner."""
from __future__ import annotations
import argparse,ctypes as C,gzip,hashlib,json,secrets,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_wait4_plan_build_support as native
import test_task_terminal_wait as original
import test_task_terminal_wait_linux_reference as fixed
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1;GUARD=64
SCHEMA='heptakernel.task-wait4-plan-host.v1'
SIZES={'wrapper':(64,128,352),'publish':(64,128,32),'consume':(288,128,32)}
EXTENTS={'wrapper':(64,128,352),'publish':(64,128,32),'consume':(352,128,32)}
OFFSETS={'wrapper':(0,0,0),'publish':(0,0,0),'consume':(64,0,0)}
SYMBOLS={'wrapper':native.EXPORT,'publish':'native_task_normal_terminal_publish','consume':'native_task_wait_consume'}
FIXTURE=ROOT/'tests/fixtures/task_wait4_plan_double.c'
HIGH=(0,1<<32,1<<63,0xffffffff00000000)
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def words(*values):return struct.pack('<'+'Q'*len(values),*(v&MASK for v in values))
def change(raw,at,value):
    out=bytearray(raw);struct.pack_into('<Q',out,at,value&MASK);return bytes(out)
def pattern(seed,name,size):return hashlib.shake_256(seed+name.encode()).digest(size)
def raw_request(ledger,*,pid=MASK,options=1):
    return words(1,word(ledger,16),word(ledger,24),word(ledger,32),pid,options,0,0)
def prior_workspace():
    ledger=original.ledger(1);q=original.wait_q(ledger,options=1)
    return q+original.plan_bytes(q,ledger)

def normalize(q):
    version,epoch,parent,inc,raw_pid,raw_options,a,b=struct.unpack('<8Q',q)
    if version!=1 or a or b:return -22,None
    options=raw_options%(1<<32)
    allowed=sum(1<<bit for bit in (0,1,3,29,30,31))
    if options&~allowed:return -22,None
    low=raw_pid%(1<<32);pid=low if low<(1<<31) else low-(1<<32)
    if pid==-(1<<31):return -3,None
    if options not in (0,1):return -95,None
    if pid==-1:selector,selected=0,0
    elif pid>0:selector,selected=1,pid
    else:return -95,None
    return 0,words(1,epoch,parent,inc,selector,selected,options,0)

def controlled_plan(status):
    return bytes((0x5a^(i*17)^((status>>(8*(i&7)))&255))&255 for i in range(288))

def prediction(entry,before,lengths,*,controlled_status=None):
    info=dict(provider_admitted=False,component_status=None,canonical_hex=None,
        staged_plan_hex=None,provider_status=None,logical_publication=False,logical_consumption=False)
    if tuple(lengths)!=SIZES[entry]:
        return (-22)&MASK,tuple(before),dict(info,component_status=(-22)&MASK)
    if entry=='wrapper':
        q,ledger,work=before[0][:64],before[1][:128],before[2][:352]
        status,canonical=normalize(q)
        if status:return status&MASK,tuple(before),dict(info,component_status=status&MASK)
        plan=bytes(8)+work[72:]
        info.update(provider_admitted=True,canonical_hex=canonical.hex(),staged_plan_hex=plan.hex())
        if controlled_status is None:
            status,after,_=original.prediction('prepare',(canonical,ledger,plan),(64,128,288))
            assert after[0]==canonical and after[1]==ledger
            next_plan=after[2]
        else:
            status=controlled_status&MASK;next_plan=controlled_plan(status)
        info.update(component_status=status,provider_status=status)
        return status,(before[0],before[1],canonical+next_plan+before[2][352:]),info
    if entry=='publish':
        status,after,detail=original.prediction('publish',before,lengths)
        info.update(component_status=status,logical_publication=detail['logical_event_published'])
        return status,after,info
    assert entry=='consume'
    status,inner,detail=original.prediction('consume',
        (before[0][64:352],before[1],before[2]),lengths)
    assert inner[0]==before[0][64:352]
    info.update(component_status=status,logical_consumption=detail['logical_event_consumed'])
    return status,(before[0],inner[1],inner[2]),info

def make_case(seed,name,entry,bodies,*,lengths=None,kind='original',category='ordinary',
              root_ids=None,control=None,controlled_status=None,reference=None):
    lengths=SIZES[entry] if lengths is None else tuple(lengths)
    roots=[]
    for index,(body,extent,offset,length) in enumerate(zip(bodies,EXTENTS[entry],OFFSETS[entry],lengths,strict=True)):
        assert len(body)==extent
        size=max(extent,offset+length)+16
        roots.append(body+pattern(seed,name+f'/root{index}/tail',size-extent))
    return dict(name=name,entry=entry,before=tuple(roots),lengths=lengths,offsets=OFFSETS[entry],
        root_ids=root_ids or [name+f'/root{i}' for i in range(3)],
        kind=kind,category=category,control=control,controlled_status=controlled_status,reference=reference,
        expected_difference=kind=='compiled-control')

def ordinary_cases(seed):
    rows=[];work=prior_workspace();live=original.ledger(1)
    def add(name,q,ledger=live,*,workspace=work,lengths=None,category='ordinary'):
        rows.append(make_case(seed,'ordinary/'+name,'wrapper',(q,ledger,workspace),
            lengths=lengths,category=category))
    for state in range(4):
        ledger=original.ledger(state)
        for selector in (0,1):
            low=0xffffffff if selector==0 else 29
            for ph in HIGH:
                for oh in HIGH:
                    for option in (0,1):
                        add(f'matrix-{state}-{selector}-{ph:x}-{oh:x}-{option}',
                            raw_request(ledger,pid=ph|low,options=oh|option),ledger,category='low32-normalization')
    illegal=[bit for bit in range(32) if bit not in (0,1,3,29,30,31)]
    for bit in illegal:
        for pid in (MASK,0x80000000):
            for high in (0,0xffffffff00000000):
                add(f'illegal-{bit}-{pid:x}-{high:x}',raw_request(live,pid=pid,options=high|(1<<bit)),
                    category='illegal-options-before-int-min')
    for option in (0,1,2,8,0x20000000,0x40000000,0x80000000,0xe000000b):
        for ph in HIGH:
            for oh in HIGH:
                add(f'int-min-{option:x}-{ph:x}-{oh:x}',raw_request(live,pid=ph|0x80000000,options=oh|option),
                    category='int-min-before-scope')
    for option in (2,3,8,9,0x20000000,0x40000000,0x80000000,0xe000000b):
        for high in HIGH:
            for pid in (MASK,29):
                add(f'scope-options-{option:x}-{high:x}-{pid:x}',raw_request(live,pid=pid,options=high|option),
                    category='valid-linux-options-outside-component')
    for pid in (0,0xfffffffe,0x80000001,0xfffffffd):
        for ph in HIGH:
            for oh in HIGH:
                for option in (0,1):
                    add(f'scope-pid-{pid:x}-{ph:x}-{oh:x}-{option}',raw_request(live,pid=ph|pid,options=oh|option),
                        category='valid-process-group-outside-component')
    for state in (1,2):
        ledger=original.ledger(state)
        for pid in (1,2,29,0x7ffffffe,0x7fffffff):
            for high in HIGH:
                for option in (0,1):
                    add(f'positive-{state}-{pid}-{high:x}-{option}',raw_request(ledger,pid=high|pid,options=option),
                        ledger,category='positive-pid-and-echild')
    for state in (1,2):
        for epoch in (1,0x100000001,0x8000000000000001,MASK-1,MASK):
            for inc in (1,0x100000001,0x8000000000000001,MASK-1,MASK):
                ledger=original.ledger(state,epoch=epoch,parent_inc=inc,event=epoch)
                add(f'identity-{state}-{epoch:x}-{inc:x}',raw_request(ledger,options=0x8000000000000001),
                    ledger,category='full64-control-identity')
    q=raw_request(live)
    for at in (8,16,24):
        for bit in (0,31,32,63):
            add(f'stale-{at}-{bit}',change(q,at,word(q,at)^(1<<bit)),
                category='full64-freshness-refusal')
    for value in (0,2,0x100000001,MASK):
        add(f'version-{value:x}',change(q,0,value),category='raw-format-preserves-old-ready')
    for at in (48,56):
        for bit in range(64):
            add(f'reserved-{at}-{bit}',change(q,at,1<<bit),category='raw-format-preserves-old-ready')
    for at in (0,48,56):
        value=2 if at==0 else 1
        add(f'format-before-int-min-{at}',change(raw_request(live,pid=0x80000000),at,value),
            category='raw-format-priority')
    for root,size in enumerate(SIZES['wrapper']):
        for length in (0,1,size-1,size+1,size+8):
            lengths=list(SIZES['wrapper']);lengths[root]=length
            add(f'shape-{root}-{length}',q,lengths=lengths,category='fully-allocated-shape-refusal')
    add('all-shapes',(q),lengths=(0,0,0),category='fully-allocated-shape-refusal')
    mutations=((0,0),(8,2),(16,0),(24,0),(24,1<<32),(32,0),(40,18),(48,17),
        (56,0),(64,18),(72,2),(80,4),(88,1),(96,1),(104,1),(112,30),(120,60))
    for index,(at,value) in enumerate(mutations):
        bad=change(live,at,value)
        add(f'ledger-live-{index}-{at}',raw_request(live),bad,category='original-owner-refusal')
    event=original.ledger(2)
    for index,(at,value) in enumerate(((88,1),(88,1<<63),(96,0),(104,1),(120,2))):
        bad=change(event,at,value)
        add(f'ledger-event-{index}-{at}',raw_request(event),bad,category='original-owner-refusal')
    # These histories reuse actual ledger/workspace allocations without resetting them.
    for h in range(16):
        ledger=original.ledger(1,epoch=0x100000010+h,parent_inc=0x8000000000000010+h)
        previous=None
        qs=[raw_request(ledger,pid=29,options=0x100000001),
            raw_request(ledger,pid=0x80000000,options=4),
            change(raw_request(ledger),8,word(ledger,16)+(1<<32)),
            raw_request(ledger,pid=MASK,options=0x8000000000000001),
            raw_request(ledger,pid=0xffffffff,options=0xffffffff00000000),
            raw_request(ledger,pid=0x10000001d,options=1)]
        for step,request in enumerate(qs):
            name=f'history/{h:02d}/{step}'
            case=make_case(seed,name,'wrapper',(request,ledger,work),category='actual-allocation-history',
                root_ids=[name+'/raw',f'history/{h:02d}/ledger',f'history/{h:02d}/workspace'])
            if previous is not None:case['before']=(case['before'][0],previous[1],previous[2])
            _,previous,_=prediction(case['entry'],case['before'],case['lengths'])
            rows.append(case)
    assert len({row['name'] for row in rows})==len(rows)
    return rows

def reference_cases(seed,members,decoded):
    rows=[]
    for board in ('pc','q35'):
        data=members['run/'+board+'-records.bin']
        for row in decoded[board]['rows']:
            index=row['index'];prefix=f'linux/{board}/{index:02d}'
            raw_record=data[438+480*index:438+480*(index+1)]
            assert sha(raw_record)==row['complete_record_sha256']
            parent,child=row['parent_pid'],row['child_pid']
            ledger=original.ledger(1,epoch=0x100000000+index*4,parent=parent,child=child,
                parent_inc=0x8000000000000001+index,child_inc=0x4000000000000001+index)
            shared={};raw_pid=MASK if row['select_any_child'] else child
            def add(step,entry,bodies,keys,reference=None):
                case=make_case(seed,prefix+'/'+step,entry,bodies,category='fixed-linux-raw-subject',
                    root_ids=[prefix+'/'+key for key in keys],reference=reference)
                before=list(case['before'])
                for i,key in enumerate(case['root_ids']):
                    if key in shared:before[i]=shared[key]
                case['before']=tuple(before)
                status,after,_=prediction(entry,case['before'],case['lengths'])
                assert status==0
                for key,raw in zip(case['root_ids'],after,strict=True):shared[key]=raw
                rows.append(case)
                return after
            def plan(step,options,disposition,result,status,present):
                current=shared.get(prefix+'/ledger',ledger)[:128]
                request=raw_request(current,pid=raw_pid,options=row['raw_option_high']|options)
                expected=dict(board=board,index=index,stage=step,
                    fixed_record_sha256=row['complete_record_sha256'],
                    raw_pid_argument=raw_pid,raw_options_argument=row['raw_option_high']|options,
                    expected_disposition=disposition,expected_linux_result=result&MASK,
                    expected_wait_status=status,expected_status_present=present,
                    subject_parameters_normalized_by_python=False,
                    raw_pid_reconstructed_from_pinned_observer_selection=True)
                add(step+'-plan','wrapper',(request,current,prior_workspace()),
                    (step+'-raw','ledger','workspace'),reference=expected)
                add(step+'-consume','consume',(prior_workspace(),current,bytes(32)),
                    ('workspace','ledger','reply'))
            plan('noevent',1,1,0,0,0)
            current=shared[prefix+'/ledger'][:128]
            event_request=original.publish_q(current,code=row['raw_exit_code'],kind=60)
            add('publish','publish',(event_request,current,bytes(32)),('publish-q','ledger','reply'))
            plan('reap',0,3,child,row['observed_wait_status'],1)
            plan('echild',1,2,-10,0,0)
    assert len(rows)==896
    assert sum(r['entry']=='wrapper' for r in rows)==384
    assert sum(r['entry']=='publish' for r in rows)==128
    assert sum(r['entry']=='consume' for r in rows)==384
    return rows

def check_reference(case,after):
    ref=case['reference']
    if ref is None:return None
    assert case['entry']=='wrapper'
    request=after[2][:64];plan=after[2][64:352]
    observed=dict(disposition=word(plan,40),linux_result=word(plan,48),wait_status=word(plan,56),
        return_result_present=word(plan,264),wait_status_present=word(plan,272))
    assert observed==dict(disposition=ref['expected_disposition'],linux_result=ref['expected_linux_result'],
        wait_status=ref['expected_wait_status'],return_result_present=1,
        wait_status_present=ref['expected_status_present'])
    assert request==plan[64:128]
    assert word(case['before'][0],32)==ref['raw_pid_argument']
    assert word(case['before'][0],40)==ref['raw_options_argument']
    return dict(**ref,observed_native_plan_words=observed,
        canonical_request_hex=request.hex(),complete_native_plan_sha256=sha(plan),
        native_raw_to_canonical_and_plan=True,python_status_projection_calls=0,
        actual_user_copyout_calls=0)

def controlled_cases(seed):
    rows=[];live=original.ledger(1)
    statuses=(0,1,0xffffffff,1<<32,0x8000000000000000,0x8000000000000001,MASK,(-22)&MASK)
    for status in statuses:
        for selector in (0,1):
            for high in (0,0x8000000100000000):
                pid=high|(0xffffffff if selector==0 else 29)
                q=raw_request(live,pid=pid,options=high|1)
                rows.append(make_case(seed,f'controlled/{status:016x}/{selector}/{high:x}','wrapper',
                    (q,live,prior_workspace()),kind='controlled-import',category='observed-six-word-import',
                    controlled_status=status))
    q=raw_request(live)
    refusals=[change(q,0,2),change(q,48,1),change(q,56,1),
        raw_request(live,pid=0x80000000,options=4),raw_request(live,pid=0x80000000),
        raw_request(live,pid=0),raw_request(live,pid=0xfffffffe),raw_request(live,options=2)]
    for index,request in enumerate(refusals):
        rows.append(make_case(seed,f'controlled/refusal/{index}','wrapper',(request,live,prior_workspace()),
            kind='controlled-import',category='observed-no-import-on-preflight',
            controlled_status=0x8000000000000001))
    for root,size in enumerate(SIZES['wrapper']):
        for length in (0,size+8):
            lengths=list(SIZES['wrapper']);lengths[root]=length
            rows.append(make_case(seed,f'controlled/shape/{root}/{length}','wrapper',
                (q,live,prior_workspace()),lengths=lengths,kind='controlled-import',
                category='observed-no-import-on-shape',controlled_status=MASK))
    assert len(rows)==46
    return rows

# Each control is separately compiled HIA with bounded normal return behavior.
CONTROL_ROWS=(
('shape-raw','native_task_wait4_plan','raw_wanted:usize = const() {"value":64}','raw_wanted:usize = const() {"value":63}','normal'),
('shape-ledger','native_task_wait4_plan','ledger_wanted:usize = const() {"value":128}','ledger_wanted:usize = const() {"value":127}','normal'),
('shape-workspace','native_task_wait4_plan','workspace_wanted:usize = const() {"value":352}','workspace_wanted:usize = const() {"value":351}','normal'),
('version-admission','wait4_raw_check','version_ok:bool = compare.eq(version,one)','version_ok:bool = const() {"value":true}','version'),
('reserved-a','wait4_raw_check','reserved_a_ok:bool = compare.eq(reserved_a,zero)','reserved_a_ok:bool = const() {"value":true}','reserved-a'),
('reserved-b','wait4_raw_check','reserved_b_ok:bool = compare.eq(reserved_b,zero)','reserved_b_ok:bool = const() {"value":true}','reserved-b'),
('wexited-illegal','wait4_raw_check','illegal_mask:u64 = const() {"value":536870900}','illegal_mask:u64 = const() {"value":536870896}','wexited'),
('wnowait-illegal','wait4_raw_check','illegal_mask:u64 = const() {"value":536870900}','illegal_mask:u64 = const() {"value":520093684}','wnowait'),
('options-before-int-min','wait4_raw_check','branch options_legal pid(options_raw,options32) invalid()','jump pid(options_raw,options32)','both-invalid'),
('int-min-before-scope','wait4_raw_check','branch is_int_min no_process() supported(pid32,pid_options)','jump supported(pid32,pid_options)','int-min'),
('int-min-constant','wait4_raw_check','int_min:u64 = const() {"value":2147483648}','int_min:u64 = const() {"value":2147483649}','int-min'),
('options-scope','wait4_raw_check','other_options_mask:u64 = const() {"value":4294967294}','other_options_mask:u64 = const() {"value":0}','scope-options'),
('group-scope','wait4_raw_check','positive_ok:bool = bool.and(above_zero,below_limit)','positive_ok:bool = const() {"value":true}','group'),
('positive-int-max','wait4_raw_check','positive_limit:u64 = const() {"value":2147483648}','positive_limit:u64 = const() {"value":2147483647}','int-max'),
('any-admission','wait4_raw_check','any_pid:u64 = const() {"value":4294967295}','any_pid:u64 = const() {"value":4294967294}','normal'),
('stage-options-low32','wait4_stage','options_low_mask:u64 = const() {"value":4294967295}','options_low_mask:u64 = const() {"value":18446744073709551615}','high-options'),
('stage-pid-low32','wait4_stage','pid_low_mask:u64 = const() {"value":4294967295}','pid_low_mask:u64 = const() {"value":18446744073709551615}','high-pid'),
('epoch-full64','wait4_stage','epoch_written:u32 = call(workspace,epoch_at,epoch) {"function":"wait4_write"}','epoch_mask:u64 = const() {"value":4294967295}\n  epoch_low:u64 = bit.and(epoch,epoch_mask)\n  epoch_written:u32 = call(workspace,epoch_at,epoch_low) {"function":"wait4_write"}','high-epoch'),
('parent-full64','wait4_stage','parent_written:u32 = call(workspace,parent_at,parent) {"function":"wait4_write"}','parent_mask:u64 = const() {"value":4294967295}\n  parent_low:u64 = bit.and(parent,parent_mask)\n  parent_written:u32 = call(workspace,parent_at,parent_low) {"function":"wait4_write"}','wrong-high-parent'),
('incarnation-full64','wait4_stage','incarnation_written:u32 = call(workspace,incarnation_at,incarnation) {"function":"wait4_write"}','incarnation_mask:u64 = const() {"value":4294967295}\n  incarnation_low:u64 = bit.and(incarnation,incarnation_mask)\n  incarnation_written:u32 = call(workspace,incarnation_at,incarnation_low) {"function":"wait4_write"}','normal'),
('ready-location','wait4_stage','ready_at:u64 = const() {"value":64}','ready_at:u64 = const() {"value":72}','stale'),
('ready-clear','wait4_stage','\n  zero:u64 = const() {"value":0}','\n  zero:u64 = const() {"value":1}','stale'),
('canonical-version','wait4_stage','version:u64 = const() {"value":1}','version:u64 = const() {"value":2}','normal'),
('any-kind','wait4_stage','any_kind:u64 = const() {"value":0}','any_kind:u64 = const() {"value":1}','normal'),
('any-pid','wait4_stage','any_pid:u64 = const() {"value":0}','any_pid:u64 = const() {"value":1}','normal'),
('exact-kind','wait4_stage','exact_kind:u64 = const() {"value":1}','exact_kind:u64 = const() {"value":0}','exact'),
('exact-pid','wait4_stage','jump finish(exact_workspace,exact_kind,exact_pid,exact_options)','changed_pid:u64 = const() {"value":1}\n  jump finish(exact_workspace,exact_kind,changed_pid,exact_options)','event-exact'),
('canonical-options','wait4_stage','options_written:u32 = call(finish_workspace,options_at,finish_options) {"function":"wait4_write"}','changed_options:u64 = const() {"value":0}\n  options_written:u32 = call(finish_workspace,options_at,changed_options) {"function":"wait4_write"}','normal'),
('canonical-reserved','wait4_stage','reserved_zero:u64 = const() {"value":0}','reserved_zero:u64 = const() {"value":1}','normal'),
('provider-full64','native_task_wait4_plan','ret(status)','status_low:u32 = int.cast(status) {"mode":"wrap"}\n  status_extended:u64 = int.cast(status_low) {"mode":"wrap"}\n  ret(status_extended)','stale'),
('provider-refusal','native_task_wait4_plan','ret(status)','ignored_status:u64 = const() {"value":0}\n  ret(ignored_status)','stale'),
('success-return','native_task_wait4_plan','ret(status)','changed_success:u64 = const() {"value":1}\n  ret(changed_success)','normal'),
)
assert len(CONTROL_ROWS)==32 and len({row[0] for row in CONTROL_ROWS})==32

def mutated_source(control):
    name,function,anchor,replacement,witness=next(row for row in CONTROL_ROWS if row[0]==control)
    source=native.SOURCE.read_text()
    start=source.index('fn '+function+'(')
    end=source.find('\nfn ',start+3)
    if end<0:end=len(source)
    body=source[start:end];assert body.count(anchor)==1,(name,anchor,body.count(anchor))
    changed=source[:start]+body.replace(anchor,replacement,1)+source[end:]
    assert changed!=source
    return changed.encode()

def control_case(seed,control,kind):
    name,_,_,_,witness=next(row for row in CONTROL_ROWS if row[0]==control)
    ledger=original.ledger(1,epoch=10,parent_inc=0x100000001)
    q=raw_request(ledger)
    if witness=='version':q=change(q,0,2)
    elif witness=='reserved-a':q=change(q,48,1)
    elif witness=='reserved-b':q=change(q,56,1)
    elif witness=='wexited':q=change(q,40,4)
    elif witness=='wnowait':q=change(q,40,0x01000000)
    elif witness=='both-invalid':q=raw_request(ledger,pid=0x80000000,options=4)
    elif witness=='int-min':q=raw_request(ledger,pid=0x80000000)
    elif witness=='scope-options':q=change(q,40,2)
    elif witness=='group':q=change(q,32,0)
    elif witness=='int-max':q=change(q,32,0x7fffffff)
    elif witness=='high-options':q=change(q,40,0x8000000000000001)
    elif witness=='high-pid':q=change(q,32,0x10000001d)
    elif witness=='high-epoch':
        ledger=original.ledger(1,epoch=0x10000000a,parent_inc=0x100000001)
        q=raw_request(ledger)
    elif witness=='wrong-high-parent':q=change(q,16,word(q,16)+(1<<32))
    elif witness=='stale':q=change(q,8,word(q,8)+(1<<32))
    elif witness=='exact':q=change(q,32,29)
    elif witness=='event-exact':
        ledger=original.ledger(2,parent_inc=0x100000001)
        q=raw_request(ledger,pid=29)
    else:assert witness=='normal',witness
    return make_case(seed,kind+'/'+name,'wrapper',(q,ledger,prior_workspace()),
        kind=kind,category='bounded-source-control',control=name)

def campaign(seed,members,decoded):
    rows=ordinary_cases(seed)+reference_cases(seed,members,decoded)
    rows += [control_case(seed,row[0],'original-witness') for row in CONTROL_ROWS]
    rows += [control_case(seed,row[0],'compiled-control') for row in CONTROL_ROWS]
    rows += controlled_cases(seed)
    assert len({row['name'] for row in rows})==len(rows)
    return rows

def source_paths():
    return sorted(set(native.source_paths())|set(fixed.source_paths())|{
        Path(__file__).resolve(),FIXTURE,ROOT/'docs/native-task-wait4-plan-host.md',
        ROOT/'.github/workflows/native-hia-task-wait4-plan.yml'})

def load_library(path,*,controlled=False):
    path=Path(path).resolve();raw=path.read_bytes();parsed=elf(raw);section=parsed['sections']['.text']
    library=C.CDLL(str(path));exports={}
    for key,name in SYMBOLS.items():
        if controlled and key!='wrapper':continue
        function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
        exports[key]=function
    base=C.cast(exports['wrapper'],C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    names=(native.EXPORT,native.PROVIDER) if controlled else native.EXPORTS
    for name in names:
        assert C.cast(getattr(library,name),C.c_void_p).value==base+parsed['symbols'][name]['value']
    digest=sha(raw)
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return dict(library=library,exports=exports,reread=reread,path=path,identity=identity(path),
        complete_loaded_text=dict(bytes=section['size'],sha256=sha(section['data'])))

def build_controls(output,built):
    results={}
    compiler=Path(built['compilers']['disjoint']['path'])
    core=Path(built['compilers']['core']['path'])
    provider=built['provider'];provider_path=Path(provider['path'])
    for name,_,_,_,_ in CONTROL_ROWS:
        directory=output/name;directory.mkdir(parents=True)
        caller=native.compile_source(directory,compiler,mutated_source(name),name=name)
        native.inspect_caller(caller)
        admission=directory/'admission';admission.mkdir()
        graph=native.unified.admit_and_link(core,admission,[Path(caller['path']),provider_path],
            exported=native.EXPORT,expected_object_sha256=[caller['object_sha256'],provider['object_sha256']])
        gate=graph['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,6,1,24,0)
        assert gate['linux_memfd_seals']==15
        assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
        assert graph['linked']['native_observations']==[]
        binding=native.text_bindings(caller,provider,graph['linked']['path'])
        bounds=native.measure_stack(graph['linked']['path'])
        results[name]=dict(caller=caller,graph=graph,complete_text_binding=binding,stack=bounds,
            mutation='separately compiled bounded HIA source',machine_code_modified=False,
            original_complete_provider_unchanged=True)
    assert len(results)==32
    return results

def controlled_binding(caller,library):
    raw,parsed,exports,records=native.inspect_caller(caller)
    final=elf(Path(library).read_bytes());section=parsed['sections']['.text']
    start=final['symbols'][native.EXPORT]['value']-exports[native.EXPORT]['value']
    expected=bytearray(section['data'])
    offset,info,addend=struct.unpack('<QQq',parsed['sections']['.rela.text']['data'])
    destination=final['symbols'][native.PROVIDER]['value']
    displacement=destination+addend-start-offset
    assert -(1<<31)<=displacement<(1<<31)
    struct.pack_into('<i',expected,offset,displacement)
    assert native.owner.prior.fetch.disk.block.section_bytes_at(final,start,len(expected))==expected
    linked=final['symbols'][native.EXPORT]
    assert linked['info']==18 and linked['size']==exports[native.EXPORT]['size']
    metadata=final['sections']['.hia.abi'];original_metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,672)
    assert metadata['data']==original_metadata['data']
    assert not [n for n,row in final['symbols'].items() if n and row['section']==0]
    return dict(original_caller_object_sha256=sha(raw),original_caller_text_sha256=sha(section['data']),
        loaded_caller_text_sha256=sha(expected),complete_caller_text_bytes=len(expected),
        relocation_target=native.PROVIDER,relocation_address=destination,relocation_displacement=displacement,
        caller_metadata_sha256=sha(metadata['data']),caller_metadata_bytes=672,
        original_hia_provider_loaded=False,ordinary_prelink_qualification_claim=False,
        observer_kind='bounded C import observer',complete_final_text_sha256=sha(final['sections']['.text']['data']))

def build_controlled(output,built):
    output.mkdir(parents=True);source=output/'observer.c';source.write_bytes(FIXTURE.read_bytes())
    cc=Path(shutil.which('gcc') or '').resolve();linker=Path(shutil.which('ld') or '').resolve()
    assert cc.is_file() and linker.is_file()
    tools=dict(cc=identity(cc),linker=identity(linker));objects=[]
    commands=[]
    for generation in range(2):
        target=output/f'observer-{generation}.o'
        command=[str(cc),'-std=c11','-O0','-fPIC','-ffreestanding','-fno-builtin',
            '-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables',
            '-Wall','-Wextra','-Werror','-c',str(source),'-o',str(target)]
        result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
        (output/f'compile-{generation}.stdout').write_bytes(result.stdout)
        (output/f'compile-{generation}.stderr').write_bytes(result.stderr)
        commands.append(dict(argv=command,returncode=result.returncode))
        assert result.returncode==0,(command,result.returncode,result.stderr)
        objects.append(target)
    assert objects[0].read_bytes()==objects[1].read_bytes()
    caller=built['caller'];caller_before=identity(caller['path'])
    library=output/'controlled.so'
    command=[str(linker),'-shared','-Bsymbolic','-z','noexecstack',
        str(caller['path']),str(objects[0]),'-o',str(library)]
    result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False)
    (output/'link.stdout').write_bytes(result.stdout);(output/'link.stderr').write_bytes(result.stderr)
    commands.append(dict(argv=command,returncode=result.returncode))
    assert result.returncode==0,(command,result.returncode,result.stderr)
    assert identity(caller['path'])==caller_before
    assert tools==dict(cc=identity(cc),linker=identity(linker))
    binding=controlled_binding(caller,library)
    return dict(library=identity(library),source=identity(source),observer_object=identity(objects[0]),
        identical_observer_compiles=2,tools=tools,commands=commands,binding=binding)

def probe_setup(loaded,status,roots):
    library=loaded['library'];function=library.wait4_probe_configure
    function.argtypes=[C.c_uint64]*4;function.restype=None
    expected=(roots[2].pointer,roots[1].pointer,roots[2].pointer+64)
    function(status,*expected)
    return expected

def probe_read(loaded):
    library=loaded['library']
    return dict(trace=list((C.c_uint64*16).in_dll(library,'wait4_probe_trace')),
        canonical=bytes((C.c_ubyte*64).in_dll(library,'wait4_probe_canonical')).hex(),
        ledger=bytes((C.c_ubyte*128).in_dll(library,'wait4_probe_ledger')).hex(),
        plan_before=bytes((C.c_ubyte*288).in_dll(library,'wait4_probe_plan_before')).hex())

def expected_probe(case,info,pointers):
    admitted=info['provider_admitted'];trace=[0]*16
    canonical=bytes(64);ledger=bytes(128);plan=bytes(288)
    if admitted:
        q,l,p=pointers[2],pointers[1],pointers[2]+64
        trace[:14]=[1,q,64,l,128,p,288,case['controlled_status'],q,l,p,1,0,288]
        canonical=bytes.fromhex(info['canonical_hex'])
        ledger=case['before'][1][:128];plan=bytes.fromhex(info['staged_plan_hex'])
        assert word(plan,0)==0
    return dict(trace=trace,canonical=canonical.hex(),ledger=ledger.hex(),plan_before=plan.hex())

def summary_counts(rows):
    from collections import Counter
    return dict(entries=len(rows),by_entry=dict(Counter(r['entry'] for r in rows)),
        by_kind=dict(Counter(r['kind'] for r in rows)),
        by_category=dict(Counter(r['category'] for r in rows)),
        fixed_linux_wrapper_calls=sum(r['reference'] is not None for r in rows),
        original_witnesses=sum(r['kind']=='original-witness' for r in rows),
        compiled_controls=sum(r['kind']=='compiled-control' for r in rows),
        controlled_import_entries=sum(r['kind']=='controlled-import' for r in rows))

def case_identity(case):
    return {key:value for key,value in case.items() if key!='before'}|dict(
        payload_bytes=[len(x) for x in case['before']],
        before_payload_sha256=[sha(x) for x in case['before']])

def execute(rows,output,production,controls,controlled):
    roots_by_id={};held=[];records=[];attempts=[];reference_observations=[]
    paths={name:output/name for name in ('roots.bin.gz','trace.jsonl.gz','attempts.jsonl.gz')}
    counters=dict(actual_root_reuses=0,guarded_bytes_written=0,payload_bytes_written=0,
        observed_c_import_calls=0,observer_configuration_calls=0,admitted_original_provider_calls=0)
    with gzip.open(paths['roots.bin.gz'],'wb') as raw_log,gzip.open(paths['trace.jsonl.gz'],'wt') as trace_log,gzip.open(paths['attempts.jsonl.gz'],'wt') as attempt_log:
        for index,case in enumerate(rows):
            expected_status,expected_after,info=prediction(case['entry'],case['before'],case['lengths'],
                controlled_status=case['controlled_status'])
            loaded=controlled if case['kind']=='controlled-import' else (
                controls[case['control']] if case['kind']=='compiled-control' else production)
            roots=[]
            for root_id,before in zip(case['root_ids'],case['before'],strict=True):
                if root_id in roots_by_id:
                    root=roots_by_id[root_id];assert root.read()==before,(case['name'],root_id,'history mismatch')
                    counters['actual_root_reuses']+=1
                else:
                    root=original.Root(before);roots_by_id[root_id]=root;held.append(root)
                roots.append(root)
            addresses=[root.pointer for root in roots]
            intervals=sorted((p-GUARD,p+len(raw)+GUARD) for p,raw in zip(addresses,case['before'],strict=True))
            assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
            for root,length,offset in zip(roots,case['lengths'],case['offsets'],strict=True):
                assert 0<=offset and offset+length<=len(root.read())
            arguments=[value for root,length,offset in zip(roots,case['lengths'],case['offsets'],strict=True)
                for value in (root.pointer+offset,length)]
            before_guarded=[root.owner.raw for root in roots]
            raw_offset=raw_log.tell()
            for raw in before_guarded:raw_log.write(raw)
            attempt=dict(index=index,case=case_identity(case),payload_addresses=addresses,
                subject_arguments=arguments,raw_offset=raw_offset,
                guarded_bytes=[len(raw) for raw in before_guarded],library=loaded['identity'])
            if case['kind']=='controlled-import':
                probe_setup(loaded,case['controlled_status'],roots);counters['observer_configuration_calls']+=1
                attempt['observer_before']=probe_read(loaded)
                assert attempt['observer_before']==dict(trace=[0]*16,canonical=bytes(64).hex(),
                    ledger=bytes(128).hex(),plan_before=bytes(288).hex())
            attempts.append(attempt);attempt_log.write(json.dumps(attempt,sort_keys=True)+'\n')
            raw_log.flush();attempt_log.flush()
            loaded['reread']()
            returned=int(loaded['exports'][case['entry']](*arguments))
            after_guarded=[root.owner.raw for root in roots]
            for raw in after_guarded:raw_log.write(raw)
            # Persist every returned byte before checking the semantic oracle.
            record=dict(index=index,name=case['name'],returned=returned,attempt_index=index,
                raw_offset=raw_offset,guarded_bytes=[len(raw) for raw in before_guarded],
                oracle_status=expected_status,provider_attribution=info)
            if case['kind']=='controlled-import':record['observer_after']=probe_read(loaded)
            records.append(record);trace_log.write(json.dumps(record,sort_keys=True)+'\n')
            trace_log.flush();raw_log.flush()
            after=tuple(root.read() for root in roots)
            assert tuple(root.owner.raw for root in roots)==tuple(original.Root.guarded(x) for x in after)
            for index2,extent in enumerate(EXTENTS[case['entry']]):
                assert after[index2][extent:]==case['before'][index2][extent:],(case['name'],'allocation tail',index2)
            assert after[0]==case['before'][0],(case['name'],'readonly request/plan')
            if case['entry']=='wrapper':assert after[1]==case['before'][1],(case['name'],'readonly ledger')
            if case['expected_difference']:
                assert returned!=expected_status or after!=expected_after,(case['name'],'control escaped')
            else:
                assert returned==expected_status,(case['name'],returned,expected_status)
                assert after==expected_after,(case['name'],'complete roots differ')
                if case['kind']!='controlled-import' and info['provider_admitted']:
                    counters['admitted_original_provider_calls']+=1
            if case['kind']=='controlled-import':
                expected=expected_probe(case,info,addresses)
                assert record['observer_after']==expected,(case['name'],'import observation')
                counters['observed_c_import_calls']+=expected['trace'][0]
            observation=check_reference(case,after)
            if observation:reference_observations.append(observation)
            loaded['reread']()
            counters['guarded_bytes_written']+=sum(map(len,before_guarded+after_guarded))
            counters['payload_bytes_written']+=sum(map(len,case['before']))+sum(map(len,after))
    assert len(records)==len(attempts)==len(rows)
    assert counters['observed_c_import_calls']==32 and counters['observer_configuration_calls']==46
    return dict(files={name:identity(path) for name,path in paths.items()},counters=counters,
        reference_observations=reference_observations,complete_returned_records=len(records))

def replay(rows,execution,production,controls,controlled):
    paths={name:Path(row['path']) for name,row in execution['files'].items()}
    before_files={name:identity(path) for name,path in paths.items()}
    assert before_files==execution['files']
    previous={};reuses=0;controls_seen=[];reference_count=0
    c_imports=0;records=0;guarded_bytes=0;payload_bytes=0
    with gzip.open(paths['roots.bin.gz'],'rb') as raw_log,gzip.open(paths['trace.jsonl.gz'],'rt') as trace_log,gzip.open(paths['attempts.jsonl.gz'],'rt') as attempt_log:
        for index,case in enumerate(rows):
            attempt=json.loads(attempt_log.readline());record=json.loads(trace_log.readline())
            assert attempt['index']==record['index']==record['attempt_index']==index
            assert attempt['case']==json.loads(json.dumps(case_identity(case),sort_keys=True))
            assert record['name']==case['name']
            assert attempt['raw_offset']==record['raw_offset']==raw_log.tell()
            expected_status,expected_after,info=prediction(case['entry'],case['before'],case['lengths'],
                controlled_status=case['controlled_status'])
            assert record['oracle_status']==expected_status and record['provider_attribution']==info
            loaded=controlled if case['kind']=='controlled-import' else (
                controls[case['control']] if case['kind']=='compiled-control' else production)
            assert attempt['library']==loaded['identity']
            expected_sizes=[len(raw)+2*GUARD for raw in case['before']]
            assert attempt['guarded_bytes']==record['guarded_bytes']==expected_sizes
            before_guarded=[raw_log.read(size) for size in expected_sizes]
            after_guarded=[raw_log.read(size) for size in expected_sizes]
            assert before_guarded==[original.Root.guarded(raw) for raw in case['before']]
            after=[]
            for index2,(raw,size,extent) in enumerate(zip(after_guarded,expected_sizes,EXTENTS[case['entry']],strict=True)):
                assert len(raw)==size and raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
                payload=raw[GUARD:-GUARD];after.append(payload)
                assert payload[extent:]==case['before'][index2][extent:]
            after=tuple(after);assert after[0]==case['before'][0]
            if case['entry']=='wrapper':assert after[1]==case['before'][1]
            addresses=attempt['payload_addresses'];assert len(addresses)==3
            arguments=[value for p,length,offset in zip(addresses,case['lengths'],case['offsets'],strict=True)
                for value in (p+offset,length)]
            assert attempt['subject_arguments']==arguments
            ranges=sorted((p-GUARD,p+len(raw)+GUARD) for p,raw in zip(addresses,case['before'],strict=True))
            assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
            for key,address,before,payload in zip(case['root_ids'],addresses,case['before'],after,strict=True):
                if key in previous:
                    old_address,old_payload=previous[key]
                    assert address==old_address and before==old_payload
                    reuses+=1
                previous[key]=(address,payload)
            if case['expected_difference']:
                assert record['returned']!=expected_status or after!=expected_after
                controls_seen.append(case['control'])
            else:
                assert record['returned']==expected_status and after==expected_after
            if case['kind']=='controlled-import':
                assert attempt['observer_before']==dict(trace=[0]*16,canonical=bytes(64).hex(),
                    ledger=bytes(128).hex(),plan_before=bytes(288).hex())
                expected=expected_probe(case,info,addresses)
                assert record['observer_after']==expected;c_imports+=expected['trace'][0]
            observation=check_reference(case,after)
            if observation:
                assert observation==execution['reference_observations'][reference_count]
                reference_count+=1
            records+=1;guarded_bytes+=sum(expected_sizes)*2
            payload_bytes+=sum(len(x)-2*GUARD for x in before_guarded+after_guarded)
        assert raw_log.read(1)==b'' and trace_log.readline()=='' and attempt_log.readline()==''
    assert records==2097 and len(controls_seen)==32 and len(set(controls_seen))==32
    assert reference_count==384 and c_imports==32
    assert reuses==execution['counters']['actual_root_reuses']==1952
    assert guarded_bytes==execution['counters']['guarded_bytes_written']
    assert payload_bytes==execution['counters']['payload_bytes_written']
    assert {name:identity(path) for name,path in paths.items()}==before_files
    return dict(status='PASS',complete_records=records,complete_attempt_records=records,
        complete_payload_bytes_compared=payload_bytes,complete_guarded_bytes_compared=guarded_bytes,
        complete_guard_bytes_compared=guarded_bytes-payload_bytes,
        actual_allocation_reuses_replayed=reuses,compiled_controls_replayed=controls_seen,
        controlled_import_observations_replayed=46,observed_c_import_calls=c_imports,
        actual_native_plan_comparisons=reference_count,actual_replay_native_entries=0,
        complete_terminal_bytes_and_addresses_replayed=True,
        new_fault_probes=0,new_protected_memory_probes=0,modified_machine_code_executions=0)

def snapshot_inputs(output):
    rows={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
    for name,row in rows.items():
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
    return rows

def reread_inputs(output,rows):
    assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(rows)
    for name,row in rows.items():
        assert identity(ROOT/name)==row
        saved=(output/'inputs'/name).read_bytes()
        assert len(saved)==row['bytes'] and sha(saved)==row['sha256']

def inventory(output):
    return {str(path.relative_to(output)):identity(path)
        for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}

def reread_inventory(output,rows):
    assert inventory(output)==rows

def write_json(path,value):
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')

def verify_saved(directory):
    output=Path(directory).resolve();report=json.loads((output/'report.json').read_bytes())
    assert report['schema']==SCHEMA and report['status']=='PASS'
    reread_inputs(output,report['source_inputs'])
    reread_inventory(output,report['artifact_files'])
    built_path=Path(report['native_report']['path'])
    assert identity(built_path)==report['native_report']
    built=json.loads(built_path.read_bytes());native.verify(built)
    assert json.loads((output/'native-report.json').read_bytes())==built
    assert report['original_graph']==built['graph']
    assert report['original_complete_object_binding']==built['native_text_binding']
    assert report['original_stack']==built['stack']
    reference, members, decoded, reference_reread=fixed.reference_binding(
        Path(report['fixed_linux_reference']['inputs']['report.json']['path']).parent)
    assert reference==report['fixed_linux_reference']
    production=dict(identity=identity(built['shared_library']['path']))
    controls={}
    for name, row in report['control_builds'].items():
        assert name in {item[0] for item in CONTROL_ROWS}
        compiled=row['caller'];raw=Path(compiled['path']).read_bytes()
        native.inspect_caller(compiled)
        assert compiled['source_sha256']==sha(mutated_source(name))
        path=Path(compiled['path'])
        assert path.with_suffix('.hepta').read_bytes()==mutated_source(name)
        assert compiled['compiler_sha256']==built['compilers']['disjoint']['sha256']
        assert compiled['empty_PATH_identical_compiles']==2
        for generation in range(2):
            assert path.with_name(f'{path.stem}.compile-{generation}.stdout').read_bytes()==raw
            assert path.with_name(f'{path.stem}.compile-{generation}.stderr').read_bytes()==b''
        graph=row['graph'];gate=graph['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,6,1,24,0)
        assert gate['admitted_object_sha256']==[compiled['object_sha256'],built['provider']['object_sha256']]
        assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
        assert gate['linux_memfd_seals']==15
        assert graph['linked']['native_observations']==[]
        for filename,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
            assert sha((path.parent/'admission'/filename).read_bytes())==gate[field]
        library=graph['linked']['path']
        assert sha(Path(library).read_bytes())==graph['linked']['shared_sha256']
        assert native.text_bindings(compiled,built['provider'],library)==row['complete_text_binding']
        assert native.measure_stack(library)==row['stack']
        controls[name]=dict(identity=identity(library))
    assert len(controls)==32
    observer=report['controlled_import'];controlled=dict(identity=identity(observer['library']['path']))
    assert controlled['identity']==observer['library']
    assert controlled_binding(built['caller'],observer['library']['path'])==observer['binding']
    for row in observer['tools'].values():assert identity(row['path'])==row
    assert identity(observer['source']['path'])==observer['source']
    assert Path(observer['source']['path']).read_bytes()==FIXTURE.read_bytes()
    assert identity(observer['observer_object']['path'])==observer['observer_object']
    parent=Path(observer['observer_object']['path']).parent
    assert (parent/'observer-0.o').read_bytes()==(parent/'observer-1.o').read_bytes()
    rows=campaign(bytes.fromhex(report['seed']),members,decoded)
    assert report['designed_inventory']==summary_counts(rows)
    complete=replay(rows,report['execution'],production,controls,controlled)
    assert complete==report['complete_readback']
    assert report['actual_root_reuses']==1952
    assert report['actual_native_entry_calls']==2097
    assert report['actual_raw_wait4_entry_calls']==1585
    assert report['original_graph_entry_calls']==2019
    assert report['original_raw_wait4_entry_calls']==1507
    assert report['actual_original_auxiliary_owner_calls']==512
    assert report['actual_original_publish_calls']==128
    assert report['actual_original_consume_calls']==384
    assert report['actual_compiled_control_calls']==32
    assert report['compiled_control_witness_calls']==32
    assert report['actual_controlled_wrapper_calls']==46
    assert report['actual_controlled_c_import_calls']==32
    assert report['observed_no_import_refusals']==14
    admitted=sum(prediction(case['entry'],case['before'],case['lengths'])[2]['provider_admitted']
        for case in rows if case['kind'] in ('original','original-witness'))
    assert report['admitted_original_wait_plan_calls']==admitted
    assert report['execution']['counters']['admitted_original_provider_calls']==admitted
    assert report['fixed_linux_machine_counts']==dict(pc=64,q35=64)
    assert report['fixed_linux_case_comparisons']==128
    assert report['fixed_linux_native_plan_comparisons']==384
    assert report['fixed_linux_history_native_entries']==896
    assert report['native_raw_to_canonical_and_original_plan_qualified'] is True
    assert report['semantic_qualification'] is report['all_inputs_sources_objects_tools_and_returned_bytes_reread'] is True
    for key in ('actual_task_terminations','actual_wait_syscalls','new_linux_executions',
            'guest_executions','privileged_operations_executed','new_fault_probes',
            'new_invalid_pointer_probes','new_protected_memory_probes','modified_machine_code_executions',
            'actual_user_copyout_calls','python_subject_parameter_normalization_calls',
            'python_status_projection_calls','new_linux_reference_syscalls',
            'fixed_linux_host_618_cases_compared','actual_original_validate_calls'):
        assert report[key]==0,key
    for key in ('runtime_qualified','default_wait4_qualified','physical_task_termination_observed',
            'scheduler_or_block_wakeup_qualified','controlled_import_is_production_provider',
            'original_wait_plan_import_instrumentation'):
        assert report[key] is False,key
    assert report['full_linux_acceptance']=='HOLD'
    reference_reread();reread_inputs(output,report['source_inputs'])
    reread_inventory(output,report['artifact_files'])
    return complete

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--linux-evidence-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--seed')
    args=parser.parse_args()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=True)
    assert not any(output.iterdir()),'Use a fresh output directory'
    seed=bytes.fromhex(args.seed) if args.seed else secrets.token_bytes(32)
    assert len(seed)==32
    report=dict(schema=SCHEMA,status='STARTED',output=str(output),seed=seed.hex(),
        runtime_qualified=False,default_wait4_qualified=False,full_linux_acceptance='HOLD',
        actual_task_terminations=0,actual_wait_syscalls=0,new_linux_executions=0,
        guest_executions=0,privileged_operations_executed=0,
        new_fault_probes=0,new_invalid_pointer_probes=0,new_protected_memory_probes=0,
        modified_machine_code_executions=0,actual_user_copyout_calls=0,
        python_subject_parameter_normalization_calls=0,python_status_projection_calls=0,
        physical_task_termination_observed=False,scheduler_or_block_wakeup_qualified=False)
    try:
        inputs=snapshot_inputs(output)
        reference,members,decoded,reference_reread=fixed.reference_binding(args.linux_evidence_dir)
        rows=campaign(seed,members,decoded);counts=summary_counts(rows)
        assert counts['entries']==2097 and counts['by_entry']==dict(wrapper=1585,consume=384,publish=128)
        assert counts['by_kind']==dict(original=1987,**{'original-witness':32,'compiled-control':32,'controlled-import':46})
        for case in rows:
            status,after,info=prediction(case['entry'],case['before'],case['lengths'],
                controlled_status=case['controlled_status'])
            if case['reference']:check_reference(case,after)
        for row in CONTROL_ROWS:mutated_source(row[0])
        write_json(output/'prepared-cases.json',dict(seed=seed.hex(),inventory=counts,
            cases=[case_identity(case) for case in rows],actual_native_entries=0,
            reference_subject_raw_parameters_pre_normalized_by_python=False))
        report.update(source_inputs=inputs,fixed_linux_reference=reference,designed_inventory=counts)
        if args.prepare_only:
            report.update(schema='heptakernel.task-wait4-plan-prepared.v1',status='PREPARED',
                actual_native_entry_calls=0,actual_raw_wait4_entry_calls=0,
                actual_original_auxiliary_owner_calls=0,actual_compiled_control_calls=0,
                actual_controlled_c_import_calls=0,semantic_qualification=False)
            reference_reread();reread_inputs(output,inputs)
            report['artifact_files']=inventory(output);reread_inventory(output,report['artifact_files'])
            report['all_inputs_and_artifacts_reread']=True
            return
        assert args.native_report is not None,'--native-report is required for native qualification'
        native_report=args.native_report.resolve();built=json.loads(native_report.read_bytes())
        native.verify(built);native_report_id=identity(native_report)
        write_json(output/'native-report.json',built)
        production=load_library(built['shared_library']['path'])
        assert native.text_bindings(built['caller'],built['provider'],production['path'])==built['native_text_binding']
        controls=build_controls(output/'controls',built)
        controlled_receipt=build_controlled(output/'controlled-import',built)
        loaded_controls={name:load_library(row['graph']['linked']['path']) for name,row in controls.items()}
        controlled=load_library(controlled_receipt['library']['path'],controlled=True)
        execution=execute(rows,output,production,loaded_controls,controlled)
        write_json(output/'linux-native-plan-comparisons.json',execution['reference_observations'])
        write_json(output/'control-builds.json',controls)
        write_json(output/'controlled-import.json',controlled_receipt)
        complete=replay(campaign(seed,members,decoded),execution,production,loaded_controls,controlled)
        for loaded in (production,controlled,*loaded_controls.values()):loaded['reread']()
        assert identity(native_report)==native_report_id
        native.verify(built)
        assert native.text_bindings(built['caller'],built['provider'],production['path'])==built['native_text_binding']
        for row in controls.values():
            assert native.text_bindings(row['caller'],built['provider'],row['graph']['linked']['path'])==row['complete_text_binding']
            assert native.measure_stack(row['graph']['linked']['path'])==row['stack']
        assert controlled_binding(built['caller'],controlled['path'])==controlled_receipt['binding']
        reference_reread();reread_inputs(output,inputs)
        artifacts=inventory(output);reread_inventory(output,artifacts)
        report.update(status='PASS',semantic_qualification=True,native_report=native_report_id,
            original_graph=built['graph'],original_complete_object_binding=built['native_text_binding'],
            original_stack=built['stack'],control_builds=controls,controlled_import=controlled_receipt,
            actual_native_entry_calls=2097,actual_raw_wait4_entry_calls=1585,
            original_graph_entry_calls=2019,original_raw_wait4_entry_calls=1507,
            actual_original_auxiliary_owner_calls=512,actual_original_publish_calls=128,
            actual_original_consume_calls=384,actual_original_validate_calls=0,
            actual_compiled_control_calls=32,compiled_control_witness_calls=32,
            actual_controlled_wrapper_calls=46,actual_controlled_c_import_calls=32,
            observed_no_import_refusals=14,
            admitted_original_wait_plan_calls=execution['counters']['admitted_original_provider_calls'],
            original_wait_plan_entries_inferred_from_sealed_call_graph=True,
            original_wait_plan_import_instrumentation=False,
            controlled_import_is_production_provider=False,
            observer_configuration_calls=46,actual_root_reuses=execution['counters']['actual_root_reuses'],
            fixed_linux_case_comparisons=128,fixed_linux_native_plan_comparisons=384,
            fixed_linux_history_native_entries=896,fixed_linux_raw_high32_option_groups=4,
            fixed_linux_machine_counts=dict(pc=64,q35=64),
            native_raw_to_canonical_and_original_plan_qualified=True,
            fixed_linux_host_618_cases_compared=0,new_linux_reference_syscalls=0,
            execution=execution,complete_readback=complete,artifact_files=artifacts,
            all_inputs_sources_objects_tools_and_returned_bytes_reread=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',report)
        print(json.dumps({key:report[key] for key in (
            'schema','status','actual_native_entry_calls','actual_raw_wait4_entry_calls',
            'actual_original_auxiliary_owner_calls','actual_compiled_control_calls',
            'actual_controlled_c_import_calls','runtime_qualified','default_wait4_qualified')
            if key in report},sort_keys=True))

if __name__=='__main__':main()
