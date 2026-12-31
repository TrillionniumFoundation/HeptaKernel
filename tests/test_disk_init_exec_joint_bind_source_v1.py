#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret actual joint owner, original PMM, binder and shadow HIA.

Packets are synthetic ready fixtures, not composed privileged prepare results.
Explicit faults and source weakenings are negative controls. No subject ELF,
physical frame, guest or foreign transport is executed.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import traceback

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value
    spec.loader.exec_module(value);return value
model=module('joint_frames_source_model',ROOT/'tests/test_disk_init_exec_joint_frames_source_v1.py')
old=module('frozen_frame_bind_fixtures',ROOT/'tests/test_disk_init_exec_frame_bind_source_v1.py')
author=module('joint_bind_author',ROOT/'tools/author_disk_init_exec_joint_bind_v1.py')
lease_author=model.author
put,word,words=model.put,model.word,model.words
sha=lambda raw:hashlib.sha256(raw).hexdigest()
U64=(1<<64)-1
TRACE=[]

def guard(event,args):
    if event.startswith('ctypes.') or event.startswith('mmap.') or event=='subprocess.Popen' or event in (
        'os.system','os.exec','os.posix_spawn','os.posix_spawnp','socket.connect','socket.bind'):
        raise AssertionError('pure source campaign forbids '+event)

def packet_fixture(before):
    assert len(before)==4096
    packet=bytearray(old.packet_fixture())
    packet[148416:152512]=before
    packet[271296:275392]=before
    return bytes(packet)

def table_oracle(lease):
    pages=[word(lease,128+8*i) for i in range(8)]
    pd=bytearray(4096);pt=bytearray(4096)
    put(pd,0,pages[7]|7)
    put(pt,0,pages[1]|5)
    put(pt,16,pages[0]|0x8000000000000007)
    for index in range(4):put(pt,32+8*index,pages[2+index]|0x8000000000000007)
    return bytes(pd+pt)

def plan_oracle(packet,lease):
    output=bytearray(65536-20480)
    def write(at,value):put(output,at-20480,value)
    fixed={8:1,16:65536,24:390704,32:20480,40:45056,48:8,56:4096,
           64:1,72:0,80:0,168:20736,176:24576,184:57344,192:61440,
           200:12288,208:16384,216:0,224:1,232:6,240:2,248:0}
    for at,value in fixed.items():write(20480+at,value)
    for at,source in [(88,32),(96,40),(104,48),(112,56)]:
        write(20480+at,word(lease,source))
    for at,source in [(120,48),(128,56),(136,64),(144,72),(152,80),(160,88)]:
        write(20480+at,word(packet,source))
    sources=(74784,49536,53632,57728,61824,65920,U64,U64-1)
    for i,source in enumerate(sources):
        at=20736-20480+32*i
        output[at:at+32]=words(i,word(lease,128+8*i),source,24576+4096*i)
        if i<6:
            start=24576-20480+4096*i
            output[start:start+4096]=packet[source:source+4096]
    output[49152-20480:57344-20480]=table_oracle(lease)
    output[57344-20480:61440-20480]=lease[12288:16384]
    output[61440-20480:65536-20480]=lease[16384:20480]
    write(20480,int.from_bytes(b'HKXJB001','little'))
    return bytes(output)

class JointVM(model.SourceInterpreter):
    def __init__(self,binder_source=None,shadow_fault=None):
        self.binder_source=author.SOURCE.read_bytes() if binder_source is None else binder_source
        self.shadow_source=author.SHADOW.read_bytes()
        assert sha(self.shadow_source)==author.SHADOW_SHA
        own=self.binder_source+self.shadow_source+lease_author.SOURCE.read_bytes()
        super().__init__(source=own)
        self.shadow_calls=[];self.shadow_fault=shadow_fault
    def run(self,name,args):
        if name!=author.SHADOW_EXPORT:return super().run(name,args)
        status,lease,tables=args
        before_lease=bytes(lease.storage.data[lease.start:lease.start+lease.size])
        before_tables=bytes(tables.storage.data[tables.start:tables.start+tables.size])
        actual=super().run(name,args);returned=actual;fault=self.shadow_fault
        if fault:
            kind,value=fault
            if kind=='status':returned=value
            elif kind=='xor':tables.write(value,bytes([tables.read(value,1)[0]^1]))
            elif kind=='zero':tables.write(0,bytes(tables.size))
            else:raise AssertionError('unknown test boundary fault')
        self.shadow_calls.append(dict(
            current_status=status,lease_extent=lease.size,table_extent=tables.size,
            lease_storage=lease.storage.name,lease_start=lease.start,
            table_storage=tables.storage.name,table_start=tables.start,
            source_sha256=sha(self.shadow_source),original_shadow_interpreted=True,
            actual_status=actual,returned_status=returned,injected_boundary_fault=fault,
            lease_before=before_lease.hex(),
            lease_after=bytes(lease.storage.data[lease.start:lease.start+lease.size]).hex(),
            tables_before=before_tables.hex(),
            tables_after=bytes(tables.storage.data[tables.start:tables.start+tables.size]).hex()))
        return returned

def reserve_in_place(size,rows=None,occupied=None):
    if rows is None:occupied=[range(6)] if occupied is None else occupied
    pool,meta,expected,choices=model.fixture(rows=rows,occupied=occupied,tail=0x5a)
    p=model.root(pool,'pool',False);m=model.root(meta,'official',True)
    b=model.root(bytes(size),'bundle',True)
    b.storage.data[20480:]=bytes([0x9d])*(size-20480)
    put(b.storage.data,20480,author.MAGIC)
    bundle_before=bytes(b.storage.data)
    child=b.borrow(0,20480,True);vm=model.SourceInterpreter()
    status=vm.run(lease_author.EXPORTS[0],[p,m,child]);child.end()
    assert status==0 and bytes(m.storage.data)==expected
    assert bytes(b.storage.data[20480:])==bundle_before[20480:]
    assert [word(b.storage.data,128+8*i) for i in range(8)]==[x[2] for x in choices]
    return p,m,b,dict(status=status,pool=pool,official_before=meta,
        bundle_before=bundle_before,choices=choices,provider_calls=vm.provider_calls)

def original_owner(export,p,m,b):
    child=b.borrow(0,20480,True)
    actual=m.borrow(0,4096,False) if export==lease_author.EXPORTS[2] else m
    vm=model.SourceInterpreter();status=vm.run(export,[p,actual,child])
    if actual is not m:actual.end()
    child.end()
    assert not p.storage.loans and not m.storage.loans and not b.storage.loans
    return status,vm.provider_calls

def dump(path,value):
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')

def run_case(directory,label,expected=0,ps=0,rs=None,packet_delta=0,bundle_delta=0,
             packet_mutation=None,lease_mutation=None,terminal_owned=False,
             follow_abort=False,follow_handoff=False,source=None,control=None,
             shadow_fault=None,rows=None,occupied=None,expected_shadow_calls=None):
    dest=directory/label;dest.mkdir()
    p,m,b,origin=reserve_in_place(author.WORK_BYTES+bundle_delta,rows,occupied)
    extra_calls=[]
    if terminal_owned:
        result,calls=original_owner(lease_author.EXPORTS[2],p,m,b)
        assert result==0;extra_calls.extend(calls)
    if lease_mutation:lease_mutation(b.storage.data)
    packet=bytearray(packet_fixture(origin['official_before']))
    if packet_mutation:packet_mutation(packet)
    packet=packet[:len(packet)+packet_delta] if packet_delta<0 else packet+bytes(packet_delta)
    q=model.root(packet,'packet',False)
    selected_rs=origin['status'] if rs is None else rs
    before_q,before_b,before_m=bytes(q.storage.data),bytes(b.storage.data),bytes(m.storage.data)
    for root in (p,m,b,q):root.storage.reads=0;root.storage.writes.clear()
    model.WRITE_CLOCK=0
    vm=JointVM(binder_source=source,shadow_fault=shadow_fault)
    input_blobs={'packet.before':before_q,'bundle.before':before_b,
        'official.before-binding':before_m,'pool':origin['pool'],
        'official.before-reserve':origin['official_before'],'bundle.before-reserve':origin['bundle_before']}
    for name,raw in input_blobs.items():(dest/name).write_bytes(raw)
    if source is not None:(dest/'subject-control.hepta').write_bytes(source)
    status=None
    try:
        status=vm.run(author.EXPORT,[ps,selected_rs,q,b])
    finally:
        after_q,after_b,after_m=bytes(q.storage.data),bytes(b.storage.data),bytes(m.storage.data)
        for name,raw in [('packet.after',after_q),('bundle.after',after_b),('official.after-binding',after_m)]:
            (dest/name).write_bytes(raw)
        observed=dict(status=status,prepare_status=ps,reserve_status=selected_rs,
            binder_sha256=sha(vm.binder_source),shadow_sha256=sha(vm.shadow_source),
            original_reserve_calls=origin['provider_calls'],binding_pmm_calls=vm.provider_calls,
            shadow_calls=vm.shadow_calls,ordered_binding_writes=list(b.storage.writes),
            reads=[x.storage.reads for x in (q,b)],instructions=vm.instructions)
        dump(dest/'observed.json',observed)
    assert status==expected,(label,status,expected)
    assert not vm.provider_calls,'binder must not allocate or release'
    assert after_q==before_q and not q.storage.writes
    assert after_m==before_m and not m.storage.writes
    assert after_b[:20480]==before_b[:20480]
    assert all(row[0]>=20480 and row[0]+row[1]<=len(after_b) for row in b.storage.writes)
    assert not b.storage.loans and not q.storage.loans
    if expected_shadow_calls is not None:assert len(vm.shadow_calls)==expected_shadow_calls
    for call in vm.shadow_calls:
        assert call['current_status']==selected_rs
        assert call['lease_storage']==call['table_storage']=='bundle'
        assert call['lease_start']==0 and call['table_start']==49152
        assert call['lease_extent']==20480 and call['table_extent']==8192
        assert call['lease_before']==call['lease_after']==before_b[:20480].hex()
    exact=not packet_delta and not bundle_delta
    oracle_equal=None;before_bound=None;ready_last=None
    if not exact:
        assert after_b==before_b and not b.storage.writes
        assert b.storage.reads==q.storage.reads==0 and not vm.shadow_calls
        assert word(after_b,20480)==author.MAGIC
    elif status:
        assert after_b[20480:]==bytes(45056)
        assert word(after_b,20480)==0
        if ps or selected_rs:
            assert b.storage.reads==q.storage.reads==0 and not vm.shadow_calls
    else:
        assert len(vm.shadow_calls)==1
        expected_output=plan_oracle(before_q,before_b[:20480])
        (dest/'oracle.output').write_bytes(expected_output)
        oracle_equal=after_b[20480:]==expected_output
        if control in ('wrong-stack-page','unchecked-tables'):assert not oracle_equal
        else:assert oracle_equal
        before_bound=before_q[148416:152512]==before_b[12288:16384]
        if control=='unchecked-before':assert not before_bound
        else:assert before_bound
        ready=[x for x in b.storage.writes if 20480<=x[0]<20488 and x[1]==1]
        payload=[x for x in b.storage.writes if x[0]>=20736]
        assert ready and payload
        ready_last=ready[-1][3]>payload[-1][3]
        if control=='early-ready':assert not ready_last
        else:assert ready_last
        assert word(after_b,20480)==author.MAGIC
    post={}
    if follow_abort:
        result,calls=original_owner(lease_author.EXPORTS[1],p,m,b);extra_calls.extend(calls)
        assert result==0 and bytes(m.storage.data)==origin['official_before']
        assert bytes(b.storage.data[20480:])==after_b[20480:]
        post['abort_status']=result
    if follow_handoff:
        result,calls=original_owner(lease_author.EXPORTS[2],p,m,b);extra_calls.extend(calls)
        assert result==0 and word(b.storage.data,96)==2
        assert bytes(b.storage.data[20480:])==after_b[20480:]
        handed=bytes(b.storage.data)
        refused,calls=original_owner(lease_author.EXPORTS[1],p,m,b);extra_calls.extend(calls)
        assert refused==model.NEG(16) and bytes(b.storage.data)==handed
        post.update(handoff_status=result,post_handoff_abort_status=refused)
    (dest/'bundle.after-settlement').write_bytes(bytes(b.storage.data))
    (dest/'official.after-settlement').write_bytes(bytes(m.storage.data))
    record=dict(label=label,status=status,control=control,prepare_status=ps,reserve_status=selected_rs,
        reserve_status_override=rs is not None,packet_delta=packet_delta,bundle_delta=bundle_delta,
        shadow_fault=shadow_fault,binder_sha256=sha(vm.binder_source),shadow_sha256=sha(vm.shadow_source),
        instructions=vm.instructions,packet_fixture='synthetic ready packet with original current PMM bytes; no prepare or ELF admission qualification',
        lease_origin='actual joint owner and original PMM interpreted in place through this same bundle[0:20480]',
        before_binding=before_bound,complete_output_oracle_equal=oracle_equal,ready_last=ready_last,
        original_reserve_calls=origin['provider_calls'],additional_owner_calls=extra_calls,
        shadow_calls=vm.shadow_calls,binding_pmm_calls=vm.provider_calls,
        binding_ordered_writes=observed['ordered_binding_writes'],post=post)
    dump(dest/'trace.json',record)
    row={k:record[k] for k in ('label','status','control','binder_sha256','instructions',
                              'before_binding','complete_output_oracle_equal','ready_last')}
    row.update(pmm_calls=len(origin['provider_calls'])+len(extra_calls),
        original_pmm_interpretations=sum(c['original_pmm_interpreted'] for c in origin['provider_calls']+extra_calls),
        shadow_calls=len(vm.shadow_calls),original_shadow_interpretations=sum(c['original_shadow_interpreted'] for c in vm.shadow_calls),
        shadow_fault_injected=shadow_fault is not None)
    TRACE.append(row);print(json.dumps(row,sort_keys=True),flush=True)

def always_true(raw,name):
    body=author.function(raw,name);header=body.splitlines(keepends=True)[:2]
    replacement=b''.join(header)+b'  test_true:bool = const() {"value":true}\n  ret(test_true)\nend\n'
    return raw.replace(body,replacement,1)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',required=True,type=Path)
    p.add_argument('--smoke',action='store_true');a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    sys.addaudithook(guard)
    raw,inverse=author.generate()
    assert raw==author.SOURCE.read_bytes()
    assert json.loads(author.ABI.read_bytes())==author.contract(raw,inverse) and len(inverse)==13
    assert len(model.reachable_blocks(raw))==17
    assert lease_author.generate()[0]==lease_author.SOURCE.read_bytes()
    shadow_author=module('actual_shadow_author',ROOT/'tools/author_disk_init_exec_shadow_tables_v1.py')
    shadow,shadow_abi=shadow_author.compose()
    assert shadow==author.SHADOW.read_bytes()
    assert shadow_abi==(ROOT/'compatibility/disk-init-exec-shadow-tables-v1-abi.json').read_bytes()
    inputs={'binder':raw,'joint-owner':lease_author.SOURCE.read_bytes(),'shadow':shadow,
            'original-pmm':(ROOT/'src/pmm_multi_arena.hepta').read_bytes(),
            'test-source':Path(__file__).read_bytes()}
    (out/'inputs').mkdir()
    for name,value in inputs.items():(out/'inputs'/name).write_bytes(value)
    failures=[]
    def case(label,**kwargs):
        try:run_case(out,label,**kwargs)
        except BaseException as error:
            record=dict(label=label,error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc())
            failures.append(record);dump(out/(label+'.failure.json'),record)
            print(json.dumps(dict(label=label,status='FAIL',error=str(error))),flush=True)
    case('positive-current-allocated-handoff',follow_handoff=True,expected_shadow_calls=1)
    if not a.smoke:
        case('positive-eight-arenas-abort',rows=[(0xc01000+0x2000*i,2) for i in range(8)],
             occupied=[[0] for _ in range(8)],follow_abort=True,expected_shadow_calls=1)
        case('positive-upper-physical-window',rows=[(0x4000000-8*4096,8)],occupied=[[]],
             follow_abort=True,expected_shadow_calls=1)
        for label,ps,rs in [('prepare-negative',model.NEG(5),None),('prepare-high32',1<<32,None),
            ('prepare-negative-high',0x8000000100000005,None),('reserve-negative',0,model.NEG(12)),
            ('reserve-high32',0,1<<32),('reserve-negative-high',0,0x800000010000000c),
            ('both-errors',0x100000005,0x20000000c)]:
            case(label,expected=ps if ps else rs,ps=ps,rs=rs,follow_abort=True,expected_shadow_calls=0)
        for delta in (-1,1):
            case('packet-extent-'+str(delta),packet_delta=delta,expected=model.NEG(22),expected_shadow_calls=0)
            case('bundle-extent-'+str(delta),bundle_delta=delta,expected=model.NEG(22),expected_shadow_calls=0)
        case('invalid-extent-before-error',packet_delta=-1,ps=model.NEG(5),expected=model.NEG(22),expected_shadow_calls=0)
        case('terminal-owned',terminal_owned=True,expected=model.NEG(16),expected_shadow_calls=0)
        for at in (0,8,16,24,64,72,80,88,104,112,120):
            case('lease-fixed-'+str(at),lease_mutation=lambda w,at=at:put(w,at,word(w,at)^1),
                 expected=model.NEG(22),expected_shadow_calls=0)
        for label,at,value in [('used-small',32,104),('used-large',32,4097),('arena-zero',40,0),
            ('arena-large',40,33),('free-small',48,7),('free-large',48,13312)]:
            case('lease-'+label,lease_mutation=lambda w,at=at,value=value:put(w,at,value),
                 expected=model.NEG(22),expected_shadow_calls=0)
        case('lease-free-transition',lease_mutation=lambda w:put(w,56,word(w,56)+1),
             expected=model.NEG(22),expected_shadow_calls=0)
        for i in range(8):
            case('lease-pa-unaligned-'+str(i),lease_mutation=lambda w,i=i:put(w,128+8*i,word(w,128+8*i)+1),
                 expected=model.NEG(22),expected_shadow_calls=0)
            case('lease-arena-index-'+str(i),lease_mutation=lambda w,i=i:put(w,192+8*i,word(w,40)),
                 expected=model.NEG(22),expected_shadow_calls=0)
        for i in (6,7):
            case('shadow-data-overlap-'+str(i),lease_mutation=lambda w,i=i:put(w,128+8*i,word(w,128)),
                 expected=model.NEG(22),expected_shadow_calls=0)
        case('shadow-shadow-overlap',lease_mutation=lambda w:put(w,184,word(w,176)),
             expected=model.NEG(22),expected_shadow_calls=0)
        case('shadow-outside-window',lease_mutation=lambda w:put(w,184,0x4000000),
             expected=model.NEG(22),expected_shadow_calls=0)
        for label,change in [('ready',lambda p:put(p,0,0)),('stage',lambda p:put(p,152,6)),
            ('high-provider-status',lambda p:put(p,104,1<<32)),
            ('plan-page-difference',lambda p:p.__setitem__(49536,p[49536]^1)),
            ('old-context-difference',lambda p:p.__setitem__(267200,p[267200]^1))]:
            case('packet-'+label,packet_mutation=change,expected=model.NEG(5),follow_abort=True,expected_shadow_calls=0)
        def mismatch(p,at):
            p[148416+at]^=1;p[271296+at]^=1
        for at in (0,4095):
            case('packet-pmm-before-'+str(at),packet_mutation=lambda p,at=at:mismatch(p,at),
                 expected=model.NEG(5),follow_abort=True,expected_shadow_calls=0)
        case('lease-before-tail',lease_mutation=lambda w:w.__setitem__(16383,w[16383]^1),
             expected=model.NEG(5),expected_shadow_calls=0)
        for at in (0,4096,4112,4128,4136,4144,4152,8,4095,4104,4111,4120,4127,4160,8191):
            case('shadow-byte-corruption-'+str(at),shadow_fault=('xor',at),expected=model.NEG(5),
                 follow_abort=True,expected_shadow_calls=1)
        case('shadow-noop-output',shadow_fault=('zero',None),expected=model.NEG(5),follow_abort=True,expected_shadow_calls=1)
        for code in (model.NEG(5),1<<32,0x8000000100000005):
            case('shadow-full-status-'+str(code),shadow_fault=('status',code),expected=code,
                 follow_abort=True,expected_shadow_calls=1)
        original=author.function(raw,'jb_publish')
        wrong=original.replace(b'{"value":74784}',b'{"value":49536}',1)
        assert wrong!=original
        case('control-wrong-stack-page',source=raw.replace(original,wrong,1),control='wrong-stack-page',
             follow_abort=True,expected_shadow_calls=1)
        lines=original.splitlines(keepends=True)
        index=next(i for i,line in enumerate(lines) if ('{"value":'+str(author.MAGIC)+'}').encode() in line)
        ready=lines[index:index+3];assert b'"function":"jk_write"' in ready[-1]
        del lines[index:index+3]
        materialize=next(i for i,line in enumerate(lines) if line.startswith(b'block materialize('))
        lines[materialize+1:materialize+1]=ready
        case('control-early-ready',source=raw.replace(original,b''.join(lines),1),control='early-ready',
             follow_abort=True,expected_shadow_calls=1)
        case('control-unchecked-before',source=always_true(raw,'jb_equal'),
             packet_mutation=lambda p:mismatch(p,4095),control='unchecked-before',
             follow_abort=True,expected_shadow_calls=1)
        case('control-unchecked-tables',source=always_true(raw,'jb_tables'),shadow_fault=('xor',8191),
             control='unchecked-tables',follow_abort=True,expected_shadow_calls=1)
    report=dict(schema='heptakernel.disk-init-exec-joint-bind-source.v1',
        status='FAIL' if failures else 'PASS',cases=len(TRACE),failed_cases=len(failures),tests=TRACE,
        failures=failures,binder_sha256=sha(raw),joint_owner_sha256=sha(lease_author.SOURCE.read_bytes()),
        shadow_sha256=sha(shadow),pmm_sha256=sha(inputs['original-pmm']),
        functions=17,retained_exact_helpers=13,
        original_pmm_interpretations=sum(x['original_pmm_interpretations'] for x in TRACE),
        original_shadow_interpretations=sum(x['original_shadow_interpretations'] for x in TRACE),
        negative_controls=sum(bool(x['control']) for x in TRACE),
        shadow_fault_injections=sum(x['shadow_fault_injected'] for x in TRACE),
        input_scope='synthetic current prepare packet; actual joint owner, original PMM, binder and shadow HIA interpreted as source over private bytes',
        native_subject_executions=0,guest_executions=0,hardware_publications=0,
        current_official_pmm_checked_by_binder=False,actual_composed_caller='UNQUALIFIED',
        runtime_qualified=False,default_runtime_adopted=False)
    dump(out/'report.json',report)
    print(json.dumps({k:v for k,v in report.items() if k not in ('tests','failures')},sort_keys=True))
    if failures:raise SystemExit(1)

if __name__=='__main__':main()
