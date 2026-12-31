#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Version the retained privileged usercopy transport for committed current MM.

This generator emits HIA source, not machine code. It preserves every original
function through an exact inverse, and adds only an explicit current-schema
branch. The caller must already have admitted the same immutable owner and
complete plan with the ordinary versioned planner. No host execution of this
privileged entry, hardware observer, or copier is part of source authoring.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
from author_disk_init_usercopy_transfer import Text, functions

ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/'src/disk_init_usercopy_transfer.hepta'
ORIGINAL_ABI=ROOT/'compatibility/disk-init-usercopy-transfer-abi.json'
ORIGINAL_SHA='b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff'
SOURCE=ROOT/'src/disk_init_current_mm_usercopy_transfer_v1.hepta'
ABI=ROOT/'compatibility/disk-init-current-mm-usercopy-transfer-v1-abi.json'
EXPORT='native_disk_init_current_mm_usercopy_transfer_v1'
PLAN=ROOT/'src/disk_init_current_mm_usercopy_plan_v1.hepta'
PLAN_SHA='0ed26c28498b989303d5933f4056fdcdfa76be42e33e4e4e1b3a63110f2cd473'
OWNER=ROOT/'src/disk_init_current_mm_ownership_v1.hepta'
OWNER_SHA='04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb'
PROFILE='hepta.hia.program.kernel-tlb.v1'
ARGUMENTS='plan:u64,plan_bytes:u64,owners:u64,owners_bytes:u64,stage:u64,stage_bytes:u64'
MASK=(1<<64)-1
PLAN_MAGIC=int.from_bytes(b'HKUCP002','little')
CONFIG_MAGIC=int.from_bytes(b'HKXMC001','little')
PUBLICATION_MAGIC=int.from_bytes(b'HKXMR001','little')
RECORD_MAGIC=int.from_bytes(b'HKXMM001','little')
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def replace(raw,before,after,count=1):
    before=before.encode() if isinstance(before,str) else before
    after=after.encode() if isinstance(after,str) else after
    assert raw.count(before)==count,(before,raw.count(before),count)
    return raw.replace(before,after)


def renamed(raw,name,new):
    return replace(raw,'fn '+name+'(','fn '+new+'(')


class Writer(Text):
    def value(self,kind,expression):
        self.serial+=1
        name='mt_v'+str(self.serial)
        self.line('  '+name+':'+kind+' = '+expression)
        return name

    def mul(self,a,b):
        return self.op('u64','int.mul.wrap',a,self.c(b) if isinstance(b,int) else b)

    def false_end(self):
        self.line('block no()');self.ret(self.c(False,'bool'));self.line('end')


def unique_block_parameters(raw):
    output=[]
    for name,body in functions(raw).items():
        text=body.decode().splitlines();header=text[0]
        label=re.search(r'entry\((\w+)\)',header)[1]
        entry=re.search(r'^block '+label+r'\(([^)]*)\)$',body.decode(),re.M)[1]
        def declaration(params,label):
            rows=[p.split(':') for p in params.split(',') if p]
            return ','.join('bp_'+label+'_'+n+':'+typ for n,typ in rows),{n:'bp_'+label+'_'+n for n,_ in rows}
        args,_=declaration(entry,label)
        header=re.sub(r'^(fn \w+\()[^)]*(\))',lambda m:m[1]+args+m[2],header)
        lines=[header];mapping={}
        for line in text[1:]:
            match=re.fullmatch(r'block (\w+)\(([^)]*)\)',line)
            if match:
                params,mapping=declaration(match[2],match[1]);lines.append('block '+match[1]+'('+params+')')
            elif line=='end':lines.append(line)
            else:
                line=re.sub(r'\(([^()]*)\)',lambda m:'('+','.join(mapping.get(x,x) for x in m[1].split(','))+')',line)
                line=re.sub(r'^(  branch )(\w+)',lambda m:m[1]+mapping.get(m[2],m[2]),line)
                lines.append(line)
        output.append(('\n'.join(lines)+'\n').encode())
    assert len(output)==len(functions(raw))
    return b''.join(output)

def record_validation(t):
    t.line('fn mt_record(owners:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(owners:u64)')
    generation=t.read('owners',10304)
    root=t.read('owners',32)
    frames=[t.read('owners',10368+8*i) for i in range(8)]
    arenas=[t.read('owners',10432+8*i) for i in range(8)]
    count=t.read('owners',41000)
    checks=[]
    for offset,value in [(10240,RECORD_MAGIC),(10248,1),(10256,2),(10264,4096),
                         (10272,8),(10280,6),(10288,2),(10296,4)]:
        checks.append(t.eq(t.read('owners',offset),value))
    checks += [t.op('bool','compare.ge',generation,t.c(2)),
               t.op('bool','compare.lt',generation,t.c(MASK)),
               t.op('bool','compare.ge',t.read('owners',272),generation),
               t.eq(t.read('owners',272),t.read('owners',8208)),
               t.eq(t.read('owners',10312),root),
               t.eq(t.read('owners',10320),t.add(root,4096)),
               t.eq(t.read('owners',10328),t.add(root,8192)),
               t.eq(t.read('owners',10320),t.read('owners',40)),
               t.eq(t.read('owners',10328),t.read('owners',48)),
               t.eq(t.read('owners',10336),frames[6]),
               t.eq(t.read('owners',10344),frames[7]),
               t.eq(t.read('owners',56),frames[6])]
    for frame,arena in zip(frames,arenas,strict=True):
        checks += [t.eq(t.op('u64','bit.and',frame,t.c(4095)),0),
                   t.between(frame,0xc01000,0x4000000),
                   t.op('bool','compare.lt',arena,count)]
    for i in range(8):
        for j in range(i):
            checks.append(t.op('bool','compare.ne',frames[i],frames[j]))
    checks += [t.call('bool','mt_zero','owners',t.c(10352),t.c(10368)),
               t.call('bool','mt_zero','owners',t.c(10496),t.c(10752))]
    t.ret(t.all(checks));t.line('end')
    t.line('fn mt_zero(owners:u64,begin:u64,end:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(owners:u64,begin:u64,end:u64)')
    t.line('  jump loop(owners,begin,end)')
    t.line('block loop(o:u64,i:u64,e:u64)')
    t.line('  branch '+t.op('bool','compare.lt','i','e')+' word(o,i,e) yes()')
    t.line('block word(o:u64,i:u64,e:u64)')
    t.line('  branch '+t.eq(t.read('o','i'),0)+' loop(o,'+t.add('i',8)+',e) no()')
    t.boolean_returns()


def context_validation(t):
    t.line('fn mt_context(plan:u64,owners:u64,stage:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,owners:u64,stage:u64)')
    valid=t.call('bool','mt_header','plan','owners','stage')
    t.line('  branch '+valid+' roots(plan,owners,stage) no()')
    t.line('block roots(p:u64,o:u64,s:u64)')
    root=t.read('o',32);actual=t.op('u64','x86.cr3.read')
    t.line('  branch '+t.eq(actual,root)+' parents(p,o,s,'+root+','+t.read('o',280)+') no()')
    t.line('block parents(p:u64,o:u64,s:u64,r:u64,a:u64)')
    t.ret(t.call('bool','mt_parents','p','o','s','r','a'));t.false_end()


def parent_validation(t):
    t.line('fn mt_parents(plan:u64,owners:u64,stage:u64,root:u64,active:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,owners:u64,stage:u64,root:u64,active:u64)')
    pd=t.read('owners',10416);pt=t.read('owners',10424)
    checks=[]
    for base,size in [('plan',192),('owners',65600),('stage',4096),('root',24576),(pd,4096),(pt,4096)]:
        checks += [t.call('bool','ut_identity','root',base),
                   t.call('bool','ut_identity','root',t.add(base,size-1))]
    # Never dereference either pool-backed table before its identity leaf passes.
    t.line('  branch '+t.all(checks)+' actual(plan,owners,stage,root,active,'+pd+','+pt+') no()')
    t.line('block actual(p:u64,o:u64,s:u64,r:u64,a:u64,pd:u64,pt:u64)')
    pdpt=t.add('r',4096);kpd=t.add('r',8192)
    table=t.add('o',t.op('u64','select',t.eq('a',0),t.c(32768),t.c(36864)))
    checks=[]
    for base,offset,target,flags in [('r',0,pdpt,7),('r',2048,pdpt,3),
        (pdpt,0,kpd,7),(pdpt,8,'pd',7),('pd',0,'pt',7),('pd',8,table,7)]:
        checks.append(t.call('bool','av_parent',base,t.c(offset),t.op('u64','bit.or',target,t.c(flags))))
    t.ret(t.all(checks));t.false_end()


def compose():
    original=ORIGINAL.read_bytes()
    assert len(original)==38195 and sha(original)==ORIGINAL_SHA
    assert sha(PLAN.read_bytes())==PLAN_SHA and sha(OWNER.read_bytes())==OWNER_SHA
    old_contract=json.loads(ORIGINAL_ABI.read_bytes())
    assert old_contract['source_sha256']==ORIGINAL_SHA
    fns=functions(original);assert len(fns)==16
    header=original[:original.index(b'fn ')]
    legacy=replace(original[len(header):],'fn f0(','fn mt_legacy_transfer(')
    new=[];changes=[]

    def clone(name,target,edits=()):
        raw=renamed(fns[name],name,target);evidence=[]
        for before,after,count,why in edits:
            raw=replace(raw,before,after,count)
            evidence.append(dict(before=before,after=after,count=count,reason=why))
        new.append(raw)
        changes.append(dict(original_function=name,new_function=target,
          original_sha256=sha(fns[name]),derived_sha256=sha(raw),edits=evidence))
        return raw

    dispatch_block=('block plan(pp:u64,po:u64,ps:u64)\n'
      '  mt_dispatch_zero:u64 = const() {"value":0}\n'
      '  mt_dispatch_magic:u64 = call(pp,mt_dispatch_zero) {"function":"av_load64"}\n'
      '  mt_dispatch_expected:u64 = const() {"value":'+str(PLAN_MAGIC)+'}\n'
      '  mt_dispatch_current:bool = compare.eq(mt_dispatch_magic,mt_dispatch_expected)\n'
      '  branch mt_dispatch_current current_plan(pp,po,ps) legacy(pp,po,ps)\n'
      'block legacy(lp:u64,lo:u64,ls:u64)\n'
      '  mt_legacy_pn:u64 = const() {"value":192}\n'
      '  mt_legacy_on:u64 = const() {"value":65600}\n'
      '  mt_legacy_sn:u64 = const() {"value":4096}\n'
      '  mt_legacy_result:u64 = call(lp,mt_legacy_pn,lo,mt_legacy_on,ls,mt_legacy_sn) {"function":"mt_legacy_transfer"}\n'
      '  ret(mt_legacy_result)\n'
      'block current_plan(pp:u64,po:u64,ps:u64)\n')
    clone('f0','f0',[
      ('block plan(pp:u64,po:u64,ps:u64)\n',dispatch_block,1,'Explicit HKUCP002 dispatch after unchanged flags/mode/root geometry.'),
      ('{"function":"ut_plan"}','{"function":"mt_plan"}',1,'Complete current plan structure.'),
      ('{"function":"ut_context"}','{"function":"mt_context"}',1,'Committed current record and actual roots.'),
      ('{"function":"ut_segment"}','{"function":"mt_segment"}',1,'Current six frames; exclude both table frames.'),
      ('  branch ut_v58 transfer(tp,ts) stale()\n',
       '  mt_stable_header:bool = call(tp,to,ts) {"function":"mt_header"}\n'
       '  mt_stable_all:bool = bool.and(ut_v58,mt_stable_header)\n'
       '  branch mt_stable_all transfer(tp,ts) stale()\n',1,
       'Recheck current phase, generation and root metadata before the retained copier.')])

    clone('ut_plan','mt_plan',[
      ('ut_v71:u64 = const() {"value":3544386028025760584}',
       'ut_v71:u64 = const() {"value":'+str(PLAN_MAGIC)+'}',1,'Explicit HKUCP002.'),
      ('ut_v75:u64 = const() {"value":1}','ut_v75:u64 = const() {"value":2}',1,'Plan version two.')])

    context=fns['ut_context']
    cut=context.index(b'  branch ut_v363 roots(')
    header_raw=renamed(context[:cut],'ut_context','mt_header')
    header_edits=[
      ('ut_v198:u64 = const() {"value":3544385972359023432}',
       'ut_v198:u64 = const() {"value":'+str(CONFIG_MAGIC)+'}'),
      ('ut_v284:u64 = const() {"value":3544386036783532872}',
       'ut_v284:u64 = const() {"value":'+str(PUBLICATION_MAGIC)+'}'),
      ('ut_v235:u64 = const() {"value":16384}','ut_v235:u64 = const() {"value":10416}'),
      ('ut_v236:u64 = int.add.wrap(ut_v189,ut_v235)',
       'ut_v236:u64 = call(owners,ut_v235) {"function":"av_load64"}'),
      ('ut_v290:u64 = const() {"value":1}','ut_v290:u64 = const() {"value":2}')]
    for before,after in header_edits:header_raw=replace(header_raw,before,after)
    header_raw+=(b'  mt_header_record:bool = call(owners) {"function":"mt_record"}\n'
      b'  mt_header_all:bool = bool.and(ut_v363,mt_header_record)\n'
      b'  ret(mt_header_all)\nend\n')
    new.append(header_raw)
    changes.append(dict(original_function='ut_context',new_function='mt_header',
      original_sha256=sha(context),derived_sha256=sha(header_raw),
      retained_prefix_bytes=cut,edits=[dict(before=a,after=b) for a,b in header_edits],
      extra_check='Full committed record shape/roles, generation and root metadata.'))

    segment_guard=('  mt_segment_pd_at:u64 = const() {"value":10416}\n'
      '  mt_segment_pd:u64 = call(owners,mt_segment_pd_at) {"function":"av_load64"}\n'
      '  mt_segment_pt_at:u64 = const() {"value":10424}\n'
      '  mt_segment_pt:u64 = call(owners,mt_segment_pt_at) {"function":"av_load64"}\n'
      '  mt_segment_not_pd:bool = compare.ne(ut_v456,mt_segment_pd)\n'
      '  mt_segment_not_pt:bool = compare.ne(ut_v456,mt_segment_pt)\n'
      '  mt_segment_data:bool = bool.and(mt_segment_not_pd,mt_segment_not_pt)\n'
      '  mt_segment_all:bool = bool.and(ut_v492,mt_segment_data)\n'
      '  branch mt_segment_all region(owners,ut_v452,ut_v454,ut_v456,ut_v458) no()\n')
    clone('ut_segment','mt_segment',[
      ('  branch ut_v492 region(owners,ut_v452,ut_v454,ut_v456,ut_v458) no()\n',
       segment_guard,1,'Table frames are never user or anonymous copy candidates.'),
      ('ut_v503:u64 = const() {"value":53440}','ut_v503:u64 = const() {"value":10368}',1,
       'Use committed current frames, not the historical bootstrap claim.'),
      ('ut_v519:u64 = const() {"value":20480}','ut_v519:u64 = const() {"value":10424}',1,
       'Current PT is recorded frame seven.'),
      ('ut_v520:u64 = int.add.wrap(ut_v512,ut_v519)',
       'ut_v520:u64 = call(co,ut_v519) {"function":"av_load64"}',1,'Read the actual new PT.'),
      ('ut_v524:u64 = const() {"value":0}','ut_v524:u64 = const() {"value":2}',1,
       'Current user owner-kind two; indices remain strictly zero through five.')])

    t=Writer();record_validation(t);context_validation(t);parent_validation(t)
    authored=b''.join(new)+t.text()
    unique=unique_block_parameters(authored)
    # Only authored helpers are alpha-renamed; every retained original body stays exact.
    source=header+unique+legacy
    actual=functions(source)
    restored=header+b''.join(renamed(actual['mt_legacy_transfer'],'mt_legacy_transfer','f0')
                             if name=='f0' else actual[name] for name in fns)
    assert restored==original
    assert source.count(b'x86.mmio.write32(')==original.count(b'x86.mmio.write32(')==1
    for name in fns:
        if name!='f0':assert actual[name]==fns[name]
    assert set(actual)==set(fns)-{'f0'}|{'mt_legacy_transfer'}|set(functions(unique))
    assert not re.findall(rb'^imports\(',source,re.M)
    contract=copy.deepcopy(old_contract)
    contract.update(schema='heptakernel.disk-init-current-mm-usercopy-transfer.v1',
      source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),linked_export=EXPORT,
      plan_magic=PLAN_MAGIC,plan_version=2,
      plan_source=dict(path=str(PLAN.relative_to(ROOT)),sha256=PLAN_SHA),
      owner_source=dict(path=str(OWNER.relative_to(ROOT)),sha256=OWNER_SHA),
      original=dict(path=str(ORIGINAL.relative_to(ROOT)),bytes=len(original),sha256=ORIGINAL_SHA,
                    private_entry='mt_legacy_transfer',full_inverse_equal=True,
                    retained_other_functions_exact=True),
      authoring=dict(machine_code_emitted_by_python=False,
        original_author=str((ROOT/'tools/author_disk_init_usercopy_transfer.py').relative_to(ROOT)),
        original_author_sha256=sha((ROOT/'tools/author_disk_init_usercopy_transfer.py').read_bytes()),
        authored_before_ssa_sha256=sha(authored),authored_body_sha256=sha(unique),
        unique_block_parameters_only=True,derived_functions=changes),
      source_functions=len(actual),source_imports=0,
      schema_dispatch=dict(plan=b'HKUCP002'.decode(),configuration=b'HKXMC001'.decode(),
          publication=b'HKXMR001'.decode(),record=b'HKXMM001'.decode(),record_version=1,
          required_phase=2,total_frames=8,user_frames=6,page_table_frames=2),
      owner_offsets=dict(current_record=10240,current_frames=10368,frame_arenas=10432,
          anonymous_frames=8224,new_pd=10416,new_pt=10424,table_a=32768,table_b=36864),
      non_user_frame_indices=[6,7],
      new_page_table_identity_checked_before_dereference=True,
      mandatory_anonymous_parent_even_when_book_empty=True,
      original_files_modified=False,default_integration_changed=False,
      existing_build_pins_changed=False,privileged_allowlist_changed=False)
    contract['caller_preconditions'][0]=(
      'Complete unchanged versioned planner admission of the same owner snapshot and full plan; '
      'legacy dispatch retains the original planner precondition.')
    contract['selected_checks']=[
      'Complete 192-byte plan structure, all segment fields and unused records.',
      'Exact phase-two current record, eight distinct frame roles, generation and root metadata.',
      'Both PD/PT frames excluded from every selected initial or anonymous copy candidate.',
      'Actual CR3, shared low/high parent topology, new PD/PT identity leaves before dereference.',
      'Selected new PT or anonymous PTE, physical frame, requested direction and exact permissions.',
      'Mandatory selected anonymous parent, including an empty anonymous book.',
      'Both segments checked completely; current metadata rechecked before the retained copier.']
    contract['execution_boundary']={
      'privileged_entry_executed':False,'generated_subject_executed':False,'guest_executed':False,
      'actual_physical_memory_accessed':False,'hardware_mode_simulated_as_pass':False,
      'host_metadata_validation_only_is_runtime_qualification':False}
    return source,contract


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true');a=p.parse_args()
    source,contract=compose();abi=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    if a.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status='PASS',scope='source-authorship-and-inverse-only',
      source_bytes=len(source),source_sha256=sha(source),abi_sha256=sha(abi),
      subject_executions=0,guest_executions=0)))


if __name__=='__main__':main()
