#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an inactive shared-v2 owned-page transfer with existing HIA operations."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Shared transfer authoring requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_usercopy_transfer as predecessor
Text=predecessor.Text
SOURCE=ROOT/'src/disk_init_shared_usercopy_transfer.hepta'
ABI=ROOT/'compatibility/disk-init-shared-usercopy-transfer-abi.json'
LEGACY=ROOT/'src/disk_init_usercopy_transfer.hepta'
LEGACY_ABI=ROOT/'compatibility/disk-init-usercopy-transfer-abi.json'
PREDECESSOR_AUTHOR=Path(predecessor.__file__).resolve()
PLANNER=ROOT/'src/disk_init_shared_usercopy_plan.hepta'
PLANNER_ABI=ROOT/'compatibility/disk-init-shared-usercopy-plan-abi.json'
SHARED=ROOT/'compatibility/disk-init-shared-vm-v2.json'
EXPORT='native_disk_init_usercopy'
PROFILE='hepta.hia.program.kernel-tlb.v1'
HEADER=('hia-asm.v1 '+PROFILE+' selfhost_elf\nexports(f0)\n').encode()
ARGUMENTS='plan:u64,plan_bytes:u64,owners:u64,owners_bytes:u64,stage:u64,stage_bytes:u64'
MASK=(1<<64)-1;NX=1<<63;HEAP=0x40008000;HEAP_END=0x40048000
PLAN_MAGIC=int.from_bytes(b'HKUCP002','little')
CONFIG_MAGIC=int.from_bytes(b'HKVMC002','little')
STATE_MAGIC=int.from_bytes(b'HKVMR002','little')
BOOK_MAGIC=int.from_bytes(b'HKVM0001','little')
BRK_MAGIC=int.from_bytes(b'HIABRK01','little')
RETAINED=('ut_zero_records','ut_identity','ut_initial_index','ut_copy','ut_copy_bytes',
          'ut_byte','ut_store_byte','av_load64','av_numeric','av_disjoint','av_mode','av_parent')
sha=lambda raw:hashlib.sha256(raw).hexdigest()
functions=predecessor.functions

def entry(t):
    t.line('fn f0(' + ARGUMENTS + ') -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(' + ARGUMENTS + ')')
    flags = t.op('u64', 'x86.rflags.read')
    quiet = t.eq(t.op('u64', 'bit.and', flags, t.c(0x600)), 0)
    t.line('  branch ' + quiet + ' mode(plan,plan_bytes,owners,owners_bytes,stage,stage_bytes) busy()')
    t.line('block mode(mp:u64,mpn:u64,mo:u64,mon:u64,ms:u64,msn:u64)')
    mode = t.call('bool', 'av_mode')
    t.line('  branch ' + mode + ' geometry(mp,mpn,mo,mon,ms,msn) stale()')
    t.line('block geometry(gp:u64,gpn:u64,go:u64,gon:u64,gs:u64,gsn:u64)')
    checks = [t.eq('gpn', 192), t.eq('gon', 65600), t.eq('gsn', 4096)]
    for base, size, mask in [('gp',192,7), ('go',65600,4095), ('gs',4096,3)]:
        checks.append(t.call('bool', 'av_numeric', base, t.c(size), t.c(mask)))
    for a, an, b, bn in [('gp',192,'go',65600),('gp',192,'gs',4096),('go',65600,'gs',4096)]:
        checks.append(t.call('bool', 'av_disjoint', a, t.c(an), b, t.c(bn)))
    t.line('  branch ' + t.all(checks) + ' plan(gp,go,gs) invalid()')
    t.line('block plan(pp:u64,po:u64,ps:u64)')
    valid = t.call('bool', 'ut_plan', 'pp')
    t.line('  branch ' + valid + ' context(pp,po,ps) invalid()')
    t.line('block context(cp:u64,co:u64,cs:u64)')
    valid = t.call('bool', 'ut_context', 'cp','co','cs')
    t.line('  branch ' + valid + ' segments(cp,co,cs,' + t.c(0) + ') stale()')
    t.line('block segments(sp:u64,so:u64,ss:u64,si:u64)')
    more = t.op('bool', 'compare.lt', 'si', t.read('sp',48))
    t.line('  branch ' + more + ' segment(sp,so,ss,si) stable(sp,so,ss)')
    t.line('block segment(rp:u64,ro:u64,rs:u64,ri:u64)')
    valid = t.call('bool','ut_segment','rp','ro','ri')
    t.line('  branch ' + valid + ' segments(rp,ro,rs,' + t.add('ri',1) + ') stale()')
    t.line('block stable(tp:u64,to:u64,ts:u64)')
    valid = t.call('bool','ut_epoch','tp','to')
    t.line('  branch ' + valid + ' transfer(tp,ts) stale()')
    t.line('block transfer(xp:u64,xs:u64)')
    t.ret(t.call('u64','ut_copy','xp','xs'))
    for label, error in [('invalid',-22),('stale',-5),('busy',-16)]:
        t.line('block '+label+'()');t.ret(t.c(error & MASK))
    t.line('end')


def plan_validation(t):
    t.line('fn ut_plan(plan:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64)')
    count, prefix, segments = t.read('plan',32),t.read('plan',40),t.read('plan',48)
    checks = [t.eq(t.read('plan',0),PLAN_MAGIC),t.eq(t.read('plan',8),2),
        t.op('bool','compare.le',t.read('plan',16),t.c(1)),
        t.op('bool','compare.le',count,t.c(4096)),
        t.op('bool','compare.le',prefix,count),t.op('bool','compare.le',segments,t.c(2))]
    t.line('  branch '+t.all(checks)+' count(plan,'+count+','+prefix+','+segments+') no()')
    t.line('block count(cp:u64,cc:u64,cn:u64,cs:u64)')
    t.line('  branch '+t.eq('cc',0)+' empty(cp,cn,cs) address(cp,cc,cn,cs)')
    t.line('block address(ap:u64,ac:u64,an:u64,aseg:u64)')
    address=t.read('ap',24);end=t.add(address,'ac')
    initial=t.between(address,0x40000000,0x40048000)
    anonymous=t.between(address,0x40200000,0x40240000)
    okay=t.all([t.op('bool','bool.or',initial,anonymous),t.op('bool','compare.gt',end,address),
        t.op('bool','compare.le',end,t.c(0x7ffffffff000))])
    t.line('  branch '+okay+' prefix(ap,an,aseg,'+address+') no()')
    t.line('block prefix(pp:u64,pn:u64,ps:u64,pa:u64)')
    t.line('  branch '+t.eq('pn',0)+' empty(pp,pn,ps) positive(pp,pn,ps,pa)')
    t.line('block empty(ep:u64,en:u64,es:u64)')
    okay=t.all([t.eq('en',0),t.eq('es',0),t.call('bool','ut_zero_records','ep',t.c(64))])
    t.ret(okay)
    t.line('block positive(ppos:u64,npos:u64,spos:u64,apos:u64)')
    off=t.op('u64','bit.and','apos',t.c(4095));first_room=t.op('u64','int.sub.wrap',t.c(4096),off)
    two=t.op('bool','compare.gt','npos',first_room)
    expected=t.op('u64','select',two,t.c(2),t.c(1))
    first=t.op('u64','select',two,first_room,'npos');second=t.op('u64','int.sub.wrap','npos',first)
    page=t.op('u64','bit.and','apos',t.c(MASK-4095))
    checks=[t.eq('spos',expected),t.eq(t.read('ppos',64),page),t.eq(t.read('ppos',80),off),
        t.eq(t.read('ppos',88),first),t.eq(t.read('ppos',96),0)]
    t.line('  branch '+t.all(checks)+' second(ppos,'+two+','+page+','+first+','+second+') no()')
    t.line('block second(sp:u64,two_pages:bool,spage:u64,first_count:u64,second_count:u64)')
    t.line('  branch two_pages pair(sp,spage,first_count,second_count) unused(sp)')
    t.line('block pair(bp:u64,bpage:u64,bfirst:u64,bsecond:u64)')
    checks=[t.eq(t.read('bp',128),t.add('bpage',4096)),t.eq(t.read('bp',144),0),
        t.eq(t.read('bp',152),'bsecond'),t.eq(t.read('bp',160),'bfirst'),
        t.op('bool','compare.ne',t.read('bp',72),t.read('bp',136))]
    t.ret(t.all(checks))
    t.line('block unused(up:u64)');t.ret(t.call('bool','ut_zero_records','up',t.c(128)))
    t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')



def epoch_validation(t):
    t.line('fn ut_epoch(plan:u64,owners:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,owners:u64)')
    ag=t.read('owners',272);hg=t.read('owners',8752);be=t.read('owners',768)
    delta=t.op('u64','int.sub.wrap',hg,t.c(1))
    room=t.op('u64','int.sub.wrap',t.c(MASK),delta)
    checks=[t.op('bool','compare.ge',ag,t.c(1)),t.op('bool','compare.ge',hg,t.c(1)),
        t.op('bool','compare.le',ag,room),t.op('bool','compare.le',hg,be),
        t.eq(ag,t.read('owners',8208))]
    t.line('  branch '+t.all(checks)+' sum(plan,owners,'+ag+','+delta+','+hg+') no()')
    t.line('block sum(sp:u64,so:u64,ag:u64,delta:u64,hg:u64)')
    total=t.add('ag','delta');current=t.read('so',784);limit=t.read('so',792)
    rounded=t.add(t.op('u64','int.sub.wrap',current,t.c(HEAP)),4095)
    pages=t.op('u64','int.shr.checked',rounded,t.c(12))
    checks=[t.eq(total,t.read('sp',56)),t.eq(total,t.read('so',360)),
        t.eq(t.read('so',752),BRK_MAGIC),t.eq(t.read('so',760),1),
        t.eq(t.read('so',776),HEAP),t.eq(t.read('so',800),HEAP),
        t.eq(t.read('so',808),HEAP_END),
        t.op('bool','compare.ge',current,t.c(HEAP)),
        t.op('bool','compare.le',current,limit),
        t.op('bool','compare.le',limit,t.c(HEAP_END)),
        t.eq(pages,t.read('so',368)),t.op('bool','compare.le',pages,t.c(64)),
        t.op('bool','bool.or',t.op('bool','compare.ne','hg',t.c(1)),t.eq(current,HEAP))]
    for base in (8192,8736):
        checks.extend([t.eq(t.read('so',base),BOOK_MAGIC),
            t.eq(t.read('so',base+8),1),t.eq(t.read('so',base+24),64)])
    t.ret(t.all(checks))
    t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')



def context_validation(t):
    t.line('fn ut_context(plan:u64,owners:u64,stage:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,owners:u64,stage:u64)')
    root=t.read('owners',32);end=t.read('owners',24);generation=t.read('owners',272);active=t.read('owners',280)
    checks=[t.eq(t.read('owners',0),CONFIG_MAGIC),t.eq(t.read('owners',8),2),
        t.eq(t.read('owners',16),0x100000),t.eq(t.op('u64','bit.and',end,t.c(4095)),0),
        t.op('bool','compare.le',end,t.c(0x5df000)),t.op('bool','compare.gt',end,t.c(0x100000)),
        t.eq(t.read('owners',64),'owners'),t.eq(t.read('owners',72),40960),
        t.eq(t.read('owners',40),t.add(root,4096)),t.eq(t.read('owners',48),t.add(root,8192)),
        t.eq(t.read('owners',56),t.add(root,16384)),
        t.eq(t.read('owners',80),t.add('owners',32768)),t.eq(t.read('owners',88),t.add('owners',36864)),
        t.eq(t.read('owners',96),0x40200000),t.eq(t.read('owners',104),64),
        t.eq(t.read('owners',112),0xc01000),t.eq(t.read('owners',120),0x4000000),
        t.eq(t.read('owners',128),t.add('owners',40960)),t.eq(t.read('owners',136),12288),
        t.eq(t.read('owners',144),t.add('owners',53312)),t.eq(t.read('owners',152),12288),
        t.eq(t.read('owners',256),STATE_MAGIC),t.eq(t.read('owners',264),2),
        t.op('bool','compare.ge',generation,t.c(1)),t.call('bool','ut_epoch','plan','owners'),
        t.eq(generation,t.read('owners',8208)),t.op('bool','compare.le',active,t.c(1)),
        t.eq(active,t.op('u64','bit.and',t.op('u64','int.sub.wrap',generation,t.c(1)),t.c(1))),
        t.call('bool','av_numeric',root,t.c(24576),t.c(4095))]
    checks.append(t.eq(t.read('owners',376),0))
    fixed={184:752,192:8736,200:16928,208:2048,216:24576,224:HEAP,232:HEAP_END,240:5184,248:0}
    checks.extend(t.eq(t.read('owners',at),value) for at,value in fixed.items())
    for base,size in [('plan',192),('owners',65600),('stage',4096)]:
        checks += [t.op('bool','compare.le',t.add(base,size),end),
            t.call('bool','av_disjoint',base,t.c(size),root,t.c(24576))]
    checks.append(t.op('bool','compare.le',t.add(root,24576),end))
    t.line('  branch '+t.all(checks)+' roots(plan,owners,stage,'+root+','+active+') no()')
    t.line('block roots(rp:u64,ro:u64,rs:u64,root:u64,active:u64)')
    cr3=t.op('u64','x86.cr3.read')
    t.line('  branch '+t.eq(cr3,'root')+' parents(rp,ro,rs,root,active) no()')
    t.line('block parents(pp:u64,po:u64,ps:u64,pr:u64,pa:u64)')
    pdpt=t.add('pr',4096);kpd=t.add('pr',8192);upd=t.add('pr',16384);upt=t.add('pr',20480)
    table=t.add('po',t.op('u64','select',t.eq('pa',0),t.c(32768),t.c(36864)))
    checks=[]
    for base,offset,target,flags in [('pr',0,pdpt,7),('pr',2048,pdpt,3),(pdpt,0,kpd,7),(pdpt,8,upd,7),(upd,0,upt,7),(upd,8,table,7)]:
        checks.append(t.call('bool','av_parent',base,t.c(offset),t.op('u64','bit.or',target,t.c(flags))))
    for base,size in [('pp',192),('po',65600),('ps',4096),('pr',24576)]:
        checks += [t.call('bool','ut_identity','pr',base),
                   t.call('bool','ut_identity','pr',t.add(base,size-1))]
    t.ret(t.all(checks))
    t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')



def mapping_validation(t):
    t.line('fn ut_segment(plan:u64,owners:u64,index:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,owners:u64,index:u64)')
    at=t.add(t.op('u64','int.mul.wrap','index',t.c(64)),64)
    record=t.add('plan',at);page=t.read(record,0);physical=t.read(record,8);pte=t.read(record,56)
    checks=[t.eq(t.op('u64','bit.and',physical,t.c(4095)),0),t.between(physical,0xc01000,0x4000000),
        t.eq(t.op('u64','bit.and',pte,t.c(0x000ffffffffff000)),physical),
        t.eq(t.op('u64','bit.and',pte,t.c(0x60)),0),
        t.eq(t.op('u64','bit.and',pte,t.c(5)),5)]
    can_write=t.eq(t.op('u64','bit.and',pte,t.c(2)),2)
    checks.append(t.op('bool','bool.or',t.eq(t.read('plan',16),0),can_write))
    t.line('  branch '+t.all(checks)+' region(owners,'+record+','+page+','+physical+','+pte+') no()')
    t.line('block region(ro:u64,rr:u64,rv:u64,rp:u64,re:u64)')
    initial=t.between('rv',0x40000000,0x40008000)
    t.line('  branch '+initial+' initial(ro,rr,rv,rp,re) heap_or_anonymous(ro,rr,rv,rp,re)')
    t.line('block initial(io:u64,ir:u64,iv:u64,ip:u64,ie:u64)')
    index=t.call('u64','ut_initial_index','iv')
    t.line('  branch '+t.op('bool','compare.lt',index,t.c(6))+' claimed(io,ir,iv,ip,ie,'+index+') no()')
    t.line('block claimed(co:u64,cr:u64,cv:u64,cp:u64,ce:u64,ci:u64)')
    expected_pa=t.read('co',t.add(t.op('u64','int.mul.wrap','ci',t.c(8)),53440))
    flags=t.op('u64','select',t.eq('ci',1),t.c(5),t.c(NX|7))
    root=t.read('co',32)
    offset=t.op('u64','int.mul.wrap',t.op('u64','int.shr.checked',t.op('u64','int.sub.wrap','cv',t.c(0x40000000)),t.c(12)),t.c(8))
    actual=t.read(t.add(root,20480),offset)
    checks=[t.eq(t.read('cr',40),0),t.eq(t.read('cr',48),'ci'),t.eq('cp',expected_pa),
        t.eq('ce',t.op('u64','bit.or',expected_pa,flags)),
        t.eq(t.op('u64','bit.and',actual,t.c(MASK^0x60)),'ce'),
        t.call('bool','ut_identity',root,'cp')]
    t.ret(t.all(checks))

    t.line('block heap_or_anonymous(ho:u64,hr:u64,hv:u64,hp:u64,he:u64)')
    t.line('  branch '+t.between('hv',HEAP,HEAP_END)+' heap_owned(ho,hr,hv,hp,he) anonymous(ho,hr,hv,hp,he)')
    t.line('block heap_owned(hbo:u64,hbr:u64,hbv:u64,hbp:u64,hbe:u64)')
    slot=t.op('u64','int.shr.checked',t.op('u64','int.sub.wrap','hbv',t.c(HEAP)),t.c(12))
    offset=t.op('u64','int.mul.wrap',slot,t.c(8));root=t.read('hbo',32)
    physical=t.read('hbo',t.add(offset,8768))
    actual=t.read(t.add(root,20480),t.add(offset,64))
    checks=[t.eq(t.read('hbr',40),2),t.eq(t.read('hbr',48),slot),t.eq('hbp',physical),
        t.eq('hbe',t.op('u64','bit.or',physical,t.c(NX|7))),
        t.eq(t.op('u64','bit.and',actual,t.c(MASK^0x60)),'hbe'),
        t.call('bool','ut_identity',root,'hbp')]
    t.ret(t.all(checks))
    t.line('block anonymous(ao:u64,ar:u64,av:u64,ap:u64,ae:u64)')
    t.line('  branch '+t.between('av',0x40200000,0x40240000)+' owned(ao,ar,av,ap,ae) no()')
    t.line('block owned(oo:u64,orr:u64,ov:u64,op:u64,oe:u64)')
    slot=t.op('u64','int.shr.checked',t.op('u64','int.sub.wrap','ov',t.c(0x40200000)),t.c(12))
    offset=t.op('u64','int.mul.wrap',slot,t.c(8));root=t.read('oo',32)
    physical=t.read('oo',t.add(offset,8224))
    selected=t.op('u64','select',t.eq(t.read('oo',280),0),t.c(32768),t.c(36864))
    actual=t.read('oo',t.add(selected,offset))
    read_flags=t.eq('oe',t.op('u64','bit.or',physical,t.c(NX|5)))
    write_flags=t.eq('oe',t.op('u64','bit.or',physical,t.c(NX|7)))
    checks=[t.eq(t.read('orr',40),1),t.eq(t.read('orr',48),slot),t.eq('op',physical),
        t.op('bool','bool.or',read_flags,write_flags),
        t.eq(t.op('u64','bit.and',actual,t.c(MASK^0x60)),'oe'),t.call('bool','ut_identity',root,'op')]
    t.ret(t.all(checks));t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')


def compose():
    legacy=LEGACY.read_bytes();legacy_abi=json.loads(LEGACY_ABI.read_bytes())
    old_source,old_contract=predecessor.compose()
    assert legacy==old_source
    assert LEGACY_ABI.read_bytes()==(json.dumps(old_contract,indent=2,sort_keys=True)+'\n').encode()
    assert legacy_abi['source_sha256']==sha(legacy)
    assert legacy_abi['linked_export']==EXPORT and legacy_abi['plan_version']==1
    original=functions(legacy)
    planner=json.loads(PLANNER_ABI.read_bytes())
    assert planner['schema']=='heptakernel.disk-init-shared-usercopy-plan-abi.v2'
    assert planner['source_sha256']==sha(PLANNER.read_bytes())
    assert planner['root_bytes']==[64,65600,192]
    assert planner['plan']['owner_kinds']==dict(initial_claim=0,anonymous_book=1,heap_book=2)
    shared=json.loads(SHARED.read_bytes())
    assert shared['configuration']['magic_ascii']=='HKVMC002'
    assert shared['configuration']['version']==2
    assert shared['books']['combined_live_root']==[4096,5184]
    assert shared['heap']['window']==[HEAP,HEAP_END]
    assert shared['publication']['global_mapping_epoch']==360
    authored=[]
    for writer in (entry,plan_validation,epoch_validation,context_validation,mapping_validation):
        t=Text();writer(t);authored.append(t.text())
    source=HEADER+b''.join(authored)+b''.join(original[name] for name in RETAINED)
    parsed=functions(source)
    assert len(parsed)==17
    assert all(parsed[name]==original[name] for name in RETAINED)
    assert source.count(b'x86.mmio.write32(')==1
    assert b'x86.mmio.write32(' in parsed['ut_store_byte']
    assert b'x86.cr3.write(' not in source and b'\nimport ' not in source
    contract=dict(
        schema='heptakernel.disk-init-shared-usercopy-transfer-abi.v2',
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),
        profile=PROFILE,native_export='f0',linked_export=EXPORT,
        argument=ARGUMENTS,root_bytes=[192,65600,4096],root_alignments=[8,4096,4],
        view_parameters=['readbuf','readbuf','mutbuf'],result='u64',effect_mask=30,
        effects=['privilege','read','write','trap'],public_symbol_rename_only=True,
        literal_kernel_range=[0x100000,0x5df000],physical_pool=[0xc01000,0x4000000],
        initial_window=[0x40000000,HEAP],heap_window=[HEAP,HEAP_END],
        anonymous_window=[0x40200000,0x40240000],
        plan_magic=PLAN_MAGIC,plan_magic_ascii='HKUCP002',plan_version=2,
        configuration_magic_ascii='HKVMC002',publication_magic_ascii='HKVMR002',
        statuses=dict(copied_prefix=[0,4096],invalid_geometry_or_plan=-22,
            stale_owner_mapping_or_mode=-5,interrupts_or_direction_flag=-16),
        owner_kinds=dict(initial_claim=0,anonymous_book=1,heap_book=2),
        generation_offsets=dict(plan=56,publication=360,anonymous_publication=272,
            anonymous_book=8208,heap_book=8752,byte_state_epoch=768,active=280),
        epoch=dict(expression='anonymous_generation + (heap_generation - 1)',
            checked_before_sum=True,nonzero_book_generations=True,
            readonly_maximum_epoch_admitted=True,checked_again_before_first_store=True,
            anonymous_parity_independent=True,heap_generation_not_above_byte_epoch=True),
        owner_offsets=dict(initial_frames=53440,anonymous_frames=8224,heap_frames=8768,
            table_a=32768,table_b=36864,initial_and_heap_pt_offset=20480),
        heap=dict(exact_expected_pte_flags=NX|7,selected_actual_pt0_leaf_rechecked=True,
            slots=64,pte_slot_bias=8,generation_one_requires_empty_heap=True,
            byte_boundaries_do_not_narrow_final_owned_page=True),
        transport=dict(physical_identity_alias=True,existing_read_operation='x86.mmio.read32',
            existing_write_operation='x86.mmio.write32',aligned_word_bytes=4,
            byte_write='unchanged masked read-modify-write of its containing aligned word',
            surrounding_byte_values_preserved=True,may_touch_surrounding_bytes_in_same_owned_page=True,
            all_segments_checked_before_first_write=True,all_ordinary_refusals_before_first_store=True,
            no_page_table_stores=True,no_cr3_write=True,no_new_intrinsic=True,
            no_page_fault_recovery=True,zero_prefix_does_not_access_user_or_stage_data=True),
        caller_preconditions=[
            'Complete shared-v2 planner admission of the same owner snapshot and exact plan.',
            'Exclusive stable single-BSP snapshot; no nested entry, NMI work, preemption or concurrent mapping changes.',
            'Resident build-bound kernel roots, code and stack; no live kernel red zone.',
            'Supplied kernel roots denote their owned identity-mapped backing.',
            'IF and DF clear, admitted four-level CR3 and supervisor identity mappings stay stable.'],
        full_pmm_graph_revalidation=False,
        scope=dict(draft_only=True,runtime_route_installed=False,runtime_qualified=False,
            physical_transfer_qualified=False,privileged_consumer_qualified=False,
            subject_native_calls=0,privileged_executions=0,guest_executions=0,
            full_runtime_stack_proved=False,previous_native_object_identity_claimed=False,
            previous_transfer_object_replaced_if_integrated=True,full_linux_acceptance='HOLD'),
        authoring=dict(machine_code_emitted_by_python=False,
            published_predecessor_commit='60b8cf0888e3f459d957e04a8e1c22c3346ed5da',
            authored_body_sha256=sha(b''.join(authored)),
            authored_functions=[name for name in parsed if name not in RETAINED],
            retained_functions={name:dict(bytes=len(original[name]),sha256=sha(original[name])) for name in RETAINED},
            input_identities={str(p.relative_to(ROOT)):dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
                for p in (LEGACY,LEGACY_ABI,PREDECESSOR_AUTHOR,predecessor.ORIGINAL,predecessor.PLANNER,PLANNER,PLANNER_ABI,SHARED)}))
    return source,contract


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true');args=parser.parse_args()
    source,contract=compose();abi=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),
        abi_sha256=sha(abi),functions=len(functions(source)),subject_native_calls=0)))


if __name__=='__main__':
    main()
