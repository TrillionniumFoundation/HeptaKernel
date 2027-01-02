#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a separate HKDDOM01 usercopy terminal without changing old providers.

Only the selected domain schema, immutable initial role order, domain physical
window and actual anonymous-parent admission differ. The exact old entry,
two-segment plan geometry, identity walker, byte transport and mode/numeric
guards remain complete functions. This author performs no native execution.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Domain usercopy author requires assertions')

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT/'src/default_task_domain_usercopy_transfer_v1.hepta'
ABI = ROOT/'compatibility/default-task-domain-usercopy-transfer-v1-abi.json'
BASE = ROOT/'src/disk_init_usercopy_transfer.hepta'
PLANNER = ROOT/'src/default_task_domain_usercopy_plan_v1.hepta'
PROFILE = 'hepta.hia.program.kernel-tlb.v1'
EXPORT = 'native_disk_init_usercopy'
GUEST_EXPORT = 'native_default_task_domain_usercopy_transfer_v1'
PLAN_MAGIC = int.from_bytes(b'HKDCP001','little')
CONFIG_MAGIC = int.from_bytes(b'HKDVMC01','little')
STATE_MAGIC = int.from_bytes(b'HKDVMS01','little')
DOMAIN_MAGIC = int.from_bytes(b'HKDDOM01','little')
MASK = (1 << 64)-1
PINS = {
  "compatibility/default-task-domain-owner-v2-abi.json": {
    "bytes": 4611,
    "sha256": "8d70a02b18e9a5b53288d94de9fe867960b551b298c66336cb322be838dcefdb",
    "git_blob": "a574a9cfcbed106bb37ad19deb2877a665d88de3"
  },
  "compatibility/default-task-domain-usercopy-plan-v1-abi.json": {
    "bytes": 13669,
    "sha256": "6f8323b51b7e5a07b70afac31e63c18d2835be4bfdde7d75e692159189b5caf4",
    "git_blob": "bcafd85701926ea3df2addd8f2489cb5621e6ed0"
  },
  "compatibility/default-task-domain-vm-state-abi.json": {
    "bytes": 77854,
    "sha256": "ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214",
    "git_blob": "6dcce536cdcec1aae2a44b860c13639c4e542e80"
  },
  "compatibility/disk-init-usercopy-transfer-abi.json": {
    "bytes": 4538,
    "sha256": "28e7c80c5c65c85fe182c390170369271e3cb0a65e9f1cfe2262efeffe97b3c3",
    "git_blob": "c61237838a4d0fa5ea412a0f6419251f85ada3bb"
  },
  "src/default_task_domain_owner_v2.hepta": {
    "bytes": 71384,
    "sha256": "393f2ec0923032c30679b03d4ed69e4aff86f5eeab73721b116f532066d4b18a",
    "git_blob": "270784cd01bd101c4e956a35be3cba081d08eb11"
  },
  "src/default_task_domain_usercopy_plan_v1.hepta": {
    "bytes": 60977,
    "sha256": "077b1efb76fa0402bc1aee8b2f280a55940615d4f751e9b17734d69c8c739c0c",
    "git_blob": "80c5b13a67f5ad629beaa6b54b2a9d1435654f7e"
  },
  "src/default_task_domain_vm_state.hepta": {
    "bytes": 49989,
    "sha256": "087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e",
    "git_blob": "185b4bce5a2c207d92be134c45857be63121bf90"
  },
  "src/disk_init_usercopy_transfer.hepta": {
    "bytes": 38195,
    "sha256": "b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff",
    "git_blob": "e6d6494cc0403d69db23f721f3f41f830db62d72"
  },
  "tools/author_disk_init_usercopy_transfer.py": {
    "bytes": 23542,
    "sha256": "c7794bcdca0983fb9bd0b21e1d94d1b09ff56d83c1f7335a53f8f8971c82bbe1",
    "git_blob": "09c83717a29e874b5194ba9180a2a09e6742897e"
  }
}
CHANGED = ('ut_plan','ut_context','ut_segment','ut_initial_index')
ADDED = ('ut_domain_header_v1','ut_domain_anonymous_parent_v1','ut_domain_empty_anonymous_v1')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


def functions(raw):
    rows = re.findall(rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)',raw,re.M|re.S)
    result = {name.decode():body for body,name in rows}
    assert len(result)==len(rows)
    return result


def checked_inputs():
    for name,wanted in PINS.items():
        raw=(ROOT/name).read_bytes()
        assert dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))==wanted,name
    path=ROOT/'tools/author_disk_init_usercopy_transfer.py'
    specification=importlib.util.spec_from_file_location('_domain_terminal_original_author_v1',path)
    original=importlib.util.module_from_spec(specification)
    specification.loader.exec_module(original)
    assert original.PROFILE==PROFILE and original.EXPORT==EXPORT
    assert original.ROOT_BYTES==[192,65600,4096]
    planner=json.loads((ROOT/'compatibility/default-task-domain-usercopy-plan-v1-abi.json').read_bytes())
    vm=json.loads((ROOT/'compatibility/default-task-domain-vm-state-abi.json').read_bytes())
    assert planner['planner']['plan_magic_ascii']=='HKDCP001'
    assert planner['owner_prefix']['initial_frame_offset']==41088
    assert planner['owner_prefix']['initial_roles']==['code','stack','data0','data1','data2','data3']
    assert planner['owner_prefix']['config_cache_offset']==57344
    assert vm['header']['magic_ascii']=='HKDVMC01' and vm['state']['magic_ascii']=='HKDVMS01'
    assert vm['context']['domain_fields']==dict(slot=16,low=24,high=32,used=40,arenas=48,initial_free_after_six=64)
    assert planner['source_sha256']==sha(PLANNER.read_bytes())
    return original


def domain_header(t):
    """Bind the complete new header and its protected config/domain snapshots.

    Complete PMM/current-owner admission remains the original ordinary planner's
    obligation. This physical terminal rechecks the schema and exact numeric
    resources it immediately uses; it never relabels HKUSR001 as HKDDOM01.
    """
    t.line('fn ut_domain_header_v1(owners:u64,root:u64,end:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(owners:u64,root:u64,end:u64)')
    domain=t.add('owners',40960);cache=t.add('owners',57344)
    slot=t.read(domain,16);copy=t.read(cache,32);guard=t.read(cache,40)
    low=t.op('u64','select',t.eq(slot,0),t.c(0xc01000),t.c(0x2000000))
    high=t.op('u64','select',t.eq(slot,0),t.c(0x2000000),t.c(0x4000000))
    checks=[t.op('bool','compare.le',slot,t.c(1)),t.eq(t.read(domain,0),DOMAIN_MAGIC),
        t.eq(t.read(domain,8),1),t.eq(t.read(domain,24),low),t.eq(t.read(domain,32),high),
        t.eq(t.read(cache,0),1),t.eq(t.read(cache,8),0x100000),t.eq(t.read(cache,16),'end'),
        t.eq(t.read(cache,24),'root'),t.eq(t.read(cache,48),'owners'),t.eq(t.read(cache,56),slot)]
    expected={
        0:t.c(CONFIG_MAGIC),8:t.c(1),16:t.c(0x100000),24:'end',32:'root',
        40:t.add('root',4096),48:t.add('root',8192),56:t.add('root',16384),
        64:'owners',72:t.c(40960),80:t.add('owners',32768),88:t.add('owners',36864),
        96:t.c(0x40200000),104:t.c(64),112:low,120:high,128:domain,136:t.c(16384),
        144:t.add('owners',4096),152:t.c(4640),160:t.c(4096),168:t.c(544),176:t.c(4096),
        184:slot,192:copy,200:guard,208:t.c(24704),216:t.c(122880),
        224:t.read(domain,40),232:t.read(domain,48),240:t.read(domain,64),248:t.c(0)}
    for at,wanted in expected.items():
        checks.append(t.eq(t.read('owners',at),wanted))
    resources=[('root',24704),(copy,8192),(guard,4096),('owners',122880)]
    for base,size in resources:
        checks += [t.call('bool','av_numeric',base,t.c(size),t.c(4095)),
                   t.op('bool','compare.le',t.add(base,size),'end')]
    for index,(left,left_bytes) in enumerate(resources):
        for right,right_bytes in resources[index+1:]:
            checks.append(t.call('bool','av_disjoint',left,t.c(left_bytes),right,t.c(right_bytes)))
    t.ret(t.all(checks));t.line('end')


def domain_anonymous_parent(t):
    """A native initial domain has no anonymous parent, unlike old VM setup.

    An absent hardware parent is accepted only for the exact empty generation
    one state: both generation words one, selected bank zero, zero anonymous
    count, all 64 owner slots and every selected table word zero. An installed
    parent still has to match the selected owned bank under the original A-bit
    relation. No PTE is synthesized or installed by this terminal.
    """
    t.line('fn ut_domain_anonymous_parent_v1(owners:u64,root:u64,table:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(owners:u64,root:u64,table:u64)')
    pd=t.add('root',16384);actual=t.read(pd,8)
    expected=t.op('u64','bit.or','table',t.c(7))
    present=t.call('bool','av_parent',pd,t.c(8),expected)
    t.line('  branch '+present+' yes() absent(owners,table,'+actual+')')
    t.line('block absent(ao:u64,at:u64,actual:u64)')
    checks=[t.eq('actual',0),t.eq(t.read('ao',272),1),t.eq(t.read('ao',8208),1),
            t.eq(t.read('ao',280),0),t.eq(t.read('ao',304),0)]
    t.line('  branch '+t.all(checks)+' empty(ao,at) no()')
    t.line('block empty(eo:u64,et:u64)')
    t.ret(t.call('bool','ut_domain_empty_anonymous_v1','eo','et'))
    t.boolean_returns()
    t.line('fn ut_domain_empty_anonymous_v1(owners:u64,table:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(owners:u64,table:u64)')
    t.line('  jump book(owners,table,'+t.c(0)+')')
    t.line('block book(bo:u64,bt:u64,bi:u64)')
    more=t.op('bool','compare.lt','bi',t.c(64))
    t.line('  branch '+more+' book_word(bo,bt,bi) table(bt,'+t.c(0)+')')
    t.line('block book_word(wo:u64,wt:u64,wi:u64)')
    at=t.add(t.op('u64','int.mul.wrap','wi',t.c(8)),8224)
    good=t.eq(t.read('wo',at),0)
    t.line('  branch '+good+' book(wo,wt,'+t.add('wi',1)+') no()')
    t.line('block table(tt:u64,ti:u64)')
    more=t.op('bool','compare.lt','ti',t.c(512))
    t.line('  branch '+more+' table_word(tt,ti) yes()')
    t.line('block table_word(rt:u64,ri:u64)')
    at=t.op('u64','int.mul.wrap','ri',t.c(8));good=t.eq(t.read('rt',at),0)
    t.line('  branch '+good+' table(rt,'+t.add('ri',1)+') no()')
    t.boolean_returns()


def context(t):
    t.line('fn ut_context(plan:u64,owners:u64,stage:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,owners:u64,stage:u64)')
    root=t.read('owners',32);end=t.read('owners',24)
    generation=t.read('owners',272);active=t.read('owners',280)
    checks=[t.eq(t.op('u64','bit.and',end,t.c(4095)),0),
        t.op('bool','compare.le',end,t.c(0x5df000)),t.op('bool','compare.gt',end,t.c(0x100000)),
        t.call('bool','ut_domain_header_v1','owners',root,end),
        t.eq(t.read('owners',256),STATE_MAGIC),t.eq(t.read('owners',264),1),
        t.op('bool','compare.ge',generation,t.c(1)),t.eq(generation,t.read('plan',56)),
        t.eq(generation,t.read('owners',8208)),t.op('bool','compare.le',active,t.c(1)),
        t.eq(active,t.op('u64','bit.and',t.op('u64','int.sub.wrap',generation,t.c(1)),t.c(1))),
        t.call('bool','av_numeric',root,t.c(24576),t.c(4095))]
    for base,size in [('plan',192),('owners',65600),('stage',4096)]:
        checks += [t.op('bool','compare.le',t.add(base,size),end),
            t.call('bool','av_disjoint',base,t.c(size),root,t.c(24704))]
    checks.append(t.op('bool','compare.le',t.add(root,24704),end))
    t.line('  branch '+t.all(checks)+' roots(plan,owners,stage,'+root+','+active+') no()')
    t.line('block roots(rp:u64,ro:u64,rs:u64,root:u64,active:u64)')
    cr3=t.op('u64','x86.cr3.read')
    t.line('  branch '+t.eq(cr3,'root')+' parents(rp,ro,rs,root,active) no()')
    t.line('block parents(pp:u64,po:u64,ps:u64,pr:u64,pa:u64)')
    pdpt=t.add('pr',4096);kpd=t.add('pr',8192);upd=t.add('pr',16384);upt=t.add('pr',20480)
    table=t.add('po',t.op('u64','select',t.eq('pa',0),t.c(32768),t.c(36864)))
    checks=[]
    for base,offset,target,flags in [('pr',0,pdpt,7),('pr',2048,pdpt,3),
            (pdpt,0,kpd,7),(pdpt,8,upd,7),(upd,0,upt,7)]:
        checks.append(t.call('bool','av_parent',base,t.c(offset),t.op('u64','bit.or',target,t.c(flags))))
    checks.append(t.call('bool','ut_domain_anonymous_parent_v1','po','pr',table))
    for base,size in [('pp',192),('po',65600),('ps',4096),('pr',24704)]:
        checks += [t.call('bool','ut_identity','pr',base),
                   t.call('bool','ut_identity','pr',t.add(base,size-1))]
    t.ret(t.all(checks))
    t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')


EDITS = {
 'ut_plan': [
  ('  ut_v71:u64 = const() {"value":3544386028025760584}\n',
   '  ut_v71:u64 = const() {"value":3544386028024646472}\n')],
 'ut_segment': [
  ('  ut_v463:u64 = const() {"value":12587008}\n',
   '  domain_low_at:u64 = const() {"value":112}\n  ut_v463:u64 = call(owners,domain_low_at) {"function":"av_load64"}\n'),
  ('  ut_v465:u64 = const() {"value":67108864}\n',
   '  domain_high_at:u64 = const() {"value":120}\n  ut_v465:u64 = call(owners,domain_high_at) {"function":"av_load64"}\n'),
  ('  ut_v503:u64 = const() {"value":53440}\n',
   '  ut_v503:u64 = const() {"value":41088}\n'),
  ('  ut_v506:u64 = const() {"value":1}\n',
   '  ut_v506:u64 = const() {"value":0}\n')],
 'ut_initial_index': [
  ('  ut_v593:u64 = const() {"value":1}\n','  ut_v593:u64 = const() {"value":0}\n'),
  ('  ut_v596:u64 = const() {"value":0}\n','  ut_v596:u64 = const() {"value":1}\n')]
}


def compose():
    original=checked_inputs()
    old=BASE.read_bytes();base=functions(old)
    assert len(base)==16 and set(CHANGED)<=set(base)
    header=b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
    assert old==header+b''.join(base.values())
    changed={};derivation={}
    for name,edits in EDITS.items():
        raw=base[name];applied=[]
        for before,after in edits:
            a,b=before.encode(),after.encode()
            assert raw.count(a)==1,(name,before)
            raw=raw.replace(a,b);applied.append(dict(original=before,derived=after))
        inverse=raw
        for before,after in reversed(edits):
            assert inverse.count(after.encode())==1
            inverse=inverse.replace(after.encode(),before.encode())
        assert inverse==base[name]
        changed[name]=raw
        derivation[name]=dict(complete_inverse_equal=True,edits=applied)
    t=original.Text();context(t)
    changed['ut_context']=t.text()
    t=original.Text();domain_header(t);domain_anonymous_parent(t)
    added=t.text();new_helpers=functions(added)
    assert tuple(new_helpers)==ADDED and added==b''.join(new_helpers.values())
    source=header+b''.join(changed.get(name,body) for name,body in base.items())+added
    current=functions(source)
    assert len(current)==19 and tuple(current)==(*base,*ADDED)
    inverse=header+b''.join(base[name] if name in CHANGED else current[name] for name in base)
    assert inverse==old
    calls=re.findall(rb'"function":"([A-Za-z0-9_]+)"',source)
    assert set(name.decode() for name in calls)<=set(current)
    operations=set(re.findall(rb'^\s+(?:[A-Za-z0-9_]+:[A-Za-z0-9_]+|_)\s*=\s*([A-Za-z0-9_.]+)\(',source,re.M))
    assert operations<=set(re.findall(rb'^\s+(?:[A-Za-z0-9_]+:[A-Za-z0-9_]+|_)\s*=\s*([A-Za-z0-9_.]+)\(',old,re.M))
    unchanged={name:dict(bytes=len(body),sha256=sha(body),complete_byte_equal=current[name]==body)
               for name,body in base.items() if name not in CHANGED}
    assert all(row['complete_byte_equal'] for row in unchanged.values())
    inherited=json.loads((ROOT/'compatibility/disk-init-usercopy-transfer-abi.json').read_bytes())
    contract=dict(schema='heptakernel.default-task-domain-usercopy-transfer-v1-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_bytes=len(source),source_sha256=sha(source),
        source_git_blob=git_blob(source),profile=PROFILE,native_export='f0',linked_export=EXPORT,
        isolated_guest_export=GUEST_EXPORT,argument=original.ARGUMENTS,
        view_parameters=['readbuf','readbuf','mutbuf'],root_bytes=[192,65600,4096],
        root_alignments=[8,4096,4],register_words=6,result='u64',effect_mask=30,
        effects=['privilege','read','write','trap'],plan_magic_ascii='HKDCP001',
        plan_magic=PLAN_MAGIC,plan_version=1,configuration_magic='HKDVMC01',
        state_magic='HKDVMS01',domain_magic='HKDDOM01',
        plan_source=dict(path=str(PLANNER.relative_to(ROOT)),sha256=sha(PLANNER.read_bytes())),
        physical_windows=[[0xc01000,0x2000000],[0x2000000,0x4000000]],
        exact_actual_domain_window_required=True,old_pool_or_claim_relabelled=False,
        complete_configuration_header_words=32,config_cache_offset=57344,
        config_cache_bytes=64,complete_context_bytes=122880,paging_image_bytes=24704,
        owner_offsets=dict(immutable_domain=40960,initial_frames=41088,anonymous_frames=8224,
                           table_a=32768,table_b=36864),
        initial_roles=['code','stack','data0','data1','data2','data3'],
        anonymous_parent=dict(installed='Exact selected owned bank, flags7, original accessed-bit relation',
            absent='Only generation1, bank0, zero count, 64 zero owner slots and all512 selected table words zero',
            no_parent_or_page_table_write=True,no_fabricated_initial_mapping=True),
        literal_kernel_range=inherited['literal_kernel_range'],
        initial_window=inherited['initial_window'],anonymous_window=inherited['anonymous_window'],
        generation_offsets=inherited['generation_offsets'],statuses=inherited['statuses'],
        permission_contract=inherited['permission_contract'],transport=inherited['transport'],
        caller_preconditions=[
            'Complete unchanged domain planner admission of the same protected owner snapshot and plan.',
            'Both domain roots, immutable references, actual reserved frames and one canonical lease are independently admitted.',
            'Exclusive single BSP with IF and DF clear; no nested entry, NMI work, preemption, SMP or concurrent owner/mapping mutation.',
            'Plan, owners, stage, paging image and resident code/stacks have exactly bound owned backing and declared lifetimes.',
            'The original native bind export produced the protected64-byte config cache; no copied or relabelled legacy claim.',
            'All complete record and cursor publication remains the directory caller responsibility.'],
        selected_checks=['Complete new configuration header and immutable domain/config identity.',
            'Actual CR3, exact required parents and supervisor identity leaves.',
            'Plan/publication/book generation and selected owner bank.',
            'Exact selected-domain physical window, initial role or anonymous owner and actual user PTE.',
            'Both segments checked before the first masked four-byte data write.'],
        full_pmm_graph_revalidation=False,privileged_success_executed_on_host=False,
        source_relation_only=True,native_compilation_qualified=False,native_behavior_qualified=False,
        guest_execution_qualified=False,default_runtime_integrated=False,full_linux_acceptance='HOLD',
        compiler_profile_or_allowlist_changed=False,original_terminal_changed=False,
        derivation=dict(pinned_inputs=PINS,whole_function_inventory=19,
            unchanged_complete_functions=unchanged,changed_functions=derivation,
            new_context=dict(original_sha256=sha(base['ut_context']),derived_sha256=sha(changed['ut_context']),
                complete_original_function_retained_for_inverse=True),
            added_functions={name:dict(bytes=len(body),sha256=sha(body)) for name,body in new_helpers.items()},
            complete_original_source_inverse_equal=True,machine_code_emitted_by_author=False))
    return source,contract


def source_paths():
    return sorted({Path(__file__).resolve(),SOURCE,ABI,*(ROOT/name for name in PINS)})


def check():
    source,contract=compose();encoded=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    assert SOURCE.read_bytes()==source and ABI.read_bytes()==encoded
    return contract


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    source,contract=compose();encoded=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==encoded
    else:
        SOURCE.write_bytes(source);ABI.write_bytes(encoded)
    print(json.dumps(dict(status='SOURCE_BOUND',source_bytes=len(source),source_sha256=sha(source),
        source_git_blob=git_blob(source),native_compiler_invocations=0,native_calls=0,guest_executions=0),
        sort_keys=True))


if __name__=='__main__':
    main()
