#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind all seven real boot observations, their original roots and closed graph.

Changed instruction bytes, ordinary ABI records, native symbol entries and
physical views are checked directly. Mutated images never execute. The three
privileged callers retain exactly their previous metadata and original objects.
"""
from __future__ import annotations
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-observe runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_boot_observe_runtime_build_support as owner
import disk_init_bootcall_runtime_binding_support as inventory_support
from test_disk_init_stop_start_runtime_binding import (
    patch_file,patch_text,section_header_field,reject,STACKS)

STAGES={
    'descriptor_count':('descriptor_state',16,0,'31c9','zero'),
    'descriptor_status':('descriptor_state',16,1,'89c1','provider-u32-zero-extended'),
    'memory_rsp':('exec_fetch_context',512,2,'4889e1','caller-rsp-u64'),
    'loader_alias_retire_count':('loader_alias_retire_state',16,0,'31c9','zero'),
    'loader_alias_retire_status':('loader_alias_retire_state',16,1,'4889c1','provider-u64'),
    'timer_start_count':('timer_start_state',16,0,'31c9','zero'),
    'timer_start_status':('timer_start_state',16,1,'4889c1','provider-u64'),
}
ROOTS=(('descriptor_state',16),('loader_alias_retire_state',16),
       ('timer_start_state',16),('exec_fetch_context',512))
EXPECTED_CONTROLS=375


def boot_observe_layer(current):
    if current['schema']=='heptakernel.disk-init-fionbio-runtime-native-build.v1':
        from disk_init_fionbio_forward_binding_support import read_preserved_nonblock
        return boot_observe_layer(read_preserved_nonblock(current))
    if current['schema']=='heptakernel.disk-init-nonblock-runtime-native-build.v1':
        import disk_init_nonblock_runtime_build_support as current_owner
        previous=current_owner.read_preserved_runtime(current)
        assert previous['linked_object_count']==104
        assert current['object_paths'][:104]==previous['object_paths']
        assert current['object_sha256'][:104]==previous['object_sha256']
        return boot_observe_layer(previous)
    if current['schema']=='heptakernel.disk-init-tls-get-runtime-native-build.v1':
        import disk_init_tls_get_runtime_build_support as current_owner
        previous=current_owner.read_preserved_runtime(current)
        assert previous['linked_object_count']==103
        return boot_observe_layer(previous)
    if current['schema']==owner.SCHEMA:return current
    assert current['schema']=='heptakernel.disk-init-tls-frame-runtime-native-build.v1'
    receipt=current['preserved_boot_observe_runtime_report'];path=Path(receipt['path']).resolve()
    assert path==(Path(current['output'])/'boot-observe-runtime/report.json').resolve()
    raw=path.read_bytes();assert receipt==dict(path=str(path),bytes=len(raw),sha256=owner.sha(raw))
    layer=json.loads(raw)
    assert layer['schema']==owner.SCHEMA and layer['status']=='COMPILED' and layer['linked_object_count']==97
    assert current['object_paths'][:97]==layer['object_paths']
    assert current['object_sha256'][:97]==layer['object_sha256']
    return layer


def boundary_binding(linked,image,symbols):
    runtime.call_binding(linked,image,symbols)
    observed=runtime.boot_observe_binding(linked,image,symbols)
    runtime.activation_start_binding(linked,image,symbols)
    runtime.memory_admit_binding(linked,image,symbols)
    runtime.loader_alias_retire_binding(linked,image,symbols)
    runtime.timer_binding(linked,image,symbols)
    runtime.boot_progress_binding(linked,image,symbols)
    return observed


def native_observe_graph(proof,symbols,native_text,other_proofs):
    functions={row['start']:row for row in proof['functions'] if row['mode']=='native'}
    original=native_text[owner.EXPORT]
    first,last=original['text_base'],original['text_base']+original['text_bytes']
    reached,pending=set(),[symbols[owner.EXPORT]]
    while pending:
        address=pending.pop()
        if address in reached:continue
        assert first<=address<last and address in functions
        reached.add(address)
        pending.extend(call['target'] for call in functions[address]['calls'])
    assert len(reached)==4 and functions[symbols[owner.EXPORT]]['bytes']==2440
    calls=[call for row in proof['functions'] for call in row['calls']
           if call['target']==symbols[owner.EXPORT]]
    assert len(calls)==7
    assert Counter(row['address'] for row in calls)==Counter(
        symbols[stage+'_observe_call_site'] for stage in STAGES)
    assert all(row['caller_debt']==0 and row['bound']==2448 for row in calls)
    assert all(first<=call['target']<last for address in reached
               for call in functions[address]['calls'])
    for other in other_proofs:
        assert other['native_regions']==proof['native_regions']
        assert not any(first<=row['start']<last for row in other['functions'])
        assert not any(first<=call['target']<last
                       for row in other['functions'] for call in row['calls'])
    return dict(reachable_native_functions=4,export_stack_bytes=2440,
        direct_call_sites=7,direct_calls=sorted(calls,key=lambda row:row['address']),
        all_direct_caller_debts_zero=True,all_direct_call_bounds_bytes=2448,
        complete_single_object_call_graph_closed=True,external_call_targets=[],
        observer_not_reachable_from_fault_or_syscall=True,native_calls_executed=0)


def predecessor_controls(layer,previous,output,controls):
    before=len(controls);key='preserved_paging_activate_runtime_report'
    for name,field,value in (('predecessor-sha','sha256','0'*64),
            ('predecessor-bytes','bytes',layer[key]['bytes']+1)):
        changed=copy.deepcopy(layer);changed[key][field]=value
        reject(name,lambda:owner.read_preserved_runtime(changed),
               controls,'preserved96-receipt-custody')
    path=output/'substituted-paging-runtime.json'
    path.write_bytes(Path(layer[key]['path']).read_bytes())
    changed=copy.deepcopy(layer);changed[key]=owner.identity(path)
    reject('predecessor-path-substitution',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved96-receipt-custody')
    assert len(controls)-before==3


def symbol_entry_field(raw,image,name,field):
    """Find an actual ELF symbol entry independently of the production binder."""
    table=image['sections']['.symtab'];strings=image['sections']['.strtab']['data']
    if image['bits']==64:
        stride=24;fields=dict(value=(8,'<Q'),size=(16,'<Q'),info=(4,'<B'),other=(5,'<B'))
    else:
        assert image['bits']==32
        stride=16;fields=dict(value=(4,'<I'),size=(8,'<I'),info=(12,'<B'),other=(13,'<B'))
    assert table['size']%stride==0
    matches=[]
    for offset in range(table['offset'],table['offset']+table['size'],stride):
        index=struct.unpack_from('<I',raw,offset)[0]
        end=strings.index(b'\0',index)
        if strings[index:end].decode()==name:matches.append(offset)
    assert len(matches)==1
    relative,encoding=fields[field];offset=matches[0]+relative
    value=struct.unpack_from(encoding,raw,offset)[0]
    assert value==image['symbols'][name][field]
    return offset,encoding,value


def metadata_controls(layer,previous,paths,images,output,controls,*,bootcall_inventory=None):
    before=len(controls)
    inventory=owner.select_inventory(layer,bootcall_inventory)
    observed=inventory_support.bind_inventory(images[0],inventory)
    assert observed==inventory_support.bind_inventory(images[1],inventory)
    assert observed['kind']==inventory['kind']
    assert observed['native_object_count']==len(inventory['object_paths']) and observed['metadata_bytes']==2656
    for path,image in zip(paths,images,strict=True):
        prefix=str(image['bits']);raw=path.read_bytes()
        row=owner.boot_observe_graph_text_binding(layer,image,bootcall_inventory=bootcall_inventory)[owner.EXPORT]
        def check(changed):
            parsed=runtime.elf(changed.read_bytes())
            owner.boot_observe_graph_text_binding(layer,parsed,bootcall_inventory=bootcall_inventory)
            inventory_support.bind_inventory(parsed,inventory)
        at=row['text_base'];text=image['sections']['.text']
        byte=text['data'][at-text['address']:at-text['address']+1]
        changed=patch_text(path,image,output,prefix+'-whole-observer-text.elf',at,byte,bytes([byte[0]^1]))
        reject(prefix+'-whole-observer-text',lambda:check(changed),controls,'whole-ordinary-object')
        section=image['sections']['.hia.abi'];offset=row['metadata_offset']
        for label,relative in (('magic',0),('record-count',16),
                               ('record-contract',32+312),('event-type',32+48)):
            at=section['offset']+offset+relative;byte=raw[at:at+1]
            changed=patch_file(path,output,prefix+'-ordinary-'+label+'.elf',at,byte,bytes([byte[0]^1]))
            reject(prefix+'-ordinary-'+label,lambda:check(changed),controls,'complete-ordinary-metadata')
        for label,field,value in (('type','type',8),('flags','flags',2),('alignment','alignment',1),
                ('unknown-tail','size',section['size']+8),('truncated-tail','size',section['size']-8)):
            at,encoding,old=section_header_field(raw,image,section,field)
            changed=patch_file(path,output,prefix+'-ordinary-section-'+label+'.elf',
                               at,struct.pack(encoding,old),struct.pack(encoding,value))
            reject(prefix+'-ordinary-section-'+label,lambda:check(changed),
                   controls,'exact-ordinary-metadata-final-tail')
        for field in ('size','info','other','value'):
            at,encoding,old=symbol_entry_field(raw,image,owner.EXPORT,field)
            changed=patch_file(path,output,prefix+'-export-'+field+'.elf',
                               at,struct.pack(encoding,old),struct.pack(encoding,old+1))
            reject(prefix+'-export-'+field,lambda:check(changed),
                   controls,'actual-export-symbol-entry')
        altered=bytearray(raw)
        at,encoding,old=section_header_field(raw,image,section,'size')
        struct.pack_into(encoding,altered,at,old+320)
        at=section['offset']+offset+16
        assert struct.unpack_from('<Q',altered,at)[0]==1
        struct.pack_into('<Q',altered,at,2)
        changed=output/(prefix+'-ordinary-extra-record.elf');changed.write_bytes(altered)
        reject(prefix+'-ordinary-extra-record',lambda:check(changed),
               controls,'exact-ordinary-metadata-final-tail')
        bootcall=image['sections']['.hia.babi']
        at,encoding,old=section_header_field(raw,image,bootcall,'size');assert old==2656
        changed=patch_file(path,output,prefix+'-bootcall-unknown-tail.elf',
                           at,struct.pack(encoding,old),struct.pack(encoding,old+8))
        reject(prefix+'-bootcall-unknown-tail',
            lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
            controls,'unchanged-three-bootcall-metadata-owners')
        reject(prefix+'-default96-helper-cannot-hide-ordinary-tail',
            lambda:inventory_support.bind_inventory(image,owner.base.metadata_inventory(previous)),
            controls,'strict96-default-retained')
        reject(prefix+'-default96-wrapper-cannot-hide-ordinary-tail',
            lambda:owner.base.paging_activate_text_binding(previous,image),
            controls,'strict96-default-retained')

    caller_path=Path(layer['boot_observe']['caller']['path']);raw=caller_path.read_bytes()
    parsed=owner.object_elf(raw);section=parsed['sections']['.hia.abi']
    assert section['size']==352 and section['data'][:8]==b'HIALVW01'
    for label,relative,value in (('kind',0,1),('arity',16,2),('result',24,10),
            ('effects',32,0),('view-readonly',40,6),('event-narrow',48,10),
            ('value-narrow',56,10),('import-call-count',304,1),('contract',312,2)):
        at=section['offset']+32+relative
        changed_path=patch_file(caller_path,output,'raw-ordinary-'+label+'.o',
                               at,raw[at:at+8],struct.pack('<Q',value))
        changed=copy.deepcopy(layer);row=changed['boot_observe']['caller']
        row.update(path=str(changed_path.resolve()),object_sha256=owner.sha(changed_path.read_bytes()),
                   abi=owner.component.abi_records(changed_path))
        changed['object_paths'][96]=row['path'];changed['object_sha256'][96]=row['object_sha256']
        changed_inventory=None
        if bootcall_inventory is not None:
            changed_inventory=copy.deepcopy(bootcall_inventory)
            changed_inventory['object_paths'][96]=row['path']
            changed_inventory['object_sha256'][96]=row['object_sha256']
        reject('raw-ordinary-'+label,
            lambda:owner.boot_observe_graph_text_binding(changed,images[0],bootcall_inventory=changed_inventory),
            controls,'raw-ordinary-signature-with-digest-and-records-recomputed')

    def inventory_reject(label,changed):
        reject(label,lambda:inventory_support.bind_inventory(images[0],changed),
               controls,'explicit97-inventory-and-ordinary-tail')
    changed=copy.deepcopy(inventory);del changed['kind']
    inventory_reject('inventory-explicit-kind-missing',changed)
    changed=copy.deepcopy(inventory);changed['kind']=inventory_support.PAGING_KIND
    inventory_reject('inventory-wrong96-kind',changed)
    changed=copy.deepcopy(inventory);changed['arbitrary_tail_allowed']=True
    inventory_reject('inventory-unknown-field',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):del changed[key][96]
    inventory_reject('inventory-ordinary-tail-omitted',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):changed[key].append(changed[key][-1])
    inventory_reject('inventory-unrequested-extra-object',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):
        changed[key][95],changed[key][96]=changed[key][96],changed[key][95]
    inventory_reject('inventory-tail-and-third-caller-reordered',changed)
    for label,source,index in (
            ('ordinary-tail-has-bootcall-metadata',inventory['object_paths'][95],96),
            ('ordinary-export-duplicated',inventory['object_paths'][96],0),
            ('ordinary-export-missing',inventory['object_paths'][0],96)):
        path=output/(label+'.o');path.write_bytes(Path(source).read_bytes())
        changed=copy.deepcopy(inventory)
        changed['object_paths'][index]=str(path.resolve())
        changed['object_sha256'][index]=owner.sha(path.read_bytes())
        inventory_reject('inventory-'+label,changed)
    changed=copy.deepcopy(layer)
    for key in ('object_paths','object_sha256'):
        changed[key][0],changed[key][1]=changed[key][1],changed[key][0]
    reject('inventory-retained96-prefix-order',lambda:owner.metadata_inventory(changed),
           controls,'complete-retained96-prefix')
    assert len(controls)-before==55
    return observed


def instruction_controls(paths,images,symbols,output,controls):
    before=len(controls)
    for index,(path,image) in enumerate(zip(paths,images,strict=True)):
        prefix=str(image['bits']);text=image['sections']['.text']
        def original(address,size):
            at=address-text['address']
            assert 0<=at<at+size<=len(text['data'])
            return text['data'][at:at+size]
        def displacement(address):
            old=original(address,4)
            return old,struct.pack('<i',struct.unpack('<i',old)[0]+1)
        for stage,(root,size,event,capture_hex,value_kind) in STAGES.items():
            label=stage+'_observe';site=symbols[label+'_arguments_site']
            capture=bytes.fromhex(capture_hex);length=len(capture)
            call=symbols[label+'_call_site'];returned=symbols[label+'_call_return']
            capture_last=bytes([capture[-1]])
            capture_changed=bytes([0xc0 if event==0 else (0xe9 if stage=='memory_rsp' else 0xd1)])
            variants=[
                ('capture-source',site+length-1,capture_last,capture_changed),
                ('root-register',site+length+2,b'\x3d',b'\x35'),
                ('root-address',site+length+3,*displacement(site+length+3)),
                ('root-length',site+length+8,struct.pack('<I',size),struct.pack('<I',size-1)),
                ('length-register',site+length+7,b'\xbe',b'\xba'),
                ('event-value',site+length+13,struct.pack('<I',event),struct.pack('<I',event+1)),
                ('event-register',site+length+12,b'\xba',b'\xb9'),
                ('call-became-jump',call,b'\xe8',b'\xe9'),
                ('call-target',call+1,*displacement(call+1)),
                ('result-width',returned,b'\x48',b'\x40'),
                ('result-source',returned+2,b'\xc0',b'\xc9'),
                ('branch-inverted',returned+4,b'\x85',b'\x84'),
                ('fatal-target',returned+5,*displacement(returned+5)),
            ]
            if length==3:variants.append(('capture-narrowed',site,b'\x48',b'\x40'))
            for name,address,old,new in variants:
                name=prefix+'-'+stage+'-'+name
                changed=patch_text(path,image,output,name+'.elf',address,old,new)
                pair=list(paths);pair[index]=changed
                reject(name,lambda:runtime.boot_observe_site_binding(*pair,symbols,stage),
                       controls,'seven-actual-capture-arguments-calls-and-full-status-guards')

        prior_variants=[
            ('initial-rsp-register','descriptor_count',symbols['long64']+12,b'\x25',b'\x2d'),
            ('initial-rsp-address','descriptor_count',symbols['long64']+13,
             *displacement(symbols['long64']+13)),
            ('pages-success-width','loader_alias_retire_count',symbols['pages_call_return'],b'\x48',b'\x40'),
            ('setup-success-width','timer_start_count',symbols['setup_call_return'],b'\x48',b'\x40'),
        ]
        for name,stage,address,old,new in prior_variants:
            name=prefix+'-'+name;changed=patch_text(path,image,output,name+'.elf',address,old,new)
            pair=list(paths);pair[index]=changed
            reject(name,lambda:runtime.boot_observe_site_binding(*pair,symbols,stage),
                   controls,'original-stack-setup-and-success-boundaries')
        for stage,args_name,provider,offsets in (
                ('descriptor_count','descriptor_arguments_site','descriptors',(3,8,15,20,27,33)),
                ('loader_alias_retire_count','loader_alias_retire_arguments_site','loader_alias_retire',(3,10,17)),
                ('timer_start_count','timer_start_arguments_site','timer_start',(3,10,17))):
            args=symbols[args_name]
            for ordinal,relative in enumerate(offsets):
                address=args+relative;old=original(address,1);new=bytes([old[0]^1])
                name=prefix+'-'+provider+'-original-argument-'+str(ordinal)
                changed=patch_text(path,image,output,name+'.elf',address,old,new)
                pair=list(paths);pair[index]=changed
                reject(name,lambda:runtime.boot_observe_site_binding(*pair,symbols,stage),
                       controls,'all-original-provider-arguments-reloaded')
            address=symbols[provider+'_call_site']+1
            name=prefix+'-'+provider+'-original-call-target'
            changed=patch_text(path,image,output,name+'.elf',address,*displacement(address))
            pair=list(paths);pair[index]=changed
            reject(name,lambda:runtime.boot_observe_site_binding(*pair,symbols,stage),
                   controls,'all-original-provider-arguments-reloaded')
    assert len(controls)-before==226


def symbol_controls(paths,symbols,controls):
    before=len(controls)
    names=[stage+'_observe'+suffix for stage in STAGES
           for suffix in ('_arguments_site','_call_site','_call_return','_guard_return')]
    names+=['descriptor_count_site','memory_rsp_capture_site','loader_alias_retire_count_site',
        'timer_start_count_site','descriptors_call_return','loader_alias_retire_call_return',
        'timer_start_call_return','fatal_status',owner.EXPORT,
        'descriptor_state','loader_alias_retire_state','timer_start_state','exec_fetch_context']
    assert len(names)==len(set(names))==41
    for name in names:
        changed=dict(symbols);changed[name]+=1
        reject('symbol-'+name,lambda:runtime.boot_observe_binding(*paths,changed),
               controls,'seven-continuous-symbol-boundaries')
    reject('unknown-observation-stage',
        lambda:runtime.boot_observe_site_binding(*paths,symbols,'unknown'),
        controls,'finite-explicit-stage-inventory')
    assert len(controls)-before==42


def physical_controls(symbols,loads,roots,output,controls):
    before=len(controls)
    def check(name,s=None,l=None,r=None):
        reject(name,lambda:runtime.boot_observe_physical_views(
            symbols if s is None else s,loads if l is None else l,roots if r is None else r),
            controls,'four-original-physical-roots')
    def relocate(name,address,s,r):
        size=dict(ROOTS)[name];s[name]=address
        if name=='descriptor_state':
            s['stop_report_state']=address-16;s['elf_pages_state']=address+16
        elif name=='loader_alias_retire_state':
            s['memory_start_counters_end']=address;s['loader_alias_retire_receipt']=address+16
        elif name=='timer_start_state':
            s['irq_state']=address-256;s['pmm_init_state']=address+16
        else:
            s['runtime_state']=address;s['boot_request']=address-32
            s['exec_fetch_context_end']=address+512
        for row in r:
            if row['name']==name:row.update(start=address,end=address+size,bytes=size)
    for name,size in ROOTS:
        s=dict(symbols);r=copy.deepcopy(roots);relocate(name,s[name]+1,s,r)
        check('root-misaligned-'+name,s=s,r=r)
    for name in ('runtime_state','exec_fetch_context_end','boot_request','stop_report_state',
                 'elf_pages_state','irq_state','pmm_init_state','memory_start_counters_end',
                 'loader_alias_retire_receipt'):
        s=dict(symbols);s[name]+=8
        check('original-root-boundary-'+name,s=s)
    for name,size in ROOTS:
        for stack,capacity in STACKS:
            s=dict(symbols);s[stack+'_stack']=symbols[name];s[stack+'_top']=symbols[name]+capacity
            check('root-'+name+'-overlaps-'+stack+'-stack',s=s)
    starts=[symbols[name] for name,size in ROOTS]
    ends=[symbols[name]+size for name,size in ROOTS]
    indices={index for name,size in ROOTS for index,row in enumerate(loads)
        if row['physical']<=symbols[name]<symbols[name]+size<=row['physical']+row['memory_bytes']}
    assert len(indices)==1
    index=indices.pop();original=loads[index]
    for label,flags in (('readonly',4),('writable-executable',7)):
        changed=copy.deepcopy(loads);changed[index]['flags']=flags
        check('load-'+label,l=changed)
    changed=copy.deepcopy(loads);changed.pop(index);check('load-absent',l=changed)
    changed=copy.deepcopy(loads);changed.append(copy.deepcopy(original));check('load-ambiguous',l=changed)
    changed=copy.deepcopy(loads);changed[index]['memory_bytes']=max(ends)-1-original['physical']
    check('load-truncated-last-root',l=changed)
    changed=copy.deepcopy(loads);changed[index]['physical']=min(starts)+1
    check('load-misses-first-root-byte',l=changed)
    for name,size in ROOTS:
        changed=copy.deepcopy(roots);changed=[row for row in changed if row['name']!=name]
        check('resident-root-absent-'+name,r=changed)
        changed=copy.deepcopy(roots)
        [row for row in changed if row['name']==name][0]['kind']='readonly'
        check('resident-root-readonly-'+name,r=changed)
    changed=copy.deepcopy(roots)
    changed.append(copy.deepcopy(next(row for row in roots if row['name']=='descriptor_state')))
    check('resident-root-ambiguous',r=changed)
    changed=copy.deepcopy(roots)
    changed.append(dict(name='foreign-overlap',start=symbols['descriptor_state']+1,
        end=symbols['descriptor_state']+2,bytes=1,kind='mutable'))
    check('resident-unrelated-overlap',r=changed)
    changed=copy.deepcopy(roots)
    changed.append(dict(name='boot_observe_extra',start=0x700000,end=0x700010,bytes=16,kind='mutable'))
    check('unrequested-new-resident-root',r=changed)
    s=dict(symbols);r=copy.deepcopy(roots)
    relocate('descriptor_state',symbols['timer_start_state'],s,r)
    check('two-observation-roots-overlap',s=s,r=r)
    for name in ('descriptor_state','exec_fetch_context'):
        changed=copy.deepcopy(roots);row=next(row for row in changed if row['name']==name)
        row['bytes']-=1;row['end']-=1
        check('resident-root-short-'+name,r=changed)
    assert len(controls)-before==49


def run(runtime_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-boot-observe-runtime-binding.v1',status='FAIL',
        runtime_report=owner.identity(runtime_report),native_executions=0,guest_executions=0,
        privileged_host_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report)
        current=built['native'];current_count=current['linked_object_count']
        assert current_count in (97,103,104,105,106)
        if current_count==106:
            from disk_init_fionbio_forward_binding_support import verify_current
            verify_current(built)
        layer=boot_observe_layer(current)
        bootcall_inventory=None if current_count==97 else runtime.profile(built).native.metadata_inventory(current)
        expected_calls={97:36,103:39,104:41,105:43,106:44}[current_count]
        previous=owner.read_preserved_runtime(layer);part=layer['boot_observe']
        assert previous['linked_object_count']==96
        assert layer['object_paths'][:96]==previous['object_paths']
        assert layer['object_sha256'][:96]==previous['object_sha256']
        assert layer['object_paths'][96:]==[part['caller']['path']]
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']+[1]
        assert part['native_object_count']==1 and part['external_provider_count']==0
        gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        assert part['caller']['abi']==[dict(kind=2,name=owner.EXPORT,parameters=[7,1,1],
            result=1,effects=14,register_words=4,symbol=2,calls=0,contract=1)]
        physical=built['physical_binding'];symbols=physical['symbols']
        loads=physical['allocated_load_segments'];roots=physical['resident_roots']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        images=[runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images]==[64,32]
        binding=boundary_binding(*paths,symbols)
        assert binding==built['native_boot_observe_binding']
        assert binding['native_export']==owner.EXPORT and binding['root_bytes']==[16,512]
        assert binding['machine_argument_words']==4 and binding['status_bits']==64
        assert binding['call_sites']==7 and binding['events']==[0,1,2]
        assert list(binding['calls'])==list(STAGES)
        for stage,(root,size,event,capture,value_kind) in STAGES.items():
            row=binding['calls'][stage]
            assert row['stage']==stage and row['root_symbol']==root and row['root_bytes']==[size]
            assert row['event']==event and row['machine_argument_words']==4 and row['status_bits']==64
            assert row['value_capture_bytes_hex']==capture and row['value_kind']==value_kind
            assert [len(bytes.fromhex(row[key])) for key in (
                'argument_bytes_hex','call_bytes_hex','status_guard_bytes_hex')]==[len(bytes.fromhex(capture))+17,5,9]
            assert row['full_width_failure_guard'] and not row['assembly_observation_publications']
            assert row['kind']=='hia-boot-observe-v1'
            assert row['call_site']==symbols[stage+'_observe_call_site']
            assert row['guard_return']==symbols[stage+'_observe_guard_return']
        for key in ('existing_original_provider_calls_retained','memory_rsp_captured_before_call',
                'descriptor_status_zero_extended_from_u32','loader_and_timer_status_preserved_as_u64',
                'no_privileged_imports','boot_stack_proof_required','single_bsp_interrupts_disabled_required'):
            assert binding[key] is True
        for key in ('assembly_observation_publications','field_updates_are_atomic',
                    'hardware_call_sequence_owned_by_observer'):assert binding[key] is False
        views=runtime.boot_observe_physical_views(symbols,loads,roots)
        assert views==physical['native_boot_observe_containment']
        assert views['views']==physical['native_boot_observe_views']==[
            dict(name=name,address=symbols[name],bytes=size,readonly=False) for name,size in ROOTS]
        assert views['root_bytes']==[16,16,16,512] and views['observation_fields']==dict(counter=0,status=8,rsp=232)
        assert views['status_record_bytes']==16 and views['runtime_record_bytes']==512
        assert views['new_resident_roots']==0 and not views['request_relocation']
        for key in ('four_original_roots_pairwise_disjoint','all_four_active_stacks_excluded',
                'each_root_has_one_writable_load','existing_resident_roots_unchanged','physical_provenance_bound'):
            assert views[key] is True
        executable=built['executable']['executable_binding']
        inventory=owner.select_inventory(layer,bootcall_inventory)
        metadata=inventory_support.bind_inventory(images[0],inventory)
        assert metadata==inventory_support.bind_inventory(images[1],inventory)
        assert metadata==executable['bootcall_metadata_inventory']==executable['stop_start_metadata_inventory_binding']
        assert metadata['kind']==inventory['kind']
        assert (metadata['native_object_count'],metadata['metadata_bytes'],metadata['caller_count'],metadata['provider_count'])==(current_count,2656,3,5)
        assert metadata['metadata_offsets']==[0,672,1664] and metadata['metadata_member_bytes']==[672,992,992]
        assert metadata['metadata_owner_object_indices']==[93,94,95]
        assert metadata['ordinary_tail_object_indices']==[96] and metadata['ordinary_tail_export']==owner.EXPORT
        assert metadata['all_95_raw_objects_reread'] and metadata['all_96_raw_objects_reread'] and metadata['all_97_raw_objects_reread']
        if current_count in (103,104,105,106):
            assert metadata['kind']==({103:inventory_support.TLS_FRAME_KIND,104:inventory_support.TLS_GET_KIND,105:inventory_support.NONBLOCK_KIND,106:inventory_support.FIONBIO_KIND}[current_count])
            assert metadata['all_103_raw_objects_reread']
            complete=metadata['complete_runtime_metadata_inventory']
            assert complete==executable['tls_complete_metadata_inventory']
            if current_count==105:
                assert complete==executable['nonblock_complete_metadata_inventory']
                assert executable['nonblock_retained_current_prefix_objects']==104
                assert executable['nonblock_complete_added_metadata_bound'] is True
            if current_count==106:
                assert complete==executable['fionbio_complete_metadata_inventory']
                assert executable['fionbio_retained_current_prefix_objects']==105
                assert executable['fionbio_complete_added_metadata_bound'] is True
            ordinary=complete['sections']['.hia.abi']['members']
            assert [row['object_index'] for row in ordinary if row['object_index']>96]==([98,99,104] if current_count in (105,106) else [98,99])
            assert complete['sections']['.hia.abi']['complete_ordered_raw_concatenation']
            assert executable['boot_observe_strict97_object_inventory'] is False
        assert metadata['ordinary_tail_has_no_bootcall_metadata'] and metadata['ordinary_tail_has_no_elf_relocations']
        assert metadata['ordinary_tail_whole_text_bound'] and not metadata['ordinary_tail_prelink_gate_claimed']
        assert not metadata['original_whole_section_observer_executed'] and not metadata['mixed_profile_native_prelink_gate_claimed']
        assert executable['stop_start_contract_binding'] is None
        assert executable['stop_start_contract_binding_kind']==inventory['kind']
        assert not executable['activation_start_explicit_two_caller_metadata_inventory']
        assert executable['activation_start_preserved_two_caller_metadata_prefix_bound']
        assert executable['paging_activate_explicit_three_caller_metadata_inventory']
        assert not executable['paging_activate_strict96_object_inventory']
        assert executable['paging_activate_preserved96_object_prefix_bound']
        assert executable['boot_observe_explicit_three_caller_plus_ordinary_inventory']
        texts=[owner.boot_observe_graph_text_binding(layer,image,bootcall_inventory=bootcall_inventory) for image in images]
        assert texts[0]==texts[1]==executable['boot_observe_graph_native_text'];native_text=texts[0]
        row=native_text[owner.EXPORT]
        assert row['text_bytes']==3576 and row['relocations']==[]
        assert row['metadata_section']=='.hia.abi' and row['metadata_bytes']==352
        for key,value in metadata['ordinary_tail_binding'].items():assert row[key]==value
        for image in executable['images']:
            assert len(image['native'])==current_count
            assert [item for item in image['native'] if owner.EXPORT in item['exports']]==[row]
        proof=built['boot_stack_proof']
        assert proof['status']=='PASS' and proof['candidate_only'] is False
        assert proof['native_regions']==current_count and proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==65536
        assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096==65056<=65536
        assert proof['all_reachable_direct_calls_analyzed'] and proof['interrupt_flag_cannot_be_enabled_before_handoff']
        graph=native_observe_graph(proof,symbols,native_text,
            [built['fault_stack_proof'],built['syscall_exit_stack_proof']])
        assert graph['reachable_native_functions']==part['stack']['reachable_functions']==4
        assert graph['export_stack_bytes']==part['stack']['export_stack_bytes']==2440
        calls=runtime.call_binding(*paths,symbols);counts=Counter(row['target_symbol'] for row in calls.values())
        assert len(calls)==expected_calls and len(counts)==({97:27,103:30,104:31,105:33,106:34}[current_count]) and counts==Counter(runtime.profile(built).CALLS.values())
        assert counts[owner.EXPORT]==7 and counts[owner.EXPORTS['boot_progress']]==4
        for provider in ('descriptors','loader_alias_retire','timer_start'):assert counts[owner.EXPORTS[provider]]==1
        controls=[]
        predecessor_controls(layer,previous,output,controls)
        assert metadata_controls(layer,previous,paths,images,output,controls,bootcall_inventory=bootcall_inventory)==metadata
        instruction_controls(paths,images,symbols,output,controls)
        symbol_controls(paths,symbols,controls)
        physical_controls(symbols,loads,roots,output,controls)
        assert len(controls)==len({row['name'] for row in controls})==EXPECTED_CONTROLS
        assert owner.identity(runtime_report)==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(runtime.ROOT/name)==receipt
        report.update(status='PASS',native_object_count=97,preserved_predecessor_objects=96,
            current_native_object_count=current_count,preserved97_native_call_sites=36,
            rejected_controls=len(controls),controls=controls,controls_by_stage=dict(Counter(row['stage'] for row in controls)),
            transport=binding,physical=views,native_text=native_text,native_boot_observe_graph=graph,
            component_report=layer['boot_observe_report'],native_boot_observe_source=part['binding']['source'],
            bootcall_metadata_inventory=metadata,bootcall_metadata_bytes=2656,bootcall_metadata_callers=3,
            metadata_offsets=[0,672,1664],metadata_owner_object_indices=[93,94,95],ordinary_tail_object_index=96,
            original96_objects_preserved=True,ordinary_graphs_added=1,ordinary_graph_objects=1,
            ordinary_abi_records=1,ordinary_graph_relocations=0,ordinary_gate_capacity=24,
            actual_all_native_call_sites=expected_calls,actual_boot_observe_call_sites=7,
            boot_observe_export_stack_bytes=2440,boot_observe_call_stack_bytes=[2448]*7,
            boot_observe_reachable_native_functions=4,observer_not_reachable_from_fault_or_syscall=True,
            all_original_provider_arguments_reloaded=True,descriptor_u32_result_zero_extension_bound=True,
            loader_and_timer_full_u64_result_transport_bound=True,memory_rsp_captured_before_call=True,
            all_publications_owned_by_hia=True,original_privileged_providers_preserved=True,
            borrowed_original_observation_roots=4,new_resident_roots=0,
            explicit_three_caller_plus_ordinary_inventory_required=True,default_strict96_metadata_preserved=True,
            default_strict95_metadata_preserved=True,default_strict94_observer_preserved=True,
            mixed_profile_native_prelink_gate_claimed=False,
            ordinary_export_symbol_size_bound=True,ordinary_metadata_final_tail_bound=current_count==97,
            ordinary_metadata_ordered_full_section_bound=current_count in (103,104,105,106),
            explicit_tls_inventory_required=current_count in (103,104,105,106),
            all_original_objects_reread=True,copied_image_controls_bypass_image_receipt=True,
            changed_images_executed=0,privileged_terminal_executions=0,
            boot_stack_proof={key:proof[key] for key in ('maximum_stack_bytes','required_stack_bytes',
                'configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes','native_regions')})
    except BaseException as error:
        report['error']=repr(error);raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.runtime_report.resolve(),args.output)
    print(json.dumps({key:report[key] for key in (
        'status','native_object_count','preserved_predecessor_objects','rejected_controls',
        'actual_boot_observe_call_sites','native_executions','guest_executions')},sort_keys=True))


if __name__=='__main__':main()

