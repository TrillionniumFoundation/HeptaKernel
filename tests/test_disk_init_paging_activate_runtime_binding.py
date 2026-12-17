#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind actual CR3/PIC coordination, borrowed roots and the explicit third caller.

Changed ELF instructions, raw contracts, whole original texts and physical
views are checked directly. No changed native image or privileged terminal is
executed. Prior strict metadata modes remain independently enforced.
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
    raise SystemExit('Paging-activate runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_paging_activate_runtime_build_support as owner
import disk_init_bootcall_runtime_binding_support as inventory_support
from test_disk_init_stop_start_runtime_binding import (
    patch_file,patch_text,section_header_field,reject,STACKS)
EXPECTED_CONTROLS=161


def paging_activate_layer(current):
    """Select the exact preserved96 report under the authored observer97 layer."""
    if current['schema']=='heptakernel.disk-init-fionbio-runtime-native-build.v1':
        from disk_init_fionbio_forward_binding_support import read_preserved_nonblock
        return paging_activate_layer(read_preserved_nonblock(current))
    if current['schema']=='heptakernel.disk-init-nonblock-runtime-native-build.v1':
        import disk_init_nonblock_runtime_build_support as current_owner
        previous=current_owner.read_preserved_runtime(current)
        assert previous['linked_object_count']==104
        assert current['object_paths'][:104]==previous['object_paths']
        assert current['object_sha256'][:104]==previous['object_sha256']
        return paging_activate_layer(previous)
    if current['schema']=='heptakernel.disk-init-tls-get-runtime-native-build.v1':
        import disk_init_tls_get_runtime_build_support as current_owner
        previous=current_owner.read_preserved_runtime(current)
        assert previous['linked_object_count']==103
        return paging_activate_layer(previous)
    if current['schema']==owner.SCHEMA:return current
    assert current['schema'] in ('heptakernel.disk-init-boot-observe-runtime-native-build.v1',
        'heptakernel.disk-init-tls-frame-runtime-native-build.v1')
    receipt=current['preserved_paging_activate_runtime_report']
    path=Path(receipt['path']);assert str(path.resolve())==receipt['path']
    raw=path.read_bytes();assert receipt==dict(path=str(path),bytes=len(raw),sha256=owner.sha(raw))
    layer=json.loads(raw)
    assert layer['schema']==owner.SCHEMA and layer['status']=='COMPILED' and layer['linked_object_count']==96
    return layer


def boundary_binding(linked,image,symbols):
    runtime.call_binding(linked,image,symbols)
    runtime.paging_start_binding(linked,image,symbols)
    binding=runtime.paging_activate_binding(linked,image,symbols)
    runtime.storage_prepare_binding(linked,image,symbols)
    return binding


def native_paging_graph(proof,symbols,native_text):
    functions={row['start']:row for row in proof['functions'] if row['mode']=='native'}
    spans=[(row['text_base'],row['text_base']+row['text_bytes']) for row in native_text.values()]
    reached,pending=set(),[symbols[owner.EXPORT]]
    while pending:
        address=pending.pop()
        if address in reached:continue
        assert address in functions and sum(first<=address<last for first,last in spans)==1
        reached.add(address)
        pending.extend(call['target'] for call in functions[address]['calls'])
    assert len(reached)==8 and {symbols[owner.RELOAD],symbols[owner.PIC]}<=reached
    assert functions[symbols[owner.EXPORT]]['bytes']==2624
    provider_stack={owner.RELOAD:1360,owner.PIC:960}
    for name,bound in provider_stack.items():assert functions[symbols[name]]['bytes']==bound
    callers=[call for row in proof['functions'] for call in row['calls']
             if call['target']==symbols[owner.EXPORT]]
    assert len(callers)==1 and callers[0]['address']==symbols['paging_activate_call_site']
    call=callers[0]
    assert call['caller_debt']==0 and call['bound']==8+2624==2632
    caller=native_text[owner.EXPORT]
    cross=[entry for address in reached
           if caller['text_base']<=address<caller['text_base']+caller['text_bytes']
           for entry in functions[address]['calls']
           if not caller['text_base']<=entry['target']<caller['text_base']+caller['text_bytes']]
    assert Counter(entry['target'] for entry in cross)==Counter([symbols[owner.RELOAD],symbols[owner.PIC]])
    return dict(reachable_native_functions=8,export_stack_bytes=2624,
        provider_stack_bytes=provider_stack,direct_call=call,caller_and_providers_closed=True,
        only_two_declared_privileged_imports=True,native_calls_executed=0)


def predecessor_controls(layer,previous,output,controls):
    before_count=len(controls)
    changed=copy.deepcopy(layer);changed['preserved_activation_start_runtime_report']['sha256']='0'*64
    reject('predecessor-receipt-sha',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved-predecessor-custody')
    changed=copy.deepcopy(layer);changed['preserved_activation_start_runtime_native']=previous
    reject('predecessor-embedded-substitution',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved-predecessor-custody')
    changed=copy.deepcopy(layer);moved=output/'moved-predecessor.json'
    moved.write_bytes(Path(layer['preserved_activation_start_runtime_report']['path']).read_bytes())
    changed['preserved_activation_start_runtime_report']=owner.identity(moved)
    reject('predecessor-path-substitution',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved-predecessor-custody')
    assert len(controls)-before_count==3


def metadata_controls(layer,previous,paths,images,output,controls,*,bootcall_inventory=None):
    """Check the added whole caller/providers and the complete authored inventory."""
    before_count=len(controls)
    inventory=owner.select_inventory(layer,bootcall_inventory)
    observed=inventory_support.bind_inventory(images[0],inventory)
    assert observed==inventory_support.bind_inventory(images[1],inventory)
    assert observed['kind']==inventory['kind']
    caller=observed['callers'][owner.EXPORT]
    rows={owner.EXPORT:caller,**{name:observed['providers'][name] for name in (owner.RELOAD,owner.PIC)}}
    member=observed['metadata_members'][2]
    assert member['name']==owner.EXPORT and member['metadata_offset']==1664
    for path,image in zip(paths,images,strict=True):
        prefix=str(image['bits']);raw=path.read_bytes();text=image['sections']['.text']
        for name,row in rows.items():
            address=row['text_base'];at=text['offset']+address-text['address'];before=raw[at:at+1]
            changed=patch_text(path,image,output,prefix+'-whole-'+name+'.elf',
                               address,before,bytes([before[0]^1]))
            reject(prefix+'-whole-'+name,
                lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                controls,'whole-original-paging-caller-and-providers')
        for index,relocation in enumerate(caller['relocations']):
            changed=patch_text(path,image,output,prefix+'-import-'+str(index)+'.elf',
                caller['text_base']+relocation['offset'],struct.pack('<i',relocation['displacement']),
                struct.pack('<i',relocation['displacement']+1))
            reject(prefix+'-import-'+str(index),
                lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                controls,'only-declared-original-privileged-imports')
        metadata=image['sections']['.hia.babi']
        for name,offset in (('magic',0),('record-count',16),('record-contract',32+312),
                            ('last-record-name',32+2*320+168)):
            at=metadata['offset']+1664+offset;before=raw[at:at+1]
            changed=patch_file(path,output,prefix+'-paging-metadata-'+name+'.elf',
                               at,before,bytes([before[0]^1]))
            reject(prefix+'-paging-metadata-'+name,
                lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                controls,'exact-third-bootcall-metadata-block')
        for label,field,value in (('type','type',8),('flags','flags',2),('alignment','alignment',1),
                                  ('unknown-tail','size',2664),('truncated-tail','size',2648)):
            at,encoding,before=section_header_field(raw,image,metadata,field)
            changed=patch_file(path,output,prefix+'-section-'+label+'.elf',
                               at,struct.pack(encoding,before),struct.pack(encoding,value))
            reject(prefix+'-section-'+label,
                lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                controls,'exact-three-caller-section-extent')
        data=metadata['data'];assert len(data)==2656
        for name,altered in (
                ('third-member-order',data[:672]+data[1664:]+data[672:1664]),
                ('duplicate-activation-member',data[:1664]+data[672:1664])):
            changed=patch_file(path,output,prefix+'-'+name+'.elf',metadata['offset'],data,altered)
            reject(prefix+'-'+name,
                lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                controls,'ordered-unique-three-caller-metadata')
        reject(prefix+'-default-helper-remains-strict95',
            lambda:inventory_support.bind_inventory(image,owner.base.metadata_inventory(previous)),
            controls,'default-strict95-metadata-preserved')
        reject(prefix+'-default-activation-wrapper-remains-strict95',
            lambda:owner.base.activation_start_text_binding(previous,image),
            controls,'default-strict95-wrapper-preserved')

    caller_path=Path(layer['paging_activate']['caller']['path']);raw=caller_path.read_bytes()
    parsed=owner.object_elf(raw);metadata=parsed['sections']['.hia.babi'];positions={}
    for index in range(3):
        at=32+index*320;length=struct.unpack_from('<Q',metadata['data'],at+8)[0]
        positions[metadata['data'][at+168:at+168+length].decode()]=at
    for name,offset,value in (
            ('observation-became-readonly',positions[owner.EXPORT]+40,6),
            ('expected-root-became-u16',positions[owner.EXPORT]+48,10),
            ('physical-bits-became-u16',positions[owner.EXPORT]+64,10),
            ('reload-import-arity',positions[owner.RELOAD]+16,2),
            ('reload-effects-weakened',positions[owner.RELOAD]+32,8),
            ('pic-effects-weakened',positions[owner.PIC]+32,0),
            ('pic-call-count-zero',positions[owner.PIC]+304,0),
            ('pic-symbol-references-reload',positions[owner.PIC]+296,3)):
        at=metadata['offset']+offset
        changed=patch_file(caller_path,output,name+'.o',at,raw[at:at+8],struct.pack('<Q',value))
        reject(name,lambda:owner.component.contract.inspect_object(changed.read_bytes(),
            imports=owner.component.IMPORTS,exports=owner.component.EXPORTS),
            controls,'original-object-bootcall-signatures-without-digest-shortcut')

    def changed_inventory(name,changed):
        reject(name,lambda:inventory_support.bind_inventory(images[0],changed),
               controls,'explicit-complete-original-three-caller-inventory')
    changed=copy.deepcopy(inventory);del changed['kind']
    changed_inventory('inventory-explicit-kind-missing',changed)
    changed=copy.deepcopy(inventory);changed['kind']=inventory_support.KIND
    changed_inventory('inventory-wrong-explicit-kind',changed)
    changed=copy.deepcopy(inventory);changed['arbitrary_tail_allowed']=True
    changed_inventory('inventory-unknown-field',changed)
    changed=copy.deepcopy(inventory);changed['callers'][2]=copy.deepcopy(changed['callers'][1])
    changed_inventory('inventory-third-declaration-duplicated',changed)
    changed=copy.deepcopy(inventory);changed['callers'][1],changed['callers'][2]=changed['callers'][2],changed['callers'][1]
    changed_inventory('inventory-callers-reordered',changed)
    extra=output/'duplicate-reload-provider.o'
    extra.write_bytes(Path(observed['providers'][owner.RELOAD]['path']).read_bytes())
    changed=copy.deepcopy(inventory);changed['object_paths'][0]=str(extra)
    changed['object_sha256'][0]=owner.sha(extra.read_bytes())
    changed_inventory('inventory-duplicate-original-provider',changed)
    extra=output/'missing-reload-provider.o'
    extra.write_bytes(Path(inventory['object_paths'][0]).read_bytes())
    index=inventory['object_paths'].index(observed['providers'][owner.RELOAD]['path'])
    changed=copy.deepcopy(inventory);changed['object_paths'][index]=str(extra)
    changed['object_sha256'][index]=owner.sha(extra.read_bytes())
    changed_inventory('inventory-original-provider-missing',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):
        changed[key][0],changed[key][1]=changed[key][1],changed[key][0]
    reject('inventory-retained95-prefix-order',
        lambda:owner.base.activation_start_text_binding(previous,images[0],bootcall_inventory=changed),
        controls,'exact-retained95-object-prefix')
    assert len(controls)-before_count==52
    return observed


def instruction_controls(paths,images,symbols,output,controls):
    before_count=len(controls)
    for index,(path,image) in enumerate(zip(paths,images,strict=True)):
        prefix=str(image['bits']);text=image['sections']['.text']
        site=symbols['paging_activate_arguments_site'];called=symbols['paging_activate_call_site']
        returned=symbols['paging_activate_call_return'];previous=symbols['paging_call_return']
        def original(address,size):
            at=address-text['address'];assert 0<=at<at+size<=len(text['data'])
            return text['data'][at:at+size]
        def displacement(address):
            old=original(address,4);return old,struct.pack('<i',struct.unpack('<i',old)[0]+1)
        variants=[
            ('observation-register',site+2,b'\x3d',b'\x35'),
            ('observation-pointer',site+3,*displacement(site+3)),
            ('observation-length',site+8,struct.pack('<I',32),struct.pack('<I',31)),
            ('expected-root-register',site+14,b'\x15',b'\x1d'),
            ('expected-root-pointer',site+15,*displacement(site+15)),
            ('candidate-root-register',site+21,b'\x0d',b'\x05'),
            ('candidate-root-pointer',site+22,*displacement(site+22)),
            ('physical-bits-register',site+26,b'\x41',b'\x40'),
            ('physical-bits-value',site+28,struct.pack('<I',32),struct.pack('<I',31)),
            ('call-became-jump',called,b'\xe8',b'\xe9'),
            ('coordinator-call-target',called+1,*displacement(called+1)),
            ('coordinator-status-narrowed',returned,b'\x48',b'\x40'),
            ('coordinator-status-source',returned+2,b'\xc0',b'\xc9'),
            ('coordinator-branch-inverted',returned+4,b'\x85',b'\x84'),
            ('coordinator-fatal-target',returned+5,*displacement(returned+5)),
            ('paging-status-narrowed',previous,b'\x48',b'\x40'),
            ('paging-status-source',previous+2,b'\xc0',b'\xc9'),
            ('paging-branch-inverted',previous+4,b'\x85',b'\x84'),
            ('paging-fatal-target',previous+5,*displacement(previous+5))]
        storage=symbols['storage_prepare_arguments_site']
        for name,address in (('following-context-pointer',storage+1),('following-context-length',storage+6),
                ('following-runtime-pointer',storage+13),('following-runtime-length',storage+18),
                ('following-storage-call-target',symbols['storage_prepare_call_site']+1)):
            before=original(address,1);variants.append((name,address,before,bytes([before[0]^1])))
        assert len(variants)==24
        for name,address,before,after in variants:
            changed=patch_text(path,image,output,prefix+'-'+name+'.elf',address,before,after)
            pair=list(paths);pair[index]=changed
            reject(prefix+'-'+name,lambda:boundary_binding(*pair,symbols),
                   controls,'actual-paging-activation-and-storage-handoff-instructions')
    assert len(controls)-before_count==48


def symbol_controls(paths,symbols,controls):
    before_count=len(controls)
    names=('paging_activate_arguments_site','paging_cr3_reload_site','paging_activate_call_site',
        'paging_activate_call_return','paging_activate_guard_return','pic_mask_guard_return',
        'storage_prepare_arguments_site','paging_call_return','paging_call_site',
        'memory_start_call_site','paging_reload_state','pic_mask_state','stop_report_state',
        'pml4','fatal_status',owner.EXPORT,owner.RELOAD,owner.PIC)
    for name in names:
        changed=dict(symbols);changed[name]+=1
        reject('symbol-'+name,lambda:boundary_binding(*paths,changed),
               controls,'actual-original-symbols-and-continuous-boundaries')
    old=('paging_reload_arguments_site','paging_reload_call_site','paging_reload_call_return',
         'paging_cr3_reload_return','pic_mask_count_site','pic_mask_call_site','pic_mask_call_return')
    for name in old:
        changed=dict(symbols);changed[name]=symbols['paging_activate_call_site']
        reject('old-assembly-'+name,lambda:boundary_binding(*paths,changed),
               controls,'removed-direct-calls-and-assembly-publications')
    assert len(controls)-before_count==25


def physical_controls(symbols,loads,roots,output,controls):
    before_count=len(controls)
    def check(changed=symbols,segments=loads,resident=roots):
        return runtime.paging_activate_physical_views(changed,segments,resident)
    changed=dict(symbols);changed['pic_mask_state']+=1
    reject('physical-members-not-adjacent',lambda:check(changed),controls,'exact-original-composite-members')
    changed=dict(symbols);changed['stop_report_state']+=16
    reject('physical-composite-end',lambda:check(changed),controls,'exact-original-composite-members')
    changed=dict(symbols)
    for name in ('paging_reload_state','pic_mask_state','stop_report_state'):changed[name]+=1
    altered=copy.deepcopy(roots)
    for row in altered:
        if row['name'] in ('paging_reload_state','pic_mask_state'):row['start']+=1;row['end']+=1
    reject('physical-observation-unaligned',lambda:check(changed,resident=altered),controls,'original-root-alignment')
    changed=dict(symbols);changed['pml4']+=8;altered=copy.deepcopy(roots)
    for row in altered:
        if row['name']=='pml4':row['start']+=8;row['end']+=8
    reject('physical-page-root-unaligned',lambda:check(changed,resident=altered),controls,'original-root-alignment')
    changed=dict(symbols);changed['paging_reload_state']=symbols['pml4']+4096
    changed['pic_mask_state']=changed['paging_reload_state']+16
    changed['stop_report_state']=changed['paging_reload_state']+32
    altered=copy.deepcopy(roots)
    for row in altered:
        if row['name'] in ('paging_reload_state','pic_mask_state'):
            row['start']=changed[row['name']];row['end']=row['start']+16
    reject('physical-observation-overlaps-page-tables',lambda:check(changed,resident=altered),
           controls,'observation-disjoint-from-original-page-tables')
    changed=dict(symbols);changed['pml4']=0x600000;changed['__kernel_end']=0x700000
    altered=copy.deepcopy(roots)
    for row in altered:
        if row['name']=='pml4':row['start']=0x600000;row['end']=0x600000+24576
    segments=copy.deepcopy(loads)+[dict(physical=0x600000,memory_bytes=24576,flags=6)]
    reject('physical-page-root-outside-identity-window',
           lambda:check(changed,segments=segments,resident=altered),controls,'original-low-identity-page-table-root')
    for name,size in (('paging_reload_state',16),('pic_mask_state',16),('pml4',24576)):
        for bound,value in (('__kernel_start',symbols[name]+1),('__kernel_end',symbols[name]+size-1)):
            changed=dict(symbols);changed[bound]=value
            reject('physical-'+name+'-'+bound,lambda:check(changed),controls,'original-resident-image-containment')
        original=[row for row in roots if row['name']==name];assert len(original)==1
        altered=[copy.deepcopy(row) for row in roots if row['name']!=name]
        reject('resident-'+name+'-missing',lambda:check(resident=altered),controls,'original-resident-member-or-table')
        altered=copy.deepcopy(roots)+copy.deepcopy(original)
        reject('resident-'+name+'-duplicate',lambda:check(resident=altered),controls,'original-resident-member-or-table')
        altered=copy.deepcopy(roots)
        for row in altered:
            if row['name']==name:row['end']-=1;row['bytes']-=1
        reject('resident-'+name+'-truncated',lambda:check(resident=altered),controls,'original-resident-member-or-table')
    for name in ('paging_reload_state','pml4'):
        for stem,extent in STACKS:
            changed=dict(symbols);changed[stem+'_stack']=symbols[name]&~15
            changed[stem+'_top']=changed[stem+'_stack']+extent
            reject('physical-'+name+'-'+stem,lambda:check(changed),controls,'all-four-active-stacks-excluded')
    indices={index for name,size in (('paging_reload_state',32),('pml4',24576))
             for index,load in enumerate(loads)
             if load['physical']<=symbols[name]<symbols[name]+size<=load['physical']+load['memory_bytes']}
    assert len(indices)==1;index=indices.pop()
    altered=copy.deepcopy(loads);altered[index]['flags']=7
    reject('load-permissions',lambda:check(segments=altered),controls,'original-writable-load-permissions')
    altered=copy.deepcopy(loads);del altered[index]
    reject('load-missing',lambda:check(segments=altered),controls,'original-load-containment')
    altered=copy.deepcopy(loads)+[copy.deepcopy(loads[index])]
    reject('load-duplicate',lambda:check(segments=altered),controls,'original-load-containment')
    original=loads[index];split=symbols['pic_mask_state']
    assert original['physical']<split<original['physical']+original['memory_bytes']
    left,right=copy.deepcopy(original),copy.deepcopy(original)
    left['memory_bytes']=split-original['physical']
    right['physical']=split;right['memory_bytes']=original['physical']+original['memory_bytes']-split
    altered=copy.deepcopy(loads);altered[index:index+1]=[left,right]
    reject('composite-split-across-two-loads',lambda:check(segments=altered),
           controls,'one-load-contains-complete-borrowed-composite')
    assert len(controls)-before_count==33


def run(runtime_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-paging-activate-runtime-binding.v1',
        status='FAIL',runtime_report=owner.identity(runtime_report),native_executions=0,
        guest_executions=0,privileged_host_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report)
        current=built['native'];current_count=current['linked_object_count']
        assert current_count in (96,97,103,104,105,106)
        if current_count==106:
            from disk_init_fionbio_forward_binding_support import verify_current
            verify_current(built)
        layer=paging_activate_layer(current);owner.verify_build(layer)
        bootcall_inventory=None if current_count==96 else runtime.profile(built).native.metadata_inventory(current)
        expected_calls={96:29,97:36,103:39,104:41,105:43,106:44}[current_count]
        previous=owner.read_preserved_runtime(layer);part=layer['paging_activate']
        assert layer['linked_object_count']==len(layer['object_paths'])==96
        assert previous['linked_object_count']==95
        assert layer['object_paths'][:95]==previous['object_paths']
        assert layer['object_sha256'][:95]==previous['object_sha256']
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']
        assert layer['paging_activate_existing_objects_unchanged']==95
        assert part['new_native_object_count']==1 and part['component_native_object_count']==3
        assert part['ordinary_graphs_added']==0 and set(part['terminals'])=={owner.RELOAD,owner.PIC}
        provider_bindings=owner.verify_coordinator(part,previous)
        assert provider_bindings==layer['paging_activate_privileged_import_binding']
        physical=built['physical_binding'];symbols=physical['symbols']
        loads=physical['allocated_load_segments'];roots=physical['resident_roots']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        images=[runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images]==[64,32]
        binding=boundary_binding(*paths,symbols)
        assert binding==built['native_paging_activate_binding']
        assert binding['native_export']==owner.EXPORT and binding['provider_exports']==[owner.RELOAD,owner.PIC]
        assert binding['root_bytes']==[32] and binding['machine_argument_words']==5
        assert binding['status_bits']==64 and binding['physical_bits']==32
        assert binding['expected_root']==binding['candidate_root']==symbols['pml4']
        assert binding['argument_site']==symbols['paging_activate_arguments_site']
        assert [len(bytes.fromhex(binding[key])) for key in (
            'argument_bytes_hex','call_bytes_hex','status_guard_bytes_hex','paging_guard_bytes_hex')]==[32,5,9,9]
        for key in ('observation_counters_and_status_owned_by_hia','cr3_then_pic_order_owned_by_hia',
            'cr3_refusal_skips_pic','only_after_paging_success','before_device_context_initialization',
            'original_providers_preserved','exactly_two_adjacent_original_roots','boot_stack_proof_required'):
            assert binding[key] is True
        for key in ('assembly_observation_publications','atomic_live_update_claimed','smp_tlb_shootdown_claimed'):
            assert binding[key] is False
        assert symbols['paging_call_return']+9==symbols['paging_activate_arguments_site']==symbols['paging_cr3_reload_site']
        assert symbols['paging_activate_guard_return']==symbols['pic_mask_guard_return']==symbols['storage_prepare_arguments_site']
        assert symbols['memory_start_call_site']<symbols['paging_call_site']<symbols['paging_activate_call_site']<symbols['storage_prepare_call_site']
        views=runtime.paging_activate_physical_views(symbols,loads,roots)
        assert views==physical['native_paging_activate_containment']
        assert views['views']==physical['native_paging_activate_views']==[
            dict(name='observation',address=symbols['paging_reload_state'],bytes=32,readonly=False)]
        assert views['root_bytes']==[32] and views['observation_address']==symbols['paging_reload_state']
        assert views['composite_members']==[
            dict(name='paging_reload_state',offset=0,address=symbols['paging_reload_state'],bytes=16),
            dict(name='pic_mask_state',offset=16,address=symbols['pic_mask_state'],bytes=16)]
        assert views['composite_end']==symbols['stop_report_state']==symbols['paging_reload_state']+32
        assert views['composite_bytes']==32 and views['original_table_root_bytes']==24576
        assert views['scalar_targets']==[
            dict(name='expected_root',address=symbols['pml4'],bytes=4096),
            dict(name='candidate_root',address=symbols['pml4'],bytes=4096)]
        assert views['expected_root']==views['candidate_root']==symbols['pml4'] and views['physical_bits']==32
        for key in ('scalar_roots_intentionally_equal','observation_disjoint_from_page_tables',
            'exactly_two_adjacent_original_roots','one_writable_load_contains_composite',
            'all_four_active_stacks_excluded','original_resident_roots_unchanged'):
            assert views[key] is True
        assert views['new_resident_roots']==0
        executable=built['executable']['executable_binding']
        inventory=owner.select_inventory(layer,bootcall_inventory)
        metadata=inventory_support.bind_inventory(images[0],inventory)
        assert metadata==inventory_support.bind_inventory(images[1],inventory)
        assert metadata==executable['bootcall_metadata_inventory']==executable['stop_start_metadata_inventory_binding']
        assert metadata['kind']==inventory['kind']
        assert (metadata['native_object_count'],metadata['metadata_bytes'],metadata['caller_count'],metadata['provider_count'])==(current_count,2656,3,5)
        assert metadata['metadata_offsets']==[0,672,1664] and metadata['metadata_member_bytes']==[672,992,992]
        assert metadata['all_95_raw_objects_reread'] and metadata['all_96_raw_objects_reread']
        if current_count>=97:assert metadata['all_97_raw_objects_reread']
        if current_count in (103,104,105,106):assert metadata['all_103_raw_objects_reread']
        if current_count==106:
            assert metadata['kind']==inventory_support.FIONBIO_KIND
            assert metadata['all_106_raw_objects_reread'] and metadata['all_106_complete_original_texts_bound']
            assert metadata['complete_runtime_metadata_inventory']==executable['fionbio_complete_metadata_inventory']
            assert executable['fionbio_retained_current_prefix_objects']==105
        if current_count==105:
            assert metadata['kind']==inventory_support.NONBLOCK_KIND
            assert metadata['complete_runtime_metadata_inventory']==executable['nonblock_complete_metadata_inventory']
            assert executable['nonblock_retained_current_prefix_objects']==104
            assert executable['nonblock_complete_added_metadata_bound'] is True
        assert not metadata['original_whole_section_observer_executed']
        assert not metadata['mixed_profile_native_prelink_gate_claimed']
        assert executable['stop_start_contract_binding'] is None
        assert executable['stop_start_contract_binding_kind']==inventory['kind']
        assert not executable['stop_start_original_whole_section_observer_executed']
        assert not executable['stop_start_strict_single_caller_metadata_preserved']
        assert not executable['activation_start_explicit_two_caller_metadata_inventory']
        assert executable['activation_start_preserved_two_caller_metadata_prefix_bound']
        assert executable['activation_start_metadata_inventory_kind']==inventory['kind']
        assert executable['paging_activate_explicit_three_caller_metadata_inventory']
        assert executable['paging_activate_strict96_object_inventory'] is (current_count==96)
        assert executable['paging_activate_preserved96_object_prefix_bound']
        assert executable['paging_activate_metadata_inventory_kind']==inventory['kind']
        texts=[owner.paging_activate_text_binding(layer,image,bootcall_inventory=bootcall_inventory) for image in images]
        assert texts[0]==texts[1]==executable['paging_activate_text'];native_text=texts[0]
        assert native_text[owner.EXPORT]['metadata_offset']==1664 and native_text[owner.EXPORT]['metadata_bytes']==992
        assert native_text[owner.EXPORT]['text_bytes']==3124
        assert [row['target'] for row in native_text[owner.EXPORT]['relocations']]==[owner.RELOAD,owner.PIC]
        for image in executable['images']:
            assert len(image['native'])==current_count
            for name,row in native_text.items():assert [native for native in image['native'] if name in native['exports']]==[row]
        proof=built['boot_stack_proof']
        assert proof['status']=='PASS' and proof['candidate_only'] is False
        assert proof['native_regions']==current_count and proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==65536
        assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=65536
        assert proof['all_reachable_direct_calls_analyzed'] and proof['interrupt_flag_cannot_be_enabled_before_handoff']
        graph=native_paging_graph(proof,symbols,native_text)
        calls=runtime.call_binding(*paths,symbols);assert len(calls)==expected_calls
        counts=Counter(row['target_symbol'] for row in calls.values())
        assert counts==Counter(runtime.profile(built).CALLS.values()) and counts[owner.EXPORT]==1
        assert not {owner.RELOAD,owner.PIC}&set(counts)
        controls=[]
        predecessor_controls(layer,previous,output,controls)
        assert metadata_controls(layer,previous,paths,images,output,controls,bootcall_inventory=bootcall_inventory)==metadata
        instruction_controls(paths,images,symbols,output,controls)
        symbol_controls(paths,symbols,controls)
        physical_controls(symbols,loads,roots,output,controls)
        assert len(controls)==len({row['name'] for row in controls})==EXPECTED_CONTROLS
        assert owner.identity(runtime_report)==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for path,digest in zip(current['object_paths'],current['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(runtime.ROOT/name)==receipt
        report.update(status='PASS',native_object_count=96,preserved_predecessor_objects=95,
            current_native_object_count=current_count,preserved96_native_call_sites=29,
            rejected_controls=len(controls),controls=controls,controls_by_stage=dict(Counter(row['stage'] for row in controls)),
            transport=binding,physical=views,native_text=native_text,native_paging_graph=graph,
            original_privileged_import_binding=provider_bindings,bootcall_metadata_inventory=metadata,
            bootcall_metadata_bytes=2656,bootcall_metadata_callers=3,metadata_offsets=[0,672,1664],
            actual_all_native_call_sites=expected_calls,paging_activate_export_stack_bytes=2624,
            original_reload_export_stack_bytes=1360,original_pic_export_stack_bytes=960,
            paging_reachable_native_functions=8,component_report=layer['paging_activate_report'],
            native_paging_source=part['binding']['source'],ordinary_graphs_added=0,
            original_providers_reused_once_each=True,mixed_profile_native_prelink_gate_claimed=False,
            explicit_three_caller_inventory_required=True,default_strict95_metadata_preserved=True,
            explicit_ordinary_tail_inventory_required=current_count>=97,explicit_tls_inventory_required=current_count in (103,104,105,106),default_strict96_metadata_preserved=True,
            default_strict94_observer_preserved=True,full_u64_status_transport_bound=True,
            cr3_then_pic_order_owned_by_hia=True,borrowed_original_observation_bytes=32,
            borrowed_original_observation_members=2,new_resident_roots=0,
            all_original_objects_reread=True,copied_image_instruction_and_metadata_controls_bypass_image_receipt=True,
            privileged_terminal_executions=0,changed_images_executed=0,
            boot_stack_proof={key:proof[key] for key in (
                'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
                'minimum_capacity_multiple','additional_reserve_bytes','native_regions')})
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
        'bootcall_metadata_bytes','paging_activate_export_stack_bytes','guest_executions')}))


if __name__=='__main__':main()

