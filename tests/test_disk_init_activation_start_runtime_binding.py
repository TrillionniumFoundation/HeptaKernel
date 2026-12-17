#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind actual activation transport and the exact two-caller bootcall inventory.

Controls inspect changed ELF bytes, raw object contracts, retained inventories
and physical views directly. They do not execute privileged terminals or grant
guest qualification. The original strict single-caller observer is preserved.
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
    raise SystemExit('Activation-start runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_activation_start_runtime_build_support as owner
import disk_init_bootcall_runtime_binding_support as inventory_support
from test_disk_init_stop_start_runtime_binding import (
    patch_file,patch_text,section_header_field,reject,STACKS)

EXPECTED_CONTROLS=151


def activation_start_layer(current):
    """Select the original 95-object owner under explicit paging96."""
    if current['schema']=='heptakernel.disk-init-fionbio-runtime-native-build.v1':
        from disk_init_fionbio_forward_binding_support import read_preserved_nonblock
        return activation_start_layer(read_preserved_nonblock(current))
    if current['schema']=='heptakernel.disk-init-nonblock-runtime-native-build.v1':
        import disk_init_nonblock_runtime_build_support as current_owner
        previous=current_owner.read_preserved_runtime(current)
        assert previous['linked_object_count']==104
        assert current['object_paths'][:104]==previous['object_paths']
        assert current['object_sha256'][:104]==previous['object_sha256']
        return activation_start_layer(previous)
    if current['schema']=='heptakernel.disk-init-tls-get-runtime-native-build.v1':
        import disk_init_tls_get_runtime_build_support as current_owner
        previous=current_owner.read_preserved_runtime(current)
        assert previous['linked_object_count']==103
        return activation_start_layer(previous)
    if current['schema']==owner.SCHEMA:return current
    assert current['schema'] in ('heptakernel.disk-init-paging-activate-runtime-native-build.v1',
        'heptakernel.disk-init-boot-observe-runtime-native-build.v1',
        'heptakernel.disk-init-tls-frame-runtime-native-build.v1')
    receipt=current['preserved_activation_start_runtime_report']
    path=Path(receipt['path']).resolve();raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=owner.sha(raw))
    layer=json.loads(raw)
    assert layer['schema']==owner.SCHEMA and layer['status']=='COMPILED'
    assert layer['linked_object_count']==95
    return layer


def boundary_binding(linked,image,symbols):
    runtime.call_binding(linked,image,symbols)
    return runtime.activation_start_binding(linked,image,symbols)


def native_activation_graph(proof,symbols,native_text):
    """Close the actual boot export over its two complete retained providers."""
    functions={row['start']:row for row in proof['functions'] if row['mode']=='native'}
    spans=[(row['text_base'],row['text_base']+row['text_bytes']) for row in native_text.values()]
    reached,pending=set(),[symbols[owner.EXPORT]]
    while pending:
        address=pending.pop()
        if address in reached:continue
        assert address in functions and sum(first<=address<last for first,last in spans)==1
        reached.add(address)
        pending.extend(call['target'] for call in functions[address]['calls'])
    assert len(reached)==8 and {symbols[owner.IDT],symbols[owner.TSS]}<=reached
    assert functions[symbols[owner.EXPORT]]['bytes']==2272
    provider_stack={owner.IDT:1040,owner.TSS:992}
    for name,bound in provider_stack.items():assert functions[symbols[name]]['bytes']==bound
    callers=[call for row in proof['functions'] for call in row['calls']
             if call['target']==symbols[owner.EXPORT]]
    assert len(callers)==1 and callers[0]['address']==symbols['activation_start_call_site']
    call=callers[0]
    assert call['caller_debt']==0 and call['bound']==8+2272==2280
    caller=native_text[owner.EXPORT]
    cross=[entry for address in reached
           if caller['text_base']<=address<caller['text_base']+caller['text_bytes']
           for entry in functions[address]['calls']
           if not caller['text_base']<=entry['target']<caller['text_base']+caller['text_bytes']]
    assert Counter(entry['target'] for entry in cross)==Counter([symbols[owner.IDT],symbols[owner.TSS]])
    return dict(reachable_native_functions=8,export_stack_bytes=2272,
        provider_stack_bytes=provider_stack,direct_call=call,
        caller_and_providers_closed=True,only_two_declared_privileged_imports=True,
        native_calls_executed=0)


def metadata_controls(layer,previous,paths,images,output,controls,*,bootcall_inventory=None):
    """Preserve 64 controls over the original pair within the explicit inventory."""
    before_count=len(controls)
    inventory=owner.select_inventory(layer,bootcall_inventory)
    observed=inventory_support.bind_inventory(images[0],inventory)
    assert observed==inventory_support.bind_inventory(images[1],inventory)
    callers={name:observed['callers'][name] for name in (inventory_support.STOP,owner.EXPORT)}
    rows={**callers,**{name:observed['providers'][name] for name in (inventory_support.REPORT,owner.IDT,owner.TSS)}}
    metadata_size=observed['metadata_bytes']
    for path,image in zip(paths,images,strict=True):
        prefix=str(image['bits']);raw=path.read_bytes()
        for name,row in rows.items():
            address=row['text_base'];text=image['sections']['.text']
            at=text['offset']+address-text['address'];before=raw[at:at+1]
            changed=patch_text(path,image,output,prefix+'-text-'+name+'.elf',
                               address,before,bytes([before[0]^1]))
            reject(prefix+'-whole-text-'+name,
                lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                controls,'whole-original-caller-and-provider-text')
        for name,row in callers.items():
            for index,relocation in enumerate(row['relocations']):
                changed=patch_text(path,image,output,prefix+'-relocation-'+name+'-'+str(index)+'.elf',
                    row['text_base']+relocation['offset'],struct.pack('<i',relocation['displacement']),
                    struct.pack('<i',relocation['displacement']+1))
                reject(prefix+'-relocation-'+name+'-'+str(index),
                    lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                    controls,'only-declared-full-import-relocations')
        metadata=image['sections']['.hia.babi']
        for member in observed['metadata_members'][:2]:
            stem=prefix+'-'+member['name']
            for label,offset in (
                    ('magic',0),('record-count',16),('record-contract',32+312),
                    ('last-record-name',32+(member['record_count']-1)*320+168)):
                at=metadata['offset']+member['metadata_offset']+offset
                before=raw[at:at+1]
                changed=patch_file(path,output,stem+'-'+label+'.elf',at,before,bytes([before[0]^1]))
                reject(stem+'-'+label,
                    lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                    controls,'both-original-bootcall-metadata-blocks')
        for label,field,value in (
                ('type','type',8),('flags','flags',2),('alignment','alignment',1),
                ('unknown-tail','size',metadata_size+8),('truncated-tail','size',metadata_size-8)):
            offset,encoding,old=section_header_field(raw,image,metadata,field)
            changed=patch_file(path,output,prefix+'-metadata-'+label+'.elf',offset,
                               struct.pack(encoding,old),struct.pack(encoding,value))
            reject(prefix+'-metadata-'+label,
                lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                controls,'whole-section-header-and-exact-extent')
        data=metadata['data'];assert len(data)==metadata_size
        for label,altered in (
                ('metadata-member-order',data[672:1664]+data[:672]+data[1664:]),
                ('metadata-duplicate-stop',data[:672]+data[:672]+data[1344:])):
            changed=patch_file(path,output,prefix+'-'+label+'.elf',metadata['offset'],data,altered)
            reject(prefix+'-'+label,
                lambda:inventory_support.bind_inventory(runtime.elf(changed.read_bytes()),inventory),
                controls,'ordered-unique-metadata-members')
        reject(prefix+'-legacy-single-caller-mode',
            lambda:owner.base.stop_start_text_binding(previous,image),controls,
            'default-strict-single-caller-preserved')

    # Raw original contracts are inspected directly, before any object digest
    # check can conceal a weakened effect/type/call-count declaration.
    caller=Path(layer['activation_start']['caller']['path']);raw=caller.read_bytes()
    parsed=owner.object_elf(raw);metadata=parsed['sections']['.hia.babi']
    positions={}
    for index in range(3):
        at=32+index*320
        length=struct.unpack_from('<Q',metadata['data'],at+8)[0]
        positions[metadata['data'][at+168:at+168+length].decode()]=at
    variants=(
        ('observation-became-readonly',positions[owner.EXPORT]+40,6),
        ('selector-became-u64',positions[owner.EXPORT]+56,1),
        ('idt-scalar-became-u16',positions[owner.IDT]+40,10),
        ('tss-effects-weakened',positions[owner.TSS]+32,8),
        ('idt-call-count-zero',positions[owner.IDT]+304,0),
        ('tss-symbol-references-idt',positions[owner.TSS]+296,3))
    for name,offset,value in variants:
        at=metadata['offset']+offset
        changed=patch_file(caller,output,name+'.o',at,raw[at:at+8],struct.pack('<Q',value))
        reject(name,lambda:owner.component.contract.inspect_object(changed.read_bytes(),
            imports=owner.component.IMPORTS,exports=owner.component.EXPORTS),
            controls,'original-object-authorized-bootcall-signatures')

    def altered_inventory(label,changed):
        reject(label,lambda:inventory_support.bind_inventory(images[0],changed),
               controls,'unique-complete-original-object-inventory')
    changed=copy.deepcopy(inventory)
    changed['object_paths'].pop();changed['object_sha256'].pop()
    altered_inventory('inventory-missing-last-object',changed)
    changed=copy.deepcopy(inventory)
    changed['object_paths'].append(changed['object_paths'][0])
    changed['object_sha256'].append(changed['object_sha256'][0])
    altered_inventory('inventory-extra-object',changed)
    changed=copy.deepcopy(inventory)
    changed['object_paths'][0]=changed['object_paths'][1]
    changed['object_sha256'][0]=changed['object_sha256'][1]
    altered_inventory('inventory-duplicate-path',changed)
    changed=copy.deepcopy(inventory);changed['object_sha256'][0]='0'*64
    altered_inventory('inventory-raw-object-digest',changed)
    changed=copy.deepcopy(inventory);changed['callers'].reverse()
    altered_inventory('inventory-caller-declaration-order',changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):changed[key][-2:]=reversed(changed[key][-2:])
    altered_inventory('inventory-caller-object-order',changed)
    changed=copy.deepcopy(inventory)
    changed['callers'][1]['exports'][owner.EXPORT]=([7,1,1],1,30,0)
    altered_inventory('inventory-authored-selector-signature',changed)
    for label,original in (
            ('duplicate-provider',Path(observed['providers'][owner.IDT]['path'])),
            ('third-metadata-owner',caller)):
        extra=output/(label+'.o');extra.write_bytes(original.read_bytes())
        changed=copy.deepcopy(inventory)
        changed['object_paths'][0]=str(extra);changed['object_sha256'][0]=owner.sha(extra.read_bytes())
        altered_inventory('inventory-'+label,changed)
    changed=copy.deepcopy(inventory)
    for key in ('object_paths','object_sha256'):
        changed[key][0],changed[key][1]=changed[key][1],changed[key][0]
    reject('inventory-retained94-prefix-order',
        lambda:owner.base.stop_start_text_binding(previous,images[0],bootcall_inventory=changed),
        controls,'exact-retained94-prefix')
    assert len(controls)-before_count==64
    return observed


def instruction_controls(paths,images,symbols,output,controls):
    """Mutate actual ABI, HIA descriptor publication, full status and IDTR."""
    before_count=len(controls)
    for index,(path,image) in enumerate(zip(paths,images,strict=True)):
        prefix=str(image['bits']);site=symbols['activation_start_arguments_site']
        call=symbols['activation_start_call_site'];returned=symbols['activation_start_call_return']
        descriptor=symbols['descriptors_call_return'];text=image['sections']['.text']
        descriptor_guard=symbols['descriptor_status_observe_call_return']
        def original(address,size):
            at=address-text['address'];assert 0<=at<at+size<=len(text['data'])
            return text['data'][at:at+size]
        def displacement(address):
            old=original(address,4)
            return old,struct.pack('<i',struct.unpack('<i',old)[0]+1)
        variants=[
            ('observation-register',site+2,b'\x3d',b'\x35'),
            ('observation-pointer',site+3,*displacement(site+3)),
            ('observation-length',site+8,struct.pack('<I',32),struct.pack('<I',31)),
            ('idtr-register',site+14,b'\x15',b'\x1d'),
            ('idtr-pointer',site+15,*displacement(site+15)),
            ('selector-value',site+20,struct.pack('<I',32),struct.pack('<I',33)),
            ('selector-register',site+19,b'\xb9',b'\xb8'),
            ('call-became-jump',call,b'\xe8',b'\xe9'),
            ('activation-call-target',call+1,*displacement(call+1)),
            ('full-status-narrowed',returned,b'\x48',b'\x40'),
            ('full-status-source',returned+2,b'\xc0',b'\xc9'),
            ('status-branch-inverted',returned+4,b'\x85',b'\x84'),
            ('status-fatal-target',returned+5,*displacement(returned+5)),
            ('descriptor-zero-extension',descriptor+1,b'\xc1',b'\xc9'),
            ('descriptor-status-save-width',descriptor_guard,b'\x48',b'\x40'),
            ('descriptor-status-destination',descriptor+5,*displacement(descriptor+5)),
            ('descriptor-branch-inverted',descriptor_guard+4,b'\x85',b'\x84'),
            ('descriptor-fatal-target',descriptor_guard+5,*displacement(descriptor_guard+5))]
        for name,address,before,after in variants:
            changed=patch_text(path,image,output,prefix+'-'+name+'.elf',address,before,after)
            pair=list(paths);pair[index]=changed
            reject(prefix+'-'+name,lambda:boundary_binding(*pair,symbols),
                   controls,'actual-activation-and-preceding-descriptor-instructions')
        rodata=image['sections']['.rodata']
        at=rodata['offset']+symbols['idt_ptr']-rodata['address']
        for name,offset,before,after in (
                ('idtr-limit',0,struct.pack('<H',4095),struct.pack('<H',4094)),
                ('idtr-base',2,struct.pack('<Q',symbols['idt']),struct.pack('<Q',symbols['idt']+8))):
            changed=patch_file(path,output,prefix+'-'+name+'.elf',at+offset,before,after)
            pair=list(paths);pair[index]=changed
            reject(prefix+'-'+name,lambda:boundary_binding(*pair,symbols),
                   controls,'original-readonly-idtr-scalar')
    assert len(controls)-before_count==40


def symbol_controls(paths,symbols,controls):
    before_count=len(controls)
    names=('descriptors_call_return','descriptor_activate_site','activation_start_arguments_site',
        'activation_start_call_site','activation_start_call_return','activation_start_guard_return',
        'descriptor_activate_return','memory_rsp_capture_site','activation_state','idt_ptr','idt',
        'descriptor_state','fatal_status',owner.EXPORT)
    for name in names:
        changed=dict(symbols);changed[name]+=1
        reject('symbol-'+name,lambda:boundary_binding(*paths,changed),
               controls,'continuous-original-success-handoff-and-symbols')
    for name in ('idt_activate_call_site','tss_activate_call_site'):
        changed=dict(symbols);changed[name]=symbols['activation_start_call_site']
        reject('old-direct-call-'+name,lambda:boundary_binding(*paths,changed),
               controls,'removed-direct-assembly-provider-calls')
    assert len(controls)-before_count==16


def physical_controls(symbols,loads,roots,output,controls):
    before_count=len(controls)
    def check(changed=symbols,segments=loads,resident=roots):
        return runtime.activation_start_physical_views(changed,segments,resident)
    changed=dict(symbols);changed['activation_state']=symbols['idt_ptr']
    reject('physical-root-overlap',lambda:check(changed),controls,'disjoint-observation-and-idtr')
    changed=dict(symbols);changed['idt_ptr']+=1
    adjusted=copy.deepcopy(roots)
    for row in adjusted:
        if row['name']=='idt_ptr':row['start']+=1;row['end']+=1
    reject('physical-idtr-unaligned',lambda:check(changed,resident=adjusted),controls,'original-descriptor-scalar-layout')
    changed=dict(symbols);changed['idt']+=1;changed['tss']+=1
    reject('physical-idt-unaligned',lambda:check(changed),controls,'original-descriptor-table-layout')
    changed=dict(symbols);changed['tss']+=8
    reject('physical-tss-offset',lambda:check(changed),controls,'original-descriptor-table-layout')
    for name,size in (('activation_state',32),('idt_ptr',10)):
        for bound,value in (('__kernel_start',symbols[name]+1),('__kernel_end',symbols[name]+size-1)):
            changed=dict(symbols);changed[bound]=value
            reject('physical-'+name+'-'+bound,lambda:check(changed),controls,'resident-image-containment')
        for stem,extent in STACKS:
            changed=dict(symbols);changed[stem+'_stack']=symbols[name]&~15
            changed[stem+'_top']=changed[stem+'_stack']+extent
            reject('physical-'+name+'-'+stem,lambda:check(changed),controls,'all-four-active-stacks-excluded')
        original=[row for row in roots if row['name']==name];assert len(original)==1
        altered=[copy.deepcopy(row) for row in roots if row['name']!=name]
        reject('resident-'+name+'-missing',lambda:check(resident=altered),controls,'original-resident-root')
        altered=copy.deepcopy(roots)+copy.deepcopy(original)
        reject('resident-'+name+'-duplicate',lambda:check(resident=altered),controls,'original-resident-root')
        altered=copy.deepcopy(roots)
        for row in altered:
            if row['name']==name:row['end']-=1;row['bytes']-=1
        reject('resident-'+name+'-truncated',lambda:check(resident=altered),controls,'original-resident-root')
        indices=[index for index,load in enumerate(loads)
                 if load['physical']<=symbols[name]<symbols[name]+size<=load['physical']+load['memory_bytes']]
        assert len(indices)==1;index=indices[0]
        altered=copy.deepcopy(loads);altered[index]['flags']=7 if name=='activation_state' else 6
        reject('load-'+name+'-permissions',lambda:check(segments=altered),controls,'actual-load-permissions')
        altered=copy.deepcopy(loads);del altered[index]
        reject('load-'+name+'-missing',lambda:check(segments=altered),controls,'actual-load-containment')
        altered=copy.deepcopy(loads)+[copy.deepcopy(loads[index])]
        reject('load-'+name+'-duplicate',lambda:check(segments=altered),controls,'actual-load-containment')
    assert len(controls)-before_count==28


def predecessor_controls(layer,previous,output,controls):
    before_count=len(controls)
    changed=copy.deepcopy(layer);changed['preserved_stop_start_runtime_report']['sha256']='0'*64
    reject('predecessor-receipt-sha',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved-predecessor-custody')
    changed=copy.deepcopy(layer);changed['preserved_stop_start_runtime_native']=previous
    reject('predecessor-embedded-substitution',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved-predecessor-custody')
    changed=copy.deepcopy(layer);moved=output/'moved-predecessor.json'
    moved.write_bytes(Path(layer['preserved_stop_start_runtime_report']['path']).read_bytes())
    changed['preserved_stop_start_runtime_report']=owner.identity(moved)
    reject('predecessor-path-substitution',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved-predecessor-custody')
    assert len(controls)-before_count==3


def run(runtime_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-activation-start-runtime-binding.v1',
        status='FAIL',runtime_report=owner.identity(runtime_report),native_executions=0,
        guest_executions=0,privileged_host_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report)
        current=built['native'];current_count=current['linked_object_count']
        assert current_count in (95,96,97,103,104,105,106)
        if current_count==106:
            from disk_init_fionbio_forward_binding_support import verify_current
            verify_current(built)
        layer=activation_start_layer(current);owner.verify_build(layer)
        bootcall_inventory=None if current_count==95 else runtime.profile(built).native.metadata_inventory(current)
        inventory=owner.select_inventory(layer,bootcall_inventory)
        metadata_size,caller_count,provider_count=(1664,2,3) if current_count==95 else (2656,3,5)
        expected_calls={95:30,96:29,97:36,103:39,104:41,105:43,106:44}[current_count]
        previous=owner.read_preserved_runtime(layer);part=layer['activation_start']
        assert layer['linked_object_count']==len(layer['object_paths'])==95
        assert previous['linked_object_count']==94
        assert layer['object_paths'][:94]==previous['object_paths']
        assert layer['object_sha256'][:94]==previous['object_sha256']
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']
        assert layer['activation_start_existing_objects_unchanged']==94
        assert part['new_native_object_count']==1 and part['component_native_object_count']==3
        assert part['ordinary_graphs_added']==0 and set(part['terminals'])=={owner.IDT,owner.TSS}
        provider_bindings=owner.verify_coordinator(part,previous)
        assert provider_bindings==layer['activation_start_privileged_import_binding']
        physical=built['physical_binding'];symbols=physical['symbols']
        loads=physical['allocated_load_segments'];roots=physical['resident_roots']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        images=[runtime.elf(path.read_bytes()) for path in paths]
        binding=boundary_binding(*paths,symbols)
        assert binding==built['native_activation_start_binding']
        assert binding['native_export']==owner.EXPORT and binding['provider_exports']==[owner.IDT,owner.TSS]
        assert binding['root_bytes']==[32] and binding['machine_argument_words']==4
        assert (binding['activation_result_bits'],binding['selector_bits'],binding['selector'])==(64,16,32)
        assert [len(bytes.fromhex(binding[key])) for key in (
            'argument_bytes_hex','call_bytes_hex','status_guard_bytes_hex','descriptor_guard_bytes_hex')]==[24,5,9,33]
        assert binding['descriptor_status_owned_by_hia'] and binding['descriptor_provider_result_bits']==32
        descriptor_observation=runtime.boot_observe_site_binding(*paths,symbols,'descriptor_status')
        assert binding['descriptor_status_observation']==descriptor_observation
        assert descriptor_observation['value_kind']=='provider-u32-zero-extended'
        assert descriptor_observation['value_capture_bytes_hex']=='89c1'
        for key in ('observation_counters_and_status_owned_by_hia','original_idtr_scalar_preserved',
            'idt_then_tss_order_owned_by_hia','idt_refusal_skips_tss','only_after_descriptor_success',
            'before_memory_admission','boot_stack_proof_required','original_providers_preserved'):
            assert binding[key] is True
        assert not binding['assembly_observation_publications'] and not binding['atomic_live_update_claimed']
        assert symbols['descriptors_call_return']<symbols['activation_start_call_site']<symbols['memory_call_site']
        assert symbols['activation_start_guard_return']==symbols['memory_rsp_capture_site']
        views=runtime.activation_start_physical_views(symbols,loads,roots)
        assert views==physical['native_activation_start_containment']
        assert views['views']==physical['native_activation_start_views']
        assert views['views']==[dict(name='observation',address=symbols['activation_state'],bytes=32,readonly=False)]
        assert views['scalar_targets']==[dict(name='idtr',address=symbols['idt_ptr'],bytes=10,readonly=True)]
        assert views['root_bytes']==[32] and views['tss_selector']==32
        assert views['roots_pairwise_disjoint'] and views['all_four_active_stacks_excluded']
        assert views['original_resident_roots_unchanged'] and views['new_resident_roots']==0
        executable=built['executable']['executable_binding']
        metadata=inventory_support.bind_inventory(images[0],inventory)
        assert metadata==inventory_support.bind_inventory(images[1],inventory)
        assert metadata==executable['bootcall_metadata_inventory']==executable['stop_start_metadata_inventory_binding']
        assert executable['stop_start_contract_binding'] is None
        assert executable['stop_start_contract_binding_kind']==metadata['kind']
        assert not executable['stop_start_original_whole_section_observer_executed']
        assert not executable['stop_start_strict_single_caller_metadata_preserved']
        texts=[owner.activation_start_text_binding(layer,image,bootcall_inventory=bootcall_inventory) for image in images]
        assert texts[0]==texts[1]==executable['activation_start_text'];native_text=texts[0]
        assert (metadata['metadata_bytes'],metadata['caller_count'],metadata['provider_count'])==(metadata_size,caller_count,provider_count)
        assert metadata['metadata_offsets']==([0,672] if current_count==95 else [0,672,1664])
        assert metadata['metadata_member_bytes']==([672,992] if current_count==95 else [672,992,992])
        assert metadata['native_object_count']==current_count and metadata['all_95_raw_objects_reread']
        if current_count>=96:assert metadata['all_96_raw_objects_reread']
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
        assert executable['activation_start_explicit_two_caller_metadata_inventory'] is (current_count==95)
        assert executable['activation_start_preserved_two_caller_metadata_prefix_bound'] is True
        assert not metadata['original_whole_section_observer_executed']
        assert not metadata['mixed_profile_native_prelink_gate_claimed']
        for image in executable['images']:
            assert len(image['native'])==current_count
            for name,row in native_text.items():
                assert [native for native in image['native'] if name in native['exports']]==[row]
        proof=built['boot_stack_proof']
        assert proof['status']=='PASS' and proof['candidate_only'] is False
        assert proof['native_regions']==current_count and proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==65536
        assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=65536
        assert proof['all_reachable_direct_calls_analyzed']
        assert proof['interrupt_flag_cannot_be_enabled_before_handoff']
        graph=native_activation_graph(proof,symbols,native_text)
        calls=runtime.call_binding(*paths,symbols)
        assert len(calls)==expected_calls
        counts=Counter(row['target_symbol'] for row in calls.values())
        assert counts==Counter(runtime.profile(built).CALLS.values()) and counts[owner.EXPORT]==1
        assert not {owner.IDT,owner.TSS}&set(counts)
        controls=[]
        predecessor_controls(layer,previous,output,controls)
        assert metadata_controls(layer,previous,paths,images,output,controls,bootcall_inventory=bootcall_inventory)==metadata
        instruction_controls(paths,images,symbols,output,controls)
        symbol_controls(paths,symbols,controls)
        physical_controls(symbols,loads,roots,output,controls)
        assert len(controls)==len({row['name'] for row in controls})==EXPECTED_CONTROLS
        assert owner.identity(runtime_report)==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):
            assert owner.identity(path)==built['executable'][key]
        for path,digest in zip(current['object_paths'],current['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(runtime.ROOT/name)==receipt
        report.update(status='PASS',native_object_count=95,preserved_predecessor_objects=94,
            current_native_object_count=current_count,
            rejected_controls=len(controls),controls=controls,controls_by_stage=dict(Counter(row['stage'] for row in controls)),
            transport=binding,physical=views,native_text=native_text,native_activation_graph=graph,
            original_privileged_import_binding=provider_bindings,bootcall_metadata_inventory=metadata,
            bootcall_metadata_bytes=metadata_size,bootcall_metadata_callers=caller_count,metadata_offsets=metadata['metadata_offsets'],
            preserved95_metadata_bytes=1664,preserved95_metadata_callers=2,preserved95_native_call_sites=30,
            actual_all_native_call_sites=expected_calls,activation_start_export_stack_bytes=2272,
            original_idt_export_stack_bytes=1040,original_tss_export_stack_bytes=992,
            activation_reachable_native_functions=8,component_report=layer['activation_start_report'],
            native_activation_source=part['binding']['source'],ordinary_graphs_added=0,
            original_providers_reused_once_each=True,mixed_profile_native_prelink_gate_claimed=False,
            explicit_two_caller_inventory_required=current_count==95,
            preserved95_two_caller_metadata_prefix_required=True,
            explicit_three_caller_inventory_required=current_count>=96,
            explicit_ordinary_tail_inventory_required=current_count>=97,explicit_tls_inventory_required=current_count in (103,104,105,106),default_single_caller_observer_preserved=True,
            descriptor_status_publication_kind='hia-boot-observe-v1',descriptor_u32_result_zero_extension_bound=True,
            full_u64_status_transport_bound=True,idt_then_tss_order_owned_by_hia=True,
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
        'bootcall_metadata_bytes','activation_start_export_stack_bytes','guest_executions')}))


if __name__=='__main__':main()

