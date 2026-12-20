#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind five production observation calls and two retained HIA publications.

Changed image controls reach the instruction, object, metadata and physical
binders directly. No changed image is executed. All 99 predecessor objects,
three privileged metadata owners and four existing stack proofs remain bound.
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
import disk_init_boot_observe_transport_binding as transport

STAGES={name:(root,size,event,capture.hex(),kind)
        for name,(root,size,event,capture,kind) in transport.STAGES.items()}
ROOTS=transport.ROOTS
STACKS=(('boot',65536),('fault',16384),('syscall',262144),('irq',262144))
EXPECTED_CONTROLS=322


def reject(name,action,controls,stage):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',stage=stage,
                             exception=type(error).__name__,executed=False))
    else:raise AssertionError(('changed boot-observe binding accepted',name))


def patch_file(path,output,name,offset,old,new):
    raw=bytearray(path.read_bytes());assert len(old)==len(new) and raw[offset:offset+len(old)]==old
    raw[offset:offset+len(old)]=new;target=output/name;target.write_bytes(raw);return target


def patch_text(path,image,output,name,address,old,new):
    section=image['sections']['.text'];offset=section['offset']+address-section['address']
    assert section['offset']<=offset<offset+len(old)<=section['offset']+section['size']
    return patch_file(path,output,name,offset,old,new)


def section_header_field(raw,image,section,field):
    if image['bits']==64:
        first=struct.unpack_from('<Q',raw,40)[0];stride=struct.unpack_from('<H',raw,58)[0]
        fields=dict(type=(4,'<I'),flags=(8,'<Q'),size=(32,'<Q'),alignment=(48,'<Q'))
    else:
        assert image['bits']==32
        first=struct.unpack_from('<I',raw,32)[0];stride=struct.unpack_from('<H',raw,46)[0]
        fields=dict(type=(4,'<I'),flags=(8,'<I'),size=(20,'<I'),alignment=(32,'<I'))
    relative,encoding=fields[field];offset=first+section['index']*stride+relative
    value=struct.unpack_from(encoding,raw,offset)[0];assert value==section[field]
    return offset,encoding,value


def symbol_entry_field(raw,image,name,field):
    table=image['sections']['.symtab'];strings=image['sections']['.strtab']['data']
    if image['bits']==64:
        stride=24;fields=dict(value=(8,'<Q'),size=(16,'<Q'),info=(4,'<B'),other=(5,'<B'))
    else:
        assert image['bits']==32
        stride=16;fields=dict(value=(4,'<I'),size=(8,'<I'),info=(12,'<B'),other=(13,'<B'))
    assert table['size']%stride==0;matches=[]
    for offset in range(table['offset'],table['offset']+table['size'],stride):
        index=struct.unpack_from('<I',raw,offset)[0];end=strings.index(b'\0',index)
        if strings[index:end].decode()==name:matches.append(offset)
    assert len(matches)==1
    relative,encoding=fields[field];offset=matches[0]+relative
    value=struct.unpack_from(encoding,raw,offset)[0];assert value==image['symbols'][name][field]
    return offset,encoding,value


def boundary_binding(linked,image,symbols):
    runtime.call_binding(linked,image,symbols)
    observed=runtime.boot_observe_binding(linked,image,symbols)
    runtime.activation_start_binding(linked,image,symbols)
    runtime.memory_admit_binding(linked,image,symbols)
    runtime.loader_alias_retire_binding(linked,image,symbols)
    runtime.timer_binding(linked,image,symbols)
    runtime.boot_progress_binding(linked,image,symbols)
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
                       controls,'five-actual-capture-arguments-calls-and-full-status-guards')

        prior_variants=[
            ('pages-success-width','loader_alias_retire_count',symbols['pages_call_return'],b'\x48',b'\x40'),
            ('setup-success-width','timer_start_count',symbols['setup_call_return'],b'\x48',b'\x40'),
        ]
        for name,stage,address,old,new in prior_variants:
            name=prefix+'-'+name;changed=patch_text(path,image,output,name+'.elf',address,old,new)
            pair=list(paths);pair[index]=changed
            reject(name,lambda:runtime.boot_observe_site_binding(*pair,symbols,stage),
                   controls,'original-stack-setup-and-success-boundaries')
        for stage,args_name,provider,offsets in (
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
        args=symbols['descriptor_start_arguments_site'];returned=symbols['descriptor_start_call_return']
        descriptor_targets=[('request-base',args+3),('request-length',args+8),
            ('tables-base',args+15),('tables-length',args+20),('gdt-base',args+27),('gdt-length',args+33),
            ('call-opcode',symbols['descriptor_start_call_site']),('call-target',symbols['descriptor_start_call_site']+1),
            ('status-width',returned),('status-test',returned+1),('refusal-opcode',returned+3),('refusal-target',returned+5)]
        for label,address in descriptor_targets:
            byte=original(address,1);name=prefix+'-retained-descriptor-'+label
            changed=patch_text(path,image,output,name+'.elf',address,byte,bytes([byte[0]^1]))
            pair=list(paths);pair[index]=changed
            reject(name,lambda:runtime.boot_observe_binding(*pair,symbols),
                   controls,'retained-hia-descriptor-boundaries')
    assert len(controls)-before==180


def symbol_controls(paths,symbols,controls):
    before=len(controls)
    names=[stage+'_observe'+suffix for stage in STAGES
           for suffix in ('_arguments_site','_call_site','_call_return','_guard_return')]
    names+=['memory_rsp_capture_site','descriptor_activate_return','activation_start_guard_return',
        'memory_arguments_site','elf_pages_guard_return','loader_alias_retire_count_site','timer_start_count_site',
        'loader_alias_retire_call_return','timer_start_call_return','fatal_status',owner.EXPORT,
        'exec_fetch_context','runtime_state','loader_alias_retire_state','timer_start_state',
        'descriptor_start_arguments_site','descriptor_start_call_site','descriptor_start_call_return',
        'descriptor_start_guard_return','descriptor_request','idt','gdt',owner.EXPORTS['descriptor_start']]
    assert len(names)==len(set(names))==43
    for name in names:
        changed=dict(symbols);changed[name]+=1
        reject('symbol-'+name,lambda:runtime.boot_observe_binding(*paths,changed),
               controls,'five-calls-and-retained-descriptor-symbol-boundaries')
    reject('unknown-observation-stage',lambda:runtime.boot_observe_site_binding(*paths,symbols,'unknown'),
           controls,'finite-explicit-stage-inventory')
    for name in ('descriptor_count_observe_call_site','descriptor_status_observe_call_site'):
        changed=dict(symbols);changed[name]=symbols['descriptor_start_call_site']
        reject('duplicate-descriptor-'+name,lambda:runtime.boot_observe_binding(*paths,changed),
               controls,'retained-descriptor-single-owner')
    assert len(controls)-before==46


def physical_controls(symbols,loads,roots,controls):
    before=len(controls)
    def check(name,s=None,l=None,r=None):
        reject(name,lambda:runtime.boot_observe_physical_views(
            symbols if s is None else s,loads if l is None else l,roots if r is None else r),
            controls,'original-roots-and-retained-descriptor-containment')
    def relocate(name,address,s,r):
        size=dict(ROOTS)[name];s[name]=address
        if name=='exec_fetch_context':s.update(runtime_state=address,boot_request=address-32,exec_fetch_context_end=address+512)
        elif name=='loader_alias_retire_state':s.update(memory_start_counters_end=address,loader_alias_retire_receipt=address+16)
        else:
            assert name=='timer_start_state';s.update(irq_state=address-256,pmm_init_state=address+16)
        for row in r:
            if row['name']==name:row.update(start=address,end=address+size,bytes=size)
    for name,size in ROOTS:
        s=dict(symbols);r=copy.deepcopy(roots);relocate(name,s[name]+1,s,r)
        check('root-misaligned-'+name,s=s,r=r)
    for name in ('runtime_state','exec_fetch_context_end','boot_request','irq_state','pmm_init_state',
                 'memory_start_counters_end','loader_alias_retire_receipt','descriptor_state','descriptor_tables_observation_end'):
        s=dict(symbols);s[name]+=8;check('original-root-boundary-'+name,s=s)
    for name,size in ROOTS:
        for stack,capacity in STACKS:
            s=dict(symbols);s[stack+'_stack']=symbols[name];s[stack+'_top']=symbols[name]+capacity
            check('root-'+name+'-overlaps-'+stack,s=s)
    starts=[symbols[name] for name,size in ROOTS];ends=[symbols[name]+size for name,size in ROOTS]
    indices={index for name,size in ROOTS for index,row in enumerate(loads)
        if row['physical']<=symbols[name]<symbols[name]+size<=row['physical']+row['memory_bytes']}
    assert len(indices)==1;index=indices.pop();original=loads[index]
    for label,flags in (('readonly',4),('writable-executable',7)):
        changed=copy.deepcopy(loads);changed[index]['flags']=flags;check('load-'+label,l=changed)
    changed=copy.deepcopy(loads);changed.pop(index);check('load-absent',l=changed)
    changed=copy.deepcopy(loads);changed.append(copy.deepcopy(original));check('load-ambiguous',l=changed)
    changed=copy.deepcopy(loads);changed[index]['memory_bytes']=max(ends)-1-original['physical'];check('load-truncated',l=changed)
    changed=copy.deepcopy(loads);changed[index]['physical']=min(starts)+1;check('load-misses-first-byte',l=changed)
    for name,size in ROOTS:
        changed=[copy.deepcopy(row) for row in roots if row['name']!=name];check('resident-absent-'+name,r=changed)
        changed=copy.deepcopy(roots);next(row for row in changed if row['name']==name)['kind']='readonly'
        check('resident-readonly-'+name,r=changed)
        changed=copy.deepcopy(roots);row=next(row for row in changed if row['name']==name)
        row['bytes']-=1;row['end']-=1;check('resident-truncated-'+name,r=changed)
    changed=copy.deepcopy(roots);changed.append(copy.deepcopy(next(row for row in roots if row['name']==ROOTS[0][0])))
    check('resident-ambiguous',r=changed)
    changed=copy.deepcopy(roots);at=symbols['exec_fetch_context']+1
    changed.append(dict(name='foreign-overlap',start=at,end=at+1,bytes=1,kind='mutable'));check('resident-unrelated-overlap',r=changed)
    changed=copy.deepcopy(roots);changed.append(dict(name='boot_observe_extra',start=0x700000,end=0x700010,bytes=16,kind='mutable'))
    check('unrequested-new-resident-root',r=changed)
    s=dict(symbols);r=copy.deepcopy(roots);relocate('loader_alias_retire_state',symbols['timer_start_state'],s,r)
    check('two-observation-roots-overlap',s=s,r=r)
    assert len(controls)-before==43


def run(runtime_report,output):
    runtime_report=Path(runtime_report).resolve();output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-boot-observe-runtime-binding.v2',status='FAIL',
        runtime_report=owner.identity(runtime_report),native_executions=0,guest_executions=0,
        changed_image_executions=0,privileged_host_executions=0,runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);layer=built['native']
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==100
        previous=owner.read_preserved_runtime(layer);part=layer['boot_observe']
        assert previous['linked_object_count']==99
        assert layer['object_paths'][:99]==previous['object_paths']
        assert layer['object_sha256'][:99]==previous['object_sha256']
        assert layer['object_paths'][99:]==[part['caller']['path']]
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']+[1]
        assert layer['boot_observe_existing_objects_unchanged']==99
        gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        assert part['native_object_count']==1 and part['external_provider_count']==0
        assert part['binding']==owner.component.source_binding()
        assert part['binding']['contract']['all_seven_actual_boot_boundaries_require_binding'] is True
        assert part['runtime_qualified'] is False
        integration=owner.integration_binding();assert integration==layer['boot_observe_integration_binding']
        physical=built['physical_binding'];symbols=physical['symbols']
        loads,roots=physical['allocated_load_segments'],physical['resident_roots']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        images=[runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images]==[64,32]
        binding=boundary_binding(*paths,symbols)
        assert binding==built['native_boot_observe_binding']
        assert binding['native_export']==owner.EXPORT and binding['root_bytes']==[16,512]
        assert binding['machine_argument_words']==4 and binding['status_bits']==64
        assert binding['call_sites']==5 and binding['events']==[0,1,2]
        assert list(binding['calls'])==list(STAGES)
        for stage,(root,size,event,capture,kind) in STAGES.items():
            row=binding['calls'][stage]
            assert row['stage']==stage and row['root_symbol']==root and row['root_bytes']==[size]
            assert row['event']==event and row['machine_argument_words']==4 and row['status_bits']==64
            assert row['value_capture_bytes_hex']==capture and row['value_kind']==kind
            assert [len(bytes.fromhex(row[key])) for key in (
                'argument_bytes_hex','call_bytes_hex','status_guard_bytes_hex')]==[len(bytes.fromhex(capture))+17,5,9]
            assert row['kind']==transport.KIND and row['full_width_failure_guard'] is True
            assert row['assembly_observation_publications'] is False
        for key in ('existing_original_provider_calls_retained','memory_rsp_captured_before_call',
                'loader_and_timer_status_preserved_as_u64','no_privileged_imports',
                'boot_stack_proof_required','single_bsp_interrupts_disabled_required',
                'descriptor_status_zero_extension_owned_by_retained_hia','all_seven_original_boot_boundaries_bound'):
            assert binding[key] is True
        for key in ('assembly_observation_publications','field_updates_are_atomic',
                'hardware_call_sequence_owned_by_observer','legacy_seven_observer_call_runtime_claimed'):
            assert binding[key] is False
        assert binding['retained_descriptor_binding']==built['native_descriptor_start_binding']
        assert binding['retained_descriptor_owner']==owner.EXPORTS['descriptor_start']
        assert binding['retained_descriptor_owner_calls']==1 and binding['retained_descriptor_publication_boundaries']==2
        assert binding['new_descriptor_observe_calls']==0 and binding['integration_contract']==integration
        views=runtime.boot_observe_physical_views(symbols,loads,roots)
        assert views==physical['native_boot_observe_containment']
        assert views['views']==physical['native_boot_observe_views']==[
            dict(name=name,address=symbols[name],bytes=size,readonly=False) for name,size in ROOTS]
        assert views['root_bytes']==[512,16,16] and views['new_resident_roots']==0
        assert views['all_four_active_stacks_excluded'] and views['all_three_roots_pairwise_disjoint']
        assert views['original_resident_roots_unchanged'] is True
        assert views['retained_descriptor_containment']==physical['native_descriptor_start_containment']
        assert views['retained_descriptor_observation_address']==symbols['descriptor_state']
        assert views['retained_descriptor_observation_bytes']==16
        executable=built['executable']['executable_binding']
        texts=[owner.boot_observe_graph_text_binding(layer,image) for image in images]
        assert texts[0]==texts[1]==executable['boot_observe_graph_native_text'];text=texts[0]
        row=text[owner.EXPORT]
        assert row['text_bytes']==part['caller']['text_bytes'] and row['relocations']==[]
        assert row['metadata_section']=='.hia.abi' and row['metadata_bytes']==352
        for image in executable['images']:
            assert len(image['native'])==100 and image['native'][-1]==row
            assert [item for item in image['native'] if owner.EXPORT in item['exports']]==[row]
        proof=built['boot_stack_proof']
        assert proof['status']=='PASS' and proof['candidate_only'] is False
        assert proof['native_regions']==100 and proof['configured_stack_bytes']==proof['evaluated_stack_bytes']==65536
        assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
        assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=65536
        assert proof['all_reachable_direct_calls_analyzed'] and proof['interrupt_flag_cannot_be_enabled_before_handoff']
        graph=native_observe_graph(built,symbols,text,part)
        calls=runtime.call_binding(*paths,symbols);counts=Counter(row['target_symbol'] for row in calls.values())
        assert len(calls)==34 and len(counts)==28 and counts==Counter(runtime.CALLS.values())
        assert counts[owner.EXPORT]==5 and counts[owner.EXPORTS['boot_progress']]==3
        assert all(count==1 for name,count in counts.items() if name not in (owner.EXPORT,owner.EXPORTS['boot_progress']))
        assert counts[owner.EXPORTS['descriptor_start']]==1
        controls=[];predecessor_controls(layer,output,controls)
        metadata=metadata_controls(layer,previous,paths,images,output,controls)
        assert metadata==executable['bootcall_aggregate']
        instruction_controls(paths,images,symbols,output,controls)
        symbol_controls(paths,symbols,controls);physical_controls(symbols,loads,roots,controls)
        assert len(controls)==len({row['name'] for row in controls})==EXPECTED_CONTROLS
        assert owner.identity(runtime_report)==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(runtime.ROOT/name)==receipt
        report.update(status='PASS',native_object_count=100,current_native_object_count=100,
            current_runtime_native_object_count=100,preserved_predecessor_objects=99,
            rejected_controls=len(controls),controls=controls,controls_by_stage=dict(Counter(row['stage'] for row in controls)),
            transport=binding,physical=views,native_text=text,native_boot_observe_graph=graph,
            component_report=layer['boot_observe_report'],native_boot_observe_source=part['binding']['source'],
            source_inputs=built['source_inputs'],bootcall_aggregate=metadata,
            bootcall_metadata_bytes=2656,bootcall_metadata_callers=3,bootcall_metadata_records=8,
            bootcall_external_call_sites=5,metadata_owner_object_indices=[91,92,93],ordinary_tail_object_index=99,
            original99_objects_preserved=True,ordinary_graphs_added=1,ordinary_graph_object_capacity=24,
            actual_boot_observe_call_sites=5,actual_all_native_call_sites=34,retained_descriptor_owner_calls=1,
            retained_descriptor_publication_boundaries=2,new_descriptor_observe_calls=0,
            all_seven_original_boot_boundaries_bound=True,legacy_seven_observer_call_runtime_claimed=False,
            descriptor_compatibility=integration,all_provider_arguments_reloaded=True,
            all_four_stack_proofs_retained=True,copied_image_instruction_controls_bypass_image_receipt=True,
            boot_stack={name:proof[name] for name in ('maximum_stack_bytes','required_stack_bytes','configured_stack_bytes',
                'minimum_capacity_multiple','additional_reserve_bytes','native_regions')})
    except BaseException as error:
        report['error']=repr(error);raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report





def predecessor_controls(layer,output,controls):
    before=len(controls);key='preserved_boot_progress_runtime_report'
    for name,field,value in (('predecessor-sha','sha256','0'*64),
            ('predecessor-bytes','bytes',layer[key]['bytes']+1)):
        changed=copy.deepcopy(layer);changed[key][field]=value
        reject(name,lambda:owner.read_preserved_runtime(changed),controls,'preserved99-receipt-custody')
    path=output/'substituted-progress-runtime.json';path.write_bytes(Path(layer[key]['path']).read_bytes())
    changed=copy.deepcopy(layer);changed[key]=owner.identity(path)
    reject('predecessor-path-substitution',lambda:owner.read_preserved_runtime(changed),
           controls,'preserved99-receipt-custody')
    assert len(controls)-before==3


def native_observe_graph(built,symbols,text,part):
    proof=built['boot_stack_proof'];functions={row['start']:row for row in proof['functions'] if row['mode']=='native'}
    original=text[owner.EXPORT];first,last=original['text_base'],original['text_base']+original['text_bytes']
    reached,pending=set(),[symbols[owner.EXPORT]]
    while pending:
        address=pending.pop()
        if address in reached:continue
        assert first<=address<last and address in functions
        reached.add(address);pending.extend(call['target'] for call in functions[address]['calls'])
    export_bytes=functions[symbols[owner.EXPORT]]['bytes']
    assert len(reached)==part['stack']['reachable_functions'] and export_bytes==part['stack']['export_stack_bytes']
    calls=[call for row in proof['functions'] for call in row['calls'] if call['target']==symbols[owner.EXPORT]]
    assert len(calls)==5 and Counter(row['address'] for row in calls)==Counter(
        symbols[stage+'_observe_call_site'] for stage in STAGES)
    assert all(row['caller_debt']==0 and row['bound']==8+export_bytes<=proof['maximum_stack_bytes'] for row in calls)
    assert all(first<=call['target']<last for address in reached for call in functions[address]['calls'])
    retained={}
    for key,field,capacity in (('fault_stack_proof','functions',16384),
            ('syscall_exit_stack_proof','functions',262144),('callback_finish_stack_proof','finish_functions',262144)):
        other=built[key]
        assert other['status']=='PASS' and other['native_regions']==100
        assert other['configured_stack_bytes']==capacity and other['required_stack_bytes']<=capacity
        assert not any(first<=row['start']<last for row in other[field])
        assert not any(first<=call['target']<last for row in other[field] for call in row['calls'])
        retained[key]={name:other[name] for name in ('status','native_regions','configured_stack_bytes','required_stack_bytes')}
    return dict(reachable_native_functions=len(reached),export_stack_bytes=export_bytes,
        direct_call_sites=5,direct_calls=sorted(calls,key=lambda row:row['address']),
        all_direct_caller_debts_zero=True,all_direct_call_bounds_bytes=8+export_bytes,
        complete_single_object_call_graph_closed=True,external_call_targets=[],
        observer_not_reachable_from_fault_or_syscall=True,native_calls_executed=0,
        retained_other_stack_proofs=retained)


def metadata_controls(layer,previous,paths,images,output,controls):
    before=len(controls);inputs=owner.bootcall_inputs(layer)
    observed=owner.bootcall.bind_image(inputs,images[0])
    assert observed==owner.bootcall.bind_image(inputs,images[1])
    assert (observed['object_inventory_count'],observed['contributing_objects'],observed['metadata_bytes'],
            observed['metadata_records'],observed['external_call_sites'])==(100,3,2656,8,5)
    assert [row['object_index'] for row in observed['metadata_blocks']]==[91,92,93]
    assert inputs['callers']==owner.base.bootcall_inputs(previous)['callers']
    for path,image in zip(paths,images,strict=True):
        prefix=str(image['bits']);raw=path.read_bytes()
        row=owner.boot_observe_graph_text_binding(layer,image)[owner.EXPORT]
        def check(changed):
            parsed=runtime.elf(changed.read_bytes())
            owner.boot_observe_graph_text_binding(layer,parsed)
            owner.bootcall.bind_image(inputs,parsed)
        at=row['text_base'];text=image['sections']['.text']
        byte=text['data'][at-text['address']:at-text['address']+1]
        changed=patch_text(path,image,output,prefix+'-observer-text.elf',at,byte,bytes([byte[0]^1]))
        reject(prefix+'-observer-text',lambda:check(changed),controls,'complete-ordinary-object')
        section=image['sections']['.hia.abi'];offset=row['metadata_offset']
        for label,relative in (('magic',0),('record-count',16),('record-contract',32+312),('event-type',32+48)):
            at=section['offset']+offset+relative;byte=raw[at:at+1]
            changed=patch_file(path,output,prefix+'-ordinary-'+label+'.elf',at,byte,bytes([byte[0]^1]))
            reject(prefix+'-ordinary-'+label,lambda:check(changed),controls,'complete-ordinary-metadata')
        for label,field,value in (('type','type',8),('flags','flags',2),('alignment','alignment',1),
                ('unknown-tail','size',section['size']+8),('truncated-tail','size',section['size']-8)):
            at,encoding,old=section_header_field(raw,image,section,field)
            changed=patch_file(path,output,prefix+'-ordinary-section-'+label+'.elf',
                              at,struct.pack(encoding,old),struct.pack(encoding,value))
            reject(prefix+'-ordinary-section-'+label,lambda:check(changed),controls,'exact-ordinary-final-tail')
        for field in ('size','info','other','value'):
            at,encoding,old=symbol_entry_field(raw,image,owner.EXPORT,field)
            changed=patch_file(path,output,prefix+'-export-'+field+'.elf',
                              at,struct.pack(encoding,old),struct.pack(encoding,old+1))
            reject(prefix+'-export-'+field,lambda:check(changed),controls,'actual-export-symbol-entry')
        altered=bytearray(raw);at,encoding,old=section_header_field(raw,image,section,'size')
        struct.pack_into(encoding,altered,at,old+320);at=section['offset']+offset+16
        assert struct.unpack_from('<Q',altered,at)[0]==1;struct.pack_into('<Q',altered,at,2)
        changed=output/(prefix+'-ordinary-extra-record.elf');changed.write_bytes(altered)
        reject(prefix+'-ordinary-extra-record',lambda:check(changed),controls,'exact-ordinary-final-tail')
        bootcall=image['sections']['.hia.babi'];at,encoding,old=section_header_field(raw,image,bootcall,'size')
        assert old==2656
        changed=patch_file(path,output,prefix+'-bootcall-tail.elf',at,struct.pack(encoding,old),struct.pack(encoding,old+8))
        reject(prefix+'-bootcall-tail',lambda:owner.bootcall.bind_image(inputs,runtime.elf(changed.read_bytes())),
               controls,'unchanged-three-bootcall-metadata-owners')
    caller=Path(layer['boot_observe']['caller']['path']);raw=caller.read_bytes()
    section=owner.object_elf(raw)['sections']['.hia.abi'];assert section['size']==352
    for label,relative,value in (('kind',0,1),('arity',16,2),('result',24,10),
            ('effects',32,0),('view-readonly',40,6),('event-narrow',48,10),
            ('value-narrow',56,10),('import-call-count',304,1),('contract',312,2)):
        at=section['offset']+32+relative
        path=patch_file(caller,output,'raw-ordinary-'+label+'.o',at,raw[at:at+8],struct.pack('<Q',value))
        changed=copy.deepcopy(layer);row=changed['boot_observe']['caller']
        row.update(path=str(path.resolve()),object_sha256=owner.sha(path.read_bytes()),abi=owner.component.abi_records(path))
        changed['object_paths'][99]=row['path'];changed['object_sha256'][99]=row['object_sha256']
        reject('raw-ordinary-'+label,lambda:owner.boot_observe_graph_text_binding(changed,images[0]),
               controls,'raw-ordinary-signature-with-digest-and-records-recomputed')
    mutations=[]
    changed=copy.deepcopy(inputs);del changed['schema'];mutations.append(('missing-schema',changed))
    changed=copy.deepcopy(inputs);changed['schema']='unknown';mutations.append(('wrong-schema',changed))
    changed=copy.deepcopy(inputs);changed['arbitrary_tail_allowed']=True;mutations.append(('unknown-field',changed))
    changed=copy.deepcopy(inputs)
    for key in ('object_paths','object_sha256'):changed[key].pop()
    mutations.append(('omitted-current-tail',changed));changed=copy.deepcopy(inputs)
    for key in ('object_paths','object_sha256'):changed[key].append(changed[key][-1])
    mutations.append(('duplicate-current-tail',changed));changed=copy.deepcopy(inputs)
    for key in ('object_paths','object_sha256'):changed[key][0],changed[key][1]=changed[key][1],changed[key][0]
    mutations.append(('reordered-original-prefix',changed));changed=copy.deepcopy(inputs)
    changed['object_sha256'][0]='0'*64;mutations.append(('changed-original-digest',changed))
    changed=copy.deepcopy(inputs);changed['callers'].reverse();mutations.append(('reordered-original-callers',changed))
    for name,changed in mutations:
        reject('bootcall-input-'+name,lambda:owner._resolved_bootcall_inputs(layer,changed),
               controls,'explicit100-input-custody')
    changed=copy.deepcopy(layer)
    for key in ('object_paths','object_sha256'):changed[key][0],changed[key][1]=changed[key][1],changed[key][0]
    reject('retained99-prefix-order',lambda:owner.bootcall_inputs(changed),controls,'complete-retained99-prefix')
    assert len(controls)-before==50
    return observed


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();result=run(args.runtime_report,args.output)
    print(json.dumps({name:result[name] for name in ('status','native_object_count','preserved_predecessor_objects','rejected_controls')}))

