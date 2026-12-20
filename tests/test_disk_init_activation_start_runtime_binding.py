#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check runtime93 activation ordering, authority, custody and complete native bytes.

All altered images are private static controls and remain unexecuted.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Activation-start runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_boot_progress_runtime_build_support as progressing
import disk_init_callback_dispatch_runtime_build_support as dispatching
import disk_init_import_prepare_runtime_build_support as importing
import disk_init_device_prepare_runtime_build_support as preparing
import disk_init_descriptor_start_runtime_build_support as describing
import disk_init_activation_start_runtime_build_support as owner
import disk_init_paging_activate_runtime_build_support as paging
import disk_init_activation_start_build_support as component


def activation_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    if current['schema']==runtime.native.SCHEMA:
        assert current['linked_object_count']==100
        current=runtime.native.read_preserved_runtime(current)
    if current['schema']==progressing.SCHEMA:
        assert current['linked_object_count']==99
        current=progressing.read_preserved_runtime(current)
    if current['schema']==dispatching.SCHEMA:
        assert current['linked_object_count']==98
        current=dispatching.read_preserved_runtime(current)
    if current['schema']==importing.SCHEMA:
        assert current['linked_object_count']==97
        current=importing.read_preserved_runtime(current)
    if current['schema']==preparing.SCHEMA:
        assert current['linked_object_count']==96
        current=preparing.read_preserved_runtime(current)
    if current['schema']==describing.SCHEMA:
        assert current['linked_object_count']==95
        current=describing.read_preserved_runtime(current)
    assert current['schema']==paging.SCHEMA and current['linked_object_count']==94
    layer=paging.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==93
    return layer


def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__,executed=False))
    else:raise AssertionError(('changed activation-start binding accepted',name))


def transport_controls(paths,symbols,output):
    controls=[];arguments=symbols['activation_start_arguments_site'];returned=symbols['activation_start_call_return']
    targets=(('observation-opcode',arguments),('observation-root',arguments+3),('observation-length',arguments+8),
        ('idtr-width',arguments+12),('idtr-root',arguments+15),('selector',arguments+20),
        ('call-opcode',symbols['activation_start_call_site']),('native-target',symbols['activation_start_call_site']+1),
        ('status-width',returned),('status-refusal',returned+5),
        ('rsp-capture-width',symbols['memory_rsp_capture_site']),('rsp-capture-root',symbols['memory_rsp_capture_site']+6))
    for index,path in enumerate(paths):
        raw=path.read_bytes();parsed=runtime.elf(raw);section=parsed['sections']['.text']
        for name,address in targets:
            changed=bytearray(raw);offset=section['offset']+address-section['address']
            assert section['offset']<=offset<section['offset']+section['size'];changed[offset]^=1
            target=output/f'{parsed["bits"]}-{name}.elf';target.write_bytes(changed)
            pair=list(paths);pair[index]=target
            reject(f'{parsed["bits"]}-{name}',lambda:runtime.activation_start_binding(*pair,symbols),controls)
    names=('activation_start_arguments_site','descriptor_activate_site','activation_start_call_site',
        'activation_start_call_return','activation_start_guard_return','descriptor_activate_return',
        'memory_rsp_capture_site','memory_arguments_site','activation_state','idt_ptr','runtime_state','fatal_status',component.EXPORT)
    for name in names:
        changed=dict(symbols);changed[name]+=1
        reject('symbol-'+name,lambda:runtime.activation_start_binding(*paths,changed),controls)
    for stem in ('idt_activate','tss_activate'):
        for suffix in ('_arguments_site','_call_site','_call_return','_guard_return'):
            name=stem+suffix;changed=dict(symbols);changed[name]=arguments
            reject('old-provider-site-'+name,lambda:runtime.activation_start_binding(*paths,changed),controls)
    assert len(controls)==45
    return controls


def native_controls(layer,paths,output,*,bootcall_inputs=None):
    controls=[]
    for path in paths:
        raw=path.read_bytes();parsed=runtime.elf(raw);text=parsed['sections']['.text']
        rows=owner.activation_start_text_binding(layer,parsed,bootcall_inputs=bootcall_inputs);caller=rows[component.EXPORT]
        metadata=parsed['sections'][caller['metadata_section']]
        assert caller['metadata_offset']>0
        targets=[(name+'-text',text['offset']+rows[name]['text_base']-text['address'])
                 for name in (component.EXPORT,component.IDT,component.TSS)]
        targets += [('caller-metadata',metadata['offset']+caller['metadata_offset']+caller['metadata_bytes']-1),
                    ('predecessor-metadata',metadata['offset'])]
        for relocation in caller['relocations']:
            targets.append((relocation['target']+'-relocation',text['offset']+caller['text_base']-text['address']+relocation['offset']))
        assert len(targets)==7
        for name,offset in targets:
            changed=bytearray(raw);changed[offset]^=1
            target=output/f'{parsed["bits"]}-{name}.elf';target.write_bytes(changed)
            reject(f'{parsed["bits"]}-{name}',
                lambda:owner.activation_start_text_binding(layer,runtime.elf(target.read_bytes()),bootcall_inputs=bootcall_inputs),controls)
    assert len(controls)==14
    return controls


def physical_controls(physical):
    symbols,loads,roots=physical['symbols'],physical['allocated_load_segments'],physical['resident_roots']
    controls=[]
    for name in ('activation_state','idt_ptr','idt','gdt','tss'):
        changed=dict(symbols);changed[name]+=8
        reject('physical-'+name,lambda:runtime.activation_start_physical_views(changed,loads,roots),controls)
    for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        changed=dict(symbols);changed[stem+'_stack']=symbols['activation_state'];changed[stem+'_top']=changed[stem+'_stack']+size
        reject('stack-overlap-'+stem,lambda:runtime.activation_start_physical_views(changed,loads,roots),controls)
    for name in ('activation_state','idt_ptr','idt','gdt'):
        changed=copy.deepcopy(roots);next(row for row in changed if row['name']==name)['bytes']+=8
        reject('resident-size-'+name,lambda:runtime.activation_start_physical_views(symbols,loads,changed),controls)
    for name,flags in (('writable-code',6),('mutable-descriptor-pointer',5)):
        changed=copy.deepcopy(loads)
        for row in changed:
            if row['flags']==flags:row['flags']=7
        reject(name,lambda:runtime.activation_start_physical_views(symbols,changed,roots),controls)
    assert len(controls)==15
    return controls


def constructor_controls(paths,symbols,output):
    controls=[]
    for index,path in enumerate(paths):
        raw=path.read_bytes();parsed=runtime.elf(raw);text=parsed['sections']['.text']
        for name,delta in (('constructor-status-width',0),('constructor-refusal-target',5)):
            changed=bytearray(raw);offset=text['offset']+symbols['descriptors_call_return']+delta-text['address']
            changed[offset]^=1;target=output/f'{parsed["bits"]}-{name}.elf';target.write_bytes(changed)
            pair=list(paths);pair[index]=target
            reject(f'{parsed["bits"]}-{name}',lambda:runtime.boot_policy_binding(*pair,symbols),controls)
    assert len(controls)==4
    return controls


def run(runtime_report,output):
    runtime_report,output=Path(runtime_report).resolve(),Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-activation-start-runtime-binding.v1',status='FAIL',
        runtime_report=owner.identity(runtime_report),native_executions=0,guest_executions=0,
        changed_image_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);layer=activation_start_layer(built['native']);part=layer['activation_start']
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==93
        previous=owner.read_preserved_runtime(layer);assert previous['linked_object_count']==92
        assert layer['object_paths'][:92]==previous['object_paths'] and layer['object_sha256'][:92]==previous['object_sha256']
        assert layer['object_paths'][92:]==[part['caller']['path']]
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']
        terminal_paths=[]
        for key,export in (('idt_activate',component.IDT),('tss_activate',component.TSS)):
            provider=previous['standalone'][key];terminal=part['terminals'][export]
            assert Path(provider['path']).read_bytes()==Path(terminal['path']).read_bytes()
            assert Path(provider['native']['path']).read_bytes()==Path(terminal['native']['path']).read_bytes()
            assert layer['object_paths'].count(provider['path'])==1 and terminal['path'] not in layer['object_paths']
            terminal_paths.append(provider['path'])
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        binding=runtime.activation_start_binding(*paths,symbols)
        assert binding==built['native_activation_start_binding']
        assert binding['machine_argument_words']==4 and binding['status_bits']==64
        assert binding['memory_rsp_capture_only_after_zero'] and binding['assembly_direct_terminal_calls']==0
        observation=built['native_boot_observe_binding']['calls']['memory_rsp']
        assert binding['memory_rsp_observation']==observation
        assert binding['memory_rsp_observation_owned_by_hia'] is True
        assert binding['memory_rsp_value_capture_bytes_hex']==observation['value_capture_bytes_hex']=='4889e1'
        assert binding['memory_rsp_capture_bytes_hex']==(observation['argument_bytes_hex']+
            observation['call_bytes_hex']+observation['status_guard_bytes_hex'])
        assert observation['event']==2 and observation['root_bytes']==[512] and observation['status_bits']==64
        assert observation['guard_return']==symbols['memory_arguments_site']
        policy=runtime.boot_policy_binding(*paths,symbols)
        assert policy==built['native_boot_policy_binding']
        assert policy['descriptors']['activation_coordinator']==binding
        assert policy['descriptors']['activation_only_after_success']
        views=runtime.activation_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_activation_start_containment'] and views['observation_root_bytes']==32
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        assert len(built['native_call_binding'])==34 and built['native_call_binding']['activation_start']['target_symbol']==component.EXPORT
        stack=built['boot_stack_proof']
        assert not stack['candidate_only'] and stack['required_stack_bytes']<=stack['configured_stack_bytes']==65536
        assert stack['minimum_capacity_multiple']==3 and stack['additional_reserve_bytes']==4096
        controls=[];key='preserved_stop_start_runtime_report'
        for label,field,value in (('predecessor-digest','sha256','0'*64),
                ('predecessor-size','bytes',layer[key]['bytes']+1),('predecessor-path','path',str(output/'missing.json'))):
            changed=dict(layer);changed[key]=dict(layer[key]);changed[key][field]=value
            reject(label,lambda:owner.read_preserved_runtime(changed),controls)
        controls.extend(transport_controls(paths,symbols,output))
        controls.extend(native_controls(layer,paths,output,bootcall_inputs=runtime.native.bootcall_inputs(built['native'])))
        controls.extend(physical_controls(physical))
        controls.extend(constructor_controls(paths,symbols,output))
        assert len(controls)==81
        assert owner.identity(runtime_report)==report['runtime_report']
        for name,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(ROOT/name)==receipt
        report.update(status='PASS',current_runtime_native_object_count=built['native_linked_object_count'],native_object_count=93,preserved_predecessor_objects=92,
            assembly_call_sites=34,rejected_controls=len(controls),controls=controls,transport=binding,physical=views,
            boot_stack={name:stack[name] for name in ('maximum_stack_bytes','required_stack_bytes','configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')},
            new_closed_ordinary_graphs=0,original_idt_terminal_instances=1,original_tss_terminal_instances=1,
            original_terminal_paths=terminal_paths,original_provider_objects_unchanged=True,
            native_coordinator_source=part['binding']['source'],native_report=layer['activation_start_report'],
            aggregate_bootcall_metadata_bound=True,descriptor_constructor_guard_preserved=True,
            original_memory_rsp_capture_preserved=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.runtime_report,args.output)
    print(json.dumps({name:report[name] for name in ('status','native_object_count','preserved_predecessor_objects','rejected_controls')}))


if __name__=='__main__':main()
