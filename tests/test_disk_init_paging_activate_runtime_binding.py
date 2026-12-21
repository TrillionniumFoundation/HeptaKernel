#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check runtime94 paging activation ordering, authority, custody and complete native bytes.

All altered images are private static controls and remain unexecuted.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Paging-activate runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as dispatch_owner
import disk_init_loader_alias_start_runtime_build_support as loader_owner
import disk_init_timer_activate_runtime_build_support as timer_owner
import disk_init_syscall_start_runtime_build_support as syscall_owner
import disk_init_import_prepare_runtime_build_support as importing
import disk_init_device_prepare_runtime_build_support as preparing
import disk_init_descriptor_start_runtime_build_support as describing
import disk_init_paging_activate_runtime_build_support as owner
import disk_init_paging_activate_build_support as component


def paging_activate_layer(current):
    if current['schema']==owner.SCHEMA:return current
    if current['schema']==dispatch_owner.SCHEMA:
        assert current['linked_object_count']==101
        current=dispatch_owner.read_preserved_runtime(current)
        assert current['schema']==loader_owner.SCHEMA and current['linked_object_count']==100
    if current['schema']==loader_owner.SCHEMA:
        assert current['linked_object_count']==100
        current=loader_owner.read_preserved_runtime(current)
    if current['schema']==timer_owner.SCHEMA:
        assert current['linked_object_count']==99
        current=timer_owner.read_preserved_runtime(current)
    if current['schema']==syscall_owner.SCHEMA:
        assert current['linked_object_count']==98
        current=syscall_owner.read_preserved_runtime(current)
    if current['schema']==importing.SCHEMA:
        assert current['linked_object_count']==97
        current=importing.read_preserved_runtime(current)
    if current['schema']==preparing.SCHEMA:
        assert current['linked_object_count']==96
        current=preparing.read_preserved_runtime(current)
    assert current['schema']==describing.SCHEMA and current['linked_object_count']==95
    layer=describing.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==94
    return layer


def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__,executed=False))
    else:raise AssertionError(('changed paging-activate binding accepted',name))


def transport_controls(paths,symbols,output):
    controls=[];arguments=symbols['paging_activate_arguments_site'];returned=symbols['paging_activate_call_return']
    targets=(('observation-opcode',arguments),('observation-root',arguments+3),('observation-length',arguments+8),
        ('expected-width',arguments+12),('expected-root',arguments+15),
        ('candidate-width',arguments+19),('candidate-root',arguments+22),
        ('physical-bits-register',arguments+26),('physical-bits-value',arguments+28),
        ('call-opcode',symbols['paging_activate_call_site']),('native-target',symbols['paging_activate_call_site']+1),
        ('status-width',returned),('status-refusal',returned+5))
    for index,path in enumerate(paths):
        raw=path.read_bytes();parsed=runtime.elf(raw);section=parsed['sections']['.text']
        for name,address in targets:
            changed=bytearray(raw);offset=section['offset']+address-section['address']
            assert section['offset']<=offset<section['offset']+section['size'];changed[offset]^=1
            target=output/f'{parsed["bits"]}-{name}.elf';target.write_bytes(changed)
            pair=list(paths);pair[index]=target
            reject(f'{parsed["bits"]}-{name}',lambda:runtime.paging_activate_binding(*pair,symbols),controls)
    names=('paging_activate_arguments_site','paging_cr3_reload_site','paging_activate_call_site',
        'paging_activate_call_return','paging_activate_guard_return','paging_cr3_reload_return',
        'device_context_initialize_site','paging_reload_state','pic_mask_state','pml4','fatal_status',component.EXPORT)
    for name in names:
        changed=dict(symbols);changed[name]+=1
        reject('symbol-'+name,lambda:runtime.paging_activate_binding(*paths,changed),controls)
    for name in ('paging_reload_arguments_site','paging_reload_call_site','paging_reload_call_return',
            'pic_mask_count_site','pic_mask_call_site','pic_mask_call_return','pic_mask_guard_return'):
        changed=dict(symbols);changed[name]=arguments
        reject('old-provider-site-'+name,lambda:runtime.paging_activate_binding(*paths,changed),controls)
    assert len(controls)==45
    return controls


def native_controls(layer,paths,output,*,bootcall_inputs=None):
    controls=[]
    for path in paths:
        raw=path.read_bytes();parsed=runtime.elf(raw);text=parsed['sections']['.text']
        rows=owner.paging_activate_text_binding(layer,parsed,bootcall_inputs=bootcall_inputs);caller=rows[component.EXPORT]
        metadata=parsed['sections'][caller['metadata_section']]
        assert (caller['metadata_offset'],caller['metadata_bytes'],metadata['size'])==(1664,992,2656)
        targets=[(name+'-text',text['offset']+rows[name]['text_base']-text['address'])
                 for name in (component.EXPORT,component.RELOAD,component.PIC)]
        targets += [('caller-metadata',metadata['offset']+2655),
                    ('predecessor-stop-metadata',metadata['offset']),
                    ('predecessor-activation-metadata',metadata['offset']+672)]
        for relocation in caller['relocations']:
            targets.append((relocation['target']+'-relocation',text['offset']+caller['text_base']-text['address']+relocation['offset']))
        assert len(targets)==8
        for name,offset in targets:
            changed=bytearray(raw);changed[offset]^=1
            target=output/f'{parsed["bits"]}-{name}.elf';target.write_bytes(changed)
            reject(f'{parsed["bits"]}-{name}',
                lambda:owner.paging_activate_text_binding(layer,runtime.elf(target.read_bytes()),bootcall_inputs=bootcall_inputs),controls)
    assert len(controls)==16
    return controls


def physical_controls(physical):
    symbols,loads,roots=physical['symbols'],physical['allocated_load_segments'],physical['resident_roots']
    controls=[]
    for name in ('paging_reload_state','pic_mask_state','pml4'):
        changed=dict(symbols);changed[name]+=8
        reject('physical-'+name,lambda:runtime.paging_activate_physical_views(changed,loads,roots),controls)
    for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        changed=dict(symbols);changed[stem+'_stack']=symbols['paging_reload_state'];changed[stem+'_top']=changed[stem+'_stack']+size
        reject('stack-overlap-'+stem,lambda:runtime.paging_activate_physical_views(changed,loads,roots),controls)
    for name in ('paging_reload_state','pic_mask_state','pml4'):
        changed=copy.deepcopy(roots);next(row for row in changed if row['name']==name)['bytes']+=8
        reject('resident-size-'+name,lambda:runtime.paging_activate_physical_views(symbols,loads,changed),controls)
    for name,flags in (('writable-load-executable',7),('observation-not-writable',4)):
        changed=copy.deepcopy(loads)
        for row in changed:
            if row['flags']==6:row['flags']=flags
        reject(name,lambda:runtime.paging_activate_physical_views(symbols,changed,roots),controls)
    for name in ('paging_reload_state','pic_mask_state'):
        changed=[row for row in roots if row['name']!=name]
        reject('missing-joint-authority-'+name,lambda:runtime.paging_activate_physical_views(symbols,loads,changed),controls)
    changed=copy.deepcopy(roots)
    changed.append(dict(name='paging_activate_observation',start=symbols['paging_reload_state'],
        end=symbols['paging_reload_state']+32,bytes=32,kind='mutable'))
    reject('added-overlapping-aggregate-root',lambda:runtime.paging_activate_physical_views(symbols,loads,changed),controls)
    changed=copy.deepcopy(roots);changed.append(dict(next(row for row in roots if row['name']=='paging_reload_state')))
    reject('duplicate-resident-authority',lambda:runtime.paging_activate_physical_views(symbols,loads,changed),controls)
    changed=copy.deepcopy(roots);next(row for row in changed if row['name']=='pic_mask_state')['kind']='readonly'
    reject('pic-observation-readonly',lambda:runtime.paging_activate_physical_views(symbols,loads,changed),controls)
    changed=copy.deepcopy(roots);shifted=dict(symbols);shifted['pic_mask_state']+=8
    for row in changed:
        if row['name']=='pic_mask_state':row['start']+=8;row['end']+=8
    reject('coherent-root-gap',lambda:runtime.paging_activate_physical_views(shifted,loads,changed),controls)
    assert len(controls)==18
    return controls


def order_controls(paths,symbols,output):
    controls=[]
    targets=(('publication-status-width',symbols['paging_call_return'],runtime.paging_binding),
        ('publication-refusal-target',symbols['paging_call_return']+5,runtime.paging_binding),
        ('device-prepare-runtime',symbols['device_prepare_arguments_site']+3,runtime.pic_binding),
        ('device-prepare-context',symbols['device_prepare_arguments_site']+13,runtime.pic_binding),
        ('device-prepare-target',symbols['device_prepare_call_site']+1,runtime.pic_binding),
        ('device-prepare-guard',symbols['device_prepare_call_return']+5,runtime.pic_binding),
        ('snapshot-target',symbols['snapshot_call_site']+1,runtime.pic_binding))
    for index,path in enumerate(paths):
        raw=path.read_bytes();parsed=runtime.elf(raw);text=parsed['sections']['.text']
        for name,address,checker in targets:
            changed=bytearray(raw);offset=text['offset']+address-text['address']
            assert text['offset']<=offset<text['offset']+text['size'];changed[offset]^=1
            target=output/f'{parsed["bits"]}-{name}.elf';target.write_bytes(changed)
            pair=list(paths);pair[index]=target
            reject(f'{parsed["bits"]}-{name}',lambda:checker(*pair,symbols),controls)
    for name in ('device_context_initialize_return','snapshot_call_site'):
        changed=dict(symbols);changed[name]+=1
        reject('order-symbol-'+name,lambda:runtime.pic_binding(*paths,changed),controls)
    assert len(controls)==16
    return controls


def run(runtime_report,output):
    runtime_report,output=Path(runtime_report).resolve(),Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-paging-activate-runtime-binding.v1',status='FAIL',
        runtime_report=owner.identity(runtime_report),native_executions=0,guest_executions=0,
        changed_image_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);layer=paging_activate_layer(built['native']);part=layer['paging_activate']
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==94
        previous=owner.read_preserved_runtime(layer);assert previous['linked_object_count']==93
        assert layer['object_paths'][:93]==previous['object_paths'] and layer['object_sha256'][:93]==previous['object_sha256']
        assert layer['object_paths'][93:]==[part['caller']['path']]
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']
        terminal_paths=[]
        for key,export in (('paging_reload',component.RELOAD),('pic_mask',component.PIC)):
            provider=previous['standalone'][key];terminal=part['terminals'][export]
            assert Path(provider['path']).read_bytes()==Path(terminal['path']).read_bytes()
            assert Path(provider['native']['path']).read_bytes()==Path(terminal['native']['path']).read_bytes()
            assert layer['object_paths'].count(provider['path'])==1 and terminal['path'] not in layer['object_paths']
            terminal_paths.append(provider['path'])
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        binding=runtime.paging_activate_binding(*paths,symbols)
        assert binding==built['native_paging_activate_binding']
        assert binding['machine_argument_words']==5 and binding['status_bits']==64
        assert binding['device_context_only_after_zero'] and binding['assembly_direct_terminal_calls']==0
        paging=runtime.paging_binding(*paths,symbols);pic=runtime.pic_binding(*paths,symbols)
        assert paging==built['native_paging_binding'] and pic==built['native_pic_mask_binding']
        assert paging['paging_activate_binding']==pic['paging_activate_binding']==binding
        assert pic['device_and_snapshot_only_after_coordinator_zero']
        assert runtime.pages_start_alias_binding(*paths,symbols)==built['native_pages_start_alias_binding']
        views=runtime.paging_activate_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_paging_activate_containment'] and views['observation_root_bytes']==32
        assert views['joint_observation_authority'] and views['observation_roots_exactly_adjacent']
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0 and views['no_overlapping_aggregate_root']
        assert len(built['native_call_binding'])==25 and built['native_call_binding']['paging_activate']['target_symbol']==component.EXPORT
        assert not {'paging_reload','pic_mask'}&set(built['native_call_binding'])
        stack=built['boot_stack_proof']
        assert not stack['candidate_only'] and stack['required_stack_bytes']<=stack['configured_stack_bytes']==65536
        assert stack['minimum_capacity_multiple']==3 and stack['additional_reserve_bytes']==4096
        controls=[];key='preserved_activation_start_runtime_report'
        for label,field,value in (('predecessor-digest','sha256','0'*64),
                ('predecessor-size','bytes',layer[key]['bytes']+1),('predecessor-path','path',str(output/'missing.json'))):
            changed=dict(layer);changed[key]=dict(layer[key]);changed[key][field]=value
            reject(label,lambda:owner.read_preserved_runtime(changed),controls)
        controls.extend(transport_controls(paths,symbols,output))
        controls.extend(native_controls(layer,paths,output,bootcall_inputs=(dispatch_owner if built['native']['schema']==dispatch_owner.SCHEMA else loader_owner).bootcall_inputs(built['native'])))
        controls.extend(physical_controls(physical))
        controls.extend(order_controls(paths,symbols,output))
        assert len(controls)==98
        assert owner.identity(runtime_report)==report['runtime_report']
        for name,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(ROOT/name)==receipt
        report.update(status='PASS',current_runtime_native_object_count=built['native_linked_object_count'],native_object_count=94,preserved_predecessor_objects=93,
            assembly_call_sites=25,rejected_controls=len(controls),controls=controls,transport=binding,physical=views,
            boot_stack={name:stack[name] for name in ('maximum_stack_bytes','required_stack_bytes','configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')},
            new_closed_ordinary_graphs=0,original_cr3_terminal_instances=1,original_pic_terminal_instances=1,
            original_terminal_paths=terminal_paths,original_provider_objects_unchanged=True,
            native_coordinator_source=part['binding']['source'],native_report=layer['paging_activate_report'],
            aggregate_bootcall_metadata_bound=True,bootcall_metadata_blocks=3,bootcall_metadata_bytes=2656,
            joint_observation_authority=True,observation_roots_exactly_adjacent=True,
            paging_publication_guard_preserved=True,device_and_snapshot_only_after_coordinator_zero=True,
            original_loader_alias_lifetime_binding_preserved=True)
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
