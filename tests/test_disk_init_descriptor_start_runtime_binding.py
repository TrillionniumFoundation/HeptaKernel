#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind descriptor-start custody, production transport, physical roots, and native text."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as dispatch_owner
import disk_init_loader_alias_start_runtime_build_support as loader_owner
import disk_init_timer_activate_runtime_build_support as timer_owner
import disk_init_syscall_start_runtime_build_support as syscall_owner
import disk_init_import_prepare_runtime_build_support as importing
import disk_init_device_prepare_runtime_build_support as preparing
import disk_init_descriptor_start_runtime_build_support as owner
import disk_init_descriptor_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall


def descriptor_start_layer(current):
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
    assert current['schema']==preparing.SCHEMA and current['linked_object_count']==96
    layer=preparing.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==95
    return layer


def reject(name,action,controls):
    try:
        action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',executed=False,exception=type(error).__name__))
    else:
        raise AssertionError(('changed binding accepted',name))


def transport_controls(paths,symbols,output):
    controls=[]
    site=symbols['descriptor_start_arguments_site'];returned=symbols['descriptor_start_call_return']
    changes=[('request-base',site+3),('request-length',site+8),
        ('tables-base',site+15),('tables-length',site+20),
        ('gdt-base',site+27),('gdt-length',site+33),
        ('call-opcode',symbols['descriptor_start_call_site']),
        ('call-target',symbols['descriptor_start_call_site']+1),
        ('status-width',returned),('status-test',returned+1),
        ('refusal-opcode',returned+3),('refusal-target',returned+5)]
    for index,path in enumerate(paths):
        original=path.read_bytes();parsed=runtime.elf(original);text=parsed['sections']['.text']
        for label,address in changes:
            offset=text['offset']+address-text['address']
            assert text['offset']<=offset<text['offset']+text['size']
            changed=bytearray(original);changed[offset]^=1
            target=output/f'{parsed["bits"]}-transport-{label}.elf';target.write_bytes(changed)
            pair=list(paths);pair[index]=target
            reject(f'{parsed["bits"]}-transport-{label}',
                lambda:runtime.descriptor_start_binding(*pair,symbols),controls)
    names=('descriptor_start_arguments_site','descriptor_arguments_site','long64',
        'descriptor_start_call_site','descriptors_call_site','descriptor_start_call_return',
        'descriptors_call_return','descriptor_start_guard_return','descriptor_activate_site',
        'activation_start_arguments_site','descriptor_request','idt','gdt','fatal_status',component.EXPORT)
    for name in names:
        changed=dict(symbols);changed[name]+=1
        reject('symbol-'+name,lambda:runtime.descriptor_start_binding(*paths,changed),controls)
    for name in ('descriptor_count_site','descriptor_status_site','descriptor_start_count_site','descriptor_start_status_site'):
        changed=dict(symbols);changed[name]=site
        reject('old-publication-'+name,lambda:runtime.descriptor_start_binding(*paths,changed),controls)
    assert len(controls)==43
    return controls


def native_controls(layer,paths,output,*,bootcall_inputs=None):
    inputs=owner.bootcall_inputs(layer) if bootcall_inputs is None else bootcall_inputs
    controls=[]
    def check(parsed):
        graph=owner.descriptor_start_graph_text_binding(layer,parsed)
        aggregate=bootcall.bind_image(inputs,parsed)
        assert (aggregate['contributing_objects'],aggregate['metadata_bytes'],
            aggregate['metadata_records'],aggregate['external_call_sites'])==(3,2656,8,5)
        return graph,aggregate
    for path in paths:
        original=path.read_bytes();parsed=runtime.elf(original);text=parsed['sections']['.text']
        graph,aggregate=check(parsed);caller=graph[component.EXPORT];provider=graph[component.PROVIDER]
        metadata=parsed['sections'][aggregate['metadata_section']]
        targets=[]
        for label,row in (('caller',caller),('provider',provider)):
            targets.extend([(label+'-first',text['offset']+row['text_base']-text['address']),
                (label+'-last',text['offset']+row['text_base']+row['text_bytes']-1-text['address'])])
        assert len(caller['relocations'])==1
        targets.append(('caller-relocation',text['offset']+caller['text_base']-text['address']+caller['relocations'][0]['offset']))
        for label,offset in (('stop-metadata',0),('activation-metadata',672),('paging-metadata',1664),('metadata-last',2655)):
            targets.append((label,metadata['offset']+offset))
        assert len(targets)==9
        for label,offset in targets:
            changed=bytearray(original);changed[offset]^=1
            target=output/f'{parsed["bits"]}-native-{label}.elf';target.write_bytes(changed)
            reject(f'{parsed["bits"]}-native-{label}',lambda:check(runtime.elf(target.read_bytes())),controls)
    assert len(controls)==18
    return controls

def physical_controls(physical):
    symbols,loads,roots=physical['symbols'],physical['allocated_load_segments'],physical['resident_roots']
    controls=[]
    runtime.descriptor_start_physical_views(symbols,loads,roots)
    for name in ('idt','tss','descriptor_state','descriptor_tables_observation_end',
            'descriptor_state_reserved','user_context','elf_pages_state','stop_report_state',
            'gdt','descriptor_request','boot_request','pml4'):
        changed=dict(symbols);changed[name]+=8
        reject('physical-symbol-'+name,
            lambda:runtime.descriptor_start_physical_views(changed,loads,roots),controls)
    for name,target in (('descriptor_state','descriptor_state_reserved'),
            ('descriptor_state_reserved','descriptor_state'),('descriptor_request','idt'),('gdt','idt')):
        changed=dict(symbols);changed[name]=symbols[target]
        reject('physical-alias-'+name+'-'+target,
            lambda:runtime.descriptor_start_physical_views(changed,loads,roots),controls)
    for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        changed=dict(symbols);changed[stem+'_stack']=symbols['idt'];changed[stem+'_top']=changed[stem+'_stack']+size
        reject('physical-stack-overlap-'+stem,
            lambda:runtime.descriptor_start_physical_views(changed,loads,roots),controls)
    for name in ('idt','descriptor_state','descriptor_request','gdt','pml4'):
        changed=copy.deepcopy(roots);next(row for row in changed if row['name']==name)['bytes']+=8
        reject('physical-resident-size-'+name,
            lambda:runtime.descriptor_start_physical_views(symbols,loads,changed),controls)
        missing=[row for row in roots if row['name']!=name]
        reject('physical-missing-resident-'+name,
            lambda:runtime.descriptor_start_physical_views(symbols,loads,missing),controls)
    for name,first,size in (('added-aggregate',symbols['idt'],4216),
            ('old-slot-authority',symbols['descriptor_state_reserved'],16)):
        changed=copy.deepcopy(roots);changed.append(dict(name=name,start=first,end=first+size,bytes=size,kind='mutable'))
        reject('physical-'+name,lambda:runtime.descriptor_start_physical_views(symbols,loads,changed),controls)
    changed=copy.deepcopy(roots);changed.append(dict(next(row for row in roots if row['name']=='descriptor_state')))
    reject('physical-duplicate-state-authority',lambda:runtime.descriptor_start_physical_views(symbols,loads,changed),controls)
    changed=copy.deepcopy(roots);shifted=dict(symbols);shifted['pml4']=symbols['idt']
    for row in changed:
        if row['name']=='pml4':row.update(start=shifted['pml4'],end=shifted['pml4']+24576)
    reject('physical-live-page-tables-overlap',
        lambda:runtime.descriptor_start_physical_views(shifted,loads,changed),controls)
    for label,required,replacement in (('mutable-executable',6,7),('mutable-readonly',6,4),('request-writable',5,7)):
        changed=copy.deepcopy(loads)
        for row in changed:
            if row['flags']==required:row['flags']=replacement
        reject('physical-load-'+label,lambda:runtime.descriptor_start_physical_views(symbols,changed,roots),controls)
    for name,first,size in (('tables',symbols['idt'],4216),('reserved',symbols['descriptor_state_reserved'],16)):
        changed=copy.deepcopy(loads)
        owner=next(row for row in changed if row['physical']<=first<first+size<=row['physical']+row['memory_bytes'])
        owner['file_bytes']=first+size-owner['physical']
        reject('physical-'+name+'-not-zero-filled',
            lambda:runtime.descriptor_start_physical_views(symbols,changed,roots),controls)
    changed=copy.deepcopy(loads);first=symbols['idt']
    for row in changed:
        if row['physical']<=first<first+4216<=row['physical']+row['memory_bytes']:
            row['memory_bytes']=first+4215-row['physical']
    reject('physical-table-load-truncated',
        lambda:runtime.descriptor_start_physical_views(symbols,changed,roots),controls)
    for label,checker in (('context',runtime.context_start_physical_views),
            ('paging',runtime.paging_start_physical_views),('exec',runtime.exec_start_physical_views),
            ('pages',runtime.pages_start_physical_views)):
        checker(symbols,loads,roots)
        for key in ('descriptor_state','descriptor_state_reserved'):
            changed=dict(symbols)
            changed[key]=symbols['descriptor_state_reserved' if key=='descriptor_state' else 'descriptor_state']
            reject('physical-'+label+'-'+key+'-alias',lambda:checker(changed,loads,roots),controls)
        changed=copy.deepcopy(roots);first=symbols['descriptor_state_reserved']
        changed.append(dict(name='unauthorized-reserved',start=first,end=first+16,bytes=16,kind='mutable'))
        reject('physical-'+label+'-reserved-authority',lambda:checker(symbols,loads,changed),controls)
    return controls

def custody_controls(layer,output):
    controls=[];key='preserved_paging_activate_runtime_report'
    missing=dict(layer);missing.pop(key)
    reject('predecessor-missing',lambda:owner.read_preserved_runtime(missing),controls)
    for label,field,value in (('digest','sha256','0'*64),('size','bytes',layer[key]['bytes']+1),
            ('path','path',str(output/'missing-predecessor.json'))):
        changed=dict(layer);changed[key]=dict(layer[key]);changed[key][field]=value
        reject('predecessor-'+label,lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['descriptor_start_predecessor_storage']='embedded-unbound'
    reject('predecessor-storage',lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(layer);changed['preserved_paging_activate_runtime_native']={}
    reject('predecessor-embedded-copy',lambda:owner.read_preserved_runtime(changed),controls)
    assert len(controls)==6
    return controls


def run(runtime_report,output):
    runtime_report,output=Path(runtime_report).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-descriptor-start-runtime-binding.v1',status='FAIL',
        runtime_report=owner.identity(runtime_report),native_executions=0,guest_executions=0,
        changed_image_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);layer=descriptor_start_layer(built['native']);part=layer['descriptor_start']
        runtime_count={loader_owner.SCHEMA:100,dispatch_owner.SCHEMA:101}[built['native']['schema']]
        assert built['native_linked_object_count']==built['native']['linked_object_count']==runtime_count
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==95
        previous=owner.read_preserved_runtime(layer);assert previous['linked_object_count']==94
        assert layer['object_paths'][:94]==previous['object_paths']
        assert layer['object_sha256'][:94]==previous['object_sha256']
        assert layer['object_paths'][94:]==[part['caller']['path']]
        assert layer['ordinary_graph_sizes']==previous['ordinary_graph_sizes']+[2]
        provider=previous['boot_policy']['descriptor_native'];compiled=part['providers'][component.PROVIDER]
        assert Path(provider['path']).read_bytes()==Path(compiled['path']).read_bytes()
        assert layer['object_paths'].count(provider['path'])==1 and compiled['path'] not in layer['object_paths']
        gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][name]['path']) for name in ('linked','image')]
        transport=runtime.descriptor_start_binding(*paths,symbols)
        assert transport==built['native_descriptor_start_binding']
        assert transport['root_bytes']==[2128,4216,72] and transport['provider_root_bytes']==[2128,4200,72]
        assert transport['coordinator_status_bits']==64 and transport['provider_status_bits']==32
        assert transport['activation_only_after_full_width_zero']
        assert transport['assembly_count_or_status_publications'] is False
        assert len(built['native_call_binding'])==25
        assert built['native_call_binding']['descriptors']['target_symbol']==component.EXPORT
        views=runtime.descriptor_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_descriptor_start_containment']
        assert views['views']==physical['native_descriptor_start_views']
        assert views['joint_table_observation_authority'] and views['table_and_observation_exactly_adjacent']
        assert views['no_overlapping_aggregate_root'] and views['live_page_tables_excluded']
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots']==0
        cross={}
        for name,checker in (('context',runtime.context_start_physical_views),
                ('paging',runtime.paging_start_physical_views),('exec',runtime.exec_start_physical_views),
                ('pages',runtime.pages_start_physical_views)):
            proof=checker(symbols,physical['allocated_load_segments'],physical['resident_roots'])
            assert proof==physical['native_'+name+'_start_containment']
            assert proof['resident_inventory_unchanged_scope']=='ROOTS names and declared byte sizes only'
            assert proof['descriptor_observation_relocation']==dict(old_address=symbols['descriptor_state_reserved'],
                new_address=symbols['descriptor_state'],bytes=16)
            cross[name]=proof
        assert cross['context']['reserved_preserved_gap']==[1200,16]
        assert cross['exec']['reserved_preserved_gap']==cross['pages']['reserved_preserved_gap']==[736,16]
        assert cross['paging']['descriptor_observation_preserved_region']==[155672,16]
        assert cross['paging']['former_observation_slot_outside_startup_aggregate']
        inputs=(dispatch_owner if built['native']['schema']==dispatch_owner.SCHEMA else loader_owner).bootcall_inputs(built['native']);graphs=[];aggregates=[]
        bootcall.require_extension(owner.bootcall_inputs(layer),inputs)
        for path in paths:
            parsed=runtime.elf(path.read_bytes())
            graphs.append(owner.descriptor_start_graph_text_binding(layer,parsed))
            aggregate=bootcall.bind_image(inputs,parsed)
            assert (aggregate['object_inventory_count'],aggregate['contributing_objects'],aggregate['metadata_bytes'],
                aggregate['metadata_records'],aggregate['external_call_sites'])==(runtime_count,3,2656,8,5)
            assert [row['object_index'] for row in aggregate['metadata_blocks']]==[91,92,93]
            aggregates.append(aggregate)
        assert graphs[0]==graphs[1] and aggregates[0]==aggregates[1]
        executable=built['executable']['executable_binding']
        assert graphs[0]==executable['descriptor_start_graph_native_text']
        assert aggregates[0]==executable['bootcall_aggregate']
        assert executable['base_native_object_count']==runtime_count-1 and executable['total_native_object_count']==runtime_count
        assert executable['descriptor_start_existing_objects_unchanged']==94
        stack=built['boot_stack_proof']
        assert not stack['candidate_only'] and stack['required_stack_bytes']<=stack['configured_stack_bytes']==65536
        assert stack['minimum_capacity_multiple']==3 and stack['additional_reserve_bytes']==4096
        groups=dict(custody=custody_controls(layer,output),
            transport=transport_controls(paths,symbols,output),
            native=native_controls(layer,paths,output,bootcall_inputs=inputs),
            physical=physical_controls(physical))
        controls=[row for group in groups.values() for row in group]
        assert len({row['name'] for row in controls})==len(controls)
        assert all(row['status']=='REJECT' and row['executed'] is False for row in controls)
        assert owner.identity(runtime_report)==report['runtime_report']
        for name,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(layer['object_paths'],layer['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,receipt in built['source_inputs'].items():assert owner.identity(ROOT/name)==receipt
        report.update(status='PASS',native_object_count=95,current_runtime_native_object_count=built['native_linked_object_count'],
            preserved_predecessor_objects=94,assembly_call_sites=25,rejected_controls=len(controls),
            controls=controls,control_groups={name:len(rows) for name,rows in groups.items()},
            native_report=layer['descriptor_start_report'],transport=transport,physical=views,
            preceding_coordinator_physical_proofs=cross,native_graph=graphs[0],
            new_closed_ordinary_graphs=1,closed_graph_objects=2,closed_graph_abi_records=3,
            closed_graph_relocations=1,ordinary_graph_capacity=24,original_provider_instances=1,
            original_provider_path=provider['path'],original_provider_objects_unchanged=True,
            preserved_predecessor_report=layer['preserved_paging_activate_runtime_report'],
            native_coordinator_source=part['binding']['source'],
            bootcall_aggregate=aggregates[0],aggregate_bootcall_metadata_bound=True,
            bootcall_metadata_blocks=3,bootcall_metadata_bytes=2656,
            descriptor_observations_owned_by_hia=True,assembly_descriptor_observation_publications=False,
            joint_table_observation_authority=True,table_and_observation_exactly_adjacent=True,
            old_context_slot_reserved_without_resident_authority=True,
            original_images_and_sources_preserved=True,
            boot_stack={name:stack[name] for name in ('maximum_stack_bytes','required_stack_bytes',
                'configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')})
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.runtime_report,args.output)
    print(json.dumps({name:report[name] for name in ('status','native_object_count',
        'preserved_predecessor_objects','assembly_call_sites','rejected_controls')}))


if __name__=='__main__':main()
