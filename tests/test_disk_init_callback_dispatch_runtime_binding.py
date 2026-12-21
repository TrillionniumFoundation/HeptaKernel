#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind runtime101 dispatch custody, shared provider and complete transport.

Changed objects and images are unexecuted structural inputs. The preserved
loader100 and fixed timercall99 proofs retain their own inventories.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import struct
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-dispatch runtime binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as owner

SCHEMA='heptakernel.disk-init-callback-dispatch-runtime-binding.v1'
SYMBOLS=('bridge_call_return','callback_dispatch_arguments_site','callback_dispatch_call_site',
    'callback_dispatch_call_return','callback_dispatch_action_site','callback_dispatch_action_return',
    'callback_dispatch_guard_return','callback_finish_restore_frame_site',
    'callback_finish_restore_return','callback_finish_return_end','process_exit','fatal_status',
    'captured_frame','runtime_state','exec_fetch_context','exec_fetch_context_end',
    owner.EXPORT,owner.PROVIDER)


def reject(name,operation,controls,**evidence):
    try:operation()
    except (AssertionError,KeyError,ValueError,IndexError,struct.error) as error:
        controls.append(dict(name=name,status='REJECT',executed=False,
            exception=type(error).__name__,**evidence))
    else:raise AssertionError(('changed callback-dispatch evidence accepted',name))


def custody_controls(current,output):
    controls=[];key='preserved_loader_alias_start_runtime_report'
    previous=owner.read_preserved_runtime(current)
    changed=dict(current);changed.pop(key)
    reject('custody-missing-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    for name,field,value in (('digest','sha256','0'*64),('size','bytes',current[key]['bytes']+1),
                            ('path','path',str(output/'missing-predecessor.json'))):
        changed=dict(current);changed[key]=dict(current[key]);changed[key][field]=value
        reject('custody-predecessor-'+name,lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(current,callback_dispatch_predecessor_storage='unbound-copy')
    reject('custody-predecessor-storage',lambda:owner.read_preserved_runtime(changed),controls)
    changed=dict(current,preserved_loader_alias_start_runtime_native={})
    reject('custody-embedded-predecessor',lambda:owner.read_preserved_runtime(changed),controls)
    for name,field,value in (
        ('schema','schema',owner.SCHEMA),('status','status','FAIL'),
        ('output','output',str(output/'wrong-predecessor-output')),
        ('count','linked_object_count',101),('paths','object_paths',previous['object_paths'][:-1]),
        ('digests','object_sha256',previous['object_sha256'][:-1])):
        directory=output/('custody-authenticated-'+name)
        target=directory/'loader-alias-start-runtime/report.json'
        target.parent.mkdir(parents=True,exist_ok=False)
        altered=dict(previous,output=str(target.parent));altered[field]=value
        owner.write_json(target,altered)
        changed=dict(current,output=str(directory));changed[key]=owner.identity(target)
        reject('custody-authenticated-'+name,lambda:owner.read_preserved_runtime(changed),controls,
            changed_predecessor=changed[key])
    assert len(controls)==12
    return controls


def inventory_controls(current,output):
    controls=[];previous=owner.read_preserved_runtime(current)
    baseline=owner.inventory_extension(current)
    def alter(name,change):
        changed=copy.deepcopy(current);change(changed)
        reject('inventory-'+name,lambda:owner.inventory_extension(changed),controls)
    alter('reported-count',lambda r:r.update(linked_object_count=100))
    alter('truncated-paths',lambda r:r['object_paths'].pop())
    alter('truncated-digests',lambda r:r['object_sha256'].pop())
    def reorder(r):
        r['object_paths'][0],r['object_paths'][1]=r['object_paths'][1],r['object_paths'][0]
        r['object_sha256'][0],r['object_sha256'][1]=r['object_sha256'][1],r['object_sha256'][0]
    alter('prefix-order',reorder)
    alter('duplicate-appended',lambda r:r['object_paths'].__setitem__(-1,r['object_paths'][90]))
    alter('prefix-digest',lambda r:r['object_sha256'].__setitem__(0,'0'*64))
    alter('appended-digest',lambda r:r['object_sha256'].__setitem__(-1,'0'*64))
    def extra(r):
        r['object_paths'].append(str(output/'unaccounted.o'))
        r['object_sha256'].append('0'*64)
    alter('extra-object',extra)
    provider=previous['callback_finish']['caller']
    copy_path=output/'unexecuted-identical-provider-copy.o'
    copy_path.write_bytes(Path(provider['path']).read_bytes())
    assert owner.identity(copy_path)['sha256']==provider['object_sha256']
    alter('same-bytes-separate-provider-path',
        lambda r:r['callback_dispatch']['providers'][owner.PROVIDER].update(path=str(copy_path)))
    alter('shared-provider-source-identity',
        lambda r:r['callback_dispatch']['providers'][owner.PROVIDER].update(source_sha256='0'*64))
    alter('missing-shared-provider',lambda r:r['callback_dispatch'].update(providers={}))
    for field,value in (('sha256','0'*64),('bytes',current['loader_alias_start_inventory_extension_file']['bytes']+1)):
        alter('loader-extension-'+field,lambda r,f=field,v=value:
              r['loader_alias_start_inventory_extension_file'].__setitem__(f,v))
    fixed=owner.timercall_inputs(current)
    assert fixed==owner.base.timercall_inputs(previous) and len(fixed['object_paths'])==99
    reject('fixed-timercall-rejects-current101',
        lambda:owner.timercall.make_inputs(current['object_paths'],current['object_sha256'],
            fixed['caller'],fixed['provider']),controls)
    assert owner.inventory_extension(current)==baseline and len(controls)==14
    return controls


def object_controls(current,output):
    """Refresh each copied object's SHA; reject its actual malformed structure."""
    controls=[];caller=current['callback_dispatch']['caller']
    original=Path(caller['path']).read_bytes();parsed=owner.dispatch_object(caller)
    section=parsed['sections'];marker=b'.note.GNU-stack\0'
    assert original.count(marker)==1
    def changed_object(name,raw):
        raw=bytes(raw);target=output/('unexecuted-object-'+name+'.o');target.write_bytes(raw)
        changed=dict(caller,path=str(target),object_sha256=owner.sha(raw))
        reject('object-'+name,lambda:owner.dispatch_object(changed),controls,
            changed_object=owner.identity(target),changed_object_sha_refreshed=True)
    for name in ('.hia.babi','.hia.tabi','.extra'):
        replacement=name.encode()+b'\0'
        changed_object('unexpected-empty-'+name[1:].replace('.','-'),
            original.replace(marker,replacement+bytes(len(marker)-len(replacement))))
    relocation=section['.rela.text'];at,info,addend=struct.unpack('<QQq',relocation['data'])
    for name,offset,fmt,value in (
        ('wrong-relocation-kind',relocation['offset']+8,'<Q',(info&~0xffffffff)|1),
        ('wrong-relocation-addend',relocation['offset']+16,'<q',-8),
        ('out-of-range-relocation',relocation['offset'],'<Q',0),
        ('missing-import-symbol',relocation['offset']+8,'<Q',info&0xffffffff)):
        raw=bytearray(original);struct.pack_into(fmt,raw,offset,value);changed_object(name,raw)
    raw=bytearray(original);raw[section['.text']['offset']+at-1]=0x90
    changed_object('non-call-relocation',raw)
    raw=bytearray(original);raw[section['.text']['offset']+at]=1
    changed_object('nonzero-unlinked-call-placeholder',raw)
    raw=bytearray(original);raw[section['.hia.abi']['offset']]^=1
    changed_object('changed-ordinary-abi',raw)
    assert len(controls)==10
    assert Path(caller['path']).read_bytes()==original
    return controls


def transport_controls(paths,symbols,output):
    controls=[];scratch=output/'unexecuted-transport-control.elf'
    chunks=(('arguments',symbols['callback_dispatch_arguments_site'],30),
        ('call',symbols['callback_dispatch_call_site'],5),
        ('action',symbols['callback_dispatch_action_site'],6),
        ('guard',symbols['callback_dispatch_action_return'],9),
        ('restore-frame',symbols['callback_finish_restore_frame_site'],7),
        ('epilogue',symbols['callback_finish_restore_return'],15))
    assert sum(size for _,_,size in chunks)==72
    assert not scratch.exists()
    try:
        for index,path in enumerate(paths):
            original=path.read_bytes();parsed=runtime.elf(original);text=parsed['sections']['.text']
            def change(name,address,after=None,before=None):
                offset=text['offset']+address-text['address']
                assert text['offset']<=offset<text['offset']+text['size']
                if before is not None:assert original[offset]==before
                raw=bytearray(original);raw[offset]=(raw[offset]^1) if after is None else after
                assert raw[offset]!=original[offset];scratch.write_bytes(raw)
                pair=list(paths);pair[index]=scratch
                reject(f'transport-{parsed["bits"]}-{name}',
                    lambda:runtime.callback_dispatch_binding(*pair,symbols),controls,
                    image_bits=parsed['bits'],file_offset=offset,original_byte=original[offset],
                    changed_byte=raw[offset],changed_image_sha256=owner.sha(raw))
            for name,address,size in chunks:
                for byte in range(size):change(name+'-byte-'+str(byte),address+byte)
            site=symbols['callback_dispatch_arguments_site']
            for name,address,before,after in (
                ('truncated-bridge-result',site,0x49,0x41),
                ('truncated-frame-root',site+3,0x48,0x40),
                ('truncated-frame-scalar',site+27,0x49,0x41),
                ('truncated-terminal-action',symbols['callback_dispatch_action_site'],0x48,0x40),
                ('truncated-refusal-result',symbols['callback_dispatch_action_return'],0x48,0x40)):
                change(name,address,after,before)
        for name in SYMBOLS:
            changed=dict(symbols);changed[name]+=1
            reject('transport-symbol-'+name,
                lambda:runtime.callback_dispatch_binding(*paths,changed),controls)
    finally:
        if scratch.exists():scratch.unlink()
    assert len(SYMBOLS)==18 and len(controls)==172
    return controls


def text_controls(current,paths,output):
    controls=[];scratch=output/'unexecuted-text-control.elf'
    try:
        for path in paths:
            raw=path.read_bytes();parsed=runtime.elf(raw)
            graph=owner.callback_dispatch_graph_text_binding(current,parsed)
            for export,row in graph.items():
                short='dispatch' if export==owner.EXPORT else 'shared-finish'
                points=[('text-first','.text',row['text_base'],False),
                        ('text-last','.text',row['text_base']+row['text_bytes']-1,False),
                        ('abi-first','.hia.abi',row['metadata_offset'],True),
                        ('abi-last','.hia.abi',row['metadata_offset']+row['metadata_bytes']-1,True)]
                if export==owner.EXPORT:
                    assert len(row['relocations'])==1
                    points.append(('rel32-target','.text',row['text_base']+row['relocations'][0]['offset'],False))
                for name,section_name,address,relative in points:
                    section=parsed['sections'][section_name]
                    offset=section['offset']+address-(0 if relative else section['address'])
                    assert section['offset']<=offset<section['offset']+section['size']
                    changed=bytearray(raw);changed[offset]^=1;scratch.write_bytes(changed)
                    reject(f'complete-{parsed["bits"]}-{short}-{name}',
                        lambda:owner.callback_dispatch_graph_text_binding(current,runtime.elf(scratch.read_bytes())),
                        controls,image_bits=parsed['bits'],file_offset=offset,
                        changed_image_sha256=owner.sha(changed))
    finally:
        if scratch.exists():scratch.unlink()
    assert len(controls)==18
    return controls


def physical_controls(physical):
    controls=[];symbols=physical['symbols'];loads=physical['allocated_load_segments']
    roots=physical['resident_roots']
    baseline=runtime.callback_dispatch_physical_views(symbols,loads,roots)
    assert baseline==physical['native_callback_dispatch_containment']
    def alter(name,change):
        state=copy.deepcopy((symbols,loads,roots));change(*state)
        reject('physical-'+name,lambda:runtime.callback_dispatch_physical_views(*state),controls)
    def root(rows,name):return next(row for row in rows if row['name']==name)
    def segment(s,rows,name):
        return next(row for row in rows if row['physical']<=s[name]<row['physical']+row['memory_bytes'])
    alter('runtime-alias',lambda s,l,r:s.__setitem__('runtime_state',s['runtime_state']+8))
    alter('runtime-extent',lambda s,l,r:s.__setitem__('exec_fetch_context_end',s['exec_fetch_context_end']-1))
    alter('captured-slot-origin',lambda s,l,r:s.__setitem__('captured_frame',s['captured_frame']+8))
    alter('syscall-top-alignment',lambda s,l,r:s.__setitem__('syscall_top',s['syscall_top']+1))
    alter('syscall-stack-alignment',lambda s,l,r:s.__setitem__('syscall_stack',s['syscall_stack']+1))
    for stem,size in (('boot',65536),('fault',16384),('irq',262144)):
        def overlap(s,l,r,stem=stem,size=size):
            s[stem+'_stack']=s['syscall_top']-160
            s[stem+'_top']=s[stem+'_stack']+size
        alter('frame-overlaps-'+stem,overlap)
    for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        def overlap(s,l,r,stem=stem,size=size):
            s[stem+'_stack']=s['runtime_state']-16
            s[stem+'_top']=s[stem+'_stack']+size
        alter('runtime-overlaps-'+stem,overlap)
    alter('missing-frame-owner',lambda s,l,r:r.remove(root(r,'syscall_stack')))
    alter('short-frame-owner',lambda s,l,r:root(r,'syscall_stack').__setitem__('bytes',262143))
    alter('readonly-runtime-load',lambda s,l,r:segment(s,l,'runtime_state').__setitem__('flags',4))
    alter('ambiguous-runtime-load',lambda s,l,r:l.append(copy.deepcopy(segment(s,l,'runtime_state'))))
    alter('partial-frame-load',lambda s,l,r:segment(s,l,'syscall_stack').__setitem__(
        'memory_bytes',s['syscall_top']-1-segment(s,l,'syscall_stack')['physical']))
    assert len(controls)==17 and runtime.callback_dispatch_physical_views(symbols,loads,roots)==baseline
    return controls


def run(runtime_report,output):
    runtime_report,output=Path(runtime_report).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),
        runtime_report=owner.identity(runtime_report),checker=owner.identity(__file__),
        native_executions=0,privileged_host_executions=0,guest_executions=0,
        changed_image_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        built=runtime.verify_runtime(runtime_report);current=built['native']
        assert current['schema']==owner.SCHEMA and current['linked_object_count']==101
        previous=owner.read_preserved_runtime(current);part=current['callback_dispatch']
        assert previous['schema']==owner.base.SCHEMA and previous['linked_object_count']==100
        owner.verify_component(part,previous)
        provider=owner.original_provider(previous)['caller'];caller=part['caller']
        assert current['object_paths']==previous['object_paths']+[caller['path']]
        assert current['object_sha256']==previous['object_sha256']+[caller['object_sha256']]
        assert current['ordinary_graph_sizes']==previous['ordinary_graph_sizes']+[2]
        assert current['compiler_identities']==previous['compiler_identities']
        assert current['toolchains']==previous['toolchains']
        assert current['object_paths'].count(provider['path'])==1 and current['object_paths'][90]==provider['path']
        assert part['providers']=={owner.PROVIDER:provider}
        assert part['graph']['object_paths']==[caller['path'],provider['path']]
        gate=part['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,3,1,24,0)
        assert part['native_object_count']==2 and part['original_provider_count']==1
        assert part['provider_object_shared_without_recompilation'] is True
        assert part['stack']['required_stack_bytes']<=part['stack']['fixed_stack_bytes']==65536
        assert owner.component.source_binding()==part['binding']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in parsed]==[64,32]
        physical=built['physical_binding'];symbols=physical['symbols']
        transport=runtime.callback_dispatch_binding(*paths,symbols)
        assert transport==built['native_callback_dispatch_binding']
        for key,size in (('argument_bytes_hex',30),('call_bytes_hex',5),('action_bytes_hex',6),
                         ('status_guard_bytes_hex',9),('frame_restore_bytes_hex',7),('epilogue_bytes_hex',15)):
            assert len(bytes.fromhex(transport[key]))==size
        assert transport['root_bytes']==[160,512] and transport['machine_argument_words']==6
        assert (transport['bridge_result_argument_bits'],transport['bridge_classification_bits'],
                transport['terminal_action_bits'],transport['status_bits'])==(64,32,64,64)
        assert transport['terminal_action']==16 and transport['success_status']==0
        for key in ('complete_bridge_rax_preserved_in_r9','bridge_result_copied_before_root_materialization',
                    'bridge_classification_owned_by_hia','original_finish_provider_shared',
                    'terminal_exit_bypasses_completion','frame_scalar_matches_passed_root',
                    'captured_frame_reloaded_after_success','original_process_exit_owner_preserved',
                    'original_saved_register_restore'):
            assert transport[key] is True
        assert transport['assembly_bridge_result_classification'] is False
        assert transport['assembly_direct_callback_finish_calls']==0
        assert built['callback_dispatch_owned_by_hia'] is True
        assert built['assembly_callback_bridge_result_classification'] is False
        assert built['assembly_direct_callback_finish_calls']==0
        assert built['callback_dispatch_compiler_profile']==owner.PROFILE
        calls=built['native_call_binding']
        assert len(calls)==25 and calls['callback_dispatch']['target_symbol']==owner.EXPORT
        assert 'callback_finish' not in calls and owner.PROVIDER not in {row['target_symbol'] for row in calls.values()}
        extension=owner.inventory_extension(current)
        receipt=current['callback_dispatch_inventory_extension_file']
        assert receipt==owner.identity(receipt['path'])
        assert json.loads(Path(receipt['path']).read_bytes())==extension
        assert (extension['certified_prefix_count'],extension['current_inventory_count'],
                extension['appended_object_index'],extension['shared_provider_index'])==(100,101,100,90)
        assert (extension['appended_ordinary_abi_records'],extension['closed_graph_abi_records'],
                extension['appended_relocations'])==(2,3,1)
        old_inputs=owner.base.bootcall_inputs(previous);inputs=owner.bootcall_inputs(current)
        owner.bootcall.require_extension(old_inputs,inputs)
        assert len(old_inputs['object_paths'])==100 and len(inputs['object_paths'])==101
        assert inputs['callers']==old_inputs['callers']
        timer_inputs=owner.timercall_inputs(current)
        assert timer_inputs==owner.base.timercall_inputs(previous) and len(timer_inputs['object_paths'])==99
        executable=built['executable']['executable_binding']
        assert (executable['base_native_object_count'],executable['new_native_object_count'],
                executable['total_native_object_count'])==(100,1,101)
        assert executable['callback_dispatch_inventory_extension']==extension
        assert executable['loader_alias_start_inventory_extension']==owner.base.inventory_extension(previous)
        prefix=owner.base.linked_binding(previous,*paths)
        assert prefix['total_native_object_count']==100
        assert executable['timercall_aggregate']==prefix['timercall_aggregate']
        assert executable['timercall_images']==prefix['timercall_images']
        assert executable['timercall_aggregate']['object_inventory_count']==99
        for image,old_image,loaded in zip(parsed,prefix['images'],executable['images'],strict=True):
            graph=owner.callback_dispatch_graph_text_binding(current,image)
            assert graph==executable['callback_dispatch_graph_native_text']
            assert graph[owner.PROVIDER]==old_image['native'][90]
            assert len(loaded['native'])==101 and loaded['native'][:100]==old_image['native']
            assert loaded['native'][-1]==graph[owner.EXPORT]
            assert len(graph[owner.EXPORT]['relocations'])==1 and not graph[owner.PROVIDER]['relocations']
            old=owner.bootcall.bind_image(old_inputs,image);new=owner.bootcall.bind_image(inputs,image)
            assert (old['object_inventory_count'],new['object_inventory_count'])==(100,101)
            assert set(old)==set(new) and all(old[k]==new[k] for k in old if k not in ('object_inventory_count','input_sha256'))
            assert new==executable['bootcall_aggregate']
            timer=owner.timercall.bind_image(timer_inputs,image)
            assert timer['object_inventory_count']==99
            assert {k:v for k,v in timer.items() if k!='validated_image_bits'}==executable['timercall_aggregate']
        views=runtime.callback_dispatch_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_callback_dispatch_containment']
        assert views['original_finish_provider_views_preserved'] and views['new_resident_roots']==0
        assert views['views']==physical['native_callback_dispatch_views']
        exit_stack=built['syscall_exit_stack_proof'];normal_stack=built['callback_finish_stack_proof']
        assert exit_stack['schema']=='heptakernel.disk-init-syscall-exit-stack-proof.v3'
        assert exit_stack['actual_dispatch_kind']==exit_stack['expected_dispatch_kind']=='hia-callback-dispatch-v1'
        assert exit_stack['dispatch_complete_original_provider_chain_bound'] is True
        assert normal_stack['schema']=='heptakernel.disk-init-callback-dispatch-stack-proof.v1'
        assert normal_stack['callback_dispatch_transport_bound'] and normal_stack['original_finish_provider_shared']
        assert normal_stack['captured_frame_return_restored'] and normal_stack['ordinary_callback_ret_bound']
        for proof,capacity in ((built['boot_stack_proof'],65536),(built['fault_stack_proof'],16384),
                               (exit_stack,262144),(normal_stack,262144)):
            assert proof['status']=='PASS' and proof['configured_stack_bytes']==capacity
            assert proof['minimum_capacity_multiple']==3 and proof['additional_reserve_bytes']==4096
            assert proof['required_stack_bytes']==3*proof['maximum_stack_bytes']+4096<=capacity
        groups=dict(custody=custody_controls(current,output),inventory=inventory_controls(current,output),
            object=object_controls(current,output),transport=transport_controls(paths,symbols,output),
            complete_text_and_abi=text_controls(current,paths,output),physical=physical_controls(physical))
        counts={name:len(rows) for name,rows in groups.items()}
        assert counts==dict(custody=12,inventory=14,object=10,transport=172,complete_text_and_abi=18,physical=17)
        controls=[row for group in groups.values() for row in group]
        assert len(controls)==len({row['name'] for row in controls})==243
        assert all(row['status']=='REJECT' and row['executed'] is False for row in controls)
        assert owner.identity(runtime_report)==report['runtime_report'] and owner.identity(__file__)==report['checker']
        for name,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][name]
        for path,digest in zip(current['object_paths'],current['object_sha256'],strict=True):
            assert owner.sha(Path(path).read_bytes())==digest
        for name,identity in built['source_inputs'].items():
            assert owner.identity(ROOT/name)==identity
            retained=Path(built['output'])/'inputs'/name
            assert owner.sha(retained.read_bytes())==identity['sha256']
        assert not (output/'unexecuted-transport-control.elf').exists()
        assert not (output/'unexecuted-text-control.elf').exists()
        report.update(status='PASS',native_object_count=101,current_runtime_native_object_count=101,
            preserved_predecessor_objects=100,shared_provider_index=90,assembly_call_sites=25,
            native_report=current['callback_dispatch_report'],
            preserved_predecessor_report=current['preserved_loader_alias_start_runtime_report'],
            rejected_controls=len(controls),controls=controls,control_groups=counts,
            changed_transport_image_payloads=154,changed_text_image_payloads=18,
            changed_image_files_retained=0,image_consistency_checks=2,
            transport=transport,physical=views,inventory_extension=extension,
            complete_graph_text_and_abi=executable['callback_dispatch_graph_native_text'],
            original_100_objects_preserved=True,original_provider_row_and_path_shared=True,
            provider_recompiled=False,new_ordinary_graph_objects=2,new_inventory_objects=1,
            ordinary_abi_records=3,ordinary_graph_relocations=1,ordinary_gate_capacity=24,
            original_compiler_identities_preserved=True,fixed_timercall_input_inventory=99,
            current_bootcall_input_inventory=101,unchanged_bootcall_metadata_bytes=2656,
            unchanged_timercall_metadata_bytes=672,complete_default_stack_proofs_recomputed=True,
            source_inputs=built['source_inputs'],original_images_objects_and_sources_preserved=True,
            stack_proofs={name:{key:value[key] for key in ('schema','maximum_stack_bytes','required_stack_bytes',
                'configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')}
                for name,value in (('boot',built['boot_stack_proof']),('fault',built['fault_stack_proof']),
                    ('exit',exit_stack),('normal_callback',normal_stack))})
        report['artifacts']={str(path.relative_to(output)):owner.identity(path)
            for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(output/'report.json',report)
    return report


def verify_saved(path):
    path=Path(path).resolve();before=owner.identity(path)
    saved=json.loads(path.read_bytes())
    assert saved['schema']==SCHEMA and saved['status']=='PASS'
    assert saved['checker']==owner.identity(__file__)
    assert saved['runtime_report']==owner.identity(saved['runtime_report']['path'])
    output=Path(saved['output']);assert path==output/'report.json'
    assert not any(item.is_symlink() for item in output.rglob('*'))
    artifacts={str(item.relative_to(output)):owner.identity(item)
        for item in sorted(output.rglob('*')) if item.is_file() and item!=path}
    assert artifacts==saved['artifacts']
    with tempfile.TemporaryDirectory(prefix='callback-dispatch-static-replay-',dir=output.parent) as directory:
        replay=run(saved['runtime_report']['path'],Path(directory)/'controls')
        for key in ('control_groups','rejected_controls','transport','physical','inventory_extension',
                    'complete_graph_text_and_abi','stack_proofs','source_inputs',
                    'native_executions','guest_executions','privileged_host_executions'):
            assert replay[key]==saved[key],key
        fields=('name','status','executed','exception')
        assert [{k:row[k] for k in fields} for row in replay['controls']]==[
            {k:row[k] for k in fields} for row in saved['controls']]
    assert owner.identity(path)==before
    assert {name:owner.identity(output/name) for name in artifacts}==artifacts
    return dict(status='VERIFIED',saved_report=before,replayed_static_controls=243,
        native_executions=0,guest_executions=0,privileged_host_executions=0,
        unchanged_saved_artifacts=len(artifacts),runtime_qualified=False,full_linux_acceptance='HOLD')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--runtime-report',type=Path);group.add_argument('--verify-only',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.verify_only:
        result=verify_saved(args.verify_only)
        if args.output:
            args.output.mkdir(parents=True,exist_ok=False);owner.write_json(args.output/'report.json',result)
    else:
        if not args.output:parser.error('--runtime-report requires --output')
        result=run(args.runtime_report,args.output)
    keys=('status','native_object_count','rejected_controls','replayed_static_controls',
          'native_executions','guest_executions')
    print(json.dumps({key:result[key] for key in keys if key in result},sort_keys=True))


if __name__=='__main__':main()
