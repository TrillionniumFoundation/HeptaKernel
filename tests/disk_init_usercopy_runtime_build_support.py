#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve 64 native runtime objects and separately bind owned-page usercopy."""
from __future__ import annotations
import json
from pathlib import Path
import struct
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned-usercopy runtime binding requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_vm_runtime_build_support as base
import disk_init_usercopy_frame_build_support as frame_owner
import disk_init_usercopy_providers_build_support as providers_owner
import disk_init_usercopy_transfer_build_support as transfer_owner
import userviews_contract as user_contract
from hia_link_views_support import abi_records
sha,identity,image_elf,object_elf=base.sha,base.identity,base.image_elf,base.object_elf
write_json,sealed_objects,verify_originals=base.write_json,base.sealed_objects,base.verify_originals
_run,disk=base._run,base.disk
unified,STACK_SOURCE=base.unified,base.STACK_SOURCE
EXPORTS={**base.EXPORTS,'bridge':frame_owner.EXPORT,'usercopy_transfer':transfer_owner.EXPORT}
SHARED_EXPORTS={'vfs_exec_io_syscalls','native_disk_init_anon_ownership','vfs_exec_pio_syscalls','native_vfs_open_packet',
                'vfs_open_syscalls','native_vfs_legacy_open','open_owner_rwf','ram_file_positional','vfs_fionread_syscalls','vfs_dupfd_syscalls'}
SCHEMA='heptakernel.disk-init-usercopy-runtime-native-build.v1'

def source_paths():
    return sorted(set(base.source_paths())|set(frame_owner.source_paths())|
        set(providers_owner.source_paths())|set(transfer_owner.source_paths())|{Path(__file__).resolve()})

def _sources(*reports):
    result={}
    for report in reports:
        for name,row in report['source_inputs'].items():
            assert name not in result or result[name]==row
            result[name]=row
    result[str(Path(__file__).resolve())]=identity(Path(__file__).resolve())
    # The original memory builder discovers modules from sys.modules. A guest
    # observer imports additional qualification helpers after this build, so
    # its live source_paths() is not a native-build input manifest. Preserve and
    # verify every stored original input; require the deterministic additions.
    additions=(set(frame_owner.source_paths())|set(providers_owner.source_paths())|
        set(transfer_owner.source_paths())|{Path(__file__).resolve()})
    assert {str(path) for path in additions}<=set(result)
    return result

def _object_exports(raw):
    parsed=object_elf(raw);text=parsed['sections']['.text']
    return {name for name,row in parsed['symbols'].items() if row['info']==18 and row['section']==text['index']}

def _selection(original,providers,frame,transfer):
    """Deduplicate only the ten completely byte-identical ordinary providers."""
    original_rows=[];original_exports=set()
    for path,digest in zip(original['object_paths'],original['object_sha256'],strict=True):
        raw=Path(path).read_bytes();assert sha(raw)==digest
        names=_object_exports(raw);assert names and not names&original_exports
        original_exports|=names;original_rows.append((path,digest,raw,names))
    added_paths,added_hashes,selected,shared=[],[],[],[];new_exports=set()
    for path,digest in zip(providers['graph']['object_paths'],providers['graph']['object_sha256'],strict=True):
        raw=Path(path).read_bytes();assert sha(raw)==digest
        names=_object_exports(raw);assert names and not names&new_exports
        matches=[(old,value,exports) for old,value,data,exports in original_rows if data==raw]
        if matches:
            assert len(matches)==1
            old,value,exports=matches[0]
            assert value==digest and names==exports and names<=SHARED_EXPORTS
            shared.append(dict(provider_path=path,retained_path=old,object_sha256=digest,
                exports=sorted(names),complete_object_bytes_identical=True));selected.append(old)
        else:
            assert not names&original_exports
            added_paths.append(path);added_hashes.append(digest);selected.append(path);new_exports|=names
    assert len(shared)==10 and {name for row in shared for name in row['exports']}==SHARED_EXPORTS
    assert len(added_paths)==11 and len(selected)==21
    added_paths+=[frame['native']['path'],*transfer['object_paths']]
    added_hashes+=[frame['native']['object_sha256'],*transfer['object_sha256']]
    for path in added_paths[-2:]:
        names=_object_exports(Path(path).read_bytes())
        assert not names&(original_exports|new_exports);new_exports|=names
    assert len(added_paths)==len(added_hashes)==13
    return added_paths,added_hashes,selected,shared

def _ordinary_bindings(frame,selected):
    records=[row for path in selected for row in abi_records(Path(path))]
    exports=[row['name'] for row in records if row['kind']==2]
    assert len(exports)==len(set(exports))==21
    bound=user_contract.bind_ordinary_providers(frame['native']['contract'],records)
    assert {row['name'] for row in bound}==set(frame_owner.IMPORTS)-set(user_contract.TERMINALS)
    return bound

def _privileged_bindings(original,frame,transfer):
    imports={row['name']:row for row in frame['native']['contract']['records'] if row['kind']==1}
    old=original['vm_frame']['native']
    exported=[row for row in old['contract']['records'] if row['name']==base.frame_owner.EXPORT and row['kind']==2]
    assert len(exported)==1
    destination=exported[0];source=imports[base.frame_owner.EXPORT]
    assert destination['contract']==3
    for field in ('parameters','result','effects','register_words'):assert source[field]==destination[field]
    contract=transfer['binding']['contract'];source=imports[transfer_owner.EXPORT]
    assert (source['parameters'],source['result'],source['effects'],source['register_words'])==([6,6,7],1,30,6)
    assert contract['argument']=='plan:u64,plan_bytes:u64,owners:u64,owners_bytes:u64,stage:u64,stage_bytes:u64'
    assert contract['view_parameters']==['readbuf','readbuf','mutbuf']
    assert contract['result']=='u64' and contract['effect_mask']==30 and contract['root_bytes']==[192,65600,4096]
    assert contract['public_symbol_rename_only']
    return [dict(name=base.frame_owner.EXPORT,caller_contract=4,provider_contract=3,
        parameters=destination['parameters'],result=destination['result'],effects=destination['effects'],
        provider_path=old['path'],provider_object_sha256=old['object_sha256']),
        dict(name=transfer_owner.EXPORT,caller_contract=4,provider_profile=contract['profile'],
        parameters=source['parameters'],result=source['result'],effects=source['effects'],raw_register_words=6,
        root_bytes=contract['root_bytes'],provider_path=transfer['object_paths'][0],
        provider_object_sha256=transfer['object_sha256'][0],ordinary_abi_not_substituted=True)]

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output))
    try:
        original=base.build(output/'vm-runtime',args)
        providers=providers_owner.build(output/'usercopy-providers',args)
        frame=frame_owner.build(output/'usercopy-frame',args)
        transfer=transfer_owner.build(output/'usercopy-transfer',args,original)
        paths,hashes,selected,shared=_selection(original,providers,frame,transfer)
        sources=_sources(original,providers,frame,transfer);report=dict(original)
        report.update(schema=SCHEMA,status='COMPILED',output=str(output),
            preserved_vm_runtime_native=original,preserved_vm_runtime_report=identity(output/'vm-runtime/report.json'),
            usercopy_providers=providers,usercopy_providers_report=identity(output/'usercopy-providers/report.json'),
            usercopy_frame=frame,usercopy_frame_report=identity(output/'usercopy-frame/report.json'),
            usercopy_transfer=transfer,usercopy_transfer_report=identity(output/'usercopy-transfer/report.json'),
            source_inputs=sources,exports=EXPORTS,
            compiler_identities={**original['compiler_identities'],'user_views':frame['compiler']},
            toolchains={**original['toolchains'],'user_views':frame['compiler_qualification']},
            object_paths=original['object_paths']+paths,object_sha256=original['object_sha256']+hashes,
            new_object_paths=paths,new_object_sha256=hashes,
            base_native_object_count=64,new_native_object_count=13,linked_object_count=77,
            usercopy_ordinary_provider_object_count=11,usercopy_closed_graph_object_count=21,
            usercopy_shared_provider_object_count=10,usercopy_caller_object_count=1,
            usercopy_caller_import_count=19,usercopy_caller_external_call_sites=35,
            usercopy_privileged_terminal_object_count=1,standalone_object_count=17,
            standalone={**original['standalone'],**transfer['standalone']},
            selected_usercopy_ordinary_providers=selected,shared_usercopy_providers=shared,
            ordinary_usercopy_import_bindings=_ordinary_bindings(frame,selected),
            privileged_usercopy_import_bindings=_privileged_bindings(original,frame,transfer),
            existing_64_objects_unchanged=True,original_vm_frame_retained=True,
            ordinary_graph_sizes=[*original['ordinary_graph_sizes'],21],
            usercopy_contract_metadata_preserved=True,assembly_frame_adapter_calls=0,
            frame_sequence_owned_by_hia=True,runtime_qualified=False,actual_privileged_calls=0,guest_executions=0,
            unified_mixed_profile_gate_claimed=False,mixed_profile_prelink_claimed=False,full_linux_acceptance='HOLD')
        base.base._snapshot(output,sources);verify_build(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report

def verify_build(built):
    assert built['schema']==SCHEMA and built['status']=='COMPILED'
    original,providers,frame,transfer=(built[name] for name in
        ('preserved_vm_runtime_native','usercopy_providers','usercopy_frame','usercopy_transfer'))
    base.verify_build(original);providers_owner.verify(providers);frame_owner.verify(frame);transfer_owner.verify(transfer,original)
    for field,content in (('preserved_vm_runtime_report',original),('usercopy_providers_report',providers),
                         ('usercopy_frame_report',frame),('usercopy_transfer_report',transfer)):
        assert identity(built[field]['path'])==built[field]
        assert json.loads(Path(built[field]['path']).read_bytes())==content
    paths,hashes,selected,shared=_selection(original,providers,frame,transfer)
    assert built['new_object_paths']==paths and built['new_object_sha256']==hashes
    assert built['object_paths']==original['object_paths']+paths
    assert built['object_sha256']==original['object_sha256']+hashes
    assert len(original['object_paths'])==64 and len(built['object_paths'])==len(set(built['object_paths']))==77
    assert built['selected_usercopy_ordinary_providers']==selected and built['shared_usercopy_providers']==shared
    assert built['source_inputs']==_sources(original,providers,frame,transfer)
    for name,row in built['source_inputs'].items():
        assert identity(name)==row
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    assert built['exports']==EXPORTS
    assert built['compiler_identities']=={**original['compiler_identities'],'user_views':frame['compiler']}
    assert built['toolchains']=={**original['toolchains'],'user_views':frame['compiler_qualification']}
    assert all(value==original['toolchains'][name] for name,value in providers['toolchains'].items())
    for name in ('resource_profile','ordinary_graph','boot_graph','pmm_graph','closed_graphs','tools','ordinary_object_count',
                 'boot_object_count','pmm_object_count','base_runtime_native','anon_coordinator','vm_frame','ordinary_vm_import_bindings'):
        assert built[name]==original[name]
    assert built['ordinary_usercopy_import_bindings']==_ordinary_bindings(frame,selected)
    assert built['privileged_usercopy_import_bindings']==_privileged_bindings(original,frame,transfer)
    assert built['standalone']=={**original['standalone'],**transfer['standalone']}
    assert len(built['standalone'])==built['standalone_object_count']==17
    assert (built['base_native_object_count'],built['new_native_object_count'],built['linked_object_count'])==(64,13,77)
    assert (built['usercopy_ordinary_provider_object_count'],built['usercopy_closed_graph_object_count'],
        built['usercopy_shared_provider_object_count'],built['usercopy_caller_object_count'],built['usercopy_privileged_terminal_object_count'])==(11,21,10,1,1)
    imports=[row for row in frame['native']['contract']['records'] if row['kind']==1]
    assert built['usercopy_caller_import_count']==len(imports)==19
    assert built['usercopy_caller_external_call_sites']==sum(row['calls'] for row in imports)==35
    assert built['ordinary_graph_sizes']==[32,8,4,2,1,21]
    assert built['existing_64_objects_unchanged'] and built['original_vm_frame_retained']
    assert built['usercopy_contract_metadata_preserved'] and built['vm_contract_metadata_preserved'] and built['frame_sequence_owned_by_hia']
    assert built['assembly_frame_adapter_calls']==built['actual_privileged_calls']==built['guest_executions']==0
    assert not built['runtime_qualified'] and not built['unified_mixed_profile_gate_claimed']
    assert not built['mixed_profile_prelink_claimed'] and built['full_linux_acceptance']=='HOLD'
    for path,digest in zip(built['object_paths'],built['object_sha256'],strict=True):assert sha(Path(path).read_bytes())==digest
    return built

def _added_text_binding(built,final):
    rows=[]
    for path,digest in zip(built['new_object_paths'],built['new_object_sha256'],strict=True):
        raw=Path(path).read_bytes();assert sha(raw)==digest
        original=object_elf(raw);text=original['sections']['.text']
        exports={name:row for name,row in original['symbols'].items() if row['info']==18 and row['section']==text['index']}
        assert exports
        bases={final['symbols'][name]['value']-row['value'] for name,row in exports.items()}
        assert len(bases)==1;address=bases.pop()
        wanted=bytearray(text['data']);relocations=[]
        relocation=original['sections'].get('.rela.text',dict(size=0,data=b''))
        assert relocation['size']%24==0
        assert all(not row['size'] or name=='.rela.text' for name,row in original['sections'].items() if row['type'] in (4,9))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4
            assert 1<=offset and offset+4<=len(wanted)
            assert wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4)
            target_name=original['records'][info>>32]['name'];target=final['symbols'][target_name]['value']
            displacement=target+addend-address-offset;assert -(1<<31)<=displacement<1<<31
            struct.pack_into('<i',wanted,offset,displacement)
            relocations.append(dict(offset=offset,target=target_name,address=target,displacement=displacement))
        assert disk.block.section_bytes_at(final,address,len(wanted))==wanted
        rows.append(dict(path=path,object_sha256=digest,text_base=address,text_bytes=len(wanted),
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(wanted),
            exports={name:final['symbols'][name]['value'] for name in exports},relocations=relocations))
    assert len(rows)==13 and sum(len(row['relocations']) for row in rows)==44
    return rows

def bind_fionbio_userviews_inventory(built,final,metadata,inventory):
    """Bind the actual106 three-caller section without granting runtime admission.

    The production entry runs verify_build before calling this helper. A
    separate static replay may call it on actual saved objects and ELF bytes;
    that replay does not replace component or complete-runtime verification.
    """
    import disk_init_tls_runtime_binding_support as inventory_support
    assert built['schema']==SCHEMA and built['linked_object_count']==77
    assert len(built['object_paths'])==len(built['object_sha256'])==77
    assert inventory['kind']==inventory_support.FIONBIO_KIND
    assert set(inventory)=={'kind','object_paths','object_sha256','callers',
        'tls_frame','tls_get_copyout','nonblock','fionbio'}
    paths,digests=inventory['object_paths'],inventory['object_sha256']
    assert len(paths)==len(digests)==len(set(paths))==len(set(digests))==106
    assert paths[:77]==built['object_paths'] and digests[:77]==built['object_sha256']
    caller=built['usercopy_frame']['native']
    assert caller['path']==paths[75] and caller['object_sha256']==digests[75]
    raw=Path(caller['path']).read_bytes();assert sha(raw)==caller['object_sha256']
    assert object_elf(raw)['sections'][user_contract.SECTION]['data']==metadata
    assert type(metadata) is bytes and len(metadata)==6432
    observed=inventory_support.bind_userviews_inventory(final,inventory)
    assert observed['schema']=='heptakernel.disk-init-fionbio-userviews-inventory.v1'
    assert observed['kind']==inventory_support.FIONBIO_KIND and observed['native_object_count']==106
    assert observed['owner_object_indices']==[75,103,105]
    assert observed['metadata_member_bytes']==[6432,1312,1632]
    assert observed['metadata_offsets']==[0,6432,7744] and observed['metadata_bytes']==9376
    assert observed['caller_count']==3 and observed['record_counts']==[20,4,5]
    assert observed['caller_external_call_counts']==[35,3,2]
    assert observed['explicit_three_caller_inventory'] is True
    assert observed['retained_NONBLOCK_prefix_object_count']==105
    assert observed['added_FIONBIO_caller_object_index']==105
    assert observed['original_caller']['object_sha256']==digests[75]
    assert observed['get_caller']['object_sha256']==digests[103]
    assert observed['fionbio_caller']['object_sha256']==digests[105]
    for key in ('original_caller','get_caller'):
        assert observed[key]['explicit_two_caller_inventory'] is False
        assert observed[key]['explicit_three_caller_inventory'] is True
    assert observed['fionbio_caller']['explicit_three_caller_inventory'] is True
    loaded=final['sections'][user_contract.SECTION]
    assert (loaded['type'],loaded['flags'],loaded['alignment'])==(1,0,8)
    assert loaded['size']==len(loaded['data'])==9376
    assert loaded['data'][:len(metadata)]==metadata
    return observed


def linked_binding(built,linked,image,*,userviews_inventory=None):
    """Run the original 64-object proof unchanged, then bind every added byte."""
    verify_build(built)
    previous=base.linked_binding(built['preserved_vm_runtime_native'],linked,image)
    caller=Path(built['usercopy_frame']['native']['path']).read_bytes()
    observed=user_contract.inspect_object(caller,imports=frame_owner.IMPORTS,exports=frame_owner.EXPORTS)
    assert observed==built['usercopy_frame']['native']['contract']
    metadata=object_elf(caller)['sections'][user_contract.SECTION]['data'];images,added=[],[];inventories=[]
    is_fionbio=False
    if userviews_inventory is not None:
        import disk_init_tls_runtime_binding_support as inventory_support
        is_fionbio=userviews_inventory['kind']==inventory_support.FIONBIO_KIND
        if not is_fionbio:
            assert userviews_inventory['kind'] in (inventory_support.TLS_GET_KIND,inventory_support.NONBLOCK_KIND)
        assert userviews_inventory['object_paths'][:77]==built['object_paths']
        assert userviews_inventory['object_sha256'][:77]==built['object_sha256']
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=image_elf(Path(path).read_bytes());assert final['bits']==retained['bits']
        if userviews_inventory is None:
            assert final['sections'][user_contract.SECTION]['data']==metadata
        else:
            if is_fionbio:
                observed_inventory=bind_fionbio_userviews_inventory(built,final,metadata,userviews_inventory)
            else:
                observed_inventory=inventory_support.bind_userviews_inventory(final,userviews_inventory)
                assert observed_inventory['owner_object_indices']==[75,103]
                assert observed_inventory['metadata_member_bytes']==[len(metadata),1312]
            assert final['sections'][user_contract.SECTION]['data'][:len(metadata)]==metadata
            inventories.append(observed_inventory)
        assert final['sections'][user_contract.SECTION]['flags']==0
        additions=_added_text_binding(built,final);added.append(additions)
        images.append({**retained,'native':retained['native']+additions})
    assert added[0]==added[1] and [entry['bits'] for entry in images]==[64,32]
    assert all(len(entry['native'])==77 for entry in images)
    if userviews_inventory is None:
        caller_binding=user_contract.linked_binding(caller,linked,imports=frame_owner.IMPORTS,exports=frame_owner.EXPORTS)
    else:
        assert inventories[0]==inventories[1]
        caller_binding=inventories[0]['original_caller']
        expected=[row for row in images[0]['native'] if frame_owner.EXPORT in row['exports']]
        assert len(expected)==1
        assert caller_binding['object_sha256']==expected[0]['object_sha256']
        assert caller_binding['base']==expected[0]['text_base']
        assert caller_binding['bytes']==expected[0]['text_bytes']
        assert caller_binding['linked_text_sha256']==expected[0]['loaded_text_sha256']
    result=dict(previous)
    result.update(images=images,preserved_vm_runtime_binding=previous,
        base_native_object_count=64,new_native_object_count=13,total_native_object_count=77,
        original_64_native_objects_unchanged=True,complete_thirteen_new_native_texts_bound=True,
        usercopy_frame_single_whole_section_observer_executed=userviews_inventory is None,
        usercopy_frame_explicit_two_caller_inventory=inventories[0] if inventories and not is_fionbio else None,
        usercopy_frame_binding=caller_binding,usercopy_frame_metadata=dict(section=user_contract.SECTION,
            magic=user_contract.MAGIC.decode(),contract=user_contract.CONTRACT,
            bytes=len(metadata),sha256=sha(metadata),identical_in_both_images=True,ordinary_abi_not_substituted=True),
        ordinary_usercopy_import_bindings=built['ordinary_usercopy_import_bindings'],
        privileged_usercopy_import_bindings=built['privileged_usercopy_import_bindings'],
        shared_usercopy_providers=built['shared_usercopy_providers'],
        independently_admitted_usercopy_provider_objects=21,new_usercopy_provider_objects=11,
        usercopy_caller_import_count=19,usercopy_caller_external_call_sites=35,
        separately_bound_privilege_objects=17,separately_bound_vm_callers=1,separately_bound_usercopy_callers=1,
        unified_mixed_profile_gate_claimed=False,mixed_profile_prelink_claimed=False)
    if is_fionbio:
        result.update(usercopy_frame_explicit_three_caller_inventory=inventories[0],
            usercopy_frame_complete106_inventory_bound=True)
    return result

def link_native(output,observer,linker,built):
    verify_build(built)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    observer,linker=Path(observer).resolve(),Path(linker).resolve()
    observer_id,linker_id=identity(observer),identity(linker)
    linked,image=output/'guest.elf',output/'guest32.elf';assert not linked.exists() and not image.exists()
    with sealed_objects([observer],[observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'],built['object_sha256']) as native:
        _run(output,'link',[built['tools']['ld']['path'],'-nostdlib','-z','noexecstack',
            '-z','max-page-size=0x1000','-T',linker,'-o',linked,*boot['paths'],*native['paths']],
            pass_fds=boot['descriptors']+native['descriptors'])
        verify_originals([observer],boot['payloads']);verify_originals(built['object_paths'],native['payloads'])
        sealing=dict(objects=77,object_sha256=native['sha256'],seals=native['seals'],observer_seals=boot['seals'])
    assert not _run(output,'undefined',[built['tools']['nm']['path'],'-u',linked]).strip()
    _run(output,'convert',[built['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
    assert identity(observer)==observer_id and identity(linker)==linker_id
    proof=linked_binding(built,linked,image)
    result=dict(linked=identity(linked),image=identity(image),observer=observer_id,
        linker=linker_id,sealed_inputs=sealing,executable_binding=proof,image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output/'link-report.json',result)
    return result
