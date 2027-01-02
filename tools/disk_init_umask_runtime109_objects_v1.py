#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind every original and appended object of the singleton-fs image."""
from __future__ import annotations
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__: raise SystemExit('Assertions required')
import build_disk_init_uname_runtime107_v1 as base
import author_disk_init_umask_runtime109_v1 as author
import disk_init_umask_runtime109_bootcall_v1 as bootcall_retention
import disk_init_umask_frame_v1_build as route_build
import disk_init_original_native_binding_v1 as original_binding
from hia_link_views_support import abi_records

native,previous,uname=base.native,base.previous,base.uname
sha,require,same,checked=base.sha,base.require,base.same,base.checked
EXPORTS=(author.EXPORT,author.BOOT_EXPORT,author.FRAME_EXPORT,author.OWNER_EXPORT)
METADATA=(author.OWNED_SECTION,author.INIT_SECTION,author.FRAME_SECTION,author.OWNER_SECTION)

def inventory(baseline,parts):
    old=baseline['inventory_extension']
    require(old['current_native_objects']==len(old['object_paths'])==len(old['object_sha256'])==105,
            'Incomplete original105 inventory')
    require(len(parts)==4,'Need route, initializer, frame and owner')
    paths=old['object_paths']+[r['path'] for r in parts]
    hashes=old['object_sha256']+[r['object_sha256'] for r in parts]
    require(len(paths)==len(set(paths))==len(hashes)==109,'Native inventory collision')
    for path,digest in zip(paths,hashes,strict=True):require(sha(Path(path).read_bytes())==digest,'Object changed')
    bootcall=native.bootcall.make_inputs(paths,hashes,old['bootcall_inputs']['callers'])
    same(native.bootcall.require_extension(old['bootcall_inputs'],bootcall),bootcall,'Bootcall inputs changed')
    return dict(object_paths=paths,object_sha256=hashes,original_native_objects=105,
        added_native_objects=4,current_native_objects=109,bootcall_inputs=bootcall,
        timercall_inputs=old['timercall_inputs'],original_objects_recompiled=False,
        original_inventory_unchanged=True,appended_exports=list(EXPORTS))

def providers(baseline,route,selected):
    base101=base.ancestors(baseline)[2]
    old_raw=Path(selected['object_paths'][75]).read_bytes()
    require(base101['native']['usercopy_frame']['native']['path']==selected['object_paths'][75],
            'Original usercopy owner moved')
    old=route_build.contract.inspect_object(old_raw,imports=route_build.retained.IMPORTS,
                                           exports=route_build.retained.EXPORTS)
    current=route['native']['contract']
    def imported(value):
        return {r['name']:{k:v for k,v in r.items() if k!='symbol'} for r in value['records'] if r['kind']==1}
    before,after=imported(old),imported(current)
    require(set(after)==set(before)|{author.FRAME_EXPORT},'Only the frame import may be added')
    for name,row in before.items():same(after[name],row,'Original import contract changed: '+name)
    exports,ordinary={},[]
    for index,(path,digest) in enumerate(zip(selected['object_paths'],selected['object_sha256'],strict=True)):
        raw=Path(path).read_bytes();require(sha(raw)==digest,'Provider object changed')
        for name in uname.object_exports(raw):
            require(name not in exports,'Duplicate native export: '+name)
            exports[name]=dict(path=path,object_sha256=digest,index=index)
        if '.hia.abi' in native.object_elf(raw)['sections']:ordinary.extend(abi_records(path))
    for name in before:require(exports[name]['index']<105,'Retained import owner changed')
    for index,name in enumerate(EXPORTS,105):require(exports[name]['index']==index,'Appended export owner differs')
    require(exports['native_disk_init_usercopy_frame']['index']==75,'Legacy caller owner differs')
    bound=route_build.contract.bind_ordinary_providers(current,ordinary)
    ordinary_exports={r['name']:r for r in ordinary if r['kind']==2}
    frame_records=abi_records(selected['object_paths'][107])
    imported_owner=[r for r in frame_records if r['kind']==1]
    require(len(imported_owner)==1 and imported_owner[0]['name']==author.OWNER_EXPORT,'Frame import differs')
    fields=('parameters','result','effects','register_words','contract')
    same([imported_owner[0][k] for k in fields],
         [ordinary_exports[author.OWNER_EXPORT][k] for k in fields],'Frame/owner ordinary ABI mismatch')
    return dict(complete_native_export_map=exports,original_usercopy=uname.identity(selected['object_paths'][75]),
        imports=after,ordinary_provider_bindings=bound,preserved_native_objects=105,
        appended_native_objects=4,original_import_contracts_unchanged=True,
        ordinary_import_contracts_bound=True,added_privileged_imports=0,
        unified_mixed_profile_gate_claimed=False)

def loaded_bytes(final,raw,address,size):
    matches=[]
    for segment in final['segments']:
        if segment['type']!=1 or segment['flags']!=5:continue
        require(segment['address']==segment['physical'],'Unexpected executable alias')
        begin=segment['physical'];length=segment['file_bytes']
        require(length<=segment['memory_bytes'] and segment['offset']+length<=len(raw),'Bad RX load')
        if begin<=address and address+size<=begin+length:
            offset=segment['offset']+address-begin;matches.append(raw[offset:offset+size])
    require(len(matches)==1 and len(matches[0])==size,'No unique complete RX range')
    return matches[0]

def added_text_binding(selected,final,raw_image):
    rows=[]
    imports=(dict((n,r[3]) for n,r in route_build.IMPORTS.items()),{}, {author.OWNER_EXPORT:1},{})
    for index,export,expected_calls in zip(range(105,109),EXPORTS,imports,strict=True):
        path,digest=selected['object_paths'][index],selected['object_sha256'][index]
        raw=Path(path).read_bytes();require(sha(raw)==digest,'Appended object changed')
        obj=native.object_elf(raw);section=obj['sections']['.text'];text=final['sections']['.text']
        exports=uname.object_exports(raw);require(set(exports)=={export},'Appended export set differs')
        target=final['symbols'][export]
        require(target['section']==text['index'] and text['type']==1 and text['flags']&7==6,'Bad export text')
        require(all(target[k]==exports[export][k] for k in ('info','other','size')),'Export metadata changed')
        address=target['value']-exports[export]['value'];wanted=bytearray(section['data'])
        calls=[];counts={};touched=set()
        relocation=obj['sections'].get('.rela.text',dict(size=0,data=b''))
        require(relocation['size']==24*sum(expected_calls.values()),'Appended relocation count differs')
        require(all(not r['size'] or n=='.rela.text' for n,r in obj['sections'].items() if r['type'] in (4,9)),
                'Unexpected relocation section')
        for at,info,addend in struct.iter_unpack('<QQq',relocation['data']):
            require(info&0xffffffff==4 and addend==-4 and 1<=at and at+4<=len(wanted)
                    and wanted[at-1]==0xe8 and wanted[at:at+4]==bytes(4),'Bad direct-call relocation')
            cells=set(range(at,at+4));require(not cells&touched,'Overlapping relocation');touched|=cells
            symbol=obj['records'][info>>32];name=symbol['name']
            require(symbol['section']==0 and name in expected_calls,'Undeclared import')
            provider=final['symbols'][name]
            require(provider['info']==18 and provider['other']==0 and provider['section']==text['index'],
                    'Imported provider is not executable')
            delta=provider['value']+addend-address-at
            require(-(1<<31)<=delta<1<<31,'rel32 overflow');struct.pack_into('<i',wanted,at,delta)
            counts[name]=counts.get(name,0)+1
            calls.append(dict(offset=at,target=name,address=provider['value'],displacement=delta))
        same(counts,expected_calls,'Per-import call count differs')
        require(native.disk.block.section_bytes_at(final,address,len(wanted))==wanted,'Complete object text differs')
        require(loaded_bytes(final,raw_image,address,len(wanted))==wanted,'Loaded RX object bytes differ')
        rows.append(dict(path=path,object_sha256=digest,text_base=address,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),
            exports={export:target['value']},relocations=calls))
    return rows

def complete_metadata(selected,final,old_final):
    old={n:r for n,r in old_final['sections'].items() if n.startswith('.hia.')}
    require(set(old)|set(METADATA)=={n for n in final['sections'] if n.startswith('.hia.')},'Metadata inventory differs')
    result={}
    for name,row in old.items():
        current=final['sections'][name]
        require(all(current[k]==row[k] for k in ('data','size','type','flags','alignment','address')),
                'Original105 metadata differs: '+name)
        result[name]=dict(bytes=row['size'],sha256=sha(row['data']),original_runtime105=True)
    for index,output_name in enumerate(METADATA,105):
        source_name='.hia.uabi' if index==105 else '.hia.abi'
        obj=native.object_elf(Path(selected['object_paths'][index]).read_bytes())
        require({n for n in obj['sections'] if n.startswith('.hia.')}=={source_name},'Extra metadata')
        expected,observed=obj['sections'][source_name],final['sections'][output_name]
        require(all(expected[k]==observed[k] for k in ('data','size','type','flags','alignment'))
                and observed['address']==0 and observed['flags']==0 and observed['type']==1,'Added metadata differs')
        result[output_name]=dict(bytes=observed['size'],sha256=sha(observed['data']),native_index=index,source_section=source_name)
    return result

def composition_binding(baseline,parts,linked,image):
    base104,base103,base101=base.ancestors(baseline)
    anonymous,paging=previous.previous.retained_components(base103)
    memory=base.read(previous.checked(base104['component_report']))
    entry=base.read(previous.checked(baseline['component_report']))
    entry_graph=base.read(previous.checked(entry['build_report']))
    selected=inventory(baseline,parts)
    first101,original_reader=original_binding.linked_binding(
        baseline,base101['native'],linked,image,native.__file__)
    images=[];metadata=[];aggregates=[];retention=[]
    for key,path,retained in zip(('linked','image'),(linked,image),first101['images'],strict=True):
        raw=Path(path).read_bytes();final=native.image_elf(raw)
        old_final=native.image_elf(checked(baseline['executable'][key]))
        old_rows=retained['native']+[
            previous.previous.anon_build.configuration_text(anonymous,final),
            previous.previous.retained_build.configuration_text(paging,final),
            previous.previous.memory_commit_text(memory,final)]
        bound=previous.image_text_binding(entry_graph['native']['path'],path)
        entry_object=native.object_elf(Path(entry_graph['native']['path']).read_bytes())
        meta=final['sections'][previous.SECTION]
        require(meta['data']==entry_object['sections']['.hia.abi']['data'],'Initial-entry ABI differs')
        old_rows.append(dict(path=entry_graph['native']['path'],object_sha256=entry_graph['native']['object_sha256'],
            text_base=bound['text_base'],text_bytes=bound['text_bytes'],original_text_sha256=bound['text_sha256'],
            loaded_text_sha256=bound['text_sha256'],exports={previous.EXPORT:final['symbols'][previous.EXPORT]['value']},
            relocations=[],metadata_section=previous.SECTION,metadata_offset=0,metadata_bytes=meta['size'],
            metadata_sha256=sha(meta['data']),abi_records=entry_graph['native']['abi']))
        require(len(old_rows)==105 and [r['path'] for r in old_rows]==selected['object_paths'][:105],
                'Complete original105 byte binding differs')
        reference=next(r for r in baseline['executable']['executable_binding']['images'] if r['bits']==final['bits'])
        same([r['object_sha256'] for r in reference['native']],selected['object_sha256'][:105],'105 inventory differs')
        rows=old_rows+added_text_binding(selected,final,raw)
        same([r['path'] for r in rows],selected['object_paths'],'Complete109 inventory differs')
        ordered=sorted(rows,key=lambda r:r['text_base'])
        require(all(a['text_base']+a['text_bytes']<=b['text_base'] for a,b in zip(ordered,ordered[1:])),
                'Native text owners overlap')
        text=final['sections']['.text']
        require(all(text['address']<=r['text_base']<r['text_base']+r['text_bytes']<=text['address']+text['size']
                    for r in rows),'Native text outside .text')
        metadata.append(complete_metadata(selected,final,old_final))
        aggregate=native.bootcall.bind_image(selected['bootcall_inputs'],final)
        require(aggregate['object_inventory_count']==109,'Bootcall graph incomplete')
        aggregates.append(aggregate)
        retention.append(bootcall_retention.retained_bootcall_aggregate(
            baseline['executable']['executable_binding']['bootcall_aggregate'],aggregate))
        images.append(dict(retained,native=rows));require(Path(path).read_bytes()==raw,'Image changed')
    same(images[0]['native'],images[1]['native'],'ELF32 native bytes differ')
    same(metadata[0],metadata[1],'ELF32 metadata differs');same(aggregates[0],aggregates[1],'ELF32 bootcall differs')
    same(retention[0],retention[1],'ELF32 bootcall retention differs')
    return dict(first101,images=images,total_native_object_count=109,original_native_objects_unchanged=105,
        appended_native_objects=4,original_runtime105_report=baseline['executable'],bootcall_aggregate=aggregates[0],
        complete_metadata=metadata[0],retained_bootcall_aggregate=retention[0],
        complete_added_umask_text_and_metadata_bound=True,full_native_placement_reverified=True,
        inventory_order_preserved=True,original_physical_order_preserved=False,
        object_internal_offsets_preserved=True,mixed_profile_prelink_claimed=False,
        retained_native_binding_reader=original_reader)
