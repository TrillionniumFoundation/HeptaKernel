#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link two root-stat successors after the unchanged 101-object graph."""
from __future__ import annotations
import argparse
import fnmatch
import json
from pathlib import Path
import shutil
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Root-stat image verification requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_disk_init_path_stat_root_current as author
import check_disk_init_path_stat_root_current_stack as syscall_stack
import check_disk_init_boot_stack as boot_stack
import disk_init_callback_dispatch_runtime_build_support as current
import disk_init_getcwd_owned_link_support as link
import disk_init_getcwd_owned_current_support as ancestor
import disk_init_getcwd_owned_guest_support as guest
import disk_init_path_stat_root_successor_build_support as successor
import build_disk_init_runtime as runtime
from hia_link_views_support import abi_records
from hia_object_snapshot import ALL_SEALS,sealed_objects,verify_originals
require,identity,sha=link.require,link.identity,link.digest
same,read_receipt,write_json=link._same,link._read_receipt,link._write
original_owner,selection_owner=link.original_owner,link.selection_owner
digest,_same=sha,same
SCHEMA='heptakernel.disk-init-path-stat-root-current-linked-image.v1'
EXPORT=author.EXPORT
ORDER=author.ORDER
FALSE_CLAIMS=ancestor.FALSE_CLAIMS
ZERO_COUNTS=ancestor.ZERO_COUNTS
SIGNATURE=('parameters','result','effects','register_words','calls','contract')


def read_inputs(original_path,selection_path,successor_path):
    original,selected,old_inventory,receipts,raw_reports=ancestor.read_inputs(original_path,selection_path)
    path=Path(successor_path).resolve();raw=path.read_bytes()
    proposed=selection_owner._read_json(raw);successor.verify(proposed)
    require(proposed['schema']=='heptakernel.disk-init-path-stat-root-successor-native-build.v1' and
            proposed['status']=='COMPILED','Expected a completed root-stat successor build')
    require(set(proposed['objects'])==set(ORDER),'Exact successor object inventory differs')
    paths=[proposed['objects'][name]['object']['path'] for name in ORDER]
    hashes=[proposed['objects'][name]['object']['sha256'] for name in ORDER]
    same(proposed['object_paths'],paths,'Successor link order differs')
    same(proposed['object_sha256'],hashes,'Successor object bytes differ')
    for name,key in (('ordinary','disjoint'),('owned','user_views')):
        row=proposed['objects'][name]
        same(row['compiler'],original['compiler_identities'][key],'Successor producer differs: '+name)
        same(row['compiler_qualification'],original['toolchains'][key],'Successor qualification differs: '+name)
        require(row['metadata_section']==author.METADATA[name]['source'],'Successor metadata profile differs')
    inventory=dict(object_paths=original['object_paths']+paths,
                   object_sha256=original['object_sha256']+hashes)
    require(len(inventory['object_paths'])==len(set(inventory['object_paths']))==author.LINKED_OBJECTS,
            'Expected 101 retained and two distinct successor objects')
    require(old_inventory['object_paths'][-1] not in inventory['object_paths'],
            'Previous owned candidate is a derivation input, not a selected object')
    for item,expected in zip(inventory['object_paths'],inventory['object_sha256'],strict=True):
        require(sha(Path(item).read_bytes())==expected,'Selected native input changed')
    receipts=dict(receipts,successor=link._receipt(path,raw))
    require(path.read_bytes()==raw,'Successor report changed during readback')
    return original,selected,proposed,inventory,receipts,(*raw_reports,raw)


def source_inputs(original,selected,proposed):
    result=ancestor.source_inputs(original,selected)
    for row in proposed['source_inputs'].values():
        path=Path(row['path']).resolve()
        require(path.is_relative_to(ROOT),'Successor source is outside the repository')
        same(identity(path),row,'Successor source changed');name=str(path.relative_to(ROOT))
        require(name not in result or result[name]==row,'Successor source identity collision')
        result[name]=row
    extra=set(author.source_paths())|set(successor.source_paths())|{
        Path(__file__).resolve(),Path(ancestor.__file__).resolve(),
        Path(successor.__file__).resolve(),Path(syscall_stack.__file__).resolve()}
    for path in extra:
        path=path.resolve();require(path.is_relative_to(ROOT),'Image source is outside repository')
        name=str(path.relative_to(ROOT));row=identity(path)
        require(name not in result or result[name]==row,'Image source identity collision')
        result[name]=row
    return dict(sorted(result.items()))



def provider_binding(original,selected,proposed,inventory):
    """Preserve prior import signatures and bind the new ordinary edge."""
    owners={}
    for index,(path,wanted) in enumerate(zip(inventory['object_paths'],inventory['object_sha256'],strict=True)):
        raw=Path(path).read_bytes();require(sha(raw)==wanted,'Provider object changed')
        for name in selection_owner.runtime_owner._object_exports(raw):
            require(name not in owners,'Duplicate native provider: '+name)
            owners[name]=dict(index=index,path=path,sha256=wanted)
    ordinary=proposed['objects']['ordinary'];owned=proposed['objects']['owned']
    new_ordinary={r['name']:r for r in ordinary['records'] if r['kind']==1}
    new_owned={r['name']:r for r in owned['records'] if r['kind']==1}
    previous_slot=owners['native_vfs_frame_bridge']['index']
    require(previous_slot==26,'Retained ordinary frame position differs')
    old_frame={r['name']:r for r in abi_records(Path(inventory['object_paths'][previous_slot])) if r['kind']==1}
    require(set(new_ordinary)==set(old_frame),'Ordinary provider inventory changed')
    for name,row in old_frame.items():
        same({k:new_ordinary[name][k] for k in SIGNATURE},{k:row[k] for k in SIGNATURE},
             'Retained ordinary provider contract changed: '+name)
    previous=selection_owner._read_json(read_receipt(selected['reports']['candidate']))
    old_owned={r['name']:r for r in previous['compile']['contract']['records'] if r['kind']==1}
    new_name='native_vfs_frame_path_stat_root_bridge'
    require(set(new_owned)==set(old_owned)|{new_name},'Owned import inventory differs')
    for name,row in old_owned.items():
        same({k:new_owned[name][k] for k in SIGNATURE},{k:row[k] for k in SIGNATURE},
             'Retained owned import contract changed: '+name)
    exported=[r for r in ordinary['records'] if r['kind']==2 and r['name']==new_name]
    require(len(exported)==1,'Expected one new ordinary frame export')
    for field in ('parameters','result','effects','register_words'):
        same(new_owned[new_name][field],exported[0][field],'Added ordinary edge contract differs: '+field)
    require(new_owned[new_name]['calls']==1 and new_owned[new_name]['effects']==14,
            'New import must be one nonprivileged ordinary call')
    require(len(new_owned)==20 and sum(r['calls'] for r in new_owned.values())==38,
            'Owned import/call inventory differs')
    require(owners[new_name]['index']==101 and owners[EXPORT]['index']==102,
            'New entry providers do not occupy their selected slots')
    edges=[]
    for caller,imports in (('ordinary',new_ordinary),('owned',new_owned)):
        for name,row in sorted(imports.items()):
            target=owners[name]
            require(target['index']<101 or caller=='owned' and name==new_name and target['index']==101,
                    'Unexpected successor dependency')
            edges.append(dict(caller=caller,target=name,calls=row['calls'],provider=target))
    return dict(edges=edges,retained_ordinary_slot=previous_slot,retained_imports_unchanged=True,
        added_ordinary_edge=dict(caller=EXPORT,provider=new_name,calls=1,effects=14),
        privileged_terminal_names_unchanged=True,ordinary_provider_count=4,owned_provider_count=20)


def added_text_binding(inventory,proposed,final):
    """Bind every original byte and declared relocation of both new objects."""
    rows=[]
    for index,name in enumerate(ORDER,start=101):
        evidence=proposed['objects'][name]
        path,wanted=inventory['object_paths'][index],inventory['object_sha256'][index]
        same(evidence['object'],identity(path),'Selected successor object differs')
        raw=Path(path).read_bytes();require(sha(raw)==wanted,'Successor object changed')
        parsed=current.object_elf(raw);text=parsed['sections']['.text'];loaded=final['sections']['.text']
        exports={n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}
        require(exports,'Successor has no executable exports')
        require(set(exports)=={r['name'] for r in evidence['records'] if r['kind']==2},
                'Successor executable export inventory differs')
        require(loaded['type']==1 and loaded['flags']&7==6,'Invalid final executable section')
        for symbol,row in exports.items():
            target=final['symbols'][symbol]
            require(target['section']==loaded['index'] and
                    all(target[k]==row[k] for k in ('info','other','size')) and
                    loaded['address']<=target['value']<target['value']+target['size']<=
                    loaded['address']+loaded['size'],'Successor export declaration or extent differs')
        bases={final['symbols'][n]['value']-r['value'] for n,r in exports.items()}
        require(len(bases)==1,'Successor object text was split');base=bases.pop()
        expected=bytearray(text['data']);relocations=[];touched=set();targets={}
        relocation=parsed['sections']['.rela.text']
        require(relocation['stride']==24 and relocation['size']%24==0,'Successor relocation geometry differs')
        require(all(not r['size'] or n=='.rela.text' for n,r in parsed['sections'].items()
                    if r['type'] in (4,9)),'Unexpected successor relocation section')
        imports={r['name']:r for r in evidence['records'] if r['kind']==1}
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            require(info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(expected) and
                    expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4),
                    'Successor relocation is not an unresolved rel32 call')
            cells=set(range(offset,offset+4));require(not cells&touched,'Successor relocations overlap');touched|=cells
            symbol=parsed['records'][info>>32]['name']
            require(symbol in imports,'Successor relocation has no declared import')
            target=final['symbols'][symbol]
            require(target['section']==loaded['index'] and target['info']==18 and target['other']==0,
                    'Successor provider is not executable')
            displacement=target['value']+addend-base-offset
            require(-(1<<31)<=displacement<1<<31,'Successor rel32 displacement overflows')
            struct.pack_into('<i',expected,offset,displacement)
            relocations.append(dict(offset=offset,target=symbol,address=target['value'],displacement=displacement))
            targets[symbol]=targets.get(symbol,0)+1
        same(targets,{n:r['calls'] for n,r in imports.items()},'Successor import call multiplicities differ')
        require(current.disk.block.section_bytes_at(final,base,len(expected))==expected,
                'Complete linked successor text differs')
        rows.append(dict(path=path,object_sha256=wanted,text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(expected),
            exports={n:final['symbols'][n]['value'] for n in exports},relocations=relocations))
        require(Path(path).read_bytes()==raw,'Successor changed during binding')
    require(len(rows)==2 and [len(r['relocations']) for r in rows]==[6,38],
            'Expected the complete successor relocation inventory')
    return rows



def metadata_binding(inventory,final):
    expected={}
    for index,(path,digest) in enumerate(zip(inventory['object_paths'],inventory['object_sha256'],strict=True)):
        raw=Path(path).read_bytes();require(sha(raw)==digest,'Metadata source changed')
        parsed=current.object_elf(raw)
        selected=ORDER[index-101] if index>=101 else None
        if selected is not None:
            require({n for n in parsed['sections'] if n.startswith('.hia.')}==
                    {author.METADATA[selected]['source']},'Successor metadata section inventory differs')
        for name,section in parsed['sections'].items():
            if not name.startswith('.hia.'):continue
            output_name=author.METADATA[selected]['output'] if selected else name
            alignment=section['alignment']
            require(section['type']==1 and section['flags']==0 and type(alignment) is int and
                    alignment>0 and alignment&(alignment-1)==0,'Metadata geometry differs')
            row=expected.setdefault(output_name,dict(data=bytearray(),alignment=1,inputs=[]))
            row['data'].extend(bytes((-len(row['data']))%alignment))
            row['inputs'].append(dict(path=path,index=index,source_section=name,offset=len(row['data']),
                bytes=section['size'],sha256=sha(section['data']),alignment=alignment))
            row['data'].extend(section['data']);row['alignment']=max(row['alignment'],alignment)
    require(set(expected)=={n for n in final['sections'] if n.startswith('.hia.')},
            'Complete final metadata section inventory differs')
    result={}
    for name,row in expected.items():
        section=final['sections'][name]
        require(section['type']==1 and section['flags']==0 and section['address']==0 and
                section['alignment']==row['alignment'] and section['data']==row['data'] and
                section['size']==len(row['data']),'Complete final metadata differs: '+name)
        result[name]=dict(bytes=len(row['data']),sha256=sha(row['data']),alignment=row['alignment'],inputs=row['inputs'])
    for index,name in enumerate(ORDER,start=101):
        entries=result[author.METADATA[name]['output']]['inputs']
        require(len(entries)==1 and entries[0]['index']==index,'Successor metadata lost its exclusive owner')
    require(len(result['.hia.uabi']['inputs'])==1 and result['.hia.uabi']['inputs'][0]['index']==75,
            'Original User-view metadata lost its exclusive owner')
    return result


def native_ranges(rows,final,inventory):
    require(len(rows)==author.LINKED_OBJECTS and [r['path'] for r in rows]==inventory['object_paths'],
            'Complete 103-object row inventory differs')
    text=final['sections']['.text'];require(text['flags']&7==6 and text['type']==1,'Invalid executable text')
    spans=[]
    for row in rows:
        start,size=row['text_base'],row['text_bytes']
        require(type(start) is int and type(size) is int and size>0 and
                text['address']<=start<start+size<=text['address']+text['size'],
                'Native object is outside executable text')
        spans.append(dict(path=row['path'],start=start,end=start+size))
    require(all(a['end']<=b['start'] for a,b in zip(spans,spans[1:])),
            'Native link order changed or complete text intervals overlap')
    return spans


def linked_binding(original,selected,proposed,inventory,linked,image):
    previous=current.linked_binding(original,linked,image)
    images=[];additions=[];metadata=[];intervals=[]
    for path,retained in zip((linked,image),previous['images'],strict=True):
        final=current.image_elf(Path(path).read_bytes())
        require(len(retained['native'])==101 and final['bits']==retained['bits'],'Original proof scope differs')
        added=added_text_binding(inventory,proposed,final);additions.append(added)
        rows=retained['native']+added
        intervals.append(native_ranges(rows,final,inventory))
        metadata.append(metadata_binding(inventory,final));images.append(dict(retained,native=rows))
    same(additions[0],additions[1],'ELF32 successor text binding differs')
    same(metadata[0],metadata[1],'ELF32 metadata differs')
    same(intervals[0],intervals[1],'ELF32 complete text ranges differ')
    require(previous['bootcall_aggregate']['object_inventory_count']==101 and
            previous['timercall_aggregate']['object_inventory_count']==99,'Original aggregate scope differs')
    return dict(images=images,preserved_101_binding=previous,total_native_object_count=103,
        added_text=additions[0],complete_metadata=metadata[0],complete_text_intervals=intervals[0],
        provider_binding=provider_binding(original,selected,proposed,inventory),
        retained_object_count=101,appended_object_count=2,original_101_linked_binding_reexecuted=True,
        retained_native_text_order_unchanged=True,original_user_view_metadata_exclusive=True,
        separate_metadata_sections={name:author.METADATA[name]['output'] for name in ORDER},
        bootcall_inventory_scope='unchanged-101-object-prefix',timercall_inventory_scope='unchanged-99-object-prefix',
        candidate_imports=20,candidate_rel32_calls=38,unified_mixed_profile_gate_claimed=False,
        runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD')


def descriptor_binding(sealing,inventory,script):
    descriptors=sealing['native_descriptors'];host=sealing['host_descriptors']
    require(len(descriptors)==103 and len(host)==2 and len(set(descriptors+host))==105 and
            all(type(fd) is int and fd>=0 for fd in descriptors+host),'Sealed descriptor inventory differs')
    for key in ('native_seals','observer_seals','linker_seals'):
        selection_owner._integer(sealing[key],ALL_SEALS,key)
    same(sealing['object_sha256'],inventory['object_sha256'],'Sealed native bytes differ')
    selected={name:descriptors[101+i] for i,name in enumerate(ORDER)}
    same(sealing['metadata_descriptors'],selected,'Appended metadata descriptor owners differ')
    require(script==author.linker_bytes(selected),'Complete resolved linker script differs')
    paths=['/proc/self/fd/'+str(fd) for fd in host+descriptors];owners={}
    for i,name in enumerate(ORDER,start=101):
        pattern=author.descriptor_pattern(selected[name])
        matches=[path for path in paths if fnmatch.fnmatchcase(path,pattern)]
        require(matches==['/proc/self/fd/'+str(selected[name])],'Metadata selector lacks one unique input')
        owners[name]=dict(descriptor=selected[name],selector=pattern,unique_match=matches[0],
            source_native_object=inventory['object_paths'][i])
    return dict(owners=owners,sealed_native_objects=103,original_input_order_preserved=True,
                actual_linker_script_bound=True)


def _observer_calls(raw):
    """Require a real direct relocation to the new caller in the supplied observer."""
    parsed = original_owner.object_elf(raw)
    require(struct.unpack_from('<HHI', raw, 16) == (1, 62, 1), 'Observer must be an x86-64 relocatable object')
    symbol = parsed['symbols'][EXPORT]
    require(symbol['section'] == symbol['value'] == symbol['size'] == 0,
            'Observer must import the root-stat owned caller')
    indexed = {row['index']: row for row in parsed['sections'].values()}
    calls = []
    for name, relocation in parsed['sections'].items():
        if relocation['type'] != 4:
            continue
        require(relocation['stride'] == 24 and relocation['size'] % 24 == 0,
                'Observer relocation table differs')
        section = indexed[relocation['info']]
        for at in range(0, relocation['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
            target = parsed['records'][info >> 32]['name']
            if target != EXPORT:
                continue
            require(info & 0xffffffff == 4 and addend == -4 and section['flags'] & 4,
                    'Observer caller reference is not an executable rel32 call')
            require(1 <= offset and offset + 4 <= len(section['data']) and
                    section['data'][offset - 1] == 0xe8 and section['data'][offset:offset + 4] == bytes(4),
                    'Observer caller operand differs')
            calls.append(dict(section=section['name'], relocation_section=name,
                              offset=offset, target=target, addend=addend))
    require(calls and len({(row['section'], row['offset']) for row in calls}) == len(calls),
            'Observer has no unique direct root-stat owned call')
    return calls


def observer_linked_calls(raw, linked, image):
    """Bind the final direct call sites, without claiming observer semantics."""
    original = original_owner.object_elf(raw)
    calls = _observer_calls(raw)
    observations = []
    for path in (linked, image):
        final = original_owner.image_elf(Path(path).read_bytes())
        text = final['sections']['.text']
        require(text['type'] == 1 and text['flags'] & 7 == 6,
                'Observer call must be in executable nonwritable text')
        target = final['symbols'][EXPORT]
        require(target['section'] == text['index'] and target['info'] == 18,
                'Final observer target is not the owned text function')
        rows = []
        for call in calls:
            source_section = original['sections'][call['section']]
            anchors = {name: row for name, row in original['symbols'].items()
                       if row['section'] == source_section['index'] and name in final['symbols']}
            require(anchors, 'Observer call section has no retained placement anchor')
            require(all(final['symbols'][name]['section'] == text['index'] for name in anchors),
                    'Observer placement anchor is not in final text')
            bases = {final['symbols'][name]['value'] - row['value'] for name, row in anchors.items()}
            require(len(bases) == 1, 'Observer placement anchors disagree')
            base = bases.pop()
            address = base + call['offset']
            require(text['address'] <= address - 1 < address + 4 <= text['address'] + text['size'],
                    'Observer direct call is outside final executable text')
            displacement = target['value'] - address - 4
            require(-(1 << 31) <= displacement < 1 << 31, 'Observer direct call is out of rel32 range')
            expected = b'\xe8' + struct.pack('<i', displacement)
            require(original_owner.disk.block.section_bytes_at(final, address - 1, 5) == expected,
                    'Final observer call does not target the root-stat owned caller')
            rows.append(dict(**call, section_base=base, call_address=address - 1,
                target_address=target['value'], displacement=displacement, bytes_hex=expected.hex()))
        observations.append(dict(bits=final['bits'], calls=rows))
    require([row['bits'] for row in observations] == [64, 32], 'Observer image classes differ')
    _same(observations[0]['calls'], observations[1]['calls'], 'ELF32 observer calls differ')
    return dict(images=observations, direct_call_sites_bound=True,
                complete_observer_semantics_qualified=False, guest_executions=0)


def observer_provider_bindings(selected, raw):
    parsed = original_owner.object_elf(raw)
    providers = {}
    for path, expected in zip(selected['object_paths'], selected['object_sha256'], strict=True):
        content = Path(path).read_bytes()
        require(digest(content) == expected, 'Observer provider object changed')
        for name in selection_owner.runtime_owner._object_exports(content):
            require(name not in providers, 'Observer provider export collision')
            providers[name] = dict(path=path, object_sha256=expected)
    imported = {name for name, row in parsed['symbols'].items() if row['section'] == 0}
    defined = {name for name, row in parsed['symbols'].items() if row['section'] != 0}
    require(not defined & set(providers), 'Observer defines a retained native export')
    require(imported - set(providers) <= {'__kernel_start', '__kernel_end'},
            'Observer import is absent from the 103-object graph')
    require(EXPORT in imported, 'Observer does not import the owned caller')
    return dict(native=[dict(name=name, **providers[name]) for name in sorted(imported & set(providers))],
                linker_symbols=sorted(imported - set(providers)),
                every_native_import_selected=True)


def tools_for(original):
    result = link._tools(original); name = shutil.which('as')
    require(name is not None, 'Assembler is required')
    result['as'] = identity(Path(name).resolve())
    if 'as' in original['tools']:
        same(result['as'], original['tools']['as'], 'Original assembler differs')
    return result


def normal_return_binding(images, symbols):
    base = symbols['callback_finish_restore_frame_site']
    require(base == symbols['callback_dispatch_guard_return'], 'Normal return does not follow dispatch guard')
    wanted = b'\x48\x8b\x05' + struct.pack('<i', symbols['captured_frame'] - base - 7)
    wanted += bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3')
    require(symbols['callback_finish_restore_return'] == base + 7 and
            symbols['callback_finish_return_end'] == symbols['process_exit'] == base + len(wanted),
            'Original normal-return boundary differs')
    for image in images:
        require(current.disk.block.section_bytes_at(image, base, len(wanted)) == wanted,
                'Captured-frame restoration or saved-register return differs')
    return dict(address=base, bytes=len(wanted), sha256=sha(wanted), raw_frame_restored_to_rax=True,
                all_six_saved_registers_restored=True, alignment_debt_released=True,
                native_user_return_executions=0, ordinary_user_return_qualified=False)


def observer_bytes_binding(report):
    """Bind all allocated observer bytes, including every resolved relocation."""
    original=link.original_owner.object_elf(link._read_receipt(report['observer']))
    allocated={row['index']:row for row in original['sections'].values() if row['flags']&2 and row['size']}
    observations=[]
    for key in ('linked','image'):
        raw=link._read_receipt(report[key]);final=current.image_elf(raw);bases={};destinations={}
        for index,section in allocated.items():
            anchors={name:row for name,row in original['symbols'].items() if row['section']==index}
            assert all(name in final['symbols'] for name in anchors)
            if anchors:
                placements={final['symbols'][name]['value']-row['value'] for name,row in anchors.items()}
                assert len(placements)==1,('observer section anchors disagree',section['name'])
                base=placements.pop()
            else:
                assert section['name']=='.multiboot' and section['size']==12
                header=final['sections']['.multiboot']
                assert header['address']==0x100000 and header['size']==section['size']
                base=header['address']
            bases[index]=base
            owners=[s for s in final['sections'].values() if s['flags']&2 and s['address']<=base and base+section['size']<=s['address']+s['size']]
            assert len(owners)==1 and owners[0]['flags']==section['flags'] and owners[0]['type']==section['type']
            assert all(final['symbols'][name]['section']==owners[0]['index'] for name in anchors)
            assert base%max(1,section['alignment'])==0
            destinations[index]=owners[0]
        spans=sorted((bases[i],bases[i]+s['size']) for i,s in allocated.items())
        assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
        expected={i:bytearray(s['data'] if s['type']!=8 else bytes(s['size'])) for i,s in allocated.items()}
        changed={i:set() for i in allocated};relocations=[]
        for section in original['sections'].values():
            if section['type']!=4:continue
            index=section['info'];assert index in allocated
            assert section['stride']==24 and section['size']%24==0
            for at in range(0,section['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',section['data'],at)
                symbol=original['records'][info>>32];kind=info&0xffffffff
                if symbol['section']==0:
                    assert symbol['name'] in final['symbols']
                    value=final['symbols'][symbol['name']]['value']
                elif symbol['section']==0xfff1:value=symbol['value']
                else:
                    assert symbol['section'] in bases
                    value=bases[symbol['section']]+symbol['value']
                if kind==1:width,fmt,wanted=8,'<Q',value+addend
                elif kind in (2,4):width,fmt,wanted=4,'<i',value+addend-bases[index]-offset
                elif kind==10:width,fmt,wanted=4,'<I',value+addend
                elif kind==11:width,fmt,wanted=4,'<i',value+addend
                else:raise AssertionError(('unmodeled observer relocation',kind))
                assert 0<=offset and offset+width<=len(expected[index])
                touched=set(range(offset,offset+width));assert not changed[index]&touched;changed[index]|=touched
                expected[index][offset:offset+width]=struct.pack(fmt,wanted)
                relocations.append(dict(section=allocated[index]['name'],offset=offset,kind=kind,target=symbol['name'],value=wanted))
        sections=[]
        for index,wanted in expected.items():
            base=bases[index];section=allocated[index]
            loads=[s for s in final['segments'] if s['type']==1 and s['physical']<=base and base+len(wanted)<=s['physical']+s['memory_bytes']]
            assert len(loads)==1;load=loads[0]
            assert load['address']==load['physical'] and load['flags']==(6 if section['flags']&1 else 5)
            payload=raw[load['offset']:load['offset']+load['file_bytes']]+bytes(load['memory_bytes']-load['file_bytes'])
            offset=base-load['physical'];assert payload[offset:offset+len(wanted)]==wanted,('complete observer section',section['name'])
            sections.append(dict(name=section['name'],address=base,bytes=len(wanted),sha256=sha(wanted),flags=section['flags'],type=section['type']))
        observations.append(dict(bits=final['bits'],sections=sections,relocations=relocations))
    assert observations[0]['sections']==observations[1]['sections']
    assert observations[0]['relocations']==observations[1]['relocations']
    return dict(images=observations,complete_allocated_observer_bytes_bound=True,
        complete_observer_relocations_bound=True,observer_source=author.check(),guest_executions=0)


def static_proofs(report):
    images = [current.image_elf(read_receipt(report[key])) for key in ('linked', 'image')]
    symbols = guest.image_symbols(images)
    physical = runtime.physical_binding(report['linked']['path'])
    same(physical['symbols'], symbols, 'Current physical-symbol binding differs')
    executable = {key: report[key] for key in ('linked', 'image', 'executable_binding')}
    return dict(physical_binding=physical, observer_binding=observer_bytes_binding(report),
        normal_return_binding=normal_return_binding(images, symbols),
        boot_stack=boot_stack.prove(executable, symbols),
        syscall_stack=syscall_stack.prove(executable, physical, callback_kind='native-dispatch'),
        static_only=True, native_guest_executions=0, irq_or_fault_stack_requalified=False)


def build(output, original_report, selection_report, successor_report):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), commands=[], full_linux_acceptance='HOLD',
                  **dict.fromkeys(FALSE_CLAIMS, False), **dict.fromkeys(ZERO_COUNTS, 0))
    try:
        source = author.check()
        original, selected, proposed, inventory, receipts, raw_reports = read_inputs(original_report, selection_report, successor_report)
        sources = source_inputs(original, selected, proposed); tools = tools_for(original)
        report.update(inputs=receipts, inventory=inventory, source_binding=source, source_inputs=sources,
                      tools=tools, validator=identity(__file__))
        inputs = output / 'inputs'; inputs.mkdir()
        contents = {'original-native.json': raw_reports[0], 'selection.json': raw_reports[1], 'successor.json': raw_reports[2],
                    'observer.S': author.BOOT.read_bytes(), 'linker-template.ld.in': author.LINKER.read_bytes()}
        snapshots = {}
        for name, content in contents.items():
            path = inputs / name; path.write_bytes(content); snapshots[name] = identity(path)
        report['input_snapshots'] = snapshots
        for name, receipt in sources.items():
            target = inputs / 'source' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(read_receipt(receipt))
        observer = output / 'observer.o'
        with sealed_objects([inputs / 'observer.S'], [snapshots['observer.S']['sha256']]) as assembly:
            link._run(output, 'assemble', [tools['as']['path'], '--64', '-o', observer, assembly['paths'][0]],
                      report['commands'], pass_fds=assembly['descriptors'])
            verify_originals([inputs / 'observer.S'], assembly['payloads'])
            report['assembly_sealing'] = dict(descriptors=list(assembly['descriptors']), seals=assembly['seals'],
                                               source_sha256=snapshots['observer.S']['sha256'])
        report['observer'] = identity(observer)
        report['observer_providers'] = observer_provider_bindings(inventory, observer.read_bytes())
        require(len(_observer_calls(observer.read_bytes())) == 1, 'Expected exactly one owned bridge call')
        linked, image, script = output / 'guest.elf', output / 'guest32.elf', output / 'resolved-linker.ld'
        with sealed_objects(inventory['object_paths'], inventory['object_sha256']) as native:
            metadata_fds = {name: native['descriptors'][101+i] for i,name in enumerate(ORDER)}
            script.write_bytes(author.linker_bytes(metadata_fds)); report['linker'] = identity(script)
            with sealed_objects([observer, script], [report['observer']['sha256'], report['linker']['sha256']]) as host:
                sealing = dict(native_descriptors=list(native['descriptors']), host_descriptors=list(host['descriptors']),
                    metadata_descriptors=metadata_fds,
                    native_seals=native['seals'], observer_seals=host['seals'], linker_seals=host['seals'],
                    object_sha256=native['sha256'])
                report['sealed_inputs'] = sealing
                report['descriptor_binding'] = descriptor_binding(sealing, inventory, script.read_bytes())
                link._run(output, 'link', [tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z',
                    'max-page-size=0x1000', '-T', host['paths'][1], '-o', linked, host['paths'][0], *native['paths']],
                    report['commands'], pass_fds=native['descriptors'] + host['descriptors'])
                verify_originals([observer, script], host['payloads'])
            verify_originals(inventory['object_paths'], native['payloads'])
        require(not link._run(output, 'undefined', [tools['nm']['path'], '-u', linked], report['commands']).strip(),
                'Linked image has undefined imports')
        link._run(output, 'convert', [tools['objcopy']['path'], '-O', 'elf32-i386', linked, image], report['commands'])
        report.update(linked=identity(linked), image=identity(image),
            executable_binding=linked_binding(original, selected, proposed, inventory, linked, image),
            observer_linked_calls=observer_linked_calls(observer.read_bytes(), linked, image))
        report['static_proofs'] = static_proofs(report)
        report.update(status='LINKED', preserved_object_count=101, appended_object_count=2, linked_object_count=103,
            candidate_import_count=20, candidate_external_call_sites=38, complete_input_bytes_reread=True,
            current_callback_stack_statically_bound=True, native_linked=True, original_101_linked_binding_retained=True)
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output / 'link-report.json', report)
    return report


def verify(report):
    require(report.get('schema') == SCHEMA and report.get('status') == 'LINKED', 'Expected a current linked-image report')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported qualification claim: ' + name)
    for name, expected in {**dict.fromkeys(ZERO_COUNTS, 0), 'preserved_object_count': 101,
            'appended_object_count': 2, 'linked_object_count': 103, 'candidate_import_count': 20,
            'candidate_external_call_sites': 38}.items():
        link.selection_owner._integer(report.get(name), expected, name)
    for name in ('complete_input_bytes_reread', 'current_callback_stack_statically_bound',
                 'native_linked', 'original_101_linked_binding_retained'):
        require(report.get(name) is True, 'Missing static proof: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Full Linux acceptance differs')
    same(identity(__file__), report['validator'], 'Current image validator changed')
    same(author.check(), report['source_binding'], 'Derived observer/checker source changed')
    original, selected, proposed, inventory, receipts, raw_reports = read_inputs(
        report['inputs']['original']['path'], report['inputs']['selection']['path'], report['inputs']['successor']['path'])
    same(receipts, report['inputs'], 'Input report identities differ')
    same(inventory, report['inventory'], '103-object inventory differs')
    sources = source_inputs(original, selected, proposed); same(sources, report['source_inputs'], 'Source manifest differs')
    tools = tools_for(original); same(tools, report['tools'], 'Native tools differ')
    output = Path(report['output']).resolve(); require(str(output) == report['output'], 'Output is not canonical')
    inputs = output / 'inputs'
    expected = {'original-native.json': raw_reports[0], 'selection.json': raw_reports[1], 'successor.json': raw_reports[2],
                'observer.S': author.BOOT.read_bytes(), 'linker-template.ld.in': author.LINKER.read_bytes()}
    require(set(report['input_snapshots']) == set(expected), 'Input snapshot inventory differs')
    for name, content in expected.items():
        row = report['input_snapshots'][name]
        require(row['path'] == str(inputs / name) and read_receipt(row) == content, 'Input snapshot differs: ' + name)
    captured = inputs / 'source'
    require({str(p.relative_to(captured)) for p in captured.rglob('*') if p.is_file()} == set(sources),
            'Source snapshot file inventory differs')
    for name, receipt in sources.items():
        require(not (captured / name).is_symlink() and (captured / name).read_bytes() == read_receipt(receipt),
                'Complete source snapshot differs: ' + name)
    assembly = report['assembly_sealing']; afd = assembly['descriptors']
    require(len(afd) == 1 and type(afd[0]) is int and afd[0] >= 0, 'Assembler FD inventory differs')
    link.selection_owner._integer(assembly['seals'], ALL_SEALS, 'assembler seals')
    require(assembly['source_sha256'] == report['input_snapshots']['observer.S']['sha256'],
            'Assembled sealed source differs')
    paths = dict(observer=output / 'observer.o', linker=output / 'resolved-linker.ld',
                 linked=output / 'guest.elf', image=output / 'guest32.elf')
    for key, path in paths.items():
        require(report[key]['path'] == str(path), 'Output artifact path differs: ' + key)
        read_receipt(report[key])
    raw_observer = read_receipt(report['observer'])
    require(len(_observer_calls(raw_observer)) == 1, 'Observer has an unexpected bridge-call inventory')
    same(observer_provider_bindings(inventory, raw_observer), report['observer_providers'],
         'Observer provider closure differs')
    sealing = report['sealed_inputs']; native, host = sealing['native_descriptors'], sealing['host_descriptors']
    same(descriptor_binding(sealing, inventory, read_receipt(report['linker'])), report['descriptor_binding'],
         'Actual metadata selector differs')
    commands = report['commands']
    same(json.loads((output / 'commands.json').read_bytes(), object_pairs_hook=link.selection_owner._pairs,
                    parse_constant=link.selection_owner._invalid_constant), commands,
         'Original command journal differs')
    expected_commands = [
        [tools['as']['path'], '--64', '-o', str(paths['observer']), '/proc/self/fd/' + str(afd[0])],
        [tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
         '-T', '/proc/self/fd/' + str(host[1]), '-o', str(paths['linked']), '/proc/self/fd/' + str(host[0]),
         *['/proc/self/fd/' + str(fd) for fd in native]],
        [tools['nm']['path'], '-u', str(paths['linked'])],
        [tools['objcopy']['path'], '-O', 'elf32-i386', str(paths['linked']), str(paths['image'])]]
    require(len(commands) == 4, 'Assembler/linker command count differs')
    inherited = [afd, native + host, [], []]
    for index, (row, label, command) in enumerate(zip(commands,
            ('assemble', 'link', 'undefined', 'convert'), expected_commands, strict=True)):
        same(row['command'], command, 'Tool arguments differ')
        same(row['inherited_descriptors'], inherited[index], 'Inherited descriptor list differs')
        require(row['label'] == label and row['cwd'] == str(output) and row['environment'] == {'PATH': ''} and
                row['timed_out'] is False, 'Tool context differs')
        link.selection_owner._integer(row['exit_code'], 0, 'tool exit code')
        link.selection_owner._integer(row['timeout_seconds'], 90, 'tool timeout')
        for stream in ('stdout', 'stderr'):
            require(row[stream]['path'] == str(output / (label + '.' + stream)), 'Tool stream path differs')
            content = read_receipt(row[stream])
            if label == 'undefined' and stream == 'stdout':
                require(not content.strip(), 'Image retains an unresolved import')
    observed = linked_binding(original, selected, proposed, inventory, paths['linked'], paths['image'])
    same(observed, report['executable_binding'], 'Complete original-plus-added image proof differs')
    same(observer_linked_calls(raw_observer, paths['linked'], paths['image']), report['observer_linked_calls'],
         'Actual observer call targets differ')
    same(static_proofs(report), report['static_proofs'], 'Current callback/physical/stack proof differs')
    for receipt in sources.values():
        read_receipt(receipt)
    for receipt in tools.values():
        read_receipt(receipt)
    return report



def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('original-report','selection-report','successor-report','output','verify-only'):
        parser.add_argument('--'+name,type=Path)
    args=parser.parse_args(argv)
    build_args=(args.original_report,args.selection_report,args.successor_report,args.output)
    if args.verify_only:
        if any(x is not None for x in build_args):
            parser.error('--verify-only cannot be combined with build arguments')
        path=args.verify_only.resolve();raw=path.read_bytes()
        report=selection_owner._read_json(raw)
        require(path==Path(report['output'])/'link-report.json','Saved image report path differs')
        verify(report);require(path.read_bytes()==raw,'Saved image report changed during verification')
        print(json.dumps(dict(status='VERIFIED',report=link._receipt(path,raw),
                              linked_object_count=103,guest_executions=0),sort_keys=True))
        return
    if any(x is None for x in build_args):
        parser.error('building requires --original-report, --selection-report, --successor-report and --output')
    report=build(args.output,args.original_report,args.selection_report,args.successor_report)
    print(json.dumps(dict(status=report['status'],image=report['image'],
                          linked_object_count=103,guest_executions=0),sort_keys=True))


if __name__=='__main__':main()
