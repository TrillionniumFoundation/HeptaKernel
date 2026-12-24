#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link the single-call dispatcher replacement with exact original providers.

The relocation and ELF reader is retained from the separate original CPL3
runner, with successor export, metadata, context and call-site expectations.
The transport and predecessor fixture remain separate.
"""
from __future__ import annotations
import struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Dispatcher CPL3 build requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_whole_call_cpl3_build as base
import ext2_dir_whole_call_dispatch_v1_cpl3_transport as transport
import ext2_dir_whole_call_dispatch_v1_build_support as caller

common,block,elf=base.common,base.block,base.elf
identity,sha,write_json,run_logged=base.identity,base.sha,base.write_json,base.run_logged
fd_guest,fd_runner=base.fd_guest,base.fd_runner
reference,physical=base.reference,base.physical
MASK,SENTINELS=base.MASK,base.SENTINELS
IMAGE,OWNER,SYSTEM,RAW,TABLES=base.IMAGE,base.OWNER,base.SYSTEM,transport.RAW,base.TABLES
OWNER_BYTES,SYSTEM_BYTES,RAW_BYTES,GUARD,STACK_BYTES=base.OWNER_BYTES,base.SYSTEM_BYTES,base.RAW_BYTES,base.GUARD,base.STACK_BYTES
ORDER,ORDINARY,RENAMED=base.ORDER,base.ORDINARY,base.RENAMED
EXPORTS=dict(base.EXPORTS,copyout=list(caller.EXPORTS))
ENTRY_LABELS=list(transport.ENTRY_LABELS.values())
ENTRY_EXPORTS=['native_ext2_snapshot',*fd_guest.ENTRIES,transport.DISPATCH,
               'native_disk_init_syscall_start','native_dir_cpl3_iret']
FIXTURE,LINKER=transport.author.OUTPUT,transport.author.LINKER
compile_user,apply_user=base.compile_user,base.apply_user
root_specs,write_case=transport.root_specs,transport.write_case
physical_root,user_entry_stack,verify_user_observation_bytes=base.physical_root,base.user_entry_stack,base.verify_user_observation_bytes

def source_paths():
    return sorted(set(transport.source_paths())|set(caller.source_paths())|{Path(__file__).resolve()})

def verify_graph(report):
    assert report['status'] in ('BOUND','COMPILED') and set(report['objects'])==set(ORDER)
    assert report['linked_object_count']==15
    objects=report['objects'];candidate=report['dispatcher_compile']
    caller.verify(candidate)
    assert objects['copyout']['object']==candidate['object']
    assert objects['copyout']['linked_object']==candidate['object']
    assert objects['copyout']['binding']==candidate['contract']
    for name,row in objects.items():
        for field in ('object','linked_object','source','compiler'):
            assert identity(row[field]['path'])==row[field]
        raw=Path(row['object']['path']).read_bytes()
        assert len(row['compile_outputs'])==row['identical_real_compilations']==2
        assert all(identity(r['path'])==r and Path(r['path']).read_bytes()==raw for r in row['compile_outputs'])
        if name in ORDINARY:
            assert base.ordinary_object(row['object']['path'],name)==row['binding']
        elif name=='copyout':
            assert caller.inspect_object(raw)==row['binding']
        else:
            assert fd_guest.original.original_guest.native_binding(raw,
                Path(row['linked_object']['path']).read_bytes(),EXPORTS[name][0])==row['binding']
    records=[r for name in ORDINARY for r in common.abi_records(objects[name]['object']['path'])]
    assert len(records)==19 and sum(r['calls'] for r in records)==7
    exports=[name for names in EXPORTS.values() for name in names]
    assert len(exports)==len(set(exports))
    bindings=base.userviews_contract.bind_ordinary_providers(objects['copyout']['binding'],records)
    assert {r['name'] for r in bindings}==set(caller.IMPORTS)-{'native_disk_init_usercopy'}
    return bindings

def executable_binding(objects,linked,converted,case):
    parsed=[elf(linked),elf(converted)];assert [p['bits'] for p in parsed]==[64,32]
    observations=[];allocated=None
    wanted={e for entries in EXPORTS.values() for e in entries}
    for p,raw in zip(parsed,(linked,converted),strict=True):
        assert p['kind']==2 and p['entry']==p['symbols']['_start']['value']
        current={n:(s['address'],s['size'],s['flags'],s['type'],s['data'])
            for n,s in p['sections'].items() if s['flags']&2}
        if allocated is not None:assert allocated==current
        allocated=current
        assert not any(s['size'] for s in p['sections'].values() if s['type'] in (4,9))
        loads=[s for s in p['segments'] if s['type']==1]
        assert len(loads)==2 and all(s['address']==s['physical'] for s in loads)
        assert all(0x100000<=s['address']<s['address']+s['memory_bytes']<=0x358000 for s in loads)
        assert sorted(s['flags'] for s in loads)==[5,6]
        ordered=sorted(loads,key=lambda s:s['address'])
        assert ordered[0]['address']+ordered[0]['memory_bytes']<=ordered[1]['address']
        for s in p['sections'].values():
            if not s['flags']&2 or not s['size']:continue
            matching=[segment for segment in loads if segment['address']<=s['address'] and
                s['address']+s['size']<=segment['address']+segment['memory_bytes']]
            assert len(matching)==1;segment=matching[0]
            assert bool(s['flags']&1)==bool(segment['flags']&2)
            assert not s['flags']&4 or segment['flags']&1
            if s['type']!=8:
                offset=segment['offset']+s['address']-segment['address']
                assert offset+s['size']<=segment['offset']+segment['file_bytes']
                assert raw[offset:offset+s['size']]==s['data']
        natives={};intervals=[];ordinary_metadata=[]
        for name in ORDER:
            row=objects[name];original=common.elf(Path(row['object']['path']).read_bytes())
            code=bytearray(original['sections']['.text']['data'])
            renamed=name in RENAMED
            first='f0' if renamed else EXPORTS[name][0]
            start=p['symbols'][EXPORTS[name][0]]['value']-original['symbols'][first]['value']
            for exported in EXPORTS[name]:
                before=original['symbols']['f0' if renamed else exported]
                assert p['symbols'][exported]['value']-before['value']==start
                assert p['symbols'][exported]['size']==before['size']
            relocations=[]
            for section in original['sections'].values():
                if section['type'] not in (4,9) or not section['size']:continue
                assert not renamed and section['name']=='.rela.text' and section['type']==4
                for at in range(0,section['size'],24):
                    site,info,addend=struct.unpack_from('<QQq',section['data'],at)
                    target=original['records'][info>>32]['name']
                    assert target in wanted and info&0xffffffff==4 and addend==-4
                    assert 1<=site<=len(code)-4 and code[site-1:site+4]==b'\xe8\0\0\0\0'
                    destination=p['symbols'][target]['value'];displacement=destination-4-(start+site)
                    assert -(1<<31)<=displacement<(1<<31)
                    struct.pack_into('<i',code,site,displacement)
                    relocations.append(dict(offset=site,symbol=target,target=destination,displacement=displacement))
            assert block.section_bytes_at(p,start,len(code))==bytes(code)
            intervals.append((start,start+len(code)))
            natives[name]=dict(exports={e:p['symbols'][e]['value'] for e in EXPORTS[name]},
                text_start=start,text_bytes=len(code),text_sha256=sha(bytes(code)),relocations=relocations)
            if name in ORDINARY:ordinary_metadata.append(original['sections']['.hia.abi']['data'])
        intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        begin,end=(p['symbols'][n]['value'] for n in ('__native_text_start','__native_text_end'))
        assert intervals[0][0]==begin and intervals[-1][1]==end
        assert p['sections']['.hia.abi']['data']==b''.join(ordinary_metadata)
        uabi=common.elf(Path(objects['copyout']['object']['path']).read_bytes())['sections']['.hia.uabi']['data']
        assert p['sections']['.hia.uabi']['data']==uabi
        sites={}
        for label,exported in zip(ENTRY_LABELS,ENTRY_EXPORTS,strict=True):
            site,after=(p['symbols'][label+suffix]['value'] for suffix in ('_call_site','_return_site'))
            call=block.section_bytes_at(p,site,5)
            assert call[0]==0xe8 and after==site+5
            assert site+5+struct.unpack_from('<i',call,1)[0]==p['symbols'][exported]['value']
            sites[label]=dict(call_site=site,return_site=after,entry=p['symbols'][exported]['value'])
        for name,address,wanted_bytes in [('paging',TABLES,case['tables']),
                ('context',SYSTEM-GUARD,transport.context_bytes(case)),
                ('end_guard',0x357000,b'\xac'*4096)]:
            s=p['sections']['.'+name];assert s['address']==address and s['data']==wanted_bytes
        for symbol,wanted_bytes in [('initial_canonical',fd_guest.canonical()),
                ('setup_plan',b''.join(struct.pack('<5Q',*row) for row in case['setup'])),
                ('frame_plan',b''.join(case['frames']))]:
            assert block.section_bytes_at(p,p['symbols'][symbol]['value'],len(wanted_bytes))==wanted_bytes
        stack_start,stack_top=(p['symbols'][n]['value'] for n in ('stack','stack_top'))
        assert (stack_start,stack_top)==(0x220000,0x260000)
        stimulus_start,stimulus_end=(p['symbols'][n]['value'] for n in ('__stimulus_start','__stimulus_end'))
        observations.append(dict(bits=p['bits'],entry=p['entry'],native=natives,call_sites=sites,
            load_segments=loads,complete_native_text=dict(address=begin,bytes=end-begin,
                sha256=sha(block.section_bytes_at(p,begin,end-begin))),
            stimulus=dict(address=stimulus_start,bytes=stimulus_end-stimulus_start,
                sha256=sha(block.section_bytes_at(p,stimulus_start,stimulus_end-stimulus_start))),
            stack=stack_start,stack_top=stack_top))
    keys=('native','call_sites','complete_native_text','stimulus','stack','stack_top')
    assert all(observations[0][k]==observations[1][k] for k in keys)
    assert sum(len(row['relocations']) for row in observations[0]['native'].values())==12
    return dict(images=observations,**{k:observations[0][k] for k in keys},
        user_program=case['user'], capture_arguments=dict(descriptor=parsed[0]['symbols']['capture_descriptor']['value'],
        callback=parsed[0]['symbols']['capture_callback']['value'],gdt=parsed[0]['symbols']['gdt']['value'],
        kernel_stack_top=observations[0]['stack_top'],capture=parsed[0]['symbols']['native_dir_cpl3_capture']['value']),
        native_root_entry_debt=248,original_terminal_ownership_preserved=True,
        complete_allocated_sections_identical=True,full_native_text_bound=True,
        all_external_relocations_bound=12,ordinary_metadata_records=19,user_metadata_records=6,
        mixed_profile_gate_claimed=False,cpl3_entry_qualified=False)


def link_case(directory,case,graph):
    directory.mkdir(parents=True,exist_ok=False);verify_graph(graph)
    user=compile_user(directory/'user',case)
    case=apply_user(case,user)
    inputs=write_case(directory,case)
    observer,linked,converted=(directory/n for n in ('observer.o','guest.elf','guest32.elf'))
    executable=fd_runner.executable
    run_logged(directory,'assemble',[executable('as'),'--64','-I',directory,'-o',observer,FIXTURE])
    transport_binding=transport.inspect_relocatable(observer,case)
    paths=[observer]+[Path(graph['objects'][n]['linked_object']['path']) for n in ORDER]
    with common.sealed_objects(paths,[sha(p.read_bytes()) for p in paths]) as sealed:
        run_logged(directory,'link',[executable('ld'),'-nostdlib','-z','noexecstack','-z',
            'max-page-size=0x1000','-T',LINKER,'-o',linked,*sealed['paths']],pass_fds=sealed['descriptors'])
        common.verify_originals(paths,sealed['payloads'])
    run_logged(directory,'convert',[executable('objcopy'),'-O','elf32-i386',linked,converted])
    binding=executable_binding(graph['objects'],linked.read_bytes(),converted.read_bytes(),case)
    result=dict(observer=identity(observer),linked=identity(linked),image=identity(converted),user=user,
        inputs=inputs,transport_binding=transport_binding,binding=binding,image_input=dict(bytes=len(case['image']),sha256=sha(case['image'])))
    write_json(directory/'report.json',result)
    return result

