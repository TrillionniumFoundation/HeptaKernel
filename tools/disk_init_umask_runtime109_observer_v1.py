#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete original observer binders with the explicit umask109 target."""
import struct
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Assertions required')
import author_disk_init_umask_runtime109_v1 as author
from build_disk_init_uname_owned_v1_runtime import native, sha, read_receipt, require, same, object_exports
EXPORT = author.EXPORT


def observer_bytes_binding(report):
    """Bind all allocated observer bytes, including every resolved relocation."""
    original=native.object_elf(read_receipt(report['observer']))
    allocated={row['index']:row for row in original['sections'].values() if row['flags']&2 and row['size']}
    observations=[]
    for key in ('linked','image'):
        raw=read_receipt(report[key]);final=native.image_elf(raw);bases={};destinations={}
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

def _observer_calls(raw):
    """Require a real direct relocation to the new caller in the supplied observer."""
    parsed = native.object_elf(raw)
    require(struct.unpack_from('<HHI', raw, 16) == (1, 62, 1), 'Observer must be an x86-64 relocatable object')
    symbol = parsed['symbols'][EXPORT]
    require(symbol['section'] == symbol['value'] == symbol['size'] == 0,
            'Observer must import the wait4 no-child caller')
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
            'Observer has no unique direct wait4 no-child call')
    return calls

def observer_linked_calls(raw, linked, image):
    """Bind the final direct call sites, without claiming observer semantics."""
    original = native.object_elf(raw)
    calls = _observer_calls(raw)
    observations = []
    for path in (linked, image):
        final = native.image_elf(Path(path).read_bytes())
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
            require(native.disk.block.section_bytes_at(final, address - 1, 5) == expected,
                    'Final observer call does not target the wait4 no-child caller')
            rows.append(dict(**call, section_base=base, call_address=address - 1,
                target_address=target['value'], displacement=displacement, bytes_hex=expected.hex()))
        observations.append(dict(bits=final['bits'], calls=rows))
    require([row['bits'] for row in observations] == [64, 32], 'Observer image classes differ')
    same(observations[0]['calls'], observations[1]['calls'], 'ELF32 observer calls differ')
    return dict(images=observations, direct_call_sites_bound=True,
                complete_observer_semantics_qualified=False, guest_executions=0)

def observer_provider_bindings(selected, raw):
    parsed = native.object_elf(raw)
    providers = {}
    for path, expected in zip(selected['object_paths'], selected['object_sha256'], strict=True):
        content = Path(path).read_bytes()
        require(sha(content) == expected, 'Observer provider object changed')
        for name in object_exports(content):
            require(name not in providers, 'Observer provider export collision')
            providers[name] = dict(path=path, object_sha256=expected)
    imported = {name for name, row in parsed['symbols'].items() if row['section'] == 0}
    defined = {name for name, row in parsed['symbols'].items() if row['section'] != 0}
    require(not defined & set(providers), 'Observer defines a retained native export')
    require(imported - set(providers) <= {'__kernel_start', '__kernel_end'},
            'Observer import is absent from the 102-object graph')
    require(EXPORT in imported, 'Observer does not import the owned caller')
    return dict(native=[dict(name=name, **providers[name]) for name in sorted(imported & set(providers))],
                linker_symbols=sorted(imported - set(providers)),
                every_native_import_selected=True)
