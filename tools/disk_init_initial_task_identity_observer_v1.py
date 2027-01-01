#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete original observer-byte proof with initial identity source provenance."""
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Initial identity observer binding requires assertions')
import author_disk_init_initial_task_identity_runtime_v1 as author
from build_disk_init_uname_owned_v1_runtime import native, sha, read_receipt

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
