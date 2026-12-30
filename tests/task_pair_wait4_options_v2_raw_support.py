#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict raw wait4 planner composition with the unchanged ordinary owner."""
from __future__ import annotations
import argparse,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_terminal_wait_build_support as owner
import task_wait4_plan_build_support as prior
sha,identity,elf=owner.sha,owner.identity,owner.elf
disjoint,stack,unified=owner.disjoint,owner.stack,owner.unified
abi_records=owner.abi_records
SOURCE=ROOT/'src/task_wait4_plan_v2.hepta'
ABI=ROOT/'compatibility/task-wait4-plan-v2-abi.json'
DOC=ROOT/'docs/native-task-wait4-options-v2.md'
EXPORT='native_task_wait4_plan_v2'
PROVIDER='native_task_wait_plan'
SCHEMA='heptakernel.task-pair-options-raw-binding.v2'
SOURCE_SHA256='6677bbdcdd32bb6c94156d894e87b6953f27f2a1aca781e60d6c9e389cd7dc0a'
ABI_SHA256='f3455c49b81aa35ed7dd9688675494a412891179969c0ccf3123116fb6b9bf33'
PROVIDER_OBJECT_SHA256='dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb'
PROVIDER_TEXT_SHA256='c1fa0cb97397a9eb9b29bff65b22eeb02527214de5add02ba84ef7f5d153c35e'
EXPORTS=(EXPORT,)+owner.EXPORTS
FUNCTIONS=(EXPORT,'wait4_raw_check','wait4_stage','wait4_read','wait4_write')
RECORDS=[
 [EXPORT,2,[6,6,7],1,14,6,0,1],
 [PROVIDER,1,[6,6,7],1,14,6,1,1]]

def source_paths():
    return sorted(set(prior.source_paths())|{SOURCE,ABI,DOC,Path(__file__).resolve()})

def source_binding():
    assert sha(SOURCE.read_bytes())==SOURCE_SHA256 and sha(ABI.read_bytes())==ABI_SHA256
    original=prior.source_binding()
    assert original['original_owner']==owner.source_binding()
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=json.loads(ABI.read_bytes()),
        original_owner=original['original_owner'],historical_planner_preserved=original)

def inspect_caller(row):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items()
        if value['info']==18 and value['section']==section['index']}
    assert set(exports)=={EXPORT}
    symbol=exports[EXPORT];assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)=={PROVIDER} and undefined[PROVIDER]['info']==18
    records=abi_records(Path(row['path']));assert records==row['abi']
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],
        r['register_words'],r['calls'],r['contract']] for r in records]==RECORDS
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,672)
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections']['.rela.text'];assert relocation['size']==24
    assert all(not row['size'] or name=='.rela.text' for name,row in parsed['sections'].items() if row['type'] in (4,9))
    offset,info,addend=struct.unpack('<QQq',relocation['data'])
    assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
    assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
    assert parsed['records'][info>>32]['name']==PROVIDER
    assert parsed['records'][info>>32]['section']==0
    return raw,parsed,exports,records
