#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Disjoint complete-root transport using the unchanged qualified sealed loader."""
from __future__ import annotations
import ctypes as C,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import linux_ucs2_v1_native_support as qualified
import linux_ucs2_v1_replay_audit as replay_audit
import linux_glob_v1_native_cases as cases
native=qualified.native
require=qualified.require
sha=qualified.sha
identity=qualified.identity
save=qualified.save
strict=qualified.strict
SealedLibrary=qualified.SealedLibrary
Allocation=qualified.Allocation
PINS={
 'tests/linux_ucs2_v1_native_support.py':(16440,'bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3'),
 'tests/linux_ucs2_v1_replay_audit.py':(9850,'e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c')}
REFERENCE='reference_linux_glob_match_v1'
COUNTER='reference_linux_glob_observations_v1'

def qualified_sources():
    for name,(length,checksum) in PINS.items():
        raw=(ROOT/name).read_bytes()
        require(len(raw)==length and sha(raw)==checksum,'Qualified transport or audit changed')
    return [ROOT/name for name in PINS]

def c_signatures():
    return {REFERENCE:([C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64],C.c_uint64),COUNTER:([],C.c_uint64)}

class Buffers:
    def __init__(self,case,index,*,protected=False):
        cases.expected(case);self.case=case
        self.allocations=[Allocation(bytes.fromhex(case['roots'][role]),index,position,
                                     protected=protected,readonly=True)
                          for position,role in enumerate(cases.ROLES)]

    def geometry(self):
        return dict(allocations=[root.description() for root in self.allocations],
                    views=[dict(role=role,allocation=index,offset=self.case['offsets'][role],
                                length=self.case['lengths'][role],address=root.address+self.case['offsets'][role])
                           for index,(role,root) in enumerate(zip(cases.ROLES,self.allocations,strict=True))])

    def snapshots(self):return [root.complete().hex() for root in self.allocations]

    def arguments(self):
        return [value for role,root in zip(cases.ROLES,self.allocations,strict=True)
                for value in (root.address+self.case['offsets'][role],self.case['lengths'][role])]

    def update_case(self,case,updates):
        require(case['offsets']==self.case['offsets'],'Persistent logical offsets changed')
        for role,root in zip(cases.ROLES,self.allocations,strict=True):
            if role in updates:root.update(bytes.fromhex(updates[role]))
            require(root.body().hex()==case['roots'][role],'Persistent backing state differs')
        self.case=case

    def close(self):
        for root in self.allocations:root.close()

def stable_identity(geometry):
    return dict(allocations=geometry['allocations'],
                views=[{key:value for key,value in view.items() if key!='length'} for view in geometry['views']])

def verify_memory(observation,case,index,value,*,protected=False,getter=False):
    cases.expected(case);geometry=observation['geometry']
    allocations,views=geometry['allocations'],geometry['views']
    require(len(allocations)==len(views)==len(observation['before'])==len(observation['after'])==2,
            'Exactly two disjoint complete roots required')
    spans=[];arguments=[]
    for role,allocation,view,before_hex,after_hex in zip(cases.ROLES,allocations,views,observation['before'],observation['after'],strict=True):
        position=cases.ROLES.index(role);before=bytes.fromhex(before_hex);after=bytes.fromhex(after_hex)
        require(before.hex()==before_hex and after.hex()==after_hex,'Noncanonical complete memory observation')
        base,size,offset,length=(allocation[key] for key in ('base','bytes','offset','length'))
        require(all(type(v) is int for v in (base,size,offset,length)) and
                0<base<base+size<1<<64 and 64<=offset<=offset+length<=size,'Allocation geometry escapes backing storage')
        require(before==after and len(before)==size and allocation['body_address']==base+offset,'Readonly backing allocation changed')
        require(before[offset:offset+length].hex()==case['roots'][role],'Complete input root differs')
        require(all(base+size<=other or end<=base for other,end in spans),'Disjoint readonly roots overlap')
        spans.append((base,base+size))
        require(allocation['protected'] is protected and allocation['exact_root_end_prot_none'] is protected and
                allocation['readonly_mapping'] is protected,'Protected mapping contract changed')
        if protected:
            require(offset+length==size and size%4096==0 and before[:offset]==bytes([0x91+position])*offset,
                    'Protected complete-root boundary differs')
        else:
            expected_offset=64+(index*3+position*5)%16
            require(offset==expected_offset and size==offset+length+64 and
                    before[:offset]==bytes([0x91+position])*offset and
                    before[offset+length:]==bytes([0xB1+position])*64,'Complete canary geometry differs')
        require(view['role']==role and view['allocation']==position and view['offset']==case['offsets'][role] and
                view['length']==case['lengths'][role] and 0<=view['offset']<=length and
                view['address']==base+offset+view['offset'],'Logical view pointer or length changed')
        require(all(type(view[key]) is int for key in ('allocation','offset','length','address')),'Exact integer view geometry required')
        arguments.extend((view['address'],view['length']))
    require(observation['arguments']==([] if getter else arguments),'Saved argument words differ')
    require(type(observation['arguments']) is list and all(type(word) is int and 0<=word<=cases.MASK for word in observation['arguments']),
            'Exact complete ABI words required')
    require(type(observation['return']) is int and 0<=observation['return']<=cases.MASK and observation['return']==value,
            'Native result differs from independent expectation')
    return spans

def verify_library(receipt,path,exports,*,hia):
    require(receipt['file']==identity(path) and receipt['exports']==list(exports),'Loaded library identity differs')
    raw=Path(path).read_bytes();parsed=native.elf(raw)
    if hia:native.hia_ordinary_elf.validate(raw,parsed,list(exports))
    else:native.inspect_oracle_library(path,exports)
    text=parsed['sections']['.text']['data']
    expected=dict(file_bytes=len(raw),file_sha256=sha(raw),text_bytes=len(text),text_sha256=sha(text),seals=15)
    require(receipt['binding']==expected and type(receipt['text_base']) is int and receipt['text_base']>0,
            'Loaded complete text/file binding differs')
    require(receipt['sealed_path'].startswith('/proc/self/fd/') and receipt['sealed_path'].rsplit('/',1)[1].isdigit(),
            'Missing sealed loader path')
