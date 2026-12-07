#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent 77-call descriptor-flag lifecycle and complete canonical states."""
from __future__ import annotations
from pathlib import Path
from test_guest_open_seek_native import Model
HIGH=0xaabbccdd00000000
U64=(1<<64)-1
PATHS={'alpha':0x600000,'beta':0x600010}


def make_scenario():
    rows=[]
    def add(kind,nr,a,b=0,c=0,wanted=0,payload=b''):rows.append((kind,nr,a,b,c,wanted,payload))
    def op(name,fd,flags=2):add('open',257,-100,PATHS[name],flags,fd)
    def get(fd,wanted):add('getfd',72,fd,HIGH|1,U64,wanted)
    def set(fd,arg,wanted=0):add('setfd',72,fd,HIGH|2,arg,wanted)
    op('alpha',0);get(0,0);set(0,HIGH|1);get(0,1);add('dup',32,HIGH,wanted=1)
    get(1,0);get(0,1);set(1,3);get(1,1);set(0,HIGH|2);get(0,0);get(1,1)
    add('read',0,0,0x600100,2,2,b'ab');set(1,0);add('read',0,HIGH|1,0x600100,1,1,b'c')
    set(0,1);add('close',3,HIGH);get(0,-9);set(0,1,-9);op('beta',0);get(0,0)
    for arg in (0,1,2,3,1<<32,(1<<32)|1,U64,U64-1):set(HIGH|1,arg);get(1,arg&1)
    for fd in range(2,8):op('alpha' if fd%2 else 'beta',fd)
    set(HIGH|7,1);get(HIGH|7,1);set(7,HIGH|2);get(7,0)
    for fd in (8,U64,HIGH|8):set(fd,U64,-9);get(fd,-9)
    add('unsupported',72,0,3,0,-95);add('unsupported',72,0,4,U64,-95)
    set(0,1);get(0,1);set(HIGH,1);get(0,1);set(0,HIGH|2);get(0,0)
    add('read',0,0,0x600100,2,2,b'UV');add('read',0,1,0x600100,1,1,b'd')
    add('close',3,7);set(7,1,-9);op('beta',7);get(7,0);set(7,1);get(7,1)
    for fd in range(8):add('close',3,fd)
    assert len(rows)==77,len(rows)
    return tuple(rows)
SCENARIO=make_scenario()
POLICY_EXCLUDED={i:'Existing finite scalar profile retains -95 for unsupported F_GETFL/F_SETFL commands'for i,row in enumerate(SCENARIO)if row[0]=='unsupported'}


def abi(row):return row[1:6]


def advance(model,row):
    kind,nr,fd,a,b,wanted,payload=row;low=fd&0xffffffff
    if kind=='open':actual,_=model.operate(0,1 if a==PATHS['alpha']else 2,(b&3)+1,b&1024,int(bool(b&524288)))
    elif kind=='dup':actual,_=model.operate(1,fd)
    elif kind=='close':actual,_=model.operate(2,fd)
    elif kind=='read':
        actual,user=model.operate(3,fd,b,user=b'Z'*b);assert user==payload+b'Z'*(b-len(payload))
    elif kind in ('getfd','setfd'):
        if low>=8 or model.fds[low][1]is None:actual=-9
        elif kind=='getfd':actual=int(model.fds[low][2])
        else:model.fds[low][2]=bool(b&1);actual=0
    elif kind=='unsupported':actual=-95
    else:raise AssertionError(kind)
    assert actual==wanted,(row,actual,wanted)


def history():
    model=Model();rows=[]
    for phase,row in enumerate(SCENARIO):
        before=model.encode();advance(model,row)
        rows.append(dict(phase=phase,case=row,before=before,after=model.encode()))
    assert all(row[1]is None for row in model.fds+model.ofds)
    return rows


def user_source(original:str):
    # Preserve the existing GPR/stack observer macros and initial path bytes.
    prefix=original.split('    /* 0: open */\n',1)[0]
    assert prefix.count('gopen_user_start:')==1
    lines=[];data=[]
    for i,row in enumerate(SCENARIO):
        kind,nr,a,b,c,wanted,payload=row
        if kind=='read':lines.extend(('    movl $0x600100, %edi','    movl $3840, %ecx','    movb $0x5a, %al','    rep stosb'))
        lines.append(f'    gopen_call {i}, {nr}, {a}, {b}, {c}, {wanted}')
        if kind=='read':
            if payload:
                lines.append(f'    gopen_bytes 0x600100, fcntl_observe_{i}, {len(payload)}')
                data.append(f'fcntl_observe_{i}: .byte '+','.join(map(str,payload)))
            lines.append(f'    gopen_same {0x600100+len(payload)}, {3840-len(payload)}, 0x5a')
    lines.extend(('    gopen_flags','gopen_user_ok:','    ud2','gopen_user_bad:','    ud2',*data,'gopen_user_end:'))
    return prefix+'\n'.join(lines)+'\n'
