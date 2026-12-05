#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit actual-CPL3 syscall results for shared-inode truncation."""
from guest_open_scenario import APPEND, CLO, HIGH
from guest_open_seek_scenario import abi as seek_abi
from test_guest_open_truncate_native import Model, MAX_OFFSET

SCENARIO = (
    ('open',-100,'alpha',2|CLO,0),('open',-100,'alpha',2,1),('dup',0,2),
    ('seek',0,5,0,5),('seek',1,2,0,2),('truncate',2,2,0),
    ('read',0,3,b''),('truncate',1,8,0),('read',2,4,bytes(3)),
    ('pread',1,8,0,b'ab'+bytes(6)),('write',1,b'XY',2),
    ('truncate',0,1,0),('truncate',1,6,0),('pread',0,6,0,b'a'+bytes(5)),
    ('seek',0,MAX_OFFSET,0,MAX_OFFSET),('truncate',2,0,0),('truncate',1,4,0),
    ('pwrite',2,b'!',2,1),('seek',0,0,1,MAX_OFFSET),
    ('open',-100,'alpha',1|APPEND,3),('truncate',3,2,0),('write',3,b'+',1),
    ('open',-100,'alpha',0,4),('truncate',4,0,-22),('truncate',0,-1,-22),
    ('truncate',-1,-1,-22),('truncate',-1,0,-9),('truncate',HIGH,3,0),
    ('seek',3,0,1,3),('seek',0,0,1,MAX_OFFSET),('close',0,0),
    ('open',-100,'beta',2,0),('truncate',0,3,0),('seek',0,1,0,1),
    ('read',0,4,b'VW'),('truncate',2,6,0),('seek',1,0,1,4),
    ('read',1,3,bytes(2)),('pread',2,6,0,bytes(2)+b'+'+bytes(3)),
    ('truncate',2,2,0),('truncate',2,6,0),('pread',4,6,0,bytes(6)),
    ('seek',4,2,0,2),('read',4,4,bytes(4)),('close',2,0),
    ('open',-100,'alpha',2,2),('truncate',2,4096,0),('pwrite',2,b'Q',4095,1),
    ('truncate',2,1,0),('truncate',2,4096,0),('pread',4,2,4094,bytes(2)),
    ('truncate',2,4097,-27),('truncate',2,0,0),('write',2,b'R',1),
    ('pread',4,4,0,b'R'),('fcntl',4,0),('close',0,0),('close',1,0),
    ('close',2,0),('close',3,0),('close',4,0),
)
POLICY_EXCLUDED={51:'4096-byte bounded backing maximum; larger ftruncate length returns EFBIG'}


def abi(case):
    if case[0]=='truncate':return 77,case[1],case[2],0,0,case[3]
    return seek_abi(case)


def advance(model,phase,case):
    nr,fd,arg,count,offset,expected=abi(case);kind=case[0]
    if nr==257: result,_=model.operate(0,2 if case[2]=='beta' else 1,(count&3)+1,count&APPEND,int(bool(count&CLO)))
    elif nr in (32,3):result,_=model.operate(1 if nr==32 else 2,fd)
    elif nr==72:result=int(model.fds[fd][2])
    elif nr==8:result,_=model.operate(7,fd,arg,count)
    elif nr==77:result,_=model.operate(8,fd,arg)
    else:
        user=case[2] if kind in ('write','pwrite') else b'Z'*count
        result,after=model.operate(nr-12 if nr in (17,18) else nr+3,fd,count,offset,user=user)
        if kind in ('read','pread'):
            payload=case[3] if kind=='read' else case[4]
            assert after==payload+b'Z'*(count-len(payload)),(phase,after,payload)
    assert result==expected,(phase,case,result,expected)


def expected_state():
    m=Model()
    for phase,case in enumerate(SCENARIO):advance(m,phase,case)
    assert SCENARIO[51]==('truncate',2,4097,-27)
    assert all(row[1] is None for row in m.fds+m.ofds)
    assert m.inodes[0][1:]==[1,bytearray(b'R'+bytes(4095))]
    assert m.inodes[1][1:]==[3,bytearray(b'UVW'+bytes(4093))]
    return m.encode()
