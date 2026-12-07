#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual CPL3 O_TRUNC results, shared descriptions and allocation precedence."""
from guest_open_scenario import APPEND, CLO, HIGH
from guest_open_replace_scenario import abi as replace_abi, advance as replace_advance
from test_guest_open_otrunc_native import Model, MAX_OFFSET, TRUNC

SCENARIO = (
    ('open',-100,'alpha',2|CLO,0),('dup',0,1),('open',-100,'alpha',0,2),('open',-100,'beta',2,3),
    ('seek',0,5,0,5),('seek',2,MAX_OFFSET,0,MAX_OFFSET),('seek',3,2,0,2),
    ('open',-100,'alpha',TRUNC|CLO,4),('fcntl',4,1),('read',1,2,b''),
    ('seek',1,0,1,5),('seek',2,0,1,MAX_OFFSET),('seek',4,0,1,0),
    ('truncate',4,8,-22),('truncate',0,8,0),('pread',2,8,0,bytes(8)),
    ('open',-100,'alpha',1|TRUNC|APPEND,5),('fcntl',5,0),('seek',0,0,1,5),
    ('write',5,b'XY',2),('seek',5,MAX_OFFSET,0,MAX_OFFSET),('pwrite',5,b'Z',0,1),
    ('seek',5,0,1,MAX_OFFSET),('pread',4,4,0,b'XYZ'),('open',-100,'alpha',2|TRUNC,6),
    ('seek',5,0,1,MAX_OFFSET),('seek',0,0,1,5),('seek',4,0,1,0),('read',4,1,b''),
    ('open',-100,'beta',0,7),('open',-100,'alpha',TRUNC,-24),('open',-100,'alphb',TRUNC,-24),
    ('badpath',-100,0,TRUNC,-24),('badpath',-100,0x600005,TRUNC,-24),
    ('badpath',-100,-1,TRUNC,-24),('open',-100,'alpha',2|TRUNC|CLO,-24),
    ('seek',0,0,1,5),('seek',3,0,1,2),('pread',3,6,0,b'UVWXYZ'),('close',4,0),
    ('open',-100,'alphb',TRUNC,-2),('open',-100,'beta',TRUNC|CLO,4),
    ('seek',3,0,1,2),('seek',7,0,1,0),('read',7,1,b''),('truncate',3,6,0),
    ('write',3,b'!',1),('pread',7,6,0,bytes(2)+b'!'+bytes(3)),
    ('dup3',6,4,CLO,4),('fcntl',4,1),('seek',4,0,1,0),('write',4,b'A',1),
    ('read',0,1,b''),('seek',1,0,1,5),('close',5,0),('open',-100,'alpha',2|TRUNC|APPEND,5),
    ('write',5,b'BC',2),('seek',6,0,1,1),('pread',2,3,0,b'BC'),('dup2',4,7,0,7),
    ('seek',7,0,1,1),('open',-100,'alpha',TRUNC,-24),('close',0,0),
    ('open',-100,'alpha',HIGH|TRUNC,0),('seek',1,0,1,5),('seek',2,0,1,MAX_OFFSET),
    ('seek',6,0,1,1),('read',7,2,b''),('pread',3,6,0,bytes(2)+b'!'+bytes(3)),
    ('close',3,0),('open',-100,'beta',2|TRUNC,3),('read',3,1,b''),('open',-100,'alphb',TRUNC,-24),
    ('close',0,0),('close',1,0),('close',2,0),('close',3,0),('close',4,0),('close',5,0),('close',6,0),('close',7,0),
    ('open',-100,'alpha',2,0),('read',0,4,b''),('write',0,b'R',1),('open',-100,'alpha',TRUNC,1),
    ('read',0,2,b''),('seek',0,0,1,1),('close',0,0),('close',1,0),
)


def abi(case):
    if case[0]=='badpath':return 257,case[1],case[2],case[3],0,case[4]
    return replace_abi(case)


def advance(model,phase,case):
    if case[0]=='badpath':
        assert case[4]==(-24 if all(row[1] is not None for row in model.fds)
                         else -2 if case[2]==0x600005 else -14)
    elif case[0]=='open':
        _,_,name,flags,wanted=case
        if name=='alphb':
            actual=-24 if all(row[1] is not None for row in model.fds) else -2
        else:actual,_=model.operate(0,2 if name=='beta' else 1,(flags&3)+1,flags&1536,int(bool(flags&CLO)))
        assert actual==wanted,(phase,case,actual,wanted)
    else:replace_advance(model,phase,case)


def expected_state():
    m=Model()
    for phase,case in enumerate(SCENARIO):advance(m,phase,case)
    assert all(row[1] is None for row in m.fds+m.ofds)
    assert m.inodes[0][1:]==m.inodes[1][1:]==[0,bytearray(4096)]
    return m.encode()
