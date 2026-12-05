#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit actual-CPL3 dup2/dup3 graph replacement and shared-file results."""
from guest_open_scenario import APPEND, CLO, HIGH
from guest_open_truncate_scenario import abi as truncate_abi, advance as truncate_advance
from test_guest_open_replace_native import Model, MAX_OFFSET

SCENARIO = (
    ('open',-100,'alpha',2|CLO,0),('open',-100,'beta',2|APPEND|CLO,1),
    ('dup',0,2),('dup',1,3),('open',-100,'alpha',2,4),
    ('seek',0,2,0,2),('seek',1,3,0,3),('seek',4,MAX_OFFSET,0,MAX_OFFSET),
    ('dup3',0,1,CLO,1),('fcntl',1,1),('fcntl',0,1),('read',1,2,b'cd'),
    ('read',3,2,b'XY'),('pread',4,6,0,b'abcdef'),('seek',4,0,1,MAX_OFFSET),
    ('dup3',0,2,CLO,2),('fcntl',2,1),('dup2',0,2,CLO,2),('fcntl',2,0),
    ('seek',0,0,1,4),('seek',2,0,1,4),('dup2',0,0,-1,0),('fcntl',0,1),
    ('dup3',0,0,0,-22),('dup3',-1,7,1,-22),('dup3',-1,-1,0,-22),
    ('dup2',-1,-1,-1,-9),('dup2',0,8,0,-9),
    ('dup3',HIGH,HIGH|7,HIGH|CLO,7),('fcntl',7,1),('seek',7,0,1,4),
    ('close',0,0),('open',-100,'beta',2,0),('seek',0,1,0,1),
    ('dup2',7,3,0,3),('open',-100,'beta',2,5),('read',5,2,b'UV'),
    ('read',0,2,b'VW'),('seek',4,0,1,MAX_OFFSET),('truncate',1,2,0),
    ('seek',3,0,1,4),('read',2,1,b''),('read',4,0,b''),('truncate',7,6,0),
    ('pread',2,6,0,b'ab'+bytes(4)),('pwrite',7,b'Z',4,1),('seek',1,0,1,4),
    ('read',3,2,b'Z\0'),('dup2',5,4,0,4),('open',-100,'alpha',2,6),
    ('read',6,2,b'ab'),('dup3',5,0,0,0),('seek',0,0,1,2),('write',0,b'!',1),
    ('pread',4,6,0,b'UV!XYZ'),('pread',6,6,0,b'ab\0\0Z\0'),
    ('open',-100,'beta',2,-24),('dup2',6,7,0,7),('read',7,2,bytes(2)),
    ('seek',6,0,1,4),('dup2',7,7,0,7),('fcntl',7,0),
    ('close',2,0),('close',1,0),('close',3,0),('close',7,0),('close',6,0),
    ('open',-100,'alpha',2,1),('pread',1,6,0,b'ab\0\0Z\0'),('seek',1,0,1,0),
    ('close',1,0),('close',4,0),('close',5,0),('close',0,0),
    ('dup2',1,2,0,-9),('dup3',1,2,CLO,-9),('dup2',1,1,0,-9),
    ('open',-100,'alpha',0,0),('dup2',0,1,0,1),('read',1,2,b'ab'),
    ('write',1,b'?',-9),('truncate',1,0,-22),('fcntl',1,0),('close',0,0),('close',1,0),
)


def abi(case):
    if case[0] in ('dup2','dup3'):
        return 33 if case[0]=='dup2' else 292,case[1],case[2],case[3],0,case[4]
    return truncate_abi(case)


def advance(model,phase,case):
    if case[0] in ('dup2','dup3'):
        result,_=model.operate(9 if case[0]=='dup2' else 10,case[1],case[2],case[3])
        assert result==case[4],(phase,case,result)
    else:truncate_advance(model,phase,case)


def expected_state():
    m=Model()
    for phase,case in enumerate(SCENARIO):advance(m,phase,case)
    assert all(row[1] is None for row in m.fds+m.ofds)
    assert m.inodes[0][1:]==[6,bytearray(b'ab\0\0Z\0'+bytes(4090))]
    assert m.inodes[1][1:]==[6,bytearray(b'UV!XYZ'+bytes(4090))]
    return m.encode()
