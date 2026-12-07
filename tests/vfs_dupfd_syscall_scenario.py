#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent 77-call canonical F_DUPFD minimum, lifetime and alias history."""
from vfs_dupfd_model import Model
HIGH=0xaabbccdd00000000
U64=(1<<64)-1
PATHS={'alpha':0x600000,'beta':0x600010}


def make_scenario():
    rows=[]
    def add(kind,nr,a,b=0,c=0,wanted=0,payload=b''):rows.append((kind,nr,a,b,c,wanted,payload))
    def op(name,fd,clo=0):add('open',257,-100,PATHS[name],2|(524288 if clo else 0),fd)
    def get(fd,wanted):add('getfd',72,fd,HIGH|1,U64,wanted)
    def dup(fd,minimum,clo,wanted,high=False):add('dupfd',72,fd,(1030 if clo else 0)|(HIGH if high else 0),minimum,wanted)
    def close(fd):add('close',3,fd)
    def read(fd,count,payload):add('read',0,fd,0x600100,count,len(payload),payload)
    op('alpha',0,1);get(0,1);dup(0,3,False,3);get(3,0);get(0,1)
    dup(0,1,True,1);get(1,1);get(3,0);read(3,2,b'ab');read(1,1,b'c')
    close(0);dup(HIGH|3,HIGH,False,0,True);get(0,0);get(1,1);read(0,1,b'd')
    close(1);get(1,-9);dup(3,1,True,1);get(1,1);read(1,1,b'e')
    dup(3,4,True,4);get(4,1);dup(3,6,False,6);get(6,0);read(6,1,b'f')
    dup(3,5,False,5);get(5,0);dup(3,2,True,2);get(2,1);dup(3,7,True,7);get(7,1)
    dup(3,0,False,-24);dup(3,7,True,-24);dup(3,8,False,-22)
    dup(8,8,True,-9);dup(U64,U64,False,-9);dup(3,U64,True,-22);dup(3,1<<31,False,-22)
    dup(HIGH|3,HIGH|8,False,-22,True);add('setfd',72,1,2,0);get(1,0);get(3,0)
    dup(HIGH|3,HIGH,True,-24,True);close(7);dup(HIGH|3,HIGH|7,True,7,True);get(7,1)
    close(6);dup(HIGH|3,HIGH|6,False,6,True);get(6,0);close(2)
    dup(HIGH|3,HIGH,False,2,True);get(2,0);get(1,0);get(4,1);read(5,1,b'')
    for fd in range(8):close(fd)
    get(3,-9);dup(3,8,True,-9);op('beta',0);get(0,0);dup(0,7,True,7);get(7,1)
    read(7,2,b'UV');read(0,2,b'WX');close(0);read(7,2,b'YZ');close(7);get(7,-9);dup(7,0,False,-9);get(0,-9)
    assert len(rows)==77,len(rows)
    return tuple(rows)


SCENARIO=make_scenario()
POLICY_EXCLUDED={}
def abi(row):return row[1:6]


def advance(model,row):
    kind,nr,fd,a,b,wanted,payload=row;low=fd&0xffffffff
    if kind=='open':actual,_=model.operate(0,1 if a==PATHS['alpha']else 2,(b&3)+1,b&1024,int(bool(b&524288)))
    elif kind=='dupfd':actual=model.dupfd(fd,b,a&0xffffffff==1030)
    elif kind=='close':actual,_=model.operate(2,fd)
    elif kind=='read':
        actual,user=model.operate(3,fd,b,user=b'Z'*b);assert user==payload+b'Z'*(b-len(payload))
    elif kind in('getfd','setfd'):
        if low>=8 or model.fds[low][1]is None:actual=-9
        elif kind=='getfd':actual=int(model.fds[low][2])
        else:model.fds[low][2]=bool(b&1);actual=0
    else:raise AssertionError(kind)
    assert actual==wanted,(row,actual,wanted)


def history():
    model=Model();rows=[]
    for index,row in enumerate(SCENARIO):
        before=model.encode();advance(model,row);rows.append(dict(phase=index,case=row,before=before,after=model.encode()))
    assert all(row[1]is None for row in model.fds+model.ofds)
    return rows


def user_source(original):
    prefix=original.split('    /* 0: open */\n',1)[0];assert prefix.count('gopen_user_start:')==1
    lines=[];data=[]
    for index,row in enumerate(SCENARIO):
        kind,nr,a,b,c,wanted,payload=row
        if kind=='read':lines.extend(('    movl $0x600100, %edi','    movl $3840, %ecx','    movb $0x5a, %al','    rep stosb'))
        lines.append(f'    gopen_call {index}, {nr}, {a}, {b}, {c}, {wanted}')
        if kind=='read':
            if payload:
                lines.append(f'    gopen_bytes 0x600100, dupfd_observe_{index}, {len(payload)}')
                data.append(f'dupfd_observe_{index}: .byte '+','.join(map(str,payload)))
            lines.append(f'    gopen_same {0x600100+len(payload)}, {3840-len(payload)}, 0x5a')
    return prefix+'\n'.join((*lines,'    gopen_flags','gopen_user_ok:','    ud2','gopen_user_bad:','    ud2',*data,'gopen_user_end:'))+'\n'
