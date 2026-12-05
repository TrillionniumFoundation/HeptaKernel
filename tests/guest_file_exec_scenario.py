# SPDX-License-Identifier: GPL-2.0-only
"""Independent observable program trace and canonical state for bounded execve."""
from copy import deepcopy
from test_guest_open_otrunc_native import Model
from test_guest_open_native import words

PIN_MAGIC = 3544385981132393288
PATH = 0x600f00
BETA = 0x600f10
MISSING = 0x600f20
ARGV = 0x600f40
ENV = 0x600f60
ARG = 0x600f80
CLO = 524288


def elf_image(code):
    import struct
    n = 176 + len(code)
    assert 176 < n <= 3840
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    header = ident + struct.pack('<HHIQQQIHHHHHH', 2, 62, 1, 0x4000b0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    phdr = struct.pack('<IIQQQQQQ', 1, 5, 0, 0x400000, 0, n, 4096, 4096)
    phdr += struct.pack('<IIQQQQQQ', 1, 6, 0, 0x600000, 0, 0, 8192, 4096)
    return header + phdr + bytes(code)


def prefix(image):
    # kind, nr, rdi, rsi, rdx, r10, result, input payload (if any).
    def row(kind,nr,a=0,b=0,c=0,d=0,result=0,payload=b''):
        return (kind,nr,a,b,c,d,result,payload)
    return [
        row('open',257,-100,PATH,2|CLO,result=0),
        row('pwrite',18,0,0x600000,len(image),0,len(image),image),
        row('truncate',77,0,len(image)),
        row('open',257,-100,BETA,2|CLO,result=1),
        row('dup',32,1,result=2),
        row('open',257,-100,BETA,2|CLO,result=3),
        row('open',257,-100,BETA,0,result=4),
        row('seek',8,1,2,0,result=2),row('seek',8,4,3,0,result=3),
        row('open',257,-100,PATH,CLO,result=5),row('dup',32,5,result=6),
        row('exec',59,PATH,ARGV,0,result=-26),row('close',3,0),
        row('exec',59,MISSING,ARGV,0,result=-2),
        row('exec',59,PATH,-1,0,result=-14),
        row('exec',59,PATH,ARGV,-1,result=-14),
        row('open',257,-100,PATH,2,result=0),
        row('pwrite',18,0,0x600000,1,0,1,b'!'),row('close',3,0),
        row('exec',59,PATH,ARGV,0,result=-8),
        row('open',257,-100,PATH,2,result=0),
        row('pwrite',18,0,0x600000,1,0,1,b'\x7f'),row('close',3,0),
    ]


def suffix():
    def row(kind,nr,a=0,b=0,c=0,d=0,result=0,payload=b''):
        return (kind,nr,a,b,c,d,result,payload)
    return [
        row('fcntl',72,1,1,result=-9),row('fcntl',72,3,1,result=-9),row('fcntl',72,5,1,result=-9),
        row('fcntl',72,2,1),row('fcntl',72,4,1),row('fcntl',72,6,1),
        row('seek',8,2,0,1,result=2),row('seek',8,4,0,1,result=3),row('seek',8,6,0,1),
        row('pread',17,6,0x600800,4,0,4,b'\x7fELF'),
        row('write',1,2,0x600800,2,0,2,b'GO'),
        row('open',257,-100,PATH,1,result=-26),row('open',257,-100,PATH,512,result=-26),
        row('open',257,-100,BETA,2,result=0),row('open',257,-100,BETA,2,result=1),
        row('open',257,-100,PATH,0,result=3),row('pread',17,3,0x600800,4,0,4,b'\x7fELF'),
        row('write',1,2,0x600800,4,0,4,b'EXEC'),row('seek',8,2,0,1,result=8),
        row('exit',60,0),
    ]


def advance(model, case):
    kind,nr,a,b,c,d,wanted,payload=case
    if kind=='exec' or kind=='exit' or wanted in (-26,-2,-14,-8):return
    if kind=='open':actual,_=model.operate(0,2 if b==BETA else 1,(c&3)+1,c&1536,int(bool(c&CLO)))
    elif kind=='dup':actual,_=model.operate(1,a)
    elif kind=='close':actual,_=model.operate(2,a)
    elif kind=='seek':actual,_=model.operate(7,a,b,c)
    elif kind=='truncate':actual,_=model.operate(8,a,b)
    elif kind=='fcntl':actual=-9 if a>=8 or model.fds[a][1] is None else int(model.fds[a][2])
    else:
        op={'read':3,'write':4,'pread':5,'pwrite':6}[kind]
        actual,user=model.operate(op,a,c,d,user=payload if kind in ('write','pwrite') else bytes(c))
        if kind=='pread' and actual>=0:assert user[:actual]==payload
    assert actual==wanted,(case,actual)


def close_exec(model):
    """One publication epoch per affected description, independent of HIA."""
    selected=[fd for fd,row in enumerate(model.fds) if row[1] is not None and row[2]]
    releases={}
    for fd in selected:
        gen,obj,_=model.fds[fd];model.fds[fd]=[gen+1,None,False]
        releases[obj]=releases.get(obj,0)+1
    for obj,count in releases.items():
        g,i,pos,mode,flags,refs=model.ofds[obj]
        model.ofds[obj]=([g+1,i,pos,mode,flags,refs-count] if refs>count else [g+1,None,0,0,0,0])


def before_exec(image):
    m=Model()
    for row in prefix(image):advance(m,row)
    return m


def expected_state(image):
    m=before_exec(image);close_exec(m)
    for row in suffix():advance(m,row)
    return m.encode()+words(PIN_MAGIC,2,1,m.inodes[0][0])


def encode(model,generation=1,active=0):
    return model.encode()+words(PIN_MAGIC,generation,active,model.inodes[active-1][0] if active else 0)
