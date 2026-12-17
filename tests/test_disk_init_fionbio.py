#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the FIONBIO HIA object with guarded roots and independent Linux calls.

The two imported usercopy boundaries are recorded C doubles on ordinary host
allocations. Physical usercopy, privileged execution, begin/end integration,
guest execution and pinned-Linux qualification are not claimed here.
"""
from __future__ import annotations
import argparse
import ctypes as C
import fcntl
import hashlib
import importlib
import itertools
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('FIONBIO observations require assertions')
MASK=(1<<64)-1
U32=(1<<32)-1
STATE,STAGE,SAVED,ADAPTER,PROCESS,REQUEST,PLAN,SIDE=70112,66016,79136,79264,79280,79448,79512,119040
ROOT_BYTES=(160,8192,122880)
COMMAND,NONBLOCK,APPEND,PRIVATE=0x5421,2048,1024,0xffffffa1
RAW=('r15','r14','r13','r12','r11','r10','r9','r8','rbp','rdi','rsi','rdx','rcx','rbx','rax','rip','cs','flags','rsp','ss')
CAPTURE=('rax','rbx','rbp','rdi','rsi','rdx','r8','r9','r10','r12','r13','r14','r15','rcx','r11','rsp')
DATA=bytes((43*i+7)&255 for i in range(48))
CALLBACK=C.CFUNCTYPE(C.c_uint64,C.c_uint64,*([C.c_void_p,C.c_size_t]*3))
DOUBLES=r'''
#include <stddef.h>
#include <stdint.h>
typedef uint64_t (*observer_type)(uint64_t,void *,size_t,void *,size_t,void *,size_t);
static observer_type observer;
void install_observer(observer_type value) { observer=value; }
uint64_t native_disk_init_usercopy_plan(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    if(!observer) __builtin_trap();
    return observer(1,a,an,b,bn,c,cn);
}
uint64_t native_disk_init_usercopy(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    if(!observer) __builtin_trap();
    return observer(2,a,an,b,bn,c,cn);
}
'''
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def words(*values):
    return struct.pack('<'+'Q'*len(values),*(x&MASK for x in values))


def get(raw,at=0):
    return struct.unpack_from('<Q',raw,at)[0]


def put(raw,at,value):
    struct.pack_into('<Q',raw,at,value&MASK)


def signed(value):
    return value-(1<<64) if value>>63 else value


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


class Guarded:
    def __init__(self,data,byte):
        self.guard=bytes([byte])*64
        value=self.guard+data+self.guard
        self.allocation=C.create_string_buffer(value,len(value))
        self.pointer=C.addressof(self.allocation)+64
    def read(self):
        raw=self.allocation.raw
        assert raw[:64]==self.guard and raw[-64:]==self.guard,'root guard changed'
        return raw[64:-64]


def raw_frame(case):
    values={name:(0x183756294b6c7081+0x1020304050607*i)&MASK for i,name in enumerate(RAW)}
    values.update(rax=case.get('nr',16),rdi=case.get('fd',0),rsi=case.get('command',COMMAND),
        rdx=case.get('address',0x40200040),rip=0x40000180,rsp=0x40002ff0,cs=0x43,ss=0x3b,flags=0x202)
    values.update(rcx=values['rip'],r11=values['flags'])
    if 'frame_word' in case:values[case['frame_word'][0]]=case['frame_word'][1]
    return words(*(values[name] for name in RAW))


def roots(case):
    raw=raw_frame(case);user=bytearray((29*i+71)&255 for i in range(8192))
    context=bytearray((43*i+37)&255 for i in range(122880))
    state=bytearray(9024)
    for i in range(8):
        state[i*32:i*32+32]=words(1,0,0,0)
        state[256+i*16:272+i*16]=words(1,0)
        state[384+i*48:432+i*48]=words(1,0,0,0,0,0)
    mode,append=case.get('mode',3),case.get('append',0)
    for descriptor,number,cloexec in ((0,1,0),(1,1,1),(2,2,0)):
        state[descriptor*32:descriptor*32+32]=words(1,number,mode,0)
        state[256+descriptor*16:272+descriptor*16]=words(1,cloexec)
    state[384:432]=words(1,1,3,mode,append,2)
    state[432:480]=words(2,1,7,mode,append,1)
    state[768:784]=words(1,len(DATA));state[784:784+len(DATA)]=DATA
    state[4880:4896]=words(2,0)
    state[8992:9024]=words(3544385981132393288,1,0,0)
    for at,value in case.get('state_words',[]):put(state,at,value)
    context[STATE:STATE+9024]=state;context[PROCESS:PROCESS+32]=bytes(32)
    for i in range(8):put(context,SIDE+8*i,0)
    put(context,SIDE,case.get('initial',0));put(context,SIDE+8,case.get('control_initial',NONBLOCK))
    context[SIDE+64:SIDE+160]=words(1,get(raw,112)&U32,get(raw,80)&U32,get(raw,72)&U32,0,0,3,0,0,0,0,0)
    for at,value in case.get('side_words',[]):put(context,SIDE+at,value)
    if 'process_word' in case:put(context,PROCESS+case['process_word'],1)
    address=get(raw,88);value=case.get('value',1)&U32
    payload=struct.pack('<I',value)
    if 0x600000<=address<=0x601ffc:
        user[address-0x600000:address-0x600000+4]=payload
    return [raw,bytes(user),bytes(context)],payload


def fd_valid(state,descriptor):
    generation,number,mode,reserved=struct.unpack_from('<4Q',state,32*descriptor)
    tag,cloexec=struct.unpack_from('<2Q',state,256+16*descriptor)
    if not (number<=8 and mode<=3 and reserved==0 and tag==generation and cloexec<=1
            and (number==0)==(mode==0)):
        return False
    if number==0:return cloexec==0
    _,inode,_,access,_,references=struct.unpack_from('<6Q',state,384+48*(number-1))
    return inode!=0 and mode==access and references!=0


def graph_valid(state):
    if not all(fd_valid(state,i) for i in range(8)):return False
    targets=[get(state,32*i+8) for i in range(8)]
    for i in range(8):
        epoch,inode,cursor,mode,flags,references=struct.unpack_from('<6Q',state,384+48*i)
        if references!=targets.count(i+1):return False
        if not inode:
            if (cursor,mode,flags,references)!=(0,0,0,0):return False
        elif not (epoch>0 and inode<=2 and cursor<(1<<63) and 1<=mode<=3 and flags in (0,APPEND) and references>0):
            return False
    return get(state,776)<=4096 and get(state,4888)<=4096


def preflight(raw,context,lengths=(160,122880)):
    if tuple(lengths)!=(160,122880):return -22
    if get(raw,112)&U32!=16 or get(raw,80)&U32!=COMMAND:return -95
    descriptor=get(raw,72)&U32
    if descriptor>=8:return -9
    state=context[STATE:STATE+9024]
    if not fd_valid(state,descriptor):return -5
    number=get(state,descriptor*32+8)
    if not number:return -9
    if not graph_valid(state):return -5
    if any(get(context,SIDE+8*i) not in (0,NONBLOCK) for i in range(8)):return -5
    return number


def observe(raw,context):
    state=context[STATE:STATE+9024]
    flags=[];descriptor_flags=[];cursors=[]
    for descriptor in (0,1,2):
        number=get(state,descriptor*32+8);base=384+48*(number-1)
        flags.append(32768+(get(state,base+24)-1)+get(state,base+32)+get(context,SIDE+8*(number-1)))
        descriptor_flags.append(get(state,256+16*descriptor+8))
        cursors.append(get(state,base+16))
    size=get(state,776)
    return dict(result=signed(get(raw,112)),flags=flags,descriptor_flags=descriptor_flags,
        cursors=cursors,size=size,data_hex=state[784:784+size].hex())


def oracle(case,before,payload):
    after=list(map(bytearray,before));raw,user,context=after
    sequence=[];status=0;result=None
    if tuple(case.get('lengths',ROOT_BYTES))!=ROOT_BYTES:return 1,after,sequence,None
    if get(raw,112)&U32!=16 or get(raw,80)&U32!=COMMAND:return PRIVATE,after,sequence,None
    if any(get(context,PROCESS+i) for i in (0,8,16,24)):return 17,after,sequence,None
    context[ADAPTER:ADAPTER+16]=bytes(16)
    if 'frame_status' in case:return case['frame_status'],after,sequence,None
    registers=dict(zip(RAW,struct.unpack('<20Q',raw),strict=True))
    context[SAVED:SAVED+128]=words(*(registers[name] for name in CAPTURE))
    selected=preflight(raw,context)
    if selected<0:result=selected
    else:
        address=get(raw,88)
        if 0x600000<=address<0x602000:
            if address>0x601ffc:result=-14
            else:
                context[STAGE:STAGE+4]=user[address-0x600000:address-0x600000+4]
                result=0
        else:
            request=words(int.from_bytes(b'HKUCQ001','little'),1,0,address,4,0,0,0)
            context[REQUEST:REQUEST+64]=request
            sequence.append(dict(identifier=1,raw=bytes(raw),user=bytes(user),context=bytes(context)))
            error=case.get('planner_error',0);prefix=case.get('prefix',4)
            plan=bytearray((13*i+19)&255 for i in range(192));put(plan,40,prefix)
            if error:result=error if error in (-22,-5,-14) else -5
            else:
                context[PLAN:PLAN+192]=plan
                if prefix<4:result=-14
                elif prefix>4:result=-5
                else:
                    sequence.append(dict(identifier=2,raw=bytes(raw),user=bytes(user),context=bytes(context)))
                    written=case.get('transfer_write_bytes',4)
                    context[STAGE:STAGE+written]=payload[:written]
                    amount=case.get('transferred',4)
                    if amount==4:result=0
                    elif 0<=amount<4:result=-14
                    elif amount in (-22,-5,-16):result=amount
                    else:result=-5
        if result==0:
            value=struct.unpack_from('<I',context,STAGE)[0]
            put(context,SIDE+8*(selected-1),NONBLOCK if value else 0)
    context[ADAPTER:ADAPTER+16]=words(1,result);put(raw,112,result)
    return status,after,sequence,result


def run_case(case,library):
    before,payload=roots(case)
    status,wanted,sequence,result=oracle(case,before,payload)
    guarded=[Guarded(data,byte) for data,byte in zip(before,(0x91,0x37,0xd5),strict=True)]
    fp,up,cp=[x.pointer for x in guarded]
    errors=[];calls=[]
    @CALLBACK
    def callback(identifier,*arguments):
        try:
            args=[x or 0 for x in arguments]
            position=len(calls);assert position<len(sequence),(identifier,'extra import')
            expected=sequence[position];assert identifier==expected['identifier']
            assert C.string_at(fp,160)==expected['raw']
            assert C.string_at(up,8192)==expected['user']
            assert C.string_at(cp,122880)==expected['context']
            if identifier==1:
                assert args==[cp+REQUEST,64,cp,65600,cp+PLAN,192]
                assert C.string_at(cp+REQUEST,64)==words(int.from_bytes(b'HKUCQ001','little'),1,0,get(before[0],88),4,0,0,0)
                code=case.get('planner_error',0)
                if code==0:
                    plan=bytearray((13*i+19)&255 for i in range(192));put(plan,40,case.get('prefix',4))
                    C.memmove(cp+PLAN,bytes(plan),192)
            elif identifier==2:
                assert args==[cp+PLAN,192,cp,65600,cp+STAGE,4096]
                assert get(C.string_at(cp+PLAN,192),40)==4
                written=case.get('transfer_write_bytes',4);assert 0<=written<=4
                C.memmove(cp+STAGE,payload,written);code=case.get('transferred',4)
            else:raise AssertionError(('unknown import',identifier))
            calls.append(dict(identifier=identifier,arguments_relative_to_context=[
                args[0]-cp,args[1],args[2]-cp,args[3],args[4]-cp,args[5]],result=code&MASK))
            return code&MASK
        except BaseException as error:
            errors.append(repr(error));return (-5)&MASK
    library.install_observer(callback)
    lengths=case.get('lengths',ROOT_BYTES)
    actual_status=int(library.native_disk_init_fionbio_frame(fp,lengths[0],up,lengths[1],cp,lengths[2]))
    assert not errors,(case,errors)
    assert actual_status==status,(case,actual_status,status)
    assert len(calls)==len(sequence),(case,calls,len(sequence))
    actual=[root.read() for root in guarded]
    for index,(seen,expected) in enumerate(zip(actual,map(bytes,wanted),strict=True)):
        assert seen==expected,(case,'whole-root',index,next((i for i,(a,b) in enumerate(zip(seen,expected)) if a!=b),None))
    assert actual[1]==before[1]
    assert actual[2][STATE:STATE+9024]==before[2][STATE:STATE+9024]
    assert actual[2][SIDE+64:SIDE+160]==before[2][SIDE+64:SIDE+160]
    return dict(case=case,status='PASS',frame_status=actual_status,linux_result=result,calls=calls,
        before_sha256=list(map(sha,before)),after_sha256=list(map(sha,actual)),
        complete_root_bytes_compared=sum(map(len,actual)),guards_verified=6,
        observation=observe(actual[0],actual[2]) if actual_status==0 else None)


def cases():
    values=(0,1,0x100,0x1000000,0x80000000,0xffffffff,1024,2048)
    routes=(('first',0x600080),('second',0x601080),('cross',0x600ffe),('last',0x601ffc),('owned',0x40200040))
    for mode,append,initial,value,(route,address) in itertools.product((1,2,3),(0,APPEND),(0,NONBLOCK),values,routes):
        yield dict(label=f'value-{mode}-{append}-{initial}-{value}-{route}',mode=mode,append=append,
            initial=initial,value=value,address=address,fd=1 if value&1 else 0)
    for address in (0x600000,0x600001,0x600ffc,0x600ffd,0x600ffe,0x600fff,
                    0x601000,0x601001,0x601ffc,0x601ffd,0x601ffe,0x601fff):
        yield dict(label=f'window-{address:x}',address=address,value=0x01020304)
    for address in (0,0x5ffffd,0x5fffff,0x602000,0x100600080,0x140200080,1<<47,1<<63,MASK):
        yield dict(label=f'full-pointer-{address:x}',address=address,planner_error=-14)
    for field,base in (('nr',16),('fd',1),('command',COMMAND)):
        for high in (1<<32,1<<63,0xffffffff00000000):
            yield dict(label=f'low32-{field}-{high:x}',**{field:base|high})
    for fd in (2,3,7,8,U32,0x1234567800000001,0x1234567800000008):
        for address in (0,0x600080,0x601fff):
            yield dict(label=f'fd-priority-{fd:x}-{address:x}',fd=fd,address=address,
                planner_error=-14 if address==0 else 0)
    for error in (-22,-5,-14,-34,1,4,MASK):
        yield dict(label=f'plan-error-{error}',planner_error=error)
    for prefix in (0,1,2,3,5,4096,MASK):
        yield dict(label=f'plan-prefix-{prefix}',prefix=prefix)
    for amount,written in itertools.product((0,1,2,3,4,5,-22,-5,-16,-14,-34,MASK),(0,2,4)):
        if amount==4 and written!=4:continue
        yield dict(label=f'transfer-{amount}-writes-{written}',transferred=amount,transfer_write_bytes=written)
    malformed=[('selected-reserved',24,1),('selected-tag',256,9),('unrelated-reserved',3*32+24,1),
        ('ofd-refs',424,9),('ofd-flags',416,1),('ofd-epoch',384,0),('negative-cursor',400,1<<63),
        ('large-file',776,4097),('inactive-ofd',2*48+384+16,1),
        ('pin-magic-unrestricted',8992,0),('pin-epoch-unrestricted',9000,MASK)]
    for label,offset,value in malformed:
        yield dict(label=label,state_words=[[offset,value]],address=0,planner_error=-14)
    for offset in (0,8,56):
        yield dict(label=f'sidecar-invalid-{offset}',side_words=[[offset,1]])
        yield dict(label=f'fd-before-sidecar-{offset}',fd=8,side_words=[[offset,1]],address=0)
    for descriptor in (0,8):
        for command in (0,0x541b,U32):
            yield dict(label=f'decline-{descriptor}-{command}',fd=descriptor,command=command,process_word=0)
    for nr in (0,1,72,MASK):yield dict(label=f'decline-nr-{nr}',nr=nr)
    for at in (0,8,16,24):yield dict(label=f'stopped-{at}',process_word=at)
    for index,size in enumerate(ROOT_BYTES):
        for value in (0,size-1,size+1):
            lengths=list(ROOT_BYTES);lengths[index]=value
            yield dict(label=f'shape-{index}-{value}',lengths=lengths)
    for name,value,status in (('cs',0x18,3),('ss',0x10,3),('rip',0,4),('rsp',0,4),
                              ('flags',2,5),('rcx',0,6),('r11',0,6)):
        yield dict(label=f'frame-{name}',frame_word=[name,value],frame_status=status)


def direct_owner(library):
    unexpected=[]
    @CALLBACK
    def forbid_import(identifier,*arguments):
        unexpected.append(identifier);return (-5)&MASK
    library.install_observer(forbid_import)
    result=[]
    controls=[dict(label='normal',fd=0),dict(label='alias',fd=1),dict(label='separate',fd=2),
        dict(label='closed',fd=3),dict(label='bad-fd',fd=U32),
        dict(label='invalid-graph',state_words=[[424,9]]),
        dict(label='invalid-sidecar',side_words=[[56,1]]),
        dict(label='unselected',command=0)]
    for case in controls:
        before,_=roots(case)
        for value in (0,1,0xffffffff):
            for mismatch in (False,True):
                raw,_,context=before
                a,b=Guarded(raw,0x52),Guarded(context,0xc7)
                expected=preflight(raw,context)
                got=signed(int(library.native_disk_init_fionbio_preflight(a.pointer,160,b.pointer,122880)))
                assert got==expected and a.read()==raw and b.read()==context
                selected=expected if expected>0 else 1
                target=selected+1 if mismatch else selected
                actual=signed(int(library.native_disk_init_fionbio_commit(a.pointer,160,b.pointer,122880,target,value)))
                wanted=bytearray(context)
                answer=expected if expected<0 else -5 if mismatch else 0
                if answer==0:put(wanted,SIDE+8*(selected-1),NONBLOCK if value else 0)
                assert actual==answer and a.read()==raw and b.read()==wanted
                result.append(dict(case=case,value=value,target=target,result=actual,
                    after_sha256=sha(b.read()),entire_raw_context_verified=True))
    for lengths in ((159,122880),(161,122880),(160,122879),(160,122881),(0,0)):
        before,_=roots({});raw,_,context=before;a,b=Guarded(raw,0x51),Guarded(context,0x8a)
        value=signed(int(library.native_disk_init_fionbio_preflight(a.pointer,lengths[0],b.pointer,lengths[1])))
        committed=signed(int(library.native_disk_init_fionbio_commit(a.pointer,lengths[0],b.pointer,lengths[1],1,1)))
        assert (value,committed)==(-22,-22) and a.read()==raw and b.read()==context
        result.append(dict(lengths=lengths,result=value,commit_result=committed,entire_raw_context_verified=True))
    assert not unexpected, unexpected
    return result


def host_linux_case(case,directory):
    libc=C.CDLL(None,use_errno=True)
    libc.syscall.restype=C.c_long
    libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
    libc.mmap.restype=C.c_void_p
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    libc.munmap.argtypes=[C.c_void_p,C.c_size_t];libc.munmap.restype=C.c_int
    page=os.sysconf('SC_PAGE_SIZE');assert page==4096
    memory=libc.mmap(None,3*page,3,0x22,-1,0)
    assert memory not in (None,MASK)
    fds=[];path=directory/(case['label']+'.bin')
    try:
        path.write_bytes(DATA)
        access=case['mode']-1;append=case.get('append',0)
        fd=os.open(path,access|append);fds.append(fd);os.set_inheritable(fd,True)
        alias=os.dup(fd);fds.append(alias);os.set_inheritable(alias,False)
        control=os.open(path,access|append);fds.append(control);os.set_inheritable(control,True)
        fcntl.fcntl(fd,fcntl.F_SETFL,append|case.get('initial',0))
        fcntl.fcntl(control,fcntl.F_SETFL,append|case.get('control_initial',NONBLOCK))
        os.lseek(fd,3,os.SEEK_SET);os.lseek(control,7,os.SEEK_SET)
        C.memset(memory,0x6d,3*page)
        kind=case['pointer_kind']
        offset=64 if kind in ('normal','readonly','null','high') else page-2 if kind=='cross' else 3*page-4 if kind=='last' else page-int(kind.rsplit('-',1)[1])
        C.memmove(memory+offset,struct.pack('<I',case['value']&U32),4)
        before=C.string_at(memory,3*page)
        if kind=='readonly':assert libc.mprotect(memory,3*page,1)==0
        elif kind.startswith('fault-'):assert libc.mprotect(memory+page,page,0)==0
        address=0 if kind=='null' else (memory+offset)|(1<<63) if kind=='high' else memory+offset
        logical=case.get('fd',0)&U32
        selected=fds[logical] if logical in (0,1,2) else U32
        descriptor=(case.get('fd',0)&(MASK^U32))|selected
        command=case.get('command',COMMAND)
        C.set_errno(0)
        raw=int(libc.syscall(C.c_long(16),C.c_uint64(descriptor),C.c_uint64(command),C.c_uint64(address)))
        result=-C.get_errno() if raw==-1 else raw
        assert libc.mprotect(memory,3*page,3)==0
        after=C.string_at(memory,3*page);assert after==before
        observation=dict(result=result,flags=[fcntl.fcntl(item,fcntl.F_GETFL) for item in fds],
            descriptor_flags=[fcntl.fcntl(item,fcntl.F_GETFD) for item in fds],
            cursors=[os.lseek(item,0,os.SEEK_CUR) for item in fds],
            size=os.fstat(fd).st_size,data_hex=path.read_bytes().hex())
        assert observation['data_hex']==DATA.hex()
        return dict(status='OBSERVED',case=case,observation=observation,
            pointer_u64=address,fd_map=fds,raw_fd_u64=descriptor,raw_command_u64=command,
            buffer_before_sha256=sha(before),buffer_after_sha256=sha(after),
            real_linux_ioctl_calls=1,read_only_pointer=kind=='readonly',mapped_bytes=3*page)
    finally:
        for item in reversed(fds):os.close(item)
        assert libc.munmap(memory,3*page)==0


def differential_cases():
    for mode,append,value,kind in itertools.product((1,2,3),(0,APPEND),(0,1,0x100,0x80000000,0xffffffff),('normal','readonly','cross','last')):
        yield dict(label=f'linux-{mode}-{append}-{value}-{kind}',mode=mode,append=append,value=value,
            pointer_kind=kind,initial=NONBLOCK if value==0 else 0,fd=1 if value&1 else 0)
    for kind in ('fault-1','fault-2','fault-3','null','high'):
        for descriptor in (0,8):
            yield dict(label=f'linux-fault-{kind}-{descriptor}',mode=3,append=APPEND,value=1,
                pointer_kind=kind,initial=NONBLOCK,fd=descriptor)
    for descriptor in (0,1,2):
        for high in (1<<32,1<<63,0xffffffff00000000):
            yield dict(label=f'linux-alias-{descriptor}-{high:x}',mode=3,append=APPEND,value=0x01020304,
                pointer_kind='cross',initial=0,fd=descriptor|high,command=COMMAND|high)


def linux_differential(library,output):
    directory=output/'linux-files';directory.mkdir()
    rows=[]
    for case in differential_cases():
        observed=host_linux_case(case,directory)
        native_case=dict(case)
        kind=case['pointer_kind']
        native_case['address']=0x601080 if kind=='normal' else 0x600ffe if kind=='cross' else 0x601ffc if kind=='last' else 0x40200040
        if kind in ('null','high') or kind.startswith('fault-'):
            native_case['address']=0 if kind=='null' else 0x8000000140200040 if kind=='high' else 0x40200ffc+int(kind.rsplit('-',1)[1])
            native_case['planner_error']=-14
        actual=run_case(native_case,library)
        assert actual['frame_status']==0
        assert actual['observation']==observed['observation'],(case,actual['observation'],observed['observation'])
        rows.append(dict(case=case,linux=observed,native=actual,
            equal_fields=['result','flags','descriptor_flags','cursors','size','data_hex'],
            addresses_relocated_between_independent_host_and_model=True))
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report_path=args.native_report.resolve();built=json.loads(report_path.read_bytes())
    component_root=Path(built['binding']['source']['path']).resolve().parents[1]
    builder_path=component_root/'tests/disk_init_fionbio_build_support.py'
    assert identity(builder_path)==built['source_inputs'][str(builder_path)]
    sys.path[:0]=[str(component_root/'tools'),str(component_root/'tests')]
    native=importlib.import_module('disk_init_fionbio_build_support')
    contract=importlib.import_module('userviews_contract')
    assert Path(native.__file__).resolve()==builder_path
    native.verify(built)
    assert built['binding']['contract']['frame']['exact_root_bytes']==list(ROOT_BYTES)
    source_inputs={str(path):identity(path) for path in native.source_paths()}
    source_inputs[str(Path(__file__).resolve())]=identity(__file__)
    tracked={**source_inputs,str(report_path):identity(report_path),
        built['native']['path']:identity(built['native']['path']),
        built['compiler']['path']:identity(built['compiler']['path'])}
    report=dict(schema='heptakernel.disk-init-fionbio-host.v1',status='FAIL',native_report=identity(report_path),
        source_inputs=source_inputs,component_source_root=str(component_root),
        runtime_qualified=False,physical_usercopy_executed=False,actual_privileged_calls=0,
        guest_executions=0,pinned_linux_executions=0,full_linux_acceptance='HOLD',
        host_platform=dict(zip(platform.uname()._fields,platform.uname())),commands=[])
    start=time.monotonic()
    try:
        source=output/'import-observers.c';source.write_text(DOUBLES)
        library_path=output/'fionbio.so';compiler=Path(shutil.which('cc')).resolve()
        argv=[str(compiler),'-O2','-Wall','-Wextra','-Werror','-fPIC','-shared','-Wl,-Bsymbolic',
            '-Wl,--fatal-warnings','-o',str(library_path),str(source),built['native']['path']]
        process=subprocess.run(argv,capture_output=True,timeout=90)
        for stream in ('stdout','stderr'):(output/('link.'+stream)).write_bytes(getattr(process,stream))
        report['commands'].append(dict(argv=argv,returncode=process.returncode,compiler=identity(compiler),
            source=identity(source),stdout=identity(output/'link.stdout'),stderr=identity(output/'link.stderr')))
        assert process.returncode==0,process.stderr
        report['linked_binding']=contract.linked_binding(Path(built['native']['path']).read_bytes(),library_path,
            imports=native.IMPORTS,exports=native.EXPORTS)
        report['library']=identity(library_path)
        library=C.CDLL(str(library_path))
        library.install_observer.argtypes=[CALLBACK];library.install_observer.restype=None
        library.native_disk_init_fionbio_frame.argtypes=[C.c_void_p,C.c_size_t]*3
        library.native_disk_init_fionbio_frame.restype=C.c_uint32
        library.native_disk_init_fionbio_preflight.argtypes=[C.c_void_p,C.c_size_t]*2
        library.native_disk_init_fionbio_preflight.restype=C.c_uint64
        library.native_disk_init_fionbio_commit.argtypes=[C.c_void_p,C.c_size_t]*2+[C.c_uint64,C.c_uint32]
        library.native_disk_init_fionbio_commit.restype=C.c_uint64
        rows=[];labels=set()
        for case in cases():
            assert case['label'] not in labels;labels.add(case['label'])
            row=run_case(case,library);rows.append(row)
            with (output/'frame-cases.jsonl').open('a') as stream:stream.write(json.dumps(row,sort_keys=True)+'\n')
        report['frame_cases']=dict(count=len(rows),trace=identity(output/'frame-cases.jsonl'),
            imports=sum(len(row['calls']) for row in rows),all_complete_roots_and_guards_verified=True)
        direct=direct_owner(library);write_json(output/'direct-owner.json',direct)
        report['direct_owner']=dict(count=len(direct),report=identity(output/'direct-owner.json'))
        difference=linux_differential(library,output);write_json(output/'host-linux-differential.json',difference)
        report['host_linux_differential']=dict(count=len(difference),real_ioctl_calls=len(difference),
            report=identity(output/'host-linux-differential.json'),all_observations_equal=True,
            linux_kernel_is_pinned_reference=False)
        native.verify(built)
        assert {path:identity(path) for path in tracked}==tracked
        report['original_component_sources_tools_report_and_object_unchanged']=True
        report['status']='PASS'
    except BaseException as error:
        import traceback
        report['error']=repr(error);report['traceback']=traceback.format_exc();raise
    finally:
        report['duration_seconds']=time.monotonic()-start
        write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],frame_cases=report['frame_cases']['count'],
        direct_owner_cases=report['direct_owner']['count'],real_host_linux_ioctl_calls=report['host_linux_differential']['count'],
        runtime_qualified=False,pinned_linux_executions=0,report=str(output/'report.json')),sort_keys=True))


if __name__=='__main__':main()
