#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check native caller ordering with resident, nonprivileged import doubles.

The original caller object executes, with every external import replaced by
an instrumented test callback. These checks do not execute the physical-copy
terminal, VM owner, real VFS providers, user addresses, or page tables.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native caller qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_usercopy_frame_build_support as native
import userviews_contract as contract
MASK = (1 << 64) - 1
RAW = ('r15','r14','r13','r12','r11','r10','r9','r8','rbp','rdi','rsi','rdx',
       'rcx','rbx','rax','rip','cs','flags','rsp','ss')
SAVED = ('rax','rbx','rbp','rdi','rsi','rdx','r8','r9','r10','r12','r13','r14',
         'r15','rcx','r11','rsp')
STAGE, STATE, SAVED_AT, ADAPTER, PROCESS = 66016, 70112, 79136, 79264, 79280
NAMESPACE, PACKET = 65600, 65696
REQUEST, PLAN_REQUEST, PLAN, CONTEXT_BYTES = 79312, 79448, 79512, 122880
sha, identity = native.sha, native.identity
CALLBACK = C.CFUNCTYPE(C.c_uint64, C.c_uint64, *([C.c_void_p, C.c_size_t] * 3))
DOUBLES = r'''
#include <stdint.h>
#include <stddef.h>
typedef uint64_t (*callback)(uint64_t, void *, size_t, void *, size_t, void *, size_t);
static callback observer;
void install_observer(callback value) { observer = value; }
uint32_t native_disk_init_vm_frame(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return (uint32_t)observer(1,a,an,b,bn,c,cn);
}
uint64_t vfs_write_preflight(void *a,size_t an,void *b,size_t bn) {
    return observer(2,a,an,b,bn,0,0);
}
uint64_t vfs_read_stage(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(3,a,an,b,bn,c,cn);
}
uint64_t native_disk_init_usercopy_plan(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(4,a,an,b,bn,c,cn);
}
uint64_t native_disk_init_usercopy(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(5,a,an,b,bn,c,cn);
}
uint64_t native_vfs_write_commit(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(6,a,an,b,bn,c,cn);
}
uint64_t vfs_read_commit(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(7,a,an,b,bn,c,cn);
}
uint64_t native_vfs_fstat(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(8,a,an,b,bn,c,cn);
}
uint64_t vfs_pio_preflight(void *a,size_t an,void *b,size_t bn) {
    return observer(9,a,an,b,bn,0,0);
}
uint64_t vfs_pread_stage(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(10,a,an,b,bn,c,cn);
}
uint64_t vfs_pio_commit(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(11,a,an,b,bn,c,cn);
}
uint32_t native_vfs_open_packet(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return (uint32_t)observer(12,a,an,b,bn,c,cn);
}
uint64_t native_vfs_newfstatat(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return observer(13,a,an,b,bn,c,cn);
}
uint32_t vfs_open_syscalls(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return (uint32_t)observer(14,a,an,b,bn,c,cn);
}
uint32_t native_vfs_legacy_open(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return (uint32_t)observer(15,a,an,b,bn,c,cn);
}
uint32_t open_owner_rwf(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return (uint32_t)observer(16,a,an,b,bn,c,cn);
}
uint32_t ram_file_positional(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return (uint32_t)observer(17,a,an,b,bn,c,cn);
}
uint32_t vfs_fionread_syscalls(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return (uint32_t)observer(18,a,an,b,bn,c,cn);
}
uint32_t vfs_dupfd_syscalls(void *a,size_t an,void *b,size_t bn,void *c,size_t cn) {
    return (uint32_t)observer(19,a,an,b,bn,c,cn);
}
'''

def words(*values):
    return struct.pack('<'+'Q'*len(values),*(value&MASK for value in values))

class Guarded:
    def __init__(self,data,guard):
        self.guard=bytes([guard])*64; raw=self.guard+data+self.guard
        self.owner=C.create_string_buffer(raw,len(raw)); self.pointer=C.addressof(self.owner)+64
    def read(self):
        data=self.owner.raw
        assert data[:64]==self.guard and data[-64:]==self.guard
        return data[64:-64]

def frame(nr,address):
    rng=random.Random(0x55434652414d45)
    regs={name:rng.getrandbits(64) for name in RAW}
    regs.update(rax=nr&MASK,rdi=4,rsi=address,rdx=53,rip=0x40000180,
                rsp=0x40002ff0,cs=0x43,ss=0x3b,flags=0x202)
    if nr&0xffffffff in (4,6): regs['rdi']=0x600020
    if nr&0xffffffff==262: regs.update(rdi=(-100)&MASK,rsi=0x600020,rdx=address)
    regs.update(rcx=regs['rip'],r11=regs['flags'])
    return words(*(regs[name] for name in RAW))

def fstat_cases():
    for prefix in (144,143,127,64,23,1,0):
        yield dict(label=f'fstat-prefix-{prefix}',nr=5,
                   settings=[0,0,prefix,prefix,0,77],calls=[8,4,5],
                   result=0 if prefix==144 else -14)
    for error in (-9,-22,-5,-14,-34,1,144,0x1234567887654321):
        yield dict(label=f'fstat-metadata-error-{error}',nr=5,
                   settings=[error,0,144,144,0,77],calls=[8],result=error)
    for error in (-22,-5,-14,-34,1,144):
        yield dict(label=f'fstat-planner-error-{error}',nr=5,
                   settings=[0,error,9,9,0,77],calls=[8,4],
                   result=error if error in (-22,-5,-14) else -5)
    for result in (-22,-5,-16,-14,-34,0,8,10,145,0x1234567887654321):
        yield dict(label=f'fstat-inconsistent-transfer-{result}',nr=5,
                   settings=[0,0,9,result,0,77],calls=[8,4,5],result=-5)
    for prefix in (145,4096,0x1234567887654321):
        yield dict(label=f'fstat-oversized-plan-{prefix}',nr=5,
                   settings=[0,0,prefix,prefix,0,77],calls=[8,4,5],result=-5)
    for address in (0,0x5fffff,0x601000,1<<63):
        yield dict(label=f'fstat-outside-error-{address:x}',nr=5,address=address,
                   settings=[0,-14,0,0,0,77],calls=[8,4],result=-14)
        yield dict(label=f'fstat-descriptor-before-pointer-{address:x}',nr=5,address=address,
                   settings=[-9,0,144,144,0,77],calls=[8],result=-9)
    for address in (0x600000,0x600fff):
        for nr in (5,(0xfedcba98<<32)|5):
            yield dict(label=f'fstat-legacy-{nr}-{address:x}',nr=nr,address=address,
                       settings=[0,0,144,144,0,0xa1234567],calls=[1],status=0xa1234567)
    yield dict(label='fstat-wide-syscall',nr=(0xfedcba98<<32)|5,
               settings=[0,0,144,144,0,77],calls=[8,4,5],result=0)
    for name,values in (('rdi',(0,0xffffffff,0x1234567800000004)),
                        ('rdx',(0,1,144,0xffffffffffffffff))):
        for value in values:
            yield dict(label=f'fstat-preserved-{name}-{value}',nr=5,frame_word=[name,value],
                       settings=[0,0,144,144,0,77],calls=[8,4,5],result=0)
    for offset in (0,8,16,24):
        yield dict(label=f'fstat-stopped-{offset}',nr=5,process_word=offset,
                   settings=[0,0,144,144,0,77],calls=[],status=17)
    for root,size in enumerate((160,4096,CONTEXT_BYTES)):
        for length in (0,size-1,size+1):
            lengths=[160,4096,CONTEXT_BYTES]; lengths[root]=length
            yield dict(label=f'fstat-shape-{root}-{length}',nr=5,lengths=lengths,
                       settings=[0,0,144,144,0,77],calls=[],status=1)

def path_stat_cases():
    for nr in (4,6,262):
        for prefix in (144,143,127,64,23,1,0):
            yield dict(label=f'metadata-{nr}-prefix-{prefix}',nr=nr,
                       settings=[0,0,prefix,prefix,0,77],calls=[12,13,4,5],
                       result=0 if prefix==144 else -14)
        for error in (-2,-9,-14,-20,-22,-36,-95,-5,1,144,0x1234567887654321):
            yield dict(label=f'metadata-{nr}-owner-error-{error}',nr=nr,
                       settings=[error,0,144,144,0,77],calls=[12,13],result=error)
        for error in (1,17,0xffffffff):
            yield dict(label=f'metadata-{nr}-packet-error-{error}',nr=nr,packet_status=error,
                       settings=[0,0,144,144,0,77],calls=[12],result=-5)
        for error in (-22,-5,-14,-34,1,144):
            yield dict(label=f'metadata-{nr}-planner-error-{error}',nr=nr,
                       settings=[0,error,9,9,0,77],calls=[12,13,4],
                       result=error if error in (-22,-5,-14) else -5)
        for result in (-22,-5,-16,-14,-34,0,8,10,145,0x1234567887654321):
            yield dict(label=f'metadata-{nr}-inconsistent-transfer-{result}',nr=nr,
                       settings=[0,0,9,result,0,77],calls=[12,13,4,5],result=-5)
        for prefix in (145,4096,0x1234567887654321):
            yield dict(label=f'metadata-{nr}-oversized-plan-{prefix}',nr=nr,
                       settings=[0,0,prefix,prefix,0,77],calls=[12,13,4,5],result=-5)
        for address in (0,0x5fffff,0x601000,1<<63,MASK):
            yield dict(label=f'metadata-{nr}-outside-error-{address:x}',nr=nr,address=address,
                       settings=[0,-14,0,0,0,77],calls=[12,13,4],result=-14)
            yield dict(label=f'metadata-{nr}-owner-before-pointer-{address:x}',nr=nr,address=address,
                       settings=[-2,0,144,144,0,77],calls=[12,13],result=-2)
        for address in (0x600000,0x600fff):
            for number in (nr,(0xfedcba98<<32)|nr):
                yield dict(label=f'metadata-{nr}-legacy-{number}-{address:x}',nr=number,address=address,
                           settings=[0,0,144,144,0,0xa1234567],calls=[1],status=0xa1234567)
        yield dict(label=f'metadata-{nr}-wide-syscall',nr=(0xfedcba98<<32)|nr,
                   settings=[0,0,144,144,0,77],calls=[12,13,4,5],result=0)
        fields=(('rdi',(0,0xffffffff,0x1234567800000004)),
                ('rsi' if nr==262 else 'rdx',(0,1,144,MASK)),
                ('r10',(0,0x100,0x1000,0x7900,0x1234567887654321,MASK)),
                ('r8',(0,MASK)),('r9',(0,MASK)))
        for name,values in fields:
            for value in values:
                yield dict(label=f'metadata-{nr}-preserved-{name}-{value}',nr=nr,frame_word=[name,value],
                           settings=[0,0,144,144,0,77],calls=[12,13,4,5],result=0)
        for offset in (0,8,16,24):
            yield dict(label=f'metadata-{nr}-stopped-{offset}',nr=nr,process_word=offset,
                       settings=[0,0,144,144,0,77],calls=[],status=17)
        for root,size in enumerate((160,4096,CONTEXT_BYTES)):
            for length in (0,size-1,size+1):
                lengths=[160,4096,CONTEXT_BYTES]; lengths[root]=length
                yield dict(label=f'metadata-{nr}-shape-{root}-{length}',nr=nr,lengths=lengths,
                           settings=[0,0,144,144,0,77],calls=[],status=1)

def cases():
    # Explicit expected sequences never use observed calls or generated HIA.
    for nr in (0,1,17,18):
        admit,commit={0:(3,7),1:(2,6),17:(10,11),18:(9,11)}[nr]; path=[admit,4,5,commit]
        for amount,prefix in ((1,1),(17,17),(17,9),(17,0),(4096,4096)):
            yield dict(label=f'{nr}-success-{amount}-{prefix}',nr=nr,
                       settings=[amount,0,prefix,prefix,prefix,77],calls=path,result=prefix)
        yield dict(label=f'{nr}-zero-admission',nr=nr,
                   settings=[0,0,0,0,0,77],calls=[admit],result=0)
        for error in (-9,-14,-22,-28,-5):
            yield dict(label=f'{nr}-admission-error-{error}',nr=nr,
                       settings=[error,0,0,0,0,77],calls=[admit],result=error)
        for error in (-22,-5,-14,-34,1,4096):
            yield dict(label=f'{nr}-planner-error-{error}',nr=nr,
                       settings=[17,error,9,9,9,77],calls=[admit,4],
                       result=error if error in (-22,-5,-14) else -5)
        for error in (-22,-5,-16,-14,-34,0,8,10,4097):
            yield dict(label=f'{nr}-transfer-error-{error}',nr=nr,
                       settings=[17,0,9,error,9,77],calls=[admit,4,5],
                       result=error if error in (-22,-5,-16) else -5)
        yield dict(label=f'{nr}-oversized-plan',nr=nr,
                   settings=[17,0,18,18,9,77],calls=[admit,4,5],result=-5)
        for result in (-9,-14,-5,0x1234567887654321):
            yield dict(label=f'{nr}-full-width-commit-{result}',nr=nr,
                       settings=[17,0,9,9,result,77],calls=path,result=result)
        yield dict(label=f'{nr}-wide-syscall',nr=(0xfedcba98<<32)|nr,
                   settings=[17,0,9,9,9,77],calls=path,result=9)
        for address in (0x5fffff,0x601000):
            yield dict(label=f'{nr}-legacy-outside-{address:x}',nr=nr,address=address,
                       settings=[17,-14,9,9,9,77],calls=[admit,4],result=-14)
        for address in (0x600000,0x600fff):
            yield dict(label=f'{nr}-legacy-inside-{address:x}',nr=nr,address=address,
                       settings=[17,0,9,9,9,0xa1234567],calls=[1],status=0xa1234567)
        if nr in (17,18):
            for offset in (0,4095,1<<32,(1<<63)-1,1<<63,MASK):
                yield dict(label=f'{nr}-preserved-r10-{offset}',nr=nr,frame_word=['r10',offset],
                           settings=[17,0,9,9,9,77],calls=path,result=9)
    for nr in (2,5,9,10,11,9999,39,60,231,262,0x100000009):
        yield dict(label=f'delegate-syscall-{nr}',nr=nr,
                   address=0x600000 if nr in (5,262) else 0x40200ff9,
                   settings=[17,0,9,9,9,77],calls=[1],status=77)
    yield from fstat_cases()
    yield from path_stat_cases()
    for root,size in enumerate((160,4096,CONTEXT_BYTES)):
        for length in (0,size-1,size+1):
            lengths=[160,4096,CONTEXT_BYTES]; lengths[root]=length
            yield dict(label=f'shape-{root}-{length}',nr=0,lengths=lengths,
                       settings=[17,0,9,9,9,77],calls=[],status=1)
    for offset in (0,8,16,24):
        yield dict(label=f'stopped-{offset}',nr=1,process_word=offset,
                   settings=[17,0,9,9,9,77],calls=[],status=17)
    refusals=[('cs',0x18,3),('ss',0x10,3),('rip',0,4),('rsp',0,4),
              ('rip',1<<47,4),('rsp',1<<47,4),('flags',2,5),
              ('flags',0x80000202,5),('rcx',0,6),('r11',0,6)]
    for nr in (0,1,4,5,6,17,18,262):
        for name,value,status in refusals:
            yield dict(label=f'frame-{nr}-{name}-{value}',nr=nr,
                       frame_word=[name,value],settings=[17,0,9,9,9,77],
                       calls=[],status=status,adapter_reset=True)

def run_case(case,function,library,trace):
    original_frame=bytearray(frame(case['nr'],case.get('address',0x40200ff9)))
    if 'frame_word' in case:
        name,value=case['frame_word']
        original_frame[8*RAW.index(name):8*(RAW.index(name)+1)]=words(value)
    original_frame=bytes(original_frame)
    original_user=bytes((i*19+101)&255 for i in range(4096))
    original_context=bytearray((i*43+37)&255 for i in range(CONTEXT_BYTES))
    original_context[PROCESS:PROCESS+32]=bytes(32)
    if 'process_word' in case:
        start=PROCESS+case['process_word']; original_context[start:start+8]=words(0x1020304050607080)
    original_context=bytes(original_context)
    before=[original_frame,original_user,original_context]
    roots=[Guarded(data,guard) for data,guard in zip(before,(0x91,0x37,0xd5),strict=True)]
    frame_ptr,user_ptr,context_ptr=[root.pointer for root in roots]
    settings=[value&MASK for value in case['settings']]
    observed,errors=[],[]
    plan=bytearray((17+29*i)&255 for i in range(192)); plan[40:48]=words(settings[2])
    metadata=bytes((113+23*i)&255 for i in range(144))
    @CALLBACK
    def callback(identifier,*arguments):
        try:
            arguments=[value or 0 for value in arguments]
            snapshots=[C.string_at(pointer,min(length,192)).ljust(192,b'\0')
                       for pointer,length in zip(arguments[::2],arguments[1::2],strict=True)]
            observed.append((identifier,arguments,snapshots))
            if identifier==4 and settings[1]==0:
                assert arguments[4:]==[context_ptr+PLAN,192]
                C.memmove(arguments[4],bytes(plan),192)
            if identifier==12:
                assert arguments==[context_ptr+SAVED_AT,128,context_ptr+NAMESPACE,96,context_ptr+PACKET,224]
                packet_status=case.get('packet_status',0)
                if packet_status==0:
                    C.memmove(arguments[4],C.string_at(arguments[0],128)+C.string_at(arguments[2],96),224)
                return packet_status
            if identifier in (8,13) and settings[0]==0:
                assert arguments[2:4]==[context_ptr+STAGE,4096]
                C.memmove(arguments[2],metadata,144)
            return settings[{1:5,2:0,3:0,4:1,5:3,6:4,7:4,8:0,9:0,10:0,11:4,13:0}[identifier]]
        except BaseException as error:
            errors.append(repr(error)); return (-5)&MASK
    library.install_observer(callback)
    lengths=case.get('lengths',[160,4096,CONTEXT_BYTES])
    status=int(function(*(item for root,length in zip(roots,lengths,strict=True)
                          for item in (root.pointer,length))))
    assert not errors,(case['label'],errors)
    assert status==case.get('status',0),(case['label'],'status',status)
    assert [row[0] for row in observed]==case['calls'],(case['label'],'call order')
    expected_frame,expected_context=bytearray(original_frame),bytearray(original_context)
    expected_calls=[]
    def expected_call(identifier,views):
        args,snapshots=[],[]
        for pointer,length,data in views:
            args+=[pointer,length]; snapshots.append(bytes(data[:192]).ljust(192,b'\0'))
        while len(args)<6: args+=[0,0]; snapshots.append(bytes(192))
        expected_calls.append((identifier,args,snapshots))
    def view(offset,size):
        return context_ptr+offset,size,expected_context[offset:offset+size]
    calls=case['calls']
    if calls==[1]:
        expected_call(1,[(frame_ptr,160,original_frame),(user_ptr,4096,original_user),
                         (context_ptr,81920,original_context[:81920])])
    elif calls:
        registers=dict(zip(RAW,struct.unpack('<20Q',original_frame),strict=True))
        saved=words(*(registers[name] for name in SAVED))
        expected_context[ADAPTER:ADAPTER+16]=bytes(16)
        expected_context[SAVED_AT:SAVED_AT+128]=saved
        expected_context[REQUEST:REQUEST+136]=saved+bytes(8)
        reading=(case['nr']&0xffffffff) in (0,17)
        nr=case['nr']&0xffffffff
        statting=nr in (4,5,6,262)
        output=registers['rdx'] if nr==262 else registers['rsi']
        if nr in (4,6,262):
            expected_context[STAGE:STAGE+4096]=original_user
            expected_call(12,[view(SAVED_AT,128),view(NAMESPACE,96),view(PACKET,224)])
            if case.get('packet_status',0)==0:
                original_packet=saved+original_context[NAMESPACE:NAMESPACE+96]
                expected_context[PACKET:PACKET+224]=original_packet
            if 13 in calls:
                if nr in (4,6):
                    for offset,value in ((0,262),(24,-100),(32,registers['rdi']),(64,0x100 if nr==6 else 0)):
                        expected_context[PACKET+offset:PACKET+offset+8]=words(value)
                expected_context[PACKET+40:PACKET+48]=words(0x600000)
                expected_call(13,[view(PACKET,224),view(STAGE,4096),view(STATE,9024)])
                expected_context[PACKET:PACKET+224]=original_packet
                if settings[0]==0: expected_context[STAGE:STAGE+144]=metadata
        else:
            if nr==5: expected_context[REQUEST+32:REQUEST+40]=words(0x600000)
            admission=[view(REQUEST,128 if nr==5 else 136)]
            if reading or nr==5: admission.append(view(STAGE,4096))
            admission.append(view(STATE,9024)); expected_call(calls[0],admission)
        if nr==5:
            expected_context[REQUEST+32:REQUEST+40]=words(registers['rsi'])
            if settings[0]==0: expected_context[STAGE:STAGE+144]=metadata
        if 4 in calls:
            request=words(int.from_bytes(b'HKUCQ001','little'),1,1 if reading or statting else 0,
                          output,144 if statting else settings[0],0,0,0)
            expected_context[PLAN_REQUEST:PLAN_REQUEST+64]=request
            expected_call(4,[view(PLAN_REQUEST,64),view(0,65600),view(PLAN,192)])
            if settings[1]==0: expected_context[PLAN:PLAN+192]=plan
        if 5 in calls: expected_call(5,[view(PLAN,192),view(0,65600),view(STAGE,4096)])
        if calls[-1] in (6,7,11):
            expected_context[REQUEST+128:REQUEST+136]=words(settings[3])
            expected_call(calls[-1],[view(REQUEST,136),view(STAGE,4096),view(STATE,9024)])
        expected_context[ADAPTER:ADAPTER+16]=words(1,case['result'])
        expected_frame[112:120]=words(case['result'])
    elif case.get('adapter_reset'): expected_context[ADAPTER:ADAPTER+16]=bytes(16)
    assert observed==expected_calls,(case['label'],'import arguments or captured views')
    after=[root.read() for root in roots]
    assert after==[bytes(expected_frame),original_user,bytes(expected_context)],(
        case['label'],'complete frame/user/context mismatch')
    row=dict(case,returned_status=status,before_sha256=[sha(data) for data in before],
             after_sha256=[sha(data) for data in after],original_frame=original_frame.hex(),
             observed_calls=[dict(id=identifier,args=args,view_sha256=[sha(data) for data in views])
                             for identifier,args,views in observed],
             complete_root_bytes_compared=sum(map(len,after)),guard_bytes_checked=384)
    trace.write(json.dumps(row,sort_keys=True)+'\n'); return row

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True); args=parser.parse_args()
    native_report=args.native_report.resolve(); built=native.verify(json.loads(native_report.read_bytes()))
    output=args.output.resolve(); output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-usercopy-frame-ordering.v1',status='FAIL',
                output=str(output),native_report=identity(native_report),
                native_object=identity(built['native']['path']),runtime_qualified=False,
                real_vfs_provider_calls=0,actual_privileged_terminal_calls=0,guest_executions=0,
                full_linux_acceptance='HOLD')
    try:
        sources=set(native.source_paths())|{Path(__file__).resolve()}
        report['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in sorted(sources)}
        for name,receipt in report['source_inputs'].items():
            path=output/'inputs'/name; path.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes(); assert sha(data)==receipt['sha256']; path.write_bytes(data)
        report['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld')}
        doubles=output/'import-doubles.c'; doubles.write_text(DOUBLES)
        obj,shared=output/'import-doubles.o',output/'caller-ordering.so'
        commands=[
            [report['tools']['cc']['path'],'-std=c11','-O2','-fPIC','-fno-builtin',
             '-fno-stack-protector','-c',str(doubles),'-o',str(obj)],
            [report['tools']['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack',
             '-o',str(shared),built['native']['path'],str(obj)]]
        report['commands']=[]
        for index,command in enumerate(commands):
            completed=subprocess.run(command,capture_output=True,timeout=60)
            (output/f'command-{index}.stdout').write_bytes(completed.stdout)
            (output/f'command-{index}.stderr').write_bytes(completed.stderr)
            report['commands'].append(dict(argv=command,returncode=completed.returncode))
            assert completed.returncode==0,completed.stderr.decode(errors='replace')
        caller_raw=Path(built['native']['path']).read_bytes()
        report['linked_binding']=contract.linked_binding(caller_raw,shared,
                                                         imports=native.IMPORTS,exports=native.EXPORTS)
        library=C.CDLL(str(shared)); function=library.native_disk_init_usercopy_frame
        function.argtypes,function.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint32
        library.install_observer.argtypes,library.install_observer.restype=[CALLBACK],None
        parsed=contract.elf(shared.read_bytes())
        load=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
        text=parsed['sections']['.text']
        assert C.string_at(load+text['address'],text['size'])==text['data']
        rows=[]
        with gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8') as trace:
            for case in cases(): rows.append(run_case(case,function,library,trace))
        assert C.string_at(load+text['address'],text['size'])==text['data']
        native.verify(json.loads(native_report.read_bytes()))
        assert identity(native_report)==report['native_report']
        for name,receipt in report['source_inputs'].items():
            assert identity(ROOT/name)==receipt
            assert sha((output/'inputs'/name).read_bytes())==receipt['sha256']
        for receipt in report['tools'].values(): assert identity(receipt['path'])==receipt
        report.update(status='PASS',native_caller_calls=len(rows),
                      owned_positional_caller_calls=sum(any(value in row['calls'] for value in (9,10)) for row in rows),
                      positional_original_r10_and_full_count_preserved=True,
                      owned_fstat_caller_calls=sum(8 in row['calls'] for row in rows),
                      fstat_metadata_error_restores_original_private_pointer=True,
                      fstat_plans_fixed_144_bytes_and_preserves_ignored_rdx=True,
                      fstat_full_copy_returns_zero_partial_copy_returns_efault=True,
                      fstat_copy_suffix_and_canonical_state_unchanged=True,
                      owned_path_metadata_caller_calls=sum(13 in row['calls'] for row in rows),
                      metadata_packet_provider_calls=sum(12 in row['calls'] for row in rows),
                      metadata_packet_errors_skip_owner_plan_transfer_after_snapshot=True,
                      metadata_normalization_and_complete_packet_restoration_checked=True,
                      newfstatat_output_selected_from_rdx=True,
                      metadata_stage_tail_equals_complete_legacy_page_snapshot=True,
                      metadata_input_page_and_canonical_state_unchanged=True,
                      instrumented_import_calls=sum(len(row['calls']) for row in rows),
                      complete_root_bytes_compared=sum(row['complete_root_bytes_compared'] for row in rows),
                      guard_bytes_checked=sum(row['guard_bytes_checked'] for row in rows),
                      exact_call_order_and_arguments_checked=True,
                      original_registers_and_requested_count_retained=True,
                      exact_planned_prefix_required=True,complete_loaded_text_unchanged=True,
                      zero_admission_skips_planner_transfer_and_commit=True,
                      zero_prefix_after_positive_admission_reaches_commit=True,
                      all_sources_and_native_objects_reread=True,trace=identity(output/'calls.jsonl.gz'))
        report['artifacts']={str(path.relative_to(output)):identity(path)
                             for path in sorted(output.rglob('*')) if path.is_file()}
    except BaseException as error:
        report['error']=repr(error); raise
    finally: native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','native_caller_calls',
                                                'instrumented_import_calls','complete_root_bytes_compared')}))

if __name__=='__main__':main()
