#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent native raw-frame/VFS adaptation oracle and exact memory bounds."""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
import mmap
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_pmm_multi_arena import compile_hia, text_bytes
SOURCE = ROOT / 'src/x86_vfs_syscall_frame.hepta'
U64 = (1 << 64) - 1
# Names are independently specified in CPU restore order and legacy VFS order.
RAW = ('r15','r14','r13','r12','r11','r10','r9','r8','rbp','rdi','rsi','rdx','rcx','rbx','rax','rip','cs','flags','rsp','ss')
SAVED = ('rax','rbx','rbp','rdi','rsi','rdx','r8','r9','r10','r12','r13','r14','r15','rcx','r11','rsp')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def frame(seed=0):
    rng = random.Random(seed)
    values = {name:rng.getrandbits(64) for name in RAW}
    values.update(rip=0x400234,rsp=0x602000,cs=0x43,ss=0x3b,flags=0x202)
    values.update(rcx=values['rip'],r11=values['flags'])
    return struct.pack('<20Q',*(values[name] for name in RAW))

def changed(raw,name,value):
    data=bytearray(raw);struct.pack_into('<Q',data,8*RAW.index(name),value & U64);return bytes(data)

def model(q,s,f):
    if (len(q),len(s),len(f)) != (16,128,160):return 1,s,f
    op,result=struct.unpack('<2Q',q)
    if op not in (0,1):return 2,s,f
    regs=dict(zip(RAW,struct.unpack('<20Q',f)))
    if (regs['cs'],regs['ss'])!=(0x43,0x3b):return 3,s,f
    if not all(4096<=regs[name]<(1<<47) for name in ('rip','rsp')):return 4,s,f
    flags=regs['flags']
    if flags & ~0x250fd7 or flags & 0x202 != 0x202:return 5,s,f
    if (regs['rcx'],regs['r11'])!=(regs['rip'],flags):return 6,s,f
    if op==0:return 0,struct.pack('<16Q',*(regs[name] for name in SAVED)),f
    return 0,s,changed(f,'rax',result)

def cases():
    saved=b'\xa9'*128
    for op in (0,1):
        q=struct.pack('<2Q',op,U64-13)
        for seed in range(256):yield q,saved,frame(seed)
        for name,want in (('cs',0x43),('ss',0x3b)):
            for value in (0,8,16,0x3b,0x43,0x103b,1<<63,want):yield q,saved,changed(frame(),name,value)
        for name in ('rip','rsp'):
            for value in (0,1,4095,4096,(1<<47)-1,1<<47,1<<63,U64):
                f=changed(frame(),name,value)
                if name=='rip':f=changed(f,'rcx',value)
                yield q,saved,f
        for bit in range(64):
            flags=0x202^(1<<bit);f=changed(frame(),'flags',flags);f=changed(f,'r11',flags)
            yield q,saved,f
        for name in ('rcx','r11'):
            for value in (0,1,0x246,0x400235,U64):yield q,saved,changed(frame(),name,value)
        for length in (0,1,15,17,32):yield q[:length] if length<=16 else q+bytes(length-16),saved,frame()
        for length in (0,1,127,129,160):yield q,bytes(length),frame()
        for length in (0,1,159,161,176):yield q,saved,bytes(length)
    for op in (2,3,255,1<<63,U64):yield struct.pack('<2Q',op,0),saved,frame()

def load(path):
    lib=C.CDLL(str(path));fn=lib.f0
    fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint32;fn._keep=lib
    return fn

def invoke(fn,q,s,f):
    qbuf=C.create_string_buffer(q or b'\0',max(1,len(q)))
    sbuf=C.create_string_buffer(s or b'\0',max(1,len(s)))
    fbuf=C.create_string_buffer(f or b'\0',max(1,len(f)))
    status=fn(qbuf,len(q),sbuf,len(s),fbuf,len(f))
    assert qbuf.raw[:len(q)]==q
    return status,sbuf.raw[:len(s)],fbuf.raw[:len(f)]

def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    page=mmap.PAGESIZE
    class Buffer:
        def __init__(self,data,readonly,start):
            self.size=len(data);self.mapping=mmap.mmap(-1,page*3);self.base=C.addressof(C.c_char.from_buffer(self.mapping))
            self.ptr=self.base+page if start else self.base+2*page-self.size
            assert libc.mprotect(self.base,page,0)==0
            assert libc.mprotect(self.base+2*page,page,0)==0
            if data:C.memmove(self.ptr,data,self.size)
            if readonly:assert libc.mprotect(self.base+page,page,mmap.PROT_READ)==0
        def read(self):return C.string_at(self.ptr,self.size) if self.size else b''
        def close(self):
            assert libc.mprotect(self.base,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0
            self.mapping.close()
    count=readonly=0
    for start in (False,True):
        for q,s,f in cases():
            code,es,ef=model(q,s,f)
            buffers=[Buffer(q,True,start),Buffer(s,s==es,start),Buffer(f,f==ef,start)]
            try:
                actual=fn(*(part for b in buffers for part in (b.ptr,b.size)))
                assert (actual,buffers[1].read(),buffers[2].read())==(code,es,ef)
                assert buffers[0].read()==q
                count+=1;readonly+=int(s==es)+int(f==ef)
            finally:
                for b in buffers:b.close()
    dead=Buffer(b'',True,False)
    try:
        for lengths in ((15,128,160),(16,127,160),(16,128,159)):
            assert fn(*(part for n in lengths for part in (dead.ptr,n)))==1
    finally:dead.close()
    return dict(calls=count,readonly_output_views=readonly,inaccessible_size_preflights=3,exact_start_end_guards=True)

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path);ap.add_argument('--output',type=Path);ap.add_argument('--guard-worker',type=Path);args=ap.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker))));return
    if not args.compiler or not args.output:ap.error('--compiler and --output required')
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);compiler=args.compiler.resolve()
    paths=[SOURCE,Path(__file__).resolve(),ROOT/'tests/test_pmm_multi_arena.py',ROOT/'compatibility/hia-toolchain-lock.json',compiler]
    frozen={str(p):sha(p.read_bytes()) for p in paths};source=SOURCE.read_bytes()
    report=dict(schema='heptakernel.vfs-syscall-frame-native.v1',status='FAIL',inputs=frozen,full_linux_acceptance='HOLD')
    try:
        assert sha(compiler.read_bytes())==json.loads(paths[-2].read_text())['compiler_sha256']
        def build(data,label):
            obj=out/(label+'.o');lib=out/(label+'.so');first=compile_hia(compiler,data)
            assert first==compile_hia(compiler,data);obj.write_bytes(first)
            subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(obj)],check=True)
            assert not subprocess.check_output(['nm','-u',obj]).strip() and text_bytes(obj)==text_bytes(lib)
            return load(lib),obj,lib
        fn,obj,lib=build(source,'frame');observed=set();count=0
        for q,s,f in cases():
            expected=model(q,s,f);assert invoke(fn,q,s,f)==expected
            observed.add(expected[0]);count+=1
        assert observed==set(range(7))
        result=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--guard-worker',str(lib)],capture_output=True,text=True,timeout=60)
        assert result.returncode==0,(result.returncode,result.stderr)
        report.update(calls=count,statuses=sorted(observed),guards=json.loads(result.stdout),object_sha256=sha(obj.read_bytes()),text_sha256=sha(text_bytes(obj)),empty_PATH_identical_compiles=2,mutants={})
        mutants={
            'wrong-r10':(b'capture__source_8:usize = const() {"value":40}',b'capture__source_8:usize = const() {"value":48}',0,frame()),
            'wrong-result-field':(b'result__target:usize = const() {"value":112}',b'result__target:usize = const() {"value":104}',1,frame()),
            'wrong-user-rsp':(b'capture__source_15:usize = const() {"value":144}',b'capture__source_15:usize = const() {"value":120}',0,frame()),
            'skip-rcx-binding':(b'compare.eq(binding__rcx,binding__brip)',b'compare.eq(binding__brip,binding__brip)',0,changed(frame(),'rcx',0x400235)),
            'skip-flag-policy':(b'compare.eq(flags__permitted,flags__flags)',b'compare.eq(flags__flags,flags__flags)',0,changed(changed(frame(),'flags',0x1202),'r11',0x1202)),
        }
        for name,(old,new,op,f) in mutants.items():
            assert source.count(old)==1,name;altered=source.replace(old,new);(out/(name+'.hepta')).write_bytes(altered)
            bad,bo,bl=build(altered,name);q=struct.pack('<2Q',op,U64-13);s=b'\xa9'*128
            actual=invoke(bad,q,s,f);expected=model(q,s,f);assert actual!=expected,name
            assert text_bytes(bo)!=text_bytes(obj)
            report['mutants'][name]=dict(status='DETECTED',source_sha256=sha(altered),object_sha256=sha(bo.read_bytes()),expected_status=expected[0],actual_status=actual[0])
        assert frozen=={str(p):sha(p.read_bytes()) for p in paths}
        report['status']='PASS'
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],calls=report['calls'],guards=report['guards']['calls'],mutants=len(report['mutants']),report=str(out/'report.json'))))
if __name__=='__main__':main()
