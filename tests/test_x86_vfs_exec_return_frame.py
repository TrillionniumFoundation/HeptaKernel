#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Saved VFS registers and published return coordinates to a distinct raw frame."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import mmap
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
from test_pmm_multi_arena import compile_hia,text_bytes
from test_x86_vfs_syscall_frame import RAW,SAVED,U64,sha,load
from test_x86_user_return_frame import CAPTURE,model as previous_model,invoke as previous_invoke
from vfs_scalar_syscall_support import bodies
SOURCE=ROOT/'src/x86_vfs_exec_return_frame.hepta'
BEFORE=b'\xa9'*160

def binding():
    source=SOURCE.read_text();helpers=bodies((ROOT/'src/x86_vfs_syscall_frame.hepta').read_text())
    actual=bodies(source)
    assert set(actual)=={'vfs_exec_return_frame','er_read_req','er_read_frame','er_write_word'}
    for name in ('read_req','read_frame','write_word'):
        body=helpers[name]
        for old in ('read_req','read_frame','write_word'):
            body=body.replace('fn '+old+'(','fn er_'+old+'(').replace('"function":"'+old+'"','"function":"er_'+old+'"')
        assert body==actual['er_'+name]
    return dict(source_sha256=sha(source.encode()),source_bytes=len(source.encode()),
        original_helpers_source_sha256=sha((ROOT/'src/x86_vfs_syscall_frame.hepta').read_bytes()),
        unchanged_helpers=['read_req','read_frame','write_word'],functions=len(actual),
        blocks=source.count('\nblock '),operation_and_terminator_lines=sum(line.startswith('  ')for line in source.splitlines()))

def sample(seed=0,rip=0x4000b0,flags=0x202,rsp=0x601f40,result=0):
    rng=random.Random(seed);regs={n:rng.getrandbits(64)for n in SAVED}
    regs.update(rcx=rip,r11=flags,rsp=0x602000)
    return struct.pack('<2Q',result&U64,rsp),struct.pack('<16Q',*(regs[n]for n in SAVED)),BEFORE

def model(q,s,f):
    if (len(q),len(s),len(f))!=(16,128,160):return 1,s,f
    result,rsp=struct.unpack('<2Q',q);regs=dict(zip(SAVED,struct.unpack('<16Q',s)))
    rip,flags=regs['rcx'],regs['r11']
    if not(4096<=rip<1<<47 and 4096<=rsp<1<<47):return 4,s,f
    if flags&~0x250fd7 or flags&0x202!=0x202:return 5,s,f
    regs.update(rax=result,rip=rip,flags=flags,rsp=rsp,cs=0x43,ss=0x3b)
    return 0,s,struct.pack('<20Q',*(regs[n]for n in RAW))

def original_request(q,s):
    result,rsp=struct.unpack('<2Q',q);regs=dict(zip(SAVED,struct.unpack('<16Q',s)))
    return struct.pack('<22Q',1,result,regs['rcx'],0x43,regs['r11'],rsp,0x3b,*(regs[n]for n in CAPTURE))

def cases():
    rng=random.Random(0xec03eca7)
    for i in range(512):
        yield sample(i,rip=rng.randrange(4096,1<<47),rsp=rng.randrange(4096,1<<47),
            flags=0x202|(rng.getrandbits(22)&0x250fd7),result=rng.getrandbits(64))
    for name in ('rip','rsp'):
        for address in (0,1,4095,4096,4097,(1<<47)-1,1<<47,1<<63,U64):yield sample(**{name:address})
    for bit in range(64):yield sample(flags=0x202^(1<<bit))
    for value in (0,1,0x7fffffff,0x80000000,0xffffffff,1<<63,U64):yield sample(result=value)
    for index,sizes in ((0,(0,1,15,17,32)),(1,(0,1,127,129,176)),(2,(0,1,159,161,176))):
        for size in sizes:
            values=list(sample());values[index]=(values[index]+bytes(size))[:size];yield tuple(values)

def invoke(fn,q,s,f):
    values=(q,s,f);buffers=[C.create_string_buffer(b'G'*32+v+b'Z'*32)for v in values]
    code=fn(*(x for b,v in zip(buffers,values)for x in (C.addressof(b)+32,len(v))))
    for b,v in zip(buffers,values):assert b.raw[:32]==b'G'*32 and b.raw[32+len(v):64+len(v)]==b'Z'*32
    assert buffers[0].raw[32:32+len(q)]==q
    return code,buffers[1].raw[32:32+len(s)],buffers[2].raw[32:32+len(f)]

def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));page=mmap.PAGESIZE
    libc=C.CDLL(None);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    class Buffer:
        def __init__(self,data,readonly,start):
            self.data=data;self.map=mmap.mmap(-1,3*page);self.base=C.addressof(C.c_char.from_buffer(self.map));self.ptr=self.base+page if start else self.base+2*page-len(data)
            assert libc.mprotect(self.base,page,0)==0 and libc.mprotect(self.base+2*page,page,0)==0
            if data:C.memmove(self.ptr,data,len(data))
            if readonly:assert libc.mprotect(self.base+page,page,mmap.PROT_READ)==0
        def read(self):return C.string_at(self.ptr,len(self.data))
        def close(self):
            assert libc.mprotect(self.base,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;self.map.close()
    count=0
    for start in (False,True):
        for q,s,f in cases():
            expected=model(q,s,f);bs=[Buffer(q,True,start),Buffer(s,True,start),Buffer(f,expected[0]!=0,start)]
            try:
                code=fn(*(x for b in bs for x in(b.ptr,len(b.data))))
                assert (code,bs[1].read(),bs[2].read())==expected and bs[0].read()==q;count+=1
            finally:
                for b in bs:b.close()
    dead=Buffer(b'',True,False)
    try:
        for lens in ((15,128,160),(16,127,160),(16,128,159)):
            assert fn(*(x for n in lens for x in(dead.ptr,n)))==1
    finally:dead.close()
    return dict(calls=count,readonly_saved_input=True,refused_output_readonly=True,inaccessible_shape_preflights=3)

def mutations():
    return {
      'stale-stack':(b'rsp:u64 = call(gq,rsp_at) {"function":"er_read_req"}',b'rsp:u64 = const() {"value":6299648}',sample()),
      'wrong-rip-field':(b'rip_at:usize = const() {"value":104}',b'rip_at:usize = const() {"value":120}',sample()),
      'wrong-r10':(b'source_r10:usize = const() {"value":64}',b'source_r10:usize = const() {"value":56}',sample()),
      'wrong-result-field':(b'target_rax:usize = const() {"value":112}',b'target_rax:usize = const() {"value":104}',sample(result=U64-13)),
      'wrong-cs':(b'cs:u64 = const() {"value":67}',b'cs:u64 = const() {"value":8}',sample()),
      'allow-iopl':(b'permitted_good:bool = compare.eq(permitted,flags)',b'permitted_good:bool = compare.eq(flags,flags)',sample(flags=0x1202)),
      'omit-if-required':(b'required_good:bool = compare.eq(present,required)',b'required_good:bool = compare.eq(present,present)',sample(flags=2)),
    }

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path);ap.add_argument('--output',type=Path);ap.add_argument('--guard-worker',type=Path);args=ap.parse_args()
    if args.guard_worker:print(json.dumps(guards(load(args.guard_worker))));return
    if not args.compiler or not args.output:ap.error('--compiler and --output required')
    compiler=args.compiler.resolve();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    paths={SOURCE,Path(__file__).resolve(),ROOT/'src/x86_vfs_syscall_frame.hepta',ROOT/'src/x86_user_return_frame.hepta',ROOT/'compatibility/hia-toolchain-lock.json',compiler}
    paths|={Path(m.__file__).resolve()for m in tuple(sys.modules.values())if getattr(m,'__file__',None)and Path(m.__file__).resolve().is_relative_to(ROOT)}
    frozen={str(p):sha(p.read_bytes())for p in sorted(paths)}
    report=dict(schema='heptakernel.native-vfs-exec-return-frame.v1',status='FAIL',inputs=frozen,source_binding=binding(),mutants={})
    try:
        assert sha(compiler.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
        def build(source,label):
            obj=out/(label+'.o');lib=out/(label+'.so');data=compile_hia(compiler,source)
            assert data==compile_hia(compiler,source);obj.write_bytes(data)
            subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(obj)],check=True)
            assert not subprocess.check_output(['nm','-u',obj]).strip()and text_bytes(obj)==text_bytes(lib)
            return load(lib),dict(source_sha256=sha(source),object_sha256=sha(data),shared_sha256=sha(lib.read_bytes()),text_sha256=sha(text_bytes(obj)),text_bytes=len(text_bytes(obj)))
        source=SOURCE.read_bytes();fn,meta=build(source,'exec-return');old,oldmeta=build((ROOT/'src/x86_user_return_frame.hepta').read_bytes(),'original-constructor')
        calls=originals=0;statuses=set()
        for q,s,f in cases():
            want=model(q,s,f);actual=invoke(fn,q,s,f);assert actual==want;statuses.add(actual[0]);calls+=1
            if (len(q),len(s),len(f))==(16,128,160):
                request=original_request(q,s);prior=previous_invoke(old,request,16,f);assert prior==previous_model(request,16,f)
                assert prior[2]==want[2]and bool(prior[0])==bool(want[0]);originals+=1
        report.update(native=meta,original_native=oldmeta,calls=calls,original_comparisons=originals,statuses=sorted(statuses),empty_PATH_identical_compiles=2)
        r=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--guard-worker',str(out/'exec-return.so')],capture_output=True,text=True,timeout=60)
        (out/'guard.stdout').write_text(r.stdout);(out/'guard.stderr').write_text(r.stderr);assert r.returncode==0,(r.returncode,r.stderr);report['guards']=json.loads(r.stdout)
        for name,(a,b,values)in mutations().items():
            assert source.count(a)==1;changed=source.replace(a,b);(out/(name+'.hepta')).write_bytes(changed)
            bad,m=build(changed,name);actual=invoke(bad,*values);assert actual!=model(*values)and m['text_sha256']!=meta['text_sha256']
            report['mutants'][name]=dict(status='DETECTED',native=m,actual_code=actual[0],actual_frame_sha256=sha(actual[2]))
        assert frozen=={str(p):sha(p.read_bytes())for p in sorted(paths)};report['status']='PASS'
    finally:(out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:report[k]for k in ('status','calls','original_comparisons','guards')}))
if __name__=='__main__':main()
