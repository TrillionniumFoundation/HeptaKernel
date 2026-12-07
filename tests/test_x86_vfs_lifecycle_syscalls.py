#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native single-call dup/close versus original three-stage publication."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
import mmap
from pathlib import Path
import random
import resource
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
from test_guest_open_native import Model,compose,get,signed
from test_x86_vfs_scalar_syscalls import FILL,HIGH,U64,invoke,load,normalized,saved,sha
from test_pmm_multi_arena import compile_hia,text_bytes
from vfs_lifecycle_syscall_support import SOURCE,binding


def model(mask,shared):
    state=Model()
    for fd in range(8):
        if not mask & (1<<fd):continue
        obj=0 if shared else fd
        state.fds[fd]=[state.fds[fd][0],obj,bool(fd&1)]
        desc=state.ofds[obj]
        if desc[1] is None:state.ofds[obj]=[desc[0],obj%2,17+obj*19,1+obj%3,1024 if obj%2 else 0,0]
        state.ofds[obj][5]+=1
    return state


def legacy(functions,q,r,s):
    if (len(q),len(r),len(s))!=(128,96,8992):return 1,r,s
    nr=get(q)
    if nr not in (3,32):return 1,r,s
    answer,after,_,_=compose(functions,s,2 if nr==3 else 1,get(q,24))
    return 0,normalized(answer),after


def campaign(fn,functions):
    groups={};calls=0
    def check(q,state,expected=None,kind='directed',reply=FILL):
        nonlocal calls
        want=legacy(functions,q,reply,state)
        if expected is not None:assert want==expected,('original composition / model',kind)
        actual=invoke(fn,q,reply,state)
        assert actual==want,(kind,signed(get(actual[1])) if len(actual[1])>=8 else None,
                             signed(get(want[1])) if len(want[1])>=8 else None)
        groups[kind]=groups.get(kind,0)+1;calls+=1
    # Every 8-FD occupancy pattern, with one shared OFD and independent OFDs.
    for shared in (False,True):
        for mask in range(256):
            initial=model(mask,shared)
            for fd in range(10):
                raw=fd | (HIGH if mask&1 else 0)
                for nr,operation in ((32,1),(3,2)):
                    state=copy.deepcopy(initial);before=state.encode()
                    answer,_=state.operate(operation,raw)
                    check(saved(nr,raw),before,(0,normalized(answer),state.encode()),'all-fd-patterns')
    # Exact independent version barriers; no modulo-reused descriptor or OFD.
    for shared in (False,True):
        for which in ('source-fd','destination-fd','ofd'):
            for generation in (0,U64-2,U64-1,U64):
                for nr,operation in ((32,1),(3,2)):
                    state=model(3,shared)
                    if which=='source-fd':state.fds[0][0]=generation
                    elif which=='destination-fd':state.fds[2][0]=generation
                    else:state.ofds[0][0]=generation
                    before=state.encode()
                    # A live OFD generation of zero is malformed canonical state;
                    # Model.operate models admitted graphs, not schema validation.
                    if which=='ofd' and generation==0:answer=-5
                    else:answer,_=state.operate(operation,0)
                    check(saved(nr),before,(0,normalized(answer),state.encode()),'version-boundaries')
    # Each trace carries the last admitted native state through alias/final close.
    rng=random.Random(0x3328992)
    for _ in range(32):
        state=model(rng.randrange(1,256),bool(rng.randrange(2)))
        for step in range(40):
            nr,operation=(32,1) if rng.randrange(2) else (3,2)
            fd=rng.randrange(10) | (HIGH if rng.randrange(2) else 0)
            before=state.encode();answer,_=state.operate(operation,fd)
            check(saved(nr,fd),before,(0,normalized(answer),state.encode()),'mixed-alias-lifetime')
    before=model(3,True).encode()
    for at in (0,8,16,24,32,40,48,56,256,264,272,280,384,392,400,408,416,424,432,440,768,776,4880,4888):
        changed=bytearray(before);changed[at]^=0x80
        for nr in (3,32):check(saved(nr),bytes(changed),kind='malformed-owner')
    for nr in (0,1,8,33,72,257,U64,HIGH|3,HIGH|32):
        check(saved(nr),before,(1,FILL,before),'unsupported-number')
    for which,sizes in ((0,(0,1,127,129,160)),(1,(0,1,95,97,128)),(2,(0,1,384,8991,8993))):
        for size in sizes:
            values=[saved(32),FILL,before];values[which]=(values[which]+bytes(size))[:size]
            check(values[0],values[2],(1,values[1],values[2]),'view-shape',values[1])
    return dict(calls=calls,groups=groups)


def mutation_specs():
    shared=model(3,True).encode();single=model(1,False).encode();independent=model(3,False).encode()
    exhausted=model(3,True);exhausted.ofds[0][0]=U64
    corrupt=bytearray(shared);corrupt[24]=1
    return {
      'wrong-fd-register':(b'prepare_at:u64 = const() {"value":24}',b'prepare_at:u64 = const() {"value":32}',saved(32,1),independent),
      'full-width-fd':(b'prepare_mask:u64 = const() {"value":4294967295}',b'prepare_mask:u64 = const() {"value":18446744073709551615}',saved(32,HIGH),shared),
      'omit-fd-generation':(b'call(start_s,start_row,start_nextgen) {"function":"lc_put"}',b'call(start_s,start_row,start_gen) {"function":"lc_put"}',saved(32),shared),
      'close-keeps-object':(b'start_newobj:u64 = select(start_closing,start_zero,start_obj)',b'start_newobj:u64 = select(start_closing,start_obj,start_obj)',saved(3),shared),
      'close-increments-refcount':(b'fields_modified:u64 = select(fields_closing,fields_removed,fields_added)',b'fields_modified:u64 = select(fields_closing,fields_added,fields_added)',saved(3),shared),
      'reset-alias-cursor':(b'fields_newcursor:u64 = select(fields_zero_cursor,fields_zero,fields_cursor)',b'fields_newcursor:u64 = select(fields_zero_cursor,fields_zero,fields_zero)',saved(32),shared),
      'final-close-keeps-ofd':(b'fields_final:bool = compare.eq(fields_newrefs,fields_zero)',b'fields_final:bool = const() {"value":false}',saved(3),single),
      'force-cloexec':(b'call(fields_s,fields_flago,fields_clo) {"function":"lc_put"}',b'call(fields_s,fields_flago,fields_one) {"function":"lc_put"}',saved(32),shared),
      'ignore-ofd-exhaustion':(b'lifecycle_room:bool = compare.lt(lifecycle_og,lifecycle_max)',b'lifecycle_room:bool = compare.eq(lifecycle_og,lifecycle_og)',saved(32),exhausted.encode()),
      'skip-owner-validation':(b'  branch validate_good prepare(validate_q,validate_r,validate_s) internal(validate_r)',b'  jump prepare(validate_q,validate_r,validate_s)',saved(32),bytes(corrupt)),
      'write-inode-tail':(b'  jump fields(start_q,start_p,start_s)\n',b'  tail_at:usize = const() {"value":8991}\n  tail_value:u8 = const() {"value":1}\n  _ = buffer.store(start_s,tail_at,tail_value)\n  jump fields(start_q,start_p,start_s)\n',saved(32),shared),
    }


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    libc=C.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    page=mmap.PAGESIZE
    class Buffer:
        def __init__(self,data,readonly,start):
            self.size=len(data);pages=max(1,(self.size+page-1)//page);self.extent=(pages+2)*page
            self.map=mmap.mmap(-1,self.extent);self.base=C.addressof(C.c_char.from_buffer(self.map))
            self.ptr=self.base+page if start else self.base+(pages+1)*page-self.size
            assert libc.mprotect(self.base,page,0)==0
            assert libc.mprotect(self.base+(pages+1)*page,page,0)==0
            if data:C.memmove(self.ptr,data,len(data))
            if readonly:assert libc.mprotect(self.base+page,pages*page,mmap.PROT_READ)==0
        def read(self):return C.string_at(self.ptr,self.size)
        def close(self):
            assert libc.mprotect(self.base,self.extent,mmap.PROT_READ|mmap.PROT_WRITE)==0;self.map.close()
    count=0
    for start in (False,True):
        for mask,shared,nr,fd,exhaust in ((1,True,32,0,False),(3,True,3,0,False),(1,False,3,0,False),
             (255,True,32,0,False),(3,True,3,8,False),(3,True,32,HIGH,False),(3,True,32,0,True),(3,True,3,0,True)):
            state=model(mask,shared)
            if exhaust:state.ofds[0][0]=U64
            before=state.encode();answer,_=state.operate(2 if nr==3 else 1,fd);after=state.encode()
            q=saved(nr,fd);buffers=[Buffer(q,True,start),Buffer(FILL,False,start),Buffer(before,before==after,start)]
            try:
                rc=fn(*(part for b in buffers for part in (b.ptr,b.size)))
                assert rc==0 and buffers[0].read()==q and buffers[1].read()==normalized(answer) and buffers[2].read()==after
                count+=1
            finally:
                for b in buffers:b.close()
    # The owner reads inode lengths during admission, but dup/close must never
    # write inode metadata or data. Put that complete suffix on read-only pages.
    suffix_calls=0
    for mask,shared,nr,fd in ((1,True,32,0),(3,True,3,0),(1,False,3,0),(255,True,32,0),
                              (3,True,3,8),(3,False,32,1),(129,True,3,7),(128,False,32,7)):
        state=model(mask,shared);before=state.encode();answer,_=state.operate(2 if nr==3 else 1,fd)
        extent=5*page;mapping=mmap.mmap(-1,extent);base=C.addressof(C.c_char.from_buffer(mapping));ptr=base+page-768
        C.memmove(ptr,before,len(before));q=Buffer(saved(nr,fd),True,False);r=Buffer(FILL,False,False)
        assert libc.mprotect(base+page,4*page,mmap.PROT_READ)==0
        try:
            assert fn(q.ptr,128,r.ptr,96,ptr,8992)==0
            assert q.read()==saved(nr,fd) and r.read()==normalized(answer) and C.string_at(ptr,8992)==state.encode()
            suffix_calls+=1
        finally:
            assert libc.mprotect(base,extent,mmap.PROT_READ|mmap.PROT_WRITE)==0
            mapping.close();q.close();r.close()
    dead=Buffer(b'',True,False)
    try:
        for lengths in ((127,96,8992),(128,95,8992),(128,96,8991)):
            assert fn(*(part for n in lengths for part in (dead.ptr,n)))==1
        for nr in (8,HIGH|32):
            # Only the syscall-number word is readable in the declared 128-byte
            # view. Neither the remaining saved frame nor either output exists.
            q=Buffer(saved(nr)[:8],True,False)
            try:assert fn(q.ptr,128,dead.ptr,96,dead.ptr,8992)==1
            finally:q.close()
    finally:dead.close()
    return dict(exact_start_end_calls=count,read_only_inode_suffix_calls=suffix_calls,
                inaccessible_shape_preflights=3,unsupported_number_only_word0_accessible=2)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path);ap.add_argument('--output',type=Path)
    ap.add_argument('--guard-worker',type=Path);args=ap.parse_args()
    if args.guard_worker:print(json.dumps(guards(load(args.guard_worker))));return
    if not args.compiler or not args.output:ap.error('--compiler and --output required')
    compiler=args.compiler.resolve();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    sources={'owner':ROOT/'src/vfs_open_owner.hepta','dup':ROOT/'src/vfs_fd_duplicate_lowest.hepta','close':ROOT/'src/vfs_fd_final_close.hepta'}
    paths={SOURCE,Path(__file__).resolve(),ROOT/'tests/vfs_lifecycle_syscall_support.py',*sources.values(),
           ROOT/'compatibility/hia-toolchain-lock.json',compiler}
    paths|={Path(m.__file__).resolve() for m in tuple(sys.modules.values()) if getattr(m,'__file__',None) and Path(m.__file__).resolve().is_relative_to(ROOT)}
    frozen={str(p):sha(p.read_bytes()) for p in sorted(paths)}
    report=dict(schema='heptakernel.vfs-lifecycle-syscalls-native.v1',status='FAIL',inputs=frozen,source_binding=binding(),
                full_linux_acceptance='HOLD',mutants={})
    try:
        assert sha(compiler.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
        def build(data,label):
            obj=out/(label+'.o');lib=out/(label+'.so');native=compile_hia(compiler,data)
            assert native==compile_hia(compiler,data);obj.write_bytes(native)
            subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(obj)],check=True)
            assert not subprocess.check_output(['nm','-u',obj]).strip() and text_bytes(obj)==text_bytes(lib)
            return load(lib),dict(source_sha256=sha(data),object_sha256=sha(native),shared_sha256=sha(lib.read_bytes()),
                text_sha256=sha(text_bytes(obj)),text_bytes=len(text_bytes(obj)),empty_PATH_identical_compiles=2,shared_text_identical=True)
        source=SOURCE.read_bytes();fn,native=build(source,'lifecycle');functions={};originals={}
        for name,path in sources.items():functions[name],originals[name]=build(path.read_bytes(),'original-'+name)
        report.update(native=native,originals=originals,campaign=campaign(fn,functions))
        result=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--guard-worker',str(out/'lifecycle.so')],capture_output=True,text=True,timeout=60)
        assert result.returncode==0,(result.returncode,result.stderr)
        report['guards']=json.loads(result.stdout)
        for name,(old,new,q,s) in mutation_specs().items():
            assert source.count(old)==1,name
            altered=source.replace(old,new);(out/(name+'.hepta')).write_bytes(altered)
            bad,meta=build(altered,name);wanted=legacy(functions,q,FILL,s);actual=invoke(bad,q,FILL,s)
            assert actual!=wanted and meta['text_sha256']!=native['text_sha256'],name
            report['mutants'][name]=dict(status='DETECTED',native=meta,expected_answer=signed(get(wanted[1])),
                actual_answer=signed(get(actual[1])),expected_state_sha256=sha(wanted[2]),actual_state_sha256=sha(actual[2]))
        assert frozen=={str(p):sha(p.read_bytes()) for p in sorted(paths)}
        report['status']='PASS'
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],calls=report['campaign']['calls'],guards=report['guards'],mutants=len(report['mutants']),report=str(out/'report.json'))))


if __name__=='__main__':main()
