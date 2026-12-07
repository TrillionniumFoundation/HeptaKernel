#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native register-to-owner lseek/F_GETFD, including inaccessible tails."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import get, invoke as old_invoke, signed, words
from test_guest_open_seek_native import Model, MAX_OFFSET
from test_pmm_multi_arena import compile_hia, text_bytes
from vfs_scalar_syscall_support import SOURCE, binding
from test_x86_vfs_syscall_frame import sha

U64 = (1 << 64) - 1
HIGH = 0xaabbccdd00000000
FILL = bytes([0xa5]) * 96


def saved(nr, fd=0, second=0, third=0):
    regs = [0x9192939495969798 + i for i in range(16)]
    regs[0], regs[3], regs[4], regs[5] = nr, fd, second, third
    return words(*regs)


def opened(*, cursor=0, clo=1, generation=None):
    model = Model()
    model.operate(0, 1, 3, 0, clo)
    model.operate(1, 0)
    model.ofds[0][2] = cursor
    if generation is not None:
        model.ofds[0][0] = generation
    return model


def normalized(value):
    return words(value) + bytes(88)


def invoke(fn, q, r, s):
    status, reply, state = old_invoke(fn, q, r, s)
    return status, reply, state


def load(path):
    lib = C.CDLL(str(path.resolve()))
    fn = lib.f0
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    fn._keep = lib
    return fn


def original(owner, flags, q, r, s):
    if (len(q), len(r), len(s)) != (128, 96, 8992):
        return 1, r, s
    nr, fd, a, b = (get(q, at) for at in (0, 24, 32, 40))
    if nr == 8:
        code, reply, after = old_invoke(owner, words(3,7,fd,a,b,0), FILL, s)
    elif nr == 72:
        if (a & 0xffffffff) != 1:
            return 0, normalized(-95), s
        fd &= 0xffffffff
        gen = get(s, fd * 32) if fd < 8 else 0
        code, reply, prefix = old_invoke(flags, words(0,fd,gen,0,8), FILL[:24], s[:384])
        after = prefix + s[384:]
    else:
        return 1, r, s
    answer = -5 if code else signed(get(reply,8)) if get(reply,8) else get(reply,16)
    return 0, normalized(answer), after


def directed():
    for cursor in (0,1,6,4096,1 << 32,MAX_OFFSET):
        for offset in (-(1 << 63),-7,-1,0,1,7,1 << 32,MAX_OFFSET):
            for origin in (0,1,2,3,U64,HIGH | 1):
                for fd in (0,HIGH | 1):
                    model = opened(cursor=cursor)
                    before = model.encode()
                    wanted,_ = model.operate(7,fd,offset,origin)
                    yield saved(8,fd,offset,origin), FILL, before, (0,normalized(wanted),model.encode()), 'seek-boundary'
    for generation in (U64-1,U64):
        for offset in (0,1,2,MAX_OFFSET):
            for origin in (0,1,2):
                model=opened(cursor=1,generation=generation);before=model.encode()
                wanted,_=model.operate(7,0,offset,origin)
                yield saved(8,0,offset,origin),FILL,before,(0,normalized(wanted),model.encode()),'seek-generation'
    for clo in (0,1):
        for fd in (0,1,2,7,8,U64,HIGH,HIGH | 1,HIGH | 7,HIGH | 8):
            for command in (0,1,2,U64,HIGH | 1,HIGH | 2):
                model=opened(clo=clo);before=model.encode();low=fd & 0xffffffff
                wanted=(-95 if command & 0xffffffff != 1 else -9 if low not in (0,1) else clo if low==0 else 0)
                yield saved(72,fd,command,U64),FILL,before,(0,normalized(wanted),before),'getfd-registers'
    base=opened().encode()
    for nr in (0,1,3,17,32,257,U64,8 | HIGH,72 | HIGH):
        yield saved(nr),FILL,base,(1,FILL,base),'unsupported-number'
    for which, sizes in ((0,(0,1,127,129,160)),(1,(0,1,95,97,128)),(2,(0,1,384,8991,8993))):
        for length in sizes:
            values=[saved(8,0,3),FILL,base]
            values[which]=(values[which]+bytes(length))[:length]
            yield *values,(1,values[1],values[2]),'view-shape'


def malformed():
    before=opened().encode()
    for at in (0,8,16,24,32,40,48,56,256,264,272,280,384,392,400,408,416,424,432,440,768,776,4880,4888):
        altered=bytearray(before);altered[at]^=0x80
        yield saved(8,0,3),FILL,bytes(altered),'seek-owner-corruption'
        yield saved(72,0,1),FILL,bytes(altered),'getfd-prefix-corruption'
    rng=random.Random(0x803848992)
    # Arbitrary unread tail bytes must neither affect F_GETFD nor be overwritten.
    for _ in range(64):
        altered=before[:384]+rng.randbytes(8992-384)
        yield saved(72,rng.choice((0,1,7,8,HIGH)),1),FILL,altered,'getfd-unread-tail'


def campaign(fn, owner, flags):
    counts={};calls=0
    for q,r,s,wanted,kind in directed():
        baseline=original(owner,flags,q,r,s)
        assert baseline==wanted,('independent model / original owner',kind)
        actual=invoke(fn,q,r,s)
        assert actual==wanted,(kind,tuple(map(len,(q,r,s))),actual[0],wanted[0],
                               signed(get(actual[1])) if len(actual[1])>=8 else None)
        counts[kind]=counts.get(kind,0)+1;calls+=1
    for q,r,s,kind in malformed():
        wanted=original(owner,flags,q,r,s)
        assert invoke(fn,q,r,s)==wanted,kind
        counts[kind]=counts.get(kind,0)+1;calls+=1
    return dict(calls=calls,groups=counts)


def mutation_specs():
    state=opened().encode()
    tail=state[:384]+bytes([0x71])*(8992-384)
    corrupt=bytearray(state);corrupt[256]^=0x80
    return {
      'seek-wrong-offset':(b'decode_o24:u64 = const() {"value":32}',b'decode_o24:u64 = const() {"value":40}',saved(8,0,7,0),state),
      'getfd-wrong-register':(b'saved_d24:usize = const() {"value":24}',b'saved_d24:usize = const() {"value":32}',saved(72,0,1),state),
      'getfd-stale-generation':(b'saved_gen:u64 = call(gt,saved_offset) {"function":"vf_read_table_u64"}',b'saved_gen:u64 = const() {"value":0}',saved(72,0,1),state),
      'full-width-fcntl-command':(b'flags_command__mask:u64 = const() {"value":4294967295}',b'flags_command__mask:u64 = const() {"value":18446744073709551615}',saved(72,0,HIGH | 1),state),
      'truncate-result-u32':(b'start__answer:u64 = select(start__admitted,start__selected,start__internal)',b'start__chosen:u64 = select(start__admitted,start__selected,start__internal)\n  start__mask:u64 = const() {"value":4294967295}\n  start__answer:u64 = bit.and(start__chosen,start__mask)',saved(8,0,1 << 32,0),state),
      'ignore-errno':(b'start__selected:u64 = select(start__okay,start__value,start__error)',b'start__selected:u64 = select(start__okay,start__value,start__value)',saved(72,8,1),state),
      'getfd-becomes-setfd':(b'saved_op:u64 = const() {"value":0}',b'saved_op:u64 = const() {"value":1}',saved(72,0,1),state),
      'write-state-tail':(b'block flags(flags__gq:readbuf,flags__gr:mutbuf,flags__gs:mutbuf)\n',b'block flags(flags__gq:readbuf,flags__gr:mutbuf,flags__gs:mutbuf)\n  tail_at:usize = const() {"value":8991}\n  tail_value:u8 = const() {"value":1}\n  _ = buffer.store(flags__gs,tail_at,tail_value)\n',saved(72,0,1),tail),
      'skip-seek-owner-validation':(b'  branch validate_good decode(validate_q,validate_r,validate_s) malformed(validate_r)',b'  jump decode(validate_q,validate_r,validate_s)',saved(8,0,3,0),bytes(corrupt)),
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
            assert libc.mprotect(self.base,self.extent,mmap.PROT_READ|mmap.PROT_WRITE)==0
            self.map.close()
    cases=[]
    for nr,fd,a,b in ((8,0,1 << 32,0),(8,0,0,0),(8,8,0,1),(8,0,-1,0),(72,0,1,0),(72,1,1,0),(72,8,1,0),(72,0,HIGH|1,0),(72,0,2,0)):
        model=opened();before=model.encode()
        if nr==8:wanted,_=model.operate(7,fd,a,b)
        else:wanted=-95 if a&0xffffffff!=1 else -9 if fd==8 else int(fd==0)
        cases.append((saved(nr,fd,a,b),before,normalized(wanted),model.encode()))
    count=0
    for start in (False,True):
        for q,s,r,after in cases:
            buffers=[Buffer(q,True,start),Buffer(FILL,False,start),Buffer(s,s==after,start)]
            try:
                rc=fn(*(part for v in buffers for part in (v.ptr,v.size)))
                assert rc==0 and buffers[0].read()==q and buffers[1].read()==r and buffers[2].read()==after
                count+=1
            finally:
                for v in buffers:v.close()
    # F_GETFD receives the whole-state length while only the first 384 bytes
    # are mapped. A read or write anywhere in the added tail would fault.
    mapping=mmap.mmap(-1,page*5);base=C.addressof(C.c_char.from_buffer(mapping));ptr=base+page-384
    state=opened().encode();C.memmove(ptr,state[:384],384)
    assert libc.mprotect(base,page,mmap.PROT_READ)==0
    assert libc.mprotect(base+page,page*4,0)==0
    tail_calls=0
    try:
        for fd in (0,1,HIGH,HIGH|1,7,8):
            qb=Buffer(saved(72,fd,1),True,False);rb=Buffer(FILL,False,False)
            try:
                assert fn(qb.ptr,128,rb.ptr,96,ptr,8992)==0
                expected=1 if (fd&0xffffffff)==0 else 0 if (fd&0xffffffff)==1 else -9
                assert rb.read()==normalized(expected) and C.string_at(ptr,384)==state[:384]
                tail_calls+=1
            finally:qb.close();rb.close()
        # Neither a bad FD nor an unsupported command needs any state bytes.
        for fd,command,wanted in ((8,1,-9),(0,2,-95)):
            qb=Buffer(saved(72,fd,command),True,False);rb=Buffer(FILL,False,False)
            try:
                assert fn(qb.ptr,128,rb.ptr,96,base+page,8992)==0
                assert rb.read()==normalized(wanted);tail_calls+=1
            finally:qb.close();rb.close()
        for qn,rn,sn in ((127,96,8992),(128,95,8992),(128,96,8991)):
            assert fn(base+page,qn,base+page,rn,base+page,sn)==1
    finally:
        assert libc.mprotect(base,page*5,mmap.PROT_READ|mmap.PROT_WRITE)==0
        mapping.close()
    return dict(exact_start_end_calls=count,readonly_and_inaccessible_tail_calls=tail_calls,
                inaccessible_shape_preflights=3,tail_bytes_inaccessible=8992-384)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler',type=Path);ap.add_argument('--output',type=Path)
    ap.add_argument('--guard-worker',type=Path);args=ap.parse_args()
    if args.guard_worker:
        print(json.dumps(guards(load(args.guard_worker))));return
    if not args.compiler or not args.output:ap.error('--compiler and --output required')
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);compiler=args.compiler.resolve()
    paths=[SOURCE,Path(__file__).resolve(),ROOT/'tests/vfs_scalar_syscall_support.py',
           ROOT/'src/vfs_open_owner.hepta',ROOT/'src/vfs_fd_flags_sidecar.hepta',
           ROOT/'tests/test_guest_open_native.py',ROOT/'tests/test_guest_open_seek_native.py',
           ROOT/'tests/test_guest_open_pio_native.py',ROOT/'tests/test_pmm_multi_arena.py',
           ROOT/'tests/test_x86_vfs_syscall_frame.py',ROOT/'compatibility/hia-toolchain-lock.json',compiler]
    imported={Path(module.__file__).resolve() for module in tuple(sys.modules.values())
              if getattr(module,'__file__',None) and Path(module.__file__).resolve().is_relative_to(ROOT)}
    paths+=sorted(imported-set(paths))
    frozen={str(p):sha(p.read_bytes()) for p in paths}
    report=dict(schema='heptakernel.vfs-scalar-syscalls-native.v1',status='FAIL',inputs=frozen,
                source_binding=binding(),full_linux_acceptance='HOLD',mutants={})
    try:
        assert sha(compiler.read_bytes())==json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
        def build(source,label):
            obj=out/(label+'.o');lib=out/(label+'.so');data=compile_hia(compiler,source)
            assert data==compile_hia(compiler,source);obj.write_bytes(data)
            subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','-o',str(lib),str(obj)],check=True)
            assert not subprocess.check_output(['nm','-u',obj]).strip() and text_bytes(obj)==text_bytes(lib)
            return load(lib),dict(object_sha256=sha(data),text_sha256=sha(text_bytes(obj)),
                                 text_bytes=len(text_bytes(obj)),shared_sha256=sha(lib.read_bytes()),
                                 empty_PATH_identical_compiles=2,shared_text_identical=True)
        source=SOURCE.read_bytes();fn,meta=build(source,'scalar')
        owner,owner_meta=build(paths[3].read_bytes(),'original-owner')
        flags,flags_meta=build(paths[4].read_bytes(),'original-flags')
        report.update(campaign=campaign(fn,owner,flags),native=meta,original_owner=owner_meta,original_flags=flags_meta)
        guard=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--guard-worker',str(out/'scalar.so')],capture_output=True,text=True,timeout=60)
        assert guard.returncode==0,(guard.returncode,guard.stderr)
        report['guards']=json.loads(guard.stdout)
        for name,(old,new,q,s) in mutation_specs().items():
            assert source.count(old)==1,name
            changed=source.replace(old,new);(out/(name+'.hepta')).write_bytes(changed)
            bad,record=build(changed,name);wanted=original(owner,flags,q,FILL,s)
            actual=invoke(bad,q,FILL,s)
            assert actual!=wanted and record['text_sha256']!=meta['text_sha256'],name
            report['mutants'][name]=dict(status='DETECTED',source_sha256=sha(changed),native=record,
                expected_answer=signed(get(wanted[1])),actual_answer=signed(get(actual[1])),
                state_unchanged=actual[2]==s,expected_state_sha256=sha(wanted[2]),actual_state_sha256=sha(actual[2]))
        assert frozen=={str(p):sha(p.read_bytes()) for p in paths}
        report['status']='PASS'
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],calls=report['campaign']['calls'],guards=report['guards'],mutants=len(report['mutants']),report=str(out/'report.json'))))


if __name__=='__main__':main()
