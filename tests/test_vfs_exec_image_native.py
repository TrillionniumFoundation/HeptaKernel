#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the exact kernel-profile object for pure exec admission and staging."""
import copy
import ctypes as C
import json
import mmap
from pathlib import Path
import random
import struct
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_guest_open_native import invoke,words,get,put,signed
from test_guest_pio_native import compile_subject
from guest_file_exec_scenario import elf_image,Model,encode,close_exec
from native_guest_entry import ROOT
sys.path.insert(0,str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler


def request(arg=b'alpha',argv=0x600f40,envp=0):
    page=bytearray(4096);put(page,0xf40,0x600f80 if arg is not None else 0,0)
    if arg is not None:page[0xf80:0xf80+len(arg)+1]=arg+b'\0'
    return words(0,1,argv,envp,0x600000,0x601000,0)+page


def valid_elf(data):
    if not 176<len(data)<=4096 or data[:16]!=b'\x7fELF\2\1\1'+bytes(9):return False
    h=struct.unpack_from('<HHIQQQIHHHHHH',data,16)
    if h[:3]!=(2,62,1) or not 0x4000b0<=h[3]<0x400000+len(data):return False
    if h[4:]!=(64,0,0,64,56,2,0,0,0):return False
    return (struct.unpack_from('<IIQQQQQQ',data,64)==(1,5,0,0x400000,0,len(data),4096,4096)
        and struct.unpack_from('<IIQQQQQQ',data,120)==(1,6,0,0x600000,0,0,8192,4096))


def graph(image,seed=0):
    rng=random.Random(seed);m=Model()
    for _ in range(5):
        inode=rng.choice((1,2));mode=1 if inode==1 else rng.randrange(1,4)
        m.operate(0,inode,mode,1024*rng.randrange(2),rng.randrange(2))
    for _ in range(3):m.operate(1,rng.randrange(5))
    for fd,(_,obj,_) in enumerate(m.fds):
        if obj is not None:m.operate(7,fd,rng.randrange(5000),0)
    m.inodes[0][1]=len(image);m.inodes[0][2][:]=image+bytes(4096-len(image))
    return m


def compose(fn,close,q,state):
    rc,r,after=invoke(fn,q,bytes(9024),state);assert after==state
    if rc or get(r,8):return rc,r,None
    code,release,stage=invoke(close,words(1),bytes(216),r[64:448]);assert code==0 and get(release,8)==0
    tx=words(1)+q[8:]+r[:64]+stage+r[448:]+release+bytes(64)
    rc,final,after=invoke(fn,tx,bytes(9024),state);assert after==state
    return rc,final,tx


def protected(fn,q,state):
    libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=(C.c_void_p,C.c_size_t,C.c_int)
    pages=[];args=[]
    for value,writable in ((q,False),(bytes(9024),True),(state,False)):
        size=(len(value)+4095)//4096*4096
        mapping=mmap.mmap(-1,size+8192,prot=mmap.PROT_READ|mmap.PROT_WRITE)
        anchor=(C.c_char*(size+8192)).from_buffer(mapping);addr=C.addressof(anchor)
        assert libc.mprotect(addr,4096,0)==0 and libc.mprotect(addr+4096+size,4096,0)==0
        C.memmove(addr+4096,value,len(value));pages.append((mapping,anchor,addr,size));args.extend((addr+4096,len(value)))
        if not writable:assert libc.mprotect(addr+4096,size,mmap.PROT_READ)==0
    try:
        rc=fn(*args);r=C.string_at(args[2],args[3]);assert C.string_at(args[0],args[1])==q and C.string_at(args[4],args[5])==state
        return rc,r
    finally:
        for mapping,anchor,addr,size in pages:assert libc.mprotect(addr,size+8192,mmap.PROT_READ|mmap.PROT_WRITE)==0


def main(core,kernel_directory):
    kernel_directory=Path(kernel_directory).resolve();identity=validate_compiler(kernel_directory)
    compiler=str(kernel_directory/'compiler-rebuilt-2');root=Path(__file__).resolve().parents[1]
    import os;os.chdir(root);Path('build').mkdir(exist_ok=True)
    fn,meta=compile_subject(compiler,root/'src/vfs_exec_image.hepta',Path('build/exec-native'))
    close,close_meta=compile_subject(core,root/'src/vfs_fd_exec_close.hepta',Path('build/exec-close-native'))
    image=elf_image(b'\x90'*64+b'\x0f\x0b');m=graph(image,1);state=encode(m);q=request();checks=0
    rc,r,tx=compose(fn,close,q,state);assert rc==0 and get(r,8)==0
    expected=copy.deepcopy(m);close_exec(expected)
    assert r[64:832]==expected.encode()[:768] and r[832:4928]==state[784:4880]
    assert get(r,0,8)==(0,0,1,1000,len(image),2,0x4000b0,0x601f40)
    assert get(r,4928+3904,16)==(1,0x601fc0,0,0,3,0x400040,4,56,5,2,6,4096,9,0x4000b0,0,0)
    assert r[4928+4032:4928+4038]==b'alpha\0';checks+=3
    for seed in range(80):
        model=graph(image,seed);before=encode(model);rc,plan,packet=compose(fn,close,q,before)
        close_exec(model);assert rc==0 and plan[64:832]==model.encode()[:768]
        assert before[768:]==encode(model)[768:];checks+=1
    for length in (0,1,2,62,63,64):
        code,result,_=compose(fn,close,request(b'A'*length),state)
        assert code==0 and signed(get(result,8))==(-7 if length>=64 else 0);checks+=1
    for argv,arg in ((0,b'ignored'),(0x600f40,None)):
        code,result,_=compose(fn,close,request(arg,argv),state)
        assert code==0 and get(result,8)==0 and result[4928+4032]==0;checks+=1
    for offset,value,wanted in ((16,0,0),(16,-1,-14),(24,-1,-14),(32,0,-5),(40,0,-5),(48,1,-5)):
        damaged=bytearray(q);put(damaged,offset,value);rc,result,after=invoke(fn,damaged,bytes(9024),state)
        assert signed(get(result,8))==wanted and after==state;checks+=1
    for offset,value,wanted in ((56+0xf48,0x600f80,-7),(56+0xf40,-1,-14),(56+0xf40,0x600fff,-14)):
        damaged=bytearray(q);put(damaged,offset,value)
        if value==0x600fff:damaged[-1]=65
        rc,result,after=invoke(fn,damaged,bytes(9024),state);assert signed(get(result,8))==wanted and after==state;checks+=1
    for at in range(176):
        for bit in (1,128):
            candidate=bytearray(image);candidate[at]^=bit
            changed=bytearray(state);changed[784:784+len(image)]=candidate
            rc,result,after=invoke(fn,q,bytes(9024),changed)
            assert rc==0 and signed(get(result,8))==(0 if valid_elf(candidate) else -8) and after==changed,(at,bit)
            checks+=1
    # Every captured qword, including unused file/stack bytes and release tail.
    for at in range(4152,13392,8):
        candidate=bytearray(tx);candidate[at]^=1
        rc,result,after=invoke(fn,candidate,bytes(9024),state)
        assert rc==2 and signed(get(result,8))==-5 and after==state,at;checks+=1
    for active in (0,1,2):
        before=encode(m,1,active)
        for inode in (1,2):
            for flags in (0,1,2,512,513,514,524288,1024):
                rc,result,after=invoke(fn,words(3,inode,flags),bytes(24),before)
                wanted=-26 if active==inode and flags&515 else 0
                assert rc==0 and signed(get(result,8))==wanted and after==before;checks+=1
    for inode in (0,3,(1<<64)-1):
        rc,result,after=invoke(fn,words(3,inode,2),bytes(24),state)
        assert rc==2 and signed(get(result,8))==-5 and after==state;checks+=1
    # A supervisor high alias and its low identity address must not masquerade
    # as disjoint buffers. Refusal occurs before dereferencing these sentinels.
    kernel_base=0xffff800000000000
    reply=C.create_string_buffer(b'R'*24);canonical=C.create_string_buffer(state)
    rp=C.addressof(reply);sp=C.addressof(canonical)
    for qp,rptr,sptr in ((kernel_base+0x100000,0x100008,sp),
                         (0x100000,kernel_base+0x100008,sp),
                         (kernel_base+0x100000,rp,0x100000),
                         (0x100000,rp,kernel_base+0x100000),
                         (kernel_base+0x500000,rp,sp),
                         (0x800000000000,rp,sp)):
        assert fn(qp,24,rptr,24,sptr,9024)==1
        assert reply.raw[:24]==b'R'*24 and canonical.raw[:9024]==state;checks+=1
    for mode in (1,2,3):
        model=graph(image,1)
        for row in model.ofds:
            if row[1]==0:row[3]=mode
        before=encode(model);rc,result,after=invoke(fn,q,bytes(9024),before)
        assert rc==0 and signed(get(result,8))==(0 if mode==1 else -26) and after==before;checks+=1
    for at in (8992,9000,9008,9016,384+40):
        candidate=bytearray(state);candidate[at]^=0xff
        if at==9000:put(candidate,at,0)
        rc,result,after=invoke(fn,q,bytes(9024),candidate)
        assert rc==2 and signed(get(result,8))==-5 and after==candidate;checks+=1
    for kind in ('exec','fd','ofd'):
        model=graph(image,1);before=bytearray(encode(model))
        if kind=='exec':put(before,9000,(1<<64)-1)
        elif kind=='fd':
            fd=next(i for i,row in enumerate(model.fds) if row[1] is not None and row[2]);put(before,fd*32,(1<<64)-1);put(before,256+fd*16,(1<<64)-1)
        else:
            fd=next(i for i,row in enumerate(model.fds) if row[1] is not None and row[2]);put(before,384+model.fds[fd][1]*48,(1<<64)-1)
        rc,result,after=invoke(fn,q,bytes(9024),before);assert rc==0 and signed(get(result,8))==-75 and after==before;checks+=1
    for qlen in (0,7,8,4151,4153,13455,13457):
        damaged=q[:qlen].ljust(qlen,b'Z');rc,result,after=invoke(fn,damaged,bytes(9024),state)
        assert rc in (1,2) and after==state;checks+=1
    for packet in (q,tx):
        rc,result=protected(fn,packet,state);assert rc==0 and get(result,8)==0;checks+=1
    refused=subprocess.run([core],input=(root/'src/vfs_exec_image.hepta').read_bytes(),capture_output=True,env={'PATH':''})
    assert refused.returncode!=0 and not refused.stdout;checks+=1
    report={'status':'PASS','native_checks':checks,'kernel_compiler':identity,'objects':[meta,close_meta],
            'protected_readonly_requests_and_canonical_state':2,'raw_kernel_object_loaded_in_host_for_nonprivileged_phases':True,
            'privileged_phase2':'executed only in real QEMU CPL3 caller campaign','full_linux_acceptance':'HOLD'}
    Path('build/vfs-exec-image-native.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':'PASS','native_checks':checks}))

if __name__=='__main__':main(*sys.argv[1:])
