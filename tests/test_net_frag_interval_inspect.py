#!/usr/bin/env python3
"""Actual RX pre-insert diagnostic -> original run interval diagnostic."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_linux_ip6_frag_queue_preinsert as pre
import test_linux_inet_frag_interval as interval
import test_net_ip6_frag_preinsert_inspect as pred
import test_net_ipv6_find_inspect as findnet
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu

ROOT=base.ROOT
REQUEST=ROOT/"src/net_frag_interval_request.hepta"
ADAPTER=ROOT/"arch/x86_64/net_frag_interval_views.S"
PREFIXES=(None,(0,0),(43,0),(60,0),(51,1))

def fixture(qlen,flags,runs,sec):
    return struct.pack("<HBBB",qlen,flags,len(runs),sec)+b"".join(struct.pack("<II",*v) for v in runs)

SCENARIOS=[
 (1,8,0,0,[],1),             # first
 (9,8,8,0,[(0,8)],1),         # append
 (17,8,8,0,[(0,8)],1),        # tail create
 (9,8,32,0,[(0,8),(24,32)],1), # interior
 (9,8,16,0,[(0,16)],1),       # duplicate
 (1,16,16,0,[(0,8),(8,16)],1), # overlap adjacent runs
 (9,8,8,0,[(0,8)],0),         # mixed secpath
 (1,8,8,4,[(0,8)],1),         # complete prior queue
 (1,7,0,0,[],1),              # nonfinal unaligned
 (0,8,16,2,[(0,16)],1),       # final inconsistent last
 (None,8,0,0,[],1),           # no fragment
 (9,8,16,0,[(0,8),(4,16)],1), # invalid roster geometry
 (1,8,0,0,[],2),              # invalid secpath fixture ABI
 (65529,8,0,0,[],1),          # end >65535
]
FIXTURES=[fixture(q,f,r,s) for _,_,q,f,r,s in SCENARIOS]

def expected(pre_c,find_c,interval_c,frame,cap,state):
    if not 5<=len(state)<=133:return interval.ABI_BAD,b"\xa5"*cap
    r,out=pred.expected(pre_c,find_c,frame,cap,state[:3])
    if r==pre.ABI_BAD:return r,out
    out=bytearray(out);out[29]=0
    if r!=0:return r,bytes(out)
    count=state[3];sec=state[4]
    if count>16 or sec>1 or len(state)!=5+8*count:
        out[29]=2
        return interval.ABI_BAD,bytes(out)
    runs=[struct.unpack_from("<II",state,5+8*i) for i in range(count)]
    off,end=struct.unpack_from("<II",out,0)
    assert 0<=off<end<=65535
    out[29]=1
    prev=0
    for a,b in runs:
        if not prev<=a<b<=65535:return interval.ABI_BAD,bytes(out)
        prev=b
    ret,meta=interval.original(interval_c,runs,sec,off,end)
    assert (ret,meta)==interval.model(runs,sec,off,end)
    out[20:29]=meta
    return ret,bytes(out)

def prepare(d,core):
    subjects,oa=pred.prepare(d,core)
    subjects += [
        qemu.subject(d,"int-request",core,REQUEST.read_bytes(),{"f0":"frag_interval_request"}),
        qemu.subject(d,"int-primitive",core,interval.SOURCE.read_bytes(),{"f0":"linux_inet_frag_interval"}),
    ]
    a=d/"interval-view.o";ad=d/"interval-adapters.o"
    base.cmd("cc","-c","-o",str(a),str(ADAPTER))
    base.cmd("ld","-r","-o",str(ad),str(oa),str(a))
    return subjects,ad

def cases():
    for cycle in range(8):
        for i,(raw,n,qlen,flags,runs,sec) in enumerate(SCENARIOS):
            if raw is None:f=inspect.make_frame(inspect.make_ip(17,bytes(n)))
            else:f=pred.make_frame(raw,bytes(n),prefix=PREFIXES[cycle%5])
            yield f,FIXTURES[i]
    rng=random.Random(0x9122427)
    for raw in range(65536):
        idx=raw%len(SCENARIOS);_,_,q,fl,r,s=SCENARIOS[idx]
        yield pred.make_frame(raw,bytes(raw%17),prefix=PREFIXES[raw%5]),fixture(q,fl,r,s)
    for _ in range(12000):
        runs=[];start=rng.randrange(0,32)
        for j in range(rng.randrange(0,17)):
            end=min(65535,start+rng.randrange(1,257))
            if end<=start:break
            runs.append((start,end));start=end+rng.randrange(0,33)
        q=runs[-1][1] if runs else 0
        raw=rng.randrange(65536)
        state=fixture(q,rng.randrange(0,8),runs,rng.randrange(2))
        yield pred.make_frame(raw,rng.randbytes(rng.randrange(0,64)),prefix=rng.choice(PREFIXES)),state

def count_result(cnt,r,meta):
    marker=meta[29]
    if marker==0xa5:k="pre_abi_refused"
    elif marker==0:k="pre_"+("enoent" if r==pre.ENOENT else "einval" if r==pre.EINVAL else "problem")
    elif marker==2:k="builder_refused"
    else:k={0:"ok",1:"dup",2:"overlap",3:"mixed",interval.ABI_BAD:"interval_abi_refused"}[r]
    cnt[k]=cnt.get(k,0)+1

def host(d,core,pre_c,find_c,interval_c):
    subjects,adapter=prepare(d,core)
    so=d/"interval-compose.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    f=inspect.configure(lib.net_frag_interval_inspect)
    count={"vectors":0}
    for packet,control in cases():
        cap=len(packet)+4
        want=expected(pre_c,find_c,interval_c,packet,cap,control)
        got=findnet.call(f,packet,cap,control)
        assert got==want,("interval RX view",len(packet),control[:5],want[0],got[0],want[1][:30],got[1][:30])
        count["vectors"]+=1;count_result(count,*want)
    packet=pred.make_frame(1,bytes(8))
    for control in (b"",bytes(4),bytes(134)):
        assert findnet.call(f,packet,2048,control)==(interval.ABI_BAD,b"\xa5"*2048)
    return {**count,"guard_cases":3,"host_shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}},subjects,adapter

def derive():
    s=qemu.derive()
    old="    xorl %r8d,%r8d\n    xorl %r9d,%r9d\n    call net_ipv6_exthdr_inspect\n"
    new=r"""
    movl %r12d,%eax
    xorl %edx,%edx
    movl $14,%ecx
    divl %ecx
    leaq interval_fixture_ptrs(%rip),%r8
    movq (%r8,%rdx,8),%rsi
    movq %rsi,interval_fixture_ptr(%rip)
    leaq interval_fixture_lens(%rip),%r8
    movl (%r8,%rdx,4),%ecx
    movl %ecx,interval_fixture_len(%rip)
    leaq interval_fixture_copy(%rip),%rdi
    rep movsb
    movq %r13,%rdi
    shlq $11,%rdi
    addq $(DMA+0x2000),%rdi
    movq %r14,%rsi
    leaq inspect_scratch+8(%rip),%rdx
    movl $2048,%ecx
    movq interval_fixture_ptr(%rip),%r8
    movl interval_fixture_len(%rip),%r9d
    call net_frag_interval_inspect
"""
    rod=".section .rodata,\"a\",@progbits\n.balign 8\ninterval_fixture_ptrs: .quad "+",".join("interval_fixture_"+str(i) for i in range(len(FIXTURES)))+"\ninterval_fixture_lens: .long "+",".join(str(len(x)) for x in FIXTURES)+"\n"
    rod+="\n".join("interval_fixture_"+str(i)+": .byte "+",".join(str(v) for v in x) for i,x in enumerate(FIXTURES))+"\n"
    a="    movl inspect_scratch+8(%rip),%eax\n    call hex32\n"
    b=a+"".join(f"    movl inspect_scratch+{x}(%rip),%eax\n    call hex32\n" for x in (12,16,20,24,28,32,36))
    for x,y in ((old,new),("inspect_scratch+11(%rip)","inspect_scratch+40(%rip)"),("$(2064-11)","$(2064-40)"),(a,b),
        (".section .rodata,\"a\",@progbits\n",rod),
        ("inspect_result: .skip 4\n","inspect_result: .skip 4\n.balign 8\ninterval_fixture_ptr: .skip 8\ninterval_fixture_len: .skip 4\ninterval_fixture_copy: .skip 133\n"),
        ("    movl %eax,inspect_result(%rip)\n","    movl %eax,inspect_result(%rip)\n    movq interval_fixture_ptr(%rip),%rsi\n    leaq interval_fixture_copy(%rip),%rdi\n    movl interval_fixture_len(%rip),%ecx\n    repe cmpsb\n    jne fail64\n")):
        assert s.count(x)==1,x
        s=s.replace(x,y)
    return s

def traffic():
    frames=[]
    for cycle in range(18):
        for raw,n,q,f,runs,sec in SCENARIOS:
            if raw is None:frame=inspect.make_frame(inspect.make_ip(17,bytes(n)))
            else:frame=pred.make_frame(raw,bytes(n),prefix=PREFIXES[cycle%5])
            frames.append(frame)
    return frames

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);pre_c,_=pre.build_oracle(a.linux_source,d);find_c,_=find.build_oracle(a.linux_source,d);int_c,isha=interval.build_oracle(a.linux_source,d)
        h,subjects,adapter=host(d,core,pre_c,find_c,int_c)
        for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
        queue=qemu.subject(d,"int-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
        observer=d/"int-observer.S";observer.write_text(derive())
        frames=traffic();img,digest=qemu.build(d,observer,adapter,[queue,*subjects],len(frames))
        idx=0;count={}
        def compare(o,frame,cap,state):
            nonlocal idx
            r,out=expected(pre_c,find_c,int_c,frame,cap,FIXTURES[idx%len(FIXTURES)]);idx+=1
            count_result(count,r,out)
            return r,out
        result=qemu.execute(a.qemu.resolve(),img,frames,pre_c,expected_fn=compare,meta_words=8)
        assert idx==len(frames)
        assert all(count.get(k,0)>0 for k in ("ok","dup","overlap","mixed","pre_enoent","pre_einval","pre_problem","pre_abi_refused","builder_refused","interval_abi_refused"))
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            other,sha=qemu.build(d,observer,adapter,[queue,*subjects],1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),other,frames[:1],pre_c,error=True,expected_fn=compare,meta_words=8),"image_sha256":sha}
        print(json.dumps({"host":h,"qemu_e1000":{**result,**count,"image_sha256":digest,"derived_observer_sha256":base.sha(observer.read_bytes()),"descriptor_controls":controls},"request_source_sha256":base.sha(REQUEST.read_bytes()),"original_interval_extraction_sha256":isha,"no_real_queue_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
