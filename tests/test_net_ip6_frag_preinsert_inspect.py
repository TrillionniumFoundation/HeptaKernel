#!/usr/bin/env python3
"""Actual admitted fragment-range diagnostic, synthetic queue scalar state only."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_linux_ip6_frag_queue_preinsert as frag
import test_net_ipv6_find_inspect as findnet
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu

ROOT=base.ROOT
REQUEST=ROOT/"src/net_ip6_frag_preinsert_request.hepta"
ADAPTER=ROOT/"arch/x86_64/net_ip6_frag_preinsert_views.S"
QLEN=(0,8,64,65535)

def fixture(i):
    return struct.pack("<HB",QLEN[i&3],i&7)

def expected(preinsert,finder,frame,cap,control):
    if len(control)!=3:return frag.ABI_BAD,b"\xa5"*cap
    end=inspect.admitted(frame,cap,0)
    if end is None:return frag.ABI_BAD,b"\xa5"*cap
    p=frame[14:end]
    r,meta=find.original(finder,p,0,44,0,0)
    off=int.from_bytes(meta[:4],"little")
    declared=int.from_bytes(p[4:6],"big")
    if r!=44 or not 40<=off<=65564 or off%4 or off+8>len(p) or p[0]>>4!=6 or declared==0 or 40+declared>len(p) or off+8>40+declared:
        return frag.ABI_BAD,b"\xa5"*cap
    qlen,flags=struct.unpack("<HB",control)
    raw=int.from_bytes(p[off+2:off+4],"big")
    ret,out=frag.original(preinsert,declared,off,raw,qlen,flags)
    return ret,out+b"\xa5"*(cap-20)

def make_frame(raw,data,*,prefix=None,finaltype=17,declared=None):
    f=bytes((finaltype,0))+struct.pack("!HI",raw,0x12345678)+data
    if prefix is None:p=inspect.make_ip(44,f,declared=declared)
    else:
        typ,hlen=prefix
        size=(hlen+2)*4 if typ==51 else (hlen+1)*8
        ext=bytes((44,hlen))+bytes(size-2)
        p=inspect.make_ip(typ,ext+f,declared=declared)
    return inspect.make_frame(p)

def prepare(d,core):
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    inputs=(
      ("pre-admit",inspect.ADMIT.read_bytes(),"eth_admit"),
      ("pre-find",findnet.RAW.read_bytes(),"ipv6_find_hdr_datagram"),
      ("pre-request",REQUEST.read_bytes(),"ip6_frag_preinsert_request"),
      ("pre-scalar",frag.SOURCE.read_bytes(),"linux_ip6_frag_queue_preinsert"),
    )
    subjects=[qemu.subject(d,name,core,s,{"f0":sym}) for name,s,sym in inputs]
    adapter=d/"pre-views.o";base.cmd("cc","-c","-o",str(adapter),str(ADAPTER))
    return subjects,adapter

def cases():
    prefixes=(None,(0,0),(43,0),(60,0),(51,1))
    for raw in range(65536):
        prefix=prefixes[raw%len(prefixes)]
        data=bytes(raw%17)
        yield make_frame(raw,data,prefix=prefix),struct.pack("<HB",(0,8,64,65535)[raw%4],raw%256)
    for raw in (0,1,2,4,6,8,9,65528,65529,65535):
        for prefix in prefixes:
            for n in range(17):
                for qlen in QLEN:
                    for flags in (0,1,2,3,4,255):
                        yield make_frame(raw,bytes(n),prefix=prefix),struct.pack("<HB",qlen,flags)
    for nh in (0,43,44,51,59,60,17):
        for n in range(0,16):
            yield inspect.make_frame(inspect.make_ip(nh,bytes(n),padding=b"\0"*8)),fixture(n)
    # Fragment header can be found on first four bytes but full pull must fit.
    for n in range(0,8):
        ext=bytes((44,0))+bytes(6)
        p=inspect.make_ip(0,ext+bytes(n),declared=8+n)
        yield inspect.make_frame(p),fixture(n)
    rng=random.Random(0x9122425)
    for _ in range(5000):
        raw=rng.randrange(65536);qlen=rng.randrange(65536);flags=rng.randrange(256)
        yield make_frame(raw,rng.randbytes(rng.randrange(0,128)),prefix=rng.choice(prefixes)),struct.pack("<HB",qlen,flags)

def host(d,core,preinsert,finder):
    subjects,adapter=prepare(d,core)
    so=d/"pre-compose.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    f=inspect.configure(lib.net_ip6_frag_preinsert_inspect)
    count={"vectors":0,"continue":0,"enoent":0,"einval":0,"problem":0,"abi_refused":0}
    for frame,control in cases():
        cap=len(frame)+4
        want=expected(preinsert,finder,frame,cap,control)
        got=findnet.call(f,frame,cap,control)
        assert got==want,("preinsert frame",len(frame),control,want[0],got[0],want[1][:20],got[1][:20])
        count["vectors"]+=1
        k={0:"continue",frag.ENOENT:"enoent",frag.EINVAL:"einval",frag.PROBLEM:"problem",frag.ABI_BAD:"abi_refused"}[want[0]]
        count[k]+=1
    frame=make_frame(1,bytes(8))
    for command in (b"",bytes(2),bytes(4)):
        assert findnet.call(f,frame,2048,command)==(frag.ABI_BAD,b"\xa5"*2048)
    for cap in (0,19,20,61):
        assert findnet.call(f,frame,cap,fixture(0))==(frag.ABI_BAD,b"\xa5"*cap)
    return {**count,"guard_cases":7,"host_shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}},subjects,adapter

def derive():
    s=qemu.derive()
    old="    xorl %r8d,%r8d\n    xorl %r9d,%r9d\n    call net_ipv6_exthdr_inspect\n"
    new=r"""
    movl %r12d,%eax
    andl $3,%eax
    leaq pre_lengths(%rip),%r8
    movw (%r8,%rax,2),%cx
    movw %cx,pre_fixture(%rip)
    movl %r12d,%eax
    andl $7,%eax
    movb %al,pre_fixture+2(%rip)
    movl $2048,%ecx
    leaq pre_fixture(%rip),%r8
    movl $3,%r9d
    call net_ip6_frag_preinsert_inspect
"""
    a="    movl inspect_scratch+8(%rip),%eax\n    call hex32\n"
    b=a+ "".join(f"    movl inspect_scratch+{x}(%rip),%eax\n    call hex32\n" for x in (12,16,20,24))
    for x,y in ((old,new),("inspect_scratch+11(%rip)","inspect_scratch+28(%rip)"),("$(2064-11)","$(2064-28)"),(a,b),
                (".section .rodata,\"a\",@progbits\n",".section .rodata,\"a\",@progbits\n.balign 2\npre_lengths: .word 0,8,64,65535\n"),
                ("inspect_result: .skip 4\n","inspect_result: .skip 4\npre_fixture: .skip 3\n"),
                ("    movl %eax,inspect_result(%rip)\n","    movl %eax,inspect_result(%rip)\n    movl %r12d,%eax\n    andl $3,%eax\n    leaq pre_lengths(%rip),%r8\n    movw (%r8,%rax,2),%cx\n    cmpw %cx,pre_fixture(%rip)\n    jne fail64\n    movl %r12d,%eax\n    andl $7,%eax\n    cmpb %al,pre_fixture+2(%rip)\n    jne fail64\n")):
        assert s.count(x)==1,x
        s=s.replace(x,y)
    return s

def traffic():
    frames=qemu.traffic()
    prefixes=(None,(0,0),(43,0),(60,0),(51,1))
    for raw in (0,1,2,4,6,8,9,65528,65529,65535):
        for prefix in prefixes:
            for n in (0,1,7,8,16):
                frames.append(make_frame(raw,bytes(n),prefix=prefix))
    return frames

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);preinsert,csha=frag.build_oracle(a.linux_source,d);finder,_=find.build_oracle(a.linux_source,d)
        h,subjects,adapter=host(d,core,preinsert,finder)
        for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
        queue=qemu.subject(d,"preinsert-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
        observer=d/"preinsert-observer.S";observer.write_text(derive())
        frames=traffic();img,digest=qemu.build(d,observer,adapter,[queue,*subjects],len(frames))
        idx=0;counts={"continue":0,"enoent":0,"einval":0,"problem":0,"abi_refused":0}
        def compare(o,frame,cap,state):
            nonlocal idx
            r,meta=expected(o,finder,frame,cap,fixture(idx));idx+=1
            counts[{0:"continue",frag.ENOENT:"enoent",frag.EINVAL:"einval",frag.PROBLEM:"problem",frag.ABI_BAD:"abi_refused"}[r]]+=1
            return r,meta
        normal=qemu.execute(a.qemu.resolve(),img,frames,preinsert,expected_fn=compare,meta_words=5)
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            other,sha=qemu.build(d,observer,adapter,[queue,*subjects],1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),other,frames[:1],preinsert,error=True,expected_fn=compare,meta_words=5),"image_sha256":sha}
        print(json.dumps({"host":h,"qemu_e1000":{**normal,**counts,"image_sha256":digest,"derived_observer_sha256":base.sha(observer.read_bytes()),"descriptor_controls":controls},"request_source_sha256":base.sha(REQUEST.read_bytes()),"original_extraction_sha256":csha,"no_real_queue_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
