#!/usr/bin/env python3
"""Actual emulated e1000 DMA capture, original-C fragment receive prefix only."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_linux_ipv6_frag_rcv_prefix as rcv
import test_net_ipv6_find_inspect as findnet
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu
import test_net_ip6_frag_preinsert_inspect as pred
import test_net_ipv6frag_truncated_inspect as trunc

ROOT=base.ROOT
ADAPTER=ROOT/"arch/x86_64/net_ipv6_frag_rcv_prefix_views.S"

def fixture(i):return struct.pack("<HHH",(16 if i%7==0 else 0)|(i&15),i&65535,(i*257)&65535)

def expected(oracle,finder,frame,cap,control,trimmed=False):
    if len(control)!=6:return rcv.BAD,b"\xa5"*cap
    end=inspect.admitted(frame,cap,0)
    if end is None:return rcv.BAD,b"\xa5"*cap
    p=frame[14:end]
    ret,meta=find.original(finder,p,0,44,0,0)
    if ret!=44:return rcv.BAD,b"\xa5"*cap
    off=int.from_bytes(meta[:4],"little")
    if not 40<=off<=65535:return rcv.BAD,b"\xa5"*cap
    r,m=rcv.original(oracle,p if trimmed else frame[14:],struct.pack("<H",off)+control)
    return r,m+b"\xa5"*(cap-20)

def prepare(d,core):
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    specs=(("rcv-admit",inspect.ADMIT,"eth_admit"),("rcv-find",findnet.RAW,"ipv6_find_hdr_datagram"),("rcv-prefix",rcv.SOURCE,"linux_ipv6_frag_rcv_prefix"))
    subjects=[qemu.subject(d,label,core,path.read_bytes(),{"f0":sym}) for label,path,sym in specs]
    adapter=d/"rcv-views.o";base.cmd("cc","-c","-o",str(adapter),str(ADAPTER))
    return subjects,adapter

def count_record(count,want):
    r,v=want
    if r==rcv.BAD:k="refused"
    elif r==1:k="atomic"
    elif r==0:k="continue"
    elif not v[8]:k="prior_fragmented"
    elif not v[17]:k="zero_payload"
    elif v[16]:k="truncated"
    else:k="short_pull"
    count[k]+=1

def blank():return {k:0 for k in ("atomic","continue","refused","prior_fragmented","zero_payload","short_pull","truncated","capture_vs_trimmed")}

def traffic():
    frames=pred.traffic()+trunc.traffic()
    # Actual admission may pass an extension whose next-header names a
    # Fragment header but only a four-to-seven-byte Fragment prefix is present.
    for n in range(4,8):
        for padding in (0,1,4,8):
            body=bytes((44,0))+bytes(6)+bytes((17,0,0,1))+bytes(n-4)
            p=inspect.make_ip(0,body,declared=len(body),padding=bytes(padding))
            frames.append(inspect.make_frame(p))
    return frames

def host(d,core,oracle,finder):
    subjects,adapter=prepare(d,core)
    so=d/"rcv-compose.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    f=inspect.configure(lib.net_ipv6_frag_rcv_prefix_inspect)
    count=blank()
    for i,frame in enumerate([*traffic(),*(f for f,_ in pred.cases())]):
        cap=len(frame)+8;control=fixture(i)
        want=expected(oracle,finder,frame,cap,control)
        got=findnet.call(f,frame,cap,control)
        assert got==want,("rcv frame",i,len(frame),want,got)
        count_record(count,want)
        count["capture_vs_trimmed"]+=want!=expected(oracle,finder,frame,cap,control,trimmed=True)
    guards=0
    frame=pred.make_frame(0,bytes(8))
    for s in (bytes(0),bytes(5),bytes(7)):
        assert findnet.call(f,frame,2048,s)==(rcv.BAD,b"\xa5"*2048);guards+=1
    for cap in (0,19,20,61):
        assert findnet.call(f,frame,cap,fixture(1))==(rcv.BAD,b"\xa5"*cap);guards+=1
    return {**count,"guard_cases":guards,"host_shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}},subjects,adapter

def derive():
    s=qemu.derive()
    old="    xorl %r8d,%r8d\n    xorl %r9d,%r9d\n    call net_ipv6_exthdr_inspect\n"
    # index%7 using division clobbers rdx (output pointer), restore it.
    new="""    movl %r12d,%eax
    xorl %edx,%edx
    movl $7,%ecx
    divl %ecx
    movl %r12d,%eax
    andl $15,%eax
    testl %edx,%edx
    jnz 77f
    orl $16,%eax
77:
    movw %ax,rcv_fixture(%rip)
    movw %r12w,rcv_fixture+2(%rip)
    movl %r12d,%eax
    imull $257,%eax
    movw %ax,rcv_fixture+4(%rip)
    leaq inspect_scratch+8(%rip),%rdx
    movl $2048,%ecx
    leaq rcv_fixture(%rip),%r8
    movl $6,%r9d
    call net_ipv6_frag_rcv_prefix_inspect
"""
    a="    movl inspect_scratch+8(%rip),%eax\n    call hex32\n"
    b=a+"".join(f"    movl inspect_scratch+{x}(%rip),%eax\n    call hex32\n" for x in range(12,28,4))
    verify="""    movl %eax,inspect_result(%rip)
    movl %r12d,%eax
    xorl %edx,%edx
    movl $7,%ecx
    divl %ecx
    movl %r12d,%eax
    andl $15,%eax
    testl %edx,%edx
    jnz 78f
    orl $16,%eax
78:
    cmpw %ax,rcv_fixture(%rip)
    jne fail64
    cmpw %r12w,rcv_fixture+2(%rip)
    jne fail64
    movl %r12d,%eax
    imull $257,%eax
    cmpw %ax,rcv_fixture+4(%rip)
    jne fail64
"""
    for x,y in ((old,new),("inspect_scratch+11(%rip)","inspect_scratch+28(%rip)"),("$(2064-11)","$(2064-28)"),(a,b),
                ("inspect_result: .skip 4\n","inspect_result: .skip 4\nrcv_fixture: .skip 6\n"),
                ("    movl %eax,inspect_result(%rip)\n",verify)):
        assert s.count(x)==1,x
        s=s.replace(x,y)
    return s

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=rcv.build_oracle(a.linux_source,d);finder,_=find.build_oracle(a.linux_source,d)
        h,subjects,adapter=host(d,core,oracle,finder)
        for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
        queue=qemu.subject(d,"rcv-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
        observer=d/"rcv-observer.S";observer.write_text(derive())
        frames=traffic();img,digest=qemu.build(d,observer,adapter,[queue,*subjects],len(frames))
        idx=0;counts=blank()
        def compare(o,frame,cap,state):
            nonlocal idx
            control=fixture(idx);idx+=1
            result=expected(o,finder,frame,cap,control);count_record(counts,result)
            counts["capture_vs_trimmed"]+=result!=expected(o,finder,frame,cap,control,trimmed=True)
            return result
        normal=qemu.execute(a.qemu.resolve(),img,frames,oracle,expected_fn=compare,meta_words=5)
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            other,sha=qemu.build(d,observer,adapter,[queue,*subjects],1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),other,frames[:1],oracle,error=True,expected_fn=compare,meta_words=5),"image_sha256":sha}
        print(json.dumps({"host":h,"qemu_e1000":{**normal,**counts,"image_sha256":digest,"derived_observer_sha256":base.sha(observer.read_bytes()),"descriptor_controls":controls},"original_extraction_sha256":csha,"actual_capture_not_trimmed_skb":True,"no_real_icmp_or_queue":True},sort_keys=True))
if __name__=="__main__":main()
