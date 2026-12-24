#!/usr/bin/env python3
"""Actual Ethernet capture linear skb, fragment transport truncation diagnostic."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6frag_thdr_truncated as frag
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu

ROOT=base.ROOT
RAW=ROOT/"src/net_ipv6frag_truncated_input.hepta"
ADAPTER=ROOT/"arch/x86_64/net_ipv6frag_truncated_views.S"

def raw_expected(oracle,p,cap):
    if not 40<=len(p)<=65575:return frag.ABI_BAD,b"\xa5"*cap
    # Diagnostic skb's length is actual capture, NOT the IPv6 declared field.
    return frag.original(oracle,p,40,p[6]),b"\xa5"*cap

def expected(oracle,frame,cap,state):
    if inspect.admitted(frame,cap,state) is None:return frag.ABI_BAD,b"\xa5"*cap
    return raw_expected(oracle,frame[14:],cap)

def prepare(d,core):
    src=RAW.read_bytes();old=frag.SOURCE.read_bytes()
    suffix=old.split(b"block loop(",1)[1]
    suffix=suffix.replace(b'prefix:u64 = const() {"value":5}',b'prefix:u64 = const() {"value":0}').replace(b'block reject()\n  invalid:u64 = const() {"value":72057594037927936}\n  ret(invalid)\n',b"")
    assert src.split(b"block loop(",1)[1]==suffix
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    subjects=[
      qemu.subject(d,"truncated-admit",core,inspect.ADMIT.read_bytes(),{"f0":"eth_admit"}),
      qemu.subject(d,"truncated-raw",core,src,{"f0":"ipv6frag_truncated_datagram"}),
    ]
    adapter=d/"truncated-view.o";base.cmd("cc","-c","-o",str(adapter),str(ADAPTER))
    return subjects,adapter

def host(d,core,oracle):
    subjects,adapter=prepare(d,core)
    so=d/"truncated-compose.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    raw=inspect.configure(lib.ipv6frag_truncated_datagram)
    frame=inspect.configure(lib.net_ipv6_frag_truncated_inspect)
    count={"raw":0,"raw_true":0,"composed":0,"composed_true":0,"composed_abi_refused":0}
    for i,(body,start,nh) in enumerate(frag.cases()):
        if start!=0 or len(body)>65535:continue
        p=inspect.make_ip(nh,body,declared=(8 if len(body)>=8 and i%3==0 else None))
        want=raw_expected(oracle,p,3)
        assert inspect.call(raw,p,3)==want,("raw capture",i,len(p),want[0])
        count["raw"]+=1;count["raw_true"]+=want[0]==1
        if i%16==0 and len(p)<=1504:
            f=inspect.make_frame(p)
            w=expected(oracle,f,len(f)+8,0)
            assert inspect.call(frame,f,len(f)+8)==w,("frame capture",i,len(f),w[0])
            count["composed"]+=1;count["composed_true"]+=w[0]==1;count["composed_abi_refused"]+=w[0]==frag.ABI_BAD
    for n in range(40):
        assert inspect.call(raw,bytes(n),3)==(frag.ABI_BAD,b"\xa5"*3)
    p=inspect.make_frame(inspect.make_ip(6,bytes(8)))
    for cap,state in ((0,0),(61,0),(62,1),(62,8)):
        assert inspect.call(frame,p,cap,state)==(frag.ABI_BAD,b"\xa5"*cap)
    return {**count,"guard_cases":44,"host_shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}},subjects,adapter

def derive():
    s=qemu.derive()
    a="call net_ipv6_exthdr_inspect";assert s.count(a)==1
    s=s.replace(a,"call net_ipv6_frag_truncated_inspect")
    a="leaq inspect_scratch+11(%rip),%rdi\n    movl $(2064-11),%ecx\n    repe scasb"
    assert s.count(a)==1
    return s.replace(a,"leaq inspect_scratch(%rip),%rdi\n    movl $258,%ecx\n    repe scasq")

def traffic():
    frames=qemu.traffic()
    for nh,needed in ((6,20),(17,8),(58,8),(50,1)):
        for flags in (0,1,2,4,6,8,9,65535):
            for n in (0,max(0,needed-1),needed,needed+1):
                body=bytes((nh,0))+struct.pack("!H",flags)+bytes(4+n)
                # With identical underlying actual bytes, different IPv6
                # declaration may legally leave capture padding in this
                # diagnostic. It must not change original length criterion.
                frames.append(inspect.make_frame(inspect.make_ip(44,body)))
                frames.append(inspect.make_frame(inspect.make_ip(44,body,declared=8)))
    return frames

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=frag.build_oracle(a.linux_source,d)
        h,subjects,adapter=host(d,core,oracle)
        for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
        queue=qemu.subject(d,"truncated-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
        fixture=d/"truncated-observer.S";fixture.write_text(derive())
        frames=traffic();image,digest=qemu.build(d,fixture,adapter,[queue,*subjects],len(frames))
        result=qemu.execute(a.qemu.resolve(),image,frames,oracle,expected_fn=expected,meta_words=1)
        counts={"true":0,"false":0,"abi_refused":0}
        for f in frames:
            r,_=expected(oracle,f,2048,0)
            counts["true" if r==1 else "false" if r==0 else "abi_refused"]+=1
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            img,sha=qemu.build(d,fixture,adapter,[queue,*subjects],1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),img,frames[:1],oracle,error=True,expected_fn=expected,meta_words=1),"image_sha256":sha}
        print(json.dumps({"host":h,"qemu_e1000":{**result,**counts,"image_sha256":digest,"derived_observer_sha256":base.sha(fixture.read_bytes()),"descriptor_controls":controls},"source_sha256":base.sha(RAW.read_bytes()),"original_extraction_sha256":csha,"no_reassembly_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
