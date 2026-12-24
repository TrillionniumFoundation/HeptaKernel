#!/usr/bin/env python3
"""Pure key/ECN diagnostic via real admitted receive frame; no queue or TX."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_linux_ipv6_frag_key_ecn as key
import test_net_ipv6_find_inspect as findnet
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu
import test_net_ip6_frag_preinsert_inspect as pred

ROOT=base.ROOT
REQUEST=ROOT/"src/net_ipv6_frag_key_ecn_request.hepta"
ADAPTER=ROOT/"arch/x86_64/net_ipv6_frag_key_ecn_views.S"
BAD=key.ABI_BAD

def fixture(i):return struct.pack("<IB",(i*257)&0xffffffff,i&15)

def request(p,off,control):
    if len(control)!=5 or control[4]>15 or not 48<=len(p)<=65575:return None
    n=int.from_bytes(p[4:6],"big")
    if p[0]>>4!=6 or n==0 or 40+n>len(p) or not 40<=off<=65564 or off%4 or off+8>40+n:return None
    return bytes(p[8:40]+p[off+4:off+8]+control[:4]+p[:2]+control[4:])

def expected(oracle,finder,frame,cap,control):
    if len(control)!=5:return BAD,b"\xa5"*cap
    end=inspect.admitted(frame,cap,0)
    if end is None:return BAD,b"\xa5"*cap
    p=frame[14:end]
    ret,meta=find.original(finder,p,0,44,0,0)
    req=request(p,int.from_bytes(meta[:4],"little"),control) if ret==44 else None
    if req is None:return BAD,b"\xa5"*cap
    return 0,key.original(oracle,req)+b"\xa5"*(cap-52)

def vary(frame,index,rng,wrong=False):
    a=bytearray(frame)
    if len(a)>=54:
        a[14]=0x60|((index>>4)&15)
        a[15]=index&255
        a[22:38]=rng.randbytes(16)
        if wrong:a[38:54]=bytes.fromhex("ff020000000000000000000000000001")
    return bytes(a)

def prepare(d,core):
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    specs=(("key-admit",inspect.ADMIT,"eth_admit"),("key-find",findnet.RAW,"ipv6_find_hdr_datagram"),
           ("key-request",REQUEST,"ip6_frag_key_ecn_request"),("key-compute",key.SOURCE,"linux_ipv6_frag_key_ecn"))
    subjects=[qemu.subject(d,label,core,path.read_bytes(),{"f0":sym}) for label,path,sym in specs]
    adapter=d/"key-views.o";base.cmd("cc","-c","-o",str(adapter),str(ADAPTER))
    return subjects,adapter

def host(d,core,oracle,finder):
    subjects,adapter=prepare(d,core)
    so=d/"key-compose.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    builder=inspect.configure(lib.ip6_frag_key_ecn_request)
    kernel=inspect.configure(lib.linux_ipv6_frag_key_ecn)
    f=inspect.configure(lib.net_ipv6_frag_key_ecn_inspect)
    rng=random.Random(0x9122430)
    raw_count=0;preserved=0
    for prefix in range(65536):
        frame=pred.make_frame(prefix,bytes(prefix%17),prefix=(None,(0,0),(43,0),(60,0),(51,1))[prefix%5])
        p=bytearray(vary(frame,prefix,rng)[14:])
        p[24:40]=prefix.to_bytes(2,"big")+rng.randbytes(14)
        ret,meta=find.original(finder,bytes(p),0,44,0,0);assert ret==44
        off=int.from_bytes(meta[:4],"little")
        p[off+4:off+8]=rng.randbytes(4)
        control=struct.pack("<IB",0xffffffff if prefix%7==0 else prefix+1,prefix%16)
        req=request(p,off,control);assert req is not None
        got=findnet.call(builder,bytes(p),43,struct.pack("<I",off)+control)
        assert got==(0,req),(prefix,off)
        want=key.original(oracle,req)
        assert findnet.call(kernel,req,52,b"")== (0,want)
        raw_count+=1;preserved+=want[40:44]!=bytes(4)
    count={"frames":0,"passed":0,"refused":0,"ecn_drop":0,"ecn_ce":0,"ecn_zero":0}
    for i,(frame,_) in enumerate(pred.cases()):
        frame=vary(frame,i,rng,wrong=i%97==0)
        control=fixture(i)
        cap=len(frame)+4
        want=expected(oracle,finder,frame,cap,control)
        got=findnet.call(f,frame,cap,control)
        assert got==want,("frame",i,len(frame),got[0],want[0])
        count["frames"]+=1
        count["passed" if want[0]==0 else "refused"]+=1
        if want[0]==0:
            assert want[1][40:44]==bytes(4)
            for val,cat in ((255,"ecn_drop"),(3,"ecn_ce"),(0,"ecn_zero")):count[cat]+=want[1][50]==val
    p=pred.make_frame(0,bytes(8))[14:]
    guards=0
    for off in (0,39,41,len(p)-4,65565,0xffffffff):
        assert findnet.call(builder,p,43,struct.pack("<I",off)+fixture(0))==(BAD,b"\xa5"*43);guards+=1
    for cap in range(43):
        assert findnet.call(builder,p,cap,struct.pack("<I",40)+fixture(0))==(BAD,b"\xa5"*cap);guards+=1
    for control in (b"",bytes(4),bytes(6),bytes(4)+b"\x10",bytes(4)+b"\xff"):
        assert findnet.call(f,pred.make_frame(0,bytes(8)),2048,control)==(BAD,b"\xa5"*2048);guards+=1
    return {**count,"raw_vectors":raw_count,"raw_iif_preserved":preserved,"guard_cases":guards,"host_shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}},subjects,adapter

def derive():
    s=qemu.derive()
    old="    xorl %r8d,%r8d\n    xorl %r9d,%r9d\n    call net_ipv6_exthdr_inspect\n"
    new="""    movl %r12d,%eax
    imull $257,%eax
    movl %eax,key_fixture(%rip)
    movl %r12d,%eax
    andl $15,%eax
    movb %al,key_fixture+4(%rip)
    leaq key_fixture(%rip),%r8
    movl $5,%r9d
    call net_ipv6_frag_key_ecn_inspect
"""
    a="    movl inspect_scratch+8(%rip),%eax\n    call hex32\n"
    b=a+"".join(f"    movl inspect_scratch+{x}(%rip),%eax\n    call hex32\n" for x in range(12,60,4))
    for x,y in ((old,new),("inspect_scratch+11(%rip)","inspect_scratch+60(%rip)"),("$(2064-11)","$(2064-60)"),(a,b),
                ("inspect_result: .skip 4\n","inspect_result: .skip 4\nkey_fixture: .skip 5\n"),
                ("    movl %eax,inspect_result(%rip)\n","""    movl %eax,inspect_result(%rip)
    movl %r12d,%eax
    imull $257,%eax
    cmpl %eax,key_fixture(%rip)
    jne fail64
    movl %r12d,%eax
    andl $15,%eax
    cmpb %al,key_fixture+4(%rip)
    jne fail64
""")):
        assert s.count(x)==1,x
        s=s.replace(x,y)
    return s

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=key.build_oracle(a.linux_source,d);finder,_=find.build_oracle(a.linux_source,d)
        h,subjects,adapter=host(d,core,oracle,finder)
        for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
        queue=qemu.subject(d,"key-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
        observer=d/"key-observer.S";observer.write_text(derive())
        rng=random.Random(0x9122431)
        frames=[]
        for i,f in enumerate(pred.traffic()):
            v=bytearray(vary(f,i,rng,wrong=i%23==0))
            if len(v)>=62:
                r,meta=find.original(finder,bytes(v[14:]),0,44,0,0)
                off=14+int.from_bytes(meta[:4],"little")
                if r==44 and off+8<=len(v):v[off+4:off+8]=rng.randbytes(4)
            frames.append(bytes(v))
        img,digest=qemu.build(d,observer,adapter,[queue,*subjects],len(frames))
        idx=0;counts={"passed":0,"refused":0,"ecn_drop":0,"ecn_ce":0,"ecn_zero":0}
        def compare(o,frame,cap,state):
            nonlocal idx
            r,meta=expected(o,finder,frame,cap,fixture(idx));idx+=1
            counts["passed" if r==0 else "refused"]+=1
            if r==0:
                assert meta[40:44]==bytes(4)
                for val,cat in ((255,"ecn_drop"),(3,"ecn_ce"),(0,"ecn_zero")):counts[cat]+=meta[50]==val
            return r,meta
        normal=qemu.execute(a.qemu.resolve(),img,frames,oracle,expected_fn=compare,meta_words=13)
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            other,sha=qemu.build(d,observer,adapter,[queue,*subjects],1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),other,frames[:1],oracle,error=True,expected_fn=compare,meta_words=13),"image_sha256":sha}
        print(json.dumps({"host":h,"qemu_e1000":{**normal,**counts,"image_sha256":digest,"derived_observer_sha256":base.sha(observer.read_bytes()),"descriptor_controls":controls},"request_source_sha256":base.sha(REQUEST.read_bytes()),"original_extraction_sha256":csha,"fixed_local_unicast_only":True,"no_actual_queue_lookup_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
