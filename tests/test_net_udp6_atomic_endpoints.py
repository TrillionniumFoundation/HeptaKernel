#!/usr/bin/env python3
"""Atomic UDP payload stays unchanged through actual dual endpoint FIFO."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_ext_dispatch as dispatch
import test_net_ipv6_exthdr_qemu as qemu
import test_net_udp6_owned_receive as owner
import test_net_udp6_fifo as fifo
import test_net_udp6_endpoints as endpoint
import test_ipv6_atomic_udp_input as atomic

ROOT=base.ROOT
PUBLISH=ROOT/"src/net_udp6_atomic_owned_publish.hepta"
ROUTE=ROOT/"src/net_udp6_atomic_endpoint_route.hepta"
ADAPTERS=[
    atomic.ADAPTER,
    ROOT/"arch/x86_64/net_udp6_atomic_owned_receive.S",
    ROOT/"arch/x86_64/net_udp6_fifo_atomic_views.S",
    ROOT/"arch/x86_64/net_udp6_endpoint_atomic_views.S",
]

class Reference(endpoint.Reference):
    def receive_atomic(self,frame,skip,find_oracle):
        r,meta=atomic.composed_expected(skip,find_oracle,frame,2048)
        if r in (base.ABI_BAD,base.C_BAD):return owner.BAD
        typ=meta[7]
        assert typ in (0,1)
        off=70 if typ==1 else 62
        n=r>>16;assert r&65535==off-14
        ports=frame[off-8:off-4]
        port=int.from_bytes(ports[2:4],"big")
        if port==0 or port not in self.ports:return endpoint.MISSING
        i=self.ports.index(port);q=self.queues[i]
        if q.enq-q.deq==4:return fifo.FULL
        if q.enq==0xffffffff:return owner.OVERFLOW
        slot=bytearray(owner.empty_slot(q.enq>>2));slot[4]=1
        struct.pack_into("<H",slot,12,n);slot[14:18]=ports;slot[24:24+n]=frame[off:off+n]
        q.slots[q.enq&3]=bytes(slot);q.enq+=1
        return n

def build_subjects(d,core,publish=None,route=None):
    old,oa=endpoint.build_subjects(d,core)
    inputs=[
        ("atom-owner-input",atomic.SOURCE.read_bytes(),"ipv6_atomic_udp_input"),
        ("atom-owner-publish",PUBLISH.read_bytes() if publish is None else publish,"udp6_atomic_owned_publish"),
        ("atom-owner-route",ROUTE.read_bytes() if route is None else route,"udp6_atomic_endpoint_route"),
    ]
    subjects=[*old,*[qemu.subject(d,name,core,blob,{"f0":sym}) for name,blob,sym in inputs]]
    objects=[oa]
    for i,path in enumerate(ADAPTERS):
        obj=d/("atomic-view"+str(i)+".o")
        base.cmd("cc","-c","-o",str(obj),str(path));objects.append(obj)
    ad=d/"all-atomic-adapters.o";base.cmd("ld","-r","-o",str(ad),*(str(x) for x in objects))
    return subjects,ad

def build(d,core,**kw):
    subjects,adapter=build_subjects(d,core,**kw)
    so=d/"atomic-owner.so"
    base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    return [inspect.configure(getattr(lib,x)) for x in ("udp6_endpoint_bind","net_udp6_endpoint_receive_atomic_enabled","net_udp6_endpoint_take","udp6_endpoint_route","udp6_endpoint_take_select","udp6_atomic_owned_publish")],{"shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}}

def exercise(functions,skip,find_oracle):
    bind,receive,take,route,take_select,publish=functions
    ref=Reference();rng=random.Random(0x9122420)
    counts={k:0 for k in ("bind","unbind","direct_pub","atomic_pub","taken","full","empty","stale","unknown","bad","busy","capacity","guards")}
    def refusal(r):
        if r==owner.NOSPACE:counts["full"]+=1
        elif r==owner.EMPTY:counts["empty"]+=1
        elif r==owner.STALE:counts["stale"]+=1
        elif r==endpoint.MISSING:counts["unknown"]+=1
        elif r==owner.BAD:counts["bad"]+=1
        elif r==owner.BUSY:counts["busy"]+=1
        else:counts["guards"]+=1
    def b(i,op,p,g):
        prior=ref.bytes();want=ref.bind(i,op,p,g)
        got=owner.guarded_call(bind,endpoint.bind_command(i,op,p,g),b"",prior)
        assert got==(want,b"",ref.bytes()),("bind",i,op,p,g,want,got[0])
        if want==0:counts["bind" if op==0 else "unbind"]+=1
        else:refusal(want)
    def r(frame):
        prior=ref.bytes();want=ref.receive_atomic(frame,skip,find_oracle)
        got=owner.guarded_call(receive,frame,prior,b"")
        assert got==(want,ref.bytes(),b""),("receive",want,got[0],frame[20])
        if want<1465:counts["atomic_pub" if frame[20]==44 else "direct_pub"]+=1
        else:refusal(want)
    def t(i,g,e,cap):
        prior=ref.bytes();want,out=ref.take(i,g,e,cap)
        got=owner.guarded_call(take,endpoint.take_command(i,g,e),b"\xa5"*cap,prior)
        assert got==(want,out,ref.bytes()),("take",i,g,e,cap,want,got[0])
        if want<1465:counts["taken"]+=1
        elif want==owner.NOSPACE:counts["capacity"]+=1
        else:refusal(want)
    b(0,0,3771,0);b(1,0,3772,0)
    for i in range(4):
        r(atomic.atomic_frame(3771,bytes([i])*i) if i%2 else endpoint.packet(3771,bytes([i])*i))
    for i in range(16):
        r(atomic.atomic_frame(3771,b"full"))
        f=atomic.atomic_frame(3772,bytes([i])*i) if i%2 else endpoint.packet(3772,bytes([i])*i)
        r(f);t(1,0,ref.queues[1].deq,i)
    b(0,1,3771,0)
    for i in range(4):t(0,0,ref.queues[0].deq,1464)
    b(0,1,3771,0);b(0,0,3773,1)
    for f in (atomic.atomic_frame(3771,b"old"),atomic.atomic_frame(3773,b"new"),endpoint.packet(3773,b"new2")):r(f)
    t(0,0,0,1464);t(0,1,0,1464);t(0,1,1,1464)
    for n in (0,1,2,3,7,8,31,127,511,1232,1448):
        payload=rng.randbytes(n)
        for flags in (0,1,2,4,6,8,65535):
            r(atomic.atomic_frame(3772,payload,flags=flags))
        r(atomic.atomic_frame(3772,payload,reserved=1))
        r(atomic.atomic_frame(3772,payload,next_header=44))
        f=bytearray(atomic.atomic_frame(3772,payload));f[69]^=1;r(bytes(f))
        r(atomic.atomic_frame(3772,payload))
        t(1,ref.generations[1],ref.queues[1].deq,1464)
    for _ in range(12000):
        i=rng.randrange(2);op=rng.randrange(100);g=ref.generations[i]
        if op<8:b(i,0,rng.choice((3771,3772,3773,3774)),g+(rng.randrange(7)==0))
        elif op<16:b(i,1,ref.ports[i] or 3771,g+(rng.randrange(7)==0))
        elif op<68:
            port=rng.choice((ref.ports[0],ref.ports[1],3771,3772,3773,3774))
            n=rng.choice((0,1,2,7,8,31,127,511,1232,1448));data=rng.randbytes(n)
            if rng.randrange(2)==0:f=endpoint.packet(port,data)
            else:
                mode=rng.randrange(12)
                f=atomic.atomic_frame(port,data,flags=rng.choice((1,2,8)) if mode==0 else 0,reserved=1 if mode==1 else 0,next_header=44 if mode==2 else 17)
            if rng.randrange(6)==0:
                off=69 if f[20]==44 else 61;f=bytearray(f);f[off]^=1;f=bytes(f)
            r(f)
        else:
            q=ref.queues[i]
            t(i,g+(rng.randrange(7)==0),q.deq+(rng.randrange(7)==0),rng.choice((0,1,31,127,1464)))
    for i in range(2):
        q=ref.queues[i]
        while q.enq!=q.deq:t(i,ref.generations[i],q.deq,1464)
    # Trusted publisher's own exact view/field guards, not trusting an
    # arbitrary caller to establish packet checksum.
    data=b"a strict payload"
    f=atomic.atomic_frame(3771,data)
    view=(len(data)<<16)|56
    ctrl=struct.pack("<II",0,view);empty=owner.empty_slot()
    new=bytearray(empty);new[4]=1;struct.pack_into("<H",new,12,len(data));new[14:18]=f[62:66];new[24:24+len(data)]=data
    assert owner.guarded_call(publish,f,empty,ctrl)==(len(data),bytes(new),ctrl),("primitive good",)
    for off in (20,54,55,56,57,66,67,18,19):
        bad=bytearray(f);bad[off]^=1
        assert owner.guarded_call(publish,bytes(bad),empty,ctrl)==(owner.BAD,empty,ctrl),("primitive shape",off)
        counts["guards"]+=1
    for v in (0xffffffff,0,(len(data)<<16)|48,((len(data)+1)<<16)|56):
        c=struct.pack("<II",0,v)
        assert owner.guarded_call(publish,f,empty,c)==(owner.BAD,empty,c),("primitive view",v)
        counts["guards"]+=1
    return counts

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);skip,_=base.build_oracle(a.linux_source,d);find_oracle,_=find.build_oracle(a.linux_source,d)
        funcs,receipt=build(d,core)
        direct=endpoint.exercise(funcs[:5],skip)
        counts=exercise(funcs,skip,find_oracle)
        pub=PUBLISH.read_bytes();route=ROUTE.read_bytes()
        assert pub.split(b"fn owner_shape",1)[1]==owner.PUBLISH.read_bytes().split(b"fn owner_shape",1)[1]
        assert route.split(b"fn endpoint_table_valid",1)[1]==endpoint.ROUTE.read_bytes().split(b"fn endpoint_table_valid",1)[1]
        mutants=(
          ("publish",b'x62:u64 = const() {"value":70}',b'x62:u64 = const() {"value":62}'),
          ("route",b'd56:usize = const() {"value":64}',b'd56:usize = const() {"value":56}'),
          ("publish",b"compare.eq(fraw,fzero)",b"compare.eq(fraw,fraw)"),
        )
        hit=[]
        for i,(which,old,new) in enumerate(mutants):
            src=pub if which=="publish" else route
            assert src.count(old)==1
            sub=d/("m"+str(i));sub.mkdir()
            m,_=build(sub,core,**{which:src.replace(old,new)})
            try:exercise(m,skip,find_oracle)
            except AssertionError as e:
                assert isinstance(e.args[0],tuple)
                hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**receipt,**counts,"direct_regression":direct,"compiled_mutants_rejected":hit,"atomic_publish_source_sha256":base.sha(pub),"atomic_route_source_sha256":base.sha(route),"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
