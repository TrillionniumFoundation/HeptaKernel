#!/usr/bin/env python3
"""Bounded padding-only UDP actual native two endpoint owner composition."""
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
import test_net_ipv6_exthdr_qemu as qemu
import test_net_udp6_owned_receive as owner
import test_net_udp6_fifo as fifo
import test_net_udp6_endpoints as endpoint
import test_ipv6_atomic_udp_input as atomic
import test_net_udp6_atomic_endpoints as mixed
import test_ipv6_padding_tlv as pad

ROOT=base.ROOT
PUBLISH=ROOT/"src/net_udp6_pad_owned_publish.hepta"
ROUTE=ROOT/"src/net_udp6_pad_endpoint_route.hepta"
ADAPTERS=tuple(ROOT/"arch/x86_64"/name for name in (
    "net_ipv6_pad_input_views.S","net_udp6_pad_owned_receive.S","net_udp6_fifo_pad_views.S","net_udp6_endpoint_pad_views.S"))

class Reference(mixed.Reference):
    def receive_pad(self,frame,tlv,skip,find_oracle):
        r,meta=atomic.composed_expected(skip,find_oracle,frame,2048)
        if r==base.C_BAD and meta[7]==4:
            n=inspect.admitted(frame,2048,0)
            assert n is not None
            r=pad.chain_expected(tlv,skip,find_oracle,frame[14:n])
        if r in (base.ABI_BAD,base.C_BAD):return owner.BAD
        off=(r&65535)+14;n=r>>16
        assert off in (62,70,78)
        ports=frame[off-8:off-4]
        port=int.from_bytes(ports[2:4],"big")
        if port==0 or port not in self.ports:return endpoint.MISSING
        q=self.queues[self.ports.index(port)]
        if q.enq-q.deq==4:return fifo.FULL
        if q.enq==0xffffffff:return owner.OVERFLOW
        slot=bytearray(owner.empty_slot(q.enq>>2))
        slot[4]=1;struct.pack_into("<H",slot,12,n);slot[14:18]=ports;slot[24:24+n]=frame[off:off+n]
        q.slots[q.enq&3]=bytes(slot);q.enq+=1
        return n

def build_subjects(d,core,publish=None,route=None):
    old,oa=mixed.build_subjects(d,core)
    inputs=[
        ("pad-owner-input",pad.PADUDP.read_bytes(),"ipv6_pad_udp_input"),
        ("pad-owner-publish",PUBLISH.read_bytes() if publish is None else publish,"udp6_pad_owned_publish"),
        ("pad-owner-route",ROUTE.read_bytes() if route is None else route,"udp6_pad_endpoint_route"),
    ]
    subjects=[*old,*[qemu.subject(d,name,core,s,{"f0":sym}) for name,s,sym in inputs]]
    objects=[oa]
    for i,path in enumerate(ADAPTERS):
        obj=d/("pad-adapter"+str(i)+".o");base.cmd("cc","-c","-o",str(obj),str(path));objects.append(obj)
    ad=d/"all-pad-adapters.o";base.cmd("ld","-r","-o",str(ad),*(str(x) for x in objects))
    return subjects,ad

def build(d,core,**kw):
    subjects,adapter=build_subjects(d,core,**kw)
    so=d/"pad-owner.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    names=("udp6_endpoint_bind","net_udp6_endpoint_receive_pad_enabled","net_udp6_endpoint_take","udp6_endpoint_route","udp6_endpoint_take_select","udp6_atomic_owned_publish","udp6_pad_owned_publish")
    return [inspect.configure(getattr(lib,x)) for x in names],{"shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}}

def exercise(functions,tlv,skip,find_oracle):
    bind,receive,take,*_=functions
    primitive=functions[-1]
    ref=Reference();rng=random.Random(0x9122423);parts=list(pad.partitions(6))
    count={k:0 for k in ("bind","unbind","direct_pub","atomic_pub","pad_single_pub","pad_double_pub","taken","full","empty","stale","unknown","bad","busy","capacity","guards")}
    def refusal(r,role):
        k={owner.STALE:"stale",owner.EMPTY:"empty",endpoint.MISSING:"unknown",owner.BAD:"bad",owner.BUSY:"busy"}.get(r)
        if r==owner.NOSPACE:k="full" if role=="receive" else "capacity"
        count[k or "guards"]+=1
    def b(i,op,p,g):
        prior=ref.bytes();want=ref.bind(i,op,p,g)
        got=owner.guarded_call(bind,endpoint.bind_command(i,op,p,g),b"",prior)
        assert got==(want,b"",ref.bytes()),("bind",want,got[0])
        if want==0:count["bind" if op==0 else "unbind"]+=1
        else:refusal(want,"bind")
    def r(frame):
        prior=ref.bytes();want=ref.receive_pad(frame,tlv,skip,find_oracle)
        got=owner.guarded_call(receive,frame,prior,b"")
        assert got==(want,ref.bytes(),b""),("receive",want,got[0],frame[20])
        if want<1465:
            if frame[20]==17:kind="direct_pub"
            elif frame[20]==44:kind="atomic_pub"
            elif frame[20]==0 and frame[54]==60:kind="pad_double_pub"
            else:kind="pad_single_pub"
            count[kind]+=1
        else:refusal(want,"receive")
    def t(i,g,e,cap):
        prior=ref.bytes();want,out=ref.take(i,g,e,cap)
        got=owner.guarded_call(take,endpoint.take_command(i,g,e),b"\xa5"*cap,prior)
        assert got==(want,out,ref.bytes()),("take",want,got[0])
        if want<1465:count["taken"]+=1
        else:refusal(want,"take")
    b(0,0,3771,0);b(1,0,3772,0)
    for i,ty in enumerate(((0,),(60,),(0,60))):
        r(pad.make_frame(3771,bytes(i),ty,[parts[i]]*len(ty)))
    r(atomic.atomic_frame(3771,b"fourth"))
    for i in range(12):
        r(pad.make_frame(3771,b"full",(0,),[parts[0]]))
        p=pad.make_frame(3772,bytes([i])*i,(0,60),[parts[i],parts[-1]])
        r(p);t(1,0,ref.queues[1].deq,i)
    b(0,1,3771,0)
    for i in range(4):t(0,0,ref.queues[0].deq,1464)
    b(0,1,3771,0);b(0,0,3773,1)
    r(pad.make_frame(3771,b"old",(0,),[parts[0]]))
    r(pad.make_frame(3773,b"new",(0,60),[parts[0],parts[0]]))
    t(0,0,0,1464);t(0,1,0,1464)
    for i in range(12000):
        ep=rng.randrange(2);op=rng.randrange(100);g=ref.generations[ep]
        if op<8:b(ep,0,rng.choice((3771,3772,3773,3774)),g+(rng.randrange(7)==0))
        elif op<16:b(ep,1,ref.ports[ep] or 3771,g+(rng.randrange(7)==0))
        elif op<70:
            port=rng.choice((ref.ports[0],ref.ports[1],3771,3772,3773,3774))
            data=rng.randbytes(rng.choice((0,1,2,7,8,31,127,511,1232,1440)))
            typ=rng.randrange(5)
            if typ==0:f=endpoint.packet(port,data)
            elif typ==1:f=atomic.atomic_frame(port,data,flags=rng.choice((0,0,0,1,2,8)))
            else:
                types=rng.choice(((0,),(60,),(0,60),(60,0),(0,0))) if rng.randrange(5)==0 else rng.choice(((0,),(60,),(0,60)))
                pads=[rng.choice(parts) if rng.randrange(5) else rng.randbytes(6) for _ in types]
                f=pad.make_frame(port,data,types,pads)
            if rng.randrange(9)==0:
                f=bytearray(f);f[-1]^=1;f=bytes(f)
            r(f)
        else:
            q=ref.queues[ep]
            t(ep,g+(rng.randrange(7)==0),q.deq+(rng.randrange(7)==0),rng.choice((0,1,31,127,1464)))
    for i in range(2):
        q=ref.queues[i]
        while q.enq!=q.deq:t(i,ref.generations[i],q.deq,1464)
    # Stage publish shape/view refuses even if invoked without trusted caller.
    for types,start in (((0,),56),((0,60),64)):
        data=b"pad payload"
        frame=pad.make_frame(3771,data,types,[parts[0]]*len(types))
        phys=start+14;ctrl=struct.pack("<II",0,(len(data)<<16)|start);empty=owner.empty_slot()
        new=bytearray(empty);new[4]=1;struct.pack_into("<H",new,12,len(data));new[14:18]=frame[phys-8:phys-4];new[24:24+len(data)]=data
        assert owner.guarded_call(primitive,frame,empty,ctrl)==(len(data),bytes(new),ctrl),("publish good",start)
        for off in (20,54,55,56,57,phys-4,phys-3,18,19):
            q=bytearray(frame);q[off]^=0xff
            assert owner.guarded_call(primitive,bytes(q),empty,ctrl)==(owner.BAD,empty,ctrl),("publish shape",off)
            count["guards"]+=1
        c=struct.pack("<II",0,(len(data)<<16)|48)
        assert owner.guarded_call(primitive,frame,empty,c)==(owner.BAD,empty,c),("publish view",)
        count["guards"]+=1
    return count

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);tlv,_=pad.build_tlv_oracle(a.linux_source,d);skip,_=base.build_oracle(a.linux_source,d);find_oracle,_=find.build_oracle(a.linux_source,d)
        funcs,receipt=build(d,core)
        direct=endpoint.exercise(funcs[:5],skip);atom=mixed.exercise(funcs[:6],skip,find_oracle)
        counts=exercise(funcs,tlv,skip,find_oracle)
        pub=PUBLISH.read_bytes();route=ROUTE.read_bytes()
        assert pub.split(b"fn pad_frame_layout",1)[1]==route.split(b"fn pad_frame_layout",1)[1]
        assert pub.split(b"fn pad_profile",1)[1]==pad.TLV.read_bytes().split(b"fn pad_profile",1)[1]
        mutations=(
            ("publish",b"int.add.wrap(xi,xoff)",b"int.add.wrap(xi,x24)"),
            ("route",b"p6:u64 = const() {"+b'"value":6}',b"p6:u64 = const() {"+b'"value":8}'),
            ("publish",b"compare.eq(layout,poff)",b"compare.eq(layout,layout)"),
        )
        detected=[]
        for i,(which,old,new) in enumerate(mutations):
            src=pub if which=="publish" else route;assert src.count(old)==1
            sub=d/("m"+str(i));sub.mkdir()
            mf,_=build(sub,core,**{which:src.replace(old,new)})
            try:exercise(mf,tlv,skip,find_oracle)
            except AssertionError as e:
                assert isinstance(e.args[0],tuple)
                detected.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**receipt,**counts,"direct_regression":direct,"atomic_regression":atom,"compiled_mutants_rejected":detected,"pad_publish_source_sha256":base.sha(pub),"pad_route_source_sha256":base.sha(route),"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
