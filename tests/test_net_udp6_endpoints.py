#!/usr/bin/env python3
"""Bounded two endpoint native UDP6 demux/binding and independent FIFO states."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_ext_dispatch as dispatch
import test_net_ipv6_exthdr_qemu as qemu
import test_net_udp6_owned_receive as owner
import test_net_udp6_fifo as fifo

ROOT=base.ROOT
BIND=ROOT/"src/net_udp6_endpoint_bind.hepta"
ROUTE=ROOT/"src/net_udp6_endpoint_route.hepta"
TAKE=ROOT/"src/net_udp6_endpoint_take_select.hepta"
ADAPTER=ROOT/"arch/x86_64/net_udp6_endpoint_views.S"
LEN=11976
MISSING=0xfffffffe
DUP=0xffffff9e

def bind_command(index,op,port,generation):
    return bytes((index,op))+struct.pack("!H",port)+struct.pack("<I",generation)

def take_command(index,generation,epoch):
    return bytes((index,))+struct.pack("<II",generation,epoch)

def packet(port,data):
    udp=bytearray(struct.pack("!HHHH",1331,port,len(data)+8,0)+data)
    p=inspect.make_ip(17,udp)
    check=dispatch.checksum(p[8:40]+struct.pack("!I3xB",len(udp),17)+bytes(udp))
    struct.pack_into("!H",udp,6,check or 65535)
    return inspect.make_frame(inspect.make_ip(17,udp))

class Reference:
    def __init__(self):
        self.ports=[0,0];self.generations=[0,0];self.queues=[fifo.Reference(),fifo.Reference()]
    def bytes(self):
        b=b"U6EP"+bytes(4)
        for i in range(2):
            p=self.ports[i]
            b+=bytes((p!=0,))+bytes(3)+struct.pack("<I",self.generations[i])+struct.pack("!H",p)+bytes(6)+self.queues[i].bytes()
        assert len(b)==LEN
        return b
    def bind(self,i,op,p,g):
        if i not in (0,1) or op not in (0,1) or p==0:return owner.INVAL
        if self.generations[i]!=g:return owner.STALE
        if op==0:
            if self.ports[i]:return owner.BUSY
            if g==0xffffffff:return owner.OVERFLOW
            if self.ports[1-i]==p:return DUP
            self.ports[i]=p
            return 0
        if self.ports[i]!=p:return MISSING
        q=self.queues[i]
        if q.enq!=q.deq:return owner.BUSY
        if g==0xffffffff:return owner.OVERFLOW
        self.ports[i]=0;self.generations[i]+=1;self.queues[i]=fifo.Reference()
        return 0
    def receive(self,frame,oracle):
        data=owner.expected_data(oracle,frame)
        if data is None:return owner.BAD
        port=int.from_bytes(frame[56:58],"big")
        if port==0 or port not in self.ports:return MISSING
        i=self.ports.index(port);q=self.queues[i]
        return q.receive(frame,q.enq,oracle)
    def take(self,i,g,e,cap):
        out=b"\xa5"*cap
        if i not in (0,1):return owner.INVAL,out
        if self.generations[i]!=g:return owner.STALE,out
        if not self.ports[i]:return MISSING,out
        return self.queues[i].take(e,cap)

def build_subjects(d,core,bind=None,route=None,take=None):
    old,oa=fifo.build_subjects(d,core)
    sources=[
      ("ep-bind",BIND.read_bytes() if bind is None else bind,"udp6_endpoint_bind"),
      ("ep-route",ROUTE.read_bytes() if route is None else route,"udp6_endpoint_route"),
      ("ep-take",TAKE.read_bytes() if take is None else take,"udp6_endpoint_take_select"),
    ]
    native=[qemu.subject(d,name,core,s,{"f0":sym}) for name,s,sym in sources]
    va=d/"ep-view.o";ad=d/"ep-adapters.o"
    base.cmd("cc","-c","-o",str(va),str(ADAPTER))
    base.cmd("ld","-r","-o",str(ad),str(oa),str(va))
    return [*old,*native],ad

def build(d,core,**kw):
    subjects,adapter=build_subjects(d,core,**kw)
    so=d/"endpoint.so"
    base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    return [inspect.configure(getattr(lib,x)) for x in ("udp6_endpoint_bind","net_udp6_endpoint_receive","net_udp6_endpoint_take","udp6_endpoint_route","udp6_endpoint_take_select")],{"shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}}

def exercise(functions,oracle):
    bind,receive,take,route,take_select=functions
    ref=Reference();rng=random.Random(0x9122416)
    counts={k:0 for k in ("bind","unbind","published","taken","duplicate","busy","full","empty","stale","unknown","capacity","bad_frame","guards")}
    def count(r,success):
        if r<1465:counts[success]+=1
        elif r==owner.STALE:counts["stale"]+=1
        elif r==DUP:counts["duplicate"]+=1
        elif r==owner.BUSY:counts["busy"]+=1
        elif r==owner.EMPTY:counts["empty"]+=1
        elif r==MISSING:counts["unknown"]+=1
        elif r==owner.BAD:counts["bad_frame"]+=1
        elif r==owner.NOSPACE:counts["full" if success=="published" else "capacity"]+=1
        else:counts["guards"]+=1
    def b(i,op,p,g):
        q=ref.bytes();want=ref.bind(i,op,p,g)
        got=owner.guarded_call(bind,bind_command(i,op,p,g),b"\xa5"*16,q)
        assert got==(want,b"\xa5"*16,ref.bytes()),("binding",i,op,p,g,want,got[0])
        count(want,"bind" if op==0 else "unbind")
    def r(frame):
        q=ref.bytes();want=ref.receive(frame,oracle)
        got=owner.guarded_call(receive,frame,q,b"")
        assert got==(want,ref.bytes(),b""),("receive",want,got[0])
        count(want,"published")
    def t(i,g,e,cap):
        q=ref.bytes();want,out=ref.take(i,g,e,cap)
        got=owner.guarded_call(take,take_command(i,g,e),b"\xa5"*cap,q)
        assert got==(want,out,ref.bytes()),("take",i,g,e,cap,want,got[0])
        count(want,"taken")
    # Independent endpoint isolation, full port A while B accepts/takes.
    b(0,0,0,0);b(0,0,3771,0);b(1,0,3771,0);b(1,0,3772,0)
    for j in range(4):r(packet(3771,bytes([j])*j))
    for j in range(12):
        r(packet(3771,b"full"))
        r(packet(3772,bytes([13+j])*j))
        t(1,0,ref.queues[1].deq,j)
    r(packet(0,b"zero"));r(packet(3773,b"unknown"))
    b(0,1,3771,0)
    while ref.queues[0].enq!=ref.queues[0].deq:t(0,0,ref.queues[0].deq,1464)
    b(0,1,3772,0);b(0,1,3771,0);b(0,0,3771,0);b(0,0,3773,1)
    r(packet(3771,b"old"))
    r(packet(3773,b"new"))
    t(0,0,0,1464);t(0,1,0,1464)
    for _ in range(12000):
        i=rng.randrange(2);op=rng.randrange(100)
        cur=ref.generations[i]
        if op<12:
            port=rng.choice((0,3771,3772,3773,3774))
            b(i,0,port,cur+(rng.randrange(6)==0))
        elif op<24:
            port=ref.ports[i] or rng.choice((3771,3772))
            b(i,1,port,cur+(rng.randrange(6)==0))
        elif op<63:
            pool=[ref.ports[0],ref.ports[1],3771,3772,3773,3774,0]
            port=rng.choice(pool)
            data=rng.randbytes(rng.choice((0,1,2,7,8,31,127,511,1456)))
            frame=bytearray(packet(port,data))
            if rng.randrange(5)==0:frame[61]^=1
            r(bytes(frame))
        else:
            q=ref.queues[i]
            t(i,cur+(rng.randrange(7)==0),q.deq+(rng.randrange(7)==0),rng.choice((0,1,31,511,1464)))
    for i in range(2):
        q=ref.queues[i]
        while q.enq!=q.deq:t(i,ref.generations[i],q.deq,1464)
        if ref.ports[i]:b(i,1,ref.ports[i],ref.generations[i])
    # Generation exhaustion and stale epoch after unbind/reset.
    ref=Reference();ref.generations[0]=0xffffffff
    b(0,0,3771,0xffffffff)
    ref.ports[0]=3771
    b(0,1,3771,0xffffffff)
    # Malformed table header, binding entries and nested queue/slot roster.
    ref=Reference();valid=ref.bytes();frame=packet(3771,b"guard")
    for offset in (0,4,8,9,16,18,20,24,28,36,40,44,48,5992,5993,6000,6002,6008,6012,6020,6024,6028):
        bad=bytearray(valid);bad[offset]^=0xff;bad=bytes(bad)
        assert owner.guarded_call(bind,bind_command(0,0,3771,0),b"",bad)==(owner.INVAL,b"",bad),("invalid table bind",offset)
        assert owner.guarded_call(receive,frame,bad,b"")== (owner.INVAL,bad,b""),("invalid table receive",offset)
        assert owner.guarded_call(take,take_command(0,0,0),b"\xa5"*32,bad)==(owner.INVAL,b"\xa5"*32,bad),("invalid table take",offset)
        counts["guards"]+=3
    ref=Reference();ref.ports=[3771,3771];bad=ref.bytes()
    assert owner.guarded_call(receive,frame,bad,b"")== (owner.INVAL,bad,b""),("duplicate corrupted table",)
    counts["guards"]+=1
    for cmd in (bytes(7),bytes(9),bind_command(2,0,3771,0),bind_command(1,2,3771,0)):
        assert owner.guarded_call(bind,cmd,b"",valid)==(owner.INVAL,b"",valid),("command bind",)
        counts["guards"]+=1
    for cmd in (bytes(8),bytes(10),take_command(2,0,0)):
        assert owner.guarded_call(take,cmd,b"\xa5"*32,valid)==(owner.INVAL,b"\xa5"*32,valid),("command take",)
        counts["guards"]+=1
    assert owner.guarded_call(receive,frame,valid,b"X")== (owner.INVAL,valid,b"X"),("command receive",)
    counts["guards"]+=1
    return counts

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,_=base.build_oracle(a.linux_source,d)
        functions,receipt=build(d,core);counts=exercise(functions,oracle)
        b,r,t=BIND.read_bytes(),ROUTE.read_bytes(),TAKE.read_bytes()
        assert b.split(b"fn endpoint_table_valid",1)[1]==r.split(b"fn endpoint_table_valid",1)[1]==t.split(b"fn endpoint_table_valid",1)[1]
        mutations=(
          ("bind",b"compare.eq(oport,oprt)",b"compare.ne(oport,oprt)"),
          ("bind",b"compare.eq(count,ue0)",b"compare.eq(count,count)"),
          ("route",b"compare.eq(port2,cp)",b"compare.eq(port2,port2)"),
          ("take",b"compare.eq(actual,bg)",b"compare.eq(actual,actual)"),
        )
        detected=[]
        for i,(which,old,new) in enumerate(mutations):
            src={"bind":b,"route":r,"take":t}[which];assert src.count(old)==1
            sub=d/("m"+str(i));sub.mkdir()
            mf,_=build(sub,core,**{which:src.replace(old,new)})
            try:exercise(mf,oracle)
            except AssertionError as exc:
                assert isinstance(exc.args[0],tuple)
                detected.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**receipt,**counts,"compiled_mutants_rejected":detected,"bind_source_sha256":base.sha(b),"route_source_sha256":base.sha(r),"take_select_source_sha256":base.sha(t),"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
