#!/usr/bin/env python3
"""Four-slot native FIFO staged over exact previous native single-slot owner."""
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

ROOT=base.ROOT
SELECT=ROOT/"src/net_udp6_fifo_select.hepta"
COMMIT=ROOT/"src/net_udp6_fifo_commit.hepta"
ADAPTER=ROOT/"arch/x86_64/net_udp6_fifo_views.S"
QLEN=5968
STAGE=2969
FULL=owner.NOSPACE

class Reference:
    def __init__(self,epoch=0):
        self.enq=self.deq=epoch
        self.slots=[owner.empty_slot((epoch>>2)+(i<(epoch&3))) for i in range(4)]
    def copy(self):
        other=Reference();other.enq=self.enq;other.deq=self.deq;other.slots=list(self.slots)
        return other
    def bytes(self):
        return b"U6Q4"+bytes((self.enq-self.deq,self.deq&3,self.enq&3,0))+struct.pack("<II",self.enq,self.deq)+b"".join(self.slots)
    def receive(self,frame,expect,oracle):
        if expect!=self.enq:return owner.STALE
        if self.enq-self.deq==4:return FULL
        if self.enq==0xffffffff:return owner.OVERFLOW
        data=owner.expected_data(oracle,frame)
        if data is None:return owner.BAD
        self.slots[self.enq&3]=owner.occupied_slot(self.enq>>2,frame,data)
        self.enq+=1
        return len(data)
    def take(self,expect,capacity):
        out=b"\xa5"*capacity
        if expect!=self.deq:return owner.STALE,out
        if self.deq==self.enq:return owner.EMPTY,out
        slot=self.slots[self.deq&3]
        n=int.from_bytes(slot[12:14],"little")
        if n>capacity:return owner.NOSPACE,out
        data=slot[24:24+n];self.slots[self.deq&3]=owner.empty_slot((self.deq>>2)+1)
        self.deq+=1
        return n,data+out[n:]

def build_subjects(d,core,select=None,commit=None):
    old,oa=owner.build_subjects(d,core)
    ss=SELECT.read_bytes() if select is None else select
    cs=COMMIT.read_bytes() if commit is None else commit
    new=[
        qemu.subject(d,"fifo-select",core,ss,{"f0":"udp6_fifo_select"}),
        qemu.subject(d,"fifo-commit",core,cs,{"f0":"udp6_fifo_commit"}),
    ]
    va=d/"fifo-views.o";ad=d/"fifo-adapters.o"
    base.cmd("cc","-c","-o",str(va),str(ADAPTER))
    base.cmd("ld","-r","-o",str(ad),str(oa),str(va))
    return [*old,*new],ad

def build(d,core,select=None,commit=None):
    subjects,adapter=build_subjects(d,core,select,commit)
    so=d/"fifo.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    return [inspect.configure(getattr(lib,x)) for x in ("net_udp6_fifo_receive","net_udp6_fifo_take","udp6_fifo_select","udp6_fifo_commit")],{"shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}}

def receive(f,frame,queue,epoch):
    c=struct.pack("<I",epoch)
    r,o,s=owner.guarded_call(f,frame,queue,c);assert s==c
    return r,o

def take(f,queue,epoch,cap):
    return owner.guarded_call(f,struct.pack("<I",epoch),b"\xa5"*cap,queue)

def exercise(functions,oracle):
    receive_f,take_f,select_f,commit_f=functions
    rng=random.Random(0x9122414)
    good=[inspect.make_frame(dispatch.udp_packet(rng.randbytes(n))) for n in (0,1,2,7,8,31,127,511,1232,1456)]
    bad=list(qemu.traffic())
    count={"published":0,"taken":0,"full":0,"empty":0,"stale":0,"capacity":0,"bad_frame":0,"guards":0}
    ref=Reference()
    def push(frame,epoch):
        nonlocal ref
        prior=ref.bytes()
        w=ref.receive(frame,epoch,oracle)
        got=receive(receive_f,frame,prior,epoch)
        assert got==(w,ref.bytes()),("FIFO publish",w,got[0])
        if w<1465:count["published"]+=1
        elif w==FULL:count["full"]+=1
        elif w==owner.STALE:count["stale"]+=1
        elif w==owner.BAD:count["bad_frame"]+=1
        else:count["guards"]+=1
    def pop(epoch,cap):
        prior=ref.bytes()
        w,out=ref.take(epoch,cap)
        got=take(take_f,prior,epoch,cap)
        assert got==(w,out,ref.bytes()),("FIFO take",w,got[0])
        if w<1465:count["taken"]+=1
        elif w==owner.EMPTY:count["empty"]+=1
        elif w==owner.STALE:count["stale"]+=1
        elif w==owner.NOSPACE:count["capacity"]+=1
        else:count["guards"]+=1
    # Full, drop, FIFO distinct data, wrap and zero-length.
    for j in range(24):
        for k in range(4):push(good[(j+k)%len(good)],ref.enq)
        push(good[-1],ref.enq);push(bad[0],ref.enq)
        push(good[0],ref.enq+1)
        for k in range(4):
            length=int.from_bytes(ref.slots[ref.deq&3][12:14],"little")
            pop(ref.deq+1,1464)
            if length:pop(ref.deq,length-1)
            pop(ref.deq,length)
        pop(ref.deq,1464)
    for i in range(10000):
        if rng.randrange(100)<58:
            frame=rng.choice(good if rng.randrange(4) else bad)
            push(frame,ref.enq+(rng.randrange(5)==0))
        else:
            cap=rng.choice((0,1,7,31,1464))
            pop(ref.deq+(rng.randrange(5)==0),cap)
    while ref.enq!=ref.deq:pop(ref.deq,1464)
    for off in (0,4,5,6,7,8,12,16,20,21,24,28,34,37,1504,1508,1512):
        q=bytearray(Reference().bytes());q[off]^=0xff;q=bytes(q)
        assert receive(receive_f,good[0],q,0)==(owner.INVAL,q),("queue shape",off)
        assert take(take_f,q,0,64)==(owner.INVAL,b"\xa5"*64,q),("queue shape take",off)
        count["guards"]+=2
    for size in (0,1,QLEN-1,QLEN+1):
        q=bytes(size)
        assert receive(receive_f,good[0],q,0)==(owner.INVAL,q),("queue length",size)
        assert take(take_f,q,0,64)==(owner.INVAL,b"\xa5"*64,q),("queue length take",size)
        count["guards"]+=2
    ref=Reference(0xffffffff-4)
    for j in range(4):push(good[j],ref.enq)
    push(good[0],ref.enq)
    for j in range(4):pop(ref.deq,1464)
    push(good[0],ref.enq)
    pop(ref.deq,1464)
    for c in (b"",bytes(4),bytes(6),b"\x02"+struct.pack("<I",0)):
        stage0=b"\xa5"*STAGE;q0=Reference().bytes()
        assert owner.guarded_call(select_f,c,stage0,q0)==(owner.INVAL,stage0,q0),("selector ABI",)
        count["guards"]+=1
    for size in (0,STAGE-1,STAGE+1):
        q0=Reference().bytes();stage0=bytes(size)
        assert owner.guarded_call(select_f,b"\0"+struct.pack("<I",0),stage0,q0)==(owner.INVAL,stage0,q0),("selector stage extent",)
        assert owner.guarded_call(commit_f,stage0,b"\xa5"*16,q0)==(owner.INVAL,b"\xa5"*16,q0),("commit stage extent",)
        count["guards"]+=2
    # Independent internal commit rejection: actual queue + actual output
    # are untouched even after a malformed staged owner transition.
    q=Reference().bytes();command=b"\0"+struct.pack("<I",0)
    r,stage,qout=owner.guarded_call(select_f,command,bytes(STAGE),q)
    assert r==0 and qout==q and stage[:8]==struct.pack("<II",16,0) and stage[8:1496]==owner.empty_slot(0),("select",)
    data=owner.expected_data(oracle,good[3]);assert data is not None
    st=bytearray(stage);st[8:1496]=owner.occupied_slot(0,good[3],data);struct.pack_into("<IBI",st,2960,0,0,len(data))
    for offset in (0,4,8,12,16,20,32+len(data)):
        badstage=bytearray(st);badstage[offset]^=1
        result,out,qafter=owner.guarded_call(commit_f,bytes(badstage),b"\xa5"*32,q)
        assert (result,out,qafter)==(owner.BAD,b"\xa5"*32,q),("tampered pub stage",offset,result)
        count["guards"]+=1
    assert owner.guarded_call(commit_f,bytes(st),b"\xa5"*32,q)[0]==len(data),("valid stage",)
    r2=Reference();r2.receive(good[3],0,oracle);occupied=r2.bytes()
    c2=b"\1"+struct.pack("<I",0)
    ret,s2,qout=owner.guarded_call(select_f,c2,bytes(STAGE),occupied)
    assert ret==0 and qout==occupied
    st2=bytearray(s2);st2[8:1496]=owner.empty_slot(1);st2[1496:1496+len(data)]=data;struct.pack_into("<IBI",st2,2960,0,1,len(data))
    for offset in (8,12,16,24,32,1496):
        badstage=bytearray(st2);badstage[offset]^=1
        assert owner.guarded_call(commit_f,bytes(badstage),b"\xa5"*32,occupied)==(owner.BAD,b"\xa5"*32,occupied),("tampered take stage",offset)
        count["guards"]+=1
    assert owner.guarded_call(commit_f,bytes(st2),b"\xa5"*(len(data)-1),occupied)==(owner.NOSPACE,b"\xa5"*(len(data)-1),occupied),("stage capacity",)
    count["guards"]+=1
    return count

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,_=base.build_oracle(a.linux_source,d)
        f,receipt=build(d,core)
        counts=exercise(f,oracle)
        ss=SELECT.read_bytes();cs=COMMIT.read_bytes()
        assert cs.split(b"fn queue_plan",1)[1].startswith(ss.split(b"fn queue_plan",1)[1])
        mutations=(
           ("select",b"compare.lt(pct,p4)",b"compare.le(pct,p4)"),
           ("select",b"compare.eq(epoch,ce)",b"compare.eq(epoch,epoch)"),
           ("commit",b"compare.eq(data,old)",b"compare.eq(data,data)"),
           ("commit",b"int.add.wrap(zep,z1)",b"int.add.wrap(zep,zep)"),
        )
        detected=[]
        for i,(which,old,new) in enumerate(mutations):
            src=ss if which=="select" else cs;assert src.count(old)==1
            sub=d/("m"+str(i));sub.mkdir()
            mf,_=build(sub,core,**{which:src.replace(old,new)})
            try:exercise(mf,oracle)
            except AssertionError as e:
                assert isinstance(e.args[0],tuple)
                detected.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**receipt,**counts,"compiled_mutants_rejected":detected,"select_source_sha256":base.sha(ss),"commit_source_sha256":base.sha(cs),"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
