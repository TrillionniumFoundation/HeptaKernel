#!/usr/bin/env python3
"""Actual UDP dispatch -> exclusive HIA bounded single-slot publish/take."""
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

ROOT=base.ROOT
PUBLISH=ROOT/"src/net_udp6_owned_publish.hepta"
TAKE=ROOT/"src/net_udp6_owned_take.hepta"
ADAPTER=ROOT/"arch/x86_64/net_udp6_owned_receive.S"
SLOT_LEN=1488
INVAL=0xffffffea
BAD=0xffffffb6
STALE=0xfffffff5
BUSY=0xfffffff0
OVERFLOW=0xffffffb5
EMPTY=0xffffffc3
NOSPACE=0xffffffe4

def empty_slot(gen=0):
    return b"U6RX"+bytes(4)+struct.pack("<I",gen)+bytes(SLOT_LEN-12)

def occupied_slot(gen,frame,data):
    p=bytearray(empty_slot(gen));p[4]=1
    struct.pack_into("<H",p,12,len(data));p[14:18]=frame[54:58];p[24:24+len(data)]=data
    return bytes(p)

def guarded_call(f,req,reply,state):
    p=ctypes.create_string_buffer(b"A"+req+b"B")
    o=ctypes.create_string_buffer(b"C"+reply+b"D")
    s=ctypes.create_string_buffer(b"E"+state+b"F")
    before=p.raw,o.raw,s.raw
    r=f(ctypes.addressof(p)+1,len(req),ctypes.addressof(o)+1,len(reply),ctypes.addressof(s)+1,len(state))
    assert p.raw==before[0]
    assert o.raw[:1]==before[1][:1] and o.raw[len(reply)+1:]==before[1][len(reply)+1:]
    assert s.raw[:1]==before[2][:1] and s.raw[len(state)+1:]==before[2][len(state)+1:]
    return r,o.raw[1:len(reply)+1],s.raw[1:len(state)+1]

def build_subjects(d,core,publish=None,take=None):
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    assert base.sha(dispatch.UDP.read_bytes())==dispatch.UDP_LOCK
    pub=PUBLISH.read_bytes() if publish is None else publish
    tak=TAKE.read_bytes() if take is None else take
    inputs=[
      ("owner-admit",inspect.ADMIT.read_bytes(),"eth_admit"),
      ("owner-raw",inspect.RAW.read_bytes(),"ipv6_exthdr_datagram"),
      ("owner-gate",dispatch.GATE.read_bytes(),"ipv6_dispatch_gate"),
      ("owner-udp",dispatch.UDP.read_bytes(),"ipv6_udp_input"),
      ("owner-publish",pub,"udp6_owned_publish"),
      ("owner-take",tak,"udp6_owned_take"),
    ]
    native=[qemu.subject(d,label,core,s,{"f0":sym}) for label,s,sym in inputs]
    da=d/"dispatch.o";oa=d/"owner.o";adapter=d/"adapters.o"
    base.cmd("cc","-c","-o",str(da),str(dispatch.ADAPTER))
    base.cmd("cc","-c","-o",str(oa),str(ADAPTER))
    base.cmd("ld","-r","-o",str(adapter),str(da),str(oa))
    return native,adapter

def build(d,core,publish=None,take=None):
    subjects,adapter=build_subjects(d,core,publish,take)
    so=d/"owner.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    return inspect.configure(lib.net_udp6_owned_receive),inspect.configure(lib.udp6_owned_take),inspect.configure(lib.udp6_owned_publish),{"shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}}

def expected_data(oracle,frame):
    result,meta=dispatch.expected(oracle,frame,2048)
    if result in (base.C_BAD,base.ABI_BAD):return None
    assert meta[7]==0 and result&65535==48
    n=result>>16
    return frame[62:62+n]

def gen(g):return struct.pack("<I",g)

def recv(f,frame,slot,g):
    command=gen(g)
    r,o,s=guarded_call(f,frame,slot,command)
    assert s==command
    return r,o

def take(f,slot,g,cap):
    return guarded_call(f,gen(g),b"\xa5"*cap,slot)

def exercise(receive,consume,primitive,oracle):
    count={"published":0,"rejected_frames":0,"taken":0,"occupied":0,"stale":0,"capacity":0,"empty":0,"other_guard":0}
    epoch=0;slot=empty_slot()
    for frame in dispatch.traffic():
        data=expected_data(oracle,frame)
        got=recv(receive,frame,slot,epoch)
        if data is None:
            assert got==(BAD,slot),("bad frame",got[0])
            count["rejected_frames"]+=1
            continue
        expected=occupied_slot(epoch,frame,data)
        assert got==(len(data),expected),("publish",len(data),got[0])
        count["published"]+=1
        assert recv(receive,frame,expected,epoch)==(BUSY,expected),("busy",)
        count["occupied"]+=1
        assert recv(receive,frame,expected,epoch+1)==(STALE,expected),("stale publish",)
        count["stale"]+=1
        goodcap=len(data)+7
        assert take(consume,expected,epoch+1,goodcap)==(STALE,b"\xa5"*goodcap,expected),("stale take",)
        count["stale"]+=1
        if data:
            cap=len(data)-1
            assert take(consume,expected,epoch,cap)==(NOSPACE,b"\xa5"*cap,expected),("capacity",)
            count["capacity"]+=1
        new=empty_slot(epoch+1)
        assert take(consume,expected,epoch,len(data))==(len(data),data,new),("exact take",len(data))
        assert take(consume,expected,epoch,goodcap)==(len(data),data+b"\xa5"*7,new),("take",len(data))
        count["taken"]+=1
        assert take(consume,new,epoch,goodcap)==(STALE,b"\xa5"*goodcap,new),("stale replay",)
        count["stale"]+=1
        assert take(consume,new,epoch+1,goodcap)==(EMPTY,b"\xa5"*goodcap,new),("empty",)
        count["empty"]+=1
        epoch+=1;slot=new
    frame=inspect.make_frame(dispatch.udp_packet(b"owned native"))
    for size in (0,1,23,1487,1489):
        malformed=bytes(size)
        assert recv(receive,frame,malformed,0)==(INVAL,malformed),("slot bounds",)
        count["other_guard"]+=1
    for off in (0,4,5,7,12,14,18,23):
        bad=bytearray(empty_slot());bad[off]=0xff;bad=bytes(bad)
        assert recv(receive,frame,bad,0)==(INVAL,bad),("slot shape",)
        assert take(consume,bad,0,32)==(INVAL,b"\xa5"*32,bad),("take shape",)
        count["other_guard"]+=2
    for ctl in (b"",bytes(3),bytes(5)):
        assert guarded_call(receive,frame,slot,ctl)==(INVAL,slot,ctl),("command",)
        assert guarded_call(consume,ctl,b"\xa5"*32,slot)==(INVAL,b"\xa5"*32,slot),("take command",)
        count["other_guard"]+=2
    high=empty_slot(0xffffffff)
    assert recv(receive,frame,high,0xffffffff)==(OVERFLOW,high),("publish overflow",)
    high=occupied_slot(0xffffffff,frame,b"owned native")
    assert take(consume,high,0xffffffff,32)==(OVERFLOW,b"\xa5"*32,high),("take overflow",)
    count["other_guard"]+=2
    for fake in (0,0xffffffff,(12<<16)|47,(1465<<16)|48,(99<<16)|48):
        cmd=struct.pack("<II",0,fake)
        assert guarded_call(primitive,frame,empty_slot(),cmd)==(BAD,empty_slot(),cmd),("forged view",)
        count["other_guard"]+=1
    return count

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,_=base.build_oracle(a.linux_source,d)
        r,t,g,receipt=build(d,core);count=exercise(r,t,g,oracle)
        pub=PUBLISH.read_bytes();take_src=TAKE.read_bytes()
        assert pub.split(b"fn owner_shape",1)[1]==take_src.split(b"fn owner_shape",1)[1]
        # Real compiled semantic changes, not source/syntax refusal.
        mutants=[
          ("publish",b"compare.eq(bstat,bz)",b"compare.eq(bstat,bstat)"),
          ("publish",b"compare.eq(actual,expected)",b"compare.eq(actual,actual)"),
          ("take",b"compare.le(len,cap64)",b"compare.lt(len,cap64)"),
          ("take",b"int.add.wrap(rgen,r1)",b"int.add.wrap(rgen,rgen)"),
          ("take",b'first:usize = const() {"value":12}',b'first:usize = const() {"value":24}'),
        ]
        detected=[]
        for i,(which,old,new) in enumerate(mutants):
            src=pub if which=="publish" else take_src;assert src.count(old)==1
            sub=d/("m"+str(i));sub.mkdir()
            kw={which:src.replace(old,new)}
            mr,mt,mg,_=build(sub,core,**kw)
            try:exercise(mr,mt,mg,oracle)
            except AssertionError as exc:
                assert isinstance(exc.args[0],tuple)
                detected.append(i)
            else:raise AssertionError(("undetected compiled mutant",i))
        print(json.dumps({**receipt,**count,"compiled_mutants_rejected":detected,"publish_source_sha256":base.sha(pub),"take_source_sha256":base.sha(take_src),"no_socket_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
