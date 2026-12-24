#!/usr/bin/env python3
"""Actual RX capture to pure hypothetical fragment lifecycle diagnostics."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_linux_ipv6_frag_rcv_prefix as rcv
import test_linux_ip6_frag_queue_preinsert as pre
import test_linux_inet_frag_interval as interval
import test_linux_ipv6_frag_key_ecn as key
import test_linux_ip6_frag_queue_postinsert as post
import test_linux_ip6_frag_reasm_prefix as reasm
import test_net_ipv6_find_inspect as findnet
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu
import test_net_ip6_frag_preinsert_inspect as pred
import test_net_frag_interval_inspect as intervalnet
import test_net_ipv6_frag_key_ecn_inspect as keynet
import test_net_ipv6_frag_rcv_prefix_inspect as rcvnet

ROOT=base.ROOT
ADAPTER=ROOT/"arch/x86_64/net_ipv6_frag_lifecycle_views.S"
BAD=0xffffffea

def make_control(qlen,flags,runs,sec,*,prior=0,prep=1,success=1,cb=0,idx=0):
    meat=sum(b-a for a,b in runs)
    template=post.pack(nh=idx&65535,mx=qlen&65535,oldnh=(idx+1)&65535,prior=prior,success=success,dev=idx&1,clock=idx&3,meat=meat,qlen=qlen,oldiif=-idx,deviif=idx+1,truesize=idx+4096,tstamp=idx*65537,refdst=0x1234567890abcdef^idx)
    return template+bytes((prep,))+struct.pack("<HHH",cb,123,456)+intervalnet.fixture(qlen,flags,runs,sec)

def make_frame(raw,n,prefix,ecn):
    if raw is None:return inspect.make_frame(inspect.make_ip(17,bytes(n)))
    f=bytearray(pred.make_frame(raw,bytes(n),prefix=prefix))
    f[15]=(f[15]&0xcf)|(ecn<<4)
    return bytes(f)

def expected(oracles,frame,cap,s):
    rcv_c,find_c,pre_c,int_c,key_c,post_c,reasm_c=oracles
    out=bytearray(b"\xa5"*cap)
    if cap<112 or not 72<=len(s)<=200 or s[60]>1:return BAD,bytes(out)
    r,meta=rcvnet.expected(rcv_c,find_c,frame,2048,s[61:67])
    out[:20]=meta[:20]
    if r!=0:return r,bytes(out)
    r,meta=intervalnet.expected(pre_c,find_c,int_c,frame,2048,s[67:])
    out[20:52]=meta[:32]
    if r!=0:return r,bytes(out)
    iif=s[36:40] if s[14]==1 else bytes(4)
    r,km=keynet.expected(key_c,find_c,frame,2048,iif+s[11:12])
    if r!=0:
        out[50]=2
        return BAD,bytes(out)
    req=bytearray(s[:60])
    start,end,qlen=struct.unpack_from("<III",meta,0)
    data_len=end-start
    netoffset=-(int.from_bytes(frame[18:20],"big")+40-data_len)
    struct.pack_into("<I",req,0,start)
    req[10]=meta[12];req[12]=km[48]
    struct.pack_into("<iI",req,16,netoffset,data_len)
    struct.pack_into("<i",req,28,qlen)
    # malformed synthetic fields remain genuine ABI refusal at post stage.
    if req[13]>1 or req[14]>1 or req[15]>3:
        out[50]=2
        return BAD,bytes(out)
    r,pm=post.original(post_c,bytes(req))
    out[52:100]=pm
    out[50:52]=bytes((1,0))
    if pm[15]:
        reasm_req=reasm.pack(pm[13],s[60],netoffset,qlen)
        _,meta=reasm.original(reasm_c,reasm_req)
        out[100:112]=meta
        out[51]=1
    return r,bytes(out)

# Explicit complete hypotheses after prior interval success, and negative
# cases. The first and final true fragment state pass original receive
# prefix; an atomic datagram may not enter the hypothetical queue path.
SCENARIOS=[
 (8,8,8,1,[(0,8)],1,0,0,1,1,0,None),
 (8,8,8,1,[(0,8)],1,1,1,1,1,0,None),
 (8,8,8,1,[(0,8)],1,0,2,0,0,0,None),
 (1,8,16,2,[(8,16)],1,0,3,1,1,0,(0,0)),
 (65528,7,65528,1,[(0,65528)],1,0,2,1,1,0,(0,0)),
 (1,8,0,0,[],1,0,0,1,1,0,None),
 (9,8,8,0,[(0,8)],1,0,1,1,1,0,None),
 (9,8,16,0,[(0,16)],1,0,2,1,1,0,None),
 (1,16,16,0,[(0,8),(8,16)],1,0,3,1,1,0,None),
 (9,8,8,0,[(0,8)],0,0,0,1,1,0,None),
 (1,8,8,4,[(0,8)],1,0,0,1,1,0,None),
 (1,9,0,0,[],1,0,0,1,1,0,None),
 (0,8,0,0,[],1,0,0,1,1,0,None),
 (None,8,0,0,[],1,0,0,1,1,0,None),
 (1,7,0,0,[],1,0,0,1,1,0,None),
 (1,8,0,0,[],1,0,0,1,1,16,None),
 (9,8,16,0,[(0,8),(4,16)],1,0,0,1,1,0,None),
 (1,8,0,0,[],2,0,0,1,1,0,None),
]
def caseset():
    frames=[];fixtures=[]
    for i,(raw,n,q,f,runs,sec,prior,ecn,prep,ok,cb,prefix) in enumerate(SCENARIOS):
        frames.append(make_frame(raw,n,prefix,ecn))
        fixtures.append(make_control(q,f,runs,sec,prior=prior,prep=prep,success=ok,cb=cb,idx=i))
    return frames,fixtures

FRAMES,FIXTURES=caseset()

def prepare(d,core):
    subjects,adapter=intervalnet.prepare(d,core)
    specs=(("life-rcv",rcv.SOURCE,"linux_ipv6_frag_rcv_prefix"),
           ("life-key-request",keynet.REQUEST,"ip6_frag_key_ecn_request"),
           ("life-key",key.SOURCE,"linux_ipv6_frag_key_ecn"),
           ("life-post",post.SOURCE,"linux_ip6_frag_queue_postinsert"),
           ("life-reasm",reasm.SOURCE,"linux_ip6_frag_reasm_prefix"))
    subjects.extend(qemu.subject(d,label,core,path.read_bytes(),{"f0":sym}) for label,path,sym in specs)
    adapters=[adapter]
    for i,path in enumerate((rcvnet.ADAPTER,keynet.ADAPTER,ADAPTER)):
        obj=d/f"life-{i}.o";base.cmd("cc","-c","-o",str(obj),str(path));adapters.append(obj)
    linked=d/"life-adapters.o";base.cmd("ld","-r","-o",str(linked),*(str(x) for x in adapters))
    return subjects,linked

def count(count,r,out):
    if out[50]==1:
        k="post_pending" if out[51]==0 else ("reasm_continue","reasm_ecn","reasm_oom","reasm_oversize")[out[101]]
    elif out[50]==2:k="post_abi_refused"
    elif out[:20]==b"\xa5"*20:k="receive_abi_refused"
    elif out[20:52]==b"\xa5"*32:k="receive_atomic" if r==1 else "receive_refused"
    else:
        k="interval_"+str(r)
    count[k]=count.get(k,0)+1

def host(d,core,oracles):
    subjects,adapter=prepare(d,core)
    so=d/"life.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,native,name,offset in subjects:
        addr=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(native))==native
    f=inspect.configure(lib.net_ipv6_frag_lifecycle_inspect)
    c={};n=0
    for i in range(65536+len(FRAMES)):
        if i<len(FRAMES):frame,ctl=FRAMES[i],FIXTURES[i]
        else:
            raw=i-len(FRAMES);j=raw%len(FIXTURES)
            frame=make_frame(raw,raw%17,intervalnet.PREFIXES[raw%5],raw&3)
            ctl=FIXTURES[j]
        want=expected(oracles,frame,112,ctl);got=findnet.call(f,frame,112,ctl)
        assert got==want,("lifecycle",i,want[0],got[0],want[1].hex(),got[1].hex())
        count(c,*want);n+=1
    for at,v in ((11,16),(13,2),(14,2),(15,4)):
        bad=bytearray(FIXTURES[0]);bad[at]=v;bad=bytes(bad)
        want=expected(oracles,FRAMES[0],112,bad)
        assert want[0]==BAD and want[1][50]==2 and want[1][52:]==b"\xa5"*60
        got=findnet.call(f,FRAMES[0],112,bad)
        assert got==want
        count(c,*want);n+=1
    guards=0
    for cap in (0,19,20,51,52,99,100,111):
        assert findnet.call(f,FRAMES[0],cap,FIXTURES[0])==(BAD,b"\xa5"*cap);guards+=1
    for control in (bytes(71),bytes(201),FIXTURES[0][:60]+b"\x02"+FIXTURES[0][61:]):
        assert findnet.call(f,FRAMES[0],112,control)==(BAD,b"\xa5"*112);guards+=1
    return {"vectors":n,**c,"guard_cases":guards,"host_shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}},subjects,adapter

def derive():
    # Reuse actual previously qualified observer's immutable roster pattern.
    old_fixtures=intervalnet.FIXTURES
    try:
        intervalnet.FIXTURES=FIXTURES
        s=intervalnet.derive()
    finally:intervalnet.FIXTURES=old_fixtures
    s=s.replace("movl $14,%ecx","movl $"+str(len(FIXTURES))+",%ecx").replace("call net_frag_interval_inspect","call net_ipv6_frag_lifecycle_inspect").replace("interval_fixture_copy: .skip 133","interval_fixture_copy: .skip 200")
    a="    movl inspect_scratch+36(%rip),%eax\n    call hex32\n"
    b=a+"".join(f"    movl inspect_scratch+{x}(%rip),%eax\n    call hex32\n" for x in range(40,120,4))
    for x,y in ((a,b),("inspect_scratch+40(%rip),%rdi","inspect_scratch+120(%rip),%rdi"),("$(2064-40)","$(2064-120)")):
        assert s.count(x)==1,x;s=s.replace(x,y)
    return s

def main():
    p=argparse.ArgumentParser();p.add_argument("--core",type=Path,required=True);p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True);p.add_argument("--qemu",type=Path,required=True)
    a=p.parse_args();core=a.core.resolve();kernel=a.kernel.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER and base.sha(kernel.read_bytes())==qemu.KERNEL_COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracles=[];hashes={}
        for label,m in (("rcv",rcv),("find",find),("pre",pre),("interval",interval),("key",key),("post",post),("reasm",reasm)):
            sub=d/label;sub.mkdir();f,h=m.build_oracle(a.linux_source,sub);oracles.append(f);hashes[label]=h
        h,subjects,adapter=host(d,core,oracles)
        for path,want in qemu.LOCK.items():assert base.sha(path.read_bytes())==want
        queue=qemu.subject(d,"life-queue",kernel,qemu.QUEUE.read_bytes(),dict(zip(("f0","f1","f2","f3","f4","f5"),("net_init","net_poll","net_submit","net_recycle_coupled","net_tx_done","net_rx_release"))))
        observer=d/"life-observer.S";observer.write_text(derive())
        frames=FRAMES*16;img,digest=qemu.build(d,observer,adapter,[queue,*subjects],len(frames))
        idx=0;counts={}
        def compare(o,frame,cap,state):
            nonlocal idx
            result=expected(oracles,frame,cap,FIXTURES[idx%len(FIXTURES)]);idx+=1
            count(counts,*result);return result
        normal=qemu.execute(a.qemu.resolve(),img,frames,None,expected_fn=compare,meta_words=28)
        assert all(counts.get(k,0)>0 for k in ("reasm_continue","reasm_ecn","reasm_oom","reasm_oversize","post_pending","receive_atomic","receive_refused","interval_1","interval_2","interval_3"))
        controls={}
        for macro in ("NET_SPLIT_BAD_RX_EOP","NET_SPLIT_BAD_RX_ERROR"):
            other,sha=qemu.build(d,observer,adapter,[queue,*subjects],1,macro)
            controls[macro]={**qemu.execute(a.qemu.resolve(),other,frames[:1],None,error=True,expected_fn=compare,meta_words=28),"image_sha256":sha}
        print(json.dumps({"host":h,"qemu_e1000":{**normal,**counts,"image_sha256":digest,"derived_observer_sha256":base.sha(observer.read_bytes()),"descriptor_controls":controls},"original_extraction_sha256":hashes,"hypothetical_copied_queue_only":True,"no_actual_insert_reassembly_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
