#!/usr/bin/env python3
"""Pinned Linux ip6_parse_tlv(max_count=0) and bounded pad-only UDP chain."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import re
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_ext_dispatch as dispatch
import test_net_udp6_endpoints as endpoint

ROOT=base.ROOT
TLV=ROOT/"src/ipv6_padding_tlv.hepta"
PADUDP=ROOT/"src/ipv6_pad_udp_input.hepta"
LOCK={
 "net/ipv6/exthdrs.c":("09a4552f7f08aa8208eb981c0536c58a3561ecbd","1b3ca3c3e7e764abdc43d2857b183fc2c4113359e0dae75649c08745a5e644b3"),
 "include/uapi/linux/in6.h":("5a47339ef7d7688f3ca50f574d1fa62783fc56fe","4b70a42300079eee8dc3bc9d6c327a04cbd8eb75b2fa9d995d9f0a3306d6b27d"),
}
ABI_BAD=0xffffffea

def build_tlv_oracle(linux,d):
    import hashlib
    text={}
    for path,(oid,digest) in LOCK.items():
        b=(linux/path).read_bytes()
        assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid and base.sha(b)==digest
        text[path]=b.decode()
    original=base.extract(text["net/ipv6/exthdrs.c"],r"^static bool ip6_parse_tlv\([\s\S]+?\n\}")
    constants="\n".join(re.findall(r"^#define IPV6_TLV_[^\n]+",text["include/uapi/linux/in6.h"],re.M))
    shim=r"""
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
struct sk_buff { const unsigned char *data; int off; int drops; };
#define unlikely(x) (x)
#define IS_ENABLED(x) 0
#define SKB_DROP_REASON_IP_INHDR 1
static const unsigned char *skb_transport_header(struct sk_buff *s){return s->data+s->off;}
static const unsigned char *skb_network_header(struct sk_buff *s){return s->data;}
static int skb_network_header_len(struct sk_buff *s){return s->off;}
static void kfree_skb_reason(struct sk_buff *s,int reason){if(reason!=1)abort();s->drops++;}
/* With max_count=0 every non-padding option fails before any handler.
   Trap on accidental use: no invented behavior for general options. */
static bool ipv6_hop_ra(struct sk_buff *s,int off){abort();}
static bool ipv6_hop_ioam(struct sk_buff *s,int off){abort();}
static bool ipv6_hop_jumbo(struct sk_buff *s,int off){abort();}
static bool ipv6_hop_calipso(struct sk_buff *s,int off){abort();}
static bool ip6_tlvopt_unknown(struct sk_buff *s,int off,bool disallow){abort();}
"""
    wrapper=r"""
uint32_t tlv_oracle(const unsigned char *p,int off,int hop) {
    struct sk_buff skb={p,off,0};
    bool ok=ip6_parse_tlv(hop!=0,&skb,0);
    if(skb.drops!=(ok?0:1))abort();
    return ok;
}
"""
    c=d/"tlv-original.c";c.write_text("\n".join((shim,constants,original,wrapper)))
    so=d/"tlv-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).tlv_oracle
    f.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_int];f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def tlv_original(f,packet,off,hop):
    n=(packet[off+1]+1)*8
    assert off+2<=len(packet) and off+n<=len(packet)
    p=ctypes.create_string_buffer(packet)
    return f(p,off,hop)

def expected_tlv(f,p):
    if not 2<=len(p)<=2048 or (p[1]+1)*8>len(p):return ABI_BAD
    a=tlv_original(f,p,0,0);b=tlv_original(f,p,0,1)
    assert a==b
    return a

def chain_expected(tlv,skip,find_oracle,p):
    if not 56<=len(p)<=65575 or p[0]>>4!=6 or p[6] not in (0,60):return base.C_BAD
    total=int.from_bytes(p[4:6],"big")
    end=40+total
    if total<16 or end>len(p):return base.C_BAD
    first=p[6];off=40
    if off+2>end:return base.C_BAD
    n=(p[off+1]+1)*8
    if off+n>end or not tlv_original(tlv,p[:end],off,first==0):return base.C_BAD
    next_type=p[off];off+=n
    if next_type==60 and first==0:
        if off+2>end:return base.C_BAD
        n=(p[off+1]+1)*8
        if off+n>end or not tlv_original(tlv,p[:end],off,0):return base.C_BAD
        next_type=p[off];off+=n
    if next_type!=17 or off+8>end:return base.C_BAD
    s,meta=base.original(skip,p[:end],40,first)
    assert s==off and meta==b"\x11\0\0"
    if find_oracle is not None:
        fr,fm=find.original(find_oracle,p[:end],0,17,0,3)
        assert fr==17 and int.from_bytes(fm[:4],"little")==off
    size=end-off
    if int.from_bytes(p[off+4:off+6],"big")!=size or p[off+6:off+8]==b"\0\0":return base.C_BAD
    if dispatch.checksum(p[8:40]+struct.pack("!I3xB",size,17)+p[off:end])!=0:return base.C_BAD
    return ((size-8)<<16)|(off+8)

def partitions(n):
    if n==0:yield b"";return
    for tail in partitions(n-1):yield b"\0"+tail
    for k in range(2,n+1):
        for tail in partitions(n-k):yield bytes((1,k-2))+bytes(k-2)+tail

def tlv_cases():
    rng=random.Random(0x9122421)
    for typ in range(256):
        for length in range(256):
            yield bytes((17,0,typ,length,0,0,0,0))
    for body in partitions(6):
        p=bytes((17,0))+body
        yield p
        for i in range(2,8):
            q=bytearray(p);q[i]^=2;yield bytes(q)
        for i in range(8):yield p[:i]
    for h in range(256):
        n=(h+1)*8
        for body in (bytes(n-2),bytes((1,min(255,n-4)))+bytes(n-4)):
            p=bytes((17,h))+body
            yield p;yield p[:n-1]
            if n<2048:yield p+b"\xaa"
    for _ in range(18000):
        h=rng.randrange(0,16)
        n=(h+1)*8
        p=bytes((rng.randrange(256),h))+rng.randbytes(n-2)
        if rng.randrange(3)==0:p=p[:rng.randrange(n+1)]
        yield p

def make_frame(port,data,types,pads):
    old=endpoint.packet(port,data)[14:]
    exts=b"".join(bytes((types[i+1] if i+1<len(types) else 17,0))+pads[i] for i in range(len(types)))
    return inspect.make_frame(inspect.make_ip(types[0],exts+old[40:]))

def chain_cases():
    rng=random.Random(0x9122422);pads=list(partitions(6))
    for types in ((0,),(60,),(0,60)):
        for i in range(len(pads)):
            for n in (0,1,2,3,7,8,31,127,511,1440,65511 if len(types)==2 else 65519):
                pp=[pads[(i+j)%len(pads)] for j in range(len(types))]
                p=make_frame(3771,rng.randbytes(n),types,pp)[14:]
                yield p
                for off in (4,5,40,41,42,43,40+8*len(types)+4,40+8*len(types)+6,len(p)-1):
                    q=bytearray(p);q[off]^=0xff;yield bytes(q)
                yield p[:-1]
                q=bytearray(p);q[40+8*len(types)+6:40+8*len(types)+8]=bytes(2);yield bytes(q)
    for types in ((60,0),(0,0),(60,60),(0,60,60),(0,44),(0,43),(0,51),(43,),(51,)):
        yield make_frame(3771,b"abc",types,[pads[0]]*len(types))[14:]
    for _ in range(14000):
        types=rng.choice(((0,),(60,),(0,60),(60,0),(0,0),(60,60),(0,60,60)))
        pp=[rng.choice(pads) if rng.randrange(3)==0 else rng.randbytes(6) for _ in types]
        p=make_frame(3771,rng.randbytes(rng.randrange(0,1441)),types,pp)[14:]
        if rng.randrange(3)==0:p=p[:rng.randrange(len(p)+1)]
        yield p

def compare_tlv(f,orig):
    count=valid=abi=0
    for p in tlv_cases():
        want=expected_tlv(orig,p);got=inspect.call(f,p,3)
        assert got==(want,b"\xa5"*3),("TLV mismatch",len(p),want,got)
        count+=1;valid+=want==1;abi+=want==ABI_BAD
    return {"tlv_vectors":count,"tlv_success":valid,"tlv_abi_refused":abi}

def compare_chain(f,tlv,skip,find_oracle):
    count=valid=0
    for p in chain_cases():
        want=chain_expected(tlv,skip,find_oracle,p);got=inspect.call(f,p,3)
        assert got==(want,b"\xa5"*3),("pad UDP mismatch",len(p),want,got)
        count+=1;valid+=want!=base.C_BAD
    return {"chain_vectors":count,"chain_success":valid}

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    raw=TLV.read_bytes();chain=PADUDP.read_bytes()
    assert raw.split(b"fn pad_profile",1)[1]==chain.split(b"fn pad_profile",1)[1]
    assert chain.split(b"block udp_walk(",1)[1].split(b"fn pad_profile",1)[0]==dispatch.UDP.read_bytes().split(b"block udp_walk(",1)[1]
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);tlv,csha=build_tlv_oracle(a.linux_source,d)
        skip,_=base.build_oracle(a.linux_source,d);find_oracle,_=find.build_oracle(a.linux_source,d)
        f,h=base.build_native(core,raw,d,"tlv");g,k=base.build_native(core,chain,d,"chain")
        c=compare_tlv(f,tlv);w=compare_chain(g,tlv,skip,find_oracle)
        mutated=(
          ("tlv",b'n7:u64 = const() {"value":7}',b'n7:u64 = const() {"value":14}'),
          ("tlv",b"compare.eq(v,bz)",b"compare.eq(v,v)"),
          ("tlv",b"compare.eq(ntyp,n1)",b"compare.eq(ntyp,ntyp)"),
          ("chain",b"bool.and(qhop,more_dst)",b"bool.and(more_dst,more_dst)"),
          ("chain",b"int.sub.wrap(ue,uat)",b"int.sub.wrap(ue,ue)"),
        )
        hit=[]
        for i,(which,old,new) in enumerate(mutated):
            src=raw if which=="tlv" else chain
            assert src.count(old)==1
            m,_=base.build_native(core,src.replace(old,new),d,"mutant"+str(i))
            try:
                if which=="tlv":compare_tlv(m,tlv)
                else:compare_chain(m,tlv,skip,find_oracle)
            except AssertionError as e:
                assert e.args[0][0] in ("TLV mismatch","pad UDP mismatch")
                hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**c,**w,"tlv_native":h,"chain_native":k,"tlv_source_sha256":base.sha(raw),"chain_source_sha256":base.sha(chain),"original_tlv_extraction_sha256":csha,"compiled_mutants_rejected":hit,"no_tx":True},sort_keys=True))
if __name__=="__main__":main()
