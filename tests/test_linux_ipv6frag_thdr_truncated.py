#!/usr/bin/env python3
"""Pinned Linux ipv6frag_thdr_truncated vs native exact skip body."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base

SOURCE=base.ROOT/"src/linux_ipv6frag_thdr_truncated.hepta"
MAX_START=2147459051
ABI_BAD=0xffffffea
LOCK={
 "include/net/ipv6_frag.h":("41d9fc6965f9a0cd5b624b6f400c7f27a538913b","54ba75359f3db4ce13f1f17b9a18a8dae47b8d4461f205dbc3e36a40e6db6ed8"),
 "include/uapi/linux/tcp.h":("03772dd4d39927f460681dd9ce71431abb8e76a5","6d981a5001fb09d406e1eb5046c1809743b9618e66d4d6f3360837986dc4c211"),
 "include/uapi/linux/udp.h":("877fb02df8fba888f75c4e067ca68ece767a3f9f","047b9232471566bbc5322b4a942f0d0e3d40df8781529115eeb48ce270a7e2f4"),
 "include/uapi/linux/icmpv6.h":("4eaab89e2856d3eedc1ccb4b50b8806f19527238","3931cf259cb038e4376478cbafcfd321708feae642549eee0ecb96d61158458f"),
}

def build_oracle(linux,d):
    base.build_oracle(linux,d)
    text={}
    for path,(oid,digest) in LOCK.items():
        b=(linux/path).read_bytes()
        assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid and base.sha(b)==digest
        text[path]=b.decode()
    structs="\n".join(base.extract(text[path],r"^struct "+name+r" \{[\s\S]+?^\};") for path,name in (
        ("include/uapi/linux/tcp.h","tcphdr"),("include/uapi/linux/udp.h","udphdr"),("include/uapi/linux/icmpv6.h","icmp6hdr")))
    net=base.source_tree(linux)["include/net/ipv6.h"]
    mask=base.extract(net,r"^#define\s+IP6_OFFSET[^\n]+")
    original=base.extract(text["include/net/ipv6_frag.h"],r"^static inline bool\nipv6frag_thdr_truncated\([\s\S]+?\n\}")
    prefix=r"""
#include <stdlib.h>
#define __LITTLE_ENDIAN_BITFIELD 1
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint16_t __sum16;
"""
    wrapper=r"""
_Static_assert(sizeof(struct tcphdr)==20,"original TCP layout");
_Static_assert(sizeof(struct udphdr)==8,"original UDP layout");
_Static_assert(sizeof(struct icmp6hdr)==8,"original ICMPv6 layout");
uint32_t truncated_oracle(const unsigned char *p,size_t n,int start,uint8_t nh) {
    struct sk_buff s={p,(int)n}; uint8_t caller=nh;
    bool ret=ipv6frag_thdr_truncated(&s,start,&caller);
    if(caller!=nh)abort();
    return ret;
}
"""
    c=d/"frag-truncated-original.c";c.write_text((d/"original.c").read_text()+"\n"+"\n".join((prefix,structs,mask,original,wrapper)))
    so=d/"frag-truncated-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).truncated_oracle
    f.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int32,ctypes.c_uint8];f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def original(f,packet,start,nh):
    p=ctypes.create_string_buffer(packet)
    return f(p,len(packet),start,nh)

def cases():
    for p,off,nh in base.case_stream():
        if off<=MAX_START:yield p,off,nh
    for nh in range(256):
        for n in range(0,25):
            for off in (0,1,n,n+1,MAX_START):
                yield bytes(n),off,nh
    # Every raw offset/flag combination and each terminal protocol-size boundary.
    for frag in range(65536):
        for nh,cap in ((6,19),(6,20),(17,7),(17,8),(58,7),(58,8),(50,0),(50,1)):
            yield bytes((nh,0))+struct.pack("!H",frag)+bytes(4+cap),0,44
    # Original helper uses actual skb length, not IPv6 payload declaration.
    for plen in (0,1,7,8,65535):
        p=bytearray(40)
        struct.pack_into("!H",p,4,plen);p[6]=44
        for nh in (6,17,58,50):
            for frag in (0,1,2,4,6,8,65535):
                body=bytes((nh,0))+struct.pack("!H",frag)+bytes(4)
                for n in range(0,25):
                    yield bytes(p)+body+bytes(n),40,44
    # Recognized header declares a length beyond capture, with non-ext next.
    for typ in (0,43,51,60):
        for length in range(256):
            for nh in (6,17,58,50,59,0):
                yield bytes((nh,length)),0,typ

def compare(f,oracle):
    count={"vectors":0,"truncated":0,"not_truncated":0}
    for packet,start,nh in cases():
        want=original(oracle,packet,start,nh)
        got=base.native(f,struct.pack("<IB",start,nh)+packet)
        assert got==(want,b"\xa5"*3),("fragment truncated mismatch",len(packet),start,nh,want,got)
        count["vectors"]+=1;count["truncated"]+=want==1;count["not_truncated"]+=want==0
    return count

def guards(f):
    malformed=[bytes(x) for x in range(5)]
    malformed += [struct.pack("<IB",v,17) for v in (MAX_START+1,0xffffffff)]
    malformed += [struct.pack("<IB",0,17)+bytes(65576)]
    for q in malformed:assert base.native(f,q)==(ABI_BAD,b"\xa5"*3)
    return len(malformed)

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    assert src.split(b"fn skip_core",1)[1]==base.SOURCE.read_bytes().split(b"fn skip_core",1)[1]
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(core,src,d,"truncated")
        count=compare(f,oracle);guard=guards(f)
        mutants=(
          (b"bool.or(failed,nonfirst)",b"bool.and(failed,nonfirst)"),
          (b'hostmask:u64 = const() {"value":63743}',b'hostmask:u64 = const() {"value":65535}'),
          (b'size20:u64 = const() {"value":20}',b'size20:u64 = const() {"value":19}'),
          (b'size8:u64 = const() {"value":8}',b'size8:u64 = const() {"value":7}'),
          (b'size1:u64 = const() {"value":1}',b'size1:u64 = const() {"value":8}'),
          (b"compare.lt(packet,end)",b"compare.le(packet,end)"),
        )
        hit=[]
        for i,(a,b) in enumerate(mutants):
            assert src.count(a)==1
            m,_=base.build_native(core,src.replace(a,b),d,"m"+str(i))
            try:compare(m,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="fragment truncated mismatch"
                hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**count,**h,"guards":guard,"compiled_mutants_rejected":hit,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"no_reassembly_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
