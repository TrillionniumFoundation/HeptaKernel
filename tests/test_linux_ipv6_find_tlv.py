#!/usr/bin/env python3
"""Locked original Linux ipv6_find_tlv, raw linear capture only."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_ipv6_padding_tlv as padding

SOURCE=base.ROOT/"src/linux_ipv6_find_tlv.hepta"
BAD=0xffffffea
MISS=0xffffffff
MAXOFF=2147481599

def build_oracle(linux,d):
    tree=base.source_tree(linux)
    path="include/uapi/linux/in6.h";b=(linux/path).read_bytes();oid,digest=padding.LOCK[path]
    assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid and base.sha(b)==digest
    macro=base.extract(b.decode(),r"^#define IPV6_TLV_PAD1[^\n]+")
    h=base.extract(tree["include/uapi/linux/ipv6.h"],r"struct ipv6_opt_hdr \{[^}]+\} __attribute__\(\(packed\)\);")
    original=base.extract(tree["net/ipv6/exthdrs_core.c"],r"^int ipv6_find_tlv\([\s\S]+?\n\}")
    shim=r"""
#include <stdint.h>
#include <stddef.h>
typedef uint8_t __u8;
struct sk_buff {const unsigned char *data;int len;};
static const unsigned char *skb_network_header(const struct sk_buff *s){return s->data;}
static const unsigned char *skb_tail_pointer(const struct sk_buff *s){return s->data+s->len;}
"""
    wrap=r"""
_Static_assert(sizeof(struct ipv6_opt_hdr)==2,"original header layout");
uint32_t tlv_find_oracle(const unsigned char *p,int n,int off,int type) {
 struct sk_buff s={p,n};
 return ipv6_find_tlv(&s,off,type);
}
"""
    c=d/"find-tlv-original.c";c.write_text("\n".join((shim,macro,h,original,wrap)))
    so=d/"find-tlv-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).tlv_find_oracle;f.argtypes=[ctypes.c_void_p,ctypes.c_int,ctypes.c_int,ctypes.c_int];f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def original(f,p,off,typ):
    buf=ctypes.create_string_buffer(p);return f(buf,len(p),off,typ)

def pack(p,off,typ):return struct.pack("<Ii",off,typ)+p

def cases():
    for tag in range(256):
        for optlen in range(256):
            p=bytes((17,0,tag,optlen,99,0,255,0))
            for typ in (tag,99,0,255,-1,256):yield p,0,typ
    # Target at last byte, and malformed target itself. Match takes
    # precedence over the target length parse; preceding corruption doesn't.
    for tag in range(256):
        p=bytes((17,0))+bytes(5)+bytes((tag,))
        for typ in (0,tag,-1,tag+256):yield p,0,typ
        p=bytes((17,0,23,255,tag,0,0,0))
        for typ in (23,tag,0,255,-2147483648):yield p,0,typ
    for hlen in range(256):
        size=(hlen+1)*8
        for delta in (-2,-1,0,1):
            p=bytes((17,hlen))+bytes(max(0,size+delta-2))
            for typ in (0,1,255,-1,2147483647):yield p,0,typ
    for off in (0,1,2,40,2048,65535,65567,65573,65575,MAXOFF):
        for typ in (0,1,255,-1,-2147483648,256,2147483647):
            for n in (0,1,2,7,8,9,16):
                if off<=65567:p=bytes(off)+bytes(n)
                else:p=bytes(n)
                yield p[:65575],off,typ
    rng=random.Random(0x9122439)
    for _ in range(90000):
        off=rng.randrange(0,129);hlen=rng.randrange(0,32);size=(hlen+1)*8
        body=bytearray();tags=[]
        while len(body)<size-2:
            if rng.randrange(4)==0:body.append(0);tags.append(0);continue
            tag=rng.randrange(1,256);ln=min(size-2-len(body)-2,rng.randrange(16));tags.append(tag)
            if ln<0:body.append(tag)
            else:body+=bytes((tag,ln))+rng.randbytes(ln)
        p=rng.randbytes(off)+bytes((17,hlen))+bytes(body)
        if rng.randrange(4)==0:p=p[:rng.randrange(len(p)+1)]
        typ=rng.choice(tags+[0,255,-1,256,rng.randrange(256)])
        yield p[:65575],off,typ

def compare(f,oracle):
    c={"vectors":0,"found":0,"not_found":0,"target_before_own_length":0,"negative_or_wide_type":0}
    for p,off,typ in cases():
        want=original(oracle,p,off,typ);got=base.native(f,pack(p,off,typ))
        assert got==(want,b"\xa5"*3),("tlv locate mismatch",len(p),off,typ,want,got[0])
        c["vectors"]+=1;c["found" if want!=MISS else "not_found"]+=1
        c["negative_or_wide_type"]+=not 0<=typ<=255
        if want!=MISS and typ!=0:
            end=off+(p[off+1]+1)*8
            c["target_before_own_length"]+=want+2>end or want+2+p[want+1]>end
    return c

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(core,src,d,"tlv-find")
        count=compare(f,oracle)
        bad=[bytes(n) for n in range(8)]+[pack(b"",MAXOFF+1,0),pack(b"",0xffffffff,0),pack(bytes(65576),0,0)]
        for q in bad:assert base.native(f,q)==(BAD,b"\xa5"*3)
        mutants=((b"match:bool = compare.eq(tag64,tt)",b"match:bool = compare.ne(tag64,tt)"),
                 (b"full:bool = compare.le(last,ecap)",b"full:bool = compare.lt(last,ecap)"),
                 (b's1:u64 = const() {"value":1}',b's1:u64 = const() {"value":2}'),
                 (b"to:u64 = int.add.wrap(bend,bl)",b"to:u64 = int.add.wrap(bpos,bl)"),
                 (b"match:bool = compare.eq(tag64,tt)",b"targetmatch:bool = compare.eq(tag64,tt)\n  len2:u64 = const() {\"value\":2}\n  target_end:u64 = int.add.wrap(tpos,len2)\n  target_ok:bool = compare.le(target_end,tstop)\n  match:bool = bool.and(targetmatch,target_ok)"))
        # Mutant #3 instead advances too far, guaranteeing termination.
        mutants=list(mutants);mutants[3]=(b"to:u64 = int.add.wrap(bend,bl)",b"ahead:u64 = const() {\"value\":1}\n  ext:u64 = int.add.wrap(bl,ahead)\n  to:u64 = int.add.wrap(bend,ext)")
        hit=[]
        for i,(a,b) in enumerate(mutants):
            assert src.count(a)==1
            m,_=base.build_native(core,src.replace(a,b),d,"mutant"+str(i))
            try:compare(m,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="tlv locate mismatch";hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**count,**h,"guards":len(bad),"compiled_mutants_rejected":hit,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"no_option_execution_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
