#!/usr/bin/env python3
"""Actual original IPv6 fq_find key normalization, full addr type and ECN table."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base

SOURCE=base.ROOT/"src/linux_ipv6_frag_key_ecn.hepta"
ABI_BAD=0xffffffea
LOCK={
 "net/ipv6/addrconf_core.c":("29095c90aa16b19fcb7a7fff1d5b99c2150563aa","aa686e7e680804d2187a24721c029fb6e3d19b13edea6653b20653ff54e32bed"),
 "net/ipv6/reassembly.c":("8418ed9423f4bb923d4d06a07aae704d91f94774","1fd499a387577cb1186707a183519fedb2d65f3a202ef156ba27a3409d7ed4de"),
 "net/ipv4/inet_fragment.c":("c18da91c1f031ee0b97f9e072837d053380da2f2","115932ebbd305388520a025c7ab9390bc42babc3e035742299d2960c05c2deb0"),
 "include/net/ipv6_frag.h":("41d9fc6965f9a0cd5b624b6f400c7f27a538913b","54ba75359f3db4ce13f1f17b9a18a8dae47b8d4461f205dbc3e36a40e6db6ed8"),
 "include/net/inet_frag.h":("b02d2472b003ec6e7b8e391d56115e8f0578ca61","30e345549c7c4741151c0f3512f814f58de5d7056e85360ec4cbffed76424b5d"),
 "include/net/inet_ecn.h":("827b87a95dab3f1f02f966fa7f9346da73ff70a3","ecd0c958702ca4edc575f4c015c6ffb11b7c8829cc6fb83dc2df67236ad6d0a9"),
 "include/net/dsfield.h":("a59a57ffc5468cba81199cc00e6edf296b5d021b","bf42b1ae18ebfe3cb05f50f110c3e3ca6c6d020ffd9f9fe476c742fb88ec4c6b"),
}

def build_oracle(linux,d):
    text=base.source_tree(linux)
    for path,(oid,digest) in LOCK.items():
        b=(linux/path).read_bytes()
        assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid and base.sha(b)==digest
        text[path]=b.decode()
    net=text["include/net/ipv6.h"];uapi=text["include/uapi/linux/ipv6.h"];af=text["net/ipv6/addrconf_core.c"]
    reasm=text["net/ipv6/reassembly.c"];common=text["net/ipv4/inet_fragment.c"];inf=text["include/net/inet_frag.h"]
    macros="\n".join(re.findall(r"^#define IPV6_ADDR_(?:ANY|UNICAST|MULTICAST|LOOPBACK|LINKLOCAL|SITELOCAL|COMPATv4|MAPPED|SCOPE_[A-Z]+)\s+[^\n]+",net,re.M))
    macros+="\n"+base.extract(net,r"^#define IPV6_ADDR_MC_SCOPE\(a\)[^\n]+\n[^\n]+")
    macros+="\n"+base.extract(af,r"^#define IPV6_ADDR_SCOPE_TYPE[^\n]+")
    macros+="\n"+"\n".join(re.findall(r"^#define\s+IPFRAG_ECN_[^\n]+",inf,re.M))
    definitions=base.extract(text["include/net/ipv6_frag.h"],r"^enum ip6_defrag_users \{[\s\S]+?\n\};")
    definitions+="\n"+base.extract(text["include/net/inet_ecn.h"],r"^enum \{\s*INET_ECN_NOT_ECT[\s\S]+?\n\};")
    structures=base.extract(uapi,r"struct ipv6hdr \{[\s\S]+?\n\};")
    structures+="\n"+base.extract(inf,r"struct frag_v6_compare_key \{[\s\S]+?\n\};")
    address=base.extract(af,r"^static inline unsigned int ipv6_addr_scope2type\([\s\S]+?\n\}")
    address+="\n"+base.extract(af,r"^int __ipv6_addr_type\([\s\S]+?\n\}")
    address+="\n"+base.extract(net,r"^static inline int ipv6_addr_type\([\s\S]+?\n\}")
    key=base.extract(reasm,r"^static struct frag_queue \*\nfq_find\([\s\S]+?\n\}")
    ecn=base.extract(text["include/net/dsfield.h"],r"^static inline __u8 ipv6_get_dsfield\([\s\S]+?\n\}")
    ecn+="\n"+base.extract(reasm,r"^static u8 ip6_frag_ecn\([\s\S]+?\n\}")
    ecn+="\n"+base.extract(common,r"^const u8 ip_frag_ecn_table\[16\] = \{[\s\S]+?\n\};")
    shim=r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
typedef uint8_t u8;
typedef uint8_t __u8;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef uint32_t u32;
#define __force
#define __LITTLE_ENDIAN_BITFIELD 1
#define __struct_group(TAG, NAME, ATTRS, MEMBERS...) union { struct { MEMBERS } ATTRS; struct { MEMBERS } ATTRS NAME; }
#define container_of(ptr,type,member) ((type *) ((char *)(ptr)-offsetof(type,member)))
"""
    mock=r"""
struct inet_frag_queue {int unused;};
struct frag_queue {struct inet_frag_queue q;};
struct net {struct {void *fqdir;} ipv6;};
static struct frag_v6_compare_key captured;
static unsigned calls;
static struct inet_frag_queue *inet_frag_find(void *dir,void *key) {
    memcpy(&captured,key,sizeof(captured));calls++;
    return NULL; /* no actual lookup or allocation */
}
"""
    wrapper=r"""
_Static_assert(sizeof(struct ipv6hdr)==40,"IPv6 header layout");
_Static_assert(sizeof(struct frag_v6_compare_key)==44,"key layout");
_Static_assert(offsetof(struct frag_v6_compare_key,user)==32,"key user");
_Static_assert(offsetof(struct frag_v6_compare_key,id)==36,"key id");
_Static_assert(offsetof(struct frag_v6_compare_key,iif)==40,"key iif");
void key_oracle(const unsigned char *in,unsigned char *out) {
    struct ipv6hdr hdr={0};struct net net={0};uint32_t id;int iif;
    memcpy(&hdr.saddr,in,16);memcpy(&hdr.daddr,in+16,16);
    memcpy(&id,in+32,4);memcpy(&iif,in+36,4);
    memcpy(&hdr,in+40,2);
    calls=0;
    if(fq_find(&net,id,&hdr,iif)!=NULL || calls!=1)abort();
    memcpy(out,&captured,44);
    uint32_t type=__ipv6_addr_type(&hdr.daddr);
    memcpy(out+44,&type,4);
    out[48]=ip6_frag_ecn(&hdr);
    out[49]=in[42]|out[48];
    out[50]=ip_frag_ecn_table[out[49]];
    out[51]=ip_frag_ecn_table[in[42]];
}
"""
    c=d/"key-original.c";c.write_text("\n".join((shim,macros,definitions,structures,address,mock,key,ecn,wrapper)))
    so=d/"key-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).key_oracle
    f.argtypes=[ctypes.c_void_p,ctypes.c_void_p];f.restype=None
    return f,base.sha(c.read_bytes())

def original(f,req):
    p=ctypes.create_string_buffer(req);o=ctypes.create_string_buffer(52)
    f(p,o);return o.raw

def cases():
    rng=random.Random(0x9122428)
    for prefix in range(65536):
        dest=prefix.to_bytes(2,"big")+rng.randbytes(14)
        iif=(0,1,2,65535,0x7fffffff,0x80000000,0xffffffff)[prefix%7]
        yield rng.randbytes(16)+dest+rng.randbytes(4)+struct.pack("<I",iif)+rng.randbytes(2)+bytes((prefix%16,))
    # IPv6 special prefix classes, all multicast scope/flag combinations,
    # mapped, compatible, loopback, unspecified, link/site-local/ULA.
    for dest in (bytes(16),(1).to_bytes(16,"big"),(2).to_bytes(16,"big"),bytes(10)+b"\xff\xff"+bytes(4),
                 bytes.fromhex("00000000000000000000ffffc0000201"),bytes.fromhex("000000000000000000000000c0000201"),
                 bytes.fromhex("00000000000000010000000000000000")):
        for iif in (0,1,2,65535,0x7fffffff,0x80000000,0xffffffff):
            for mask in range(16):
                for ecn in range(4):
                    yield rng.randbytes(16)+dest+rng.randbytes(4)+struct.pack("<I",iif)+bytes((0x60,ecn<<4,mask))
    for prefix in (0,0x1f,0x20,0x7f,0xfc,0xfd,0xfe,0xff):
        for second in range(256):
            for mask in (0,1,2,4,8,15):
                yield bytes(16)+bytes((prefix,second))+bytes(14)+bytes.fromhex("deadbeef")+struct.pack("<I",0x12345678)+bytes((0x6f,0xff,mask))
    for header in range(65536):
        for mask in (header%16,0,15):
            yield rng.randbytes(16)+bytes.fromhex("fe800000000000000000000000000001")+rng.randbytes(4)+struct.pack("<I",7)+header.to_bytes(2,"big")+bytes((mask,))
    for _ in range(100000):
        yield rng.randbytes(40)+rng.randbytes(2)+bytes((rng.randrange(16),))

def compare(f,oracle):
    counts={"vectors":0,"iif_preserved":0,"ecn_drop":0,"ecn_ce":0,"ecn_zero":0}
    for req in cases():
        want=original(oracle,req)
        got=base.native(f,req,52)
        assert got==(0,want),("key/ecn mismatch",req.hex(),want.hex(),got[0],got[1].hex())
        counts["vectors"]+=1
        counts["iif_preserved"]+=want[40:44]!=bytes(4)
        counts["ecn_drop"]+=want[50]==255
        counts["ecn_ce"]+=want[50]==3
        counts["ecn_zero"]+=want[50]==0
    return counts

def guards(f):
    bad=[bytes(n) for n in range(43)]+[bytes(44)]+[bytes(42)+bytes((v,)) for v in (16,17,255)]
    for q in bad:assert base.native(f,q,52)==(ABI_BAD,b"\xa5"*52)
    for cap in range(52):assert base.native(f,bytes(43),cap)==(ABI_BAD,b"\xa5"*cap)
    return len(bad)+52

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(core,src,d,"key")
        count=compare(f,oracle);guard=guards(f)
        mutants=(
          (b'keepmask:u64 = const() {"value":34}',b'keepmask:u64 = const() {"value":2}'),
          (b'netff:u64 = const() {"value":4294901760}',b'netff:u64 = const() {"value":65535}'),
          (b'v128:u8 = const() {"value":128}',b'v128:u8 = const() {"value":64}'),
          (b"bool.and(has_nonect,multiple)",b"bool.or(has_nonect,multiple)"),
          (b"bool.and(hasce,hasect)",b"bool.or(hasce,hasect)"),
          (b'shift:u64 = const() {"value":4}',b'shift:u64 = const() {"value":5}'),
        )
        hit=[]
        for i,(old,new) in enumerate(mutants):
            assert src.count(old)==1
            m,_=base.build_native(core,src.replace(old,new),d,"m"+str(i))
            try:compare(m,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="key/ecn mismatch"
                hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**count,**h,"guards":guard,"compiled_mutants_rejected":hit,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"no_lookup_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
