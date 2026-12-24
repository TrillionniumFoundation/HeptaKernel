#!/usr/bin/env python3
"""Exact Linux ip6_frag_queue pre-insert scalar stage; no real queue/reassembly."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base

SOURCE=base.ROOT/"src/linux_ip6_frag_queue_preinsert.hepta"
ABI_BAD=0xffffffb6
ENOENT=0xfffffffe
EINVAL=0xffffffea
PROBLEM=0xffffffff
LOCK={
 "net/ipv6/reassembly.c":("8418ed9423f4bb923d4d06a07aae704d91f94774","1fd499a387577cb1186707a183519fedb2d65f3a202ef156ba27a3409d7ed4de"),
 "include/net/inet_frag.h":("b02d2472b003ec6e7b8e391d56115e8f0578ca61","30e345549c7c4741151c0f3512f814f58de5d7056e85360ec4cbffed76424b5d"),
}

def build_oracle(linux,d):
    text=base.source_tree(linux)
    for path,(oid,digest) in LOCK.items():
        b=(linux/path).read_bytes()
        assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid and base.sha(b)==digest
        text[path]=b.decode()
    net=text["include/net/ipv6.h"]
    lip=text["include/linux/ipv6.h"]
    uapi=text["include/uapi/linux/ipv6.h"]
    reasm=text["net/ipv6/reassembly.c"]
    flags=base.extract(text["include/net/inet_frag.h"],r"^enum \{\s*INET_FRAG_FIRST_IN[\s\S]+?\n\};")
    structures=base.extract(net,r"struct frag_hdr \{[^}]+\};")+"\n"+base.extract(uapi,r"struct ipv6hdr \{[\s\S]+?\n\};")
    defs=base.extract(net,r"^#define\s+IP6_MF[^\n]+")+"\n"+base.extract(lip,r"^#define\s+IPV6_MAXPLEN[^\n]+")
    original=base.extract(reasm,r"^static int ip6_frag_queue\([\s\S]+?\n\}")
    # Exact contiguous prefix including scalar branches and visible callback
    # requests. Instrument offset/end only after original calculation.
    prefix=original[original.index("\tint offset, end, fragsize;"):original.index("\n\terr = -ENOMEM;")]
    anchor="((u8 *)(fhdr + 1) - (u8 *)(ipv6_hdr(skb) + 1)));"
    assert prefix.count(anchor)==1
    prefix=prefix.replace(anchor,anchor+"\n\tobserved->offset=(uint32_t)offset; observed->end=(uint32_t)end;")
    labels=original[original.index("discard_fq:\n"):original.rindex("\n}")]
    shim=r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint8_t __u8;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef uint32_t u32;
#define __LITTLE_ENDIAN_BITFIELD 1
#define __struct_group(TAG, NAME, ATTRS, MEMBERS...) union { struct { MEMBERS } ATTRS; struct { MEMBERS } ATTRS NAME; }
#define BIT(x) (1UL<<(x))
#define CHECKSUM_COMPLETE 2
#define SKB_DR(reason) int reason=0
#define SKB_DR_SET(reason,v) (reason=1)
#define DUP_FRAG 1
#define __IP6_INC_STATS(net,idev,stat) ((void)0)
struct net { int unused; };
struct net_device { int unused; };
struct inet6_dev { int unused; };
/* Fixture has CHECKSUM_NONE; ECN value unused in the selected prefix.
   Record callback requests, never execute actual queue destruction/free. */
struct sk_buff { unsigned char *data; int len; int ip_summed; unsigned csum; int free_requested; };
struct inet_frag_queue { int len; u8 flags; int kill_requested; };
struct frag_queue { struct inet_frag_queue q; };
struct observation { uint32_t offset,end; };
static const unsigned char *skb_network_header(struct sk_buff *s){return s->data;}
static void inet_frag_kill(struct inet_frag_queue *q,int *refs){q->kill_requested++;}
static void kfree_skb_reason(struct sk_buff *s,int reason){s->free_requested++;}
static unsigned csum_sub(unsigned a,unsigned b){abort();}
static unsigned csum_partial(const unsigned char *p,int len,int x){abort();}
"""
    glue=r"""
_Static_assert(sizeof(struct ipv6hdr)==40,"IPv6 header");
_Static_assert(sizeof(struct frag_hdr)==8,"fragment header");
static struct ipv6hdr *ipv6_hdr(struct sk_buff *s){return (struct ipv6hdr*)s->data;}
static u8 ip6_frag_ecn(const struct ipv6hdr *h){return 0;}
static int scalar_gate(struct net *net,struct frag_queue *fq,struct sk_buff *skb,
      struct frag_hdr *fhdr,u32 *prob_offset,int *refs,struct inet6_dev *idev,struct observation *observed) {
"""
    wrapper=r"""
uint32_t preinsert_oracle(unsigned payload,unsigned pos,unsigned frag,unsigned len,uint8_t flags,unsigned char *out){
    union { max_align_t align; unsigned char data[65576]; } storage;
    struct ipv6hdr *ip=(struct ipv6hdr*)storage.data;
    ip->payload_len=htons((uint16_t)payload);
    struct frag_hdr *fh=(struct frag_hdr*)(storage.data+pos);
    fh->frag_off=htons((uint16_t)frag);
    struct sk_buff skb={storage.data,(int)pos+8,0,0,0};
    struct frag_queue fq={{(int)len,flags,0}};
    struct observation observed={0xffffffff,0xffffffff};
    int refs=0;u32 prob=0;
    int ret=scalar_gate(NULL,&fq,&skb,fh,&prob,&refs,NULL,&observed);
    uint32_t qlen=(uint32_t)fq.q.len;
    memcpy(out,&observed.offset,4);memcpy(out+4,&observed.end,4);memcpy(out+8,&qlen,4);
    out[12]=fq.q.flags;out[13]=(u8)fq.q.kill_requested;out[14]=(u8)skb.free_requested;out[15]=0;
    memcpy(out+16,&prob,4);
    return (uint32_t)ret;
}
"""
    c=d/"preinsert-original.c"
    c.write_text("\n".join((shim,flags,defs,structures,glue,prefix,"return 0; /* reached pre-insert boundary only */",labels,"}",wrapper)))
    so=d/"preinsert-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).preinsert_oracle
    f.argtypes=[ctypes.c_uint32]*4+[ctypes.c_uint8,ctypes.c_void_p];f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def original(f,payload,pos,frag,len0,flags):
    out=ctypes.create_string_buffer(20)
    r=f(payload,pos,frag,len0,flags,out)
    return r,out.raw

def encode(payload,pos,field,len0,flags):
    return struct.pack("<HI",payload,pos)+struct.pack("!H",field)+struct.pack("<HB",len0,flags)

def cases():
    rng=random.Random(0x9122424)
    for flags in range(256):
        for qlen in (0,1,7,8,40,65535):
            for pos in (40,44,48,65564):
                for payload in (0,1,7,8,9,16,65535):
                    for raw in (0,1,2,4,6,8,9,65528,65529,65535):
                        yield payload,pos,raw,qlen,flags
    for raw in range(65536):
        for payload,pos,qlen,flags in ((8,40,0,0),(9,40,0,0),(16,40,8,2),(65535,40,65535,0),(0,65564,65535,1)):
            yield payload,pos,raw,qlen,flags
    for pos in (40,44,48,56,128,65564):
        for raw in (0,1,8,9,65528,65529):
            off=raw&~7
            for end in (0,1,7,8,65534,65535,65536,65537,off,off+1):
                payload=end-off+pos-32
                if 0<=payload<=65535:
                    for qlen in (0,8,65535,max(0,min(65535,end-1)),max(0,min(65535,end)),max(0,min(65535,end+1))):
                        for flags in (0,1,2,3,4,255):
                            yield payload,pos,raw,qlen,flags
    for _ in range(30000):
        yield rng.randrange(65536),40+4*rng.randrange((65564-40)//4+1),rng.randrange(65536),rng.randrange(65536),rng.randrange(256)

def compare(f,oracle):
    count={"vectors":0,"continue":0,"enoent":0,"einval":0,"parameter_problem":0,"kill_requested":0,"free_requested":0}
    for args in cases():
        want=original(oracle,*args)
        got=base.native(f,encode(*args),20)
        assert got==want,("preinsert mismatch",args,want,got)
        count["vectors"]+=1
        count["continue"]+=want[0]==0
        count["enoent"]+=want[0]==ENOENT
        count["einval"]+=want[0]==EINVAL
        count["parameter_problem"]+=want[0]==PROBLEM
        count["kill_requested"]+=want[1][13]
        count["free_requested"]+=want[1][14]
    return count

def guards(f):
    malformed=[bytes(i) for i in range(11)]+[bytes(12)]
    malformed += [encode(8,n,0,0,0) for n in (0,39,41,65565,65535)]
    for q in malformed:assert base.native(f,q,20)==(ABI_BAD,b"\xa5"*20)
    for cap in range(20):assert base.native(f,encode(8,40,0,0,0),cap)==(ABI_BAD,b"\xa5"*cap)
    return len(malformed)+20

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(core,src,d,"preinsert")
        count=compare(f,oracle);guard=guards(f)
        mutants=(
            (b'maxplen:u64 = const() {"value":65535}',b'maxplen:u64 = const() {"value":65536}'),
            (b'maskf:u64 = const() {"value":65528}',b'maskf:u64 = const() {"value":65535}'),
            (b'maskc:u8 = const() {"value":4}',b'maskc:u8 = const() {"value":2}'),
            (b"bool.or(less,conflict)",b"bool.and(less,conflict)"),
            (b'n7:u64 = const() {"value":7}',b'n7:u64 = const() {"value":3}'),
            (b"compare.eq(eoff,eend)",b"compare.eq(eoff,eoff)"),
            (b"bit.or(zf,z2)",b"bit.or(zf,zzero)"),
        )
        hit=[]
        for i,(old,new) in enumerate(mutants):
            assert src.count(old)==1
            m,_=base.build_native(core,src.replace(old,new),d,"m"+str(i))
            try:compare(m,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="preinsert mismatch"
                hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**count,**h,"guards":guard,"compiled_mutants_rejected":hit,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"scalar_preinsert_only":True},sort_keys=True))
if __name__=="__main__":main()
