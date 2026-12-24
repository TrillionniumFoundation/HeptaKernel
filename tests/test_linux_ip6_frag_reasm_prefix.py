#!/usr/bin/env python3
"""Locked original reassembly scalar prefix, no actual prepare/kill/reassembly."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_frag_key_ecn as key

SOURCE=base.ROOT/"src/linux_ip6_frag_reasm_prefix.hepta"
BAD=0xffffffea

def build_oracle(linux,d):
    text=base.source_tree(linux)
    for path in ("net/ipv6/reassembly.c","net/ipv4/inet_fragment.c","include/net/inet_frag.h","include/net/inet_ecn.h"):
        b=(linux/path).read_bytes();oid,digest=key.LOCK[path]
        assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid and base.sha(b)==digest
        text[path]=b.decode()
    reasm=text["net/ipv6/reassembly.c"].split("static int ip6_frag_reasm(")
    assert len(reasm)==3
    actual="static int ip6_frag_reasm("+reasm[-1]
    prefix=actual[:actual.index("\n\t/* We have to remove fragment header")]
    suffix=base.extract(actual,r"^out_oversize:\n[\s\S]+?\n\}")
    # Insert only observations of already evaluated original locals.
    a="\tecn = ip_frag_ecn_table[fq->ecn];";assert prefix.count(a)==1
    prefix=prefix.replace(a,a+"\n\tobserved_ecn=ecn;")
    a="\tif (payload_len > IPV6_MAXPLEN)";assert prefix.count(a)==1
    prefix=prefix.replace(a,"\tobserved_payload=payload_len; computed=1;\n"+a)
    table=base.extract(text["net/ipv4/inet_fragment.c"],r"^const u8 ip_frag_ecn_table\[16\] = \{[\s\S]+?\n\};")
    macros="\n".join(x for x in text["include/net/inet_frag.h"].splitlines() if x.startswith("#define") and "IPFRAG_ECN_" in x)
    macros+="\n"+base.extract(text["include/linux/ipv6.h"],r"^#define IPV6_MAXPLEN[^\n]+")
    macros+="\n"+base.extract(text["include/net/inet_ecn.h"],r"^enum \{\s*INET_ECN_NOT_ECT[\s\S]+?\n\};")
    hdr=base.extract(text["include/uapi/linux/ipv6.h"],r"struct ipv6hdr \{[\s\S]+?\n\};")
    fhdr=base.extract(text["include/net/ipv6.h"],r"struct frag_hdr \{[^}]+\};")
    shim=r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <arpa/inet.h>
typedef uint8_t u8;
typedef uint8_t __u8;
typedef uint16_t __be16;
typedef uint32_t __be32;
#define __LITTLE_ENDIAN_BITFIELD 1
#define unlikely(x) (x)
#ifndef __struct_group
#define __struct_group(TAG, NAME, ATTRS, MEMBERS...) union { struct { MEMBERS } ATTRS; struct { MEMBERS } ATTRS NAME; }
#endif
struct net {int unused;};
struct net_device {int unused;};
struct inet6_dev {int unused;};
struct fqdir {struct net *net;};
struct inet_frag_queue {int len;struct fqdir *fqdir;};
struct frag_queue {struct inet_frag_queue q;u8 ecn;};
struct sk_buff {int network_offset;};
static uint8_t observed_ecn,computed,prep_calls,kill_calls,fail_calls,prep_result;
static int observed_payload;
static void inet_frag_kill(struct inet_frag_queue *q,int *refs){kill_calls++;}
static void *inet_frag_reasm_prepare(struct inet_frag_queue *q,struct sk_buff *s,struct sk_buff *prev){prep_calls++;return prep_result?q:NULL;}
static int skb_network_offset(struct sk_buff *s){return s->network_offset;}
#define net_dbg_ratelimited(...) do{}while(0)
#define __IP6_INC_STATS(net,idev,code) (fail_calls++)
"""
    wrap=r"""
_Static_assert(sizeof(int)==4,"Linux x86 int");
_Static_assert(sizeof(size_t)==8,"Linux x86-64 arithmetic");
_Static_assert(sizeof(struct ipv6hdr)==40,"original IPv6 ABI");
_Static_assert(sizeof(struct frag_hdr)==8,"original fragment ABI");
uint32_t reasm_oracle(const unsigned char *q,unsigned char *o){
 struct fqdir dir={NULL};struct frag_queue fq={{0,&dir},q[0]};struct sk_buff skb={0};int refs=0;
 memcpy(&skb.network_offset,q+2,4);memcpy(&fq.q.len,q+6,4);
 observed_ecn=0;observed_payload=-1;computed=prep_calls=kill_calls=fail_calls=0;prep_result=q[1];
 uint32_t r=ip6_frag_reasm(&fq,&skb,NULL,NULL,NULL,&refs);
 o[0]=observed_ecn;
 o[1]=r==0?0:computed?3:prep_calls?2:1;
 o[2]=prep_calls;o[3]=kill_calls;o[4]=fail_calls;o[5]=computed;o[6]=o[7]=0;
 memcpy(o+8,&observed_payload,4);return r;
}
"""
    c=d/"reasm-prefix-original.c";c.write_text("\n".join((shim,macros,hdr,fhdr,table,prefix,"    return 0; /* diagnostic boundary before actual header movement */",suffix,wrap)))
    so=d/"reasm-prefix-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).reasm_oracle;f.argtypes=[ctypes.c_void_p,ctypes.c_void_p];f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def original(f,req):
    p=ctypes.create_string_buffer(req);o=ctypes.create_string_buffer(12)
    r=f(p,o);return r,o.raw

def pack(mask,ready,off,n):return struct.pack("<BBii",mask,ready,off,n)

def cases():
    rng=random.Random(0x9122435)
    edges=(-2147483647,-65576,-65575,-65536,-65535,-65534,-49,-48,-47,-1,0,1,47,48,49,65534,65535,65536,65575,2147483647)
    lens=(-2147483648,-2147483647,-65536,-1,0,1,47,48,49,65534,65535,65536,65582,65583,65584,2147483646,2147483647)
    for mask in range(16):
        for prep in range(2):
            for off in edges:
                for n in lens:yield pack(mask,prep,off,n)
            for off in edges:
                for result in (-2147483648,-1,0,1,65534,65535,65536,2147483647):
                    n=((result+off+48+2**31)&0xffffffff)-2**31
                    yield pack(mask,prep,off,n)
    for v in range(65536):
        mask=v&15
        # Realistic signed offset and positive queue len, plus wrap-adversarial cases.
        for off,n in ((-v,v),(v,65535),(0,v),(2147483647,v),(-2147483647,v)):
            yield pack(mask,1,off,n)
    for _ in range(100000):
        off=rng.randrange(-2147483647,2147483648);n=rng.randrange(-2147483648,2147483648)
        yield pack(rng.randrange(16),rng.randrange(2),off,n)

def compare(f,oracle):
    count={"vectors":0,"continue":0,"incompatible_ecn":0,"oom":0,"oversize":0,"negative_continue":0}
    for req in cases():
        want=original(oracle,req);got=base.native(f,req,12)
        assert got==want,("reasm prefix mismatch",req.hex(),want,got)
        r,o=want;count["vectors"]+=1
        count[("continue","incompatible_ecn","oom","oversize")[o[1]]]+=1
        if r==0:count["negative_continue"]+=int.from_bytes(o[8:12],"little",signed=True)<0
    return count

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    for name in (b"fn ecn_table",b"fn read32r"):
        assert src.split(name,1)[1].split(b"\nend\n",1)[0]==key.SOURCE.read_bytes().split(name,1)[1].split(b"\nend\n",1)[0]
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(core,src,d,"reasm")
        count=compare(f,oracle)
        bad=[bytes(n) for n in range(10)]+[bytes(11),pack(16,1,0,0),pack(0,2,0,0),pack(0,1,-2147483648,0)]
        for q in bad:assert base.native(f,q,12)==(BAD,b"\xa5"*12)
        for cap in range(12):assert base.native(f,pack(0,1,0,0),cap)==(BAD,b"\xa5"*cap)
        mutants=((b'branch drop incompatible(eo,ecn) preparation(eo,ecn,ep,en,el)',b'branch drop preparation(eo,ecn,ep,en,el) incompatible(eo,ecn)'),
                 (b'branch oom no_memory(po,pe) length(po,pe,pn,pl)',b'branch oom length(po,pe,pn,pl) no_memory(po,pe)'),
                 (b'overhead:u64 = const() {"value":48}',b'overhead:u64 = const() {"value":40}'),
                 (b'large:bool = compare.lt(maxplen,result)',b'large:bool = compare.le(maxplen,result)'),
                 (b'oversize:bool = bool.and(nonnegative,large)',b'oversize:bool = bool.or(nonnegative,large)'))
        hit=[]
        for i,(a,b) in enumerate(mutants):
            assert src.count(a)==1
            m,_=base.build_native(core,src.replace(a,b),d,"mutant"+str(i))
            try:compare(m,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="reasm prefix mismatch";hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**count,**h,"guards":len(bad)+12,"compiled_mutants_rejected":hit,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"no_actual_prepare_kill_or_reassembly":True},sort_keys=True))
if __name__=="__main__":main()
