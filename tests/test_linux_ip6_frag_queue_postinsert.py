#!/usr/bin/env python3
"""Original ip6_frag_queue scalar suffix after hypothetical successful insert."""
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

SOURCE=base.ROOT/"src/linux_ip6_frag_queue_postinsert.hepta"
BAD=0xffffffea
PENDING=0xffffff8d
FORMAT="<IHHHBBBBBBiIii ii QIQ".replace(" ","")
assert struct.calcsize(FORMAT)==60

def build_oracle(linux,d):
    text=base.source_tree(linux)
    for path in ("net/ipv6/reassembly.c","include/net/inet_frag.h","include/net/ipv6_frag.h"):
        b=(linux/path).read_bytes();oid,digest=key.LOCK[path]
        assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid and base.sha(b)==digest
        text[path]=b.decode()
    original=base.extract(text["net/ipv6/reassembly.c"],r"^\tif \(dev\)\n\t\tfq->iif = dev->ifindex;[\s\S]+?\treturn -EINPROGRESS;")
    original=original.replace("\tfragsize = -skb_network_offset(skb) + skb->len;","\tfragsize = -skb_network_offset(skb) + skb->len;\n\tobserved_fragsize=fragsize;")
    flags=base.extract(text["include/net/inet_frag.h"],r"^enum \{\s*INET_FRAG_FIRST_IN[\s\S]+?^\};")
    shim=r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <stdlib.h>
#define BIT(n) (1U<<(n))
typedef uint8_t u8;
struct fqdir {int unused;};
struct inet_frag_queue {int meat,len;uint16_t max_size;u8 flags,tstamp_type;int64_t stamp;struct fqdir *fqdir;};
struct frag_queue {struct inet_frag_queue q;int iif;uint16_t nhoffset;u8 ecn;};
struct net_device {int ifindex;};
struct inet6_dev {int unused;};
struct sk_buff {int network_offset;unsigned int len,truesize;int64_t tstamp;u8 tstamp_type:2;unsigned long _skb_refdst;};
static unsigned int memrequest;
static int observed_fragsize;
static u8 reasm_calls,drop_calls,orphan_calls,zero_seen,reasm_success;
static void add_frag_mem_limit(struct fqdir *d,long val){memrequest=val;}
static int skb_network_offset(struct sk_buff *s){return s->network_offset;}
static int ip6_frag_reasm(struct frag_queue *fq,struct sk_buff *skb,struct sk_buff *prev,struct net_device *dev,struct inet6_dev *idev,int *refs){
 reasm_calls++;zero_seen=skb->_skb_refdst==0;return reasm_success?1:-1;
}
/* Only record requested effects; no real reference release or orphaning. */
static void skb_dst_drop(struct sk_buff *s){drop_calls++;}
static void skb_orphan(struct sk_buff *s){orphan_calls++;}
"""
    pre=r"""
static int postinsert(struct frag_queue *fq,struct sk_buff *skb,struct net_device *dev,int offset,int nhoff,u8 ecn){
 int fragsize,err,refs=0;struct sk_buff *prev_tail=NULL;struct inet6_dev *idev=NULL;
 int *refp=&refs;
"""
    # Original refs variable is pointer parameter, preserve exact body.
    pre=pre.replace("int fragsize,err,refs=0;","int fragsize,err,real_refs=0;int *refs=&real_refs;").replace(" int *refp=&refs;","")
    wrap=r"""
_Static_assert(sizeof(int)==4,"Linux int");
_Static_assert(sizeof(unsigned long)==8,"Linux x86-64 unsigned long");
uint32_t post_oracle(const unsigned char *p,unsigned char *o){
 struct frag_queue fq={0};struct sk_buff skb={0};struct net_device dev={0};int offset;
 uint16_t nhoff;memcpy(&offset,p,4);memcpy(&nhoff,p+4,2);
 memcpy(&fq.q.max_size,p+6,2);memcpy(&fq.nhoffset,p+8,2);
 fq.q.flags=p[10];fq.ecn=p[11];reasm_success=p[13];skb.tstamp_type=p[15];
 memcpy(&skb.network_offset,p+16,4);memcpy(&skb.len,p+20,4);
 memcpy(&fq.q.meat,p+24,4);memcpy(&fq.q.len,p+28,4);
 memcpy(&fq.iif,p+32,4);memcpy(&dev.ifindex,p+36,4);
 memcpy(&skb.tstamp,p+40,8);memcpy(&skb.truesize,p+48,4);memcpy(&skb._skb_refdst,p+52,8);
 reasm_calls=drop_calls=orphan_calls=zero_seen=0;memrequest=0;
 uint32_t r=postinsert(&fq,&skb,p[14]?&dev:NULL,offset,nhoff,p[12]);
 memcpy(o,&fq.q.meat,4);memcpy(o+4,&fq.q.len,4);
 memcpy(o+8,&fq.q.max_size,2);memcpy(o+10,&fq.nhoffset,2);
 o[12]=fq.q.flags;o[13]=fq.ecn;o[14]=fq.q.tstamp_type;o[15]=reasm_calls;
 memcpy(o+16,&fq.iif,4);memcpy(o+20,&fq.q.stamp,8);memcpy(o+28,&memrequest,4);
 memcpy(o+32,&skb._skb_refdst,8);
 o[40]=drop_calls;o[41]=orphan_calls;o[42]=zero_seen;o[43]=0;memcpy(o+44,&observed_fragsize,4);
 return r;
}
"""
    c=d/"postinsert-original.c";c.write_text("\n".join((shim,flags,pre,original,"}",wrap)))
    so=d/"postinsert-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).post_oracle;f.argtypes=[ctypes.c_void_p,ctypes.c_void_p];f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def original(f,req):
    p=ctypes.create_string_buffer(req);o=ctypes.create_string_buffer(48)
    r=f(p,o);return r,o.raw

def pack(off=0,nh=23,mx=54,oldnh=12,flags=0,prior=0,ecn=1,success=0,dev=0,clock=0,net=-48,skb=8,meat=0,qlen=8,oldiif=-1,deviif=47,tstamp=0xabcdef1234567890,truesize=12345,refdst=0x8123456789abcdef):
    return struct.pack(FORMAT,off,nh,mx,oldnh,flags,prior,ecn,success,dev,clock,net,skb,meat,qlen,oldiif,deviif,tstamp,truesize,refdst)

def signed(x):return ((x+2**31)&0xffffffff)-2**31

def cases():
    for f in range(256):
        for off in (0,8,65528):
            for n in (0,1,8,65535,65536,0xffffffff):
                for delta in (-1,0,1):
                    for ok in (0,1):
                        yield pack(off=off,flags=f,skb=n,meat=2147483647,qlen=signed(2147483647+n+delta),success=ok,dev=delta&1,clock=f&3)
    for prior in range(16):
        for ecn in (1,2,4,8):
            for mx in (0,1,65534,65535):
                for net in (-2147483647,-65535,-48,-1,0,1,65535,2147483647):
                    for n in (0,1,47,48,65534,65535,65536,2147483647,2147483648,0xffffffff):
                        yield pack(prior=prior,ecn=ecn,mx=mx,net=net,skb=n,meat=signed(-n),qlen=0,flags=2,success=1)
    for v in range(65536):
        yield pack(off=v&65528,nh=v,mx=v,oldnh=65535-v,flags=v&255,prior=v&15,ecn=1<<(v&3),success=v&1,dev=(v>>1)&1,clock=v&3,net=-v,skb=v,meat=v,qlen=signed(2*v),oldiif=-v,deviif=v,tstamp=v*0x100010001,truesize=v*257,refdst=0x1234567890abcdef^v)
    rng=random.Random(0x9122437)
    for _ in range(130000):
        n=rng.randrange(2**32);meat=rng.randrange(-2**31,2**31)
        flags=rng.choice((2,3,rng.randrange(256)));off=rng.choice((0,rng.randrange(8192)*8))
        yield pack(off,rng.randrange(65536),rng.randrange(65536),rng.randrange(65536),flags,rng.randrange(16),1<<rng.randrange(4),rng.randrange(2),rng.randrange(2),rng.randrange(4),rng.randrange(-2147483647,2147483648),n,meat,signed(meat+n+rng.choice((0,0,1,-1))),rng.randrange(-2**31,2**31),rng.randrange(-2**31,2**31),rng.randrange(2**64),rng.randrange(2**32),rng.randrange(2**64))

def compare(f,oracle):
    c={"vectors":0,"pending":0,"reasm_mock_pass":0,"reasm_mock_fail":0,"max_size_wrap":0,"negative_fragsize":0,"extra_flag_equal_size_pending":0}
    for req in cases():
        want=original(oracle,req);got=base.native(f,req,48)
        assert got==want,("postinsert mismatch",req.hex(),want,got)
        r,v=want;c["vectors"]+=1;c[{PENDING:"pending",1:"reasm_mock_pass",0xffffffff:"reasm_mock_fail"}[r]]+=1
        frag=int.from_bytes(v[44:48],"little",signed=True)
        c["max_size_wrap"]+=frag>65535
        c["negative_fragsize"]+=frag<0
        c["extra_flag_equal_size_pending"]+=v[12]!=3 and v[12]&3==3 and v[:4]==v[4:8] and r==PENDING
    return c

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(core,src,d,"post")
        count=compare(f,oracle)
        bad=[bytes(n) for n in range(60)]+[bytes(61),pack(off=1),pack(off=65536),pack(prior=16),pack(ecn=0),pack(ecn=3),pack(success=2),pack(dev=2),pack(clock=4),pack(net=-2**31)]
        for q in bad:assert base.native(f,q,48)==(BAD,b"\xa5"*48)
        for cap in range(48):assert base.native(f,pack(),cap)==(BAD,b"\xa5"*cap)
        mutants=((b'first:bool = compare.eq(offset,z)',b'first:bool = compare.ne(offset,z)'),
                 (b'eqflags:bool = compare.eq(f,three)',b'eqflags:bool = compare.le(three,f)'),
                 (b'done:bool = bool.and(eqflags,eqsize)',b'done:bool = bool.or(eqflags,eqsize)'),
                 (b'update:bool = bool.and(positive,bigger)',b'update:bool = bool.or(positive,bigger)'),
                 (b'combined:u8 = bit.or(ecn0,ecn1)',b'combined:u8 = bit.xor(ecn0,ecn1)'),
                 (b'iif:u64 = select(present,new,old)',b'iif:u64 = select(present,old,new)'))
        hit=[]
        for i,(a,b) in enumerate(mutants):
            assert src.count(a)==1
            m,_=base.build_native(core,src.replace(a,b),d,"mutant"+str(i))
            try:compare(m,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="postinsert mismatch";hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**count,**h,"guards":len(bad)+48,"compiled_mutants_rejected":hit,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"no_real_insert_reasm_or_ref_release":True},sort_keys=True))
if __name__=="__main__":main()
