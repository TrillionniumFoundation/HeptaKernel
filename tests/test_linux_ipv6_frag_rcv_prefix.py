#!/usr/bin/env python3
"""Original Linux ipv6_frag_rcv prefix, no actual ICMP, skb or queue effects."""
import argparse
import ctypes
import hashlib
import json
import random
import re
import struct
import tempfile
from pathlib import Path
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6frag_thdr_truncated as thdr
import test_linux_ipv6_frag_key_ecn as key
import test_net_ipv6_find_inspect as findnet
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ip6_frag_preinsert_inspect as pred

SOURCE=base.ROOT/"src/linux_ipv6_frag_rcv_prefix.hepta"
BAD=0xffffffea
FAIL=0xffffffff

def build_oracle(linux,d):
    thdr.build_oracle(linux,d)
    orig=(d/"frag-truncated-original.c").read_text()
    tree=base.source_tree(linux)
    rp="net/ipv6/reassembly.c"
    data=(linux/rp).read_bytes();oid,digest=key.LOCK[rp]
    assert hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==oid and base.sha(data)==digest
    text=data.decode()
    prefix=base.extract(text,r"^static int ipv6_frag_rcv\(struct sk_buff \*skb\)[\s\S]+?\n\tiif =")
    prefix=prefix[:prefix.rindex("\n\tiif =")]
    failhdr=base.extract(text,r"^fail_hdr:\n[\s\S]+?\n\}")
    hdr=base.extract(tree["include/uapi/linux/ipv6.h"],r"struct ipv6hdr \{[\s\S]+?\n\};")
    defs=base.extract(tree["include/linux/ipv6.h"],r"^#define IP6SKB_FRAGMENTED[^\n]+")
    defs+="\n"+base.extract(tree["include/net/ipv6.h"],r"^#define\s+IP6_MF[^\n]+")
    for name in ("ICMPV6_HDR_FIELD","ICMPV6_HDR_INCOMP"):
        b=(linux/"include/uapi/linux/icmpv6.h").read_bytes();assert base.sha(b)==thdr.LOCK["include/uapi/linux/icmpv6.h"][1]
        defs+="\n"+base.extract(b.decode(),r"^#define\s+"+name+r"[^\n]+")
    orig=orig.replace("struct sk_buff { const unsigned char *data; int len; };","struct sk_buff { const unsigned char *data; int len; unsigned short transport_header; void *dev; };")
    shim=r"""
#define __struct_group(TAG, NAME, ATTRS, MEMBERS...) union { struct { MEMBERS } ATTRS; struct { MEMBERS } ATTRS NAME; }
struct net {int unused;};
struct inet6_dev {int unused;};
struct frag_queue {int unused;};
struct cb_model {uint16_t flags,nhoff,frag_max_size;};
static struct cb_model cb;
static uint8_t stat[3], icmp_code, pull_count, trunc_count;
static uint32_t icmp_pointer;
#define IP6CB(skb) (&cb)
#define IPSTATS_MIB_REASMREQDS 0
#define IPSTATS_MIB_REASMOKS 1
#define IPSTATS_MIB_INHDRERRORS 2
#define __IP6_INC_STATS(net,idev,code) (stat[code]++)
static struct net *skb_dst_dev_net(struct sk_buff *s){return NULL;}
static struct inet6_dev *__in6_dev_stats_get(void *dev,struct sk_buff *s){return NULL;}
static int skb_transport_offset(struct sk_buff *s){return s->transport_header;}
static int skb_network_offset(struct sk_buff *s){return 0;}
static unsigned char *skb_network_header(struct sk_buff *s){return (unsigned char *)s->data;}
static unsigned char *skb_transport_header(struct sk_buff *s){return (unsigned char *)s->data+s->transport_header;}
static uint32_t skb_network_header_len(struct sk_buff *s){return s->transport_header;}
static bool pskb_may_pull(struct sk_buff *s,unsigned int n) {pull_count++;return n<=(unsigned)s->len;}
static const struct ipv6hdr *ipv6_hdr(struct sk_buff *s){return (const struct ipv6hdr *)s->data;}
static void icmpv6_param_prob(struct sk_buff *s,int code,uint32_t pointer){icmp_code=code;icmp_pointer=pointer;}
static bool tracked_trunc(struct sk_buff *s,int off,u8 *nh){trunc_count++;return ipv6frag_thdr_truncated(s,off,nh);}
#define ipv6frag_thdr_truncated tracked_trunc
"""
    wrap=r"""
_Static_assert(sizeof(struct ipv6hdr)==40,"IPv6 header");
_Static_assert(sizeof(struct frag_hdr)==8,"Fragment header");
uint32_t rcv_oracle(const unsigned char *p,uint32_t n,const unsigned char *state,unsigned char *o){
 struct sk_buff s={p,(int)n,0,NULL};
 memcpy(&s.transport_header,state,2);memcpy(&cb.flags,state+2,2);
 memcpy(&cb.nhoff,state+4,2);memcpy(&cb.frag_max_size,state+6,2);
 memset(stat,0,3);icmp_code=255;icmp_pointer=UINT32_MAX;pull_count=trunc_count=0;
 uint32_t ret=ipv6_frag_rcv(&s);
 memcpy(o,&s.transport_header,2);memcpy(o+2,&cb.flags,2);memcpy(o+4,&cb.nhoff,2);memcpy(o+6,&cb.frag_max_size,2);
 memcpy(o+8,stat,3);o[11]=icmp_code;memcpy(o+12,&icmp_pointer,4);o[16]=trunc_count;o[17]=pull_count;o[18]=o[19]=0;
 return ret;
}
"""
    c=d/"frag-rcv-original.c";c.write_text(orig+"\n#define __struct_group(TAG, NAME, ATTRS, MEMBERS...) union { struct { MEMBERS } ATTRS; struct { MEMBERS } ATTRS NAME; }\n"+hdr+"\n"+defs+"\n"+shim+"\n"+prefix+"\n    return 0; /* diagnostic boundary before real lookup */\n"+failhdr+"\n"+wrap)
    so=d/"frag-rcv-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).rcv_oracle
    f.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_void_p,ctypes.c_void_p];f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def original(f,p,s):
    a=ctypes.create_string_buffer(p);b=ctypes.create_string_buffer(s);o=ctypes.create_string_buffer(20)
    r=f(a,len(p),b,o)
    return r,o.raw

def state(off,flags=0,nhoff=0xabcd,maxsize=0xdead):return struct.pack("<HHHH",off,flags,nhoff,maxsize)

def cases():
    for raw in range(65536):
        for nh,n in ((6,19),(6,20),(17,7),(17,8),(58,7),(58,8),(50,0),(50,1)):
            p=pred.make_frame(raw,bytes(n),finaltype=nh)[14:]
            yield p,state(40)
    for flags in range(65536):
        for raw in (0,1,8):
            p=pred.make_frame(raw,b"",finaltype=17)[14:]
            yield p,state(40,flags)
    for declared in (0,1,7,8,65495,65496,65534,65535):
        for flags in (0,16,65519,65535):
            for raw in (0,1,2,4,6,8,65535):
                for n in range(0,10):
                    p=pred.make_frame(raw,bytes(n),declared=declared)[14:]
                    for cap in (40,47,len(p)):
                        yield p[:cap],state(40,flags)
    for off in (40,41,47,48,255,65527,65528,65529,65534,65535):
        p=bytearray(max(40,off+8));p[:2]=b"\x60\0";p[4:6]=b"\xff\xff";p[6]=44
        for raw in (0,1,6,8,65535):
            p[off+2:off+4]=raw.to_bytes(2,"big")
            for cap in (max(40,off+7),len(p)):
                yield bytes(p[:cap]),state(off)
    rng=random.Random(0x9122433)
    for i in range(20000):
        prefix=rng.choice((None,(0,0),(43,0),(60,0),(51,1)))
        raw=rng.randrange(65536)
        p=pred.make_frame(raw,rng.randbytes(rng.randrange(32)),prefix=prefix,finaltype=rng.randrange(256))[14:]
        off=40+(0 if prefix is None else (prefix[1]+2)*4 if prefix[0]==51 else (prefix[1]+1)*8)
        yield p,state(off,rng.randrange(65536),rng.randrange(65536),rng.randrange(65536))

def compare(f,oracle):
    c={"vectors":0,"atomic":0,"prior_fragmented":0,"zero_payload":0,"short_pull":0,"truncated":0,"continue":0,"atomic_reserved_accepted":0}
    for p,s in cases():
        want=original(oracle,p,s);got=findnet.call(f,p,20,s)
        assert got==want,("rcv prefix mismatch",len(p),s.hex(),want,got)
        c["vectors"]+=1
        r,v=want
        if r==1:
            c["atomic"]+=1
            off=int.from_bytes(s[:2],"little")
            c["atomic_reserved_accepted"]+=bool(int.from_bytes(p[off+2:off+4],"big")&6)
        elif r==0:c["continue"]+=1
        else:c["prior_fragmented" if not v[8] else "zero_payload" if not v[17] else "truncated" if v[16] else "short_pull"]+=1
    return c

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    raw=(base.ROOT/"src/net_ipv6frag_truncated_input.hepta").read_bytes()
    assert src.split(b"fn skip_linear_datagram",1)[1].split(b"fn emit",1)[0]==raw.split(b"fn skip_linear_datagram",1)[1]
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(core,src,d,"rcv")
        count=compare(f,oracle)
        packet=pred.make_frame(0,bytes(8))[14:]
        guards=0
        for cap in range(20):
            assert findnet.call(f,packet,cap,state(40))==(BAD,b"\xa5"*cap);guards+=1
        for st in [bytes(n) for n in range(8)]+[bytes(9),state(39)]:
            assert findnet.call(f,packet,20,st)==(BAD,b"\xa5"*20);guards+=1
        for p in (bytes(39),bytes(65576)):
            assert findnet.call(f,p,20,state(40))==(BAD,b"\xa5"*20);guards+=1
        mutants=((b'fragbit:u64 = const() {"value":16}',b'fragbit:u64 = const() {"value":32}'),
                 (b'mask:u64 = const() {"value":65529}',b'mask:u64 = const() {"value":65535}'),
                 (b'fits:bool = compare.le(after,n64)',b'fits:bool = compare.lt(after,n64)'),
                 (b'at40:u64 = const() {"value":40}',b'at40:u64 = const() {"value":48}'),
                 (b'branch cut fail_trunc(nr,npos,nf,nh,nsz) continue_gate(nr,npos,nf,nh,nsz)',b'branch cut continue_gate(nr,npos,nf,nh,nsz) fail_trunc(nr,npos,nf,nh,nsz)'))
        hit=[]
        for i,(a,b) in enumerate(mutants):
            assert src.count(a)==1
            m,_=base.build_native(core,src.replace(a,b),d,"mutant"+str(i))
            try:compare(m,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="rcv prefix mismatch";hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**count,**h,"guards":guards,"compiled_mutants_rejected":hit,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"no_real_icmp_or_queue":True},sort_keys=True))
if __name__=="__main__":main()
