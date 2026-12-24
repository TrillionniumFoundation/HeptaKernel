#!/usr/bin/env python3
"""Native ipv6_find_hdr against exact pinned Linux C, linear skb network offset 0."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import re
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base

SOURCE=base.ROOT/"src/linux_ipv6_find_hdr.hepta"
ABI_BAD=0xffffffea
ENOENT=0xfffffffe
EBADMSG=0xffffffb6
MAX_OFF=2147483607

def build_oracle(linux,d):
    # Reuse the exact extracted ipv6_ext_hdr and skb_header_pointer helpers.
    base.build_oracle(linux,d)
    s=base.source_tree(linux)
    uapi=s["include/uapi/linux/ipv6.h"]
    net=s["include/net/ipv6.h"]
    structures=base.extract(uapi,r"struct ipv6hdr \{[\s\S]+?\n\};")
    structures+="\n"+base.extract(uapi,r"struct ipv6_rt_hdr \{[\s\S]+?\n\};")
    flags=base.extract(net,r"enum \{\s*IP6_FH_F_FRAG[\s\S]+?\n\};")
    orig=base.extract(s["net/ipv6/exthdrs_core.c"],r"^int ipv6_find_hdr\([\s\S]+?\nEXPORT_SYMBOL\(ipv6_find_hdr\);")
    prefix=r"""
#include <errno.h>
#define __LITTLE_ENDIAN_BITFIELD 1
#define __struct_group(TAG, NAME, ATTRS, MEMBERS...) \
 union { struct { MEMBERS } ATTRS; struct { MEMBERS } ATTRS NAME; }
"""
    adapter=r"""
_Static_assert(sizeof(struct ipv6hdr)==40,"IPv6 header layout");
_Static_assert(sizeof(struct ipv6_rt_hdr)==4,"routing header layout");
static inline unsigned int skb_network_offset(const struct sk_buff *s) { return 0; }
static inline struct ipv6hdr *ipv6_hdr(const struct sk_buff *s) {
    return (struct ipv6hdr *)s->data;
}
"""
    wrapper=r"""
uint32_t find_oracle(const unsigned char *p,size_t n,unsigned off,int target,int flags,unsigned opts,unsigned char *out) {
    struct sk_buff s={p,(int)n};
    unsigned short frag=0xa5a5;
    int ret=ipv6_find_hdr(&s,&off,target,(opts&1)?&frag:NULL,(opts&2)?&flags:NULL);
    memcpy(out,&off,4);
    memcpy(out+4,&frag,2);
    memcpy(out+6,&flags,4);
    return (uint32_t)ret;
}
"""
    c=d/"find-original.c"
    c.write_text((d/"original.c").read_text()+"\n"+"\n".join((prefix,structures,flags,adapter,orig,wrapper)))
    so=d/"find-original.so"
    base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).find_oracle
    f.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint32,ctypes.c_int32,ctypes.c_int32,ctypes.c_uint32,ctypes.c_void_p]
    f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def make_ip(nh,body=b"",version=6):
    h=bytearray(40);h[0]=version<<4;h[6]=nh
    # This Linux helper uses skb length, not payload length.
    struct.pack_into("!H",h,4,len(body)%65536)
    return bytes(h)+body

def original(f,p,off,target,flags,opts):
    buf=ctypes.create_string_buffer(p)
    out=ctypes.create_string_buffer(10)
    r=f(buf,len(p),off,target,flags,opts,out)
    return r,out.raw

def expected_req(p,off,target,flags,opts):
    return struct.pack("<IiiB",off,target,flags,opts)+p

def case_stream():
    rng=random.Random(0x9122412)
    targets=(-2147483648,-91,-1,0,6,17,43,44,50,51,59,60,255,256,2147483647)
    for nh in range(256):
        for target in targets:
            for opts in range(4):
                for n in (0,1,2,3,4,8):
                    yield make_ip(nh,rng.randbytes(n)),0,target,rng.choice((0,1,2,4,7,-1)),opts
    # Inner-offset version and truncation, outer version intentionally ignored.
    for start in (1,7,40,53,100):
        for nh in (0,43,44,51,59,60,17,255):
            for version in (4,6,7):
                packet=make_ip(17,b"\0"*100,version=4)
                packet=packet[:start]+make_ip(nh,bytes((17,0))+bytes(6),version)
                if len(packet)<40:packet+=bytes(40-len(packet))
                for n in (40,start+39,start+40,start+41,len(packet)):
                    if 40<=n<=len(packet):
                        for target in (-1,43,44,17):
                            yield packet[:n],start,target,7,3
    for off in (1,40,41,65575,MAX_OFF):
        yield make_ip(17),off,17,-1,3
    for version in (4,5,6,7):
        yield make_ip(17,version=version),0,-1,0,3
    # All fragment offsets, found/non-found/negative, all pointer shapes.
    for frag in range(65536):
        for target,opts in ((-1,3),(44,3),(17,3),(44,0),(-1,1),(-1,2)):
            for nxt in (17,60) if frag%256==0 else (17,):
                raw=bytes((nxt,0))+struct.pack("!H",frag)+bytes(4)
                yield make_ip(44,raw),0,target,0x4321,opts
    for nh in (0,43,44,51,60):
        for n in range(256):
            size = 8 if nh==44 else (n+2)*4 if nh==51 else (n+1)*8
            if nh==44:raw=bytes((17,n))+bytes(6)
            else:raw=bytes((17,n))+bytes(size-2)
            for size0 in (0,1,2,3,4,size-1,size):
                for target in (nh,17,-1):
                    for flag in (0,2,4):
                        yield make_ip(nh,raw[:size0]),0,target,flag,3
    for count in range(10,15):
        for nh in (0,43,44,51,60):
            for terminal in (17,59,60):
                raw=b"".join(bytes((nh if j<count-1 else terminal,0))+bytes(6) for j in range(count))
                for target in (-1,nh,17,59):
                    for n in range(len(raw)+1):
                        yield make_ip(nh,raw[:n]),0,target,4,3
    for left in (0,1,255):
        for flag in (0,1,2,4,7,-1):
            for opts in range(4):
                for n in range(9):
                    yield make_ip(43,bytes((17,0,0,left))+bytes(4))[:40+n],0,43,flag,opts
    for n in (0,1,2,3,4,8):
        for opts in range(4):
            for flag in (0,2,4,7,-1):
                yield make_ip(51,(bytes((17,0))+bytes(6))[:n]),0,-1,flag,opts
    for _ in range(15000):
        nh=rng.choice(base.EXT+(17,50,255))
        t=nh;b=bytearray()
        for i in range(rng.randrange(0,15)):
            if t not in (0,43,44,51,60):break
            nxt=rng.choice(base.EXT+(17,50,255))
            h=rng.choice((0,1,2,3,255));size=8 if t==44 else (h+2)*4 if t==51 else (h+1)*8
            ext=bytearray(bytes((nxt,h))+rng.randbytes(size-2))
            if t==44 and rng.randrange(2):ext[2:4]=struct.pack("!H",rng.randrange(8))
            b+=ext;t=nxt
        if rng.randrange(2):b=b[:rng.randrange(len(b)+1)]
        yield make_ip(nh,bytes(b)),0,rng.choice(targets),rng.randrange(-2**31,2**31),rng.randrange(4)

def compare(f,oracle):
    counts={"vectors":0,"enoent":0,"ebadmsg":0,"positive":0,"nonzero_returned_fragoff":0}
    for packet,offset,target,flags,opts in case_stream():
        want=original(oracle,packet,offset,target,flags,opts)
        got=base.native(f,expected_req(packet,offset,target,flags,opts),10)
        assert got==want,("Linux find mismatch",len(packet),offset,target,flags,opts,want,got)
        counts["vectors"]+=1
        counts["enoent"]+=want[0]==ENOENT
        counts["ebadmsg"]+=want[0]==EBADMSG
        counts["positive"]+=want[0]<256
        counts["nonzero_returned_fragoff"]+=bool(opts&1 and int.from_bytes(want[1][4:6],"little"))
    return counts

def guards(f):
    tests=[bytes(i) for i in range(53)]
    tests += [expected_req(make_ip(17),0,17,0,k) for k in (4,255)]
    tests += [expected_req(make_ip(17),k,17,0,3) for k in (MAX_OFF+1,0xffffffff)]
    tests += [expected_req(make_ip(17,bytes(65536)),0,17,0,3)]
    for q in tests:assert base.native(f,q,10)==(ABI_BAD,b"\xa5"*10)
    for cap in range(10):assert base.native(f,expected_req(make_ip(17),0,17,0,3),cap)==(ABI_BAD,b"\xa5"*cap)
    return len(tests)+10

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();compiler=a.compiler.resolve();assert base.sha(compiler.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(compiler,src,d,"find")
        counts=compare(f,oracle);guard=guards(f)
        mutants=(
            (b'cmax:u64 = const() {"value":12}',b'cmax:u64 = const() {"value":13}'),
            (b'compare.le(afend,aflimit)',b'compare.le(afnew,aflimit)'),
            (b'rfmask:u64 = const() {"value":4}',b'rfmask:u64 = const() {"value":8}'),
            (b'select(gptr,gfset,gf)',b'select(gptr,gf,gf)'),
            (b'branch nfearly frag_early',b'branch nffound frag_early'),
            (b'abit:u64 = const() {"value":2}',b'abit:u64 = const() {"value":4}'),
        )
        detected=[]
        for i,(old,new) in enumerate(mutants):
            assert src.count(old)==1
            m,_=base.build_native(compiler,src.replace(old,new),d,"mutant"+str(i))
            try:compare(m,oracle)
            except AssertionError as exc:
                assert exc.args[0][0]=="Linux find mismatch"
                detected.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**counts,**h,"abi_guards":guard,"compiled_mutants_rejected":detected,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"linear_skb_network_offset_zero":True},sort_keys=True))
if __name__=="__main__":main()
