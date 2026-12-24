#!/usr/bin/env python3
"""Locked Linux 7.3.4 C oracle vs compiled native HIA; linear skb view only."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_ipv6_skip_exthdr.hepta"
COMPILER = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
LOCK = {
    "net/ipv6/exthdrs_core.c": ("4a9748338cf400a10e4867cc986fd9d7d1a49c40", "ddbcf34b38156d1ee019359fa1f5b16f789ca81d7781b02c2880fc2000b7d7df"),
    "include/net/ipv6.h": ("3de07e738538f783e0fb4628c92ce50a7e36f9f5", "e9bfc9439bb81c8e304b4a7b48b193f3cca0abec984a23720185a00ec602334b"),
    "include/linux/ipv6.h": ("a7421382a91629c5693f4b4737f7d10f566bee4f", "2ef99bdad7b34c4c712aa814b229c772c0ab7fa8e115b295186a4d63d2c8e18f"),
    "include/uapi/linux/ipv6.h": ("d4d3ae774b269237bce020d51f526bcd97c0a8f1", "e9b68c92b6011fc5118e8218a73db7892695c6137ae676550cb0da9fe5cb26eb"),
    "include/linux/skbuff.h": ("a3ff380d43f01db0b040573c9dd7acc4e2e2cda8", "bcc75ea787040e9073f5bd3ae70fc5da4c2f9ae40694d565369c8093b7166e5b"),
}
MAX_START = 2147459071
ABI_BAD = 0xfffffffe
C_BAD = 0xffffffff
EXT = (0, 43, 44, 51, 59, 60)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def cmd(*args, **kw):
    return subprocess.run(args, check=True, capture_output=True, **kw).stdout

def source_tree(path):
    s = {}
    for name, (oid, digest) in LOCK.items():
        b = (path / name).read_bytes()
        assert hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest() == oid, name
        assert sha(b) == digest, name
        s[name] = b.decode()
    return s

def extract(s, pattern):
    m = re.search(pattern, s, re.M | re.S)
    assert m, pattern
    return m.group()

def build_oracle(path, d):
    s = source_tree(path)
    net = s["include/net/ipv6.h"]
    linux = s["include/linux/ipv6.h"]
    uapi = s["include/uapi/linux/ipv6.h"]
    skb = s["include/linux/skbuff.h"]
    defs = "\n".join(re.findall(r"^#define NEXTHDR_[^\n]+", net, re.M))
    defs += "\n" + extract(net, r"^#define IP6_MAX_EXT_HDRS_CNT[^\n]+")
    defs += "\n" + "\n".join(re.findall(r"^#define ipv6_(?:auth|opt)len[^\n]+", linux, re.M))
    structs = extract(net, r"struct frag_hdr \{[^}]+\};") + "\n" + extract(uapi, r"struct ipv6_opt_hdr \{[^}]+\} __attribute__\(\(packed\)\);")
    skb_original = extract(skb, r"static inline void \* __must_check\n__skb_header_pointer\([\s\S]+?\n\}") + "\n"
    skb_original += extract(skb, r"static __always_inline void \* __must_check\nskb_header_pointer\([\s\S]+?\n\}")
    original = extract(s["net/ipv6/exthdrs_core.c"], r"^bool ipv6_ext_hdr\([\s\S]+?\nEXPORT_SYMBOL\(ipv6_skip_exthdr\);")
    prefix = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <arpa/inet.h>
#include <string.h>
typedef uint8_t u8;
typedef uint8_t __u8;
typedef uint16_t __be16;
typedef uint32_t __be32;
#define likely(x) (x)
#define unlikely(x) (x)
#define __must_check
#define EXPORT_SYMBOL(x)
struct sk_buff { const unsigned char *data; int len; };
static inline int skb_headlen(const struct sk_buff *s) { return s->len; }
/* This test exposes an entirely linear skb. Anything outside that view fails. */
static int skb_copy_bits(const struct sk_buff *s, int off, void *buf, int len) {
    if (off < 0 || off > s->len || len > s->len-off) return -1;
    memcpy(buf,s->data+off,(size_t)len); return 0;
}
"""
    wrapper = r"""
uint32_t oracle(const unsigned char *p, size_t n, int start, uint8_t *out) {
    struct sk_buff s = {p,(int)n};
    uint8_t nh = out[0]; __be16 frag = 0xabcd;
    int ret = ipv6_skip_exthdr(&s,start,&nh,&frag);
    out[0] = nh;
    memcpy(out+1,&frag,2);
    return (uint32_t)ret;
}
"""
    c = d / "original.c"
    c.write_text("\n".join((prefix,defs,structs,skb_original,original,wrapper)))
    so = d / "original.so"
    cmd("cc", "-std=gnu11", "-O2", "-shared", "-fPIC", "-o", str(so), str(c))
    f = ctypes.CDLL(str(so)).oracle
    f.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_void_p]
    f.restype = ctypes.c_uint32
    return f, sha(c.read_bytes())

def build_native(compiler, source, d, label):
    obj, so = d/(label+".o"), d/(label+".so")
    b = cmd(str(compiler), input=source)
    obj.write_bytes(b)
    assert not cmd("nm", "-u", str(obj))
    cmd("ld", "-shared", "-z", "noexecstack", "-o", str(so), str(obj))
    t1, t2 = d/(label+".objtext"), d/(label+".sotext")
    cmd("objcopy", "--dump-section", f".text={t1}", str(obj), "/dev/null")
    cmd("objcopy", "--dump-section", f".text={t2}", str(so), "/dev/null")
    assert t1.read_bytes() == t2.read_bytes() and obj.read_bytes() == b
    f = ctypes.CDLL(str(so)).f0
    f.argtypes = [ctypes.c_void_p, ctypes.c_size_t]*3
    f.restype = ctypes.c_uint32
    return f, {"elf_sha256":sha(b), "text_sha256":sha(t1.read_bytes())}

def native(f, request, cap=3):
    q = ctypes.create_string_buffer(b"Q"+request+b"R")
    o = ctypes.create_string_buffer(b"L"+b"\xa5"*cap+b"S")
    s = ctypes.create_string_buffer(b"StateGuard")
    before = q.raw, o.raw, s.raw
    result = f(ctypes.addressof(q)+1,len(request),ctypes.addressof(o)+1,cap,s,10)
    assert q.raw == before[0] and s.raw == before[2]
    assert o.raw[:1] == before[1][:1] and o.raw[cap+1:] == before[1][cap+1:]
    return result, o.raw[1:cap+1]

def original(f, packet, off, nh):
    p = ctypes.create_string_buffer(packet)
    o = ctypes.create_string_buffer(bytes([nh,0xff,0xff]),3)
    result = f(p,len(packet),off,o)
    return result,o.raw

def case_stream():
    rng = random.Random(0x712346)
    for nh in range(256):
        for n in (0,1,2,3,4,8,40):
            for off in (0,1,n,n+1,MAX_START):
                yield rng.randbytes(n),off,nh
    # All lengths, unknown next protocol, truncation after first header bytes.
    for nh in (0,43,51,60):
        for length in range(256):
            for b in (b"",bytes((17,length))[:1],bytes((17,length)),bytes((17,length))+b"xyz"):
                yield b,0,nh
    for raw in range(65536):
        yield bytes((17,0))+struct.pack("!H",raw),0,44
    for count in range(1,15):
        for head in (0,43,44,51,60):
            for terminal in (6,17,44,50,59,255):
                packet = b"".join(bytes((head if i<count-1 else terminal,0))+b"\0"*6 for i in range(count))
                for n in range(len(packet)+1):
                    yield packet[:n],0,head
    # Multiple fragments, fragment output retained on a later error.
    for tag in EXT:
        for first in range(8):
            packet = bytes((tag,1,0,first))+b"\0"*4+bytes((17,0,0,3))
            for n in range(len(packet)+1):
                yield packet[:n],0,44
    for _ in range(15000):
        off = rng.randrange(0,16)
        nh = rng.choice(EXT+(17,50,255))
        p = bytearray(rng.randbytes(off))
        t = nh
        for j in range(rng.randrange(0,15)):
            if t not in (0,43,44,51,60): break
            next_type = rng.choice(EXT+(17,50,255))
            h = rng.choice((0,1,2,3,255))
            size = 8 if t == 44 else (h+2)*4 if t == 51 else (h+1)*8
            ext = bytearray(bytes((next_type,h))+rng.randbytes(size-2))
            if t == 44 and rng.randrange(2): ext[2:4] = struct.pack("!H",rng.randrange(8))
            p += ext
            t = next_type
        p += rng.randbytes(rng.randrange(0,16))
        if rng.randrange(2): p = p[:rng.randrange(len(p)+1)]
        yield bytes(p),off,nh
    for n in (65574,65575):
        yield bytes(n),0,17
        yield bytes(n),n-2,0

def compare(f, oracle):
    count = rejected = 0
    for packet,off,nh in case_stream():
        want = original(oracle,packet,off,nh)
        got = native(f,struct.pack("<IB",off,nh)+packet)
        if got != want:
            raise AssertionError(("original mismatch",len(packet),off,nh,got,want))
        count += 1
        rejected += want[0] == C_BAD
    return {"vectors":count,"linux_minus_one":rejected}

def guards(f):
    malformed = [bytes(x) for x in range(5)]
    malformed += [struct.pack("<IB",x,17) for x in (MAX_START+1,0x80000000,0xffffffff)]
    malformed += [struct.pack("<IB",0,17)+bytes(65576)]
    for q in malformed:
        assert native(f,q) == (ABI_BAD,b"\xa5"*3)
    for cap in (0,1,2):
        assert native(f,struct.pack("<IB",0,17),cap) == (ABI_BAD,b"\xa5"*cap)
    return len(malformed)+3

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--compiler",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True)
    args=p.parse_args()
    compiler=args.compiler.resolve()
    assert sha(compiler.read_bytes())==COMPILER
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp)
        oracle,original_sha=build_oracle(args.linux_source,d)
        f, hashes=build_native(compiler,src,d,"candidate")
        counts=compare(f,oracle)
        count_guard=guards(f)
        mutations=(
            (b'{"value":12}',b'{"value":13}'),
            (b'{"value":65528}',b'{"value":65535}'),
            (b'compare.le(end5,len5)',b'compare.lt(end5,len5)'),
            (b'compare.eq(t1,none)',b'compare.ne(t1,none)'),
            (b'select(isauth,two7,one7)',b'select(isauth,one7,two7)'),
            (b'call(err,original,fragerr)',b'call(err,original,err)'),
        )
        results=[]
        for i,(a,b) in enumerate(mutations):
            assert src.count(a)==1
            mutant,_=build_native(compiler,src.replace(a,b),d,"mutant"+str(i))
            try: compare(mutant,oracle)
            except AssertionError as exc:
                assert exc.args[0][0]=="original mismatch"
                results.append(i)
            else: raise AssertionError(("undetected mutant",i))
        print(json.dumps({"linux_source_commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","compiler_sha256":COMPILER,"source_sha256":sha(src),"original_extraction_sha256":original_sha,**hashes,**counts,"abi_guard_cases":count_guard,"compiled_mutants_rejected":results,"physical_nic_or_nonlinear_skb_acceptance":False},sort_keys=True))

if __name__=="__main__":
    main()
