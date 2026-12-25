#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ordinary fixed-width endian values on caller-owned byte views."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import argparse,re,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_unaligned_fixed_v1.hepta";BASE=ROOT/"tests/linux_reference/unaligned_locked"
LOCK={
"arch/x86/include/uapi/asm/byteorder.h":("e8927b5fcab215111f961510cd8db7d5e4c76c8e8e4dd17ad3d1681fae04756c","149143cab9ff8ec6914fddc5fe43f6a061f29726"),
"include/linux/byteorder/generic.h":("b68245c8f15f11c9ca4fceaedea73c750fda81f0458140fc7a377433c22d9305","55a44199de872bf2393cc0ffe8768895e45ec8c1"),
"include/linux/compiler_types.h":("879a8d3fe36bcf8b7b4a6de88c17f8297599d9aea5cd9d9336bb87dd4902e535","c5921f13900791fe4e4a5967dad70d252e6b1492"),
"include/linux/unaligned.h":("877cc68addf72f84834a7da87c09fc54b86cb383d6a3d93f2a97a16e751458ce","4a9651017e3cb9f407994ef55973908b6917b5af"),
"include/linux/unaligned/packed_struct.h":("a62c3ed307ba2d0417ec6ab4327649bb0a944869da47999b33ed1153e9e4f0e3","f4c8eaf4d012937c0016bc2cb801ef02c23265e7"),
"include/uapi/linux/byteorder/little_endian.h":("f005eb98e6d873eac1f07f7fbc9a7223be0fdca99579e539c242814172f3556b","cd98982e7523e11c1f92ac6d2b4ab24417967b7f"),
"include/uapi/linux/swab.h":("ff86981a34dd0092b9ac98549e133f725eef9e6021e0ddf98759e7fe2575207a","01717181339eb0fb5128668ca13f38205c03fa28"),
"include/vdso/unaligned.h":("bffc7d713d19041e2b5a305731e338cafc2bdc09a499eb6d730be00694d0a27b","9076483c9fbbd0a9d0735683b82b3bdf91ad5fb5")}
PROFILES=[("le",16),("le",24),("le",32),("le",64),("be",16),("be",24),("be",32),("be",48),("be",64)]
def cbuild(d):
    source={p:locked(BASE/p,s,b) for p,(s,b) in LOCK.items()};sh=d/"linux";sh.mkdir();(sh/"byteorder").mkdir()
    types="#include <stdint.h>\n#include <stddef.h>\n#define __packed __attribute__((packed))\n#define __force\n"
    for width in (8,16,32,64):
        types+=f"typedef uint{width}_t u{width}, __u{width}, __le{width}, __be{width};\n"
    (sh/"types.h").write_text(types)
    ct=source["include/linux/compiler_types.h"]
    def macro(name):
        at=ct.index("#define "+name);tail=ct[at:].splitlines();lines=[]
        for x in tail:
            lines.append(x)
            if not x.endswith(chr(92)):break
        return "\n".join(lines)
    (sh/"compiler_types.h").write_text("#include <linux/types.h>\n#define __always_unused __attribute__((unused))\n"+macro("__scalar_type_to_expr_cases")+"\n"+macro("__unqual_scalar_typeof(x)")+"\n")
    endian=source["include/uapi/linux/byteorder/little_endian.h"];generic=source["include/linux/byteorder/generic.h"]
    defs=["#include <linux/types.h>"]
    for w in (16,32,64):
        defs.append(f"#define __swab{w}(x) __builtin_bswap{w}(x)")
        for e in ("le","be"):
            for n in (f"cpu_to_{e}{w}",f"{e}{w}_to_cpu"):
                defs.append(re.search(r"^#define __"+n+r"\(x\)[^\n]+",endian,re.M).group())
                defs.append(re.search(r"^#define "+n+r"\s+__"+n+r"$",generic,re.M).group())
    (sh/"byteorder/little_endian.h").write_text("\n".join(defs)+"\n")
    c=d/"original.c";parts=["#include <linux/unaligned.h>"]
    for e,w in PROFILES:
        n=e+str(w);parts.append(f"uint64_t get_{n}(const void *p) {{ return get_unaligned_{n}(p); }}")
        parts.append(f"void put_{n}(void *p,uint64_t val) {{ put_unaligned_{n}(val,p); }}")
    c.write_text("\n".join(parts)+"\n")
    refs=[];reports=[]
    for opt,sanitize in (("-O0",False),("-O2",False),("-O2",True)):
        so=d/f"original{len(refs)}.so";flags=["-fsanitize=undefined","-fno-sanitize-recover=undefined"] if sanitize else []
        run("cc","-shared","-fPIC",opt,*flags,"-I"+str(d),"-I"+str(BASE/"include"),"-I"+str(BASE/"arch/x86/include/uapi"),str(c),"-o",str(so))
        lib=C.CDLL(str(so));fns={}
        for e,w in PROFILES:
            n=e+str(w);get=getattr(lib,"get_"+n);get.argtypes=[P];get.restype=U
            put=getattr(lib,"put_"+n);put.argtypes=[P,U];put.restype=None
            fns[n]=(get,put)
        refs.append(fns);reports.append(dict(optimization=opt,ubsan=sanitize,sha256=sha(so.read_bytes())))
    return refs,reports,{"wrapper":sha(c.read_bytes()),"type_shim":sha((sh/"types.h").read_bytes()),"compiler_type_macro_shim":sha((sh/"compiler_types.h").read_bytes()),"x86_exact_selected_conversion_macros_shim":sha((sh/"byteorder/little_endian.h").read_bytes())}
def hbuild(comp,d,source):
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]
    f,r=build_graph(comp,rows,d,20,0);return f,r
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SRC.read_bytes();rng=random.Random(24122495);counts={};stream=hashlib.sha256();malformed=checked=checked_bad=0;known_sentinel=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd,src)
        for e,w in PROFILES:
            n=e+str(w);size=w//8;order="little" if e=="le" else "big";get=f["native_linux_get_unaligned_"+n+"_v1"];put=f["native_linux_put_unaligned_"+n+"_v1"];count=0
            def row(data,off,val,end,pad):
                nonlocal count,checked,known_sentinel
                want=int.from_bytes(data[off:off+size],order)
                after=data[:off]+(val&((1<<w)-1)).to_bytes(size,order)+data[off+size:];g=Guard(data,end,pad);b=WriteGuard(data,end,pad)
                try:
                    got=get(g.pointer,len(data),off);assert got==want
                    assert put(b.pointer,len(data),off,val)==0;b.check(after)
                    for r in refs:
                        reader,writer=r[n];assert reader(g.pointer+off)==want
                        c=WriteGuard(data,end,pad)
                        try:writer(c.pointer+off,val);c.check(after)
                        finally:c.close()
                    count+=1;stream.update(struct.pack("<Q",got)+after)
                    if w==64:
                        z=WriteGuard(b"\x91"*12,True)
                        try:
                            fn=f["native_linux_get_unaligned_"+n+"_checked_v1"]
                            assert fn(g.pointer,len(data),off,z.pointer,12)==0;z.check(want.to_bytes(8,"little")+b"\x91"*4);checked+=1
                            known_sentinel+=want==INVALID
                        finally:z.close()
                finally:g.close();b.close()
            for off in range(17):
                for x in range(256):
                    data=rng.randbytes(off)+bytes([x])*size
                    row(data,off,((x<<56)|rng.getrandbits(56))&MASK,True,0)
                for val in (0,1,(1<<w)-1,1<<(w-1),MASK,0x0123456789abcdef,INVALID):
                    raw=(val&((1<<w)-1)).to_bytes(size,order);row(rng.randbytes(off)+raw+b"\x91"*3,off,val,False,off%8)
            for i in range(400):
                off=rng.randrange(33);data=rng.randbytes(off+size+rng.randrange(32));row(data,off,rng.getrandbits(64),bool(i&1),i%8)
            for off in (0,1,65536-size):
                data=rng.randbytes(65536);row(data,off,rng.getrandbits(64),True,0)
            counts[n]=count
            dead=Guard(b"",True)
            try:
                for extent,off in ((0,0),(size-1,0),(size,1),(size,MASK),(65537,0),(MASK,0)):
                    assert get(dead.base,extent,off)==INVALID
                    assert put(dead.base,extent,off,1)==INVALID;malformed+=2
                if w==64:
                    fn=f["native_linux_get_unaligned_"+n+"_checked_v1"]
                    z=WriteGuard(b"\x91"*8,True)
                    try:
                        assert fn(dead.base,0,0,z.pointer,8)==INVALID;z.check(z.data);checked_bad+=1
                        assert fn(dead.base,8,0,z.pointer,7)==INVALID;z.check(z.data);checked_bad+=1
                    finally:z.close()
            finally:dead.close()
        assert known_sentinel>0
        needle=b'l_ord:u64 = select(l_big,l_reverse,l_i)';assert src.count(needle)==1
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,src.replace(needle,b'l_ord:u64 = select(l_big,l_i,l_reverse)'))
        g=Guard(b"\x01\x02\x03\x04\x05\x06\x07\x08",True)
        try:
            for e,w in PROFILES:
                order="little" if e=="le" else "big";n=e+str(w);actual=mf["native_linux_get_unaligned_"+n+"_v1"](g.pointer,8,0)
                expected=int.from_bytes(g.data[:w//8],order);assert actual!=expected
        finally:g.close()
    valid=sum(counts.values());report={"status":"PASS","scope":"ordinary fixed-width caller memory endian scalar profiles, no device/I/O or arbitrary generic types","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(src),"valid_rows_by_profile":counts,"native_get_put_calls":2*valid,"native_checked_get64_calls":checked,"exact_high_bit_values_not_refused_checked":known_sentinel,"original_c_comparisons":6*valid,"adapter_noaccess_get_put_refusals":malformed,"checked_refusals_no_write":checked_bad,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_shim_source_sha256":csha,"graph":hreport,"compiled_wrong_endian_all_nine_read_profiles":mreport["linked_sha256"],"full_linux":"HOLD","production_symbols_replaced":0}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("native_get_put_calls","native_checked_get64_calls","original_c_comparisons","adapter_noaccess_get_put_refusals","exact_high_bit_values_not_refused_checked")}))
if __name__=="__main__":main()
