#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New ordinary copied-byte bitfield pack/unpack, original public literal tests and defined mapping domain."""
import argparse,ctypes,hashlib,json,random,re,struct,subprocess,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1];LINUX="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE=ROOT/"tests/linux_reference/packing_values_locked"
ORIG={"impl":("lib/packing.c","bb1643d9e64d762bc7dd226487d75dc7c879b763","eb22a3ef106f5898b7f2691f10e8c1dda6ac99dad3e4465f66115b07e2016795"),"header":("include/linux/packing.h","20ae4d452c7bb4069eb625ba332d617c2a840193","2040e03dd6a72ac3a103f9e3b91c2ccf15a7a5348b448af7e917c55b2319dae8"),"test":("lib/packing_test.c","ce3b83d33b0417a2be8172dbf59056e8d0879b46","09365e8091407164d042a07e7d6ea49d35d47a26443ef3656eab54527636836c")}
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";SOURCE_SHA="06ae6d08f581a0c12764261986ce04e1af86d9ed6fce4231e6b52393eea28e01";OBJECT_SHA="027d6607774c2ca97316f12a4f30c6eb467b3be546e94b1f4fa4ca86955e5cf3"
HOST=ROOT/"tests/fixtures/linux_packing_u64_values_v1/host.c";MASK=(1<<64)-1;INVALID=1<<63;EINV=MASK-21;ERANGE=MASK-33

def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode(errors='replace')[:4000]}")
    return p.stdout
def orig(k):
    p,b,h=ORIG[k];raw=(BASE/p).read_bytes();assert blob(raw)==b and sha(raw)==h;return raw
def bit_addr(logical,length,q):
    box,bit=divmod(logical,8);group,inner=divmod(box,4)
    offset=group*4 if q&4 else (length-((group+1)*4))&MASK
    gs=min(4,(length-offset)&MASK);within=inner if q&2 else (gs-inner-1)&MASK
    return (offset+within)&MASK,7-bit if q&1 else bit
def model_pack(data,value,start,end,q):
    out=bytearray(data)
    for i in range(start-end+1):
        p,b=bit_addr(end+i,len(out),q);out[p]=(out[p]&~(1<<b))|(((value>>i)&1)<<b)
    return bytes(out)
def model_unpack(data,start,end,q):
    out=0
    for i in range(start-end+1):
        p,b=bit_addr(end+i,len(data),q);out|=((data[p]>>b)&1)<<i
    return out
class Owned:
    def __init__(self,data):self.raw=b"\x91"*16+data+b"\x83"*16;self.b=ctypes.create_string_buffer(self.raw,len(self.raw));self.ptr=ctypes.addressof(self.b)+16
    def check(self,v):assert self.b.raw==b"\x91"*16+v+b"\x83"*16

def native(comp,src,d,name,expected=None):
    raw=run(comp,input=src,env={"PATH":""});assert raw==run(comp,input=src,env={"PATH":""})
    if expected:assert sha(raw)==expected
    obj=d/(name+".o");obj.write_bytes(raw);abi=d/(name+".abi");run("objcopy","--dump-section",".hia.abi="+str(abi),obj,d/(name+"-copy.o"))
    data=abi.read_bytes();assert data[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",data,8)==(1,2,320)
    records=[]
    for i,(n,ps) in enumerate((("native_linux_pack_u64_values_v1",[7,1,1,1,1]),("native_linux_unpack_u64_values_v1",[6,7,1,1]))):
        at=32+320*i;k,l,arity,r,e=struct.unpack_from("<5Q",data,at);rec={"name":data[at+168:at+168+l].decode(),"kind":k,"parameters":list(struct.unpack_from("<"+"Q"*arity,data,at+40)),"result":r,"effects":e}
        assert rec=={"name":n,"kind":2,"parameters":ps,"result":1,"effects":14};records.append(rec)
    assert not re.search(rb"R_X86_64_\w+",run("readelf","-Wr",obj));so=d/(name+".so");run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",obj,"-o",so)
    assert not run("nm","-u",so).strip() and b"NEEDED" not in run("readelf","-d",so)
    lib=ctypes.CDLL(str(so));P,U=ctypes.c_void_p,ctypes.c_uint64
    pk=lib.native_linux_pack_u64_values_v1;pk.argtypes=[P,U,U,U,U,U];pk.restype=U
    up=lib.native_linux_unpack_u64_values_v1;up.argtypes=[P,U,P,U,U,U];up.restype=U
    return pk,up,{"object_sha256":sha(raw),"object_bytes":len(raw),"double_compile_exact":True,"shared_sha256":sha(so.read_bytes()),"abi":records,"relocations":0}

def main():
    assert __debug__
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA;src=(ROOT/"src/linux_packing_u64_values_v1.hepta").read_bytes();assert sha(src)==SOURCE_SHA
    original,header,test=orig("impl"),orig("header"),orig("test")
    defs=[]
    for marker in (b"static size_t calculate_box_addr(",b"static void __pack(",b"int pack(",b"static void __unpack(",b"int unpack("):
        i=original.index(marker);j=original.index(b"\n}",i)+2;defs.append(original[i:j])
    extracted=b"\n".join(defs)+b"\n"
    flags=b"#define BIT(n) (1UL<<(n))\n"+b"\n".join(l for l in header.splitlines() if l.startswith(b"#define QUIRK_"))+b"\n";assert flags.count(b"QUIRK_")==3
    body=test[test.index(b"struct packing_test_case {"):test.index(b"#define PACKED_BUF_SIZE 8")]
    assert body.count(b".desc = ")==34 and test.count(b"KUNIT_CASE_PARAM(")==2
    prelude=b'''#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef uint8_t u8;typedef uint64_t u64;
#define BITS_PER_BYTE 8
#define EINVAL 22
#define ERANGE 34
#define unlikely(x) (x)
#define min(a,b) ((a)<(b)?(a):(b))
#define WARN(cond,...) ((void)(cond))
#define GENMASK_ULL(h,l) ((~0ULL<<(l))&(~0ULL>>(63-(h))))
#define GENMASK(h,l) ((~0UL<<(l))&(~0UL>>(63-(h))))
static u8 bitrev8(u8 x){u8 y=0;for(unsigned i=0;i<8;i++)y|=((x>>i)&1)<<(7-i);return y;}
#include "packing_flags.inc"
#define pack original_pack
#define unpack original_unpack
'''
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/"packing_flags.inc").write_bytes(flags);(d/"packing_kunit_body.inc").write_bytes(body);(d/"host.c").write_bytes(HOST.read_bytes())
        (d/"original.c").write_bytes(prelude+extracted+b"\nsize_t original_addr(size_t b,size_t l,u8 q){return calculate_box_addr(b,l,q);}\n")
        pk,up,nb=native(comp,src,d,"packing_native",OBJECT_SHA)
        base=["cc","-std=gnu11","-fno-builtin","-I.","-ffile-prefix-map="+str(d)+"=."];san=["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]
        profiles=[];canonical=None;refs=[]
        for name,h,opts in [("original-O0",False,["-O0"]),("original-O2",False,["-O2"]),("original-UBSan",False,san),("native-host-O0",True,["-O0"]),("native-host-O2",True,["-O2"]),("native-host-UBSan",True,san)]:
            if h:
                run(*base,*opts,"-DHOST_NATIVE=1","host.c","-L.","-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:packing_native.so","-o",name,cwd=d)
                imports=run("nm","-D",d/name).decode();assert all(re.search(r"\bU native_linux_"+x+r"_u64_values_v1$",imports,re.M) for x in ("pack","unpack"))
            else:
                libname=name+".so";run(*base,*opts,"-shared","-fPIC","original.c","-o",libname,cwd=d)
                run(*base,*opts,"-DHOST_NATIVE=0","host.c","-L.","-Wl,-rpath,$ORIGIN","-l:"+libname,"-o",name,cwd=d)
                lib=ctypes.CDLL(str(d/libname));P,U,Z,B=ctypes.c_void_p,ctypes.c_uint64,ctypes.c_size_t,ctypes.c_uint8
                p=lib.original_pack;p.argtypes=[P,U,Z,Z,Z,B];p.restype=ctypes.c_int
                u=lib.original_unpack;u.argtypes=[P,P,Z,Z,Z,B];u.restype=ctypes.c_int
                addr=lib.original_addr;addr.argtypes=[Z,Z,B];addr.restype=Z;refs.append((p,u,addr))
            out=run(d/name);assert out.rstrip().endswith(b"SUMMARY 34 34 170 0"),out.splitlines()[-1:]
            if canonical is None:canonical=out
            else:assert out==canonical,name
            profiles.append({"name":name,"exit":0,"consumer_sha256":sha((d/name).read_bytes()),"transcript_sha256":sha(out),"transcript_bytes":len(out)})
        rng=random.Random(20261224);rows=[]
        for length in range(1,65):
            for q in range(8):
                for edge in (0,length*8-1):
                    end=max(0,edge-63);rows.append((length,edge,end,q))
        for i in range(2048):
            length=rng.randrange(1,65);end=rng.randrange(length*8);start=min(length*8-1,end+rng.randrange(64));rows.append((length,start,end,i%8))
        for q in range(8):rows.append((4096,32767,32704,q))
        good=unsafe=truncated=0;stream=hashlib.sha256()
        for length,start,end,q in rows:
            data=rng.randbytes(length);v=rng.getrandbits(64);r=(start<<32)|end
            inview=all(bit_addr(i,length,q)[0]<length for i in range(end,start+1))
            x=Owned(data);y=Owned(b"\x91"*12)
            if not inview:
                assert pk(x.ptr,length,v,start,end,q)==INVALID and up(x.ptr,length,y.ptr,12,r,q)==INVALID;x.check(data);y.check(b"\x91"*12)
                # Original C mapping alone is safe to observe; never call original pack/unpack out of view.
                for bit in range(end,start+1):
                    p,_=bit_addr(bit,length,q)
                    for _,_,addr in refs:assert addr(bit//8,length,q)==p
                unsafe+=1;continue
            want=model_pack(data,v,start,end,q);assert pk(x.ptr,length,v,start,end,q)==0;x.check(want)
            value=model_unpack(want,start,end,q);expected=struct.pack("<Q",value)+b"\x91"*4
            assert up(x.ptr,length,y.ptr,12,r,q)==0;y.check(expected)
            assert value==v&((1<<(start-end+1))-1);truncated+=int(value!=v)
            for p,u,addr in refs:
                c=Owned(data);out=Owned(b"\x91"*12)
                assert p(c.ptr,v,start,end,length,q)==0;c.check(want)
                assert u(c.ptr,out.ptr,start,end,length,q)==0;out.check(expected)
            stream.update(struct.pack("<5Q",length,start,end,q,v));stream.update(data+want+expected);good+=1
        # Original return-code precedence is exercised without invalid memory access.
        for length,start,end,want in ((8,5,6,EINV),(8,64,0,EINV),(16,64,0,ERANGE)):
            x=Owned(b"\x91"*length);y=Owned(b"\x91"*8);assert pk(x.ptr,length,1,start,end,0)==want and up(x.ptr,length,y.ptr,8,(start<<32)|end,0)==want;x.check(b"\x91"*length);y.check(b"\x91"*8)
            for p,u,_ in refs:assert p(x.ptr,1,start,end,length,0)&MASK==want and u(x.ptr,y.ptr,start,end,length,0)&MASK==want;x.check(b"\x91"*length);y.check(b"\x91"*8)
        x=Owned(b"\x91"*4);y=Owned(b"\x91"*7);assert pk(x.ptr,4,1,0,0,8)==INVALID and up(x.ptr,4,y.ptr,7,0,0)==INVALID;x.check(b"\x91"*4);y.check(b"\x91"*7)
        # Specific original partial-group mapping returns a wrapped out-of-view offset; no unsafe C call.
        for _,_,addr in refs:assert addr(0,1,2)==MASK-2
        x=Owned(b"\x91");assert pk(x.ptr,1,1,0,0,2)==INVALID;x.check(b"\x91")
        needle=b"select(right,reverse,bit)";assert src.count(needle)==1
        wrong,_,mutant=native(comp,src.replace(needle,b"select(right,bit,bit)"),d,"wrong_bit_order")
        x=Owned(bytes(4));assert wrong(x.ptr,4,1,0,0,1)==0;x.check(bytes([0,0,0,1]));assert model_pack(bytes(4),1,0,0,1)==bytes([0,0,0,128])
        q={"schema":"hepta-packing-u64-ordinary-copied-v1","status":"PASS","linux_commit":LINUX,"original_files":{k:{"path":v[0],"git_blob":v[1],"sha256":v[2]} for k,v in ORIG.items()},"source_sha256":SOURCE_SHA,"compiler_sha256":COMPILER_SHA,"host_adapter_sha256":sha(HOST.read_bytes()),"original_C_exact_extracted_functions_sha256":sha(extracted),"original_KUnit_two_bodies_sha256":sha(body),"original_KUnit_parameter_rows":34,"original_KUnit_assertions_per_profile":170,"original_ordinary_calls_per_profile":68,"profiles":profiles,"native":nb,"defined_differential_rows":good,"defined_original_C_pack_unpack_calls":good*6,"defined_native_pack_unpack_calls":good*2,"defined_truncated_input_rows":truncated,"full_transcript_sha256":stream.hexdigest(),"out_of_view_original_mapping_candidate_no_write_rows":unsafe,"original_range_precedence_controls":3,"candidate_other_adapter_refusals":2,"original_mapping_only_witness":{"len":1,"logical_box":0,"quirks":2,"original_actual_offset":MASK-2,"original_unsafe_pack_not_executed":True,"candidate_refuses_no_write":True},"compiled_wrong_bit_order":{"actual":[0,0,0,1],"expected":[0,0,0,128],"object_sha256":mutant["object_sha256"]},"compile_history":"First unpack with seven flattened ABI words exited2. Represented two logical 32-bit indices as one explicit immutable range word, within the checked 4096-byte ordinary domain, then actual compile and full replay. No pointer to wider view or unsupported raw index conversion.","scope":"Copied caller-owned bytes and unsigned numbers only; buffer len≤4096, ORIGINAL valid addressed boxes or additional checked no-write refusal. Original arithmetic error precedence in defined domain. Original code exact five functions with host min/GENMASK/u8-reversal and warning-value shims; no real logging, device/register, packet handling, arbitrary struct field macros, kernel, or stock KUnit. Original two pack_fields/unpack_fields bodies HOLD. Host/native wrapper instrumentation not HIA instrumentation.","stock_KUnit":"NOT_RUN","full_linux":"HOLD"}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(q,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"status":"PASS","original_KUnit_rows":34,"defined_pairs":good,"out_of_view_refused":unsafe,"original_C_calls":6*good,"native_calls":2*good,"wrong_bit_order":True}))
if __name__=="__main__":main()
