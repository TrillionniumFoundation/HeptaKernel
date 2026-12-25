#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New fixed s32 min/max binary priority array: exact original public ordinary test bodies and differential."""
import argparse,ctypes,hashlib,json,random,re,struct,subprocess,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1];LINUX="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE=ROOT/"tests/linux_reference/min_heap_s32_values_locked"
HEADER_SHA="c2dffd63e388532574cac4e9706b97d80ccc275b28a6446c97b498a16cb231c5";HEADER_BLOB="79ddc0adbf2bf1d9ed675da4da60fdfdb798553c"
TEST_SHA="fbc7e084bbae73a28cb78c02354c0a10e942e3fe0e0037475fbf91742ffe20fb";TEST_BLOB="9c11226616986c030c37904ff8bbe1d77e1780fa"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";SOURCE_SHA="4a4ffdac0782e5be0d1582fd7e87196baf66f04097fa002909cd17221b6495f3";OBJECT_SHA="ca8f133ae9a05277415e093c8e4ca39739e7a9a0e0feea98a237b16abaf8e09e"
HOST=ROOT/"tests/fixtures/linux_min_heap_s32_values_v1/host.c";ORACLE=ROOT/"tests/fixtures/linux_min_heap_s32_values_v1/oracle.c"
OPS=("heapify","pop","push","pop_push","del");INVALID=1<<63

def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b"blob "+str(len(x)).encode()+b"\0"+x).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode(errors='replace')[:5000]}")
    return p.stdout
def native(comp,src,d,name,expected=None):
    raw=run(comp,input=src,env={"PATH":""});assert raw==run(comp,input=src,env={"PATH":""})
    if expected:assert sha(raw)==expected
    obj=d/(name+".o");obj.write_bytes(raw);abi=d/(name+".abi")
    run("objcopy","--dump-section",".hia.abi="+str(abi),obj,d/(name+"-copy.o"));ar=abi.read_bytes()
    assert ar[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",ar,8)==(1,5,320)
    records=[]
    for i,op in enumerate(OPS):
        off=32+i*320;k,l,n,r,e=struct.unpack_from("<5Q",ar,off)
        rec={"name":ar[off+168:off+168+l].decode(),"kind":k,"parameters":list(struct.unpack_from("<"+"Q"*n,ar,off+40)),"result":r,"effects":e}
        assert rec=={"name":"native_linux_min_heap_s32_"+op+"_values_v1","kind":2,"parameters":[7,1,1,1]+([1] if i>=2 else []),"result":1,"effects":14}
        records.append(rec)
    assert not re.search(rb"R_X86_64_\w+",run("readelf","-Wr",obj));so=d/(name+".so")
    run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",obj,"-o",so)
    assert not run("nm","-u",so).strip() and b"NEEDED" not in run("readelf","-d",so)
    lib=ctypes.CDLL(str(so));fns={}
    for i,op in enumerate(OPS):
        f=getattr(lib,"native_linux_min_heap_s32_"+op+"_values_v1");f.argtypes=[ctypes.c_void_p]+[ctypes.c_uint64]*(4+(i>=2));f.restype=ctypes.c_uint64;fns[op]=f
    return fns,{"object_sha256":sha(raw),"object_bytes":len(raw),"double_compile_exact":True,"shared_sha256":sha(so.read_bytes()),"abi":records,"relocations":0}

class Owned:
    def __init__(self,data):
        self.initial=b"\x91"*16+data+b"\x82"*16;self.b=ctypes.create_string_buffer(self.initial,len(self.initial));self.ptr=ctypes.addressof(self.b)+16
        assert self.ptr%4==0
    def output(self):
        raw=self.b.raw;assert raw[:16]==b"\x91"*16 and raw[-16:]==b"\x82"*16;return raw[16:-16]

def main():
    assert __debug__
    p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=Path);p.add_argument("--report",required=True,type=Path);a=p.parse_args();comp=a.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    src=(ROOT/"src/linux_min_heap_s32_values_v1.hepta").read_bytes();assert sha(src)==SOURCE_SHA
    header=(BASE/"include/linux/min_heap.h").read_bytes();test=(BASE/"lib/tests/min_heap_kunit.c").read_bytes()
    assert sha(header)==HEADER_SHA and blob(header)==HEADER_BLOB and sha(test)==TEST_SHA and blob(test)==TEST_BLOB
    body=test[test.index(b"struct min_heap_test_case {"):test.index(b"static struct kunit_case min_heap_test_cases[] = {")];assert test.count(b"KUNIT_CASE_PARAM(")==4
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);sh=d/"linux";sh.mkdir();(sh/"min_heap.h").write_bytes(header)
        (sh/"types.h").write_text('''#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
typedef uint32_t u32;typedef uint64_t u64;
#define __attribute_const__ __attribute__((const))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define __always_unused __attribute__((unused))
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-offsetof(type,member)))
''')
        (sh/"bug.h").write_text("#define WARN_ONCE(cond,...) (!!(cond))\n");(sh/"string.h").write_text("#include <string.h>\n")
        (d/"min_heap_kunit_body.inc").write_bytes(body);(d/"host.c").write_bytes(HOST.read_bytes());(d/"oracle.c").write_bytes(ORACLE.read_bytes())
        fns,built=native(comp,src,d,"min_heap_native",OBJECT_SHA)
        base=["cc","-std=gnu11","-fno-builtin","-fno-strict-aliasing","-DCONFIG_64BIT=1","-I.","-ffile-prefix-map="+str(d)+"=."]
        san=["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]
        def build(name,h,flags):
            extra=["-L.","-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:min_heap_native.so"] if h else []
            run(*base,*flags,"-DHOST_NATIVE="+str(int(h)),"host.c",*extra,"-o",name,cwd=d)
            if h:
                imports=run("nm","-D",d/name).decode();assert all(re.search(r"\bU native_linux_min_heap_s32_"+n+r"_values_v1$",imports,flags=re.M) for n in OPS)
            return d/name
        profiles=[];baseline=None;expected=b"SUMMARY 64 1472 832 416 192 1344 0"
        for name,is_native,flags in [("original-O0",False,["-O0"]),("original-O2",False,["-O2"]),("original-UBSan",False,san),("native-O0",True,["-O0"]),("native-O2",True,["-O2"]),("native-host-UBSan",True,san)]:
            exe=build(name,is_native,flags);out=run(exe)
            assert out.rstrip().endswith(expected),out.splitlines()[-1:]
            if baseline is None:baseline=out
            else:assert out==baseline,name
            profiles.append({"name":name,"exit":0,"consumer_sha256":sha(exe.read_bytes()),"transcript_sha256":sha(out),"transcript_bytes":len(out)})
        refs=[];ref_sha=[]
        for name,flags in (("O0",["-O0"]),("O2",["-O2"]),("UBSan",san)):
            so=d/("ref-"+name+".so");run(*base,*flags,"-shared","-fPIC","oracle.c","-o",so.name,cwd=d)
            lib=ctypes.CDLL(str(so));r={}
            for i,op in enumerate(OPS):
                f=getattr(lib,"ref_"+op);f.argtypes=[ctypes.c_void_p]+[ctypes.c_uint64]*(3+(i>=2));f.restype=ctypes.c_uint64;r[op]=f
            refs.append(r);ref_sha.append(sha(so.read_bytes()))
        rng=random.Random(20261224);seed=[-(1<<31),-3,-1,0,1,3,(1<<31)-1];counts={x:0 for x in OPS};stream=hashlib.sha256()
        def check_row(op,data,n,cap,mode,arg=None):
            args=[n,cap,mode]+([] if arg is None else [arg]);o=Owned(data);actual=fns[op](o.ptr,len(data),*args);out=o.output()
            for ref in refs:
                x=Owned(data);want=ref[op](x.ptr,*args);assert actual==want and out==x.output(),(op,n,cap,mode,arg,actual,want)
            new=n if actual==INVALID else actual
            assert new<=cap
            vals=struct.unpack("<"+"i"*cap,out)[:new]
            assert all(vals[(i-1)//2]>=vals[i] if mode else vals[(i-1)//2]<=vals[i] for i in range(1,new)),(op,vals)
            counts[op]+=1;stream.update(struct.pack("<6Q",OPS.index(op),n,cap,mode,0 if arg is None else arg,actual));stream.update(data+out)
            return out,new
        for mode in (0,1):
            for i in range(128):
                cap=(i%32)+1;n=rng.randrange(cap+1);data=struct.pack("<"+"i"*cap,*[rng.choice(seed) if i%2 else rng.randint(-(1<<31),(1<<31)-1) for j in range(cap)])
                data,n=check_row("heapify",data,n,cap,mode)
                for k in range(24):
                    op=rng.choice(OPS if n else ("heapify","pop","push"));arg=None
                    if op in ("push","pop_push"):arg=rng.getrandbits(32)
                    elif op=="del":arg=rng.randrange(n)
                    data,n=check_row(op,data,n,cap,mode,arg)
        # Malformed adapter views are not passed to the original pointer API.
        invalid=[]
        for op,extent,n,cap,mode,arg in [("heapify",7,2,2,0,None),("heapify",8,3,2,0,None),("heapify",32769,1,1,0,None),("heapify",8,2,2,2,None),("heapify",8,0,8193,0,None),("push",8,1,2,0,1<<32),("push",8,2,2,0,0),("pop",8,0,2,0,None),("pop_push",8,0,2,0,1),("del",8,2,2,0,2)]:
            data=b"\x55"*extent;x=Owned(data);args=[n,cap,mode]+([] if arg is None else [arg]);assert fns[op](x.ptr,extent,*args)==INVALID and x.output()==data
            invalid.append({"op":op,"extent":extent,"n":n,"cap":cap,"mode":mode,"arg":arg})
        needle=b"select(start_start_minmode,start_start_lower,start_start_higher)";assert src.count(needle)==1
        wrong,mutant=native(comp,src.replace(needle,b"select(start_start_minmode,start_start_higher,start_start_lower)"),d,"wrong_mode")
        x=Owned(struct.pack("<iii",3,1,2));assert wrong["heapify"](x.ptr,12,3,3,0)==3 and struct.unpack("<iii",x.output())[0]==3
        report={"schema":"hepta-min-heap-s32-ordinary-values-v1","status":"PASS","linux_commit":LINUX,"original_header":{"git_blob":HEADER_BLOB,"sha256":HEADER_SHA},"original_KUnit":{"git_blob":TEST_BLOB,"sha256":TEST_SHA},"original_body_sha256":sha(body),"original_body_bytes":len(body),"source_sha256":SOURCE_SHA,"compiler_sha256":COMPILER_SHA,"host_sha256":sha(HOST.read_bytes()),"oracle_sha256":sha(ORACLE.read_bytes()),"native":built,"original_registered_parametric_bodies":4,"min_max_parameter_values":2,"deterministic_host_random_seeds":8,"original_body_calls_per_profile":2976,"original_body_assertions_per_profile":1344,"op_counts_per_profile":{"heapify":64,"pop":1472,"push":832,"pop_push":416,"del":192},"profiles":profiles,"original_C_body_calls":2976*3,"native_body_calls":2976*3,"additional_state_feedback_rows":sum(counts.values()),"additional_by_op":counts,"original_C_additional_calls":3*sum(counts.values()),"additional_original_ref_sha256":ref_sha,"additional_transcript_sha256":stream.hexdigest(),"invalid_no_write":invalid,"compiled_wrong_mode":{"object_sha256":mutant["object_sha256"],"actual_root":3,"expected_min":1},"compile_history":"Initial handwritten source and intermediate alpha-renaming attempts exited2; normalized block-local names and restored literal JSON attribute keys, then actual object compiled and replayed.","harness_preflight_history":"The first direct-C original-body replay completed, but Python differential had one missing flattened u64 argument in its ctypes declaration; first high-bit push was sign-extended and refused. Corrected the Python-only signature to actual machine buffer+extent+four scalar ABI and re-ran all source/objects/host/differential without HIA changes.","scope":"Ordinary binary min/max priority array of copied 4-byte signed integer values (not memory allocation). Caller-owned explicit capacity and active count, mode/element/shape validations. Exact original inline header C and KUnit ordinary assertions with deterministic host random shim; no actual kernel state, allocator, scheduler, device, permission, or production. Native-wrapper UBSan does not instrument HIA; stock KUnit not run.","stock_KUnit":"NOT_RUN","full_linux":"HOLD"}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"status":"PASS","original_body_calls_per_profile":2976,"assertions_per_profile":1344,"additional_rows":sum(counts.values()),"additional_original_C_calls":3*sum(counts.values()),"invalid_refusals":len(invalid),"wrong_mode_executed":True}))
if __name__=="__main__":main()
