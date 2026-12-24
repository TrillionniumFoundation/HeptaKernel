#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New bounded ordinary signed32 HIA sort: original 1000/999 shapes and signed-order differential."""
import argparse,ctypes,hashlib,itertools,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
LINUX="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d";PARENT="95313b6c67e1ce3009ff05e840546f5eff1259ba"
FILES={"test":("tests/linux_reference/sort32_kunit_locked/lib/tests/test_sort.c","cd4a338d115368427523d91ef51e8c5a9e25b441","46de0d6a9c20637ec5b4929fa5d3bf0e1ca4ac9baa89dbf91c7c2476fad793a3"),"sort":("tests/linux_reference/sort_locked/lib/sort.c","52363995ccc5cc74e7d5153242c6bbeaa52a2115","170c3d659431e12106045d72228e0998006a7b5f7e1be6737ef2658554f870b6"),"header":("tests/linux_reference/sort_locked/include/linux/sort.h","c01ef804a0eb2156f85a7f3f3481277025bdec42","b86790fb965405059e4baed4d2eeba60774fb0d99e727d5fb8f3a82df5d34d97")}
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SOURCE_SHA="20600a3fcbae3da75d2aaa7817daf5b9d7b1925030e7f9c92ab06a52766ee96e";OBJECT_SHA="f6cf137604e08112616b627241cea5e89a41ce182f8194399ea3305148717b63"
HOST=ROOT/"tests/fixtures/linux_sort_s32_kunit_v1/host.c";INVALID=1<<63

def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b"blob "+str(len(x)).encode()+b"\0"+x).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError(f"exit {p.returncode}: {p.stderr.decode(errors='replace')[:4000]}")
    return p.stdout
def locked(k):
    p,b,s=FILES[k];v=(ROOT/p).read_bytes();assert blob(v)==b and sha(v)==s;return v
def native(comp,src,d,name,expected=None):
    raw=run(comp,input=src,env={"PATH":""});assert raw==run(comp,input=src,env={"PATH":""})
    if expected:assert sha(raw)==expected
    obj=d/(name+".o");obj.write_bytes(raw);abi=d/(name+".abi")
    run("objcopy","--dump-section",".hia.abi="+str(abi),obj,d/(name+"-copy.o"));data=abi.read_bytes()
    assert data[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",data,8)==(1,1,320)
    kind,length,arity,result,effects=struct.unpack_from("<5Q",data,32)
    assert (kind,arity,result,effects)==(2,2,1,14) and list(struct.unpack_from("<2Q",data,72))==[7,1]
    assert data[200:200+length]==b"native_linux_sort_s32_values_v1"
    assert not re.search(rb"R_X86_64_\w+",run("readelf","-Wr",obj))
    so=d/(name+".so");run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",obj,"-o",so)
    assert not run("nm","-u",so).strip() and b"NEEDED" not in run("readelf","-d",so)
    fn=ctypes.CDLL(str(so)).native_linux_sort_s32_values_v1;fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];fn.restype=ctypes.c_uint64
    return fn,{"object_sha256":sha(raw),"object_bytes":len(raw),"double_compile_exact":True,"shared_sha256":sha(so.read_bytes()),"abi":{"name":"native_linux_sort_s32_values_v1","parameters":[7,1],"result":1,"effects":14},"relocations":0}

class Owned:
    def __init__(self,data,offset=0):
        self.size=len(data);self.prefix=16+offset;self.suffix=16
        self.initial=b"\xc1"*self.prefix+data+b"\xd2"*self.suffix
        self.b=ctypes.create_string_buffer(self.initial,len(self.initial));self.ptr=ctypes.addressof(self.b)+self.prefix
    def check(self,expected):assert bytes(self.b.raw)==b"\xc1"*self.prefix+expected+b"\xd2"*self.suffix

def main():
    assert __debug__
    p=argparse.ArgumentParser();p.add_argument("--compiler",required=True,type=Path);p.add_argument("--report",required=True,type=Path);a=p.parse_args()
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    assert run(sys.executable,ROOT/"tools/author_linux_sort_s32_values_v1.py","--check").decode().strip()==SOURCE_SHA
    src=(ROOT/"src/linux_sort_s32_values_v1.hepta").read_bytes();assert sha(src)==SOURCE_SHA
    test,original,header=locked("test"),locked("sort"),locked("header")
    start=test.index(b"#define TEST_LEN 1000");end=test.index(b"static struct kunit_case sort_test_cases[] = {")
    body=test[start:end];line=test[:start].count(b"\n")+1;assert test.count(b"KUNIT_CASE(")==1
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);shim=d/"linux";shim.mkdir()
        (shim/"types.h").write_text('''#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef uint32_t u32;typedef uint64_t u64;
typedef int (*cmp_func_t)(const void *,const void *);
typedef void (*swap_func_t)(void *,void *,int);
typedef int (*cmp_r_func_t)(const void *,const void *,const void *);
typedef void (*swap_r_func_t)(void *,void *,int,const void *);
#define __attribute_const__ __attribute__((const))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
''');(shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n");(shim/"sched.h").write_text("#include <stdlib.h>\n#define cond_resched() abort()\n")
        (shim/"sort.h").write_bytes(header);(d/"original.c").write_bytes(original);(d/"host.c").write_bytes(HOST.read_bytes());(d/"sort_kunit_body.inc").write_bytes(f'#line {line} "lib/tests/test_sort.c"\n'.encode()+body)
        f,build=native(comp,src,d,"sort32_native",OBJECT_SHA)
        base=["cc","-std=gnu11","-fno-builtin","-fno-strict-aliasing","-DCONFIG_64BIT=1","-I.","-ffile-prefix-map="+str(d)+"=."]
        profiles=[];canonical=None
        def build_host(name,is_native,flags,wrap=True):
            cflags=flags+(["-fwrapv"] if wrap else [])
            if is_native:
                run(*base,*cflags,"-DHOST_NATIVE=1","host.c","-L.","-Wl,-rpath,$ORIGIN","-Wl,--no-undefined","-l:sort32_native.so","-o",name,cwd=d)
                assert b" U native_linux_sort_s32_values_v1" in run("nm","-D",d/name)
            else:
                run(*base,*cflags,"-c","original.c","-o",name+".o",cwd=d);run(*base,*cflags,"-DHOST_NATIVE=0","host.c",name+".o","-o",name,cwd=d)
            return d/name
        san=["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]
        for name,is_native,flags in [("original-O0-wrap",False,["-O0"]),("original-O2-wrap",False,["-O2"]),("original-O3-wrap",False,["-O3"]),("native-host-O0-wrap",True,["-O0"]),("native-host-O2-wrap",True,["-O2"]),("native-host-UBSan-wrap",True,san)]:
            exe=build_host(name,is_native,flags);actual=run(exe)
            assert actual.rstrip().endswith(b"SUMMARY 2 1998 0"),actual.splitlines()[-1:]
            if canonical is None:canonical=actual
            else:assert actual==canonical,name
            profiles.append({"name":name,"exit":0,"binary_sha256":sha(exe.read_bytes()),"transcript_sha256":sha(actual),"calls":2,"assertions":1998})
        strict=build_host("strict-original-UBSan",False,san,False);bad=subprocess.run([str(strict)],capture_output=True)
        diagnostic=bad.stderr.decode().replace(str(d)+"/","")
        assert bad.returncode==1 and "lib/tests/test_sort.c:" in diagnostic and "signed integer overflow" in diagnostic,diagnostic
        (d/"safe.c").write_text('''#include <stdint.h>
#include <string.h>
#include <linux/sort.h>
static int safe_cmp(const void *a,const void *b){int32_t x,y;memcpy(&x,a,4);memcpy(&y,b,4);return cmp_int(x,y);}
void safe_sort(void *a,size_t n){sort(a,n,4,safe_cmp,NULL);}
''')
        refs=[];ref_hash=[]
        for opt in ("-O0","-O2","-O3"):
            so=d/("safe-"+opt[2:]+".so");run(*base,opt,"-fwrapv","-shared","-fPIC","original.c","safe.c","-o",so.name,cwd=d)
            fn=ctypes.CDLL(str(so)).safe_sort;fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t];fn.restype=None;refs.append(fn);ref_hash.append(sha(so.read_bytes()))
        seed=[-(1<<31),-1,0,1,(1<<31)-1];rng=random.Random(20261224)
        corpus=[list(t) for n in range(5) for t in itertools.product(seed,repeat=n)]
        corpus += [[rng.randint(-(1<<31),(1<<31)-1) for j in range(n)] for n in [rng.randrange(129) for i in range(120)]]
        for n in (127,128,129,999,1000,8191,8192):
            q=[seed[i%len(seed)] for i in range(n)];rng.shuffle(q);corpus.append(q)
        stream=hashlib.sha256()
        for i,vals in enumerate(corpus):
            data=struct.pack("<"+"i"*len(vals),*vals);tail=b"tail" if len(data)+4<=32768 else b""
            expect=struct.pack("<"+"i"*len(vals),*sorted(vals))+tail;offset=i%8
            own=Owned(data+tail,offset);assert f(own.ptr,len(data+tail),len(vals))==0;own.check(expect)
            for ref in refs:
                oracle=Owned(data+tail,offset);ref(oracle.ptr,len(vals));oracle.check(expect)
            stream.update(struct.pack("<QQ",len(vals),offset));stream.update(data+tail);stream.update(expect)
        invalid=0
        for size,count in ((7,2),(32,8193),(32769,2)):
            data=b"\x91"*size;own=Owned(data);assert f(own.ptr,size,count)==INVALID;own.check(data);invalid+=1
        for count in (0,1):
            own=Owned(b"");assert f(own.ptr,0,count)==0;own.check(b"")
        needle=b'mask:u64 = const() {"value":2147483648}';assert src.count(needle)==1
        wrong,mutant=native(comp,src.replace(needle,b'mask:u64 = const() {"value":0}'),d,"wrong_sign")
        data=struct.pack("<ii",-1,0);own=Owned(data);assert wrong(own.ptr,8,2)==0;own.check(struct.pack("<ii",0,-1));assert mutant["object_sha256"]!=OBJECT_SHA
        report={"schema":"hepta-sort-s32-ordinary-fixed-values-v1","status":"PASS","linux_commit":LINUX,"candidate_parent":PARENT,"source_sha256":SOURCE_SHA,"compiler_sha256":COMPILER_SHA,"original_files":{k:{"path":v[0],"git_blob":v[1],"sha256":v[2]} for k,v in FILES.items()},"author_script_sha256":sha((ROOT/"tools/author_linux_sort_s32_values_v1.py").read_bytes()),"host_adapter_sha256":sha(HOST.read_bytes()),"exact_original_test_body_sha256":sha(body),"original_test_body_bytes":len(body),"native":build,"original_KUnit_registered_bodies":1,"original_KUnit_body_profile_assertions":1998,"original_shape_counts":[1000,999],"original_body_profiles":profiles,"strict_original_C_UBSan":{"status":"FAIL_ORIGINAL_SIGNED_OVERFLOW","exit":bad.returncode,"normalized_diagnostic":diagnostic,"source_behavior":"Explicit wrap profiles above preserve the kernel-like signed wrap; strict original body is not passed or rewritten."},"generic_differential":{"rows":len(corpus),"original_C_safe_comparator_comparisons":3*len(corpus),"native_calls":len(corpus),"native_only_invalid_no_write":invalid,"native_only_trivial_no_access":2,"transcript_sha256":stream.hexdigest(),"original_safe_C_sha256":ref_hash,"scope":"Original whole C sort with a separate defined signed comparator, not original subtraction comparator outside its proven small domain. Caller-owned byte canaries observe writes, not complete read-access proof."},"compiled_wrong_sign":{"object_sha256":mutant["object_sha256"],"actual_wrong_output":[0,-1],"expected":[-1,0]},"scope":"New fixed little-endian 4-byte signed scalar sort for supplied ordinary arrays, count≤8192, view≤32768, preflight refusal before writes; count 0/1 no access. Original 64-bit candidate unchanged and author generator exact. No arbitrary comparator/callback or actual kernel/boot/scheduler/production operation, no stock KUnit.","stock_KUnit":"NOT_RUN","full_linux":"HOLD"}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"status":"PASS","original_shape_profiles":len(profiles),"original_assertions_per_profile":1998,"generic_rows":len(corpus),"original_C_generic_calls":3*len(corpus),"strict_original_UBSan_exit":1,"wrong_sign_executed":True}))
if __name__=="__main__":main()
