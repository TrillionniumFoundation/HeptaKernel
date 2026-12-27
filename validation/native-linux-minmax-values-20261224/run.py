#!/usr/bin/env python3
"""Exact original scalar minmax.h values with explicit same-type input projection."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
header,compiler_h,src,cc=map(P,sys.argv[1:5]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(header.read_bytes())=="a0158db54a04117d2ce8a72f22dafc4df8299c3a"
assert blob(compiler_h.read_bytes())=="cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool"]
M=2**64-1
def norm(k,n):
 if k==8:return int(bool(n))
 w=8<<(k&3);x=n&((1<<w)-1)
 return x-(1<<w) if k>=4 and x>>(w-1) else x
def model(k,a,b,c):
 x,y,z=map(lambda v:norm(k,v),(a,b,c))
 return [v&M for v in [min(x,y),max(x,y),min(x,y,z),max(x,y,z),y if x==0 else x if y==0 else min(x,y),z if x>=z else y if x<=y else x]]
h=compiler_h.read_text()
def macro(n):
 out=[]
 for l in h[h.index("#define "+n+"("):].splitlines():
    out.append(l)
    if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
base='#include <stdint.h>\n#include <stdbool.h>\n#include "minmax.h"\n'
# Eight integer types plus bool. Explicit raw uint64_t conversions, no implicit mixed comparison claims.
for k,t in enumerate(T):
 for label,expression in [("min_t",f"min_t({t},a,b)"),("max_t",f"max_t({t},a,b)"),("min","min(x,y)"),("max","max(x,y)"),("min3","min3(x,y,z)"),("max3","max3(x,y,z)"),("min_not_zero","min_not_zero(x,y)"),("clamp_t",f"clamp_t({t},a,b,c)"),("clamp","clamp(x,y,z)"),("clamp_val","clamp_val(x,b,c)")]:
    base+=f"uint64_t c_{label}_{k}(uint64_t a,uint64_t b,uint64_t c){{{t} x=({t})a,y=({t})b,z=({t})c;return (uint64_t)({expression});}}\n"
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/"linux").mkdir();(d/"minmax.h").write_bytes(header.read_bytes())
 (d/"linux/compiler.h").write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
 (d/"linux/types.h").write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32; typedef uint64_t u64;\n")
 (d/"linux/const.h").write_text("")
 # Explicit userspace compile-time gate shim; original conditions and macro bodies are untouched.
 (d/"linux/build_bug.h").write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
 c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0"],["-O2"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    out=d/f"c{i}.so";r=subprocess.run(["gcc","-std=gnu2x","-shared","-fPIC","-I",str(d),*flags,str(c),"-o",str(out)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-2000:];refs.append(C.CDLL(str(out)))
 def link(s,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=s,env={"PATH":""}));so=d/(label+".so");subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),str(o)]);return C.CDLL(str(so)),sha(o.read_bytes())
 raw=src.read_bytes();lib,obj=link(raw,"native")
 names=["native_linux_min_t_value_v1","native_linux_max_t_value_v1","native_linux_min3_value_v1","native_linux_max3_value_v1","native_linux_min_not_zero_value_v1","native_linux_clamp_t_value_v1"]
 def f(l,n,k=3):
    x=getattr(l,n);x.argtypes=[C.c_uint64]*(k+1);x.restype=C.c_uint64;return x
 native=[f(lib,name,3 if i in [2,3,5] else 2) for i,name in enumerate(names)]
 # Original functions take exactly a,b,c. Evaluate all 10 original macros (4 equivalents).
 def cf(l,n):
    x=getattr(l,n);x.argtypes=[C.c_uint64]*3;x.restype=C.c_uint64;return x
 rng=random.Random(7612);rows=0;inverted=0;digest=hashlib.sha256()
 for k in range(9):
    width=8<<(k&3);mask=(1<<width)-1
    edge=[0,1,2,127,128,255,256,mask,mask-1,1<<(width-1),(1<<(width-1))-1,2**63,M]
    items=list(itertools.product(edge,repeat=3))+[(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(12000)]
    labels=["min_t","max_t","min","max","min3","max3","min_not_zero","clamp_t","clamp","clamp_val"]
    orig=[[cf(l,"c_"+n+"_"+str(k)) for n in labels] for l in refs]
    for a,b,c in items:
        m=model(k,a,b,c);e=[m[0],m[1],m[0],m[1],m[2],m[3],m[4],m[5],m[5],m[5]]
        assert all([v(a,b,c) for v in funcs]==e for funcs in orig),(k,a,b,c,e)
        actual=[v(k,a,b,c) if i in [2,3,5] else v(k,a,b) for i,v in enumerate(native)]
        assert actual==m,(k,a,b,c,m,actual)
        inverted+=norm(k,b)>norm(k,c);rows+=1;digest.update(f"{k},{a},{b},{c},{m}\n".encode())
 neg=[]
 for snippet in ["long bad(int x,unsigned int y){return min(x,y);}","long bad(unsigned int x){return clamp_t(unsigned int,x,9,2);}"]:
    q=d/"bad.c";q.write_text('#include "minmax.h"\n'+snippet)
    r=subprocess.run(["gcc","-std=gnu2x","-O2","-I",str(d),"-c",str(q),"-o",str(d/"bad.o")],capture_output=True,text=True)
    assert r.returncode!=0 and ("signedness error" in r.stderr or "greater than high limit" in r.stderr),r.stderr
    neg.append({"snippet":snippet,"compile_rejected":True})
 controls=[]
 for i,(a,b,fn,args,exp) in enumerate([
      ('branch less finish(aa) finish(bb)','branch less finish(bb) finish(aa)',0,[0,2,9],2),
      ('branch belowhi further(kind,v,l) done(h)','branch belowhi further(kind,v,l) done(v)',5,[0,20,3,10],10),
      ('branch leftzero finish(bb) nonzero(kind,aa,bb)','branch leftzero finish(aa) nonzero(kind,aa,bb)',4,[7,0,19],19)]):
     text=raw.decode();assert a in text
     l,_=link(text.replace(a,b,1).encode(),"m"+str(i));actual=f(l,names[fn],len(args)-1)(*args);assert actual!=exp
     controls.append({"symbol":names[fn],"actual":actual,"expected":exp})
 print(json.dumps({"upstream_blob":blob(header.read_bytes()),"compiler_header_blob":blob(compiler_h.read_bytes()),"source_blob":blob(raw),"source_sha256":sha(raw),"object_sha256":obj,"rows":rows,"inverted_dynamic_clamp_rows":inverted,"original_macros_per_row":10,"profiles":["GCC O0","GCC O2","GCC strict UBSan"],"compiletime_type_gate_shim_controls":neg,"compiled_mutants":controls,"transcript_sha256":digest.hexdigest(),"scope":"ordinary homogeneous 8 integer kinds plus bool; explicit min_t/max_t/clamp_t and compatible same-type min/max/min3/max3/min_not_zero/clamp/clamp_val projection; preserve dynamic reversed numerical clamp original high-first precedence; low-width cast and sign extension, no mixed implicit C typechecking beyond negative shim checks, no array/pointer/address use, kind 0..8 precondition"},indent=2,sort_keys=True))
