#!/usr/bin/env python3
"""Numeric values of exact overflow.h type bound and fit macro branches."""
import ctypes as C, hashlib, itertools, json, pathlib, random, re, subprocess, sys,tempfile
P=pathlib.Path
header,compiler_h,source,cc=map(P,sys.argv[1:5]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(header.read_bytes())=="a8cb6319b4fb7cffea42067464e4de817f8c3761"
assert blob(compiler_h.read_bytes())=="cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
h=header.read_text(); ch=compiler_h.read_text()
def macro(text,n):
    out=[]
    for l in text[re.search(r"^#define "+re.escape(n)+r"\(",text,re.M).start():].splitlines():
        out.append(l)
        if not l.endswith("\\"):break
    return "\n".join(out)+"\n"
macros="".join(macro(ch,n) for n in ("is_signed_type","is_unsigned_type"))+"".join(macro(h,n) for n in ("__type_half_max","__type_max","type_max","__type_min","type_min","__overflows_type_constexpr","__overflows_type","check_add_overflow"))
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool"]
M=2**64-1
def lim(i):
    if i==8:return 0,1
    w=8<<(i&3)
    return (-(1<<(w-1)),(1<<(w-1))-1) if i>=4 else (0,(1<<w)-1)
base="#include <stdint.h>\n#include <stdbool.h>\n#define __force\nstatic inline bool __must_check_overflow(bool b){return b;}\n"+macros
for i,t in enumerate(T):
    base+=f"uint64_t max_{i}(void){{return (uint64_t)type_max({t});}}\nuint64_t min_{i}(void){{return (uint64_t)type_min({t});}}\n"
    lo,hi=lim(i)
    base+=f"_Static_assert((uint64_t)type_min({t})==UINT64_C({lo&M}),\"min\");\n_Static_assert((uint64_t)type_max({t})==UINT64_C({hi&M}),\"max\");\n"
    for j,u in enumerate(T):
        base+=f"bool c_{i}_{j}(uint64_t b){{{t} x=({t})b;return __overflows_type_constexpr(x,{u});}}\n"
        if j!=8:base+=f"bool v_{i}_{j}(uint64_t b){{{t} x=({t})b;return __overflows_type(x,{u});}}\n"
        values={lo,hi,max(lo,min(hi,0)),max(lo,min(hi,1)),max(lo,min(hi,-1))}
        for n in values:
            d=m=(n<lim(j)[0] or n>lim(j)[1])
            base+=f"_Static_assert(__overflows_type_constexpr(({t})UINT64_C({n&M}),{u})=={int(d)},\"fit literal\");\n"
with tempfile.TemporaryDirectory() as tmp:
 d=P(tmp); f=d/"test.c";f.write_text(base)
 profiles=[]; strict=None; orig_ub=[]
 for i,flags in enumerate([["-O0"],["-O2"],["-O2","-fwrapv","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    o=d/f"c{i}.so"
    r=subprocess.run(["gcc","-std=gnu11","-shared","-fPIC",*flags,str(f),"-o",str(o)],capture_output=True); assert r.returncode==0,r.stderr.decode()[-2000:]
    if i==3: strict=C.CDLL(str(o)); strict_path=o
    else: profiles.append(C.CDLL(str(o)))
 def native(s,name):
    ob=d/(name+".o");ob.write_bytes(subprocess.check_output([str(cc)],input=s,env={"PATH":""}))
    so=d/(name+".so");subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),str(ob)])
    return C.CDLL(str(so)),sha(ob.read_bytes())
 s=source.read_bytes(); lib,obj_sha=native(s,"native")
 for sym in ("min_6","min_7"):
    r=subprocess.run([sys.executable,"-c","import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.restype=ctypes.c_uint64;print(f())",str(strict_path),sym],capture_output=True,text=True)
    assert r.returncode==0,(sym,r)
    orig_ub.append({"symbol":sym,"strict_ubsan_exit":r.returncode,"actual":int(r.stdout)})
 def f(lib,n,argtypes,restype=C.c_uint64):
    fn=getattr(lib,n);fn.argtypes=argtypes;fn.restype=restype;return fn
 mx=f(lib,"native_linux_type_max_bits_v1",[C.c_uint64]);mn=f(lib,"native_linux_type_min_bits_v1",[C.c_uint64])
 fit=f(lib,"native_linux_type_overflows_value_v1",[C.c_uint64]*3)
 for i in range(9):
    lo,hi=lim(i);assert (mn(i),mx(i))==(lo&M,hi)
    for l in profiles+[strict]:assert (f(l,f"min_{i}",[])(),f(l,f"max_{i}",[])())==(lo&M,hi)
 count=0;variable=0;constexpr=0; rows=hashlib.sha256(); randomizer=random.Random(795)
 for i,j in itertools.product(range(9),repeat=2):
    lo,hi=lim(i); a,b=lim(j)
    vals={lo,hi,*range(max(lo,-5),min(hi,5)+1)}
    for n in (a,b,lo,hi):
      vals.update(x for x in range(n-2,n+3) if lo<=x<=hi)
    vals.update(randomizer.randint(lo,hi) for _ in range(1024))
    cf=[f(l,f"c_{i}_{j}",[C.c_uint64],C.c_bool) for l in (profiles+[strict])]
    vf=[f(l,f"v_{i}_{j}",[C.c_uint64],C.c_bool) for l in profiles+[strict]] if j!=8 else []
    for v in sorted(vals):
       exp=int(v<a or v>b);bits=v&M
       assert fit(bits,i,j)==exp,(i,j,v)
       assert all(c(bits)==exp for c in cf);constexpr+=1
       assert all(c(bits)==exp for c in vf);variable+=bool(vf)
       rows.update(f"{i},{j},{v},{exp}\n".encode());count+=1
 bad=[]
 for i in range(9):
    for v in [0,1,2,127,128,255,256,65535,65536,2**32-1,2**32,2**63-1,2**63,M]:
       lo,hi=lim(i)
       if not (v<=hi or (lo<0 and v>=lo&M)):bad.append((v,i,0))
 bad.extend((v,i,j) for v,i,j in [(0,9,0),(0,0,9),(M,M,0),(M,0,M)])
 assert all(fit(*x)==2 for x in bad)
 controls=[]
 for n,replacement,args,expected in [
   ("compare.lt(nv,nlo)","compare.gt(nv,nlo)",(M,7,4),0),
   ("compare.gt(pv,phi)","compare.ge(pv,phi)",(255,0,0),0),
   ('bone:u64 = const() {"value":1}\n  ret(bone)\nblock ordinary','bone:u64 = const() {"value":2}\n  ret(bone)\nblock ordinary',(2,0,8),1)]:
    text=s.decode();assert n in text
    ml,_=native(text.replace(n,replacement,1).encode(),"m"+str(len(controls)))
    actual=f(ml,"native_linux_type_overflows_value_v1",[C.c_uint64]*3)(*args)
    assert actual!=expected,(n,actual);controls.append({"wrong_result":actual,"expected":expected})
 print(json.dumps({"source_blob":blob(s),"source_sha256":sha(s),"object_sha256":obj_sha,"original_header_blob":blob(header.read_bytes()),"original_compiler_header_blob":blob(compiler_h.read_bytes()),"rows":count,"constexpr_branch_numeric_rows":constexpr,"variable_branch_rows":variable,"type_bound_checks":18,"actual_c_profiles":["O0","O2","kernel -fwrapv UBSan","strict UBSan on all actual numeric bound and fit branches"],"actual_original_strict_ubsan_signed_min_controls":orig_ub,"supersedes_invalid_comment_macro_ub_evidence_at":"992fe71d08823d6572ba69802fcce968ac4734b2","correction":"macro extraction anchored to genuine #define directives; prior unanchored type_min/type_max picked commented illustrative unsafe alternatives, so prior two strict UBSan failures must not be attributed to actual original definitions","transcript_sha256":rows.hexdigest(),"invalid_encoding_refusals":len(bad),"compiled_mutants":controls,"scope":"original individual branches: constexpr bound comparison evaluated for variable numeric projections and literal static assertions; variable builtin for non-bool destination; no full outer compile-time castable_to_type or bool builtin destination; min/max kind 0..8 precondition; value-fit invalid result=2; no address or allocation"},indent=2,sort_keys=True))
