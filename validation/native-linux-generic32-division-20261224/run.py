#!/usr/bin/env python3
"""Original fixed-width BITS_PER_LONG==32 generic div64.c as ordinary numeric C."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
original,math_h,root,src,cc=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(original.read_bytes())=="0b10ded09a9bc1a571e4c699c788c06d3f88000d"
assert blob(math_h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
o=original.read_text();body=o[o.index("#if BITS_PER_LONG == 32"):o.index("#endif /* BITS_PER_LONG == 32 */")+len("#endif /* BITS_PER_LONG == 32 */")]
h=math_h.read_text()
def macro(n):
 out=[]
 for l in h[h.index("#define "+n+"("):].splitlines():
    out.append(l)
    if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
base='''#include <stdint.h>
#include <stdbool.h>
typedef uint32_t u32;typedef uint64_t u64;typedef int32_t s32;typedef int64_t s64;
#define BITS_PER_LONG 32
#define EXPORT_SYMBOL(x)
_Static_assert(sizeof(u32)==4 && sizeof(s32)==4 && sizeof(u64)==8 && sizeof(s64)==8,"fixed-width profile");
static inline int fls(u32 x){return x?32-__builtin_clz(x):0;}
static u64 div_u64_rem(u64 n,u32 d,u32 *r);
static u64 div_u64(u64 n,u32 d);
'''+macro("abs")+macro("__abs_choose_expr")+body+'''
/* Numeric shim: the exact generic slow branch is invoked even for small
   inputs. This is a fixed-width value profile, not arch do_div or ILP32 ABI. */
static u64 div_u64_rem(u64 n,u32 d,u32 *r){*r=__div64_32(&n,d);return n;}
static u64 div_u64(u64 n,u32 d){u32 r;return div_u64_rem(n,d,&r);}
u64 q32(u64 n,u32 d){u32 r=__div64_32(&n,d);(void)r;return n;}
u32 r32(u64 n,u32 d){return __div64_32(&n,d);}
u64 q64(u64 n,u64 d){return div64_u64(n,d);}
u64 qr64(u64 n,u64 d){u64 r;return div64_u64_rem(n,d,&r);}
u64 r64(u64 n,u64 d){u64 q,r;q=div64_u64_rem(n,d,&r);(void)q;return r;}
s64 qs32(s64 n,s32 d){s32 r;return div_s64_rem(n,d,&r);}
s32 rs32(s64 n,s32 d){s32 r;s64 q=div_s64_rem(n,d,&r);(void)q;return r;}
s64 qs64(s64 n,s64 d){return div64_s64(n,d);}
s64 qrs64(s64 n,s64 d){s64 r;return div64_s64_rem(n,d,&r);}
s64 rs64(s64 n,s64 d){s64 r,q=div64_s64_rem(n,d,&r);(void)q;return r;}
'''
if len(sys.argv)>6 and sys.argv[6]=="--emit-c":
    print(base);sys.exit(0)

M=2**64-1
def signed(x,w):return x-(1<<w) if x>>(w-1) else x
def trunc(x,y):return (abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1)
paths=[root/"src/linux_div_u64_scalar_v1.hepta",root/"src/linux_math64_div_scalar_v1.hepta",src]
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/"ref.c";c.write_text(base);refs=[]
 for i,flags in enumerate([["-O0","-fwrapv"],["-O2","-fwrapv"],["-O2","-fwrapv","-fsanitize=undefined","-fno-sanitize-recover=all"],["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"]]):
    out=d/f"c{i}.so";r=subprocess.run(["gcc","-std=gnu11","-shared","-fPIC","-Bsymbolic",*flags,str(c),"-o",str(out)],capture_output=True,text=True);assert r.returncode==0,r.stderr[-2000:];refs.append(C.CDLL(str(out)))
 def compile(s,label):
    o=d/(label+".o");o.write_bytes(subprocess.check_output([str(cc)],input=s,env={"PATH":""}));return o
 objs=[compile(p.read_bytes(),str(i)) for i,p in enumerate(paths)]
 assert sha(objs[0].read_bytes())=="a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b"
 assert sha(objs[1].read_bytes())=="2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f"
 rel=subprocess.check_output(["readelf","-Wr",str(objs[2])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(["nm","-u",str(objs[2])],text=True).splitlines()]
 counts={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in rel.splitlines()) for n in imports};assert len(counts)==4 and all(v==1 for v in counts.values())
 def link(label,oo,ok=True):
    so=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing32",objs[1:],False);link("missing64",[objs[0],objs[2]],False)
 libs=[link("forward",objs),link("reverse",objs[::-1])]
 def f(l,n,args,ret):
    x=getattr(l,n);x.argtypes=args;x.restype=ret;return x
 rng=random.Random(0x32464);digest=hashlib.sha256();rows=0;strict=0;ubwrap=0;highrows=0;zero_guards=0;minnegone=0
 for w in (32,64):
    unsigned_name="native_linux_div_u64" if w==32 else "native_linux_div64_u64"
    signed_name="native_linux_generic32_div_s64" if w==32 else "native_linux_generic32_div64_s64"
    t=C.c_uint32 if w==32 else C.c_uint64;st=C.c_int32 if w==32 else C.c_int64
    uf=[[f(l,unsigned_name+"_scalar_v1",[C.c_uint64,t],C.c_uint64),f(l,unsigned_name+"_remainder_scalar_v1",[C.c_uint64,t],t)] for l in libs]
    sf=[[f(l,signed_name+"_v1",[C.c_int64,st],C.c_int64),f(l,signed_name+"_rem_v1",[C.c_int64,st],st),f(l,signed_name+"_strict_ok_v1",[C.c_int64,st],C.c_bool)] for l in libs]
    ur=[[f(l,"q"+str(w),[C.c_uint64,t],C.c_uint64),f(l,"r"+str(w),[C.c_uint64,t],t)]+([f(l,"qr64",[C.c_uint64,t],C.c_uint64)] if w==64 else []) for l in refs]
    sr=[[f(l,"qs"+str(w),[C.c_int64,st],C.c_int64),f(l,"rs"+str(w),[C.c_int64,st],st)]+([f(l,"qrs64",[C.c_int64,st],C.c_int64)] if w==64 else []) for l in refs]
    dm=(1<<w)-1
    nedge=[0,1,2,3,2**32-1,2**32,2**32+1,2**63-1,2**63,2**63+1,M-1,M]
    dedge=[0,1,2,3,(1<<(w-1))-1,1<<(w-1),(1<<(w-1))+1,dm-1,dm,2**32-1,2**32,2**32+1]
    pairs=list(itertools.product(nedge,dedge))+[(rng.getrandbits(64),rng.getrandbits(w)) for _ in range(18000)]
    for x,y in pairs:
       d_u=y&dm;n_s=signed(x,64);d_s=signed(d_u,w)
       if d_u==0:
          assert all(not q[2](n_s,d_s) for q in sf);zero_guards+=1;continue
       eq,er=divmod(x,d_u)
       assert all([v(x,d_u) for v in g]==[eq,er] for g in uf)
       assert all([v(x,d_u) for v in g]==([eq,er,eq] if w==64 else [eq,er]) for g in ur)
       q=trunc(n_s,d_s);r=n_s-q*d_s;wrapq=signed(q&M,64)
       ok=n_s!=-2**63 and d_s!=-(1<<(w-1))
       assert all([v(n_s,d_s) for v in g]==[wrapq,r,ok] for g in sf),(w,n_s,d_s,wrapq,r,ok)
       exp=[wrapq,r,wrapq] if w==64 else [wrapq,r]
       assert all([v(n_s,d_s) for v in g]==exp for g in sr[:3]),(w,n_s,d_s,exp)
       if ok:assert [v(n_s,d_s) for v in sr[3]]==exp
       strict+=ok;ubwrap+=not ok;highrows+=w==64 and d_u>=2**32;minnegone+=n_s==-2**63 and d_s==-1
       rows+=1;digest.update(f"{w},{x},{d_u},{eq},{er},{wrapq},{r},{ok}\n".encode())
 controls=[]
 for name,argtypes,n,v in [("qs32",[C.c_int64,C.c_int32],-2**63,1),("qs32",[C.c_int64,C.c_int32],1,-2**31),("qs64",[C.c_int64,C.c_int64],-2**63,-1),("qs64",[C.c_int64,C.c_int64],1,-2**63),("q32",[C.c_uint64,C.c_uint32],7,0)]:
    # numeric-only scalar wrappers in a separate process; undefined cases never touch HIA
    ts=["c_int64","c_int32"] if name=="qs32" else ["c_int64","c_int64"] if name=="qs64" else ["c_uint64","c_uint32"]
    proc=subprocess.run([sys.executable,"-c",f"import ctypes,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]);f.argtypes=[ctypes.{ts[0]},ctypes.{ts[1]}];f.restype=ctypes.c_int64;print(f(int(sys.argv[3]),int(sys.argv[4])))",str(d/"c3.so"),name,str(n),str(v)],capture_output=True,text=True)
    assert proc.returncode!=0 and "runtime error" in proc.stderr,(name,n,v,proc)
    controls.append({"symbol":name,"diagnostic":proc.stderr.split("runtime error:",1)[1].strip()})
 mutations=[]
 for i,(find,repl,name,args,expected,ts,rt) in enumerate([
      ('branch negative negate(bits) positive(bits)','branch negative positive(bits) negate(bits)',"native_linux_generic32_div_s64_v1",(-19,3),-6,[C.c_int64,C.c_int32],C.c_int64),
      ('restored:u64 = call(result,ns)','restored:u64 = call(result,notns)',"native_linux_generic32_div64_s64_rem_v1",(-19,3),-1,[C.c_int64,C.c_int64],C.c_int64)]):
    text=src.read_text();assert find in text
    if i==1:text=text.replace('  restored:u64 = call(result,ns)','  notns:bool = bool.not(ns)\n  restored:u64 = call(result,notns)',1)
    else:text=text.replace(find,repl,1)
    mut=compile(text.encode(),"mut"+str(i));lib=link("bad"+str(i),objs[:2]+[mut]);actual=f(lib,name,ts,rt)(*args);assert actual!=expected
    mutations.append({"symbol":name,"expected":expected,"actual":actual})
 print(json.dumps({"original_div64_blob":blob(original.read_bytes()),"original_math_header_blob":blob(math_h.read_bytes()),"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"actual_typed_plt32":counts,"rows_per_unsigned_and_signed_projection":rows,"strict_signed_rows":strict,"wrap_only_signed_rows":ubwrap,"zero_guard_inputs_not_executed":zero_guards,"generic64_high_divisor_rows":highrows,"generic_wrap_min_negone_cases":minnegone,"strict_ubsan_failures":controls,"compiled_mutants":mutations,"missing_provider_rejections":2,"transcript_sha256":digest.hexdigest(),"scope":"exact original fixed-width BITS_PER_LONG==32 generic source forced in ordinary LP64 C with transparent pure local numeric fls/div_u64_rem shims; original generic slow division used explicitly. HIA uses already-qualified canonical unsigned quotient/remainder arithmetic, not native ILP32 backend or actual architecture-specific do_div; d!=0 precondition, strict abs minima separately guarded, generic kernel wrap MIN/-1 preserved not LP64 signed hardware behavior."},indent=2,sort_keys=True))
