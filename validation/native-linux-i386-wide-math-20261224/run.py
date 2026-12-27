#!/usr/bin/env python3
"""Actual i386 generic 16-digit wide arithmetic and fixed-width fallback shifts."""
import ctypes as C,hashlib,json,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
reference,root,cc,qemu,libgcc=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
div=reference/"wide_mul_div_locked/lib/math/div64.c";h=reference/"div_u64_locked/include/linux/math64.h";math_h=reference/"int_pow_locked/include/linux/math.h"
vd=reference/"iter_div_locked/include/vdso/math64.h"
assert blob(div.read_bytes())=="0b10ded09a9bc1a571e4c699c788c06d3f88000d"
assert blob(h.read_bytes())=="99189410d4bb73dd8ecaf63f998b87ca47d31506"
assert blob(vd.read_bytes())=="22ae212f8b28fe0323d3e5b707c09d516a282b83"
generic32=root/"src/linux_generic32_division_scalar_v1.hepta"
runner=P(__file__).parents[1]/"native-linux-generic32-division-20261224/run.py"
base=subprocess.check_output([sys.executable,str(runner),str(div),str(math_h),str(root),str(generic32),str(cc),"--emit-c"],text=True)
ht=h.read_text();vt=vd.read_text();dt=div.read_text()
helpers="\n".join(re.search(r"static inline u64 "+name+r"\([^\n]*\)\n\{.*?\n\}",ht,re.S).group(0) for name in ("mul_u32_u32","add_u64_u32"))
wide=dt[dt.index("#if !defined(mul_u64_add_u64_div_u64) || defined(test_mul_u64_add_u64_div_u64)"):]
corner="#if defined(CONFIG_ARCH_SUPPORTS_INT128) && defined(__SIZEOF_INT128__)"
shift=ht[ht.index(corner):ht.index("/**\n * mul_u64_add_u64_div_u64")]
vshift=vt[vt.index(corner):vt.rfind("#endif /* __VDSO_MATH64_H */")]
body=base+'''
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define unlikely(x) (x)
#define OPTIMIZER_HIDE_VAR(v) ((void)(v))
#define do_div(n,d) ({u32 tmp_d=(d);u32 rem=__div64_32(&(n),tmp_d);rem;})
'''+helpers+'\n#define mul_u32_u32 mul_u32_u32\n'+wide+'\n'+shift+'\n'+vshift+'''
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
_Static_assert(BITS_PER_ITER==16,"generic actual digit width");
u64 prod_lo(u64 a,u64 b,u64 c){u64 lo;mul_u64_u64_add_u64(&lo,a,b,c);return lo;}
u64 prod_hi(u64 a,u64 b,u64 c){u64 lo;return mul_u64_u64_add_u64(&lo,a,b,c);}
'''
M=2**64-1;U=2**32-1
def signed(x):return x-2**64 if x>>63 else x
def model(a,b,c,d,s):
 p=a*b+c;mq=min(p//d,M)
 mapped=64+(s&63) if s>=64 else s
 ns=s%33 if a>>32 else s%64
 narrowd=(d&U) or 1
 sv=signed(a);mag=(abs(sv)*b>>mapped)&M
 return (p&M,p>>64,mq,(a*b>>mapped)&M,(a*(b&U)>>ns)&M,((a*(b&U)+c)>>ns)&M,(-mag if sv<0 else mag)&M,int(sv!=-2**63 and not(sv<0 and mag==2**63)),(a*(b&U)//narrowd)&M)
rng=random.Random(16032)
edge=[0,1,2,3,U,U+1,U+2,2**63-1,2**63,2**63+1,M-1,M]
rows=[(a,b,c,d,s) for a,b,c,d,s in [(x,y,z,dd,ss) for x in edge[::2] for y in edge[::3] for z in (0,M) for dd in (1,2**63,M) for ss in (0,31,32,63,64,127,128,255)]]
rows += [(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1,2**64),rng.randrange(256)) for _ in range(6000)]
exp=[(*r,*model(*r)) for r in rows]
table='''struct row {u64 a,b,c,d;u32 s;u64 lo,hi,q,w,n,add,sign;u32 strict;u64 narrow_q;};
static const struct row rows[]={
'''+''.join("{"+",".join(str(v)+("U" if i in (4,12) else "ULL") for i,v in enumerate(r))+"},\n" for r in exp)+'};\n'
body+=table+'''
static int all(void){for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);++i){
 const struct row*p=&rows[i];u32 ns=(p->a>>32)?p->s%33:p->s%64;u32 nd=(u32)p->d;if(!nd)nd=1;
 if(prod_lo(p->a,p->b,p->c)!=p->lo||prod_hi(p->a,p->b,p->c)!=p->hi)return 1;
 if(mul_u64_add_u64_div_u64(p->a,p->b,p->c,p->d)!=p->q)return 2;
 if(mul_u64_u64_shr(p->a,p->b,p->s)!=p->w)return 3;
 if(mul_u64_u32_shr(p->a,(u32)p->b,ns)!=p->n)return 4;
 if(mul_u64_u32_add_u64_shr(p->a,(u32)p->b,p->c,ns)!=p->add)return 5;
 if((!STRICT||p->strict)&&mul_s64_u64_shr((s64)p->a,p->b,p->s)!=p->sign)return 6;
 if(mul_u64_u32_div(p->a,(u32)p->b,nd)!=p->narrow_q)return 7;
 }return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
with tempfile.TemporaryDirectory() as td:
 d=P(td);profiles=[]
 for name,flags,strict in [("O0_wrap",["-O0","-fwrapv"],0),("O2_wrap",["-O2","-fwrapv"],0),("O2_defined",["-O2"],1),("bad",["-O2","-fwrapv"],0)]:
    c=d/(name+".c");c.write_text("#define STRICT "+str(strict)+"\n"+(body if name!="bad" else body.replace("!=p->q","!=p->q+1ULL",1)));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(c),str(libgcc.resolve()),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-2000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    r=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=60);assert r.returncode==(2 if name=="bad" else 0),(name,r)
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":r.returncode,"signed_shift_rows":sum(r[12] for r in exp) if strict else len(exp)})
 paths=[root/"src"/n for n in ["linux_wide_product_scalar_v1.hepta","linux_wide_mul_div_scalar_v1.hepta","linux_wide_mul_div_linked_scalar_v1.hepta","linux_wide_mul_shift_scalar_v1.hepta","linux_signed_mul_shift_scalar_v1.hepta","linux_narrow_math_scalar_v1.hepta","linux_div_u64_scalar_v1.hepta"]]
 objs=[]
 for i,p in enumerate(paths):
    o=d/f"hia{i}.o";o.write_bytes(subprocess.check_output([str(cc)],input=p.read_bytes(),env={"PATH":""}));objs.append(o)
 so=d/"wide.so";subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,objs)]);lib=C.CDLL(str(so))
 def f(n,args):
    z=getattr(lib,n);z.argtypes=args;z.restype=C.c_uint64;return z
 u64=C.c_uint64;u32=C.c_uint32;i64=C.c_int64
 lo=f("native_linux_wide_product_low_v1",[u64]*3);hi=f("native_linux_wide_product_high_v1",[u64]*3)
 divold=f("native_linux_mul_u64_add_u64_div_u64_generic_scalar_v1",[u64]*4);divnew=f("native_linux_mul_u64_add_u64_div_u64_generic_linked_v1",[u64]*4)
 ws=f("native_linux_mul_u64_u64_shr_scalar_v1",[u64,u64,u32]);ns=f("native_linux_mul_u64_u32_shr_scalar_v1",[u64,u32,u32]);ad=f("native_linux_mul_u64_u32_add_u64_shr_scalar_v1",[u64,u32,u64,u32]);ss=f("native_linux_mul_s64_u64_shr_scalar_v1",[i64,u64,u32]);ndiv=f("native_linux_mul_u64_u32_div_scalar_v1",[u64,u32,u32])
 overflow=0;widewrap=0
 for a,b,c,dv,s,l,highvalue,q,w,n,add,sg,st,nq in exp:
    eff=64+(s&63) if s>=64 else s;nr=s%33 if a>>32 else s%64
    assert (lo(a,b,c),hi(a,b,c),divold(a,b,c,dv),divnew(a,b,c,dv))==(l,highvalue,q,q)
    assert (ws(a,b,eff),ns(a,b&U,nr),ad(a,b&U,c,nr),ss(signed(a),b,eff),ndiv(a,b&U,(dv&U) or 1))==(w,n,add,sg,nq)
    overflow+=(a*b+c)//dv>M;widewrap+=s>=128
 print(json.dumps({"target":"true ELF32 Intel 80386 original generic 16-bit digit wide math and fallback shifts","source_original_blob":{"div64.c":blob(div.read_bytes()),"math64.h":blob(h.read_bytes()),"vdso_math64.h":blob(vd.read_bytes())},"source_hia_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"actual_hia_link_sha256":sha(so.read_bytes()),"qemu_sha256":sha(qemu.read_bytes()),"i386_libgcc_sha256":sha(libgcc.read_bytes()),"rows":len(exp),"same_corpus_hia_rows":len(exp),"generic_saturation_rows":overflow,"wide_shift128_plus_original_fallback_rows":widewrap,"strict_signed_shift_rows":sum(r[12] for r in exp),"target_profiles":profiles,"expected_table_sha256":sha(json.dumps(exp,separators=(",",":")).encode()),"scope":"exact original generic wide division native true 32-bit unsigned long and automatic BITS_PER_ITER=16, fallback multiply/shift/narrow div with original generic32 numeric division shim; nonzero divisors only, original fallback shift mapping retained, signed wrap vs strict subset. No native i386 HIA backend, real hardware or kernel deployment."},indent=2,sort_keys=True))
