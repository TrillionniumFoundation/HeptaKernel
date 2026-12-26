#!/usr/bin/env python3
"""Actual i386 original basic pure numerical C and existing HIA values."""
import ctypes as C,hashlib,itertools,json,math,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
logh,gcd,lcm,sqrt,root,log32,fls,cc,qemu,libgcc=map(P,sys.argv[1:11]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
for p,b in [(logh,"e17ceb32e0c97a02aa47de9d0142d9ea5b63bba6"),(gcd,"62efca6787aef244b769b82a28b36aa304db2104"),(lcm,"6e0b2e7367007db3a7a1edaa148f2b08bedcc1c6"),(sqrt,"a8170bb9142f396263a4164db4d83ba56665bdef"),(fls,"f64c03a973f19778d7dfe33166de4872fdf054fc")]:assert blob(p.read_bytes())==b
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
M=2**32-1
def model(n,b,x):
 floor=n.bit_length()-1;order=(n-1).bit_length() if n>1 else 0
 g=math.gcd(n,b);l=math.lcm(n,b)&M
 return [g,l,l or b or n,math.isqrt(n),math.isqrt(x),floor,max(0,floor),int(n!=0 and n&(n-1)==0),1<<order if 1<=n<=1<<31 else 0,1<<floor if n else 0,order,max(1,floor+1),n&-n]
rng=random.Random(341)
edge=sorted({0,1,2,3,M,M-1,2**16-1,2**16,2**16+1,2**31,2**31-1,2**31+1})
rows=[(a,b,((a<<32)|b)) for a,b in itertools.product(edge,repeat=2)]
rows += [(n,M-n,((n<<32)|n)) for i in range(32) for n in range(max(0,(1<<i)-2),min(M,(1<<i)+2)+1)]
rows += [(n,n,(2**32-1)**2+i) for i,n in enumerate(edge)]
rows += [(rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(64)) for _ in range(12000)]
digest=hashlib.sha256();table=[];up_refuse=0;down_refuse=0;upper_sqrt=0
for n,b,x in rows:
 exp=model(n,b,x);digest.update(struct.pack("<IIQ",n,b,x)+struct.pack("<13I",*(e&M for e in exp)))
 table.append("{"+",".join([str(n)+"U",str(b)+"U",str(x)+"ULL"]+[str(e&M)+"U" for e in exp])+"},")
 up_refuse+=not exp[8];down_refuse+=not exp[9];upper_sqrt+=x>M
with tempfile.TemporaryDirectory() as td:
 d=P(td);inc=d/"linux";inc.mkdir()
 (inc/"types.h").write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n#define BITS_PER_LONG 32\n#define __always_inline inline __attribute__((always_inline))\n#define __attribute_const__ __attribute__((const))\n")
 (inc/"bitops.h").write_text('#include <linux/types.h>\nstatic inline int fls(u32 x){return x?32-__builtin_clz(x):0;}\nstatic inline int fls64(u64 x){return x?64-__builtin_clzll(x):0;}\n#define fls_long fls\nstatic inline int __fls(unsigned long x){return 31-__builtin_clzl(x);}\n')
 (inc/"export.h").write_text("#define EXPORT_SYMBOL(x)\n#define EXPORT_SYMBOL_GPL(x)\n")
 (inc/"kernel.h").write_text("#define CONFIG_CPU_NO_EFFICIENT_FFS 1\n#define DEFINE_STATIC_KEY_TRUE(x)\n#define swap(a,b) do {unsigned long t=(a);(a)=(b);(b)=t;}while(0)\n")
 (inc/"gcd.h").write_text("unsigned long gcd(unsigned long,unsigned long);\n")
 (inc/"compiler.h").write_text("")
 (inc/"lcm.h").write_text("unsigned long lcm(unsigned long,unsigned long);\nunsigned long lcm_not_zero(unsigned long,unsigned long);\n")
 (inc/"limits.h").write_text("#include <linux/types.h>\n#define ULONG_MAX UINT32_MAX\n")
 (inc/"math.h").write_text("#include <linux/types.h>\nunsigned long int_sqrt(unsigned long);\nu32 int_sqrt64(u64);\n")
 (d/"log2.h").write_bytes(logh.read_bytes());sources=[]
 for src in (gcd,lcm,sqrt):
    p=d/src.name;p.write_bytes(src.read_bytes());sources.append(str(p))
 target='''#include <linux/types.h>
#include <linux/gcd.h>
#include <linux/lcm.h>
#include <linux/math.h>
#include "log2.h"
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
struct sample {u32 n,b;u64 x;u32 g,l,ln,s32,s64,floor,lit,pow,up,down,order,bits,factor;};
static const struct sample rows[]={
'''+ '\n'.join(table)+'''};\n'''
 count_lit=0
 for n in sorted({0,1,M}|{v for k in range(32) for v in range(max(0,(1<<k)-1),min(M,(1<<k)+1)+1)}):
    e=model(n,1,0)
    for sym,x in [("ilog2",e[6]),("const_ilog2",e[6]),("order_base_2",e[10]),("bits_per",e[11])]+([("roundup_pow_of_two",e[8])] if e[8] else [])+([("rounddown_pow_of_two",e[9])] if e[9] else []):
       target+=f'_Static_assert({sym}({n}UL)=={x}UL,"constant");\n';count_lit+=1
 target+='''
static int test_all(void){
 for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);++i){
  const struct sample *p=&rows[i];volatile unsigned long n=p->n;
  if(gcd(n,p->b)!=p->g)return 1;
  if(lcm(n,p->b)!=p->l || lcm_not_zero(n,p->b)!=p->ln)return 2;
  if(int_sqrt(n)!=p->s32 || int_sqrt64(p->x)!=p->s64)return 3;
  if(__ilog2_u32(n)!=(int)p->floor || ilog2(n)!=(int)p->floor || const_ilog2(n)!=-1)return 4;
  if(is_power_of_2(n)!=p->pow || max_pow_of_two_factor(n)!=p->factor)return 5;
  if(p->up && roundup_pow_of_two(n)!=p->up)return 6;
  if(p->down && rounddown_pow_of_two(n)!=p->down)return 7;
  if(order_base_2(n)!=(int)p->order || bits_per(n)!=(int)p->bits)return 8;
 }
 return 0;
}
__attribute__((noreturn)) void _start(void){
 int r=test_all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();
}
'''
 profiles=[]
 for name,flags in [("O0",["-O0"]),("O2",["-O2"]),("bad",["-O2"])]:
    c=d/(name+".c");c.write_text(target if name!="bad" else target.replace("gcd(n,p->b)!=p->g","gcd(n,p->b)!=p->g+1U",1));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start","-I",str(d),*flags,*sources,str(c),str(libgcc.resolve()),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-3000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    r=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert r.returncode==(1 if name=="bad" else 0),(name,r)
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":r.returncode})
 paths=[root/"src/linux_gcd_v1.hepta",root/"src/linux_lcm_v1.hepta",root/"src/linux_lcm_linked_v1.hepta",root/"src/linux_math64_div_scalar_v1.hepta",root/"src/linux_int_sqrt_v1.hepta",root/"src/linux_log2_values_scalar_v1.hepta",fls,log32]
 def compile(p,label):
    obj=d/(label+".o");obj.write_bytes(subprocess.check_output([str(cc)],input=p,env={"PATH":""}));return obj
 objs=[compile(p.read_bytes(),"n"+str(i)) for i,p in enumerate(paths)]
 assert sha(objs[5].read_bytes())=="505a0123eaf1cfa4bb7b9b9b0d30147314af853ccae3cc8d4cac4ef97a16c003"
 assert sha(objs[6].read_bytes())=="940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a"
 def link(label,oo,ok=True):
    so=d/(label+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing_log",objs[:5]+objs[6:],False);link("missing_fls",objs[:6]+objs[7:],False)
 libs=[link("forward",objs),link("reverse",objs[::-1])]
 def f(l,n,args,ret):
    fn=getattr(l,n);fn.argtypes=args;fn.restype=ret;return fn
 groups=[]
 for l in libs:
    u64=C.c_uint64;u32=C.c_uint32;i32=C.c_int32;bt=C.c_bool
    names=[("native_linux_gcd32_v1",[u64,u64],u64),("native_linux_lcm32_v1",[u64,u64],u64),("native_linux_lcm_not_zero32_v1",[u64,u64],u64),("native_linux_int_sqrt32_v1",[u64],u64),("native_linux_int_sqrt64_v1",[u64],u64),("native_linux_ilog2_u32_fallback_v1",[u32],i32),("native_linux_ilog2_literal_value_v1",[u64],i32),("native_linux_is_power_of_2_32_v1",[u32],bt),("native_linux_roundup_pow2_32_value_v1",[u32],u32),("native_linux_rounddown_pow2_32_value_v1",[u32],u32),("native_linux_order_base_2_32_v1",[u32],i32),("native_linux_bits_per_32_v1",[u32],i32),("native_linux_max_pow2_factor_u32_v1",[u32],u32),("native_linux_lcm32_linked_v1",[u64,u64],u64),("native_linux_lcm_not_zero32_linked_v1",[u64,u64],u64)]
    groups.append([f(l,*x) for x in names])
 for n,b,x in rows:
    exp=model(n,b,x)
    for group in groups:
      actual=[fn(n,b) if i<3 or i>=13 else fn(x) if i==4 else fn(n) for i,fn in enumerate(group)]
      assert actual==exp+[exp[1],exp[2]],(n,b,x,actual,exp)
 rel=subprocess.check_output(["readelf","-Wr",str(objs[-1])],text=True)
 names=[l.split()[-1] for l in subprocess.check_output(["nm","-u",str(objs[-1])],text=True).splitlines()];counts={n:sum("R_X86_64_PLT32" in line and re.search(r"\b"+n+r"\b",line)!=None for line in rel.splitlines()) for n in names};assert len(counts)==5 and all(x==1 for x in counts.values())
 ss=log32.read_text();assert "compare.gt(n,top)" in ss;mut=compile(ss.replace("compare.gt(n,top)","compare.ge(n,top)",1).encode(),"mut");l=link("bad_hia",objs[:-1]+[mut]);assert f(l,"native_linux_roundup_pow2_32_value_v1",[C.c_uint32],C.c_uint32)(1<<31)==0
 print(json.dumps({"target":"real freestanding i386 C original exact log2.h, gcd.c, lcm.c, int_sqrt.c","qemu_sha256":sha(qemu.read_bytes()),"i386_libgcc_sha256":sha(libgcc.read_bytes()),"source_original_blob":{p.name:blob(p.read_bytes()) for p in (logh,gcd,lcm,sqrt)},"source_hia_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"rows":len(rows),"i386_c_profiles":profiles,"same_corpus_hia_rows":len(rows),"literal_compile_time_asserts":count_lit,"uprefusal_rows":up_refuse,"downrefusal_rows":down_refuse,"sqrt64_above_u32_rows":upper_sqrt,"actual_new_typed_plt32":counts,"missing_provider_rejections":2,"compiled_guard_mutant_detected":True,"transcript_table_sha256":digest.hexdigest(),"scope":"ordinary numerical reference only; exact original GCD fallback no static key operation, LCM and int_sqrt exact source, original log2.h generic arithmetic with local pure fls shim; no actual kernel architecture call or i386 HIA backend, HIA x86-64 projection. No zero/overflow roundup original UB executed."},indent=2,sort_keys=True))
