#!/usr/bin/env python3
"""Actual i386 C of four already-qualified fixed-width numerical algorithms."""
import ctypes as C,decimal,hashlib,json,math,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
refs,root,cc,qemu,libgcc=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
o={n:refs/dir/"lib/math"/file for n,dir,file in [("pow","int_pow_locked","int_pow.c"),("log","int_log_locked","int_log.c"),("reciprocal","reciprocal_div_locked","reciprocal_div.c"),("cordic","cordic_locked","cordic.c")]}
for n,b in [("pow","0cf426e69bdaae6d26058fb19e5ddf1c3ad3421c"),("log","8f9da3a2ad3901572a3d48e3393065be4d4be612"),("reciprocal","6cb4adbb81d27b497d91e538c46cf1359fdbb051"),("cordic","8ef27c12956f5a809dd5aa831658ee3bf0621735")]:assert blob(o[n].read_bytes())==b
M=2**32-1
locked=[int(v,16) for v in re.findall(r"0x[0-9a-f]+",o["log"].read_text().split("static const unsigned short logtable[256] = {")[1].split("};")[0])]
with decimal.localcontext() as ctx:
 ctx.prec=80;D=decimal.Decimal;table=[int((D(256+i)/D(256)).ln()/D(2).ln()*65536+D(".5")) for i in range(256)]
assert table==locked
def ilog(v):
 if v==0:return 0,0
 msb=v.bit_length()-1;norm=v<<(31-msb);idx=(norm-2**31)>>23
 a=table[idx];b=table[idx+1] if idx<255 else 65536
 l2=(msb<<24)+a*256+(norm%(1<<23))*(b-a)//32768
 return l2,l2*646456993//2**31
def rec(a,d):
 l=(d-1).bit_length();m=((1<<32)*((1<<l)-d)//d+1)&M
 return m,min(l,1),max(l-1,0),a//d
def s32(v):return ((v+2**31)%2**32)-2**31
def cordic(theta):
 table=[round(math.degrees(math.atan(2.0**-k))*65536) for k in range(18)]
 lock=[int(x) for x in re.findall(r"\d+",o["cordic"].read_text().split("static const s32 arctan_table[] = {")[1].split("};")[0])]
 assert table==lock
 gain=math.prod(math.sqrt(1+2.0**(-2*k)) for k in range(18));gen=round(65536/gain);assert gen==39797
 fixed=s32(theta*65536);sign=-1 if fixed<0 else 1;pre=s32(fixed+sign*180*65536);k=360*65536
 n=pre-((-((-pre)//k) if pre<0 else pre//k)*k)-sign*180*65536
 rounded=(abs(n)+32768)//65536*(-1 if n<0 else 1)
 factor=1
 if rounded>90:n-=180*65536;factor=-1
 elif rounded<-90:n+=180*65536;factor=-1
 x,y,z=gen,0,0
 for i,t in enumerate(table):
    direction=1 if n>z else -1
    x,y,z=x-direction*(y//(1<<i)),y+direction*(x//(1<<i)),z+direction*t
 return (x*factor&M)|((y*factor&M)<<32)
rng=random.Random(431641)
pow_rows=[(a,b) for a in (0,1,2,3,2**32,2**63,2**64-1) for b in (0,1,2,3,31,63,M)]+[(rng.getrandbits(64),rng.getrandbits(32)) for _ in range(4000)]
pow_rows=[(a,b,pow(a,b,2**64)) for a,b in pow_rows]
lv={0,1,M}
for i in range(32):
 for q in [(1<<i)-1,1<<i,(1<<i)+1]:
    if 0<=q<=M:lv.add(q)
log_rows=[(v,*ilog(v)) for v in sorted(lv)+[rng.getrandbits(32) for _ in range(4000)]]
rec_rows=[(a,d,*rec(a,d)) for a in (0,1,2,2**31,M) for d in (1,2,3,7,2**31,2**31+1,M)]+[(a,d,*rec(a,d)) for a,d in [(rng.getrandbits(32),rng.randrange(1,2**32)) for _ in range(4000)]]
cordic_rows=[(v,cordic(v),int(0<=v<=32587)) for v in list(range(-180,181))+[-2**31,2**31-1,32587,32588,32767,32768]+[rng.randrange(-2**31,2**31) for _ in range(3500)]+[rng.randrange(32588) for _ in range(500)]]
with tempfile.TemporaryDirectory() as td:
 d=P(td);linux=d/"linux";linux.mkdir();asm=d/"asm";asm.mkdir()
 (linux/"types.h").write_text("#ifndef TYPES_H\n#define TYPES_H\n#include <stdint.h>\n#include <stdbool.h>\ntypedef uint64_t u64;typedef uint32_t u32;typedef uint8_t u8;typedef int32_t s32;\n#define BITS_PER_LONG 32\n#endif\n")
 (linux/"export.h").write_text("#define EXPORT_SYMBOL(x)\n#define EXPORT_SYMBOL_GPL(x)\n")
 (linux/"math.h").write_text("#include <linux/types.h>\nu64 int_pow(u64,unsigned int);\n")
 (linux/"int_log.h").write_text("#include <linux/types.h>\nunsigned int intlog2(u32);unsigned int intlog10(u32);\n")
 (linux/"kernel.h").write_text("#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))\n#define unlikely(x) (x)\n")
 (linux/"bitops.h").write_text("#include <linux/types.h>\nstatic inline int fls(u32 x){return x?32-__builtin_clz(x):0;}\n")
 (asm/"bug.h").write_text("#define WARN_ON(c) ((void)(c))\n")
 (linux/"module.h").write_text("#define EXPORT_SYMBOL(x)\n#define MODULE_DESCRIPTION(x)\n#define MODULE_AUTHOR(x)\n#define MODULE_LICENSE(x)\n")
 cordic_h=refs/"cordic_locked/include/linux/cordic.h";(linux/"cordic.h").write_bytes(cordic_h.read_bytes())
 rh=refs/"reciprocal_div_locked/include/linux/reciprocal_div.h";rht=rh.read_text()
 # Only original basic value/divide bodies, advanced/JIT entirely excluded.
 (linux/"reciprocal_basic.h").write_text("#include <linux/types.h>\n"+rht[rht.index("struct reciprocal_value {"):rht.index("struct reciprocal_value_adv {")])
 rtext=o["reciprocal"].read_text();basic=rtext[rtext.index("struct reciprocal_value reciprocal_value(u32 d)"):rtext.index("EXPORT_SYMBOL(reciprocal_value);")]
 (d/"reciprocal_basic.c").write_text('#include <linux/bitops.h>\n#include <linux/reciprocal_basic.h>\n#define min(a,b) ((a)<(b)?(a):(b))\n#define max(a,b) ((a)>(b)?(a):(b))\n#define do_div(n,d) ((n)/=(d))\n'+basic)
 units=[str(d/"reciprocal_basic.c")]
 for n in ["pow","log","cordic"]:
    p=d/(n+".c");p.write_bytes(o[n].read_bytes());units.append(str(p))
 def arr(name,rows,types):
    return "static const struct "+name+" "+name+"s[]={\n"+''.join('{'+','.join(str(v)+t for v,t in zip(row,types))+'},\n' for row in rows)+'};\n'
 source='''#include <linux/math.h>
#include <linux/int_log.h>
#include <linux/reciprocal_basic.h>
#include <linux/cordic.h>
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
struct powrow {u64 a;u32 b;u64 v;};
struct logrow {u32 a,l2,l10;};
struct recrow {u32 a,d,m,s1,s2,q;};
struct cordrow {s32 a;u64 packed;u32 strict;};
'''+arr("powrow",pow_rows,["ULL","U","ULL"])+arr("logrow",log_rows,["U"]*3)+arr("recrow",rec_rows,["U"]*6)+arr("cordrow",cordic_rows,["","ULL","U"])+'''
static int test_all(void){
 for(u32 i=0;i<sizeof(powrows)/sizeof(powrows[0]);++i){const struct powrow*p=&powrows[i];if(int_pow(p->a,p->b)!=p->v)return 1;}
 for(u32 i=0;i<sizeof(logrows)/sizeof(logrows[0]);++i){const struct logrow*p=&logrows[i];if(intlog2(p->a)!=p->l2||intlog10(p->a)!=p->l10)return 2;}
 for(u32 i=0;i<sizeof(recrows)/sizeof(recrows[0]);++i){const struct recrow*p=&recrows[i];struct reciprocal_value r=reciprocal_value(p->d);if(r.m!=p->m||r.sh1!=p->s1||r.sh2!=p->s2||reciprocal_divide(p->a,r)!=p->q)return 3;}
 for(u32 i=0;i<sizeof(cordrows)/sizeof(cordrows[0]);++i){const struct cordrow*p=&cordrows[i];if(!STRICT||p->strict){struct cordic_iq v=cordic_calc_iq(p->a);u64 packed=(u32)v.i|((u64)(u32)v.q<<32);if(packed!=p->packed)return 4;}}
 return 0;
}
__attribute__((noreturn)) void _start(void){int r=test_all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 profiles=[]
 for name,flags,strict in [("O0_wrap",["-O0","-fwrapv"],0),("O2_wrap",["-O2","-fwrapv"],0),("O2_defined",["-O2"],1),("bad",["-O2","-fwrapv"],0)]:
    p=d/(name+".c");p.write_text("#define STRICT "+str(strict)+"\n"+(source if name!="bad" else source.replace("!=p->v","!=p->v+1ULL",1)));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start","-I",str(d),*flags,*units,str(p),str(libgcc.resolve()),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-2000:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    result=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=30);assert result.returncode==(1 if name=="bad" else 0),(name,result)
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":result.returncode,"cordic_rows":sum(r[2] for r in cordic_rows) if strict else len(cordic_rows)})
 paths=[root/"src"/n for n in ["linux_int_pow_v1.hepta","linux_int_log_v1.hepta","linux_reciprocal_div_scalar_v1.hepta","linux_cordic_scalar_v1.hepta"]]
 objs=[]
 for i,p in enumerate(paths):
    obj=d/f"hia{i}.o";obj.write_bytes(subprocess.check_output([str(cc)],input=p.read_bytes(),env={"PATH":""}));objs.append(obj)
 so=d/"math.so";subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,objs)]);lib=C.CDLL(str(so))
 def f(n,args,ret):
    x=getattr(lib,n);x.argtypes=args;x.restype=ret;return x
 u64=C.c_uint64;u32=C.c_uint32;u8=C.c_uint8;i32=C.c_int32
 powf=f("native_linux_int_pow_scalar_v1",[u64,u32],u64);l2=f("native_linux_intlog2_scalar_v1",[u32],u32);l10=f("native_linux_intlog10_scalar_v1",[u32],u32)
 rv=f("native_linux_reciprocal_value_packed_v1",[u32],u64);rq=f("native_linux_reciprocal_divide_scalar_v1",[u32,u32,u8,u8],u32);cv=f("native_linux_cordic_iq_packed_v1",[i32],u64)
 for a,b,e in pow_rows:assert powf(a,b)==e
 for a,x,y in log_rows:assert (l2(a),l10(a))==(x,y)
 for a,dv,m,s1,s2,q in rec_rows:assert rv(dv)==m|(s1<<32)|(s2<<40) and rq(a,m,s1,s2)==q
 for a,e,strict in cordic_rows:assert cv(a)==e
 print(json.dumps({"original_source_blob":{n:blob(p.read_bytes()) for n,p in o.items()},"original_basic_headers":{"cordic.h":blob(cordic_h.read_bytes()),"reciprocal_div.h":blob(rh.read_bytes())},"source_hia_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"actual_hia_link_sha256":sha(so.read_bytes()),"qemu_sha256":sha(qemu.read_bytes()),"i386_libgcc_sha256":sha(libgcc.read_bytes()),"rows":{"pow":len(pow_rows),"log":len(log_rows),"reciprocal_basic":len(rec_rows),"cordic_numeric":len(cordic_rows),"cordic_strict":sum(r[2] for r in cordic_rows)},"actual_i386_profiles":profiles,"expected_tables_sha256":sha(json.dumps([pow_rows,log_rows,rec_rows,cordic_rows],separators=(",",":")).encode()),"scope":"exact original int_pow, int_log and CORDIC math source, exact BASIC reciprocal function and inline value using local numeric do_div shim; no advanced/JIT, no actual warning or signal output, ordinary i386 C only, x86-64 HIA identical numerical tables; no target HIA backend or kernel deployment"},indent=2,sort_keys=True))
