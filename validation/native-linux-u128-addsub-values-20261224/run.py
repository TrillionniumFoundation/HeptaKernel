#!/usr/bin/env python3
"""Original ordinary homogeneous unsigned128 overflow check and wrapping add/sub."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,ch,root,cc=map(P,sys.argv[1:5]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="a8cb6319b4fb7cffea42067464e4de817f8c3761"
assert blob(ch.read_bytes())=="cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
M=2**64-1;U=2**128-1
def macro(s,n):
 p=re.search(r"^#define "+n+r"\(",s,re.M)
 if not p:p=re.search(r"^#define "+n+r"\s*\(",s,re.M)
 assert p,n;lines=[]
 for l in s[p.start():].splitlines():
  lines.append(l)
  if not l.endswith("\\"):break
 return "\n".join(lines)+"\n"
s=h.read_text();check=re.search(r'static __always_inline bool __must_check __must_check_overflow\([^\n]*\)\n\{.*?\n\}',s,re.S).group(0)
macros={n:macro(s,n) for n in ['check_add_overflow','check_sub_overflow','wrapping_add','wrapping_sub','__type_half_max','__type_max','__type_min','type_min','type_max']}
base='#include <stdint.h>\n#include <stdbool.h>\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n#define __force\n#define __must_check\n#define unlikely(x) (x)\ntypedef unsigned __int128 U128;\n_Static_assert(sizeof(U128)==16,"u128");\n'+macro(ch.read_text(),'is_signed_type')+check+'\n'+''.join(macros.values())
base+='''static U128 join(uint64_t h,uint64_t l){return ((U128)h<<64)|l;}
static bool checked(bool add,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl,U128 *out){
 U128 a=join(ah,al),b=join(bh,bl),r;bool flag;
 if(add){flag=check_add_overflow(a,b,&r);if(r!=wrapping_add(U128,a,b))__builtin_trap();}
 else {flag=check_sub_overflow(a,b,&r);if(r!=wrapping_sub(U128,a,b))__builtin_trap();}
 *out=r;return flag;
}
uint64_t low(bool add,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl){U128 r;checked(add,ah,al,bh,bl,&r);return (uint64_t)r;}
uint64_t high(bool add,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl){U128 r;checked(add,ah,al,bh,bl,&r);return (uint64_t)(r>>64);}
bool flag(bool add,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl){U128 r;return checked(add,ah,al,bh,bl,&r);}
uint64_t maxlow(void){return (uint64_t)type_max(U128);}
uint64_t maxhigh(void){return (uint64_t)(type_max(U128)>>64);}
uint64_t minlow(void){return (uint64_t)type_min(U128);}
uint64_t minhigh(void){return (uint64_t)(type_min(U128)>>64);}
'''
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_u128_addsub_scalar_v1.hepta']]
with tempfile.TemporaryDirectory() as td:
 d=P(td)
 def f(l,n,k,rt=C.c_uint64,hasmode=True):
  z=getattr(l,n);z.argtypes=([C.c_bool]+[C.c_uint64]*(k-1)) if hasmode else [C.c_uint64]*k;z.restype=rt;return z
 refs=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  cp=d/f'c{i}.c';cp.write_text(base);so=d/f'c{i}.so'
  subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)])
  l=C.CDLL(str(so));refs.append([f(l,'low',5),f(l,'high',5),f(l,'flag',5,C.c_bool)])
  assert [f(l,n,0,hasmode=False)() for n in ['maxlow','maxhigh','minlow','minhigh']]==[M,M,0,0]
 def compile(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok,r.stderr
  if ok:
   l=C.CDLL(str(so));return [f(l,'native_linux_u128_addsub_low_v1',3),f(l,'native_linux_u128_addsub_high_v1',5),f(l,'native_linux_u128_addsub_flag_v1',5,C.c_bool)]
 fs=[link('fwd',obs),link('rev',obs[::-1])]
 for i in range(3):link('missing'+str(i),obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutants=[('branch add plus(a,b) minus(a,b)','branch add minus(a,b) plus(a,b)',1,(True,1,M,2,1),4),('r:u64 = call(high,c,add)','r:u64 = call(high,high,add)',1,(True,1,M,2,1),4),('overflow:bool = bool.or(first,second)','overflow:bool = bool.and(first,second)',2,(True,M,M,0,1),True)]
 for i,(a,b,idx,args,want) in enumerate(mutants):
  assert a in raw;o=compile(raw.replace(a,b,1).encode(),'mut'+str(i));assert link('bad'+str(i),obs[:-1]+[o])[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==4 and all(plt.values())
 rng=random.Random(2901);edges=[0,1,2,2**31,2**32,2**63-1,2**63,M-1,M]
 pairs=list(itertools.product(edges,repeat=4))+[(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(4096)]
 digest=hashlib.sha256();rows=0;carry=[0,0];over=[0,0];firstonly=[0,0];secondonly=[0,0]
 for ah,al,bh,bl in pairs:
  a=(ah<<64)|al;b=(bh<<64)|bl
  for add in (False,True):
   v=a+b if add else a-b;q=v&U;flag=not 0<=v<=U
   c=al+bl>M if add else al<bl
   hi=ah+bh if add else ah-bh;f1=not 0<=hi<=M;rawhi=hi&M
   hf=rawhi+int(c) if add else rawhi-int(c);f2=not 0<=hf<=M
   assert flag==(f1 or f2)
   idx=int(add);carry[idx]+=c;over[idx]+=flag;firstonly[idx]+=f1 and not f2;secondonly[idx]+=f2 and not f1
   expected=(q&M,q>>64,flag);args=(add,ah,al,bh,bl)
   assert all((f[0](add,al,bl),f[1](*args),f[2](*args))==expected for f in fs)
   assert all(tuple(f(*args) for f in ref)==expected for ref in refs);rows+=1
   digest.update(f'{idx},{ah},{al},{bh},{bl},{q},{int(flag)}\n'.encode())
 assert all(secondonly)
 print(json.dumps({'original_header_blob':blob(h.read_bytes()),'compiler_header_blob':blob(ch.read_bytes()),'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'rows':rows,'low_carry_borrow_rows_by_sub_add':carry,'overall_overflow_rows_by_sub_add':over,'high_primary_only_rows_by_sub_add':firstonly,'high_carry_only_rows_by_sub_add':secondonly,'actual_original_type_minmax_checks_per_profile':4,'actual_plt32_by_import':plt,'missing_providers':3,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'scope':'homogeneous unsigned128 ordinary numeric check_add/sub_overflow and wrapping_add/sub exact original LP64 GCC O0/O2/UBSan with local C result only; HIA pure two-word value and flag with canonical u64 wrapping/carry providers. Original U128 type bounds observed. No multiplication/crypto/key or actual state, signed128, i386 type/backend or production replacement claims.'},indent=2,sort_keys=True))
