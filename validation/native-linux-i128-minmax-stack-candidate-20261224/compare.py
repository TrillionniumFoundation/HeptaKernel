#!/usr/bin/env python3
"""Original homogeneous signed __int128 min/max/min_not_zero numeric values."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,ch,src,cc=map(P,sys.argv[1:5]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="a0158db54a04117d2ce8a72f22dafc4df8299c3a"
assert blob(ch.read_bytes())=="cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
M=2**64-1;U=2**128-1
def macro(n):
 s=ch.read_text();m=re.search(r"^#define "+n+r"\(",s,re.M);assert m;out=[]
 for l in s[m.start():].splitlines():
  out.append(l)
  if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
prefix='#include <stdint.h>\n#include <stdbool.h>\n#include "minmax.h"\ntypedef signed __int128 S128;typedef unsigned __int128 U128;\n_Static_assert(sizeof(S128)==16,"u128");\n'
base=prefix+'''static S128 join(uint64_t h,uint64_t l){return (S128)(((U128)h<<64)|l);}
static S128 value(uint64_t m,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl){
 S128 a=join(ah,al),b=join(bh,bl),r;
 if(m==0){r=min(a,b);if(r!=min_t(S128,a,b))__builtin_trap();}
 else if(m==1){r=max(a,b);if(r!=max_t(S128,a,b))__builtin_trap();}
 else r=min_not_zero(a,b);
 return r;
}
uint64_t low(uint64_t m,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl){return (uint64_t)value(m,ah,al,bh,bl);}
uint64_t high(uint64_t m,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl){return (uint64_t)((U128)value(m,ah,al,bh,bl)>>64);}
bool less(uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl){return join(ah,al)<join(bh,bl);}
uint64_t signmask(uint64_t ah,uint64_t al){S128 a=join(ah,al);return __sign_use(a);}
uint64_t literal_negative_mask(void){return __sign_use((S128)((U128)1<<127));}
uint64_t literal_positive_mask(void){return __sign_use((S128)1<<63);}
'''
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir();(d/'minmax.h').write_bytes(h.read_bytes())
 (d/'linux/compiler.h').write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
 (d/'linux/types.h').write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n");(d/'linux/const.h').write_text("")
 (d/'linux/build_bug.h').write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
 def f(l,n,k,rt=C.c_uint64):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=rt;return z
 refs=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  cp=d/f'c{i}.c';cp.write_text(base);so=d/f'c{i}.so'
  subprocess.check_call(['gcc','-std=gnu2x','-shared','-fPIC','-I',str(d),*flags,str(cp),'-o',str(so)])
  l=C.CDLL(str(so));refs.append([f(l,'less',4,C.c_bool),f(l,'low',5),f(l,'high',5),f(l,'signmask',2)])
  assert [f(l,n,0)() for n in ('literal_negative_mask','literal_positive_mask')]==[3,2]
 def compile(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 def link(oo,n,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
  if not ok:return
  assert 'NEEDED' not in subprocess.check_output(['readelf','-Wd',str(so)],text=True)
  l=C.CDLL(str(so));return [f(l,'native_linux_i128_less_value_v1',4,C.c_bool),f(l,'native_linux_i128_minmax_low_v1',5),f(l,'native_linux_i128_minmax_high_v1',5)]
 raw=src.read_text();provider=P(__file__).resolve().parents[2]/'src/linux_u128_minmax_scalar_v1.hepta'
 assert blob(provider.read_bytes())=='65657a58cd02b180258d4d0e832c4f63c3f48661'
 obj=compile(raw.encode(),'native');prov=compile(provider.read_bytes(),'prov')
 fs=[link([prov,obj],'fwd'),link([obj,prov],'rev')];link([obj],'missing',False)
 rel=subprocess.check_output(['readelf','-Wr',str(obj)],text=True);assert sum('R_X86_64_PLT32' in l for l in rel.splitlines())==3
 mutants=[('a:u64 = bit.xor(ah,sign)','a:u64 = bit.xor(ah,ah)',(0,0,2**63,1),0,False),('branch hml done(hma) done(hmb)','branch hml done(hmb) done(hma)',(0,M,0,0,1),2,M),('branch az done(nbl) other(bz,na,nal,nb,nbl)','branch az done(nal) other(bz,na,nal,nb,nbl)',(2,0,0,0,17),1,17)]
 for i,(a,b,args,idx,want) in enumerate(mutants):
  assert a in raw;mut=link([prov,compile(raw.replace(a,b,1).encode(),'mut'+str(i))],'bad'+str(i));assert mut[idx](*args)!=want
 rng=random.Random(2721);edges=sorted({0,1,2,3,2**32-1,2**32,M-1,M,2**64,2**64+1,2**64+M,2**127-1,2**127,2**127+1,U-1,U})
 pairs=list(itertools.product(edges,repeat=2))+[(rng.getrandbits(128),rng.getrandbits(128)) for _ in range(4096)]+[(rng.getrandbits(128),)*2 for _ in range(256)]
 pairs+=[((hi<<64)|a,(hi<<64)|b) for hi,a,b in itertools.product((0,1,M-1,M),(0,1,M),(0,1,M))]
 digest=hashlib.sha256();rows=0;samehigh=0;equal=0;zero=0
 for a,b in pairs:
  words=(a>>64,a&M,b>>64,b&M);a=a if a<2**127 else a-2**128;b=b if b<2**127 else b-2**128;want=a<b;samehigh+=words[0]==words[2];equal+=a==b
  assert all(x[0](*words)==want for x in fs) and all(r[0](*words)==want and r[3](words[0],words[1])==2 for r in refs)
  for m in (0,1,2):
   q=min(a,b) if m==0 else max(a,b) if m==1 else b if a==0 else a if b==0 else min(a,b)
   e=(q&M,(q&U)>>64);rows+=1;zero+=m==2 and (a==0 or b==0)
   assert all((x[1](m,*words),x[2](m,*words))==e for x in fs)
   assert all((r[1](m,*words),r[2](m,*words))==e for r in refs)
   digest.update(f'{m},{a},{b},{q}\n'.encode())
 assert all(x[1](3,M,M,M,M)==x[2](3,M,M,M,M)==0 for x in fs)
 print(json.dumps({'original_header_blob':blob(h.read_bytes()),'compiler_header_blob':blob(ch.read_bytes()),'source_blob':blob(raw.encode()),'object_sha256':sha(obj.read_bytes()),'rows':rows,'less_and_signmask_pairs':len(pairs),'same_high_word_pairs':samehigh,'exact_equal_pairs':equal,'min_not_zero_zero_operand_rows':zero,'compiled_mutants':3,'actual_plt32_sites':3,'original_literal_truncation_witnesses_per_profile':{'negative_minimum_mask':3,'positive_2pow63_mask':2},'missing_provider':1,'provider_blob':blob(provider.read_bytes()),'provider_object_sha256':sha(prov.read_bytes()),'transcript_sha256':digest.hexdigest(),'scope':'original homogeneous signed __int128 numeric min/max/min_t/max_t/min_not_zero on actual LP64 GCC O0/O2/UBSan with exact header and existing compile-error predicate shim. Explicit sign-bit order projection to canonical unsigned128 numerical provider, no cryptographic use, pointer, array, actual kernel or native i386 type/backend; Original minmax.h explicitly notes signed128 types are not used in kernel and nonnegative proof truncates to long long; actual literal mask witnesses retained but no mixed-type or static proof candidate claimed. Prior i386 original __int128 type compile unsupported, not substituted.'},indent=2,sort_keys=True))
