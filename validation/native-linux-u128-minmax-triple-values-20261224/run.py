#!/usr/bin/env python3
"""Original homogeneous unsigned128 min3/max3/clamp arithmetic, typed pair reuse."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,ch,root,cc=map(P,sys.argv[1:5]);cc=cc.resolve()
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
prefix='#include <stdint.h>\n#include <stdbool.h>\n#include "minmax.h"\ntypedef unsigned __int128 U128;\n_Static_assert(sizeof(U128)==16,"u128");\n'
base=prefix+'''static U128 join(uint64_t h,uint64_t l){return ((U128)h<<64)|l;}
static U128 value(uint64_t m,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl,uint64_t ch,uint64_t cl){
 U128 a=join(ah,al),b=join(bh,bl),c=join(ch,cl),r;
 if(m==0)r=min3(a,b,c);
 else if(m==1)r=max3(a,b,c);
 else {r=clamp(a,b,c);if(r!=clamp_t(U128,a,b,c)||r!=clamp_val(a,b,c))__builtin_trap();}
 return r;
}
uint64_t low(uint64_t m,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl,uint64_t ch,uint64_t cl){return (uint64_t)value(m,ah,al,bh,bl,ch,cl);}
uint64_t high(uint64_t m,uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl,uint64_t ch,uint64_t cl){return (uint64_t)(value(m,ah,al,bh,bl,ch,cl)>>64);}
'''
inv=prefix+'''static U128 join(uint64_t h,uint64_t l){return ((U128)h<<64)|l;}
static U128 value(uint64_t ah,uint64_t al){U128 a=join(ah,al);return clamp(a,(((U128)1<<100)+1),((U128)1<<100));}
uint64_t low(uint64_t ah,uint64_t al){return (uint64_t)value(ah,al);}
uint64_t high(uint64_t ah,uint64_t al){return (uint64_t)(value(ah,al)>>64);}
'''
paths=[root/'src/linux_u128_minmax_scalar_v1.hepta',root/'src/linux_u128_minmax_triple_scalar_v1.hepta']
assert blob(paths[0].read_bytes())=='65657a58cd02b180258d4d0e832c4f63c3f48661'
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir();(d/'minmax.h').write_bytes(h.read_bytes())
 (d/'linux/compiler.h').write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
 (d/'linux/types.h').write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n");(d/'linux/const.h').write_text("")
 (d/'linux/build_bug.h').write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 def cso(n,code,flags):
  cp=d/(n+'.c');cp.write_text(code);so=d/(n+'.so');subprocess.check_call(['gcc','-std=gnu2x','-shared','-fPIC','-I',str(d),*flags,str(cp),'-o',str(so)]);return C.CDLL(str(so))
 refs=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  l=cso('c'+str(i),base,flags);refs.append([f(l,'low',7),f(l,'high',7)])
 il=cso('inverse_O0',inv,['-O0']);invf=[f(il,'low',2),f(il,'high',2)]
 cp=d/'inverse_O2.c';cp.write_text(inv);r=subprocess.run(['gcc','-std=gnu2x','-O2','-I',str(d),'-c',str(cp),'-o',str(d/'inverse.o')],capture_output=True,text=True);assert r.returncode!=0 and 'greater than high limit' in r.stderr
 def compile(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[0].read_bytes())=='30d7e700f6d98c5f1f57a3749693b2a46767ba4d8f1510db5a798b401ebd97cd'
 syms=[('native_linux_u128_'+n+'_low_v1','native_linux_u128_'+n+'_high_v1') for n in ('min3','max3','clamp')]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok,r.stderr
  if ok:
   assert 'NEEDED' not in subprocess.check_output(['readelf','-Wd',str(so)],text=True)
   l=C.CDLL(str(so));return [[f(l,s,6) for s in pair] for pair in syms]
 fs=[link('fwd',obs),link('rev',obs[::-1])];link('missing',[obs[1]],False)
 raw=paths[1].read_text()
 mutants=[('mode:u64 = const() {"value":0}','mode:u64 = const() {"value":1}',0,0,(0,1,0,2,0,3),1),('branch belowhi lower(ah,al,bh,bl) upper()','branch belowhi upper() lower(ah,al,bh,bl)',2,0,(0,2,0,1,0,3),2),('branch isvalue done(ah) other(pick,bh,ch)','branch isvalue done(al) other(pick,bh,ch)',2,1,(2,7,1,0,3,0),2)]
 for i,(a,b,m,w,args,want) in enumerate(mutants):
  assert a in raw;o=compile(raw.replace(a,b,1).encode(),'mut'+str(i));assert link('bad'+str(i),[obs[0],o])[m][w](*args)!=want
 wrong=raw.replace('native_linux_u128_minmax_low_v1(u64,u64,u64,u64,u64)','native_linux_u128_minmax_low_v1(u64,u64,u64,u64,u32)')
 assert subprocess.run([str(cc)],input=wrong.encode(),capture_output=True,env={'PATH':''}).returncode!=0
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==3 and all(plt.values())
 rng=random.Random(571);edges=[0,1,2,3,M-1,M,2**64,2**64+1,2**100,2**127-1,2**127,U-1,U]
 triples=list(itertools.product(edges,repeat=3))+[(rng.getrandbits(128),rng.getrandbits(128),rng.getrandbits(128)) for _ in range(2048)]
 digest=hashlib.sha256();rows=0;inverse=0
 for a,b,c in triples:
  words=(a>>64,a&M,b>>64,b&M,c>>64,c&M)
  for m in (0,1,2):
   q=min(a,b,c) if m==0 else max(a,b,c) if m==1 else c if a>=c else b if a<=b else a
   e=(q&M,q>>64);assert all(tuple(z(*words) for z in f[m])==e for f in fs) and all(tuple(z(m,*words) for z in fr)==e for fr in refs)
   rows+=1;inverse+=m==2 and b>c;digest.update(f'{m},{a},{b},{c},{q}\n'.encode())
 for a in edges:
  b=2**100+1;c=2**100;words=(a>>64,a&M,b>>64,b&M,c>>64,c&M);q=c if a>=c else b
  e=(q&M,q>>64);assert tuple(z(a>>64,a&M) for z in invf)==e
  assert all(tuple(z(*words) for z in f[2])==e for f in fs)
 print(json.dumps({'original_header_blob':blob(h.read_bytes()),'compiler_header_blob':blob(ch.read_bytes()),'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'rows':rows,'dynamic_reverse_clamp_rows':inverse,'original_inverse_constant_O0_rows':len(edges),'original_inverse_constant_O2_rejected':True,'actual_plt32_by_import':plt,'missing_provider':1,'typed_mismatch_refused':True,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'scope':'original homogeneous unsigned128 min3/max3/clamp/clamp_t/clamp_val LP64 GCC O0/O2/UBSan, pure explicit two-word HIA with actual canonical pair provider reuse. Dynamic reverse high-first; known inverse original compiler O2 rejection recorded, no proof-inference claim. Prior i386 __int128 type unsupported probe in #442 u128 pair receipt; no alternate target source or signed128 claim. No crypto, actual kernel, array, address or device.'},indent=2,sort_keys=True))
