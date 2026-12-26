#!/usr/bin/env python3
"""Original ordinary unsigned128 check_shl_overflow; source narrows to ULL64."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,root,cc=map(P,sys.argv[1:4]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="a8cb6319b4fb7cffea42067464e4de817f8c3761"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
M=2**64-1
s=h.read_text();check=re.search(r'static __always_inline bool __must_check __must_check_overflow\([^\n]*\)\n\{.*?\n\}',s,re.S).group(0)
p=re.search(r'^#define check_shl_overflow\(',s,re.M);lines=[]
for l in s[p.start():].splitlines():
 lines.append(l)
 if not l.endswith("\\"):break
macro="\n".join(lines)
base='#include <stdint.h>\n#include <stdbool.h>\n#include <limits.h>\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n#define __must_check\n#define unlikely(x) (x)\ntypedef unsigned __int128 U128;\n_Static_assert(sizeof(U128)==16&&sizeof(unsigned long long)==8,"profile");\n'+check+'\n'+macro+'\n'
base+='''
static bool checked(uint64_t kind,uint64_t s,uint64_t ah,uint64_t al,U128 *out){
 U128 a=((U128)ah<<64)|al;
 if(kind)return check_shl_overflow(a,(int64_t)s,out);
 return check_shl_overflow(a,s,out);
}
uint64_t low(uint64_t k,uint64_t s,uint64_t ah,uint64_t al){U128 r;checked(k,s,ah,al,&r);return (uint64_t)r;}
uint64_t high(uint64_t k,uint64_t s,uint64_t ah,uint64_t al){U128 r;checked(k,s,ah,al,&r);return (uint64_t)(r>>64);}
bool flag(uint64_t k,uint64_t s,uint64_t ah,uint64_t al){U128 r;return checked(k,s,ah,al,&r);}
'''
path=root/'src/linux_u128_shl_check_scalar_v1.hepta';raw=path.read_text()
with tempfile.TemporaryDirectory() as td:
 d=P(td)
 def fn(l,n,rt=C.c_uint64):
  f=getattr(l,n);f.argtypes=[C.c_uint64]*4;f.restype=rt;return f
 refs=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  cp=d/f'c{i}.c';cp.write_text(base);so=d/f'c{i}.so'
  subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)])
  l=C.CDLL(str(so));refs.append([fn(l,'low'),fn(l,'high'),fn(l,'flag',C.c_bool)])
 def compile(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw.encode(),env={'PATH':''}));return o
 def link(o,n):
  so=d/(n+'.so');subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),str(o)])
  l=C.CDLL(str(so));return [fn(l,'native_linux_u128_shl_check_flags_v1'),fn(l,'native_linux_u128_shl_check_low_v1')]
 obj=compile(raw,'native');repeat=compile(raw,'repeat');assert obj.read_bytes()==repeat.read_bytes()
 fs=[link(obj,'main'),link(repeat,'repeat')]
 mutations=[('{"value":64}','{"value":63}',0,(0,63,0,1),0),('{"value":127}','{"value":126}',0,(0,127,0,1),2),('lost:bool = bool.or(lostlow,losthigh)','lost:bool = bool.and(lostlow,losthigh)',0,(0,1,1,3),8),('branch outside done(cl) shift(cs,cl)','branch outside done(zero) shift(cs,cl)',1,(0,128,0,3),3)]
 for i,(a,b,idx,args,want) in enumerate(mutations):
  assert a in raw;assert link(compile(raw.replace(a,b,1),f'mut{i}'),f'bad{i}')[idx](*args)!=want
 ub=[]
 for i,args in enumerate([(0,64,0,0),(0,127,1,2),(1,65,0,1),(1,127,M,M)]):
  cp=d/f'ub{i}.c';cp.write_text(base+'\nint main(void){return flag('+','.join(str(v)+'ULL' for v in args)+');}\n')
  exe=d/f'ub{i}';subprocess.check_call(['gcc','-std=gnu11','-O2','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  r=subprocess.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'shift exponent' in r.stderr,r.stderr
  ub.append({'args':args,'exit':r.returncode,'diagnostic':r.stderr.split('runtime error: ')[-1].strip()})
 rng=random.Random(730);edges=[0,1,2,2**31,2**32,2**63-1,2**63,M-1,M];counts=[0,1,31,32,63,64,65,127,128,129,2**63-1,2**63,M]
 rows=list(itertools.product(range(2),counts,edges,edges))+[(rng.randrange(2),rng.choice([rng.randrange(150),rng.getrandbits(64)]),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(8192)]
 rows+=list(itertools.product([2,3,M],counts,[0,M],[0,M]))
 ct={k:0 for k in ['invalid_kind','ub_refusal','defined_invalid_count','defined_shift','lost_high','lost_low','defined_original']}
 digest=hashlib.sha256()
 for k,s,ah,al in rows:
  if k>1:flags,r=1,0;ct['invalid_kind']+=1
  elif s>127:flags,r=12,al;ct['defined_invalid_count']+=1
  elif s>=64:flags,r=2,0;ct['ub_refusal']+=1
  else:
   q=al<<s;r=q&M;flags=8 if ah or q>M else 0
   ct['defined_shift']+=1;ct['lost_high']+=bool(ah);ct['lost_low']+=q>M
  assert all((f[0](k,s,ah,al),f[1](k,s,ah,al))==(flags,r) for f in fs)
  if not flags&3:
   assert all(tuple(f(k,s,ah,al) for f in ref)==(r,0,bool(flags&8)) for ref in refs)
   ct['defined_original']+=1
  digest.update(f'{k},{s},{ah},{al},{flags},{r}\n'.encode())
 assert all(ct.values())
 print(json.dumps({'original_header_blob':blob(h.read_bytes()),'source_blob':blob(path.read_bytes()),'object_sha256':sha(obj.read_bytes()),'repeat_object_identical':True,'rows':len(rows),'counts':ct,'actual_ubsan_undefined_controls':ub,'compiled_mutants':len(mutations),'transcript_sha256':digest.hexdigest(),'scope':'LP64 GCC original ordinary unsigned128 source and destination, signed64 or unsigned64 count. Exact C narrows source to ULL64 and never writes nonzero high64 in defined domain. Count outside 0..127 substitutes zero shift and overflow true; count 64..127 is original UB even with zero source, refused by candidate. HIA flags 1 invalid kind,2 original UB,4 defined invalid count,8 original overflow. Low sentinel zero for refused input; no general 128-bit shift, signed128, i386 type/backend, actual state or production replacement claim.'},indent=2,sort_keys=True))
