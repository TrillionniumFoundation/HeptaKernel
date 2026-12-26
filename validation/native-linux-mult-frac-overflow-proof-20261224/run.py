#!/usr/bin/env python3
"""Original mult_frac discrepancy criterion; ordinary arithmetic only."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
header,src,pack,qemu,libgcc=map(P,sys.argv[1:6]);pack=pack.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(header.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
lib=pack/'ordinary_math_v15.so';assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
cat=json.loads((pack/'catalog.json').read_text())['exports']
pins=[('native_linux_mult_frac_u64_scalar_v1','linux_mult_frac_scalar_v1.hepta'),('native_linux_mult_frac_u32_scalar_v1','linux_mult_frac32_scalar_v1.hepta')]
for name,path in pins:
 b=(src/path).read_bytes();assert blob(b)==cat[name]['source_blob']
def model(x,n,d,W):
 q,r=divmod(x,d);A=q*n;B=r*n;v=(A%W+(B%W)//d)%W;true=x*n//d
 delta=B//d-(B%W)//d
 assert (true-v)%W==delta and 0<=delta<W and bool(delta)==(B>=W)
 return v,true,delta,A>=W,B>=W
small=[]
for W in (8,16,32):
 total=loss=qwrap_only=0
 for x,n,d in itertools.product(range(W),range(W),range(1,W)):
  v,t,delta,qa,rb=model(x,n,d,W);total+=1;loss+=bool(delta);qwrap_only+=qa and not rb
 small.append({'word_modulus':W,'exhaustive_rows':total,'discrepancy_rows':loss,'only_q_product_wrap_rows':qwrap_only})
assert all(r['discrepancy_rows'] and r['only_q_product_wrap_rows'] for r in small)
s=header.read_text();p=re.search(r'^#define mult_frac\(',s,re.M);ls=[]
for line in s[p.start():].splitlines():
 ls.append(line)
 if not line.endswith('\\'):break
base='#include <stdint.h>\n'+'\n'.join(ls)+'''
uint64_t ref64(uint64_t x,uint64_t n,uint64_t d){return mult_frac(x,n,d);}
uint32_t ref32(uint32_t x,uint32_t n,uint32_t d){return mult_frac(x,n,d);}
int64_t signed64(int64_t x,int64_t n,int64_t d){return mult_frac(x,n,d);}
int32_t signed32(int32_t x,int32_t n,int32_t d){return mult_frac(x,n,d);}
'''
l=C.CDLL(str(lib));U64=C.c_uint64;U32=C.c_uint32;I64=C.c_int64;I32=C.c_int32
def fun(l,n,types,r):
 f=getattr(l,n);f.argtypes=types;f.restype=r;return f
def trunc(x,d):return (abs(x)//abs(d))*(-1 if (x<0)!=(d<0) else 1)
def signed_defined(x,n,d,w):
 mn=-(1<<(w-1));mx=(1<<(w-1))-1
 if not d or x==mn and d==-1:return False
 q=trunc(x,d);r=x-q*d;A=q*n;B=r*n
 if not(mn<=A<=mx and mn<=B<=mx) or B==mn and d==-1:return False
 return mn<=A+trunc(B,d)<=mx
with tempfile.TemporaryDirectory() as td:
 d=P(td);refs=[];cp=d/'ref.c';cp.write_text(base)
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)]);refs.append(C.CDLL(str(so)))
 rng=random.Random(490);profiles={};target=[];digest=hashlib.sha256()
 for w,ct,st,name in [(32,U32,I32,'32'),(64,U64,I64,'64')]:
  W=1<<w;M=W-1;edge=[0,1,2,3,2**(w//2)-1,2**(w//2),W//2-1,W//2,M-1,M]
  rows=list(itertools.product(edge,edge,edge[1:]))+[(rng.getrandbits(w),rng.getrandbits(w),rng.randrange(1,W)) for _ in range(2048)]
  native=fun(l,'native_linux_mult_frac_u'+name+'_scalar_v1',[ct]*3,ct);cs=[fun(r,'ref'+name,[ct]*3,ct) for r in refs]
  loss=0;q_only=0;fits_loss=0;first=None
  for i,(x,n,d0) in enumerate(rows):
   v,t,delta,qa,rb=model(x,n,d0,W);assert native(x,n,d0)==v and all(f(x,n,d0)==v for f in cs)
   loss+=rb;q_only+=qa and not rb;fits_loss+=rb and t<W
   if rb and t<W and first is None:first=[x,n,d0,v,t,delta]
   if i%17==0:target.append((w,x,n,d0,v))
   digest.update(f'{w},{x},{n},{d0},{v},{t},{delta}\n'.encode())
  sg=[-W//2,-W//2+1,-W//4,-7,-2,-1,0,1,2,7,W//4,W//2-1]
  g=fun(l,'native_linux_mult_frac_i'+name+'_strict_ok_v1',[st]*3,C.c_bool)
  value=fun(l,'native_linux_mult_frac_i'+name+'_wrap_scalar_v1',[st]*3,st)
  sc=[fun(r,'signed'+name,[st]*3,st) for r in refs];defined=refused=0;finalfit_guard_refusals=0
  for x,n,d0 in itertools.product(sg,repeat=3):
   defined_domain=signed_defined(x,n,d0,w);assert g(x,n,d0)==defined_domain
   if defined_domain:
    expected=trunc(x*n,d0);assert value(x,n,d0)==expected and all(f(x,n,d0)==expected for f in sc);defined+=1
   else:
    refused+=1
    if d0 and -W//2<=trunc(x*n,d0)<W//2:finalfit_guard_refusals+=1
  assert loss and q_only and fits_loss and finalfit_guard_refusals
  profiles[name]={'unsigned_rows_per_native_and_each_original_profile':len(rows),'unsigned_discrepancy_rows':loss,'quotient_product_wrap_only_rows':q_only,'mathematical_quotient_fit_but_original_discrepancy':fits_loss,'first_fit_discrepancy':first,'signed_original_strict_defined_rows':defined,'signed_source_refusal_rows':refused,'signed_final_math_fit_but_source_UB_rows':finalfit_guard_refusals}
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4,"i386");\nstruct row {unsigned w;uint64_t x,n,d,v;};static const struct row rs[]={\n'+''.join('{'+','.join(str(z)+('U' if i==0 else 'ULL') for i,z in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned st=0;for(unsigned i=0;i<sizeof(rs)/sizeof(rs[0]);i++){const struct row*p=rs+i;uint64_t v=p->w==32?ref32(p->x,p->n,p->d):ref64(p->x,p->n,p->d);if(v!=p->v){st=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(st));__builtin_unreachable();}\n'
 prof=[]
 for n,opt in [('O0','-O0'),('O2','-O2'),('bad','-O2')]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('v!=p->v','v!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,str(cp),str(libgcc),'-o',str(exe)])
  assert 'ELF32' in subprocess.check_output(['readelf','-h',str(exe)],text=True)
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'original_header_blob':blob(header.read_bytes()),'source_blobs':{p:cat[n]['source_blob'] for n,p in pins},'native_pack_sha256':sha(lib.read_bytes()),'reduced_width_exhaustive':small,'full_width_profiles':profiles,'actual_i386_unsigned_rows':len(target),'actual_i386_profiles':prof,'transcript_sha256':digest.hexdigest(),'scope':'Uniform unsigned mult_frac modulo mathematical agreement iff remainder product does not overflow, signed strict-defined quotient identity. Proven algebraically and checked independent reduced widths, original C O0/O2/UBSan selected arithmetic-defined rows and actual original i386 unsigned arithmetic. Preserve original C behavior. No actual kernel, state, device, address, crypto or native target backend claim.'},indent=2,sort_keys=True))
