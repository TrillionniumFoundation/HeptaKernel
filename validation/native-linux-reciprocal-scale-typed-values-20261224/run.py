#!/usr/bin/env python3
"""Exact original u32 reciprocal scaling, typed provider and inverse-bin boundaries."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,baseline,root,cc,qemu=map(P,sys.argv[1:6]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert blob(baseline.read_bytes())=="b75005dcdd41d26dab968134fe0eabc27253a79e"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
D=2**32;U=D-1;M=2**64-1
s=h.read_text();p=re.search(r'^static inline u32 reciprocal_scale\([^\n]*\)\n\{',s,re.M);assert p
e=re.search(r'^\}',s[p.end():],re.M);assert e
original=s[p.start():p.end()+e.end()]+'\n'
base='#include <stdint.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n'+original+'\nuint64_t f(uint64_t v,uint64_t e){return reciprocal_scale(v,e);}\n'
paths=[root/'src/linux_div_u64_scalar_v1.hepta',root/'src/linux_narrow_math_scalar_v1.hepta',baseline,root/'src/linux_reciprocal_scale_typed_v1.hepta']
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/'ref.c';c.write_text(base);refs=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(so)])
  f=C.CDLL(str(so)).f;f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;refs.append(f)
 def compile(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[2].read_bytes())=='c78b55b8a7e38a307bcbefe99fb9fa24006815c3271d0c07cce8e29d912bc4d2'
 assert sha(obs[1].read_bytes())=='3f55b9f7b88b4cad3f263e9030d2c5c4749e85dfb01a218a826e7c7aa0a8e9e5'
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return C.CDLL(str(so))
 fs=[];old=[]
 for oo,n in [(obs,'fwd'),(obs[::-1],'rev')]:
  lib=link(n,oo);f=lib.native_linux_reciprocal_scale_typed_v1;f.argtypes=[C.c_uint32]*2;f.restype=C.c_uint32;fs.append(f)
  q=lib.native_linux_reciprocal_scale_v1;q.argtypes=[C.c_uint64]*2;q.restype=C.c_uint64;old.append(q)
 link('missing0',obs[1:],False);link('missing1',[obs[0],obs[2],obs[3]],False);link('new_only',[obs[0],obs[1],obs[3]])
 raw=paths[-1].read_text()
 for i,(a,b) in enumerate([('{"value":32}','{"value":31}'),('call(v,ep)','call(v,v)')]):
  o=compile(raw.replace(a,b,1).encode(),'mut'+str(i));l=link('bad'+str(i),obs[:-1]+[o]);f=l.native_linux_reciprocal_scale_typed_v1;f.argtypes=[C.c_uint32]*2;f.restype=C.c_uint32
  assert f(U,7)!=6
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True);assert rel.count('R_X86_64_PLT32')==1 and 'native_linux_mul_u32_u32_scalar_v1' in rel
 rng=random.Random(701);rows=0;zero=0;digest=hashlib.sha256();target=[]
 def check(v,e,expected=None):
  global rows,zero
  vv=v&U;ee=e&U;q=(vv*ee)//D
  if expected is not None:assert q==expected
  assert q*D<=vv*ee<(q+1)*D
  if ee:assert q<ee
  else:assert q==0;zero+=1
  assert all(f(v,e)==q for f in refs+old)
  assert all(f(vv,ee)==q for f in fs)
  if rows%67==0:target.append((v,e,q))
  digest.update(f'{v},{e},{q}\n'.encode());rows+=1
 edges=[0,1,2,3,127,255,256,2**16-1,2**16,2**31-1,2**31,2**31+1,U-1,U,D,D+1,M]
 for v,e0 in itertools.product(edges,repeat=2):check(v,e0)
 for _ in range(5000):check(rng.getrandbits(64),rng.getrandbits(64))
 # Independent inverse-bin identity: integer points whose scale is k are
 # [ceil(k D/e), ceil((k+1)D/e)-1]. Verify endpoint witnesses with native and
 # exact C, and all-count sum for small endpoint domains.
 bins=0;full_ep=0;big_bins=0
 for ee in list(range(1,129))+[255,256,257,65535,65536,65537,2**31-1,2**31,U]:
  ks=range(ee) if ee<=257 else sorted({0,1,ee//2,ee-2,ee-1,*[rng.randrange(ee) for _ in range(60)]})
  countsum=0
  for k in ks:
   lo=(k*D+ee-1)//ee;hi=((k+1)*D+ee-1)//ee-1
   size=hi-lo+1;assert size in (D//ee,(D+ee-1)//ee)
   countsum+=size;bins+=1
   check(lo,ee,k);check(hi,ee,k)
   if lo>0:check(lo-1,ee,k-1)
   if hi<U:check(hi+1,ee,k+1)
   if ee>257:big_bins+=1
  if ee<=257:assert countsum==D;full_ep+=1
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='struct row {uint64_t v,e,q;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+'ULL' for v in row)+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(f(p->v,p->e)!=p->q){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->q','!=p->q+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'original_function_sha256':sha(original.encode()),'rows':rows,'zero_endpoint_rows':zero,'inverse_bins_checked':bins,'full_endpoint_domains':full_ep,'large_endpoint_sampled_bins':big_bins,'actual_plt32':1,'missing_providers':2,'compiled_mutants':2,'transcript_sha256':digest.hexdigest(),'true_i386_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'typed consolidation of already existing reciprocal_scale ordinary u32 numerical helper. Exact original C and old native raw u64-to-u32 projection preserved; independent floor and inverse-bin count plus endpoint witnesses, no actual array indexing, address, device, random-selection or production use. Endpoint zero returns 0 rather than claiming empty interval range. No native i386 HIA or production replacement.'},indent=2,sort_keys=True))
