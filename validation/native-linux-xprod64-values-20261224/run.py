#!/usr/bin/env python3
"""Original default generic32 multiplication-high-with-bias numerical helper."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,root,cc,qemu,libgcc=map(P,sys.argv[1:6]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="25e7b4b58dcf55a395b9db72e01f2cd220da58a0"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
s=h.read_text();body=re.search(r'^uint64_t __arch_xprod_64\([^\n]*\)\n\{.*?\n\}',s,re.M|re.S).group(0)
M=2**64-1;U=2**32-1
mvalues=[0,1,2,U,2**32,2**32+1,2**63-1,2**63,2**63+1,M-1,M,0x7fffffff00000000,0x7fffffff80000000,0x7fffffff80000001,0xffffffff00000000]
base='#include <stdint.h>\n#include <stdbool.h>\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\nstatic __always_inline\n'+body+'\n__attribute__((noinline,noclone)) uint64_t dynamic(uint64_t m,uint64_t n,bool b){return __arch_xprod_64(m,n,b);}\n'
for i,m in enumerate(mvalues):base+=f'__attribute__((noinline,noclone)) uint64_t c{i}(uint64_t n,bool b){{return __arch_xprod_64(UINT64_C({m}),n,b);}}\n'
# Actual separately compiled predicate shape, not instrumentation of original output.
base+='static __always_inline bool probe(uint64_t m){return __builtin_constant_p(m)&&((m>>32)+(m&0xffffffff)<0x100000000);}\n'
base+='__attribute__((noinline,noclone)) bool pd(uint64_t m){return probe(m);}\n'
for i,m in enumerate(mvalues):base+=f'bool p{i}(void){{return probe(UINT64_C({m}));}}\n'
paths=[root/'src/linux_wide_product_scalar_v1.hepta',root/'src/linux_xprod64_scalar_v1.hepta']
assert blob(paths[0].read_bytes())=="ec2df22c80463928c674c00d177f62f324efaee5"
with tempfile.TemporaryDirectory() as td:
 d=P(td);refs=[];u64=C.c_uint64;bo=C.c_bool
 def f(l,n,types,res=u64):
  z=getattr(l,n);z.argtypes=types;z.restype=res;return z
 probes=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  cp=d/f'c{i}.c';cp.write_text(base);so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)])
  l=C.CDLL(str(so));refs.append((f(l,'dynamic',[u64,u64,bo]),[f(l,f'c{j}',[u64,bo]) for j in range(len(mvalues))]))
  assert all(not f(l,'pd',[u64],bo)(m) for m in mvalues)
  actual=[bool(f(l,f'p{j}',[],bo)()) for j in range(len(mvalues))]
  if i>0:assert actual==[((m>>32)+(m&U)<2**32) for m in mvalues]
  else:assert not any(actual)
  probes.append(actual)
 def comp(b,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=b,env={'PATH':''}));return o
 obs=[comp(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[0].read_bytes())=="ad4cf63b8d9a345449651b9f1c1d15796bd653480d2cf8c9bd27d23105c30f33"
 def link(oo,n,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
  if ok:return f(C.CDLL(str(so)),'native_linux_xprod64_scalar_v1',[u64,u64,bo])
 fs=[link(obs,'fwd'),link(obs[::-1],'rev')];link(obs[1:],'missing',False)
 raw=paths[1].read_text();muts=[('branch bias calc(m,n,m) calc(m,n,zero)','branch bias calc(m,n,zero) calc(m,n,m)',(M,1,True),1),('call(cm,cn,ca)','call(cm,ca,cn)',(M,M,False),M-1)]
 for i,(a,b,args,want) in enumerate(muts):
  assert a in raw;assert link([obs[0],comp(raw.replace(a,b,1).encode(),f'mut{i}')],f'bad{i}')(*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[1])],text=True);assert sum('R_X86_64_PLT32' in l and 'native_linux_wide_product_high_v1' in l for l in rel.splitlines())==1
 rng=random.Random(729);edges=[0,1,2,U-1,U,2**32,2**32+1,2**63-1,2**63,M-1,M]
 pairs=list(itertools.product(mvalues,edges))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(4096)]+[(m,rng.getrandbits(64)) for m in mvalues for _ in range(64)]
 digest=hashlib.sha256();rows=0;literalrows=0;carryrows=0;target=[]
 for j,(m,n) in enumerate(pairs):
  for b in (False,True):
   e=(m*n+(m if b else 0))>>64;assert all(f(m,n,b)==e for f in fs)
   assert all(f[0](m,n,b)==e for f in refs)
   if m in mvalues:
    idx=mvalues.index(m);assert all(f[1][idx](n,b)==e for f in refs);literalrows+=1
   else:idx=255
   carryrows+=b and e!=m*n>>64;rows+=1;digest.update(f'{m},{n},{int(b)},{e}\n'.encode())
   if j%17==0 or j<len(mvalues)*len(edges):target.append((idx,m,n,int(b),e))
 tar=base+'typedef uint64_t(*F)(uint64_t,bool);static F fs[]={'+','.join(f'c{i}' for i in range(len(mvalues)))+'};\nstruct row{unsigned idx;uint64_t m,n;bool bias;uint64_t expected;};static const struct row rs[]={\n'
 tar+=''.join('{'+','.join(str(v)+('ULL' if i in (1,2,4) else 'U') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rs)/sizeof(rs[0]);i++){const struct row*p=rs+i;if(dynamic(p->m,p->n,p->bias)!=p->expected||(p->idx!=255&&fs[p->idx](p->n,p->bias)!=p->expected)){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for name,opt in [('O0','-O0'),('O2','-O2'),('bad','-O2')]:
  cp=d/(name+'.c');cp.write_text(tar if name!='bad' else tar.replace('!=p->expected','!=p->expected+1ULL',1));exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,str(cp),str(libgcc),'-o',str(exe)])
  assert 'ELF32' in subprocess.check_output(['readelf','-h',str(exe)],text=True)
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(name=='bad');prof.append({'name':name,'exit':rc,'elf_sha256':sha(exe.read_bytes())})
 print(json.dumps({'original_blob':blob(h.read_bytes()),'source_blob':blob(paths[1].read_bytes()),'object_sha256':sha(obs[1].read_bytes()),'provider_blob':blob(paths[0].read_bytes()),'provider_object_sha256':sha(obs[0].read_bytes()),'rows':rows,'actual_constant_multiplier_rows_per_profile':literalrows,'bias_changes_high_rows':carryrows,'actual_original_dynamic_C_rows_per_profile':rows,'actual_constant_predicate_probe_by_profile':[{'name':n,'known_no_overflow':sum(p)} for n,p in zip(('O0','O2','UBSan'),probes)],'actual_i386_rows':len(target),'actual_i386_literal_rows':sum(row[0]!=255 for row in target),'actual_i386_profiles':prof,'actual_plt32_sites':1,'compiled_mutants':len(muts),'missing_provider':1,'transcript_sha256':digest.hexdigest(),'scope':'Original default generic32 __arch_xprod_64 exact ordinary value formula ((bias?m:0)+m*n)>>64; original dynamic and compile-time m functions, actual separately compiled constant-predicate witness, LP64 O0/O2/UBSan and true ordinary i386 O0/O2. Existing canonical HIA wide high typed reuse. No actual architecture override, native i386 HIA backend, crypto/key, real state or production replacement.'},indent=2,sort_keys=True))
