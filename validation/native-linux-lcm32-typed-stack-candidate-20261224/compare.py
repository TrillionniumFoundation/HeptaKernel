#!/usr/bin/env python3
"""Exact fixed-width GCD/LCM typed adapters and nonzero modulo arithmetic property."""
import ctypes as C,hashlib,itertools,json,math,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
g,l,oldg,oldl,root,cc,qemu=map(P,sys.argv[1:8]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(g.read_bytes())=="62efca6787aef244b769b82a28b36aa304db2104"
assert blob(l.read_bytes())=="6e0b2e7367007db3a7a1edaa148f2b08bedcc1c6"
assert blob(oldg.read_bytes())=="1465ccff65b6e0e693c842ff2bfba6840c973b9e"
assert blob(oldl.read_bytes())=="c7bc47060b5ddad3755ed037ff5b5e29271c920d"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
U=2**32-1;M=2**64-1
def function(s,name):
 p=re.search(r"^unsigned long "+name+r"\([^\n]*\)\n\{",s,re.M);assert p,name
 e=re.search(r'^\}',s[p.end():],re.M);assert e
 return s[p.start():p.end()+e.end()]+'\n'
graw=function(g.read_text(),'gcd')
# Select only original CONFIG_CPU_NO_EFFICIENT_FFS numerical body.
# The excluded conditional is not compiled; no static state is emitted.
gbody,n=re.subn(r'^#if !defined\(CONFIG_CPU_NO_EFFICIENT_FFS\)\n.*?^#endif\n','',graw,count=1,flags=re.M|re.S);assert n==1
lbody=function(l.read_text(),'lcm')+function(l.read_text(),'lcm_not_zero')
base='#include <stdint.h>\n#define swap(a,b) do{unsigned long t=(a);(a)=(b);(b)=t;}while(0)\n'+gbody+lbody
paths=[oldg,oldl,root/'src/linux_math64_div_scalar_v1.hepta',root/'src/linux_lcm_linked_v1.hepta',root/'validation/native-linux-lcm32-typed-stack-candidate-20261224/candidate.hepta']
with tempfile.TemporaryDirectory() as td:
 d=P(td)
 def compile(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[0].read_bytes())=='037e53739648472347de6ec5b9fc0fec9de863c8794d45c3bc9cc6ae49db0565'
 assert sha(obs[1].read_bytes())=='ed72bb7afe5f844e4ea9f13772e462958cab6c0a1557c16e1927366a38aacd6f'
 assert sha(obs[3].read_bytes())=='d599bdedfc07f19e87a06b97f826e41cfc763e5c1ff637e12baabfa5b9e51ca1'
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return C.CDLL(str(so))
 def f(l,n,t,r):
  f=getattr(l,n);f.argtypes=[t,t];f.restype=r;return f
 fs=[];oldfs=[];linked=[]
 for oo,n in [(obs,'fwd'),(obs[::-1],'rev')]:
  lib=link(n,oo)
  fs.append([f(lib,n,C.c_uint32,C.c_uint32) for n in ('native_linux_gcd_u32_typed_v1','native_linux_lcm_u32_typed_v1','native_linux_lcm_not_zero_u32_typed_v1')])
  oldfs.append([f(lib,n,C.c_uint64,C.c_uint64) for n in ('native_linux_gcd32_v1','native_linux_lcm32_v1','native_linux_lcm_not_zero32_v1')])
  linked.append([f(lib,n,C.c_uint64,C.c_uint64) for n in ('native_linux_gcd32_v1','native_linux_lcm32_linked_v1','native_linux_lcm_not_zero32_linked_v1')])
 for i in (0,2,3):link('missing'+str(i),obs[:i]+obs[i+1:],False)
 link('new_only',[obs[i] for i in (0,2,3,4)])
 raw=paths[-1].read_text()
 for i,(fn,oldname,want) in enumerate([('native_linux_gcd_u32_typed_v1','native_linux_gcd32_v1',6),('native_linux_lcm_u32_typed_v1','native_linux_lcm32_linked_v1',144),('native_linux_lcm_not_zero_u32_typed_v1','native_linux_lcm32_linked_v1',144)]):
  a=f'  r:u64 = call(aa,bb) {{"function":"{oldname}"}}\n  out:u32 = int.cast(r)'
  b=f'  r:u64 = call(aa,bb) {{"function":"{oldname}"}}\n  one:u64 = const() {{"value":1}}\n  r2:u64 = int.add.wrap(r,one)\n  out:u32 = int.cast(r2)'
  if i==2:a=a.replace('r:u64','nonzero_result:u64').replace('int.cast(r)','int.cast(nonzero_result)');b=b.replace('r:u64','nonzero_result:u64').replace('int.add.wrap(r,one)','int.add.wrap(nonzero_result,one)')
  assert a in raw;o=compile(raw.replace(a,b,1).encode(),'mut'+str(i));lib=link('bad'+str(i),obs[:-1]+[o]);assert f(lib,fn,C.c_uint32,C.c_uint32)(48,18)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True);assert rel.count('R_X86_64_PLT32')==3
 rng=random.Random(1074);digest=hashlib.sha256();rows=0;wraps=0;nonzero=0;lost_divisibility=0;target=[]
 edges=sorted({0,1,2,3,U,U-1,2**31-1,2**31,2**31+1}|{x for i in range(32) for x in (max(0,(1<<i)-1),1<<i,min(U,(1<<i)+1))})
 for a,b in list(itertools.product(edges,repeat=2))+[(rng.getrandbits(32),rng.getrandbits(32)) for _ in range(4096)]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1024)]:
  aa=a&U;bb=b&U;g=math.gcd(aa,bb);exact=math.lcm(aa,bb);l=exact&U;n=l or bb or aa;expected=[g,l,n]
  if aa and bb:
   nonzero+=1
   # Independently verify v2(lcm)=max(v2(a),v2(b))<32, so wrap cannot zero.
   assert exact&-exact==max(aa&-aa,bb&-bb) and l and (l&-l)==(exact&-exact)
   if exact>U:wraps+=1;lost_divisibility+=l%aa!=0 or l%bb!=0
  assert all([f(aa,bb) for f in t]==expected for t in fs)
  assert all([f(a,b) for f in t]==expected for t in oldfs+linked)
  if rows%3==0 or a==U and b==2:target.append((aa,bb,g,l,n))
  digest.update(f'{a},{b},{g},{l},{n}\n'.encode());rows+=1
 # Original unsigned width is validated on true i386, not a substituted
 # LP64 long. Preserve the exact arithmetic witness for wrap divisibility.
 assert math.lcm(U,2)&U==U-1 and (U-1)%U
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='struct row {uint32_t a,b,g,l,n;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+'U' for v in row)+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(gcd(p->a,p->b)!=p->g || lcm(p->a,p->b)!=p->l || lcm_not_zero(p->a,p->b)!=p->n){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->g','!=p->g+1U',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_gcd_blob':blob(P(sys.argv[1]).read_bytes()),'original_lcm_blob':blob(P(sys.argv[2]).read_bytes()),'original_selected_gcd_body_sha256':sha(gbody.encode()),'original_lcm_bodies_sha256':sha(lbody.encode()),'rows':rows,'nonzero_operand_lcm_wrap_nonzero_proof_rows':nonzero,'exact_lcm_over_u32_rows':wraps,'wrapped_lcm_lost_original_divisibility_rows':lost_divisibility,'witness':{'a':U,'b':2,'exact_lcm':2*U,'original_u32_lcm':U-1},'actual_plt32':3,'missing_providers':3,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'true_i386_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'typed consolidation of existing ordinary GCD/LCM u32 values. Original numeric slow selected gcd body and exact lcm/lcm_not_zero in actual i386 C, excluded conditional not compiled or evaluated. Exact old and linked native parity plus independent gcd/lcm and low-bit property, wrapped loss of mathematical divisibility explicitly retained. No state, native i386 HIA or production replacement.'},indent=2,sort_keys=True))
