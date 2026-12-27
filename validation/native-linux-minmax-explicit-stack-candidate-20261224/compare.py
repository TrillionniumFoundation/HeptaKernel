#!/usr/bin/env python3
"""Mixed declared input types into explicit min_t/max_t/clamp_t/clamp_val."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,ch,root,cc,qemu=map(P,sys.argv[1:6]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="a0158db54a04117d2ce8a72f22dafc4df8299c3a"
assert blob(ch.read_bytes())=="cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool"];M=2**64-1
def norm(k,x):
 if k==8:return int(bool(x))
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def model(m,a,b,c,k,p,x,y,z):
 if m==3 and k!=a:return 1,0
 xx,yy,zz=(norm(k,norm(t,v)) for t,v in zip((a,b,c),(x,y,z)))
 if p:
  if m<2:return 1,0
  return (4 if yy>zz else 8),0
 r=min(xx,yy) if m==0 else max(xx,yy) if m==1 else zz if xx>=zz else yy if xx<=yy else xx
 return 0,r&M
def macro(n):
 s=ch.read_text();m=re.search(r"^#define "+n+r"\(",s,re.M);assert m
 out=[]
 for l in s[m.start():].splitlines():
  out.append(l)
  if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
prefix='#include <stdint.h>\n#include <stdbool.h>\n#include "minmax.h"\n'
base=prefix;named=[]
for a,b,k in itertools.product(range(9),repeat=3):
 c=(a+2*b+3*k)%9;n=f'p{a}_{b}_{k}';named.append((n,a,b,c,k))
 base+=f'__attribute__((noinline,noclone)) uint64_t {n}(uint64_t m,uint64_t x,uint64_t y,uint64_t z){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;{T[c]} c=({T[c]})z;if(m==0)return (uint64_t)min_t({T[k]},a,b);if(m==1)return (uint64_t)max_t({T[k]},a,b);if(m==2)return (uint64_t)clamp_t({T[k]},a,b,c);return (uint64_t)clamp_val(a,b,c);}}\n'
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_minmax_values_linked_v1.hepta','linux_minmax_explicit_type_scalar_v1.hepta']]
paths[-1]=root/'validation/native-linux-minmax-explicit-stack-candidate-20261224/candidate.hepta'
paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir();(d/'minmax.h').write_bytes(h.read_bytes())
 (d/'linux/compiler.h').write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
 (d/'linux/types.h').write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n");(d/'linux/const.h').write_text("")
 (d/'linux/build_bug.h').write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,__UNIQUE_ID(local_bug_))\n".replace("BUG_I(c,m,__UNIQUE_ID(local_bug_))","BUG_I(c,m,id)")+"#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
 def cso(code,n,flags):
  p=d/(n+'.c');p.write_text(code);so=d/(n+'.so');subprocess.check_call(['gcc','-std=gnu2x','-shared','-fPIC','-I',str(d),*flags,str(p),'-o',str(so)]);return C.CDLL(str(so))
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 libs=[cso(base,'O0',['-O0']),cso(base,'O2',['-O2']),cso(base,'UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]
 gates=[];invcode=prefix
 for name,snippet,ok in [('u8_inverse','uint64_t z(uint64_t x){return clamp_t(uint8_t,x,-1,2);}',(True,False)),('i8_converted_not_inverse','uint64_t z(uint64_t x){return clamp_t(int8_t,x,255,0);}',(True,True)),('clamp_val_u8_inverse','uint64_t z(uint8_t x){return clamp_val(x,-1,2);}',(True,False)),('bool_inverse','uint64_t z(uint64_t x){return clamp_t(_Bool,x,2,0);}',(True,False))]:
  p=d/'gate.c';p.write_text(prefix+snippet);row={'case':name,'profiles':[]}
  for opt,want in zip(('-O0','-O2'),ok):
   r=subprocess.run(['gcc','-std=gnu2x',opt,'-I',str(d),'-c',str(p),'-o',str(d/'gate.o')],capture_output=True,text=True)
   assert (r.returncode==0)==want,(name,opt,r.stderr)
   if not want:assert 'greater than high limit' in r.stderr
   row['profiles'].append({'opt':opt,'accepted':r.returncode==0,'inverse_error':'greater than high limit' in r.stderr})
  gates.append(row)
  # use uniform wrapper ingress for exact O0 original local constant range
  if name=='clamp_val_u8_inverse':snippet='uint64_t z(uint64_t x){uint8_t v=(uint8_t)x;return clamp_val(v,-1,2);}'
  invcode+=snippet.replace(' z(',f' {name}(')+'\n'
 invlib=cso(invcode,'inverse_O0',['-O0'])
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return C.CDLL(str(so))
 dlls=[link('fwd',obs),link('rev',obs[::-1])]
 fs=[[f(l,'native_linux_minmax_explicit_type_flags_v1',6),f(l,'native_linux_minmax_explicit_type_value_v1',6)] for l in dlls]
 olds=[[f(l,'native_linux_min_t_value_linked_v1',3),f(l,'native_linux_max_t_value_linked_v1',3),f(l,'native_linux_clamp_t_value_linked_v1',4)] for l in dlls]
 for i in range(3):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 link('candidate_alone',[obs[-1]],True)
 raw=paths[-1].read_text()
 mutations=[('aa:u64 = call(ka,cx)','aa:u64 = call(kd,cx)',(0,4|(0<<4)|(0<<8)|(7<<12),0,255,3,0),1,M),('branch below lower(ck,cv,cl) done(ch)','branch below lower(ck,cv,ch) done(cl)',(2,0,0,7,2,9),1,7),('branch reversed done(four2) done(eight2)','branch reversed done(eight2) done(four2)',(2,0,1,5,9,2),0,4)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw;oo=obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mut'+str(i))]
  l=link('bad'+str(i),oo);sym=['native_linux_minmax_explicit_type_flags_v1','native_linux_minmax_explicit_type_value_v1'][idx];assert f(l,sym,6)(*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==0
 rng=random.Random(513);digest=hashlib.sha256();rows=0;proofcounts={};target=[];inverted=0
 cases=[(0,1,2),(1,9,2),(M,255,0),(2**63,2**31,2**32-1),(127,128,M),(255,65535,32768),(255,1,2),(2**32,2**63,M)]
 for i,(name,a,b,c,k0) in enumerate(named):
  cs=[f(l,name,4) for l in libs]
  for j,(x,y,z) in enumerate(cases+[(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(8)]):
   for m in range(4):
    k=a if m==3 else k0;code=a|(b<<4)|(c<<8)|(k<<12)
    flag,e=model(m,a,b,c,k,0,x,y,z);assert flag==0;rows+=1
    assert all(F(m,code,0,x,y,z)==0 and V(m,code,0,x,y,z)==e for F,V in fs)
    assert all(v(m,x,y,z)==e for v in cs)
    args=[k,norm(a,x)&M,norm(b,y)&M]+([norm(c,z)&M] if m>=2 else [])
    assert all(v[min(m,2)](*args)==e for v in olds)
    inverted+=m>=2 and norm(k,norm(b,y))>norm(k,norm(c,z))
    pf,pv=model(m,a,b,c,k,1,x,y,z);proofcounts[pf]=proofcounts.get(pf,0)+1
    assert all(F(m,code,1,x,y,z)==pf and V(m,code,1,x,y,z)==pv for F,V in fs)
    if j%8==0:target.append((i,m,x,y,z,e))
    digest.update(f'{m},{a},{b},{c},{k},{x},{y},{z},{e},{pf}\n'.encode())
 inversecases=[('u8_inverse',2,3,6,6,0,-1&M,2,True),('i8_converted_not_inverse',2,3,6,6,4,255,0,False),('clamp_val_u8_inverse',3,0,6,6,0,-1&M,2,True),('bool_inverse',2,3,6,6,8,2,0,True)]
 for name,m,a,b,c,k,y,z,expect_inv in inversecases:
  fn=f(invlib,name,1);code=a|(b<<4)|(c<<8)|(k<<12)
  for x in (0,1,2,127,128,255,2**63,M):
   flag,e=model(m,a,b,c,k,0,x,y,z);assert flag==0 and fn(x)==e
   assert all(F(m,code,0,x,y,z)==0 and V(m,code,0,x,y,z)==e and F(m,code,1,x,y,z)==(4 if expect_inv else 8) for F,V in fs)
 for F,V in fs:
  for m,code,p in [(4,0,0),(0,65536,0),(0,9,0),(2,0,2),(3,1,0)]:assert F(m,code,p,M,M,M)==1 and V(m,code,p,M,M,M)==0
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='typedef uint64_t(*F)(uint64_t,uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(n for n,*_ in named)+'};\n'
 tar+='struct row {uint32_t i,m; uint64_t x,y,z,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->m,p->x,p->y,p->z)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu2x','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'compiler_header_blob':blob(ch.read_bytes()),'compile_gate_observations':gates,'selected_type_tuples':len(named),'original_mixed_ingress_rows_each_profile':rows,'prior_typed_scalar_parity_rows_each_link':rows,'explicit_inverted_proof_histogram':proofcounts,'dynamic_reverse_rows':inverted,'actual_original_O0_constant_bound_rows':32,'actual_plt32_by_import':plt,'historical_comparison_graph_missing_providers':3,'candidate_alone_linked':True,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'true_i386_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'explicit-type min_t/max_t/clamp_t/clamp_val numeric ingress with source type conversion before destination type; selected 729 declared type tuples, fourth input type sampled deterministically not all Cartesian combinations. Bool and fixed-width GCC signed conversions included. Known reversed bound proof after destination conversion is external and rejects flag4, contradiction flag8, invalid shape flag1. Original C gate shim O0/O2 observations distinct. Existing typed numeric scalar providers reused, no full compiler inference, pointer, state, native i386 HIA or production substitution.'},indent=2,sort_keys=True))
