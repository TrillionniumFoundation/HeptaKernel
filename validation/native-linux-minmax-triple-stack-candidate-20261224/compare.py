#!/usr/bin/env python3
"""Original min3/max3/clamp explicit compiler-proof numeric projection."""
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
def common(a,b):return 3 if 3 in (a,b) else 7 if 7 in (a,b) else 2 if 2 in (a,b) else 6
def tc(k,p=False):return 3 if k in (0,1,8) or k>=4 and p else 1 if k<4 else 2
def pairflag(a,b,p,x,y):
 if (p&1 and x<0) or (p&2 and y<0):return 8
 return 0 if tc(a,bool(p&1))&tc(b,bool(p&2)) else 2
def less(a,b,x,y):
 k=common(a,b);return norm(k,x)<norm(k,y)
def choose(m,a,b,x,y):
 k=common(a,b);xx=norm(k,x);yy=norm(k,y)
 return min(xx,yy) if m==0 else max(xx,yy)
def model(m,a,b,c,p,x,y,z):
 xx=norm(a,x);yy=norm(b,y);zz=norm(c,z)
 f=pairflag(a,b,p&3,xx,yy)|pairflag(b,c,(p>>1)&3,yy,zz)|pairflag(a,c,(p&1)|((p>>1)&2),xx,zz)
 if p&8:
  if m!=2:return 1,0
  f|=4 if less(c,b,zz,yy) else 8
 if f:return f,0
 if m<2:
  ik=common(b,c);inner=choose(m,b,c,yy,zz);r=choose(m,a,ik,xx,inner)
 else:
  k=common(common(a,b),c);r=norm(k,zz if not less(a,c,xx,zz) else yy if not less(b,a,yy,xx) else xx)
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
for uk,lo,hi,form in itertools.product((2,3),range(4,8),range(4,8),('literal','range')):
 name=f'p{uk}_{lo}_{hi}_{form}';named.append((name,uk,lo,hi,form))
 ll=f'({T[lo]})1' if form=='literal' else f'({T[lo]})(y&127)'
 rr=f'({T[hi]})17' if form=='literal' else f'({T[hi]})(z&127)'
 base+=f'__attribute__((noinline,noclone)) uint64_t {name}(uint64_t m,uint64_t x,uint64_t y,uint64_t z){{{T[uk]} v=({T[uk]})x;if(m==0)return (uint64_t)min3(v,{ll},{rr});if(m==1)return (uint64_t)max3(v,{ll},{rr});return (uint64_t)clamp(v,{ll},{rr});}}\n'
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_minmax_mixed_scalar_v1.hepta','linux_minmax_proven_triple_scalar_v1.hepta']]
paths[-1]=root/'validation/native-linux-minmax-triple-stack-candidate-20261224/candidate.hepta'
paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir();(d/'minmax.h').write_bytes(h.read_bytes())
 (d/'linux/compiler.h').write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
 (d/'linux/types.h').write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n");(d/'linux/const.h').write_text("")
 (d/'linux/build_bug.h').write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
 def cso(code,n,flags):
  p=d/(n+'.c');p.write_text(code);so=d/(n+'.so');subprocess.check_call(['gcc','-std=gnu2x','-shared','-fPIC','-I',str(d),*flags,str(p),'-o',str(so)]);return C.CDLL(str(so))
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 libs=[cso(base,'literal_O2',['-O2']),cso(base,'literal_UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]
 inv=cso(prefix+'uint64_t inv(uint64_t x){int32_t v=(int32_t)x;return (uint64_t)clamp(v,9,2);}\n','inverted_O0',['-O0'])
 invf=f(inv,'inv',1);gates=[]
 def gate(name,code,expected):
  p=d/'gate.c';p.write_text(prefix+code);row={'case':name,'profiles':[]}
  for opt,want in zip(('-O0','-O2'),expected):
   r=subprocess.run(['gcc','-std=gnu2x',opt,'-I',str(d),'-c',str(p),'-o',str(d/'gate.o')],capture_output=True,text=True)
   assert (r.returncode==0)==want,(name,opt,r.stderr)
   if not want:assert 'signedness error' in r.stderr or 'greater than high limit' in r.stderr
   row['profiles'].append({'opt':opt,'accepted':r.returncode==0,'signedness_error':'signedness error' in r.stderr,'inverted_clamp_error':'greater than high limit' in r.stderr})
  gates.append(row)
 for name in ('min3','max3','clamp'):
  gate(name+'_positive',f'uint64_t z(uint64_t x){{return {name}(x,(int32_t)1,(int64_t)17);}}',(False,True))
  gate(name+'_negative',f'uint64_t z(uint64_t x){{return {name}(x,(int32_t)-1,(int64_t)17);}}',(False,False))
  gate(name+'_range',f'uint64_t z(uint64_t x,int y,int z){{return {name}(x,y&127,z&127);}}',(False,True))
 gate('inverted_signed_constant','int z(int x){return clamp(x,9,2);}',(True,False))
 gate('inverted_unsigned_mixed_constant','uint64_t z(uint64_t x){return clamp(x,(int32_t)9,(int64_t)2);}',(False,False))
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return C.CDLL(str(so))
 dlls=[link('fwd',obs),link('rev',obs[::-1])]
 fs=[[f(l,'native_linux_minmax_proven_triple_flags_v1',6),f(l,'native_linux_minmax_proven_triple_value_v1',6)] for l in dlls]
 olds=[[f(l,'native_linux_minmax_mixed_flags_v1',4),f(l,'native_linux_minmax_mixed_value_v1',5)] for l in dlls]
 for i in (0,1,2):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('branch reversed done(accept) done(contradiction)','branch reversed done(contradiction) done(accept)',(2,0,8,4,9,2),0,4),('branch lesshi lower(ml,ax,ay,fk) final(fk,az)','branch lesshi final(fk,az) lower(ml,ax,ay,fk)',(2,0,0,7,2,6),1,6),('ppc:u64 = bit.and(pp,pfour)','ppc:u64 = bit.and(pp,one)',(0,2|(2<<4)|(6<<8),4,5,10,17),0,0)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw;oo=obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mut'+str(i))]
  l=link('bad'+str(i),oo);sym=['native_linux_minmax_proven_triple_flags_v1','native_linux_minmax_proven_triple_value_v1'][idx];assert f(l,sym,6)(*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==2 and all(plt.values())
 rng=random.Random(422);digest=hashlib.sha256();counts={};rows=0;variable=0;newly=0;literalrows=0;inverted=0;target=[]
 cases=[(0,1,2),(1,9,2),(M,255,0),(2**63,2**31,2**32-1),(127,128,M),(255,65535,32768)]
 for a,b,c in itertools.product(range(9),repeat=3):
  code=a|(b<<4)|(c<<8)
  for x,y,z in cases+[(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(6)]:
   for m in (0,1,2):
    for proof in range(16 if m==2 else 8):
     flag,e=model(m,a,b,c,proof,x,y,z);counts[flag]=counts.get(flag,0)+1;rows+=1
     assert all(F(m,code,proof,x,y,z)==flag and V(m,code,proof,x,y,z)==e for F,V in fs),(m,a,b,c,proof,x,y,z,flag,e)
     if proof==0:
      variable+=1;assert all(F(m+2,a,b,c)==flag and V(m+2,code,x,y,z)==e for F,V in olds)
     elif flag==0 and model(m,a,b,c,0,x,y,z)[0]==2:newly+=1
     digest.update(f'{m},{a},{b},{c},{proof},{x},{y},{z},{flag},{e}\n'.encode())
 for i,(name,uk,lo,hi,form) in enumerate(named):
  cs=[f(l,name,4) for l in libs];code=uk|(lo<<4)|(hi<<8)
  for j,(x,y,z) in enumerate(cases+[(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64)) for _ in range(58)]):
   yy,zz=(1,17) if form=='literal' else (y&127,z&127)
   for m in (0,1,2):
    flag,e=model(m,uk,lo,hi,6,x,yy,zz);assert flag==0
    assert all(F(m,code,6,x,yy,zz)==0 and V(m,code,6,x,yy,zz)==e for F,V in fs)
    assert all(v(m,x,y,z)==e for v in cs);literalrows+=1;inverted+=m==2 and yy>zz
    if j%16==0:target.append((i,m,x,y,z,e))
 # Same actual original O0 inverse-constant clamp values accepted only in O0.
 for x in (0,1,2,3,9,17,2**31, M):
  code=6|(6<<4)|(6<<8);flag,w=model(2,6,6,6,0,x,9,2)
  assert flag==0 and invf(x)==w
  assert all(F(2,code,0,x,9,2)==0 and V(2,code,0,x,9,2)==w and F(2,code,8,x,9,2)==4 for F,V in fs)
 for F,V in fs:
  for m,code,p in [(3,0,0),(0,4096,0),(0,9,0),(0,0,16),(0,0,8)]:assert F(m,code,p,M,M,M)==1 and V(m,code,p,M,M,M)==0
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='typedef uint64_t(*F)(uint64_t,uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(n for n,*_ in named)+'};\n'
 tar+='struct row {uint32_t i,m; uint64_t x,y,z,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->m,p->x,p->y,p->z)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu2x','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{str(p.relative_to(root)):blob(p.read_bytes()) for p in paths},'objects':{str(p.relative_to(root)):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'compiler_header_blob':blob(ch.read_bytes()),'compile_gate_observations':gates,'explicit_proof_projection_rows':rows,'flags_histogram':counts,'old_variable_candidate_parity_rows':variable,'newly_admitted_value_projection_rows':newly,'actual_O2_and_UBSan_literal_and_range_rows':literalrows,'actual_dynamic_reversed_clamp_rows':inverted,'actual_O0_inverse_constant_clamp_rows':8,'actual_plt32_by_import':plt,'missing_providers':3,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'true_i386_O2_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'ordinary min3/max3/clamp explicit proof projection, not compiler proof inference. Type proof bits0..2 supplied externally; bit3 compiler-proven reversed clamp, flag4 rejects known reverse, flag8 contradiction, flag2 incompatible, flag1 bad shape. Actual variable reverse retains original high-first behavior when no static proof. Original gates observed with exact headers and error-attribute predicate shim, profile-specific. Old variable native parity retained; new typed pair-gate reuse, no real kernel caller/address/update or native i386 HIA.'},indent=2,sort_keys=True))
