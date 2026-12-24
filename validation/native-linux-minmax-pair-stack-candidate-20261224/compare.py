#!/usr/bin/env python3
"""Compiler-observed static nonnegative gates vs explicit numeric min/max proof projection."""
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
def model(m,a,b,p,x,y):
 xx=norm(a,x);yy=norm(b,y)
 if (p&1 and xx<0) or (p&2 and yy<0):return 8,0
 if tc(a,bool(p&1))&tc(b,bool(p&2))==0:return 2,0
 k=common(a,b);xx=norm(k,xx);yy=norm(k,yy)
 return 0,(min(xx,yy) if m==0 else max(xx,yy))&M
def macro(n):
 s=ch.read_text();m=re.search(r"^#define "+n+r"\(",s,re.M);assert m
 out=[]
 for l in s[m.start():].splitlines():
  out.append(l)
  if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
prefix='#include <stdint.h>\n#include <stdbool.h>\n#include "minmax.h"\n'
base=prefix;named=[]
# Actual signed literal and range-proven variable vs wide unsigned runtime.
for sk,uk,rev in itertools.product(range(4,8),(2,3),range(2)):
 w=8<<(sk&3)
 for form,sv in [('zero',0),('one',1),('max',(1<<(w-1))-1),('range',None)]:
  name=f'p{sk}_{uk}_{rev}_{form}';named.append((name,sk,uk,rev,form,sv))
  signedexpr=f'({T[sk]})(x&127)' if sv is None else f'({T[sk]}){sv}ULL'
  # The variable signed operand in range case has proven nonnegative range,
  # other cases are literal values. unsigned variable comes from y.
  ea,eb=(f'u',signedexpr) if rev else (signedexpr,'u')
  base+=f'__attribute__((noinline,noclone)) uint64_t {name}(uint64_t m,uint64_t x,uint64_t y){{{T[uk]} u=({T[uk]})y;return m?(uint64_t)max({ea},{eb}):(uint64_t)min({ea},{eb});}}\n'
maskbase=prefix
maskcases=[]
for kind in range(9):
 for raw in (0,1,127,128,255,2**31,2**63,M):
  name=f'm{kind}_{len(maskcases)}';maskcases.append((name,kind,raw))
  maskbase+=f'uint64_t {name}(void){{auto value=({T[kind]}){raw}ULL;return __sign_use(value);}}\n'
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_minmax_mixed_scalar_v1.hepta','linux_minmax_proven_pair_scalar_v1.hepta']]
paths[-1]=root/'validation/native-linux-minmax-pair-stack-candidate-20261224/candidate.hepta'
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
 masklibs=[cso(maskbase,'mask_O0',['-O0']),cso(maskbase,'mask_O2',['-O2'])]
 masks=[]
 for name,k,raw in maskcases:
  v0=f(masklibs[0],name,0)();v2=f(masklibs[1],name,0)()
  assert v0==tc(k) and v2==tc(k, norm(k,raw)>=0),(name,k,raw,v0,v2)
  masks.append((k,raw,v0,v2))
 # Original compile observations are profile-specific. The error-attribute
 # shim is the same predicate semantics as prior tests, not full kernel build.
 gates=[]
 def gate(name,code,expected):
  p=d/'gate.c';p.write_text(prefix+code)
  row={'case':name,'profiles':[]}
  for opt,want in zip(('-O0','-O2'),expected):
   r=subprocess.run(['gcc','-std=gnu2x',opt,'-I',str(d),'-c',str(p),'-o',str(d/'gate.o')],capture_output=True,text=True)
   assert (r.returncode==0)==want,(name,opt,r.stderr)
   if not want:assert 'signedness error' in r.stderr or 'greater than high limit' in r.stderr
   row['profiles'].append({'opt':opt,'accepted':r.returncode==0,'signedness_error':'signedness error' in r.stderr,'inverted_clamp_error':'greater than high limit' in r.stderr})
  gates.append(row)
 for sk,uk,rev in itertools.product(range(4,8),(2,3),range(2)):
  sT,uT=T[sk],T[uk]
  for form,ex,expected in [('literal_pos',f'({sT})17',(False,True)),('literal_neg',f'({sT})-1',(False,False)),('variable',f'sv',(False,False)),('range',f'({sT})(sv&127)',(False,True))]:
   ea,eb=('uv',ex) if rev else (ex,'uv')
   gate(f'{sk}-{uk}-{rev}-{form}',f'uint64_t z({sT} sv,{uT} uv){{return min({ea},{eb});}}',expected)
  gate(f'{sk}-{uk}-{rev}-unsigned_literal',f'uint64_t z({sT} sv){{return min(sv,({uT})17);}}',(False,False))
 gate('inverted_clamp','int z(int x){return clamp(x,9,2);}',(True,False))
 gate('narrow_unsigned','int z(int x){return min(x,(uint16_t)17);}',(True,True))
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return C.CDLL(str(so))
 dlls=[link('fwd',obs),link('rev',obs[::-1])]
 fs=[[f(l,'native_linux_minmax_proven_pair_flags_v1',6),f(l,'native_linux_minmax_proven_pair_value_v1',6)] for l in dlls]
 olds=[[f(l,'native_linux_minmax_mixed_flags_v1',4),f(l,'native_linux_minmax_mixed_value_v1',5)] for l in dlls]
 for i in range(3):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('branch sp bothcase() signedcase()','branch sp signedcase() bothcase()',(0,6,2,1,17,20),0,0),('branch pbad invalidproof() compatibility(va,vb,ap,bp)','branch pbad compatibility(va,vb,ap,bp) compatibility(va,vb,ap,bp)',(0,6,2,1,M,20),0,8),('branch pm minimum(pl,px,py) maximum(pl,px,py)','branch pm maximum(pl,px,py) minimum(pl,px,py)',(0,6,2,1,17,20),1,17)]
 # Mutant 2 retains all blocks reachable while deliberately ignoring a negative proof.
 mutations[1]=('abad:bool = bool.and(ap,na)','abad:bool = bool.and(ap,nb)',(0,6,2,1,M,20),0,8)
 for i,(a,b,args,idx,want) in enumerate(mutations):
  oo=obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mut'+str(i))]
  l=link('bad'+str(i),oo);sym=['native_linux_minmax_proven_pair_flags_v1','native_linux_minmax_proven_pair_value_v1'][idx];assert f(l,sym,6)(*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==3 and all(plt.values())
 rng=random.Random(129);digest=hashlib.sha256();counts={};rows=0;variable=0;newly=0;literalrows=0;target=[]
 grid=[0,1,127,128,255,2**31-1,2**31,2**32-1,2**63,M]
 for a,b in itertools.product(range(9),repeat=2):
  for x,y in list(itertools.product(grid,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(16)]:
   for mode,proof in itertools.product(range(2),range(4)):
    flag,e=model(mode,a,b,proof,x,y);counts[flag]=counts.get(flag,0)+1;rows+=1
    assert all(F(mode,a,b,proof,x,y)==flag and V(mode,a,b,proof,x,y)==e for F,V in fs)
    if proof==0:
     variable+=1;assert all(F(mode,a,b,0)==flag and V(mode,a|(b<<4),x,y,0)==e for F,V in olds)
    elif flag==0 and model(mode,a,b,0,x,y)[0]==2:newly+=1
    digest.update(f'{mode},{a},{b},{proof},{x},{y},{flag},{e}\n'.encode())
 for i,(name,sk,uk,rev,form,sv) in enumerate(named):
  cs=[f(l,name,3) for l in libs]
  for j,(x,y) in enumerate(list(itertools.product(grid,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(12)]):
   a,b,p,xx,yy=(uk,sk,2,y,x&127 if sv is None else sv) if rev else (sk,uk,1,x&127 if sv is None else sv,y)
   for m in (0,1):
    flag,e=model(m,a,b,p,xx,yy);assert flag==0
    assert all(F(m,a,b,p,xx,yy)==0 and V(m,a,b,p,xx,yy)==e for F,V in fs)
    assert all(z(m,x,y)==e for z in cs)
    literalrows+=1
    if j%26==0:target.append((i,m,x,y,e))
 for F,V in fs:
  for m,a,b,p in [(2,0,0,0),(0,9,0,0),(0,0,9,0),(0,0,0,4)]:assert F(m,a,b,p,M,M)==1 and V(m,a,b,p,M,M)==0
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='typedef uint64_t(*F)(uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(n for n,*_ in named)+'};\n'
 tar+='struct row {uint32_t i,m; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->m,p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu2x','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'compiler_header_blob':blob(ch.read_bytes()),'original_mask_observations_kind_bits_O0_O2':masks,'compile_gate_observations':gates,'explicit_proof_projection_rows':rows,'flags_histogram':counts,'old_variable_candidate_parity_rows':variable,'newly_admitted_value_projection_rows':newly,'actual_O2_and_UBSan_literal_and_range_rows':literalrows,'actual_plt32_by_import':plt,'missing_providers':3,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'true_i386_O2_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'ordinary min/max pair value projection only. Proof bits explicitly supplied, not inferred from runtime bits; negative signed value contradicting proof produces flag8, incompatible type gate flag2, invalid input flag1. Compiler gates exact original headers with previously qualified error-attribute predicate shim; O0/O2 differences observed, not full compile-time inference. Inverted clamp observed compile gate only, not new HIA candidate. No pointer, real state, native i386 HIA or production replacement.'},indent=2,sort_keys=True))
