#!/usr/bin/env python3
"""Original ALIGN family selected ordinary integer expression profiles only."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,vdso,cst,root,cc,qemu,libgcc=map(P,sys.argv[1:8]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert [blob(p.read_bytes()) for p in (h,vdso,cst)]==["02dd8626b5c5aa59d2ee0b15799b6e9adb343f65","94b385ad438d3c0e1f120c89a9147cdbac1166b3","565f309b9df8b158b8c5f91ccec25b55e957480d"]
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1
def norm(k,x):
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def common(a,b):
 if 3 in (a,b):return 3
 if 7 in (a,b):return 7
 if 2 in (a,b):return 2
 return 6
def ar(k,a,b,add):
 a,b=norm(k,a),norm(k,b);x=a+b if add else a-b;v=norm(k,x);return v,2*int(k>=4 and v!=x)
def model(m,kx,ky,x,y):
 a,b=norm(kx,x),norm(ky,y);f=0
 if m==2:
  k=common(kx,ky);mk=common(ky,6);mask=norm(mk,b);xv=norm(k,a)
 else:
  if m==1:
   py=common(ky,6);yd,fy=ar(py,b,1,False);k=common(kx,py);a,fa=ar(k,a,yd,False);f=fy|fa;kx=k
  bm=norm(kx,b);f|=4*((bm&M)!=(b&M));k=common(kx,6);mk=k;xv=norm(k,a);mask,fm=ar(mk,bm,1,False);f|=fm
 if m==3:return f,int((xv&mask)==0)
 total,ft=ar(k,xv,mask,True);f|=ft;comp=norm(k,norm(mk,~mask));return f,norm(k,total&comp)&M
def macro(s,n):
 p=re.search(r"^#\s*define "+n+r"\(",s,re.M);assert p;ls=[]
 for l in s[p.start():].splitlines():
  ls.append(l)
  if not l.endswith("\\"):break
 return "\n".join(ls)+"\n"
macros=''.join(macro(cst.read_text(),n) for n in ('__ALIGN_KERNEL','__ALIGN_KERNEL_MASK'))+''.join(macro(h.read_text(),n) for n in ('ALIGN','ALIGN_DOWN','__ALIGN_MASK','IS_ALIGNED'))
base='#include <stdint.h>\n'+macros;names=[]
for kx,ky in itertools.product(range(8),repeat=2):
 n=f'f{kx}_{ky}';names.append(n);base+=f'__attribute__((noinline,noclone)) uint64_t {n}(uint64_t mode,uint64_t x,uint64_t y){{{T[kx]} a=({T[kx]})x;{T[ky]} b=({T[ky]})y;if(mode==0)return (uint64_t)ALIGN(a,b);if(mode==1)return (uint64_t)ALIGN_DOWN(a,b);if(mode==2)return (uint64_t)__ALIGN_MASK(a,b);return IS_ALIGNED(a,b);}}\n'
paths=[root/'src'/n for n in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_align_mixed_scalar_v1.hepta']]
oldpaths=paths[:];paths[-1]=root/"validation/native-linux-align-mixed-stack-candidate-20261224/candidate.hepta";paths[2]=root/"validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta"
with tempfile.TemporaryDirectory() as td:
 d=P(td);cp=d/'ref.c';cp.write_text(base);refs=[]
 for i,flags in enumerate([['-O0','-fwrapv'],['-O2','-fwrapv'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)]);refs.append(C.CDLL(str(so)))
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 def comp(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 obs=[comp(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(oo,n,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
  if ok:return f(C.CDLL(str(so)),'native_linux_align_mixed_projection_v1',6)
 oldobs=[comp(p.read_bytes(),f'old{i}') for i,p in enumerate(oldpaths)]
 fs=[link(obs,'fwd'),link(obs[::-1],'rev'),link(oldobs,'old')]
 for i in range(3):link(obs[:i]+obs[i+1:],f'missing{i}',False)
 raw=paths[-1].read_text();muts=[('cast:u64 = call(ckind,cy)','cast:u64 = call(ckind,cx)',(0,0,0,2,5,2),6),('typedcomp:u64 = call(bmk,complement)','typedcomp:u64 = call(bk,complement)',(0,2,3,2,2**32,3),0),('aligned:bool = compare.eq(bits,zz)','aligned:bool = compare.ne(bits,zz)',(0,3,3,3,8,4),1),('praw:u64 = int.sub.wrap(n1,n2)','praw:u64 = int.sub.wrap(n1,n1)',(0,1,3,3,5,2),4),('overflow:bool = compare.le(top,sign)','overflow:bool = compare.lt(sign,top)',(1,0,6,6,5,2),0)]
 for i,(a,b,args,want) in enumerate(muts):
  assert a in raw;assert link(obs[:-1]+[comp(raw.replace(a,b,1).encode(),f'mut{i}')],f'bad{i}')(*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True);assert sum('R_X86_64_PLT32' in l for l in rel.splitlines())==25
 rng=random.Random(731);edges=[0,1,2,3,4,127,128,255,256,32767,32768,65535,65536,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,M-1,M]
 rows=0;strictrows=0;hist={};digest=hashlib.sha256();target=[];strict_target=[];mathrows=0;mathdiff=0
 for i,(kx,ky) in enumerate(itertools.product(range(8),repeat=2)):
  cs=[f(l,names[i],3) for l in refs]
  for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(128)]):
   for m in range(4):
    fl,v=model(m,kx,ky,x,y);rows+=1;hist[fl]=hist.get(fl,0)+1
    assert all((f(1,m,kx,ky,x,y),f(0,m,kx,ky,x,y))==(fl,v) for f in fs),(m,kx,ky,x,y,fl,v)
    assert all(z(m,x,y)==v for z in cs[:2]),(m,kx,ky,x,y,fl,v,cs[0](m,x,y))
    if not fl&2:
     strictrows+=1;assert cs[2](m,x,y)==v
    if j%43==0:
     target.append((i,m,x,y,v))
     if not fl&2:strict_target.append((i,m,x,y,v))
    a,b=norm(kx,x),norm(ky,y)
    if a>=0 and b>0 and b&(b-1)==0 and m in (0,1,3):
     want=(a+b-1)//b*b if m==0 else a//b*b if m==1 else int(a%b==0)
     mathrows+=1;mathdiff+=v!=want
    digest.update(f'{m},{kx},{ky},{x},{y},{fl},{v}\n'.encode())
 for f0 in fs:
  assert all((f0(1,m,kx,ky,M,M),f0(0,m,kx,ky,M,M))==(1,0) for m,kx,ky in [(4,0,0),(0,8,0),(0,0,8)])
 controls=[]
 for i,(kx,ky,m,x,y) in enumerate([(6,6,0,2**31-1,2),(6,6,0,0,2**31),(6,6,1,2**31,2),(7,7,2,2**63-1,1),(6,6,3,0,2**31)]):
  assert model(m,kx,ky,x,y)[0]&2
  cp=d/f'ub{i}.c';cp.write_text(base+f'\nint main(void){{volatile uint64_t result=f{kx}_{ky}({m},{x}ULL,{y}ULL);(void)result;return 0;}}\n')
  ex=d/f'ub{i}';subprocess.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(ex)])
  a=subprocess.run([str(ex)],capture_output=True,text=True);diagnosed='runtime error' in a.stderr;assert bool(a.returncode)==diagnosed;(controls.append({'case':[kx,ky,m,x,y],'exit':a.returncode,'diagnosed':diagnosed,'diagnostic':a.stderr.split('runtime error: ')[-1].strip()}))
 assert sum(c['diagnosed'] for c in controls)>=3
 tarhead=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\ntypedef uint64_t(*F)(uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(names)+'};\n'
 def tab(rs):
  t=tarhead+'struct row {uint32_t i,m;uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(row))+'},\n' for row in rs)+'};\n'
  return t+'void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*p=rows+i;if(fn[p->i](p->m,p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for name,opt in [('O0_wrap',['-O0','-fwrapv']),('O2_wrap',['-O2','-fwrapv']),('O2_strict',['-O2']),('bad',['-O2','-fwrapv'])]:
  t=tab(strict_target if name=='O2_strict' else target);cp=d/(name+'.c');cp.write_text(t if name!='bad' else t.replace('!=p->v','!=p->v+1ULL',1));exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*opt,str(cp),str(libgcc),'-o',str(exe)])
  assert 'ELF32' in subprocess.check_output(['readelf','-h',str(exe)],text=True)
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(name=='bad');prof.append({'name':name,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'original_blobs':{p.name:blob(p.read_bytes()) for p in (h,vdso,cst)},'source_blobs':{str(p.relative_to(root)):blob(p.read_bytes()) for p in paths},'objects':{str(p.relative_to(root)):sha(o.read_bytes()) for p,o in zip(paths,obs)},'rows':rows,'strict_arithmetic_defined_rows':strictrows,'flags_histogram':hist,'documented_power2_positive_rows':mathrows,'raw_vs_mathematical_discrepancy_rows':mathdiff,'strict_actual_UBSan_controls':controls,'actual_i386_rows':len(target),'actual_i386_strict_rows':len(strict_target),'i386_profiles':prof,'compiled_mutants':len(muts),'missing_providers':3,'actual_plt32_sites':25,'transcript_sha256':digest.hexdigest(),'scope':'Exact original numeric ALIGN, ALIGN_DOWN, __ALIGN_MASK, IS_ALIGNED 64 pairs explicit fixed-width types. Original cast-before-sub and ALIGN_DOWN result-type rules, complement at mask own promoted width. Flag1 invalid selector/type,2 signed arithmetic overflow (retain original GCC -fwrapv profile),4 normalized mask cast changes original raw bits including GCC implementation-defined signed narrowing. Strict arithmetic-defined comparisons not claim portable signed conversion. Original ALIGN_DOWN cancels some overflow subexpressions in GCC with sanitizer-silent witness, not claimed strict-defined. Original actual i386 C, no pointer macros/PTR_ALIGN, address, allocator, vDSO runtime, device or kernel state.'},indent=2,sort_keys=True))
