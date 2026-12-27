#!/usr/bin/env python3
"""Original __round_mask and raw power-of-two rounding for arithmetic values."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,root,cc,qemu=map(P,sys.argv[1:5]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1
def norm(k,x):
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def common(a,b):return 3 if 3 in (a,b) else 7 if 7 in (a,b) else 2 if 2 in (a,b) else 6
def limits(k):
 w=8<<(k&3);return (-(1<<(w-1)),(1<<(w-1))-1) if k>=4 else (0,(1<<w)-1)
def model(m,a,b,x,y):
 ax=norm(a,x);ay=norm(b,y);px=common(a,6);py=common(b,6)
 xx=norm(px,ax);yy=norm(py,ay)
 rawy=yy-1;dec=norm(py,rawy)
 yov=py>=4 and rawy!=dec
 maskc=norm(a,dec);mask=norm(px,maskc)
 changed=(maskc&M)!=(dec&M);lo,hi=limits(a)
 signed_cast_outside=a>=4 and not lo<=dec<=hi
 flags=2*changed+4*yov
 if m==0:
  rawx=xx-1;nx=norm(px,rawx);xov=px>=4 and rawx!=nx
  rawsum=(nx|mask)+1;res=norm(px,rawsum);sov=px>=4 and rawsum!=res
  flags+=8*xov+16*sov
 else:res=norm(px,xx & ~mask)
 domain=ay>0 and ay&(ay-1)==0
 # Mathematical agreement is separately tested only where declared mask and
 # promoted output can represent the documented nonnegative operation.
 eligible=False
 if domain and xx>=0 and mask==ay-1:
  expected=((xx+ay-1)//ay)*ay if m==0 else (xx//ay)*ay
  l,u=limits(px)
  if l<=expected<=u and flags&28==0:
   eligible=True;assert res==expected
 return flags,res&M,domain,eligible,signed_cast_outside
src=h.read_text()
def macro(name):
 m=re.search(r"^#define "+name+r"\(",src,re.M);assert m;out=[]
 for l in src[m.start():].splitlines():
  out.append(l)
  if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
macros={n:macro(n) for n in ['__round_mask','round_up','round_down']}
base='#include <stdint.h>\n'+''.join(macros.values())
names=[]
for a,b in itertools.product(range(8),repeat=2):
 n=f"p{a}_{b}";names.append(n)
 base+=f"uint64_t {n}(uint64_t m,uint64_t x,uint64_t y){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;return m?(uint64_t)round_down(a,b):(uint64_t)round_up(a,b);}}\n"
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_round_power2_mixed_scalar_v1.hepta']]
oldpaths=paths[:];paths[-1]=root/'validation/native-linux-round-power2-mixed-stack-candidate-20261224/candidate.hepta';paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/'ref.c';c.write_text(base);libs=[]
 for i,flags in enumerate([['-O0','-fwrapv'],['-O2','-fwrapv'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(so)]);libs.append(C.CDLL(str(so)))
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:
   l=C.CDLL(str(so));return [f(l,'native_linux_round_power2_mixed_flags_v1',5),f(l,'native_linux_round_power2_mixed_kernel_value_v1',5)]
 oldobs=[compile(p.read_bytes(),f'old{i}') for i,p in enumerate(oldpaths)]
 fs=[link('fwd',obs),link('rev',obs[::-1]),link('old',oldobs)]
 for i in range(3):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('mask:u64 = call(px,maskcast)','mask:u64 = call(px,ydec)',(0,4,1,5,256),1,0),('raw:u64 = int.add.wrap(joined,uone)','raw:u64 = int.sub.wrap(joined,uone)',(0,0,0,5,4),1,8),('shift2:u64 = const() {"value":2}','shift2:u64 = const() {"value":3}',(1,0,6,5,2**31),0,model(1,0,6,5,2**31)[0]),('branch good compute(mode,kx,ky,x,y) refuse()','branch good refuse() compute(mode,kx,ky,x,y)',(0,0,0,5,4),1,8)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw
  pair=link('mut'+str(i),obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mutobj'+str(i))]);assert pair[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==4 and all(plt.values())
 rng=random.Random(299);digest=hashlib.sha256();counts={};target=[];strict=[];doc=0;eligible=0;conversion=0;rows=0;strictrows=0
 edges=[0,1,2,3,4,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**63-1,2**63,M-1,M]
 for i,(a,b) in enumerate(itertools.product(range(8),repeat=2)):
  cs=[f(l,names[i],3) for l in libs]
  for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(128)]):
   for m in (0,1):
    flag,e,dok,mathok,castout=model(m,a,b,x,y);counts[flag]=counts.get(flag,0)+1;rows+=1;doc+=dok;eligible+=mathok;conversion+=castout
    assert all(F(m,a,b,x,y)==flag and V(m,a,b,x,y)==e for F,V in fs),(m,a,b,x,y,flag,e)
    assert all(z(m,x,y)==e for z in cs[:2]),(m,a,b,x,y,e)
    if flag&28==0:
     strictrows+=1;assert cs[2](m,x,y)==e,(m,a,b,x,y,e)
    if j%55==0:
     target.append((i,m,x,y,e))
     if flag&28==0:strict.append((i,m,x,y,e))
    digest.update(f'{m},{a},{b},{x},{y},{flag},{e}\n'.encode())
 for F,V in fs:
  for m,a,b in [(2,0,0),(0,8,0),(0,0,8),(M,0,0)]:assert F(m,a,b,M,M)==1 and V(m,a,b,M,M)==0
 ctr=[]
 for name,expr in [('narrow_yminus1_32','p0_6(1,5,2147483648ULL)'),('narrow_yminus1_64','p0_7(1,5,9223372036854775808ULL)'),('yminus1_32','p6_6(1,5,2147483648ULL)'),('yminus1_64','p7_7(1,5,9223372036854775808ULL)'),('xminus1_32','p6_0(0,2147483648ULL,2)'),('xminus1_64','p7_0(0,9223372036854775808ULL,2)'),('sum32','p6_0(0,2147483647,2)'),('sum64','p7_0(0,9223372036854775807ULL,2)')]:
  cp=d/(name+'.c');cp.write_text(base+'\nint main(void){volatile uint64_t out='+expr+';return (int)out;}\n');exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  r=subprocess.run([str(exe)],capture_output=True,text=True)
  observed='runtime error' in r.stderr
  if not name.startswith('narrow_'):assert r.returncode!=0 and observed,(name,r.returncode,r.stderr)
  ctr.append({'case':name,'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1],'sanitizer_diagnosed':observed})
 tarhead=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tarhead+='typedef uint64_t(*F)(uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(names)+'};\n'
 def table(rows):
  tar=tarhead+'struct row {uint32_t i,m; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(row))+'},\n' for row in rows)+'};\n'
  tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->m,p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  return tar
 prof=[]
 for n,flags in [('O0',['-O0','-fwrapv']),('O2',['-O2','-fwrapv']),('strict_O2',['-O2']),('bad',['-O2','-fwrapv'])]:
  tar=table(strict if n=='strict_O2' else target);cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'macro_sha256':{n:sha(s.encode()) for n,s in macros.items()},'type_pairs':64,'rows':rows,'strict_arithmetic_defined_rows':strictrows,'flags_histogram':counts,'positive_power2_divisor_rows':doc,'independent_nonnegative_representable_math_rows':eligible,'signed_mask_cast_outside_range_rows_including_wrap':conversion,'actual_plt32_by_import':plt,'missing_providers':3,'compiled_mutants':4,'transcript_sha256':digest.hexdigest(),'strict_original_ubsan_observations':ctr,'true_i386_c_same_hia_rows':len(target),'true_i386_strict_c_same_hia_rows':len(strict),'i386_profiles':prof,'scope':'explicit fixed-width integer values, no address alignment; original y-1 in own promoted kind, cast back to x declared type, then promoted again. Flag2 changed normalized mask bits only (not all mathematical conversion changes); flag4 y-1 signed overflow, flag8 x-1 signed overflow, flag16 final +1 signed overflow. GCC signed conversion outside destination range is implementation-defined, recorded separately. Strict arithmetic-defined rows may include this GCC conversion. No actual kernel caller, native i386 HIA or replacement. The two original narrowing-mask signed-min UB controls are sanitizer-silent in the tested GCC profile; this is not proof of C-defined behavior. They remain outside strict arithmetic-defined counts. Six separate controls emitted genuine UBSan errors.'},indent=2,sort_keys=True))
