#!/usr/bin/env python3
"""Original math.h div_round_up_pow2 mixed integer value projection."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,root,cc,qemu,libgcc=map(P,sys.argv[1:6]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1
def norm(k,x):
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def common(a,b):return 3 if 3 in (a,b) else 7 if 7 in (a,b) else 2 if 2 in (a,b) else 6
def model(a,b,x,y):
 ax=norm(a,x);ay=norm(b,y)
 if ay==0:return 2,0
 py=common(b,6);yy=norm(py,ay);rawd=yy-1;dec=norm(py,rawd)
 f1=py>=4 and rawd!=dec
 k=common(a,py);xx=norm(k,ax);dd=norm(k,dec);dy=norm(k,ay)
 f2=k>=4 and xx==-(1<<(8<<(k&3))>>1) and dy==-1
 flags=4*f1+8*f2
 if f2:return flags,0
 q=(abs(xx)//abs(dy))*(-1 if (xx<0)!=(dy<0) else 1)
 raw=q+bool(xx&dd);res=norm(k,raw)
 f3=k>=4 and raw!=res
 if ay>0 and (ay&(ay-1))==0 and ax>=0:
  assert res==(ax+ay-1)//ay
 return flags+16*f3,res&M

s=h.read_text();m=re.search(r"^#define DIV_ROUND_UP_POW2\(",s,re.M);assert m
out=[]
for l in s[m.start():].splitlines():
 out.append(l)
 if not l.endswith("\\"):break
macro="\n".join(out)+"\n"
base="#include <stdint.h>\n"+macro
names=[]
for a,b in itertools.product(range(8),repeat=2):
 n=f"p{a}_{b}";names.append(n)
 base+=f"uint64_t {n}(uint64_t x,uint64_t y){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;return (uint64_t)DIV_ROUND_UP_POW2(a,b);}}\n"
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_math64_div_scalar_v1.hepta','linux_div_round_up_pow2_mixed_scalar_v1.hepta']]
oldpaths=paths[:];paths[-1]=root/'validation/native-linux-div-round-up-pow2-mixed-stack-candidate-20261224/candidate.hepta';paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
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
   l=C.CDLL(str(so));return [f(l,'native_linux_div_round_up_pow2_mixed_flags_v1',4),f(l,'native_linux_div_round_up_pow2_mixed_kernel_value_v1',4)]
 oldobs=[compile(p.read_bytes(),f'old{i}') for i,p in enumerate(oldpaths)]
 fs=[link('fwd',obs),link('rev',obs[::-1]),link('old',oldobs)]
 for i in range(4):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('int.sub.wrap(yy,one)','int.add.wrap(yy,one)',(0,6,0,2**31),0,4),
 ('raw:u64 = int.add.wrap(q,increment)','raw:u64 = int.sub.wrap(q,increment)',(0,0,5,4),1,2),
 ('eight:u64 = const() {"value":8}','eight:u64 = const() {"value":16}',(6,6,2**31,M),0,8),('branch bad refuse() valid_div(ck,xx,dd,divisor)','branch bad valid_div(ck,xx,dd,divisor) refuse()',(0,0,5,4),1,2)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw
  pair=link('mut'+str(i),obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mutobj'+str(i))]);assert pair[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==7 and all(plt.values())
 rng=random.Random(1281);digest=hashlib.sha256();counts={};target=[];negative=0;wrap_rows=0;strict_target=[];positive_power2=0;nonnegative_ceil=0
 edges=[0,1,2,3,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**31+1,2**31+2,2**32-1,2**32,2**63-1,2**63,2**63+1,2**63+2,M-1,M]
 for i,(a,b) in enumerate(itertools.product(range(8),repeat=2)):
  cs=[f(l,names[i],2) for l in libs]
  for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(128)]):
   flag,e=model(a,b,x,y);counts[flag]=counts.get(flag,0)+1
   assert all(F(a,b,x,y)==flag and V(a,b,x,y)==e for F,V in fs),(a,b,x,y,flag,e)
   if flag&10==0:
    wrap_rows+=1
    yy=norm(b,y);xx=norm(a,x)
    if yy>0 and (yy&(yy-1))==0:
     positive_power2+=1
     if xx>=0:nonnegative_ceil+=1
    assert all(z(x,y)==e for z in cs[:2]),(a,b,x,y,e)
    if flag==0:assert cs[2](x,y)==e,(a,b,x,y,e)
    if norm(a,x)<0 or norm(b,y)<0:negative+=1
    if j%34==0:
     target.append((i,x,y,e))
     if flag==0:strict_target.append((i,x,y,e))
   digest.update(f'{a},{b},{x},{y},{flag},{e}\n'.encode())
 assert counts.get(16,0)>0 and counts.get(8,0)>0
 for F,V in fs:
  for a,b in [(8,0),(0,8),(M,0),(8,M)]:assert F(a,b,M,M)==1 and V(a,b,M,M)==0
 # Run original undefined cases only in isolated strict UBSan executables.
 ctr=[]
 for name,expr in [('zero','p0_0(9,0)'),('dminus1_32','p0_6(0,2147483648ULL)'),('dminus1_64','p0_7(0,9223372036854775808ULL)'),('sum32','p6_6(2147483649ULL,4294967295ULL)'),('sum64','p7_7(9223372036854775809ULL,18446744073709551615ULL)'),('division32','p6_6(2147483648ULL,4294967295ULL)'),('division64','p7_7(9223372036854775808ULL,18446744073709551615ULL)')]:
  cp=d/(name+'.c');cp.write_text(base+'\nint main(void){volatile uint64_t out='+expr+';return (int)out;}\n');exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  r=subprocess.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'runtime error' in r.stderr
  ctr.append({'case':name,'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1]})
 tar_head=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar_head+='typedef uint64_t(*F)(uint64_t,uint64_t);static F fn[]={'+','.join(names)+'};\n'
 def target_source(table):
  tar=tar_head+'struct row {uint32_t i; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i==0 else 'ULL') for i,v in enumerate(row))+'},\n' for row in table)+'};\n'
  tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  return tar
 prof=[]
 for n,flags in [('O0',['-O0','-fwrapv']),('O2',['-O2','-fwrapv']),('strict_O2',['-O2']),('bad',['-O2','-fwrapv'])]:
  tar=target_source(strict_target if n=='strict_O2' else target);cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'macro_sha256':sha(macro.encode()),'type_pairs':64,'strict_defined_rows':counts[0],'wrap_defined_rows':wrap_rows,'positive_power2_denominator_rows':positive_power2,'nonnegative_ceil_independent_rows':nonnegative_ceil,'flags_histogram':counts,'wrap_defined_negative_operand_rows':negative,'actual_plt32_by_import':plt,'missing_providers':4,'compiled_mutants':4,'transcript_sha256':digest.hexdigest(),'strict_original_ubsan':ctr,'actual_strict_i386_c_same_hia_rows':len(strict_target),'true_i386_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'only explicit fixed-width arithmetic values; original DIV_ROUND_UP_POW2 quotient plus boolean bit test, denominator-minus-one operates in own promoted kind; flag4 signed y-1 overflow, flag8 division UB, flag16 signed quotient+indicator overflow, flag2 zero has adapter precedence. Original positive power-of-two divisor and independent nonnegative ceiling domain separately counted; other defined values are original C observations only. Kernel -fwrapv and strict separately; no address alignment, actual kernel caller integration, or native i386 HIA.'},indent=2,sort_keys=True))
