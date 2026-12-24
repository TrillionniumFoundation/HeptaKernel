#!/usr/bin/env python3
"""Literal/dynamic original roundup/down_pow_of_two width and C-defined boundary."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,fls,root,cc,qemu=map(P,sys.argv[1:6]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="e17ceb32e0c97a02aa47de9d0142d9ea5b63bba6"
assert blob(fls.read_bytes())=="f64c03a973f19778d7dfe33166de4872fdf054fc"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool"];M=2**64-1;U=2**32-1
def norm(k,x):
 if k==8:return int(bool(x))
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def prom(k):return k if k in (2,3,6,7) else 6
def model(op,profile,mode,k,x):
 v=norm(k,x);width=32 if profile else 64;flag=32*(v<0)
 if mode==0:
  u=v&((1<<width)-1);flag+=16*(profile and u!=(v&M))+8*(u==0)
  if u==0 or op==0 and u>1<<(width-1):return flag+4,0
  exp=(u-1).bit_length() if op==0 else u.bit_length()-1
 else:
  flag+=8*(v==0)
  if op==0:
   if v==1:exp=0
   else:
    pk=prom(k);raw=norm(pk,v)-1;dec=norm(pk,raw);flag+=2*(pk>=4 and raw!=dec)
    exp=1 if dec<2 else dec.bit_length()
  else:exp=0 if v<2 else v.bit_length()-1
 if not 0<=exp<width:return flag+4,0
 return flag,1<<exp
prefix='#include <stdint.h>\n#include <stdbool.h>\n#include "log2.h"\n'
base=prefix
for i,t in enumerate(T):
 base+=f'uint64_t d{i}(uint64_t op,uint64_t x){{volatile {t} a=({t})x;return op?rounddown_pow_of_two(a):roundup_pow_of_two(a);}}\n'
edges=sorted({0,1,2,3,M,M-1,2**31,2**32,2**63}|{v for i in range(64) for v in (max(0,(1<<i)-1),1<<i,min(M,(1<<i)+1))})
litbase=['',''];wrapfuncs=['',''];wrap_assert=['',''];strictcount=[0,0];wrapexpected=[[],[]];literal_zero_defined=[0,0];maxwrap=[]
for p in range(2):
 for k,t in enumerate(T):
  for x in edges:
   for op,name in enumerate(('roundup_pow_of_two','rounddown_pow_of_two')):
    flag,e=model(op,p,1,k,x);assert not flag&1
    if flag&4:continue
    st=f'_Static_assert({name}(({t}){x}ULL)=={e}ULL,"{name}_{k}_{x}");\n'
    if flag&2:
     i=len(wrapexpected[p]);wrapexpected[p].append(e)
     wrapfuncs[p]+=f'uint64_t w{i}(void){{return {name}(({t}){x}ULL);}}\n';wrap_assert[p]+=st
    else:
     litbase[p]+=st;strictcount[p]+=1;literal_zero_defined[p]+=bool(flag&8)
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta']]+[fls]+[root/'src'/x for x in ['linux_log2_values_scalar_v1.hepta','linux_log2_32_values_scalar_v1.hepta','linux_ilog2_typed_projection_v1.hepta','linux_log2_round_power_typed_v1.hepta']]
oldpaths=paths[:];paths=paths[:4]+[root/'validation/native-linux-log2-round-power-stack-v2-20261224/candidate.hepta'];paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
v1paths=oldpaths[:-1]+[root/'validation/native-linux-log2-round-power-stack-candidate-20261224/candidate.hepta']
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir();(d/'log2.h').write_bytes(h.read_bytes())
 (d/'linux/types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n#ifndef __attribute_const__\n#define __attribute_const__ __attribute__((const))\n#endif\n')
 (d/'linux/bitops.h').write_text('#include <linux/types.h>\nstatic inline int fls(u32 x){return x?32-__builtin_clz(x):0;}\nstatic inline int fls64(u64 x){return x?64-__builtin_clzll(x):0;}\n#define fls_long(x) (__SIZEOF_LONG__==4?fls((u32)(x)):fls64((u64)(x)))\n')
 def cso(n,flags,wrap=False):
  p=d/(n+'.c');p.write_text(base+litbase[0]+(wrapfuncs[0] if wrap else ''));so=d/(n+'.so')
  subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC','-I',str(d),*flags,str(p),'-o',str(so)]);return C.CDLL(str(so))
 libs=[cso('O0',['-O0']),cso('O2',['-O2']),cso('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),cso('wrap_O0',['-O0','-fwrapv'],True),cso('wrap_O2',['-O2','-fwrapv'],True)]
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 wrapobs=[]
 for i,e in enumerate(wrapexpected[0]):
  vals=[f(l,'w'+str(i),0)() for l in libs[-2:]];assert vals==[e,e],(i,vals,e);wrapobs.append({'case':i,'expected':e,'host_wrap_O0_O2':vals})
 compilecontrols=[]
 for p in range(2):
  opts=[] if p==0 else ['-m32','-ffreestanding']
  cp=d/'wrap_static.c';cp.write_text(prefix+wrap_assert[p])
  r=subprocess.run(['gcc','-std=gnu11','-I',str(d),*opts,'-fwrapv','-O2','-c',str(cp),'-o',str(d/'wrap_static.o')],capture_output=True,text=True)
  # GCC may accept representable -fwrapv shifts as an executable value but
  # this is not automatically a constant expression: record actual outcome.
  compilecontrols.append({'case':'wrap_static','profile':p,'assertions':len(wrapexpected[p]),'accepted':r.returncode==0,'not_constant':'not constant' in r.stderr})
  for label,code in [('wide_up','uint64_t z(void){return roundup_pow_of_two(UINT64_MAX);}'),('wide_down','uint64_t z(void){return rounddown_pow_of_two(4294967296ULL);}')] if p else [('wide_up','uint64_t z(void){return roundup_pow_of_two(UINT64_MAX);}')]:
   cp=d/'shift.c';cp.write_text(prefix+code);r=subprocess.run(['gcc','-std=gnu11','-I',str(d),*opts,'-Werror=shift-count-overflow','-c',str(cp),'-o',str(d/'shift.o')],capture_output=True,text=True);assert r.returncode!=0 and 'shift count' in r.stderr
   compilecontrols.append({'case':label,'profile':p,'rejected':True})
 ub=[]
 for name,expr in [('zero_up','d3(0,0)'),('zero_down','d3(1,0)'),('too_big_up','d3(0,9223372036854775809ULL)')]:
  cp=d/(name+'.c');cp.write_text(base+'\nint main(void){volatile uint64_t out='+expr+';return (int)out;}\n');exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-O0','-I',str(d),'-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  r=subprocess.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'runtime error' in r.stderr
  ub.append({'case':name,'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1]})
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[3].read_bytes())=='940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'
 assert sha(obs[2].read_bytes())=='7c659d818ea188a1ccca8e0d91d5c4c6e8d1deacec549b2afe13dc156a4ced0f'
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:
   l=C.CDLL(str(so));return [f(l,'native_linux_log2_round_power_typed_flags_v1',5),f(l,'native_linux_log2_round_power_typed_kernel_value_v1',5)]
 oldobs=[compile(p.read_bytes(),f'old{i}') for i,p in enumerate(oldpaths)]
 v1obs=oldobs[:-1]+[compile(v1paths[-1].read_bytes(),'v1last')]
 fs=[link('fwd',obs),link('rev',obs[::-1]),link('old',oldobs),link('v1',v1obs)]
 for i in range(4):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('lup:bool = compare.eq(lo,zero4)','lup:bool = compare.ne(lo,zero4)',(0,0,1,2,3),1,4),('big:bool = compare.lt(rnt,rnn)','big:bool = compare.le(rnt,rnn)',(0,0,0,3,2**63),0,0),('branch wide dynrange(ro,rp,rn) narrow(ro,rp,rn)','branch wide narrow(ro,rp,rn) dynrange(ro,rp,rn)',(0,1,0,3,2**32+1),1,1),('high:bool = compare.le(top2,dval)','high:bool = compare.lt(top2,dval)',(0,1,1,3,2**31+1),0,4),('over32:bool = bool.and(k32,n32)','over32:bool = bool.or(k32,n32)',(0,0,1,6,3),0,0)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw;oo=obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mut'+str(i))];assert link('bad'+str(i),oo)[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==5 and all(plt.values())
 rng=random.Random(136);digest=hashlib.sha256();rows=0;hostdyn=0;target=[];litrows=0;counts={};doczero=0;shift_refusal=0
 for k in range(9):
  dyn=[f(l,'d'+str(k),2) for l in libs]
  for j,x in enumerate(edges+[rng.getrandbits(64) for _ in range(128)]):
   for op,p,m in itertools.product(range(2),repeat=3):
    flag,e=model(op,p,m,k,x);rows+=1;counts[flag]=counts.get(flag,0)+1
    assert all(F(op,p,m,k,x)==flag and V(op,p,m,k,x)==e for F,V in fs),(op,p,m,k,x,flag,e)
    shift_refusal+=bool(flag&4)
    doczero+=bool(flag&8) and not flag&4
    if m==0 and flag&4==0:
     if p==0:hostdyn+=1;assert all(v(op,x)==e for v in dyn)
     elif j%24==0:target.append((k,op,x,e))
    elif m==1 and j<len(edges) and flag&6==0:litrows+=1
    digest.update(f'{op},{p},{m},{k},{x},{flag},{e}\n'.encode())
 for F,V in fs:
  for op,p,m,k in [(2,0,0,0),(0,2,0,0),(0,0,2,0),(0,0,0,9)]:assert F(op,p,m,k,0)==1 and V(op,p,m,k,0)==0
 # Documented zero vs C-defined constant: signed zero up2, unsigned32
 # zero on LP64 up2^32, literal downzero1, dynamic zero shift refusal.
 witness=[(0,0,1,6,0,8,2),(0,0,1,2,0,8,2**32),(1,0,1,2,0,8,1),(0,0,0,2,0,12,0)]
 for op,p,m,k,x,flag,e in witness:assert model(op,p,m,k,x)==(flag,e) and all(F(op,p,m,k,x)==flag and V(op,p,m,k,x)==e for F,V in fs)
 def table(rows,wrap):
  tar=base+litbase[1]+(wrapfuncs[1] if wrap else '')+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
  tar+='typedef uint64_t(*F)(uint64_t,uint64_t);static F fn[]={'+','.join('d'+str(i) for i in range(9))+'};\n'
  tar+='struct row {uint32_t k,op; uint64_t x,v;};static const struct row rows[]={\n'+''.join('{'+str(k)+'U,'+str(op)+'U,'+str(x)+'ULL,'+str(v)+'ULL},\n' for k,op,x,v in rows)+'};\n'
  checks=''.join(f'if(w{i}()!={e}ULL)status=1;' for i,e in enumerate(wrapexpected[1])) if wrap else ''
  tar+='void _start(void){unsigned status=0;'+checks+'for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->k](p->op,p->x)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  return tar
 prof=[]
 for n,flags,wrap in [('O0',['-O0'],False),('O2',['-O2'],False),('wrap_O2',['-O2','-fwrapv'],True),('bad',['-O2'],False)]:
  tar=table(target,wrap);cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc,'literal_assertions':strictcount[1],'executable_wrap_checks':len(wrapexpected[1]) if wrap else 0})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'rows':rows,'flags_histogram':counts,'shift_refusal_rows':shift_refusal,'documented_zero_but_defined_projection_rows':doczero,'actual_host_dynamic_defined_rows_per_C_profile':hostdyn,'literal_HIA_static_rows_across_widths':litrows,'strict_literal_assertions_by_profile':strictcount,'literal_documented_zero_but_C_defined_assertions_by_profile':literal_zero_defined,'executable_wrap_literal_observations':wrapobs,'original_compile_controls':compilecontrols,'strict_original_dynamic_ubsan_controls':ub,'explicit_zero_witnesses':witness,'actual_plt32_by_import':plt,'missing_providers':4,'compiled_mutants':5,'transcript_sha256':digest.hexdigest(),'true_i386_dynamic_same_hia_rows':len(target),'i386_profiles':prof,'scope':'original roundup/down_pow_of_two explicit compiler literal/dynamic and unsigned-long profile numeric projection. Flag2 signed literal n-1 overflow, flag4 shift count undefined refused, flag8 documented zero (some literal cases C-defined), flag16 dynamic lower32 conversion changed normalized bits, flag32 declared signed-negative outside unsigned intended domain, flag1 invalid shape. Signed wrap execution kept separately; no runtime proof inference, actual address alignment, kernel state or native i386 HIA.'},indent=2,sort_keys=True))
