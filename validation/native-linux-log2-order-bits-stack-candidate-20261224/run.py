#!/usr/bin/env python3
"""Original order_base_2/bits_per literal vs unsigned-long dynamic width."""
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
 v=norm(k,x)
 if mode==0:
  u=v&(U if profile else M);flag=4*(profile==1 and u!=(v&M))
  r=max(1,u.bit_length()) if op else (u-1).bit_length() if u>1 else 0
  return flag,r
 if op:return 0,1 if v<2 else v.bit_length()
 if v in (0,1):return 0,0
 pk=prom(k);raw=norm(pk,v)-1;dec=norm(pk,raw);flag=2*(pk>=4 and raw!=dec)
 return flag,1 if dec<2 else dec.bit_length()
prefix='#include <stdint.h>\n#include <stdbool.h>\n#include "log2.h"\n'
base=prefix
for i,t in enumerate(T):
 base+=f'int d{i}(uint64_t op,uint64_t x){{volatile {t} a=({t})x;return op?bits_per(a):order_base_2(a);}}\n'
edges=sorted({0,1,2,3,M,M-1,2**31,2**32,2**63}|{v for i in range(64) for v in (max(0,(1<<i)-1),1<<i,min(M,(1<<i)+1))})
litbase='';litwrap='';wrapfuncs='';wrapexpected=[];literalcount=0;literalwrapcount=0
for k,t in enumerate(T):
 for x in edges:
  for op,name in enumerate(('order_base_2','bits_per')):
   flag,e=model(op,0,1,k,x);a=f'_Static_assert({name}(({t}){x}ULL)=={e},"{name}_{k}_{x}");\n'
   if flag&2:
    litwrap+=a;wrapfuncs+=f'int w{literalwrapcount}(void){{return {name}(({t}){x}ULL);}}\n';wrapexpected.append(e);literalwrapcount+=1
   else:litbase+=a;literalcount+=1
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta']]+[fls]+[root/'src'/x for x in ['linux_log2_values_scalar_v1.hepta','linux_log2_32_values_scalar_v1.hepta','linux_ilog2_typed_projection_v1.hepta','linux_log2_order_bits_typed_v1.hepta']]
oldpaths=paths[:];paths=paths[:4]+[root/'validation/native-linux-log2-order-bits-stack-candidate-20261224/candidate.hepta'];paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir();(d/'log2.h').write_bytes(h.read_bytes())
 (d/'linux/types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\n#ifndef __attribute_const__\n#define __attribute_const__ __attribute__((const))\n#endif\n')
 (d/'linux/bitops.h').write_text('#include <linux/types.h>\nstatic inline int fls(u32 x){return x?32-__builtin_clz(x):0;}\nstatic inline int fls64(u64 x){return x?64-__builtin_clzll(x):0;}\n#define fls_long(x) (__SIZEOF_LONG__==4?fls((u32)(x)):fls64((u64)(x)))\n')
 def cso(n,flags,wrap=False):
  p=d/(n+'.c');p.write_text(base+litbase+(wrapfuncs if wrap else ''));so=d/(n+'.so')
  subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC','-I',str(d),*flags,str(p),'-o',str(so)]);return C.CDLL(str(so))
 libs=[cso('O0',['-O0']),cso('O2',['-O2']),cso('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),cso('wrap_O0',['-O0','-fwrapv'],True),cso('wrap_O2',['-O2','-fwrapv'],True)]
 neg=[]
 wrap_observed=[]
 for i,expected in enumerate(wrapexpected):
  vals=[f() for f in [getattr(l,'w'+str(i)) for l in libs[-2:]]];assert all(x==expected for x in vals),(i,vals,expected);wrap_observed.append({'case':i,'expected':expected,'host_wrap_O0_O2':vals})
 p=d/'wrap_static.c';p.write_text(prefix+litwrap)
 for opts,label in [(['-fwrapv','-O2'],'LP64'),(['-m32','-ffreestanding','-fwrapv','-O2'],'i386')]:
  r=subprocess.run(['gcc','-std=gnu11','-I',str(d),*opts,'-c',str(p),'-o',str(d/'wrap_static.o')],capture_output=True,text=True)
  assert r.returncode!=0 and 'not constant' in r.stderr;neg.append({'profile':label,'wrap_static_assertions_rejected':literalwrapcount,'diagnostic':'expression in static assertion is not constant'})
 for t,raw in [('int32_t',2**31),('int64_t',2**63)]:
  p=d/'overflow.c';p.write_text(prefix+f'_Static_assert(order_base_2(({t}){raw}ULL)>0,"overflow");\n')
  r=subprocess.run(['gcc','-std=gnu11','-I',str(d),'-Werror=overflow','-c',str(p),'-o',str(d/'overflow.o')],capture_output=True,text=True)
  assert r.returncode!=0 and 'overflow' in r.stderr;neg.append({'type':t,'strict_compile_rejected':True})
 def f(l,n,k,rt=C.c_int32):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=rt;return z
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[3].read_bytes())=='940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'
 assert sha(obs[2].read_bytes())=='7c659d818ea188a1ccca8e0d91d5c4c6e8d1deacec549b2afe13dc156a4ced0f'
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:
   l=C.CDLL(str(so));return [f(l,'native_linux_log2_order_bits_typed_flags_v1',5,C.c_uint64),f(l,'native_linux_log2_order_bits_typed_kernel_value_v1',5)]
 oldobs=[compile(p.read_bytes(),f'old{i}') for i,p in enumerate(oldpaths)]
 fs=[link('fwd',obs),link('rev',obs[::-1]),link('old',oldobs)]
 for i in range(4):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('raw2:u64 = int.sub.wrap(dn,one3)','raw2:u64 = int.add.wrap(dn,one3)',(0,0,1,2,8),1,3),('branch wide unsigned(ro,rn) narrow(ro,rn)','branch wide narrow(ro,rn) unsigned(ro,rn)',(0,0,0,3,2**32),1,32),('branch ov done(two) done(zero5)','branch ov done(zero5) done(two)',(0,0,1,6,2**31),0,2),('skip:bool = bool.or(tiny,neg)','skip:bool = bool.and(tiny,neg)',(1,0,1,7,2**63),1,1)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw;oo=obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mut'+str(i))]
  assert link('bad'+str(i),oo)[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==6 and all(plt.values())
 rng=random.Random(913);digest=hashlib.sha256();rows=0;hostdyn=0;negative=0;target=[];litrows=0;flags_count={}
 for k in range(9):
  dyn=[f(l,'d'+str(k),2) for l in libs]
  for j,x in enumerate(edges+[rng.getrandbits(64) for _ in range(128)]):
   for op,profile,mode in itertools.product(range(2),repeat=3):
    flag,e=model(op,profile,mode,k,x);rows+=1;flags_count[flag]=flags_count.get(flag,0)+1
    assert all(F(op,profile,mode,k,x)==flag and V(op,profile,mode,k,x)==e for F,V in fs),(op,profile,mode,k,x,flag,e)
    if mode==0:
     if profile==0:hostdyn+=1;assert all(v(op,x)==e for v in dyn)
     elif j%24==0:target.append((k,op,x,e))
    elif j<len(edges):litrows+=1
    negative+=mode==1 and norm(k,x)<0
    digest.update(f'{op},{profile},{mode},{k},{x},{flag},{e}\n'.encode())
 for F,V in fs:
  for op,p,m,k in [(2,0,0,0),(0,2,0,0),(0,0,2,0),(0,0,0,9)]:assert F(op,p,m,k,0)==1 and V(op,p,m,k,0)==-2
 # Literal ILP32 order of u64 2^32 remains 32; dynamic truncates to zero.
 assert all(V(0,1,1,3,2**32)==32 and V(0,1,0,3,2**32)==0 for F,V in fs)
 def table(rows,wrap):
  tar=base+litbase+(wrapfuncs if wrap else '')+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
  tar+='typedef int(*F)(uint64_t,uint64_t);static F fn[]={'+','.join('d'+str(i) for i in range(9))+'};\n'
  tar+='struct row {uint32_t k,op; uint64_t x;int v;};static const struct row rows[]={\n'+''.join('{'+str(k)+'U,'+str(op)+'U,'+str(x)+'ULL,'+str(v)+'},\n' for k,op,x,v in rows)+'};\n'
  checks=''.join(f'if(w{i}()!={expected})status=1;' for i,expected in enumerate(wrapexpected)) if wrap else ''
  tar+='void _start(void){unsigned status=0;'+checks+'for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->k](p->op,p->x)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  return tar
 prof=[]
 for n,flags,wrap in [('O0',['-O0'],False),('O2',['-O2'],False),('wrap_O2',['-O2','-fwrapv'],True),('bad',['-O2'],False)]:
  tar=table(target,wrap);cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc,'literal_assertions':literalcount,'executable_wrap_literal_checks':literalwrapcount if wrap else 0})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'rows':rows,'flags_histogram':flags_count,'actual_host_dynamic_rows_per_C_profile':hostdyn,'literal_HIA_static_rows_across_widths':litrows,'strict_literal_assertions_per_profile':literalcount,'additional_wrap_literal_assertions_rejected':literalwrapcount,'executable_original_wrap_literal_observations':wrap_observed,'strict_original_constant_overflow_compile_controls':neg,'signed_negative_literal_rows':negative,'actual_plt32_by_import':plt,'missing_providers':4,'compiled_mutants':4,'transcript_sha256':digest.hexdigest(),'true_i386_dynamic_same_hia_rows':len(target),'i386_profiles':prof,'scope':'explicit compiler-selected literal vs dynamic order_base_2/bits_per numeric projection, LP64/ILP32 unsigned-long argument conversion, signed negative outside intended unsigned domain. Flag2 signed literal n-1 overflow (GCC -fwrapv executable value verified separately; both target widths static assertions still rejected, not constexpr qualification), flag4 dynamic lower32 changed normalized bits, flag1 invalid. Constant u64 2^32 order32 vs dynamic ILP32 order0. No runtime compiler inference, address or native i386 HIA integration.'},indent=2,sort_keys=True))
