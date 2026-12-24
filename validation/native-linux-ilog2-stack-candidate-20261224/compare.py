#!/usr/bin/env python3
"""Original ilog2/const_ilog2 explicit fixed-width literal/dynamic projection."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,fls,root,cc,qemu=map(P,sys.argv[1:6]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="e17ceb32e0c97a02aa47de9d0142d9ea5b63bba6"
assert blob(fls.read_bytes())=="f64c03a973f19778d7dfe33166de4872fdf054fc"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool"];M=2**64-1
def norm(k,x):
 if k==8:return int(bool(x))
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def model(m,k,x):
 v=norm(k,x)
 if m==3:return -1
 if m==0:return (v&(M if k in (3,7) else 2**32-1)).bit_length()-1
 return 0 if v<2 else v.bit_length()-1
base='#include <stdint.h>\n#include <stdbool.h>\n#include "log2.h"\n'
for i,t in enumerate(T+['char']):
 base+=f'int d{i}(uint64_t m,uint64_t x){{volatile {t} a=({t})x;return m?const_ilog2(a):ilog2(a);}}\n'
edges=sorted({0,1,2,3,M,M-1,2**31,2**32,2**63}|{v for i in range(64) for v in (max(0,(1<<i)-1),1<<i,min(M,(1<<i)+1))})
litbase='';literalcount=0
for k,t in enumerate(T):
 for x in edges:
  for name in ('ilog2','const_ilog2'):
   expected=model(1,k,x)
   litbase+=f'_Static_assert({name}(({t}){x}ULL)=={expected},"{name}_{k}_{x}");\n';literalcount+=1
for x in (0,1,127,128,255,M):
 litbase+='#ifdef __CHAR_UNSIGNED__\n'
 for name in ('ilog2','const_ilog2'):litbase+=f'_Static_assert({name}((char){x}ULL)=={model(1,0,x)},"uchar");\n'
 litbase+='#else\n'
 for name in ('ilog2','const_ilog2'):litbase+=f'_Static_assert({name}((char){x}ULL)=={model(1,4,x)},"schar");\n'
 litbase+='#endif\n';literalcount+=2
base+=litbase
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta']]+[fls,root/'src/linux_ilog2_typed_projection_v1.hepta']
paths[-1]=root/'validation/native-linux-ilog2-stack-candidate-20261224/candidate.hepta'
paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir();(d/'log2.h').write_bytes(h.read_bytes())
 (d/'linux/types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n#define BITS_PER_LONG (__SIZEOF_LONG__*8)\n#define __always_inline inline __attribute__((always_inline))\n#define __attribute_const__ __attribute__((const))\n')
 (d/'linux/bitops.h').write_text('#include <linux/types.h>\nstatic inline int fls(u32 x){return x?32-__builtin_clz(x):0;}\nstatic inline int fls64(u64 x){return x?64-__builtin_clzll(x):0;}\n#define fls_long(x) (__SIZEOF_LONG__==4?fls((u32)(x)):fls64((u64)(x)))\n')
 def cso(n,flags):
  p=d/(n+'.c');p.write_text(base);so=d/(n+'.so');subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC','-I',str(d),*flags,str(p),'-o',str(so)]);return C.CDLL(str(so))
 libs=[cso('sc_O0',['-O0','-fsigned-char']),cso('sc_O2',['-O2','-fsigned-char']),cso('uc_O0',['-O0','-funsigned-char']),cso('uc_O2',['-O2','-funsigned-char']),cso('sc_UBSan',['-O2','-fsigned-char','-fsanitize=undefined','-fno-sanitize-recover=all'])]
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_int32;return z
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[3].read_bytes())=='940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return f(C.CDLL(str(so)),'native_linux_ilog2_typed_projection_v1',3)
 fs=[link('fwd',obs),link('rev',obs[::-1])]
 for i in range(4):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('branch negative literalzero() litcall(lv)','branch negative litcall(lv) literalzero()',(1,4,255),0),('wide:bool = bool.or(iswideu,iswides)','wide:bool = bool.and(iswideu,iswides)',(0,3,2**40),40),('constdynamic:bool = compare.eq(sm,three2)','constdynamic:bool = compare.ne(sm,three2)',(3,0,4),-1)]
 for i,(a,b,args,want) in enumerate(mutations):
  assert a in raw;oo=obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mut'+str(i))];assert link('bad'+str(i),oo)(*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==4 and all(plt.values())
 rng=random.Random(362);digest=hashlib.sha256();rows=0;dynamic=0;negative=0;charrows=0;target=[];litrows=0
 for k in range(9):
  dyn=[f(l,'d'+str(k),2) for l in libs]
  for j,x in enumerate(edges+[rng.getrandbits(64) for _ in range(128)]):
   for mode in range(4):
    e=model(mode,k,x);rows+=1
    assert all(v(mode,k,x)==e for v in fs)
    if mode in (0,3):
     dynamic+=1;assert all(z(mode==3,x)==e for z in dyn)
     if j%24==0:target.append((k,int(mode==3),x,e))
    elif j<len(edges):
     litrows+=1
    negative+=mode==1 and norm(k,x)<0
    digest.update(f'{mode},{k},{x},{e}\n'.encode())
 for x in edges:
  for m in (0,3):
   for i,k in [(0,4),(1,4),(2,0),(3,0),(4,4)]:
    e=model(m,k,x);assert f(libs[i],'d9',2)(m==3,x)==e and all(z(m,k,x)==e for z in fs);charrows+=1
 for z in fs:assert z(4,0,0)==-2 and z(0,9,0)==-2
 tarhead=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tarhead+='typedef int(*F)(uint64_t,uint64_t);static F fn[]={'+','.join('d'+str(i) for i in range(9))+'};\n'
 def table(rows):
  tar=tarhead+'struct row {uint32_t k,m; uint64_t x;int v;};static const struct row rows[]={\n'+''.join('{'+str(k)+'U,'+str(m)+'U,'+str(x)+'ULL,'+str(v)+'},\n' for k,m,x,v in rows)+'};\n'
  tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->k](p->m,p->x)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  return tar
 prof=[]
 for n,flags in [('O0',['-O0','-fsigned-char']),('O2',['-O2','-fsigned-char']),('uchar_O2',['-O2','-funsigned-char']),('bad',['-O2','-fsigned-char'])]:
  tar=table(target);cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'rows':rows,'actual_dynamic_rows_per_C_profile':dynamic,'literal_static_assertions_per_C_profile':literalcount,'literal_static_HIA_rows':litrows,'signed_negative_literal_rows_outside_documented_unsigned':negative,'plain_char_dynamic_profile_rows':charrows,'actual_plt32_by_import':plt,'missing_providers':4,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'true_i386_dynamic_same_hia_rows':len(target),'true_i386_literal_static_assertions_per_profile':literalcount,'i386_profiles':prof,'scope':'explicit compiler-selected literal/dynamic mode numeric ilog2/const_ilog2 projection; fixed integer kinds and tested signed/unsigned plain char. Original signed negative inputs outside unsigned docs, literal maps to 0 while fallback uses unsigned width, const_ilog2 dynamic returns -1. Original fallback fls numeric shim; actual typed provider uses exact #434 FLS. No inference of builtin_constant_p from runtime bits, kernel integration or native i386 backend.'},indent=2,sort_keys=True))
