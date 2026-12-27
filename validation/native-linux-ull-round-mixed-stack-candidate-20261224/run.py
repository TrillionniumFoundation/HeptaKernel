#!/usr/bin/env python3
"""Original ULL arithmetic wrappers: generic64 and actual x86-32 dynamic do_div."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,g,arch,root,cc,qemu,libgcc=map(P,sys.argv[1:8]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert blob(g.read_bytes())=="25e7b4b58dcf55a395b9db72e01f2cd220da58a0"
assert blob(arch.read_bytes())=="8a2d343f977ec788f29104b1fa76c7f3b7576e47"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1;U=2**32-1
def norm(k,x):
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def common(a,b):return 3 if 3 in (a,b) else 7 if 7 in (a,b) else 2 if 2 in (a,b) else 6
def model(m,a,b,x,y):
 ax=norm(a,x);ay=norm(b,y);d=ay&U;flags=2*(d==0)+8*(d!=(ay&M))
 if m==0:num=ax&M
 elif m==1:num=(ax+ay-1)&M
 else:
  py=common(b,6);yy=norm(py,ay);half=(abs(yy)//2)*(-1 if yy<0 else 1)
  k=common(a,py);xx=norm(k,ax);hh=norm(k,half);raw=xx+hh;v=norm(k,raw)
  flags+=4*(k>=4 and raw!=v);num=v&M
 return flags,0 if d==0 else num//d
def macro(s,name):
 p=re.search(r"^#\s*define "+name+r"\(",s,re.M);assert p;lines=[]
 for l in s[p.start():].splitlines():
  lines.append(l)
  if not l.endswith("\\"):break
 return "\n".join(lines)+"\n"
s=h.read_text();macros={n:macro(s,n) for n in ['DIV_ROUND_DOWN_ULL','DIV_ROUND_UP_ULL','DIV_ROUND_CLOSEST_ULL']}
generic=macro(g.read_text().split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0],'do_div')
x86=macro(arch.read_text().split('#ifdef CONFIG_X86_32',1)[1].split('#else\n# include <asm-generic/div64.h>',1)[0],'do_div')
base=''.join(macros.values());names=[]
for a,b in itertools.product(range(8),repeat=2):
 n=f'p{a}_{b}';names.append(n)
 base+=f'__attribute__((noinline,noclone)) uint64_t {n}(uint64_t m,uint64_t x,uint64_t y){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;if(m==0)return DIV_ROUND_DOWN_ULL(a,b);if(m==1)return DIV_ROUND_UP_ULL(a,b);return DIV_ROUND_CLOSEST_ULL(a,b);}}\n'
hostbase='#include <stdint.h>\n'+generic+base
# Dynamic x86 do_div only. The runtime traps are intentionally unreachable
# parse shims for the unqualified constant branch: reaching either fails.
targetbase='#include <stdint.h>\n#define is_power_of_2(n) (__builtin_trap(),0)\n#define ilog2(n) (__builtin_trap(),0)\n'+x86+base
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_math64_div_scalar_v1.hepta','linux_div_u64_scalar_v1.hepta','linux_ull_round_mixed_scalar_v1.hepta']]
oldpaths=paths[:];paths[-1]=root/'validation/native-linux-ull-round-mixed-stack-candidate-20261224/candidate.hepta';paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/'ref.c';c.write_text(hostbase);libs=[]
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
   l=C.CDLL(str(so));return [f(l,'native_linux_ull_round_mixed_flags_v1',5),f(l,'native_linux_ull_round_mixed_kernel_value_v1',5)]
 oldobs=[compile(p.read_bytes(),f'old{i}') for i,p in enumerate(oldpaths)]
 fs=[link('fwd',obs),link('rev',obs[::-1]),link('old',oldobs)]
 for i in range(5):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('low:u32 = int.cast(ay)','low:u32 = int.cast(ax)',(0,0,0,5,2),1,2),('n:u64 = int.sub.wrap(sum,one2)','n:u64 = int.add.wrap(sum,one2)',(1,0,0,4,2),1,2),('shift2:u64 = const() {"value":2}','shift2:u64 = const() {"value":4}',(2,6,6,2**31-1,2),0,4),('branch empty refuse() valid_div(dn,dd)','branch empty valid_div(dn,dd) refuse()',(0,0,0,5,2),1,2)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw
  pair=link('mut'+str(i),obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mutobj'+str(i))]);assert pair[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==6 and all(plt.values())
 rng=random.Random(572);digest=hashlib.sha256();counts={};target=[];strict=[];doc=0;shift=0;rows=0;wraprows=0;strictrows=0
 edges=[0,1,2,3,4,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,M-1,M]
 for i,(a,b) in enumerate(itertools.product(range(8),repeat=2)):
  cs=[f(l,names[i],3) for l in libs]
  for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(64)]):
   for m in (0,1,2):
    flag,e=model(m,a,b,x,y);counts[flag]=counts.get(flag,0)+1;rows+=1
    assert all(F(m,a,b,x,y)==flag and V(m,a,b,x,y)==e for F,V in fs),(m,a,b,x,y,flag,e)
    if flag&2==0:
     wraprows+=1;assert all(z(m,x,y)==e for z in cs[:2])
     doc+=0<norm(b,y)<=U;shift+=bool(flag&8)
     if flag&4==0:
      strictrows+=1;assert cs[2](m,x,y)==e
     if j%55==0:
      target.append((i,m,x,y,e))
      if flag&4==0:strict.append((i,m,x,y,e))
    digest.update(f'{m},{a},{b},{x},{y},{flag},{e}\n'.encode())
 for F,V in fs:
  for m,a,b in [(3,0,0),(0,8,0),(0,0,8),(M,0,0)]:assert F(m,a,b,M,M)==1 and V(m,a,b,M,M)==0
 ctr=[]
 for name,expr in [('zero','p0_0(0,5,0)'),('truncated_zero','p0_3(1,5,4294967296ULL)'),('closest32','p6_6(2,2147483647,2)'),('closest64','p7_7(2,9223372036854775807ULL,2)')]:
  cp=d/(name+'.c');cp.write_text(hostbase+'\nint main(void){volatile uint64_t out='+expr+';return (int)out;}\n');exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  r=subprocess.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'runtime error' in r.stderr
  ctr.append({'case':name,'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1]})
 tarhead=targetbase+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tarhead+='typedef uint64_t(*F)(uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(names)+'};\n'
 def table(rows):
  tar=tarhead+'struct row {uint32_t i,m; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(row))+'},\n' for row in rows)+'};\n'
  tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->m,p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  return tar
 prof=[]
 for n,flags in [('O0',['-O0','-fwrapv']),('O2',['-O2','-fwrapv']),('strict_O2',['-O2']),('bad',['-O2','-fwrapv'])]:
  tar=table(strict if n=='strict_O2' else target);cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  dis=subprocess.check_output(['objdump','-d',str(exe)],text=True);assert re.search(r'\bdivl?\s',dis)
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc,'integer_div_instructions':len(re.findall(r'\bdivl?\s',dis))})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'generic_div_header_blob':blob(g.read_bytes()),'x86_div_header_blob':blob(arch.read_bytes()),'macro_sha256':{**{n:sha(s.encode()) for n,s in macros.items()},'do_div_generic64':sha(generic.encode()),'do_div_x86_32':sha(x86.encode())},'type_pairs':64,'rows':rows,'wrap_defined_rows':wraprows,'strict_arithmetic_defined_rows':strictrows,'flags_histogram':counts,'positive_u32_divisor_defined_rows':doc,'defined_low32_divisor_changed_rows':shift,'actual_plt32_by_import':plt,'missing_providers':5,'compiled_mutants':4,'transcript_sha256':digest.hexdigest(),'strict_original_ubsan':ctr,'true_i386_c_same_hia_rows':len(target),'true_i386_strict_c_same_hia_rows':len(strict),'i386_profiles':prof,'scope':'explicit fixed-width ULL numeric wrappers, generic64 original do_div, actual x86-32 original do_div runtime-variable branch (constant branch parse shims intentionally trap; not executed/qualified), original documented positive u32 divisor counted separately. Flag8 low32 divisor changed normalized value bits, flag2 low32 zero undefined, flag4 signed addition overflow in CLOSEST before ULL conversion. No actual device/address/sector context, native i386 HIA or production substitution.'},indent=2,sort_keys=True))
