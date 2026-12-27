#!/usr/bin/env python3
"""Exact math64 div64_long/div64_ul alias routing; generic32 and x86-32 numeric reference."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,m,src,arch,root,cc,qemu,libgcc=map(P,sys.argv[1:9]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="99189410d4bb73dd8ecaf63f998b87ca47d31506"
assert blob(m.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert blob(src.read_bytes())=="0b10ded09a9bc1a571e4c699c788c06d3f88000d"
assert blob(arch.read_bytes())=="8a2d343f977ec788f29104b1fa76c7f3b7576e47"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
M=2**64-1;U=2**32-1
def signed(x,w):
 x&=(1<<w)-1;return x-(1<<w) if x>>(w-1) else x
def model(m,n,d):
 if m==0:
  x=signed(n,64);y=signed(d,64)
  if y==0:return 2,0
  if x==-2**63 and y==-1:return 4,0
  return 0,((abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1))&M
 if m==1:
  x=signed(n,64);y=signed(d,32);flag=16*((y&M)!=d)
  if y==0:return flag+2,0
  flag+=8*(x==-2**63 or y==-2**31)
  return flag,((abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1))&M
 y=d if m==2 else d&U;flag=16*(d!=y)
 return (flag+2,0) if y==0 else (flag,n//y)
def macro(s,name):
 p=re.search(r"^#\s*define "+name+r"\(",s,re.M);assert p;lines=[]
 for l in s[p.start():].splitlines():
  lines.append(l)
  if not l.endswith("\\"):break
 return "\n".join(lines)+"\n"
def function(s,name):
 p=re.search(r"^[^\n#]*\b"+name+r"\([^\n]*\)\n\{",s,re.M);assert p,name
 end=re.search(r'^\}',s[p.end():],re.M);assert end
 return s[p.start():p.end()+end.end()]+"\n"
hs=h.read_text();h64,h32=hs.split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1);h32,tail=h32.split('#endif /* BITS_PER_LONG */',1)
aliases64=''.join(macro(h64,n) for n in ['div64_long','div64_ul'])
aliases32=''.join(macro(h32,n) for n in ['div64_long','div64_ul'])
prefix='#include <stdint.h>\ntypedef uint32_t u32;typedef int32_t s32;typedef uint64_t u64;typedef int64_t s64;\n'
wrapper='__attribute__((noinline,noclone)) uint64_t sv(uint64_t n,uint64_t d){return (uint64_t)div64_long(n,d);}\n__attribute__((noinline,noclone)) uint64_t uv(uint64_t n,uint64_t d){return (uint64_t)div64_ul(n,d);}\n'
c64=prefix+aliases64+function(h64,'div64_s64')+function(h64,'div64_u64')+wrapper
absdefs=''.join(macro(m.read_text(),n) for n in ['abs','__abs_choose_expr'])
generic_s= function(src.read_text(),'div_s64_rem')
generic_u= function(src.read_text(),'__div64_32')
x86_u=function(arch.read_text(),'div_u64_rem')
wrappers32=aliases32+generic_s+function(tail,'div_u64')+function(tail,'div_s64')+wrapper
# Forced ordinary host original generic slow value branch. do_div shim
# just calls the exact original generic routine.
c32=prefix+absdefs+generic_u+'#define do_div(n,base) __div64_32(&(n),(base))\n'+function(h32,'div_u64_rem')+wrappers32
# Actual i386 original x86 ordinary integer division helper + original
# generic signed function and math64 alias/inline wrappers.
t32=prefix+absdefs+x86_u+wrappers32
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_math64_div_scalar_v1.hepta','linux_div_u64_scalar_v1.hepta','linux_generic32_division_scalar_v1.hepta','linux_div64_alias_scalar_v1.hepta']]
paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
paths[5]=root/'validation/native-linux-generic32-div-stack-candidate-20261224/candidate.hepta'
paths[6]=root/'validation/native-linux-div64-alias-stack-candidate-20261224/candidate.hepta'
with tempfile.TemporaryDirectory() as td:
 d=P(td);libs=[]
 for w,code in [(64,c64),(32,c32)]:
  c=d/f'r{w}.c';c.write_text(code);ll=[]
  for i,flags in enumerate([['-O0','-fwrapv'],['-O2','-fwrapv'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
   so=d/f'c{w}-{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC','-Bsymbolic',*flags,str(c),'-o',str(so)]);ll.append(C.CDLL(str(so)))
  libs.append(ll)
 def f(l,n,k):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=C.c_uint64;return z
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:
   l=C.CDLL(str(so));return [f(l,'native_linux_div64_alias_flags_v1',3),f(l,'native_linux_div64_alias_kernel_value_v1',3)]
 fs=[link('fwd',obs),link('rev',obs[::-1])]
 for i in range(6):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('tb:i32 = int.cast(td)','tb:i32 = int.cast(tn)',(1,19,2**32+3),1,6),('call(run,rud)','call(run,run)',(2,2**40,2**32+1),1,255),('branch ok done(stf) done(out)','branch ok done(out) done(stf)',(1,2**63,1),0,8)]
 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw;pair=link('mut'+str(i),obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mutobj'+str(i))]);assert pair[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==7 and all(plt.values())
 rng=random.Random(9871);digest=hashlib.sha256();counts={};target=[];strict=[];rows=0;wraprows=0;strictrows=0
 edges=[0,1,2,3,2**31-1,2**31,2**31+1,2**32-1,2**32,2**32+1,2**63-1,2**63,2**63+1,M-1,M]
 for mode in range(4):
  cs=[f(l,'sv' if mode<2 else 'uv',2) for l in libs[mode&1]]
  for j,(n,dv) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(4096)]):
   flag,e=model(mode,n,dv);counts[flag]=counts.get(flag,0)+1;rows+=1
   assert all(F(mode,n,dv)==flag and V(mode,n,dv)==e for F,V in fs),(mode,n,dv,flag,e)
   if flag&6==0:
    wraprows+=1;assert all(z(n,dv)==e for z in cs[:2])
    if flag&8==0:
     strictrows+=1;assert cs[2](n,dv)==e
    if mode&1 and (j<225 or j%20==0):
     target.append((mode,n,dv,e))
     if flag&8==0:strict.append((mode,n,dv,e))
   digest.update(f'{mode},{n},{dv},{flag},{e}\n'.encode())
 for F,V in fs:assert F(4,M,M)==1 and V(4,M,M)==0
 ctr=[]
 for w,name,expr in [(64,'lp64_zero','uv(5,0)'),(64,'lp64_minnegone','sv(9223372036854775808ULL,18446744073709551615ULL)'),(32,'ilp32_truncated_zero','uv(5,4294967296ULL)'),(32,'generic32_nmin','sv(9223372036854775808ULL,1)'),(32,'generic32_dmin','sv(1,2147483648ULL)')]:
  cp=d/(name+'.c');cp.write_text((c64 if w==64 else c32)+'\nint main(void){volatile uint64_t out='+expr+';return (int)out;}\n');exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  r=subprocess.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'runtime error' in r.stderr
  ctr.append({'case':name,'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1]})
 tarhead=t32+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 def table(rows):
  tar=tarhead+'struct row {uint32_t m; uint64_t n,d,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i==0 else 'ULL') for i,v in enumerate(row))+'},\n' for row in rows)+'};\n'
  tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if((p->m==1?sv(p->n,p->d):uv(p->n,p->d))!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  return tar
 prof=[]
 for n,flags in [('O0',['-O0','-fwrapv']),('O2',['-O2','-fwrapv']),('strict_O2',['-O2']),('bad',['-O2','-fwrapv'])]:
  tar=table(strict if n=='strict_O2' else target);cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{str(p):blob(p.read_bytes()) for p in paths},'objects':{str(p):sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'math_header_blob':blob(m.read_bytes()),'original_div64_blob':blob(src.read_bytes()),'x86_div_header_blob':blob(arch.read_bytes()),'alias_sha256':{'lp64':sha(aliases64.encode()),'ilp32':sha(aliases32.encode())},'rows':rows,'wrap_defined_rows':wraprows,'strict_arithmetic_defined_rows':strictrows,'flags_histogram':counts,'actual_plt32_by_import':plt,'missing_providers':6,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'strict_original_ubsan':ctr,'true_i386_c_same_hia_rows':len(target),'true_i386_strict_c_same_hia_rows':len(strict),'i386_profiles':prof,'scope':'original div64_long and div64_ul compiletime alias numerical projection only (LP64 signed/unsigned, ILP32 signed/unsigned). Flag2 zero, flag4 LP64 signed min/-1 UB refused, flag8 generic32 signed minima wrap-only, flag16 low-width divisor cast changed normalized bit representation. Forced generic32 original slow helper host, actual x86-32 ordinary integer div_u64_rem + generic signed original C on QEMU. Implicit out-of-signed-range casts are GCC observations; no native i386 HIA, live kernel state, ABI replacement or device.'},indent=2,sort_keys=True))
