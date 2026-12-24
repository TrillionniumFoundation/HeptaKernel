#!/usr/bin/env python3
"""Exact historical DIV_S64_ROUND_CLOSEST ordinary original + independent fused candidate."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile,struct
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
candidate,normalize,prior=map(P,sys.argv[9:12])
assert blob(prior.read_bytes())=="0bd25854e853808c13c18d025041a56e5d4353c9";historical=json.loads(prior.read_bytes())
assert blob(normalize.read_bytes())=="7e72929ecf99fe01eac6e222a7ab623d22465333"

M=2**64-1;U=2**32-1
def signed(x,w):
 x&=(1<<w)-1;return x-(1<<w) if x>>(w-1) else x
def model(m,n,d):
 x=signed(n,64);y=signed(d,32);flags=32*((y&M)!=d)
 if not y:return flags+2,0
 half=(abs(y)//2)*(-1 if y<0 else 1)
 raw=x+half if (x>0)==(y>0) else x-half
 rounded=signed(raw,64);flags+=4*(raw!=rounded)
 if m==0 and rounded==-2**63 and y==-1:return flags+8,0
 if m==1 and (rounded==-2**63 or y==-2**31):flags+=16
 q=(abs(rounded)//abs(y))*(-1 if (rounded<0)!=(y<0) else 1)
 return flags,q&M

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
round_macro=macro(hs,'DIV_S64_ROUND_CLOSEST')
prefix='#include <stdint.h>\ntypedef uint32_t u32;typedef int32_t s32;typedef uint64_t u64;typedef int64_t s64;\n'
wrapper='__attribute__((noinline,noclone)) uint64_t rv(uint64_t n,uint64_t d){return (uint64_t)DIV_S64_ROUND_CLOSEST(n,d);}\n'
c64=prefix+function(h64,'div_s64_rem')+function(tail,'div_s64')+round_macro+wrapper

absdefs=''.join(macro(m.read_text(),n) for n in ['abs','__abs_choose_expr'])
generic_s= function(src.read_text(),'div_s64_rem')
generic_u= function(src.read_text(),'__div64_32')
x86_u=function(arch.read_text(),'div_u64_rem')
wrappers32=generic_s+function(tail,'div_s64')+round_macro+wrapper
# Forced ordinary host original generic slow value branch. do_div shim
# just calls the exact original generic routine.
c32=prefix+absdefs+generic_u+'#define do_div(n,base) __div64_32(&(n),(base))\n'+function(h32,'div_u64_rem')+wrappers32
# Actual i386 original x86 ordinary integer division helper + original
# generic signed function and math64 alias/inline wrappers.
t32=prefix+absdefs+x86_u+wrappers32
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_math64_div_scalar_v1.hepta','linux_div_u64_scalar_v1.hepta','linux_generic32_division_scalar_v1.hepta','linux_div64_alias_scalar_v1.hepta','linux_div_s64_round_closest_width_scalar_v1.hepta']]
with tempfile.TemporaryDirectory() as td:
 d=P(td);libs=[]
 for w,code in [(64,c64),(32,c32)]:
  c=d/f'r{w}.c';c.write_text(code);ll=[]
  for i,flags in enumerate([['-O0','-fwrapv'],['-O2','-fwrapv'],['-O2','-fwrapv','-fsanitize=undefined','-fno-sanitize-recover=all'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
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
   l=C.CDLL(str(so));return [f(l,'native_linux_div_s64_round_closest_width_flags_v1',3),f(l,'native_linux_div_s64_round_closest_width_kernel_value_v1',3)]
 fs=[link('fwd',obs),link('rev',obs[::-1])]
 assert {p.name:blob(p.read_bytes()) for p in paths}==historical["source_blobs"]
 assert {p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)}==historical["objects"]
 norm=compile(normalize.read_bytes(),'new-normalize');assert sha(norm.read_bytes())=="7c659d818ea188a1ccca8e0d91d5c4c6e8d1deacec549b2afe13dc156a4ced0f"
 can=compile(candidate.read_bytes(),'candidate');can2=compile(candidate.read_bytes(),'candidate-cold');assert can.read_bytes()==can2.read_bytes() and sha(can.read_bytes())=="3d962aa4d5c3b46849495e6f0591076d2ef0e29f2bddc18f4adb667193e44c9f"
 nobs=[obs[0],obs[1],norm,obs[3],can];fs.extend([link('new-fwd',nobs),link('new-rev',nobs[::-1])])
 for i in range(4):link(f'new-missing{i}',nobs[:i]+nobs[i+1:],False)
 craw=candidate.read_text()
 newmut=[
 ('compare.eq(np_start,dp_start)','compare.ne(np_start,dp_start)',(0,5,2),1,3),
 ('shift_start:i64 = const() {"value":1}','shift_start:i64 = const() {"value":2}',(0,2,4),1,1),
 ('thirtytwo_check:u64 = const() {"value":32}','thirtytwo_check:u64 = const() {"value":0}',(0,5,4294967298),0,32),
 ('bool.and(mn_quotient,dm_quotient)','bool.or(mn_quotient,dm_quotient)',(0,5,M),1,M-4),
 ('bool.or(gn_genericcheck,dm_genericcheck)','bool.and(gn_genericcheck,dm_genericcheck)',(1,2**63,1),0,16),
 ('four_finish:u64 = const() {"value":4}','four_finish:u64 = const() {"value":0}',(0,2**63-1,2),0,4),
 ('min_wrap:u64 = const() {"value":9223372036854775808}','min_wrap:u64 = const() {"value":0}',(1,2**63,M),1,2**63),
 ]
 for i,(a,b,args,idx,want) in enumerate(newmut):
  assert craw.count(a)==1,(i,a);assert model(*args)[idx]==want,(i,model(*args),want)
  pair=link('new-mut'+str(i),nobs[:-1]+[compile(craw.replace(a,b,1).encode(),'new-mutobj'+str(i))]);assert pair[idx](*args)!=want,i
 newrel=subprocess.check_output(['readelf','-Wr',str(can)],text=True)
 newimports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(can)],text=True).splitlines()]
 newplt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in newrel.splitlines()) for n in newimports}
 assert set(newplt)=={'native_linux_integer_normalize_v1','native_linux_check_add_i64_flag_v1','native_linux_check_sub_i64_flag_v1','native_linux_div64_s64_scalar_v1'} and all(newplt.values())

 for i in range(7):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text()
 mutations=[('compare.eq(np,dp)','compare.ne(np,dp)',(0,5,2),1,3),('call(cp,rounded,dd)','call(cp,cx,dd)',(0,5,2),1,3),('mask:u64 = const() {"value":12}','mask:u64 = const() {"value":4}',(1,2**63,M),0,16)]

 for i,(a,b,args,idx,want) in enumerate(mutations):
  assert a in raw;pair=link('mut'+str(i),obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mutobj'+str(i))]);assert pair[idx](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True)
 imports=[l.split()[-1] for l in subprocess.check_output(['nm','-u',str(obs[-1])],text=True).splitlines()]
 plt={n:sum('R_X86_64_PLT32' in l and re.search(r'\b'+n+r'\b',l)!=None for l in rel.splitlines()) for n in imports};assert len(plt)==7 and all(plt.values())
 rng=random.Random(9871);digest=hashlib.sha256();counts={};target=[];strict=[];rows=0;wraprows=0;strictrows=0;corpus=[]
 edges=[0,1,2,3,2**31-1,2**31,2**31+1,2**32-1,2**32,2**32+1,2**63-1,2**63,2**63+1,M-1,M]
 for mode in range(2):
  cs=[f(l,'rv',2) for l in libs[mode&1]]
  for j,(n,dv) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(4096)]):
   flag,e=model(mode,n,dv);counts[flag]=counts.get(flag,0)+1;rows+=1
   assert all(F(mode,n,dv)==flag and V(mode,n,dv)==e for F,V in fs),(mode,n,dv,flag,e)
   if flag&10==0:
    wraprows+=1;assert all(z(n,dv)==e for z in cs[:3])
    if flag&20==0:
     strictrows+=1;assert cs[3](n,dv)==e
    if mode&1 and (j<225 or j%20==0):
     target.append((mode,n,dv,e))
     if flag&20==0:strict.append((mode,n,dv,e))
   digest.update(f'{mode},{n},{dv},{flag},{e}\n'.encode());corpus.append(struct.pack("<5Q",mode,n,dv,flag,e))
 for F,V in fs:assert F(2,M,M)==1 and V(2,M,M)==0
 ctr=[]
 for w,name,expr in [(64,'lp64_zero','rv(5,0)'),(64,'lp64_sub_overflow','rv(9223372036854775808ULL,2)'),(64,'lp64_add_overflow','rv(9223372036854775807ULL,2)'),(64,'lp64_minnegone','rv(9223372036854775808ULL,18446744073709551615ULL)'),(32,'ilp32_truncated_zero','rv(5,4294967296ULL)'),(32,'generic32_nmin','rv(9223372036854775808ULL,1)'),(32,'generic32_dmin','rv(1,2147483648ULL)')] :

  cp=d/(name+'.c');cp.write_text((c64 if w==64 else c32)+'\nint main(void){volatile uint64_t out='+expr+';return (int)out;}\n');exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  r=subprocess.run([str(exe)],capture_output=True,text=True);assert r.returncode!=0 and 'runtime error' in r.stderr
  ctr.append({'case':name,'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1]})
 tarhead=t32+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 def table(rows):
  tar=tarhead+'struct row {uint32_t m; uint64_t n,d,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i==0 else 'ULL') for i,v in enumerate(row))+'},\n' for row in rows)+'};\n'
  tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(rv(p->n,p->d)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  return tar
 prof=[]
 for n,flags in [('O0',['-O0','-fwrapv']),('O2',['-O2','-fwrapv']),('strict_O2',['-O2']),('bad',['-O2','-fwrapv'])]:
  tar=table(strict if n=='strict_O2' else target);cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 report={'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'math_header_blob':blob(m.read_bytes()),'original_div64_blob':blob(src.read_bytes()),'x86_div_header_blob':blob(arch.read_bytes()),'round_macro_sha256':sha(round_macro.encode()),'rows':rows,'wrap_defined_rows':wraprows,'strict_arithmetic_defined_rows':strictrows,'flags_histogram':counts,'actual_plt32_by_import':plt,'missing_providers':7,'compiled_mutants':3,'transcript_sha256':digest.hexdigest(),'strict_original_ubsan':ctr,'true_i386_c_same_hia_rows':len(target),'true_i386_strict_c_same_hia_rows':len(strict),'i386_profiles':prof,'scope':'original DIV_S64_ROUND_CLOSEST explicit fixed signed64/signed32 value profile on LP64 and generic32, distinct quotient wrap domain. Flag2 low32 zero, flag4 original rounded signed add/sub overflow, flag8 LP64 min/-1 UB refused, flag16 generic32 signed absolute minimum UB after rounding, flag32 divisor normalized bits changed. Actual x86-32 ordinary integer div_u64_rem + original generic signed arithmetic on QEMU; signed conversion follows tested GCC. HIA reuses exact typed alias quotient provider, not actual kernel caller or native i386 backend.'}
 for k in ('rows','wrap_defined_rows','strict_arithmetic_defined_rows','flags_histogram','transcript_sha256','true_i386_c_same_hia_rows','true_i386_strict_c_same_hia_rows','round_macro_sha256'):
  assert json.loads(json.dumps(report[k]))==historical[k],k
 report.update(candidate_source_blob=blob(candidate.read_bytes()),candidate_source_sha256=sha(candidate.read_bytes()),candidate_object_sha256=sha(can.read_bytes()),candidate_cold_identical=True,actual_new_import_PLT32=newplt,new_compiled_mutants=len(newmut),new_missing_providers=4,candidate_native_rows=rows*2,candidate_exact_original_transcript=True,candidate_native_orders=2,old_native_orders=2,normalize_source_blob=blob(normalize.read_bytes()),normalize_object_sha256=sha(norm.read_bytes()),scope='Pure supplied signed64/signed32 mathematical values; candidate canonical signed division with explicit min/-1 guard; original C LP64/generic32/actual i386; no live kernel or new native i386 claim.')
 if len(sys.argv)==13:
  cp=P(sys.argv[12]);assert not cp.exists();data=b"".join(corpus);assert len(data)==rows*40;cp.write_bytes(data);report["caller_corpus"]=dict(bytes=len(data),sha256=sha(data))
 print(json.dumps(report,indent=2,sort_keys=True))
