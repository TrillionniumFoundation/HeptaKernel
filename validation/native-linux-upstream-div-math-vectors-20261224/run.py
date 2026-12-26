#!/usr/bin/env python3
"""Original public division fixture vectors; execute pure numeric test body only."""
import ctypes as C,hashlib,json,pathlib,re,subprocess,sys,tempfile
sys.dont_write_bytecode=True
P=pathlib.Path
up,repo,checkout,g,arch,lgh,cc,qemu,libgcc=map(P,sys.argv[1:10]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert [blob(x.read_bytes()) for x in (g,arch,lgh)]==["25e7b4b58dcf55a395b9db72e01f2cd220da58a0","8a2d343f977ec788f29104b1fa76c7f3b7576e47","e17ceb32e0c97a02aa47de9d0142d9ea5b63bba6"]
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
pin="7b61f5be10a8c6c5cab8e229743212aeaca1b597"
assert subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True).strip()==pin
divtest=up/'test_div64.c';widetest=up/'test_mul_u64_u64_div_u64.c'
assert blob(divtest.read_bytes())=="3cd699b654d9560c5df9ba457ff1c814aded7f89"
assert blob(widetest.read_bytes())=="d12dc05938fb53202aeff6114c67e09a1dca8757"
dt=divtest.read_text();wt=widetest.read_text();M=2**64-1
def macro(s,n):
 p=re.search(r"^#\s*define "+n+r"\(",s,re.M);assert p;ls=[]
 for l in s[p.start():].splitlines():
  ls.append(l)
  if not l.endswith("\\"):break
 return "\n".join(ls)+"\n"
def function(s,name):
 p=re.search(r'^[^\n#]*\b'+name+r'\([^\n]*\)\n\{',s,re.M);assert p,name
 e=re.search(r'^\}',s[p.end():],re.M);assert e
 return s[p.start():p.end()+e.end()]+'\n'
div_fixture=dt[dt.index('static const u64 test_div64_dividends'):dt.index('static int __init test_div64_init')]
nums=[int(v,16) for v in re.findall(r'0x[\da-f]+',div_fixture.split('static const u64 test_div64_dividends[] = {')[1].split('};')[0])]
dens=[int(v,16) for v in re.findall(r'^#define TEST_DIV64_DIVISOR_[0-9A-B] (0x[\da-f]+)',div_fixture,re.M)]
expected=[tuple(int(v,16) for v in m) for m in re.findall(r'\{\s*(0x[\da-f]+),\s*(0x[\da-f]+)\s*\}',div_fixture.split('test_div64_results[SIZE_DIV64_DIVIDENDS][SIZE_DIV64_DIVISORS] = {')[1].split('};')[0])]
wide=[tuple(int(v,0) for v in m) for m in re.findall(r'\{\s*(0x[\da-f]+),\s*(0x[\da-f]+),\s*(0x[\da-f]+),\s*(0x[\da-f]+),\s*([01])\s*\}',wt.split('static test_params test_values[] = {')[1].split('};')[0])]
assert len(nums)==len(dens)==12 and len(expected)==144 and len(wide)==28
generic=macro(g.read_text().split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0],'do_div')
x86=macro(arch.read_text().split('#ifdef CONFIG_X86_32',1)[1].split('#else\n# include <asm-generic/div64.h>',1)[0],'do_div')
lg=lgh.read_text();lgpure='\n'.join([function(lg,n) for n in ('__ilog2_u32','__ilog2_u64','is_power_of_2')])
# Multi-line qualifiers precede the extracted function declaration; restore exact original lines.
for n in ('__ilog2_u32','__ilog2_u64','is_power_of_2'):
 decl=function(lg,n);lgpure=lgpure.replace(decl,'static __always_inline __attribute__((const))\n'+decl)
lgpure+=macro(lg,'ilog2')
prefix='#include <stdint.h>\n#include <stdbool.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n#define __init\n#define pr_err(...) ((void)0)\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\nstatic inline int fls(u32 x){return x?32-__builtin_clz(x):0;}\nstatic inline int fls64(u64 x){return x?64-__builtin_clzll(x):0;}\n'
extra='''__attribute__((noinline,noclone)) u64 const_power(u64 n){u32 r=do_div(n,0x10000);return n+(u64)r;}
__attribute__((noinline,noclone)) u64 dyn_power(u64 n,u32 d){u32 r=do_div(n,d);return n+(u64)r;}
bool replay(void){return test_div64();}
'''
body=prefix+generic+div_fixture+extra
i386=prefix+lgpure+x86+div_fixture+extra
sys.path.insert(0,str((repo/'tests').resolve()))
import test_linux_wide_mul_div_v1_native as prior
gen,origx=prior.originals_source()
mh=repo/'tests/linux_reference/div_u64_locked/include/linux/math64.h'
header=mh.read_text();mac=macro(header,'mul_u64_u64_div_u64')+macro(header,'mul_u64_u64_div_u64_roundup')
wrap=mac+'\nu64 plain(u64 a,u64 b,u64 d){return mul_u64_u64_div_u64(a,b,d);}\nu64 rounded(u64 a,u64 b,u64 d){return mul_u64_u64_div_u64_roundup(a,b,d);}\n'
receipt=json.loads((repo/'validation/native-linux-math-closure-v14-20261224/receipt.json').read_text());assert receipt['checkout']==pin
paths=['src/'+n for n in ('linux_div_u64_scalar_v1.hepta','linux_wide_mul_div_scalar_v1.hepta','linux_wide_product_scalar_v1.hepta','linux_wide_mul_div_linked_scalar_v1.hepta')]
with tempfile.TemporaryDirectory() as td:
 d=P(td);u64=C.c_uint64;u32=C.c_uint32
 def f(l,n,types,res):
  z=getattr(l,n);z.argtypes=types;z.restype=res;return z
 def cbuild(name,raw,flags):
  cp=d/(name+'.c');cp.write_text(raw);so=d/(name+'.so')
  subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)]);return C.CDLL(str(so))
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  l=cbuild('div'+n,body,flags);assert f(l,'replay',[],C.c_bool)()
 testrows=[];profiles=[]
 for name,opt in [('O0','-O0'),('O2','-O2'),('bad','-O2')]:
  main='\nvoid _start(void){unsigned status=!replay();status|=const_power(0xffffffffffffffffULL)!=dyn_power(0xffffffffffffffffULL,0x10000);__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
  cp=d/(name+'.c');cp.write_text(i386+main if name!='bad' else (i386+main).replace('quotient == test_div64_results[i][j].quotient','quotient == test_div64_results[i][j].quotient+1',1));exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,str(cp),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(name=='bad')
  def cnt(sym):
   dis=subprocess.check_output(['objdump','-d','--disassemble='+sym,str(exe)],text=True);return len(re.findall(r'\bdivl?\s',dis))
  c0,c1=cnt('const_power'),cnt('dyn_power')
  if name=='O2':assert c0==0 and c1>0
  profiles.append({'name':name,'exit':rc,'elf_sha256':sha(exe.read_bytes()),'const_power_div_instructions':c0,'dynamic_div_instructions':c1})
 wide_profiles=[]
 for nm,source,flags in [('generic128_O0',gen,['-O0']),('generic128_O2',gen,['-O2']),('generic128_UBSan',gen,['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']),('generic32_O2',gen,['-O2','-Dtest_mul_u64_add_u64_div_u64']),('generic16_O2',gen,['-O2','-Dtest_mul_u64_add_u64_div_u64','-DBITS_PER_ITER=16']),('x86_O0',origx,['-O0']),('x86_O2',origx,['-O2']),('x86_UBSan',origx,['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  l=cbuild(nm,source+wrap,flags);wide_profiles.append((nm,f(l,'plain',[u64]*3,u64),f(l,'rounded',[u64]*3,u64)))
 obs=[]
 for i,p in enumerate(paths):
  raw=(checkout/p).read_bytes();assert blob(raw)==receipt['sources'][p]['blob'];o=d/f'n{i}.o';o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));assert sha(o.read_bytes())==receipt['sources'][p]['object_sha256'];obs.append(o)
 libs=[]
 for n,oo in [('fwd',obs),('rev',obs[::-1])]:
  so=d/(n+'.so');subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)]);libs.append(C.CDLL(str(so)))
 rows=[];digest=hashlib.sha256()
 for n in nums:
  for den in dens:
   q,r=expected[len(rows)];assert divmod(n,den)==(q,r)
   for l in libs:
    assert (f(l,'native_linux_div_u64_scalar_v1',[u64,u32],u64)(n,den),f(l,'native_linux_div_u64_remainder_scalar_v1',[u64,u32],u32)(n,den))==(q,r)
   rows.append({'inputs':[n,den],'quotient':q,'remainder':r})
 wr=[]
 for a,b,den,q,e in wide:
  assert a*b//den==q and (a*b+den-1)//den==q+e<=M
  assert all(fn(a,b,den)==q and ru(a,b,den)==q+e for _,fn,ru in wide_profiles)
  for l in libs:
   for profile in ('scalar','linked'):
    assert f(l,f'native_linux_mul_u64_u64_div_u64_{profile}_v1',[u64]*3,u64)(a,b,den)==q
    assert f(l,f'native_linux_mul_u64_add_u64_div_u64_generic_{profile}_v1',[u64]*4,u64)(a,b,den-1,den)==q+e
    assert f(l,f'native_linux_mul_u64_add_u64_div_u64_fit_{profile}_v1',[u64]*4,C.c_bool)(a,b,den-1,den)
  wr.append({'inputs':[a,b,den],'floor':q,'ceil':q+e})
 for row in rows+wr:digest.update(json.dumps(row,sort_keys=True).encode()+b'\n')
 print(json.dumps({'source_head':pin,'upstream_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','upstream_test_blobs':{'test_div64.c':blob(divtest.read_bytes()),'test_mul_u64_u64_div_u64.c':blob(widetest.read_bytes())},'div_table_rows':len(rows),'actual_original_div_calls_each_profile':len(rows)*2,'actual_original_i386_profiles':profiles,'wide_table_rows':len(wr),'wide_floor_and_ceil_per_profile':len(wr)*2,'actual_wide_c_profiles':[v[0] for v in wide_profiles],'sources':{p:receipt['sources'][p] for p in paths},'records':rows+wr,'transcript_sha256':digest.hexdigest(),'scope':'Pure original upstream division test body, exact 144-entry expected table, constant and variable divisor paths, real i386 O0/O2 with exact original log2 numeric helper for constant power-of-two branch (O2 no div for constant sample), no module/timing/init/actual kernel operation. Wide original expected table executed with original generic128, forced generic32/16 and x86 pure numeric original C, no new actual i386 wide profile. HIA ordinary userspace only, no actual target backend or production claim.'},indent=2,sort_keys=True))
