#!/usr/bin/env python3
"""Original generic32 constant reciprocal and dynamic ordinary division replay."""
import ctypes as C,hashlib,json,pathlib,re,subprocess,sys,tempfile
P=pathlib.Path
fixture,header,log,div,checkout,cc,qemu,libgcc=map(P,sys.argv[1:9]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert [blob(p.read_bytes()) for p in (fixture,header,log,div)]==["3cd699b654d9560c5df9ba457ff1c814aded7f89","25e7b4b58dcf55a395b9db72e01f2cd220da58a0","e17ceb32e0c97a02aa47de9d0142d9ea5b63bba6","0b10ded09a9bc1a571e4c699c788c06d3f88000d"]
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
assert subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True).strip()=="7b61f5be10a8c6c5cab8e229743212aeaca1b597"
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
f=fixture.read_text();dt=f[f.index('static const u64 test_div64_dividends'):f.index('static int __init test_div64_init')]
h=header.read_text().split('#elif BITS_PER_LONG == 32',1)[1].split('#else /* BITS_PER_LONG == ?? */',1)[0]
lg=log.read_text()
logcode='\n'.join('static __always_inline __attribute__((const))\n'+function(lg,n) for n in ('__ilog2_u32','__ilog2_u64','is_power_of_2'))+macro(lg,'ilog2')
gcode=macro(h,'__div64_const32')+'\nstatic __always_inline\n'+function(h,'__arch_xprod_64')+function(div.read_text(),'__div64_32')+macro(h,'do_div')
prefix='''#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;typedef uint32_t u32;
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define __init
#define likely(x) __builtin_expect(!!(x),1)
#define pr_err(...) ((void)0)
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
static inline int fls(u32 x){return x?32-__builtin_clz(x):0;}
static inline int fls64(u64 x){return x?64-__builtin_clzll(x):0;}
'''
extra='''
__attribute__((noinline,noclone)) u64 const_power(u64 n){u32 r=do_div(n,0x10000);return n+(u64)r;}
__attribute__((noinline,noclone)) u64 const_nonpower(u64 n){u32 r=do_div(n,0x00000009);return n+(u64)r;}
__attribute__((noinline,noclone)) u64 const_high(u64 n){u32 r=do_div(n,0x80000001U);return n+(u64)r;}
__attribute__((noinline,noclone)) u64 dynamic(u64 n,u32 d){u32 r=do_div(n,d);return n+(u64)r;}
bool replay(void){return test_div64();}
'''
source=prefix+logcode+gcode+dt+extra
nums=[int(v,16) for v in re.findall(r'0x[\da-f]+',dt.split('static const u64 test_div64_dividends[] = {')[1].split('};')[0])]
dens=[int(v,16) for v in re.findall(r'^#define TEST_DIV64_DIVISOR_[0-9A-B] (0x[\da-f]+)',dt,re.M)]
expected=[tuple(int(v,16) for v in m) for m in re.findall(r'\{\s*(0x[\da-f]+),\s*(0x[\da-f]+)\s*\}',dt.split('test_div64_results[SIZE_DIV64_DIVIDENDS][SIZE_DIV64_DIVISORS] = {')[1].split('};')[0])]
assert len(nums)==len(dens)==12 and len(expected)==144
with tempfile.TemporaryDirectory() as td:
 d=P(td);profiles=[]
 main='''
void _start(void){unsigned status=!replay();
 status|=const_power(0xffffffffffffffffULL)!=dynamic(0xffffffffffffffffULL,0x10000);
 status|=const_nonpower(0xffffffffffffffffULL)!=dynamic(0xffffffffffffffffULL,9);
 status|=const_high(0xffffffffffffffffULL)!=dynamic(0xffffffffffffffffULL,0x80000001);
 __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}
'''
 for name,opt in [('O0','-O0'),('O2','-O2'),('bad','-O2')]:
  cp=d/(name+'.c');cp.write_text(source+main if name!='bad' else (source+main).replace('quotient == test_div64_results[i][j].quotient','quotient == test_div64_results[i][j].quotient+1',1));exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-fwrapv',str(cp),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(name=='bad')
  counts={}
  for sym in ('const_power','const_nonpower','const_high','dynamic'):
   dis=subprocess.check_output(['objdump','-d','--disassemble='+sym,str(exe)],text=True)
   counts[sym]={'div':len(re.findall(r'\bdivl?\s',dis)),'mul':len(re.findall(r'\b(?:imul|mul)l?\s',dis)),'fallback_calls':len(re.findall(r'call[^\n]*<__div64_32>',dis))}
  if name=='O2':
   assert counts['const_power']=={'div':0,'mul':0,'fallback_calls':0}
   assert counts['const_nonpower']['div']==0 and counts['const_nonpower']['mul']>0 and counts['const_nonpower']['fallback_calls']==0
   assert counts['const_high']['div']==0 and counts['const_high']['mul']>0 and counts['const_high']['fallback_calls']==0
   assert counts['dynamic']['div']>0 and counts['dynamic']['fallback_calls']>0
  profiles.append({'name':name,'elf_sha256':sha(exe.read_bytes()),'exit':rc,'actual_disassembly':counts})
 # LP64 compiler source-only projection checks the original strict shift witness;
 # this is not an ILP32 UBSan profile. Original i386 target remains -fwrapv.
 cp=d/'strict.c';cp.write_text(source+'\nint main(void){volatile u64 result=const_high(0xffffffffffffffffULL);return result==0;}\n')
 exe=d/'strict';subprocess.check_call(['gcc','-std=gnu11','-O2','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
 r=subprocess.run([str(exe)],capture_output=True,text=True)
 strict={'exit':r.returncode,'diagnostic':r.stderr.strip().split('runtime error: ')[-1]}
 # Only claim observed compiler behavior. The exact source signed 1<<31 is
 # not strict C-defined irrespective of sanitizer optimization.
 src=checkout/'src/linux_div_u64_scalar_v1.hepta';obj=d/'native.o';obj.write_bytes(subprocess.check_output([str(cc)],input=src.read_bytes(),env={'PATH':''}))
 assert sha(obj.read_bytes())=="a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b"
 libpath=d/'native.so';subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(libpath),str(obj)])
 l=C.CDLL(str(libpath));q=l.native_linux_div_u64_scalar_v1;q.argtypes=[C.c_uint64,C.c_uint32];q.restype=C.c_uint64;remainder=l.native_linux_div_u64_remainder_scalar_v1;remainder.argtypes=q.argtypes;remainder.restype=C.c_uint32
 rows=[]
 for n in nums:
  for den in dens:
   want=expected[len(rows)];assert divmod(n,den)==want==(q(n,den),remainder(n,den));rows.append((n,den,*want))
 print(json.dumps({'upstream_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_blobs':{p.name:blob(p.read_bytes()) for p in (fixture,header,log,div)},'original_numeric_table_rows':len(rows),'actual_original_calls_per_i386_profile':len(rows)*2+6,'native_sha256':sha(obj.read_bytes()),'actual_i386_profiles':profiles,'host_forced32_strict_ubsan_high_divisor_observation':strict,'transcript_sha256':sha(json.dumps(rows).encode()),'scope':'Exact original generic32 do_div macro, __div64_const32, original default __arch_xprod_64 and generic __div64_32, original log2 helper with transparent pure fls shim. Actual ordinary i386 -fwrapv test of upstream numeric table including constant power, constant nonpower and dynamic fallback. No x86 architecture override claimed for this profile, no ILP32 HIA backend, no original strict C proof for high divisor signed shift in const expression. No kernel module/actual device/state or timer operation.'},indent=2,sort_keys=True))
