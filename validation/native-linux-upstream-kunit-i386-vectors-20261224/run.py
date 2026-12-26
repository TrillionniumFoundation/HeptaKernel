#!/usr/bin/env python3
"""Real i386 original C comparison for six public ordinary KUnit math arrays."""
import ctypes as C,hashlib,json,pathlib,re,struct,subprocess,sys,tempfile
P=pathlib.Path
repo,up,gcd,lib,qemu,libgcc=map(P,sys.argv[1:7]);qemu=qemu.resolve();libgcc=libgcc.resolve();repo=repo.resolve();up=up.resolve();lib=lib.resolve();gcd=gcd.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
r=repo/'tests/linux_reference';receipt=(repo/'validation/native-linux-upstream-kunit-math-vectors-20261224/receipt.json').read_bytes()
assert blob(receipt)=="042596539edd1139e9d9bec55f81c57657e00669"
historical=json.loads(receipt)
for n,h in historical['upstream_test_blobs'].items():assert blob((up/(n+'_kunit.c')).read_bytes())==h
assert blob(gcd.read_bytes())=="62efca6787aef244b769b82a28b36aa304db2104"
sqrt=r/'int_sqrt_locked/lib/math/int_sqrt.c';assert blob(sqrt.read_bytes())=="a8170bb9142f396263a4164db4d83ba56665bdef"
locknames=['native-linux-int-pow-v1-linux-source-lock.json','native-linux-int-log-v1-linux-source-lock.json','native-linux-rational-best-approximation-v1-linux-source-lock.json','native-linux-polynomial-calc-v1-linux-source-lock.json'];dirs=['int_pow_locked','int_log_locked','rational_locked','polynomial_locked']
for name,folder in zip(locknames,dirs):
 lock=json.loads((repo/'compatibility'/name).read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
 for f in lock['files']:
  b=(r/folder/f['path']).read_bytes();assert blob(b)==f['git_blob'] and sha(b)==f['sha256']
def function(s,name):
 p=re.search(r'^[^\n#]*\b'+name+r'\([^\n]*\)\n\{',s,re.M);assert p,name
 e=re.search(r'^\}',s[p.end():],re.M);assert e
 return s[p.start():p.end()+e.end()]+'\n'
g=function(gcd.read_text(),'gcd');g,n=re.subn(r'^#if !defined\(CONFIG_CPU_NO_EFFICIENT_FFS\)\n.*?^#endif\n','',g,count=1,flags=re.M|re.S);assert n==1
s=function(sqrt.read_text(),'int_sqrt')
def macro(text,name):
 p=re.search(r'^#define '+name+r'\(',text,re.M);assert p;ls=[]
 for l in text[p.start():].splitlines():
  ls.append(l)
  if not l.endswith('\\'):break
 return '\n'.join(ls)+'\n'
records=[x for x in historical['records'] if x['family']!='gcd64'];assert len(records)==82
l=C.CDLL(str(lib));u64=C.c_uint64;u32=C.c_uint32
def f(n,types,rt):
 t=getattr(l,n);t.argtypes=types;t.restype=rt;return t
M=2**64-1;U=2**32-1
head='''#include <stdint.h>
#include <stdbool.h>
#include <linux/polynomial.h>
#include <linux/rational.h>
#include <linux/int_log.h>
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
uint64_t int_pow(uint64_t,unsigned int);
unsigned long gcd(unsigned long,unsigned long);
unsigned long int_sqrt(unsigned long);
static int check(void){
'''
lines=[];poly_count=0
for row in records:
 name=row['family'];a=row['args'];v=row['expected']
 if name=='gcd32':
  assert f('native_linux_gcd_u32_typed_v1',[u32,u32],u32)(*a)==v
  lines.append(f'if(gcd({a[0]}UL,{a[1]}UL)!={v}UL)return 1;')
 elif name in ('intlog2','intlog10'):
  assert f('native_linux_'+name+'_scalar_v1',[u32],u32)(*a)==v
  lines.append(f'if({name}({a[0]}U)!={v}U)return 2;')
 elif name=='int_pow':
  assert f('native_linux_int_pow_scalar_v1',[u64,u32],u64)(*a)==v
  lines.append(f'if(int_pow({a[0]}ULL,{a[1]}U)!={v}ULL)return 3;')
 elif name=='int_sqrt':
  assert f('native_linux_int_sqrt_u32_typed_v1',[u32],u32)(*a)==v
  lines.append(f'if(int_sqrt({a[0]}UL)!={v}UL)return 4;')
 elif name=='rational':
  z=f('native_linux_rational_best_approximation32_packed_v1',[u32]*4,u64)(*a);assert (z&U,z>>32)==tuple(v)
  lines.append('{unsigned long n=0,d=0;rational_best_approximation('+','.join(str(x)+'UL' for x in a)+f',&n,&d);if(n!={v[0]}UL||d!={v[1]}UL)return 5;}}')
 else:
  assert name=='polynomial';x,t,terms=a;poly_count+=1
  p=struct.pack('<2i',x,t)+b''.join(struct.pack('<I3i',*w) for w in terms);ib=C.create_string_buffer(p);ob=C.create_string_buffer(b'x'*12)
  assert f('native_linux_polynomial_calc32_linked_v1',[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t],u64)(ib,len(p),C.addressof(ob)+4,4)==0
  assert ob.raw==b'xxxx'+struct.pack('<i',v)+b'xxxx\0' and ib.raw==p+b'\0'
  body=','.join('{'+','.join(str(z) for z in w)+'}' for w in terms)
  lines.append(f'{{static const struct {{long total;struct polynomial_term terms[{len(terms)}];}} p={{{t},{{{body}}}}};if(polynomial_calc((const struct polynomial*)&p,{x}L)!={v}L)return 6;}}')
assert poly_count==16
harness=head+'\n'.join(lines)+'''
return 0;}
__attribute__((noreturn)) void _start(void){int r=check();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
with tempfile.TemporaryDirectory() as td:
 d=P(td);inc=d/'linux';asm=d/'asm';inc.mkdir();asm.mkdir()
 (inc/'types.h').write_text('#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n')
 (inc/'export.h').write_text('#define EXPORT_SYMBOL(x)\n#define EXPORT_SYMBOL_GPL(x)\n')
 (inc/'module.h').write_text('#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n')
 (inc/'compiler.h').write_text('')
 (inc/'limits.h').write_text('#define ULONG_MAX (~0UL)\n')
 (inc/'minmax.h').write_text('#define min(x,y) ((x)<(y)?(x):(y))\n')
 (inc/'kernel.h').write_text('#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n#define unlikely(x) (x)\n')
 (inc/'bitops.h').write_text('#include <stdint.h>\nstatic inline int fls(uint32_t x){return x?32-__builtin_clz(x):0;}\n')
 (asm/'bug.h').write_text('extern unsigned warnings;\n#define WARN_ON(x) ((x)?++warnings:0)\n')
 (inc/'math.h').write_text(macro((r/'polynomial_locked/include/linux/math.h').read_text(),'mult_frac'))
 for name,folder in [('polynomial','polynomial_locked'),('rational','rational_locked'),('int_log','int_log_locked')]:
  (inc/(name+'.h')).write_bytes((r/folder/'include/linux'/(name+'.h')).read_bytes())
 pure=d/'gs.c';pure.write_text('#include <stdint.h>\n#define swap(a,b) do{unsigned long t=(a);(a)=(b);(b)=t;}while(0)\nstatic inline unsigned long __fls(unsigned long x){return sizeof(unsigned long)*8-1-__builtin_clzl(x);}\nunsigned warnings;\n'+g+s)
 orig=[r/'int_pow_locked/lib/math/int_pow.c',r/'int_log_locked/lib/math/int_log.c',r/'rational_locked/lib/math/rational.c',r/'polynomial_locked/lib/math/polynomial.c',pure]
 profiles=[]
 for name,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(name+'.c');cp.write_text(harness if name!='bad' else harness.replace('gcd(48UL,18UL)!=6UL','gcd(48UL,18UL)!=7UL',1));exe=d/name
  subprocess.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),*map(str,orig),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(name=='bad');profiles.append({'name':name,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'original_fixture_receipt_blob':blob(receipt),'original_upstream_test_blobs':historical['upstream_test_blobs'],'native_pack_sha256':sha(lib.read_bytes()),'rows':len(records),'actual_i386_original_profiles':profiles,'original_family_counts':{n:sum(r['family']==n for r in records) for n in sorted({r['family'] for r in records})},'records_sha256':sha(json.dumps(records,sort_keys=True).encode()),'scope':'Six original public exact KUnit vector arrays, genuine original pure i386 C numeric implementations and exact already-built ordinary native HIA pack. Original GCD uses selected slow pure body only, log warnings use local C counter stub, polynomial C caller owns copied descriptor. No full KUnit framework, cached prime suite, real kernel state, native i386 HIA or production substitution.'},indent=2,sort_keys=True))
