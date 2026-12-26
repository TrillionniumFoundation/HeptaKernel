#!/usr/bin/env python3
"""Replay public original wide arithmetic table on real ordinary i386 C."""
import ctypes as C,hashlib,json,pathlib,re,subprocess,sys,tempfile
P=pathlib.Path
fixture,ref,repo,checkout,cc,qemu,libgcc=map(P,sys.argv[1:8]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
dsrc=ref/'wide_mul_div_locked/lib/math/div64.c';mh=ref/'div_u64_locked/include/linux/math64.h';mathh=ref/'int_pow_locked/include/linux/math.h'
assert [blob(p.read_bytes()) for p in (fixture,dsrc,mh,mathh)]==["d12dc05938fb53202aeff6114c67e09a1dca8757","0b10ded09a9bc1a571e4c699c788c06d3f88000d","99189410d4bb73dd8ecaf63f998b87ca47d31506","1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"]
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
assert subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True).strip()=="2c849f7913840d7b34e8757671a2030caa0ac7f7"
runner=repo/'validation/native-linux-generic32-division-20261224/run.py';generic32=checkout/'src/linux_generic32_division_scalar_v1.hepta'
base=subprocess.check_output([sys.executable,str(runner),str(dsrc),str(mathh),str(checkout),str(generic32),str(cc),'--emit-c'],text=True)
ht=mh.read_text();dt=dsrc.read_text()
helpers='\n'.join(re.search(r'static inline u64 '+name+r'\([^\n]*\)\n\{.*?\n\}',ht,re.S).group(0) for name in ('mul_u32_u32','add_u64_u32'))
wide=dt[dt.index('#if !defined(mul_u64_add_u64_div_u64) || defined(test_mul_u64_add_u64_div_u64)'):]
def macro(s,n):
 p=re.search(r'^#define '+n+r'\(',s,re.M);assert p;ls=[]
 for l in s[p.start():].splitlines():
  ls.append(l)
  if not l.endswith('\\'):break
 return '\n'.join(ls)+'\n'
source=base+'''
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define unlikely(x) (x)
#define OPTIMIZER_HIDE_VAR(v) ((void)(v))
#define do_div(n,d) ({u32 tmp_d=(d);u32 rem=__div64_32(&(n),tmp_d);rem;})
'''+helpers+'\n#define mul_u32_u32 mul_u32_u32\n'+wide+'\n'+macro(ht,'mul_u64_u64_div_u64')+macro(ht,'mul_u64_u64_div_u64_roundup')+'\n'
f=fixture.read_text()
table=f[f.index('typedef struct { u64 a;'):f.index('/*\n * The above table')]
rows=[tuple(int(v,0) for v in m) for m in re.findall(r'\{\s*(0x[\da-f]+),\s*(0x[\da-f]+),\s*(0x[\da-f]+),\s*(0x[\da-f]+),\s*([01])\s*\}',table)]
assert len(rows)==28
source+='typedef unsigned int uint;\n'+table+'''
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
_Static_assert(BITS_PER_ITER==16,"actual generic digit width");
static int all(void){
 for(u32 i=0;i<sizeof(test_values)/sizeof(test_values[0]);i++){
  const test_params*p=&test_values[i];
  u64 floor=mul_u64_u64_div_u64(p->a,p->b,p->d);
  u64 ceil=mul_u64_u64_div_u64_roundup(p->a,p->b,p->d);
  if(floor!=p->result||ceil!=p->result+p->round_up)return 1;
 }return 0;
}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
with tempfile.TemporaryDirectory() as td:
 d=P(td);profiles=[]
 for name,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  c=d/(name+'.c');c.write_text(source if name!='bad' else source.replace('floor!=p->result','floor!=p->result+1ULL',1));exe=d/name
  subprocess.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(c),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(name=='bad')
  profiles.append({'name':name,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 manifest=json.loads((repo/'validation/native-linux-math-closure-v15-20261224/receipt.json').read_text())
 paths=['src/'+n for n in ('linux_wide_product_scalar_v1.hepta','linux_wide_mul_div_scalar_v1.hepta','linux_wide_mul_div_linked_scalar_v1.hepta')]
 objs=[]
 for i,p in enumerate(paths):
  b=(checkout/p).read_bytes();assert blob(b)==manifest['sources'][p]['blob'];o=d/f'n{i}.o';o.write_bytes(subprocess.check_output([str(cc)],input=b,env={'PATH':''}));assert sha(o.read_bytes())==manifest['sources'][p]['object_sha256'];objs.append(o)
 def native(l,n,k,rt=C.c_uint64):
  f=getattr(l,n);f.argtypes=[C.c_uint64]*k;f.restype=rt;return f
 libs=[]
 for name,oo in [('fwd',objs),('rev',objs[::-1])]:
  so=d/(name+'.so');subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)]);libs.append(C.CDLL(str(so)))
 for a,b,den,q,up in rows:
  assert q==a*b//den and q+up==(a*b+den-1)//den
  for l in libs:
   for profile in ('scalar','linked'):
    assert native(l,f'native_linux_mul_u64_u64_div_u64_{profile}_v1',3)(a,b,den)==q
    assert native(l,f'native_linux_mul_u64_add_u64_div_u64_generic_{profile}_v1',4)(a,b,den-1,den)==q+up
 print(json.dumps({'source_head':manifest['checkout'],'original_upstream_blob':blob(fixture.read_bytes()),'original_table_rows':len(rows),'actual_i386_floor_ceil_calls_per_profile':2*len(rows),'actual_i386_profiles':profiles,'native_sources':{p:manifest['sources'][p] for p in paths},'native_link_orders':2,'transcript_sha256':sha(json.dumps(rows).encode()),'scope':'Actual original i386 pure generic16 automatic digit-width arithmetic with exact upstream original wide table and real original round macros, no timing/module or device behavior. Exact original generic32 slow arithmetic shim on selected numeric operation, not architecture override. Canonical HIA ordinary native replay only; no native i386 HIA or production claim.'},indent=2,sort_keys=True))
