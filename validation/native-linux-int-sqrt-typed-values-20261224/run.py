#!/usr/bin/env python3
"""Existing exact sqrt numerical provider with fixed-width u32 result adapters."""
import ctypes as C,hashlib,itertools,json,math,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
src,h,old,root,cc,qemu=map(P,sys.argv[1:7]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(src.read_bytes())=="a8170bb9142f396263a4164db4d83ba56665bdef"
assert blob(h.read_bytes())=="1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
assert blob(old.read_bytes())=="890bf1f86f1b5bf55ad7a501a67d93d79ab16222"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
M=2**64-1;U=2**32-1
def function(s,name):
 p=re.search(r"^[^\n#]*\b"+name+r"\([^\n]*\)\n\{",s,re.M);assert p,name
 e=re.search(r'^\}',s[p.end():],re.M);assert e
 return s[p.start():p.end()+e.end()]+'\n'
s32=function(src.read_text(),'int_sqrt');s64=function(src.read_text(),'int_sqrt64');inline64=function(h.read_text(),'int_sqrt64')
prefix='#include <stdint.h>\n#define ULONG_MAX (~0UL)\ntypedef uint32_t u32;typedef uint64_t u64;\nstatic inline unsigned long __fls(unsigned long x){return sizeof(unsigned long)*8-1-__builtin_clzl(x);}\nstatic inline int fls64(u64 x){return x?64-__builtin_clzll(x):0;}\n'
wrapper='uint64_t f32(uint64_t n){return int_sqrt((u32)n);}\nuint64_t f64(uint64_t n){return int_sqrt64(n);}\n'
hostbase=prefix+s32+inline64+wrapper
targetbase=prefix+s32+s64+wrapper
paths=[old,root/'src/linux_int_sqrt_typed_v1.hepta']
with tempfile.TemporaryDirectory() as td:
 d=P(td);c=d/'ref.c';c.write_text(hostbase);refs=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(c),'-o',str(so)])
  l=C.CDLL(str(so));fs=[]
  for name in ('f32','f64'):
   f=getattr(l,name);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fs.append(f)
  refs.append(fs)
 def compile(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 assert sha(obs[0].read_bytes())=='6784b8883f78e15ad4bb05854e92e941161e69a762263f2f7c6e79d053b5e899'
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  if ok:return C.CDLL(str(so))
 fs=[];oldfs=[]
 for oo,n in [(obs,'fwd'),(obs[::-1],'rev')]:
  lib=link(n,oo);ff=[];fo=[]
  for name,typ in [('native_linux_int_sqrt_u32_typed_v1',C.c_uint32),('native_linux_int_sqrt64_typed_v1',C.c_uint64)]:
   f=getattr(lib,name);f.argtypes=[typ];f.restype=C.c_uint32;ff.append(f)
  for name in ('native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1'):
   f=getattr(lib,name);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fo.append(f)
  fs.append(ff);oldfs.append(fo)
 link('missing',obs[1:],False)
 raw=paths[1].read_text()
 mutants=[('  r:u64 = call(wide) {"function":"native_linux_int_sqrt32_v1"}\n  out:u32 = int.cast(r)', '  r:u64 = call(wide) {"function":"native_linux_int_sqrt32_v1"}\n  one:u64 = const() {"value":1}\n  altered:u64 = int.add.wrap(r,one)\n  out:u32 = int.cast(altered)',0,81,9),('  r:u64 = call(n) {"function":"native_linux_int_sqrt64_v1"}\n  out:u32 = int.cast(r)','  r:u64 = call(n) {"function":"native_linux_int_sqrt64_v1"}\n  one:u64 = const() {"value":1}\n  altered:u64 = int.sub.wrap(r,one)\n  out:u32 = int.cast(altered)',1,2**40,2**20)]

 for i,(a,b,mode,x,want) in enumerate(mutants):
  assert a in raw;o=compile(raw.replace(a,b,1).encode(),'mut'+str(i));l=link('bad'+str(i),[obs[0],o])
  n='native_linux_int_sqrt_u32_typed_v1' if mode==0 else 'native_linux_int_sqrt64_typed_v1';f=getattr(l,n);f.argtypes=[C.c_uint32 if mode==0 else C.c_uint64];f.restype=C.c_uint32;assert f(x)!=want
 wrong=raw.replace('native_linux_int_sqrt64_v1(u64) -> (u64)','native_linux_int_sqrt64_v1(u64) -> (u32)')
 assert subprocess.run([str(cc)],input=wrong.encode(),capture_output=True,env={'PATH':''}).returncode!=0
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True);assert rel.count('R_X86_64_PLT32')==2
 rng=random.Random(735);digest=hashlib.sha256();rows=[0,0];intervals=[0,0];target=[];bounds=[0,0];high=0
 for mode,mask in [(0,U),(1,M)]:
  maxroot=math.isqrt(mask)
  def check(n,known=None):
   nonlocal_dummy=0
   x=n&mask;r=math.isqrt(x)
   if known is not None:assert r==known
   assert r*r<=x<(r+1)*(r+1) and r<=maxroot
   assert all(f[mode](n)==r for f in refs+oldfs)
   assert all(f[mode](x)==r for f in fs)
   if rows[mode]%41==0:target.append((mode,n,r))
   digest.update(f'{mode},{n},{r}\n'.encode());rows[mode]+=1
  roots=set(range(1024))|{maxroot,maxroot-1}
  roots|={x for k in range(maxroot.bit_length()) for x in (max(0,(1<<k)-1),1<<k,min(maxroot,(1<<k)+1))}
  roots|={rng.randrange(maxroot+1) for _ in range(2048)}
  for r in sorted(roots):
   lo=r*r;hi=min(mask,(r+1)*(r+1)-1);assert hi-lo+1==2*r+1
   intervals[mode]+=1;check(lo,r);check(hi,r)
   if lo:check(lo-1,r-1)
   if hi<mask:check(hi+1,r+1)
  for _ in range(2048):check(rng.getrandbits(64))
  for x in (0,1,2,3,mask-1,mask,2**32,2**32+1,M):check(x)
 tar=targetbase+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='struct row {uint32_t m;uint64_t n,r;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i==0 else 'ULL') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if((p->m?f64(p->n):f32(p->n))!=p->r){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->r','!=p->r+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_sqrt_blob':blob(src.read_bytes()),'original_math_header_blob':blob(h.read_bytes()),'original_function_sha256':{'int_sqrt':sha(s32.encode()),'int_sqrt64_32':sha(s64.encode()),'int_sqrt64_64_inline':sha(inline64.encode())},'rows_by_width':rows,'square_intervals_checked_by_width':intervals,'actual_plt32':2,'missing_provider':1,'typed_mismatch_refused':True,'compiled_mutants':2,'transcript_sha256':digest.hexdigest(),'true_i386_c_same_hia_rows':len(target),'i386_profiles':prof,'scope':'typed fixed-width result provider consolidation, exact original ordinary int_sqrt and int_sqrt64 C functions with explicit pure fls numeric builtin support and ULONG_MAX defined as target-width ~0UL; old exact native provider and independent square interval proof. u32 and u64 domain boundaries including maximal root; no duplicate full original routine count, native i386 HIA or kernel integration.'},indent=2,sort_keys=True))
