#!/usr/bin/env python3
"""Ordinary umin/umax fixed-width value projection and original profile."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,ch,root,cc,qemu=map(P,sys.argv[1:6]);cc=cc.resolve();qemu=qemu.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(h.read_bytes())=="a0158db54a04117d2ce8a72f22dafc4df8299c3a"
assert blob(ch.read_bytes())=="cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","_Bool"];M=2**64-1
def normalize(k,x):
 if k==8:return int(bool(x))
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
def converted(k,x):return normalize(k,x)&(M if k in (3,7) else 2**32-1)
def model(m,a,b,x,y):return (min if m==0 else max)(converted(a,x),converted(b,y))
def macro(n):
 s=ch.read_text();m=re.search(r"^#define "+n+r"\(",s,re.M);assert m
 out=[]
 for l in s[m.start():].splitlines():
  out.append(l)
  if not l.endswith("\\"):break
 return "\n".join(out)+"\n"
base='#include <stdint.h>\n#include <stdbool.h>\n#include "minmax.h"\n'
names=[]
for a,b in itertools.product(range(9),repeat=2):
 name=f"p{a}_{b}";names.append(name)
 base+=f"uint64_t {name}(uint64_t m,uint64_t x,uint64_t y){{{T[a]} a=({T[a]})x;{T[b]} b=({T[b]})y;return m?umax(a,b):umin(a,b);}}\n"
paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_minmax_values_linked_v1.hepta','linux_uminmax_values_scalar_v1.hepta']]
with tempfile.TemporaryDirectory() as td:
 d=P(td);(d/'linux').mkdir();(d/'minmax.h').write_bytes(h.read_bytes())
 (d/'linux/compiler.h').write_text("#define __force\n#define __PASTE2(a,b) a##b\n#define __PASTE(a,b) __PASTE2(a,b)\n"+"".join(macro(n) for n in ["__UNIQUE_ID","is_signed_type","statically_true"]))
 (d/'linux/types.h').write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint32_t u32;typedef uint64_t u64;\n");(d/'linux/const.h').write_text("")
 (d/'linux/build_bug.h').write_text("#define BUG_I(c,m,id) do {extern void id(void) __attribute__((error(m))); if(c) id();}while(0)\n#define BUG_II(c,m,id) BUG_I(c,m,id)\n#define BUILD_BUG_ON_MSG(c,m) BUG_II(c,m,__UNIQUE_ID(local_bug_))\n")
 c=d/'ref.c';c.write_text(base);libs=[]
 for i,f in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'c{i}.so';subprocess.check_call(['gcc','-std=gnu2x','-shared','-fPIC','-I',str(d),*f,str(c),'-o',str(so)]);libs.append(C.CDLL(str(so)))
 def fn(l,n,k):
  f=getattr(l,n);f.argtypes=[C.c_uint64]*k;f.restype=C.c_uint64;return f
 def compile(data,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=data,env={'PATH':''}));return o
 obs=[compile(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(n,oo,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True)
  assert (r.returncode==0)==ok,r.stderr
  return fn(C.CDLL(str(so)),'native_linux_uminmax_value_v1',5) if ok else None
 fs=[link('fwd',obs),link('rev',obs[::-1])]
 for i in range(4):link(f'missing{i}',obs[:i]+obs[i+1:],False)
 raw=paths[-1].read_text();bad=[link('bad'+str(i),obs[:-1]+[compile(raw.replace(a,b,1).encode(),'mut'+str(i))]) for i,(a,b) in enumerate([('4294967295','18446744073709551615'),('branch ismin minimum(aa,bb) maximum(aa,bb)','branch ismin maximum(aa,bb) minimum(aa,bb)')])]
 assert bad[0](1,4,0,255,1)!=model(1,4,0,255,1)
 assert bad[1](0,0,0,1,2)!=1
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True);assert rel.count('R_X86_64_PLT32')==3
 rng=random.Random(992);digest=hashlib.sha256();rows=0;outside=0;target=[]
 edges=[0,1,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**63-1,2**63,M]
 for i,(a,b) in enumerate(itertools.product(range(9),repeat=2)):
  cs=[fn(l,names[i],3) for l in libs]
  for j,(x,y) in enumerate(list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(64)]):
   for m in range(2):
    e=model(m,a,b,x,y);assert all(f(m,x,y)==e for f in cs);assert all(f(m,a,b,x,y)==e for f in fs)
    rows+=1;outside+=normalize(a,x)<0 or normalize(b,y)<0
    digest.update(f'{m},{a},{b},{x},{y},{e}\n'.encode())
    if j%40==0:target.append((i,m,x,y,e))
 for f in fs:
  for m,a,b in [(2,0,0),(0,9,0),(0,0,9),(M,0,0)]:assert f(m,a,b,M,M)==0
 tar=base+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\n'
 tar+='typedef uint64_t(*F)(uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(names)+'};\n'
 tar+='struct row {uint32_t i,m; uint64_t x,y,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(r))+'},\n' for r in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->i](p->m,p->x,p->y)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 profile=[]
 for n,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu2x','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),*flags,str(cp),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');profile.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{p.name:blob(p.read_bytes()) for p in paths},'objects':{p.name:sha(o.read_bytes()) for p,o in zip(paths,obs)},'original_header_blob':blob(h.read_bytes()),'compiler_header_blob':blob(ch.read_bytes()),'rows':rows,'doc_nonnegative_rows':rows-outside,'outside_documented_nonnegative_but_defined_rows':outside,'type_pairs':81,'actual_plt32':3,'missing_providers':4,'compiled_mutants':2,'transcript_sha256':digest.hexdigest(),'true_i386_c_same_hia_rows':len(target),'i386_profiles':profile,'scope':'fixed-width integer values; original umin/umax unsigned-conversion chain, negative narrower values convert through unsigned int before wider unsigned. Negative inputs outside documented nonnegative domain but C-defined. No native i386 HIA backend, actual kernel callers or expression side effects.'},indent=2,sort_keys=True))
