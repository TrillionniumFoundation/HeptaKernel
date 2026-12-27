#!/usr/bin/env python3
"""Original width-dispatched ordinary numeric aliases; no real storage operation."""
import ctypes as C,hashlib,itertools,json,pathlib,random,re,subprocess,sys,tempfile
P=pathlib.Path
h,cst,g,arch,root,cc,qemu,libgcc=map(P,sys.argv[1:9]);cc=cc.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert [blob(p.read_bytes()) for p in (h,cst,g,arch)]==["1e8fb3efbc8ce9099e11f43db6ff3088f1570e46","565f309b9df8b158b8c5f91ccec25b55e957480d","25e7b4b58dcf55a395b9db72e01f2cd220da58a0","8a2d343f977ec788f29104b1fa76c7f3b7576e47"]
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
T=["uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t"];M=2**64-1;U=2**32-1
def norm(k,v):
 w=8<<(k&3);v&=(1<<w)-1;return v-(1<<w) if k>=4 and v>>(w-1) else v
def macro(s,n):
 p=re.search(r"^#\s*define "+n+r"(?:\(|\s+)",s,re.M);assert p,n;ls=[]
 for l in s[p.start():].splitlines():
  ls.append(l)
  if not l.endswith("\\"):break
 return "\n".join(ls)+"\n"
s=h.read_text();dispatch=s[s.index('#if BITS_PER_LONG == 32'):s.index('#endif',s.index('#if BITS_PER_LONG == 32'))+6]+'\n'
assert 'DIV_ROUND_UP_SECTOR_T' in dispatch
base='#include <stdint.h>\n'+macro(cst.read_text(),'__KERNEL_DIV_ROUND_UP')+''.join(macro(s,n) for n in ('DIV_ROUND_UP','DIV_ROUND_DOWN_ULL','DIV_ROUND_UP_ULL','sector_div'))+dispatch
generic=macro(g.read_text().split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0],'do_div')
x86=macro(arch.read_text().split('#ifdef CONFIG_X86_32',1)[1].split('#else\n# include <asm-generic/div64.h>',1)[0],'do_div')
for i,t in enumerate(T):
 base+=f'__attribute__((noinline,noclone)) uint64_t f{i}(uint64_t m,uint64_t x,uint64_t y){{unsigned long long n=x;{t} b=({t})y;if(m==0)return DIV_ROUND_UP_SECTOR_T(n,b);uint32_t r=sector_div(n,b);return m==1?n:r;}}\n'
def reference(width,target=False):
 return f'#define BITS_PER_LONG {width}\n'+('#define is_power_of_2(n) (__builtin_trap(),0)\n#define ilog2(n) (__builtin_trap(),0)\n'+x86 if target else generic)+base
oldpaths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_math64_div_scalar_v1.hepta','linux_div_u64_scalar_v1.hepta','linux_round_up_mixed_scalar_v1.hepta','linux_ull_round_mixed_scalar_v1.hepta','linux_sector_numeric_alias_scalar_v1.hepta']]
paths=oldpaths[:5]+[root/'validation/native-linux-sector-numeric-stack-candidate-20261224/candidate.hepta']
paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'
with tempfile.TemporaryDirectory() as td:
 d=P(td);refs={}
 def f(l,n,k,rt=C.c_uint64):
  z=getattr(l,n);z.argtypes=[C.c_uint64]*k;z.restype=rt;return z
 for w in (64,32):
  refs[w]=[]
  for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
   cp=d/f'c{w}_{i}.c';cp.write_text(reference(w));so=d/f'c{w}_{i}.so'
   subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)])
   l=C.CDLL(str(so));refs[w].append([f(l,f'f{j}',3) for j in range(8)])
 def comp(raw,n):
  o=d/(n+'.o');o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));return o
 obs=[comp(p.read_bytes(),f'n{i}') for i,p in enumerate(paths)]
 def link(oo,n,ok=True):
  so=d/(n+'.so');r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok,r.stderr
  if ok:
   l=C.CDLL(str(so));return [f(l,'native_linux_sector_round_alias_flags_v1',4),f(l,'native_linux_sector_round_alias_value_v1',4),f(l,'native_linux_sector_div_alias_flags_v1',3),f(l,'native_linux_sector_div_alias_quotient_v1',3),f(l,'native_linux_sector_div_alias_remainder_v1',3,C.c_uint32)]
 old=[comp(p.read_bytes(),f'old{i}') for i,p in enumerate(oldpaths)]
 fs=[link(obs,'fwd'),link(obs[::-1],'rev'),link(old,'old')] 
 for i in range(5):link(obs[:i]+obs[i+1:],f'missing{i}',False)
 raw=paths[-1].read_text()
 muts=[('num:u64 = int.sub.wrap(sum,one2)','num:u64 = int.add.wrap(sum,one2)',1,(1,3,5,2),3),('branch empty invalid() divide(cn,low)','branch empty invalid() invalid()',3,(3,5,2),2),('r:u32 = call(dn,dd)','r:u32 = call(dn,dd)',4,(3,5,2),1)]
 muts[2]=('  r:u32 = call(dn,dd)', '  r:u32 = const() {"value":0}',4,(3,5,2),1)
 # Keep the imported remainder provider live in the candidate; mutate its call argument instead.
 muts[2]=('  r:u32 = call(dn,dd)', '  n0:u64 = const() {"value":0}\n  r:u32 = call(n0,dd)',4,(3,5,2),1)
 # A wrong quotient numerator preserves the typed call and all div-zero guards.
 muts[1]=('  r:u64 = call(dn,dd)', '  n0:u64 = const() {"value":0}\n  r:u64 = call(n0,dd)',3,(3,5,2),2)
 for i,(a,b,j,args,want) in enumerate(muts):
  assert a in raw;assert link(obs[:-1]+[comp(raw.replace(a,b,1).encode(),f'mut{i}')],f'bad{i}')[j](*args)!=want
 rel=subprocess.check_output(['readelf','-Wr',str(obs[-1])],text=True);assert sum('R_X86_64_PLT32' in l for l in rel.splitlines())==9
 rng=random.Random(731);edges=[0,1,2,3,127,128,255,256,32767,32768,65535,65536,2**31-1,2**31,U,2**32,2**32+1,2**63-1,2**63,M-1,M]
 digest=hashlib.sha256();rows=0;defined64=0;defined32=0;divdefined=0;crossdiff=0;target=[];bad32=0
 for k in range(8):
  vs=list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(512)]
  for j,(n,b) in enumerate(vs):
   x=norm(k,b);full=x&M;low=x&U;num=(n+full-1)&M
   f64=2*(x<0)+8*(full==0);f32=2*(low==0)+8*(low!=full)
   v64=num//full if full else 0;v32=num//low if low else 0;q,r=divmod(n,low) if low else (0,0)
   assert all((f[0](0,k,n,b),f[1](0,k,n,b),f[0](1,k,n,b),f[1](1,k,n,b),f[2](k,n,b),f[3](k,n,b),f[4](k,n,b))==(f64,v64,f32,v32,f32,q,r) for f in fs)
   if full:
    defined64+=1;assert all(z[k](0,n,b)==v64 for z in refs[64])
   if low:
    defined32+=1;divdefined+=1;assert all(z[k](0,n,b)==v32 for z in refs[32])
    for w in (32,64):assert all((z[k](1,n,b),z[k](2,n,b))==(q,r) for z in refs[w])
    if j%17==0:target.extend([(k,0,n,b,v32),(k,1,n,b,q),(k,2,n,b,r)])
    crossdiff+=bool(full and v64!=v32)
   else:bad32+=1
   digest.update(f'{k},{n},{b},{f64},{v64},{f32},{v32},{q},{r}\n'.encode());rows+=1
 for f in fs:
  assert (f[0](2,0,1,1),f[1](2,0,1,1),f[2](8,1,1),f[3](8,1,1),f[4](8,1,1))==(1,0,1,0,0)
 controls=[]
 for w,k,b in [(64,3,0),(32,3,2**32),(64,0,0)]:
  cp=d/f'ub{w}_{k}.c';cp.write_text(reference(w)+f'\nint main(void){{return f{k}({0 if k==3 else 1},5,{b}ULL);}}\n')
  exe=d/f'ub{w}_{k}';subprocess.check_call(['gcc','-std=gnu11','-O0','-fsanitize=undefined','-fno-sanitize-recover=all',str(cp),'-o',str(exe)])
  a=subprocess.run([str(exe)],capture_output=True,text=True);assert a.returncode and 'division by zero' in a.stderr;controls.append({'width':w,'kind':k,'raw_divisor':b,'exit':a.returncode,'diagnostic':a.stderr.split('runtime error: ')[-1].strip()})
 tar=reference(32,True)+'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\ntypedef uint64_t(*F)(uint64_t,uint64_t,uint64_t);static F fn[]={'+','.join(f'f{i}' for i in range(8))+'};\nstruct row {uint32_t k,m;uint64_t n,d,v;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+('U' if i<2 else 'ULL') for i,v in enumerate(row))+'},\n' for row in target)+'};\n'
 tar+='void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(fn[p->k](p->m,p->n,p->d)!=p->v){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 prof=[]
 for n,opt in [('O0','-O0'),('O2','-O2'),('bad','-O2')]:
  cp=d/(n+'.c');cp.write_text(tar if n!='bad' else tar.replace('!=p->v','!=p->v+1ULL',1));exe=d/n
  subprocess.check_call(['gcc','-std=gnu11','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,str(cp),str(libgcc),'-o',str(exe)])
  hd=subprocess.check_output(['readelf','-h',str(exe)],text=True);assert 'ELF32' in hd and 'Intel 80386' in hd
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(n=='bad');prof.append({'name':n,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
 print(json.dumps({'source_blobs':{str(p.relative_to(root)):blob(p.read_bytes()) for p in paths},'objects':{str(p.relative_to(root)):sha(o.read_bytes()) for p,o in zip(paths,obs)},'rows_per_candidate_output_group':rows,'defined_LP64_round_rows':defined64,'defined_forced32_round_rows':defined32,'defined_local_div_quotient_remainder_rows_each_profile':divdefined,'actual_width_result_divergences':crossdiff,'low32_zero_refusals':bad32,'actual_ubsan':controls,'actual_i386_rows':len(target),'actual_i386_profiles':prof,'compiled_mutants':len(muts),'missing_providers':5,'actual_direct_plt32_sites':9,'transcript_sha256':digest.hexdigest(),'scope':'Exact original math.h aliases for ordinary explicit unsigned64 and eight fixed-width divisor types. LP64 original branch and forced32 host generic do_div tested independently; actual i386 O0/O2 dynamic x86 do_div branch (constant branch deliberately not qualified). Original return flags from canonical rounding providers are profile-specific (LP64 bit8 zero, bit2 negative; ILP32 bit2 low32 zero, bit8 truncation), no actual disk/sector/IO, storage state, memory address, pointer HIA or production replacement.'},indent=2,sort_keys=True))
