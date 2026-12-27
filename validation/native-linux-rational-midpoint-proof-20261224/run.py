#!/usr/bin/env python3
"""Independent exact-bounds and midpoint rational audit; ordinary numeric only."""
import ctypes as C,hashlib,itertools,json,pathlib,subprocess,sys,tempfile
P=pathlib.Path
repo,source,pack,qemu,libgcc=map(P,sys.argv[1:6]);repo=repo.resolve();source=source.resolve();pack=pack.resolve();qemu=qemu.resolve();libgcc=libgcc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
orig=repo/'tests/linux_reference/rational_locked/lib/math/rational.c';hdr=repo/'tests/linux_reference/rational_locked/include/linux/rational.h'
assert blob(orig.read_bytes())=="d2c34e629ee1d246548dd84f276852e237e10a1b"
cat=json.loads((pack/'catalog.json').read_text())['exports']
pins=[('native_linux_rational_best_approximation_v1','linux_rational_best_approximation_v1.hepta'),('native_linux_rational_best_approximation32_packed_v1','linux_rational_best_approximation32_scalar_v1.hepta')]
for n,p in pins:assert blob((source/p).read_bytes())==cat[n]['source_blob']
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(libgcc.read_bytes())=="fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0"
lib=pack/'ordinary_math_v15.so';assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
def walk(N,D,P,Q,W):
 n,d=N,D;u=(0,1);v=(1,0)
 while d:
  assert N==u[0]*d+v[0]*n and D==u[1]*d+v[1]*n and abs(u[0]*v[1]-v[0]*u[1])==1
  a,r=divmod(n,d);w=u[0]+a*v[0],u[1]+a*v[1]
  assert w[0]<=N and w[1]<=D and all(x<W for x in w)
  if w[0]>P or w[1]>Q:
   assert P>=u[0] and Q>=u[1]
   t=min((b-p)//step for b,p,step in zip((P,Q),u,v) if step);assert 0<=t<a
   semi=u[0]+t*v[0],u[1]+t*v[1]
   assert semi[0]<=P and semi[1]<=Q and u[1]*d<=D and v[1]*r<=D
   wrapped=2*t%W
   original=semi if not v[1] or wrapped>a or (wrapped==a and u[1]*d>v[1]*r) else v
   true=semi if not v[1] or 2*t>a or (2*t==a and u[1]*d>v[1]*r) else v
   wrap=bool(v[1] and 2*t>=W)
   assert (original!=true)==wrap
   if wrap:assert original==v and true==semi
   return original,true,wrap
  u,v=v,w;n,d=d,r
 return v,v,False
def distance_cmp(N,D,a,b):
 assert a[1] and b[1]
 x=abs(a[0]*D-N*a[1])*b[1];y=abs(b[0]*D-N*b[1])*a[1]
 return (x>y)-(x<y)
def independent(N,D,P,Q,res):
 if not 0<res[1]<=Q or not 0<=res[0]<=P:return False
 for den in range(1,Q+1):
  a=N*den//D
  for p in (min(P,a),min(P,a+1)):
   if distance_cmp(N,D,res,(p,den))>0:return False
 return True
small=[];wrap_examples=[]
for W in (8,16):
 total=bad=0
 for N,D,P,Q in itertools.product(range(W),range(1,W),range(1,W),range(1,W)):
  original,correct,wrapped=walk(N,D,P,Q,W)
  assert independent(N,D,P,Q,correct),(W,N,D,P,Q,correct)
  assert independent(N,D,P,Q,original)==(not wrapped)
  total+=1;bad+=wrapped
  if wrapped and len(wrap_examples)<4:wrap_examples.append((W,N,D,P,Q,original,correct))
 small.append({'word_modulus':W,'all_positive_bounds_denominator_rows':total,'guaranteed_midpoint_wrap_deviations':bad})
assert all(r['guaranteed_midpoint_wrap_deviations'] for r in small)
l=C.CDLL(str(lib));f32=l.native_linux_rational_best_approximation32_packed_v1;f32.argtypes=[C.c_uint32]*4;f32.restype=C.c_uint64
f64=l.native_linux_rational_best_approximation_v1;f64.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f64.restype=C.c_uint64
sys.dont_write_bytecode=True;sys.path.insert(0,str(repo/'tests'))
import test_linux_rational_best_approximation_v1_native as prior
prior.verify_lock()
rows={}
for w in (32,64):
 W=1<<w;M=W-1;inputs=set()
 for n,d in [(1,M),(2,M),(1,M-1),(M,M-1),(M-1,M),(M,2),(0,M),(M,M),(1,3),(27,32)]:
  for P,Q in [(1,W//2),(2,W//2),(M,M),(M,M-1),(M,W//2),(M,W//2-1),(1,1),(16,16),(100,20)]:
   inputs.add((n,d,P,Q))
 rs=[]
 for args in sorted(inputs):
  actual,true,wrapped=walk(*args,W)
  if w==32:packed=f32(*args);native=(packed&M,packed>>32)
  else:status,native=prior.call(f64,args);assert status==0
  assert native==actual and actual[1]>0 and true[1]>0
  assert distance_cmp(args[0],args[1],true,actual)==(-1 if wrapped else 0)
  rs.append((*args,*actual,*true,wrapped))
 assert any(r[-1] for r in rs)
 rows[w]=rs
with tempfile.TemporaryDirectory() as td:
 d=pathlib.Path(td);lp=d/'lp';lp.mkdir();cs=prior.refs(lp)
 for n,de,P,Q,p,q,_,_,_ in rows[64]:assert all(prior.original(f,(n,de,P,Q))==(p,q) for f in cs)
 inc=d/'linux';inc.mkdir()
 (inc/'rational.h').write_bytes(hdr.read_bytes());(inc/'compiler.h').write_text('');(inc/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
 (inc/'minmax.h').write_text('#define min(x,y) ((x)<(y)?(x):(y))\n');(inc/'limits.h').write_text('#define ULONG_MAX (~0UL)\n');(inc/'module.h').write_text('#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n')
 tar='#include <linux/rational.h>\n_Static_assert(sizeof(unsigned long)==4,"i386");\nstruct row{unsigned long n,d,p,q,pn,qn;};static const struct row rs[]={\n'+''.join('{'+','.join(str(v)+'UL' for v in a[:6])+'},\n' for a in rows[32])+'};\n'
 tar+='void _start(void){unsigned result=0;for(unsigned i=0;i<sizeof(rs)/sizeof(rs[0]);i++){const struct row*x=rs+i;unsigned long p=0,q=0;rational_best_approximation(x->n,x->d,x->p,x->q,&p,&q);if(p!=x->pn||q!=x->qn){result=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(result));__builtin_unreachable();}\n'
 prof=[]
 for name,opt in [('O0','-O0'),('O2','-O2'),('bad','-O2')]:
  cp=d/(name+'.c');cp.write_text(tar if name!='bad' else tar.replace('p!=x->pn','p!=x->pn+1UL',1));exe=d/name
  subprocess.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-I',str(d),opt,str(cp),str(orig),str(libgcc),'-o',str(exe)])
  assert 'ELF32' in subprocess.check_output(['readelf','-h',str(exe)],text=True)
  rc=subprocess.run([str(qemu),str(exe)]).returncode;assert rc==(name=='bad');prof.append({'name':name,'elf_sha256':sha(exe.read_bytes()),'exit':rc})
print(json.dumps({'original_blob':blob(orig.read_bytes()),'native_pack_sha256':sha(lib.read_bytes()),'source_blobs':{p:cat[n]['source_blob'] for n,p in pins},'reduced_width_exhaustive_independent_optimum':small,'small_wrap_examples':wrap_examples,'actual_full_width_rows':{str(w):{'rows':len(rs),'original_midpoint_wrap_deviations':sum(x[-1] for x in rs),'first_deviation':next(x for x in rs if x[-1])} for w,rs in rows.items()},'actual_i386_original_profiles':prof,'transcript_sha256':sha(json.dumps(rows,sort_keys=True).encode()),'scope':'Mathematical characterization for positive bounds and nonzero denominator only. Exact original fixed-width unsigned midpoint wrap deviation and otherwise closest bounded numerical ratio. All-width analytic proof separate from reduced-width exhaustive checks; actual LP64 original O0/O2/UBSan and true i386 C versus exact pack on full-width witnesses. Preserve original result, no actual device/clock/state, no compiler formal proof or production replacement.'},indent=2,sort_keys=True))
