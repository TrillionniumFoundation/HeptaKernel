#!/usr/bin/env python3
"""Replay public upstream numerical KUnit vectors, not KUnit kernel execution."""
import ctypes as C,hashlib,importlib.util,json,math,pathlib,re,struct,subprocess,sys,tempfile
sys.dont_write_bytecode=True
P=pathlib.Path
up,original_repo,checkout,gcd,cc=map(P,sys.argv[1:6]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
pin="7b61f5be10a8c6c5cab8e229743212aeaca1b597"
assert subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True).strip()==pin
fixtures={'gcd':'ede1883583b1dc969f8764a12a9d120683e79aad','int_log':'14e854146cb44e880bba4b93d2f4a78c80a66833','int_pow':'34b33677d4580a1a9883dee1b5bbc87e2b8c4d82','int_sqrt':'1798e1312eb71ba7e0003c0c9d5779cc62f1b20d','polynomial':'ef443b57fc1231f2641c207decda4ed1146210fd','rational':'47486a95f088599c09c57898f8c0496afa99b267'}
src={n:(up/(n+'_kunit.c')).read_text() for n in fixtures}
assert {n:blob((up/(n+'_kunit.c')).read_bytes()) for n in fixtures}==fixtures
assert blob(gcd.read_bytes())=="62efca6787aef244b769b82a28b36aa304db2104"
sqrt=original_repo/'tests/linux_reference/int_sqrt_locked/lib/math/int_sqrt.c'
assert blob(sqrt.read_bytes())=="a8170bb9142f396263a4164db4d83ba56665bdef"
M=2**64-1;U=2**32-1
def numeric(token,w=64):
 t=token.strip()
 if t=='ULONG_MAX':return (1<<w)-1
 if t=='U64_MAX':return M
 if t=='U32_MAX':return U
 return int(re.sub(r'[UL]+$','',t),0)
def table(s,name,w=64):
 b=re.search(r'\b'+name+r'\[\]\s*=\s*\{(.*?)\n\};',s,re.S).group(1)
 rows=[]
 for line in re.finditer(r'\{([^{}]+?),\s*"[^"]*"\s*\}',b):
  rows.append(tuple(numeric(i,w) for i in line.group(1).split(',')))
 return rows
def function(s,name):
 p=re.search(r'^[^\n#]*\b'+name+r'\([^\n]*\)\n\{',s,re.M);assert p,name
 e=re.search(r'^\}',s[p.end():],re.M);assert e
 return s[p.start():p.end()+e.end()]+'\n'
graw=function(gcd.read_text(),'gcd')
gbody,n=re.subn(r'^#if !defined\(CONFIG_CPU_NO_EFFICIENT_FFS\)\n.*?^#endif\n','',graw,count=1,flags=re.M|re.S);assert n==1
cbase='#include <stdint.h>\n#define swap(a,b) do{unsigned long t=(a);(a)=(b);(b)=t;}while(0)\nstatic inline unsigned long __fls(unsigned long x){return sizeof(unsigned long)*8-1-__builtin_clzl(x);}\n'+gbody+function(sqrt.read_text(),'int_sqrt')
sys.path.insert(0,str((original_repo/"tests").resolve()))
def module(file):
 p=original_repo/'tests'/file;spec=importlib.util.spec_from_file_location(file[:-3],p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
powmod=module('test_linux_int_pow_v1_native.py');powmod.verify_locks()
logmod=module('test_linux_int_log_v1_native.py');logmod.verify_table()
ratmod=module('test_linux_rational_best_approximation_v1_native.py');ratmod.verify_lock()
polmod=module('test_linux_polynomial_calc_v1_native.py');polmod.verify_lock()
g64=table(src['gcd'],'params');g32=table(src['gcd'],'params',32)
l2=table(src['int_log'],'intlog2_params');l10=table(src['int_log'],'intlog10_params')
pw=table(src['int_pow'],'params');sq=table(src['int_sqrt'],'params');rat=table(src['rational'],'test_parameters')
ps=re.sub(r'/\*.*?\*/','',src['polynomial'],flags=re.S);polys={}
for m in re.finditer(r'static const struct polynomial (\w+) = \{\s*\.total_divider\s*=\s*(-?\d+),\s*\.terms\s*=\s*\{(.*?)\}\s*\};',ps,re.S):
 polys[m[1]]=(int(m[2]),[tuple(map(int,v.split(','))) for v in re.findall(r'\{([^{}]+)\}',m[3])])
poly=[]
for m in re.finditer(r'\.poly\s*=\s*&(\w+),\s*\.data\s*=\s*(-?\d+),\s*\.expected\s*=\s*(-?\d+),',ps):
 total,terms=polys[m[1]];poly.append((int(m[2]),total,terms,int(m[3])))
assert [len(x) for x in [g64,g32,l2,l10,pw,sq,rat,poly]]==[11,11,9,8,9,21,8,16]
receipt=json.loads((original_repo/'validation/native-linux-math-closure-v14-20261224/receipt.json').read_text())
assert receipt['checkout']==pin
names=['native_linux_gcd64_v1','native_linux_gcd32_v1','native_linux_gcd_u32_typed_v1','native_linux_intlog2_scalar_v1','native_linux_intlog10_scalar_v1','native_linux_int_pow_scalar_v1','native_linux_int_sqrt64_v1','native_linux_int_sqrt32_v1','native_linux_int_sqrt_u32_typed_v1','native_linux_int_sqrt64_typed_v1','native_linux_rational_best_approximation_v1','native_linux_rational_best_approximation32_packed_v1','native_linux_polynomial_calc_v1','native_linux_polynomial_calc_linked_v1','native_linux_polynomial_calc32_linked_v1']
owners={name:path for path,v in receipt['sources'].items() for name in v['exports']}
paths={owners[n] for n in names}
while True:
 deps={e['provider'] for e in receipt['typed_edges'] if e['caller'] in paths};new=paths|deps
 if new==paths:break
 paths=new
paths=sorted(paths);assert all(p.startswith('src/') for p in paths)
with tempfile.TemporaryDirectory() as td:
 d=P(td);cp=d/'gs.c';cp.write_text(cbase)
 def f(l,n,types,res):
  z=getattr(l,n);z.argtypes=types;z.restype=res;return z
 u64=C.c_uint64;u32=C.c_uint32
 orig=[]
 for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
  so=d/f'gs{i}.so';subprocess.check_call(['gcc','-std=gnu11','-shared','-fPIC',*flags,str(cp),'-o',str(so)])
  l=C.CDLL(str(so));orig.append([f(l,'gcd',[u64,u64],u64),f(l,'int_sqrt',[u64],u64)])
 for n in ('pow','log','rat','poly'):(d/n).mkdir()
 powers=powmod.reference_build(d/'pow');logs=logmod.c_oracles(d/'log');rationals=ratmod.refs(d/'rat');polynomials=polmod.c_refs(d/'poly')
 obs=[]
 for i,p in enumerate(paths):
  raw=(checkout/p).read_bytes();assert blob(raw)==receipt['sources'][p]['blob'];o=d/f'{i}.o'
  o.write_bytes(subprocess.check_output([str(cc)],input=raw,env={'PATH':''}));assert sha(o.read_bytes())==receipt['sources'][p]['object_sha256'];obs.append(o)
 def link(oo,n):
  so=d/(n+'.so');subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(so),*map(str,oo)])
  return C.CDLL(str(so))
 libs=[link(obs,'fwd'),link(obs[::-1],'rev')]
 digest=hashlib.sha256();records=[]
 def record(name,args,want):
  records.append({'family':name,'args':args,'expected':want});digest.update(json.dumps(records[-1],sort_keys=True).encode()+b'\n')
 for w,rows in [(64,g64),(32,g32)]:
  for a,b,e in rows:
   assert math.gcd(a,b)==e and all(z[0](a,b)==e for z in orig)
   for l in libs:
    assert f(l,f'native_linux_gcd{w}_v1',[u64,u64],u64)(a,b)==e
    if w==32:assert f(l,'native_linux_gcd_u32_typed_v1',[u32,u32],u32)(a,b)==e
   record(f'gcd{w}',[a,b],e)
 for mode,rows in [(0,l2),(1,l10)]:
  for x,e in rows:
   assert all(z[mode](x)==e for z in logs)
   for l in libs:assert f(l,'native_linux_intlog2_scalar_v1' if mode==0 else 'native_linux_intlog10_scalar_v1',[u32],u32)(x)==e
   record(f'intlog{2 if mode==0 else 10}',[x],e)
 for b,x,e in pw:
  assert pow(b,x,2**64)==e and all(z(b,x)==e for z in powers)
  for l in libs:assert f(l,'native_linux_int_pow_scalar_v1',[u64,u32],u64)(b,x)==e
  record('int_pow',[b,x],e)
 for x,e in sq:
  assert math.isqrt(x)==e and all(z[1](x)==e for z in orig)
  for l in libs:
   for sy,ty,rt in [('native_linux_int_sqrt64_v1',u64,u64),('native_linux_int_sqrt32_v1',u64,u64),('native_linux_int_sqrt_u32_typed_v1',u32,u32),('native_linux_int_sqrt64_typed_v1',u64,u32)]:assert f(l,sy,[ty],rt)(x)==e
  record('int_sqrt',[x],e)
 bufftypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t]
 for *row,n,de in rat:
  assert all(ratmod.original(z,row)==(n,de) for z in rationals)
  for l in libs:
   assert ratmod.call(f(l,'native_linux_rational_best_approximation_v1',bufftypes,u64),row)==(0,(n,de))
   packed=f(l,'native_linux_rational_best_approximation32_packed_v1',[u32]*4,u64)(*row);assert (packed&U,packed>>32)==(n,de)
  record('rational',row,[n,de])
 for x,t,terms,e in poly:
  row=(x,t,terms);assert all(polmod.original(z,row)==e for z in polynomials)
  for l in libs:
   for sy in ('native_linux_polynomial_calc_v1','native_linux_polynomial_calc_linked_v1'):assert polmod.call(f(l,sy,bufftypes,u64),row)==(0,e)
   p=struct.pack('<2i',x,t)+b''.join(struct.pack('<I3i',*v) for v in terms);ib=C.create_string_buffer(p);ob=C.create_string_buffer(b'x'*12)
   assert f(l,'native_linux_polynomial_calc32_linked_v1',bufftypes,u64)(ib,len(p),C.addressof(ob)+4,4)==0
   assert ob.raw==b'xxxx'+struct.pack('<i',e)+b'xxxx\0' and ib.raw==p+b'\0'
  record('polynomial',[x,t,terms],e)
 print(json.dumps({'source_head':pin,'upstream_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','upstream_test_blobs':fixtures,'sources':{p:receipt['sources'][p] for p in paths},'ordinary_vector_profiles':len(records),'unique_upstream_vector_count':len(records)-len(g32),'original_C_profiles_per_vector':3,'native_link_orders':2,'records':records,'transcript_sha256':digest.hexdigest(),'scope':'Six public upstream original KUnit numerical vector arrays parsed by exact blob; original C userspace O0/O2/UBSan and existing ordinary native ELF candidate replay. GCD32 input profiles and 32-bit polynomial/sqrt HIA compared to same expected values and LP64 original C positive cases, not a new real i386 C proof. Prior actual i386 evidence separately exists. GCD uses pure original slow branch only; no static key or kernel KUnit, cache/stateful prime suite excluded, no kernel substitution.'},indent=2,sort_keys=True))
