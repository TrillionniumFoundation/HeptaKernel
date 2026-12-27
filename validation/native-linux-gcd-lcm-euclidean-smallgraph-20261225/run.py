import pathlib,sys,subprocess,tempfile,hashlib,re,random,struct,math,itertools,json,statistics,importlib.util,ctypes
P=pathlib.Path(__file__).resolve().parent
R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224';repo=H/'repo'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
Q=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
assert sha(Q.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
lock=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text())
assert lock['remote_commit']=='b2f26a22441890923e747e3dda14582a45f85f61'
indices=(9,10,23,29);spec=[lock['source_objects'][i] for i in indices]
for e in spec:
 b=(H/'ordinary_math_v23_remote_sources'/e['source']).read_bytes();assert blob(b)==e['source_blob'] and sha(b)==e['source_sha256']
proof=(repo/'validation/native-linux-binary-gcd-euclidean-candidate-20261225/candidate.hepta').read_bytes()
assert blob(proof)=='735d4dc614d4ce8a13861f53db788288232df983'
new=(P/'provider.hepta').read_bytes();assert new==proof.replace(b'native_linux_binary_gcd32_value_v1',b'native_linux_gcd32_v1').replace(b'native_linux_binary_gcd64_value_v1',b'native_linux_gcd64_v1')
g=run('git','-C',H/'linux-ref','cat-file','-p','62efca6787aef244b769b82a28b36aa304db2104');l=run('git','-C',H/'linux-ref','cat-file','-p','6e0b2e7367007db3a7a1edaa148f2b08bedcc1c6')
assert blob(g)=='62efca6787aef244b769b82a28b36aa304db2104' and blob(l)=='6e0b2e7367007db3a7a1edaa148f2b08bedcc1c6'
def function(s,name):
 p=re.search(rb'^unsigned long '+name+rb'\([^\n]*\)\n\{',s,re.M);assert p
 e=re.search(rb'^\}',s[p.end():],re.M);return s[p.start():p.end()+e.end()]+b'\n'
gbody,n=re.subn(rb'^#if !defined\(CONFIG_CPU_NO_EFFICIENT_FFS\)\n.*?^#endif\n',b'',function(g,b'gcd'),count=1,flags=re.M|re.S);assert n==1
lbody=function(l,b'lcm')+function(l,b'lcm_not_zero')
assert sha(gbody)=='305e613b667981674076c9469f983d063169bc572203f86206722441a871043c' and sha(lbody)=='9ff3c988f58f9aef1647b1d4010d74f5b14deddf68bb94c866eaeab1bad0aebd'
base=b'#include <stdint.h>\n#define swap(a,b) do{unsigned long t=(a);(a)=(b);(b)=t;}while(0)\n'+gbody+lbody
U=2**32-1;M=2**64-1
seed=random.Random(0xc04126);wide={};digest=hashlib.sha256()
for w in (32,64):
 mask=(1<<w)-1;edge=[0,1,2,3,7,15,mask,mask-1,mask//2,mask//2+1,1<<31,1<<32,1<<63,M]
 rows=list(itertools.product(edge,repeat=2))+[(seed.getrandbits(64),seed.getrandbits(64)) for _ in range(14000)]+[(1<<i,1<<j) for i in range(64) for j in range(64)]
 wide[w]=[]
 for a,b in rows:
  x,y=a&mask,b&mask;r=math.lcm(x,y)&mask;n=r or y or x
  wide[w].append((a,b,math.gcd(x,y),r,n));digest.update(f'{w},{a},{b},{r},{n}\n'.encode())
assert digest.hexdigest()=='7df152fea2b93bb929811baa90c9eaa6b64bc304a60dda30dc68c5ea199e509f'
rng=random.Random(1074);edges=sorted({0,1,2,3,U,U-1,2**31-1,2**31,2**31+1}|{x for i in range(32) for x in (max(0,(1<<i)-1),1<<i,min(U,(1<<i)+1))})
typed=[];target=[];digest2=hashlib.sha256()
for a,b in list(itertools.product(edges,repeat=2))+[(rng.getrandbits(32),rng.getrandbits(32)) for _ in range(4096)]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1024)]:
 x,y=a&U,b&U;r=math.lcm(x,y)&U;n=r or y or x;z=math.gcd(x,y)
 if len(typed)%3==0 or a==U and b==2:target.append((x,y,z,r,n))
 typed.append((a,b,z,r,n));digest2.update(f'{a},{b},{z},{r},{n}\n'.encode())
assert digest2.hexdigest()=='b32d8afe34d4a8a65b7c16d83acbe9ab48b1942e36b898a5b4675a88692b5e8d' and len(target)==4716
decoder=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py'
assert sha(decoder.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',decoder);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack);stack.NAMES={x for s in spec for x in s['exports']}
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);run('cc','-O2',P/'consumer.c','-pthread','-ldl','-o',d/'consumer')
 def compile(src,p):p.write_bytes(run(C,input=src,env={'PATH':''}));return p
 def link(ob,lib,ok=True):
  z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*map(str,ob),'-o',str(lib)],capture_output=True);assert (z.returncode==0)==ok
  return lib
 graphs={};static={};guards=[];neg=[]
 for j in (1,2):
  obs=[H/f'ordinary_math_v23_independent_cold{j}'/'objects'/f'{i:02d}.o' for i in indices]
  assert [sha(o.read_bytes()) for o in obs]==[s['object_sha256'] for s in spec]
  np=compile(new,d/f'new{j}.o')
  def abi(o):
   a=d/'ab';run('objcopy','--dump-section','.hia.abi='+str(a),o,d/'copy.o');b=a.read_bytes();v,n,s=struct.unpack_from('<QQQ',b,8);assert b[:8]==b'HIALVW01' and v==1 and s==320
   return b
  assert abi(obs[1])==abi(np)
  for k,oo in [('old',obs),('new',obs[:1]+[np]+obs[2:])]:
   if j==2:oo=oo[::-1]
   lib=link(oo,d/f'{k}{j}.so');graphs[k,j]=lib;st=stack.analyze(lib,15);assert st['engineering_pass']==15;static[k+str(j)]={'elf':sha(lib.read_bytes()),'stack':st}
  if j==1:
   for idx in (1,2,3):link((obs[:1]+[np]+obs[2:])[:idx]+(obs[:1]+[np]+obs[2:])[idx+1:],d/f'missing{idx}.so',False);neg.append('missing'+str(idx))
   bad=compile(new.replace(b'ret(out)',b'bad:u64 = const() {"value":1}\n  ret(bad)'),d/'wrong.o');wrong=link(obs[:1]+[bad]+obs[2:],d/'wrong.so');f=ctypes.CDLL(str(wrong)).native_linux_lcm64_linked_v1;f.argtypes=[ctypes.c_uint64]*2;f.restype=ctypes.c_uint64;assert f(12,18)!=36;neg.append('wrong_gcd_actual_'+str(f(12,18)))
  else:assert np.read_bytes()==(d/'new1.o').read_bytes()
 # Exact original LP64 C and actual true i386 subset.
 (d/'ref.c').write_bytes(base)
 for profile,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  ref=d/(profile+'.so');run('cc','-shared','-fPIC','-Bsymbolic',*flags,d/'ref.c','-o',ref)
  funcs=[getattr(ctypes.CDLL(str(ref)),s) for s in ['gcd','lcm','lcm_not_zero']]
  for f in funcs:f.argtypes=[ctypes.c_ulong]*2;f.restype=ctypes.c_ulong
  for w,rs in wide.items():
   mask=(1<<w)-1
   for a,b,z,r,n in rs:
    x,y=a&mask,b&mask
    actual=[f(x,y) for f in funcs];assert actual[0]==z and actual[1]&mask==r and (w!=64 or actual[2]==n)
 tar=base+b'\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"i386");\nstruct row{uint32_t a,b,g,l,n;};static const struct row rows[]={\n'+''.join('{'+','.join(str(v)+'U' for v in row)+'},\n' for row in target).encode()+b'};\nvoid _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*p=rows+i;if(gcd(p->a,p->b)!=p->g||lcm(p->a,p->b)!=p->l||lcm_not_zero(p->a,p->b)!=p->n){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}\n'
 i386=[]
 for profile,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  (d/'i.c').write_bytes(tar if profile!='bad' else tar.replace(b'!=p->g',b'!=p->g+1U',1));exe=d/f'i-{profile}'
  run('gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',*flags,d/'i.c','-o',exe)
  assert b'ELF32' in run('readelf','-Wh',exe);r=subprocess.run([str(Q),str(exe)]);assert r.returncode==(1 if profile=='bad' else 0);i386.append([profile,sha(exe.read_bytes()),r.returncode])
 cases=[]
 for w,rs in wide.items():
  for i,n in enumerate([f'native_linux_gcd{w}_v1',f'native_linux_lcm{w}_linked_v1',f'native_linux_lcm_not_zero{w}_linked_v1']):cases.append((n,0,rs,i+2))
 for i,n in enumerate(['native_linux_gcd_u32_typed_v1','native_linux_lcm_u32_typed_v1','native_linux_lcm_not_zero_u32_typed_v1']):cases.append((n,1,typed,i+2))
 costs=[]
 for n,t,rs,idx in cases:
  data=b''.join(struct.pack('<3Q',r[0],r[1],r[idx]) for r in rs)
  for k,lib in graphs.items():
   out=run(d/'consumer',lib,n,t,'guard',input=data).decode().strip();assert out==f'{len(rs)} 0';guards.append([n,*k,len(rs)])
  if 'lcm' not in n:continue
  for order in ['ONNO','NOON']:
   obs=[]
   for arm in order:
    z=list(map(int,run(d/'consumer',graphs['old' if arm=='O' else 'new',1],n,t,'cost',input=data).split()));assert z[0]==sum(r[idx] for r in rs)*16%2**64;obs.append([arm,*z])
   costs.append({'name':n,'rows':len(rs),'observations':obs,'new_old':statistics.mean(z[2] for z in obs if z[0]=='N')/statistics.mean(z[2] for z in obs if z[0]=='O')})
 print(json.dumps({'sources':spec,'new_source':sha(new),'new_object':sha((d/'new1.o').read_bytes()),'abi_records_byte_identical':True,'static':static,'original_wide_rows':sum(map(len,wide.values())),'wide_digest':digest.hexdigest(),'typed_rows':len(typed),'typed_digest':digest2.hexdigest(),'i386_rows':len(target),'i386':i386,'negative_controls':neg,'actual_guards':guards,'cost':costs,'timed_calls':sum(x['rows']*4*16 for x in costs)},indent=2))
