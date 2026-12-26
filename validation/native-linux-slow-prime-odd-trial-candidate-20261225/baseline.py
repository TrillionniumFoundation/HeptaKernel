import pathlib,sys,hashlib,subprocess,tempfile,json,random,struct,statistics,math,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224';repo=H/'repo'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
sys.path.insert(0,str(repo/'tests'));import test_linux_slow_prime_v1_native as old
old.verify_sources()
rng=random.Random(0x7316);values=list(range(65536))+[rng.randrange(1,10000001) for _ in range(2000)]
nexts=list(range(8192))+[rng.randrange(1,1000001) for _ in range(500)]
U64=(1<<64)-1;high=[]
for m in ((1<<32)-1,(1<<31),(1<<31)+1,(1<<30)+17,123456789,987654321):
 for v in (m*m,m*(m+1)):assert math.isqrt(v)==m and v%m==0;high.append(v)
high.append(U64)
predicate=[(0,v,int(old.is_slow(v))) for v in values]+[(0,v,0) for v in high]
nextrows=[(1,v,old.next_slow(v)) for v in nexts]+[(1,U64-1,U64),(1,U64,U64)]
def raw(rows):return b''.join(struct.pack('<QQQ',*v) for v in rows)
assert sha(raw(predicate+nextrows))=='b3d06cf0b932b0f14417ba7a044fdf9485cf2009012c607b65f02b86e10243d7'
# Same compact scalar and unchanged adapter/sqrt object currently in v23.
spec=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text())['source_objects']
indices=(18,69,70);pins=[spec[i] for i in indices]
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);old.refs(d);c=d/'O2.so';libs={}
 for i in (1,2):
  obs=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in indices];assert [sha(o.read_bytes()) for o in obs]==[p['object_sha256'] for p in pins]
  lib=d/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(obs if i==1 else obs[::-1]),'-o',lib);libs['old',i]=lib
 run('cc','-O2',P/'bench.c','-pthread','-ldl','-o',d/'bench')
 dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 sp=importlib.util.spec_from_file_location('stack',dec);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack);stack.NAMES={n for p in pins for n in p['exports']}
 fn=sum(len(__import__('re').findall(rb'^fn ',(H/'ordinary_math_v23_remote_sources'/p['source']).read_bytes(),__import__('re').M)) for p in pins)
 proof=[];guards=[]
 for key,lib in libs.items():
  st=stack.analyze(lib,fn);assert st['engineering_pass']==5;proof.append(st)
  z=run(d/'bench',lib,'native_linux_slow_is_prime_number_v1','guard',input=raw(predicate+nextrows)).decode().strip();assert z==f'{2*(len(predicate)+len(nextrows))} 0';guards.append([*key,z])
 blocks=[]
 for order in ['CHHC','HCCH']:
  obs=[]
  for arm in order:
   z=list(map(int,run(d/'bench',c if arm=='C' else libs['old',1],'slow_is_prime_number' if arm=='C' else 'native_linux_slow_is_prime_number_v1','cost',input=raw(predicate)).split()))
   assert z[0]==8*sum(r[2] for r in predicate);obs.append([arm,*z])
  blocks.append({'order':order,'observations':obs,'old_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'pins':pins,'predicate':len(predicate),'next':len(nextrows),'digest':sha(raw(predicate+nextrows)),'proof':proof,'guard':guards,'cost':blocks,'timed_calls':len(predicate)*8*8},indent=2))
