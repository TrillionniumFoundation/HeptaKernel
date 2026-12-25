"""Only the original strict-admitted two-object graph is executed."""
import pathlib,sys,subprocess,tempfile,hashlib,re,random,struct,json,statistics,itertools
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224';repo=H/'repo'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
sys.path.insert(0,str(repo/'tests'));import test_linux_wide_mul_div_v1_native as orig
gen,x86=orig.originals_source()
U64=(1<<64)-1;rng=random.Random(0x128D1)
corners=[0,1,2,3,(1<<32)-1,1<<32,(1<<32)+1,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
corpus=[r for r in itertools.product(corners,repeat=4) if r[3]]
corpus.extend((rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1,U64+1)) for _ in range(25000))
for _ in range(5000):
 a,b,c=(rng.getrandbits(64) for _ in range(3));hi=(a*b+c)>>64
 corpus.extend((a,b,c,d) for d in (hi-1,hi,hi+1,U64) if 1<=d<=U64)
corpus.extend((rng.getrandbits(64),rng.getrandbits(64),0,rng.randrange(1,U64+1)) for _ in range(12000))
corpus.extend([(U64,1,0,1),(U64,U64,U64,U64),(U64,U64,0,U64),(U64,1,1,2),(1<<63,2,0,3),(2,3,U64,5)])
full=[];fit=[];digest=hashlib.sha256()
for a,b,c,d in corpus:
 q=(a*b+c)//d;e=min(q,U64);r=(a,b,c,d,e);full.append(r)
 if q<=U64:fit.append(r)
 digest.update(struct.pack('<6Q',*r,int(q>U64)))
assert digest.hexdigest()=='65a5545aaacf715db9b5a5f065c3c6719eccd4b8332361739c0ed91a4d68bdb1'
assert len(full)==76014 and len(fit)==52623
guardrows=pathlib.Path(sys.argv[2]).resolve();assert sha(guardrows.read_bytes())=='34292a0701165ba65a12a58174cd1dcc483ef4dd9b503135572d779bd0879673'
gsrc=repo/'validation/native-linux-wide-mul-div-buffer-stack-candidate-20261224/guard.c';assert sha(gsrc.read_bytes())=='dd7bf907fb8c9f8294c111ecc6f3b9185d8bf19bb479bde31f3c83256fd3857f'
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);(d/'generic.c').write_text(gen);(d/'x86.c').write_text(x86)
 for name in ('generic','x86'):run('gcc','-O2','-shared','-fPIC',d/(name+'.c'),'-o',d/(name+'.so'))
 libs=[];guards=[]
 for i in (1,2):
  root=H/f'ordinary_math_v23_independent_cold{i}'/'objects'
  obs=[root/'82.o',root/'83.o'];assert [sha(o.read_bytes()) for o in obs]==['c43a7b044fa1da507d987aca5e94f1b3a1793b9eba0e806c7a5f73e37c1e93de','d65104f22699366a3d1af61ff04a27b81cc00e6c7f99d69031ba4b0b3a48f3d6']
  lib=d/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(obs if i==1 else obs[::-1]),'-o',lib);libs.append(lib)
  exe=d/f'guard{i}';run('cc','-O2','-pthread','-DENTRY=native_linux_wide_mul_div_values_v1',gsrc,'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',exe)
  res=json.loads(run(exe,guardrows));assert res=={'calls':152095,'mismatches':0,'no_write_refusals':23458,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2};guards.append(res)
 run('cc','-O2',P/'bench.c','-ldl','-o',d/'bench')
 cost=[]
 for name,rs,sym in [('generic',full,'mul_u64_add_u64_div_u64'),('x86',fit,'x86_original')]:
  data=b''.join(struct.pack('<5Q',*r) for r in rs)
  for order in ('CHHC','HCCH'):
   obs=[]
   for arm in order:
    lib=d/(name+'.so') if arm=='C' else libs[0]
    z=list(map(int,run(d/'bench',lib,sym if arm=='C' else orig.G,input=data).split()))
    assert z[0]==16*sum(r[4] for r in rs)%(1<<64);obs.append([arm,*z])
   cost.append({'profile':name,'rows':len(rs),'order':order,'observations':obs,'HIA_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'rows':len(full),'x86_defined':len(fit),'digest':digest.hexdigest(),'guards':guards,'cost':cost,'timed_calls':sum(a['rows']*16*4 for a in cost),'candidate_calls':0},indent=2))
