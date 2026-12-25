import pathlib,sys,tempfile,subprocess,hashlib,json,random,itertools,struct,statistics,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224';repo=H/'repo'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
sys.path.insert(0,str(repo/'tests'));import test_linux_math_abs_frac_v1_native as orig
U64=(1<<64)-1;MIN=-(1<<63);MAX=(1<<63)-1
rng=random.Random(0xABC7);ue=[0,1,2,3,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
se=[MIN,MIN+1,-(1<<32),-3,-2,-1,0,1,2,3,1<<32,MAX-1,MAX]
rows=[(0,x,n,d) for x,n,d in itertools.product(ue,repeat=3) if d]
rows.extend((0,rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1,U64+1)) for _ in range(30000))
sr=list(itertools.product(se,repeat=3))+list(itertools.product(range(-8,9),repeat=3))
sr.extend(tuple(rng.randrange(MIN,MAX+1) for _ in range(3)) for _ in range(30000))
for x,n,d in sr:
 if d:rows.extend((k,x&U64,n&U64,d&U64) for k in (1,2))
for x in se+[rng.randrange(MIN,MAX+1) for _ in range(10000)]:rows.extend((k,x&U64,0,0) for k in (3,4))
for x,n in list(itertools.product(ue,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(15000)]:rows.append((5,x,n,0))
for x,n in list(itertools.product(se,repeat=2))+[(rng.randrange(MIN,MAX+1),rng.randrange(MIN,MAX+1)) for _ in range(15000)]:rows.extend((k,x&U64,n&U64,0) for k in (6,7))
digest=hashlib.sha256();unsigned=[];allrows=[]
for row in rows:
 v=orig.model(*row)
 if v[0]==0:digest.update(struct.pack('<5Q',*row,v[1]))
 if row[0]==0:unsigned.append((*row[1:],v[1]))
 allrows.append((*row,v))
assert digest.hexdigest()=='7db25f90e636162abf868fcf0d97c98cbc61731325afc1d2059ddf1f39c42e46' and len(unsigned)==31210
def data(rs):return b''.join(struct.pack('<4Q',*r) for r in rs)
lock=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text())
indices=(29,46,33);pins=[lock['source_objects'][i] for i in indices]
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);orig.refs(d);libs=[]
 for i in (1,2):
  oo=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in indices];assert [sha(o.read_bytes()) for o in oo]==[p['object_sha256'] for p in pins]
  lib=d/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib);libs.append(lib)
 run('cc','-O2',P/'bench.c','-ldl','-o',d/'bench')
 costs=[]
 for i,order in enumerate(('CHHC','HCCH')):
  obs=[]
  for arm in order:
   z=list(map(int,run(d/'bench',d/'False_O2.so' if arm=='C' else libs[i],'uf' if arm=='C' else orig.U,input=data(unsigned)).split()));assert z[0]==64*sum(r[3] for r in unsigned)%(1<<64);obs.append([arm,*z])
  costs.append({'order':order,'observations':obs,'HIA_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'pins':pins,'all_original_rows':len(allrows),'valid_digest':digest.hexdigest(),'unsigned_rows':len(unsigned),'x_lt_d':sum(x<d for x,n,d,w in unsigned),'exact_r_zero_after_first':sum(x>=d and x%d==0 for x,n,d,w in unsigned),'cost':costs,'timed_calls':len(unsigned)*64*8},indent=2))
