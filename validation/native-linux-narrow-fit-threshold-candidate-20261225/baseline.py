import pathlib as P,sys,tempfile,subprocess as S,json,hashlib,random,itertools,struct,statistics
P=P.Path
root=P(sys.argv[1]); base=root/'hk_math_values_20261224'; repo=base/'repo'; here=P(__file__).parent
sys.path.insert(0,str(repo/'tests'));import test_linux_narrow_math_v1_native as orig
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
rng=random.Random(0x32D1); U32=orig.U32;U64=orig.U64
ae=[0,1,2,3,U32-1,U32,U32+1,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
be=[0,1,2,3,(1<<31)-1,1<<31,(1<<31)+1,U32-1,U32]
rows=[(a,b,d) for a,b,d in itertools.product(ae,be,be) if d]
rows.extend((rng.getrandbits(64),rng.getrandbits(32),rng.randrange(1,U32+1)) for _ in range(40000))
for _ in range(4000):
 a=rng.getrandbits(64);m=rng.getrandbits(32);hi=(a*m)>>64
 rows.extend((a,m,d) for d in (hi-1,hi,hi+1,U32) if 1<=d<=U32)
rows=[(*r,int(r[0]*r[1]//r[2]<=U64)) for r in rows]
hist=json.loads((repo/'validation/native-linux-narrow-math-buffer-stack-candidate-20261224/receipt.json').read_text());assert len(rows)==hist['generic_div_rows']
data=b''.join(struct.pack('<4Q',*r) for r in rows)
lock=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text()); idx=(23,48,49)
# discover exact div object using historical dependency SHA
idx=(next(i for i,p in enumerate(lock['source_objects']) if p['object_sha256']==hist['dependency_object_sha256']),48,49)
pins=[lock['source_objects'][i] for i in idx]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=P(t); c=t/'fit.c';c.write_text('#include <stdint.h>\n#include <stdbool.h>\nbool fit(uint64_t a,uint32_t b,uint32_t d){return d!=0 && (__uint128_t)a*b < ((__uint128_t)d<<64);}\n')
 run('gcc','-O2','-fPIC','-shared',c,'-o',t/'ref.so')
 run('gcc','-O2',here/'bench.c','-ldl','-o',t/'bench')
 costs=[]
 for n,order in enumerate(('CHHC','HCCH'),1):
  oo=[base/f'ordinary_math_v23_independent_cold{n}'/'objects'/f'{i:02d}.o' for i in idx];assert [sha(o.read_bytes()) for o in oo]==[p['object_sha256'] for p in pins]
  old=t/f'old{n}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if n==1 else oo[::-1]),'-o',old)
  obs=[]
  for a in order:
   s,ns=map(int,run(t/'bench',t/'ref.so' if a=='C' else old,'fit' if a=='C' else orig.F,input=data).split());assert s==128*sum(r[3] for r in rows);obs.append([a,s,ns])
  costs.append({'order':order,'observations':obs,'old_over_C_domain_oracle':statistics.mean(o[2] for o in obs if o[0]=='H')/statistics.mean(o[2] for o in obs if o[0]=='C')})
 print(json.dumps({'indices':idx,'pins':pins,'rows':len(rows),'fit':sum(r[3] for r in rows),'corpus_sha256':sha(data),'costs':costs,'C_scope':'independent unsigned __uint128 comparison of x86 original defined domain, not original exported fit (none)','timed_calls':len(rows)*128*8},indent=2))
