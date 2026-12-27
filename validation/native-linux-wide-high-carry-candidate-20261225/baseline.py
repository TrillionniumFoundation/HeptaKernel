import pathlib,sys,subprocess as S,json,hashlib,random,struct,statistics,tempfile,re,importlib.util,itertools
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);H=R/'hk_math_values_20261224';repo=H/'repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sys.path.insert(0,str(repo/'tests'));import test_linux_wide_mul_shift_v1_native as orig
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
idx=(86,84,85);lock=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text());pins=[lock['source_objects'][i] for i in idx];srcs=[(H/'ordinary_math_v23_remote_sources'/p['source']).read_bytes() for p in pins];assert [sha(b) for b in srcs]==[p['source_sha256'] for p in pins]
histpath=repo/'validation/native-linux-wide-mul-shift-buffer-stack-candidate-20261224';hist=json.loads((histpath/'receipt.json').read_text());U32=orig.U32;U64=orig.U64;rng=random.Random(0x64C0)
full=[0,1,2,3,U32-1,U32,U32+1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64];short=[0,1,2,3,(1<<31)-1,1<<31,(1<<31)+1,U32-1,U32]
rows=[]
for k in range(6):
 bs=full if k<2 else short;shifts=list(range(128))+([128,129,191,192,255,U32] if k==1 else [])
 for a,b,t in itertools.product(full,bs,shifts):
  c=0 if k<4 else (U64 if (a+b+t)%2 else U32+1)
  if orig.model(k,a,b,c,t)[0]==0:rows.append((k,a,b,c,t))
 for _ in range(5000):
  a=rng.getrandbits(64);b=rng.getrandbits(64 if k<2 else 32);c=rng.getrandbits(64) if k>=4 else 0
  if k in (3,5):
   if rng.randrange(2):a=rng.getrandbits(32)
   shift=rng.randrange(64 if a>>32==0 else 33)
  elif k==1:shift=rng.getrandbits(32)
  else:shift=rng.randrange(128)
  rows.append((k,a,b,c,shift))
rows=[(*r,orig.model(*r)[1]) for r in rows];digest=sha(b''.join(struct.pack('<6Q',*r) for r in rows));assert len(rows)==hist['valid_rows'] and digest==hist['transcript_sha256']
groups={'high':[(a,b,c,s,(a*b+c)>>64) for k,a,b,c,s,v in rows],'wide_native':[(a,b,c,s,v) for k,a,b,c,s,v in rows if k==0]}
def data(rr):return b''.join(struct.pack('<5Q',*r) for r in rr)
# Original actual C native128 caller plus independent direct mathematical high comparator.
csrc=orig.source_c()+'\nu64 high_ref(u64 a,u64 b,u64 c){return (u64)(((__uint128_t)a*b+c)>>64);}\n'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n for p in pins for n in p['exports']};total=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs)
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);c=t/'ref.c';c.write_text(csrc);run('gcc','-std=gnu11','-O2','-DCONFIG_ARCH_SUPPORTS_INT128=1','-shared','-fPIC',c,'-o',t/'ref.so');run('gcc','-O2',P/'bench.c','-ldl','-o',t/'bench')
 costs=[];stats=[]
 for i,order in enumerate(('CHHC','HCCH'),1):
  oo=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in idx];assert [sha(o.read_bytes()) for o in oo]==[p['object_sha256'] for p in pins];lib=P/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==len(st.NAMES);stats.append({'cold':i,'sha256':sha(lib.read_bytes()),'static':proof})
  for tag,rr in groups.items():
   obs=[];high=tag=='high';sym='high_ref' if high else 'wide_ref';native=orig.HIGH if high else orig.SHIFT_NAMES[0]
   for a in order:
    z=list(map(int,run(t/'bench',t/'ref.so' if a=='C' else lib,sym if a=='C' else native,str(int(high)),input=data(rr)).split()));assert z[0]==8*sum(r[4] for r in rr)%2**64;obs.append([a,*z])
   costs.append({'cold':i,'kind':tag,'rows':len(rr),'order':order,'observations':obs,'old_over_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'pins':pins,'indices':idx,'original_rows':len(rows),'digest':digest,'static':stats,'costs':costs,'timed_calls':sum(o['rows']*8*4 for o in costs)},indent=2))
