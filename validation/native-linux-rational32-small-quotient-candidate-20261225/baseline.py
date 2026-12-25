import pathlib,sys,subprocess as S,json,hashlib,struct,statistics,tempfile,re,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);H=R/'hk_math_values_20261224';repo=H/'repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
pin=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text())['source_objects'][53];source=(H/'ordinary_math_v23_remote_sources'/pin['source']).read_bytes();assert sha(source)==pin['source_sha256']
histpath=repo/'validation/native-linux-rational32-values-20261224';hist=json.loads((histpath/'receipt.json').read_text());orig=repo/'tests/linux_reference/rational_locked/lib/math/rational.c'
argv=sys.argv[:];sys.argv=[str(histpath/'run.py'),str(orig),str(repo/'src/linux_rational_best_approximation32_scalar_v1.hepta'),str(cc),str(qemu)]
g={'__file__':str(histpath/'run.py')};exec(compile((histpath/'run.py').read_text().split('\nwith tempfile.TemporaryDirectory() as td:')[0],str(histpath/'run.py'),'exec'),g);sys.argv=argv
model,corpus,M=g['model'],g['corpus'],g['M'];rows=[(*r,*model(*r)) for r in corpus];digest=sha(b''.join(struct.pack('<6I',*r) for r in rows));assert len(rows)==hist['rows'] and digest==hist['transcript_sha256']
data=b''.join(struct.pack('<5Q',*r[:4],r[4]|r[5]<<32) for r in rows)
def iterations(row):
 n,d,mn,md=row[:4];older=(0,1);newer=(1,0);counts=[0,0,0]
 while d:
  a,r=divmod(n,d);counts[min(a,2)]+=1
  cur=tuple((x+a*y)&M for x,y in zip(older,newer))
  if cur[0]>mn or cur[1]>md:break
  older,newer=newer,cur;n,d=d,r
 return counts
counts=[sum(a) for a in zip(*(iterations(r) for r in rows))]
base=g['base']+re.sub(r'\bunsigned long\b','uint32_t',g['body'])+'\nuint64_t packed(uint32_t n,uint32_t d,uint32_t mn,uint32_t md){uint32_t p,q;rational_best_approximation(n,d,mn,md,&p,&q);return (uint64_t)p|((uint64_t)q<<32);}\n'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES=set(pin['exports']);total=len(re.findall(rb'^fn ',source,re.M))
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);c=t/'ref.c';c.write_text(base);run('gcc','-std=gnu11','-O2','-shared','-fPIC',c,'-o',t/'ref.so');run('gcc','-O2',P/'bench.c','-ldl','-o',t/'bench')
 costs=[];stats=[]
 for i,order in enumerate(('CHHC','HCCH'),1):
  obj=H/f'ordinary_math_v23_independent_cold{i}'/'objects/53.o';assert sha(obj.read_bytes())==pin['object_sha256'];lib=P/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',obj,'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==1;stats.append({'cold':i,'sha256':sha(lib.read_bytes()),'static':proof})
  obs=[]
  for arm in order:
   z=list(map(int,run(t/'bench',t/'ref.so' if arm=='C' else lib,'packed' if arm=='C' else pin['exports'][0],input=data).split()));assert z[0]==8*sum(r[4]|r[5]<<32 for r in rows)%2**64;obs.append([arm,*z])
  costs.append({'cold':i,'order':order,'observations':obs,'old_over_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'pin':pin,'original_rows':len(rows),'digest':digest,'source_derived_iterations_quotient0_1_other':counts,'static':stats,'costs':costs,'timed_calls':len(rows)*8*8},indent=2))
