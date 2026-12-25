import pathlib,sys,json,hashlib,subprocess as S,struct,statistics,ctypes as C,tempfile,importlib.util,resource,os
# Usage: python verify.py /path/to/fixed-compiler /path/to/static-output-dir [--no-cost]
H=pathlib.Path(__file__).resolve().parent;repo=H.parents[1];stage=repo;prefix=repo
compiler=pathlib.Path(sys.argv[1]).resolve();P=pathlib.Path(sys.argv[2]).resolve()
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**kw):return S.check_output([str(x) for x in a],**kw)
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
sys.path[:0]=[str(repo/'tests'),str(stage/'tests')];import linux_scalar_parity_fns_values_v1_compare as fns;import linux_bit_scan_v1_cases as cases;import linux_bit_scan_v1_reference as ref
st=json.loads((P/'static.json').read_text());assert sha((P/'static.json').read_bytes())==sha((H/'static.json').read_bytes());valid={v for v,k in st['strict_by_caller'].items() if k};assert 'v1' in valid
history=repo/'docs/evidence/native-linux-scalar-parity-fns-values-v1.json';hist=json.loads(history.read_bytes())['comparison'];lockpath=repo/'compatibility/native-linux-scalar-parity-fns-values-v1-source-lock.json';lock=json.loads(lockpath.read_text())
fix=repo/'tests/fixtures/linux_scalar_parity_fns_values_v1'
for n,x in lock['exact_excerpts'].items():
 b=(fix/n).read_bytes();assert sha(b)==x['sha256'] and len(b)==x['bytes']
rows=[(m,w,n,fns.model(m,w,n)) for m,w,n in fns.cases()];corpus=b''.join(struct.pack('<4Q',*r) for r in rows);assert sha(corpus)==hist['corpus_sha256'] 
brp=stage/'validation/native-linux-bit-scan-v1-20261224/summary.json';assert sha(brp.read_bytes())=='206a07e0e7d48359fb4457fe081492b85c47a0e66f9a6b02655264d923f58c7b';br=json.loads(brp.read_text())
fls_rows=[(case,ref.evaluate(case['entry'],case['args'][0])) for case in cases.selected_cases()]
fls_corpus=b''.join(struct.pack('<3Q',ref.EXPORTS.index(case['entry']),case['args'][0],want) for case,want in fls_rows)
def bind_fls(lib):
 l=C.CDLL(str(lib));out={}
 for n in ref.EXPORTS:
  f=getattr(l,n);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;out[n]=f
 return out
out=[];cost=[];controls=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);(t/'fns.bin').write_bytes(corpus);(t/'fls.bin').write_bytes(fls_corpus)
 c_refs=[];f_refs=[]
 for tag,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
  c=t/f'fns-{tag}.so';run('gcc','-shared','-fPIC',*flags,'-Wall','-Wextra','-Werror',fix/'oracle.c','-o',c);c_refs.append(fns.oracle(c))
  f=t/f'fls-{tag}.so';run('gcc','-shared','-fPIC',*flags,'-Wall','-Wextra','-Werror','-I',stage,'-I',stage/'tests/fixtures/linux_bit_scan_v1_oracle',stage/'tests/linux_bit_scan_v1_linux_oracle.c','-o',f);f_refs.append(bind_fls(f))
 gc=t/'guard-fns';gf=t/'guard-fls'
 for exe,src in [(gc,repo/'tests/linux_scalar_parity_fns_values_v1_stack.c'),(gf,stage/'tests/linux_fls_fixed_stages_v2_stack.c')]:run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',src,'-o',exe,'-ldl')
 for a in st['results']:
  v=a['caller'];arm=a['arm'];i=a['cold']
  if v not in valid:continue
  lib=P/f'{v}-{arm}{i}.so';assert sha(lib.read_bytes())==a['sha256'];f=fns.native(lib);b=bind_fls(lib)
  for m,w,n,want in rows:assert fns.invoke(f,m,w,n)==want and all(fns.invoke(r,m,w,n)==want for r in c_refs)
  h=hashlib.sha256()
  for case,w in fls_rows:
   name=case['entry'];x=case['args'][0];assert b[name](x)==w and all(r[name](x)==w for r in f_refs)
   h.update((json.dumps(dict(id=case['id'],entry=name,word=x,linux_original=w,hia_native=w,python_reference=w),sort_keys=True,separators=(',',':'))+'\n').encode())
  assert h.hexdigest()==br['original_differential']['comparison_rows']['sha256']
  guards={}
  for label,exe,path,n in [('fns',gc,t/'fns.bin',126656),('fls',gf,t/'fls.bin',10295)]:
   z=json.loads(run(exe,lib,path));assert z==dict(status='PASS',actual_native_calls=n,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);guards[label]=z
  out.append({'caller':v,'arm':arm,'cold':i,'fns_rows':len(rows),'fls_rows':len(fls_rows),'C_fns_profiles_per_row':3,'C_fls_profiles_per_row':3,'FLS_original_digest':h.hexdigest(),'guards':guards})
 raw=(stage/'src/linux_ffs_onehot_stages_v3.hepta').read_bytes();idx=raw.index(b'fn native_linux_ffs64_nonzero_v1(');end=raw.index(b'\nend\n',idx)+5
 segment=raw[idx:end];before=b'initial_index:u64 = const() {"value":0}';after=b'initial_index:u64 = const() {"value":1}';assert segment.count(before)==1
 mut=raw[:idx]+segment.replace(before,after)+raw[end:];o=t/'mut.o';o.write_bytes(run(compiler,input=mut,env={'PATH':''}))
 dec=stage/'tests/linux_priority_arrays_stack_v1.py';sp=importlib.util.spec_from_file_location('stack',dec);ss=importlib.util.module_from_spec(sp);sp.loader.exec_module(ss);ss.NAMES=set(fns.NAMES+list(ref.EXPORTS))
 for v in sorted(valid):
  caller=(repo/'src/linux_scalar_parity_fns_values_v1.hepta' if v=='v1' else prefix/'src/linux_fns64_byte_prefix_v2.hepta').read_bytes();call=t/f'{v}-caller.o';call.write_bytes(run(compiler,input=caller,env={'PATH':''}));assert sha(call.read_bytes())==st['pins'][v]['object_sha256']
  lib=t/f'{v}-mut.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,call,'-o',lib)
  proof=ss.analyze(lib,7);assert proof['engineering_pass']==7
  f=fns.native(lib);assert f[1](1,0)==1 and fns.model(1,1,0)==0;controls.append({'caller':v,'wrong_same_ABI_provider':True,'input':[1,0],'expected':0,'observed':1,'object_sha256':sha(o.read_bytes()),'strict_pass':7})
 grouped=[[] for _ in range(4)]
 for m,w,n,want in rows:
  kind=0 if not m else 1 if (n&0xffffffff)<8 else 2 if want==64 else 3
  grouped[kind].append(struct.pack('<4Q',kind,w,n,want))
 counts=list(map(len,grouped));assert counts==[8256,40200,59364,18836]
 data=b''.join(b''.join(q) for q in grouped)
 exe=t/'bench';fixture=prefix/'tests/fixtures/linux_fns64_byte_prefix_cost_v2/bench.c';run('gcc','-O2','-std=gnu11',fixture,'-ldl','-o',exe)
 affinity=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{affinity[0]});rounds=5
 for v in (() if '--no-cost' in sys.argv[3:] else sorted(valid)):
  for pair in [('old','new'),('C','new')]:
   for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
    obs=[]
    for arm in order:
     lib=t/'fns-O2.so' if arm=='C' else P/f'{v}-{arm}{i}.so'
     z=json.loads(run(exe,lib,str(len(rows)),str(rounds),'C' if arm=='C' else 'native',input=data));assert z['rows']==counts and z['checked_calls']==(rounds+1)*len(rows);obs.append({'arm':arm,**z})
    assert len({tuple(z['checksums']) for z in obs})==1
    cost.append({'caller':v,'pair':pair,'cold':i,'observations':obs,'new_hot_ratio':[statistics.mean(z['hot_ns'][m] for z in obs if z['arm']=='new')/statistics.mean(z['hot_ns'][m] for z in obs if z['arm']==pair[0]) for m in range(4)]})
print(json.dumps({'fns_original_corpus_sha256':sha(corpus),'fns_lock_sha256':sha(lockpath.read_bytes()),'prior_fns_report_sha256':sha(history.read_bytes()),'fls_corpus_sha256':sha(fls_corpus),'static_sha256':sha((P/'static.json').read_bytes()),'actual_replays':out,'controls':controls,'cost':cost,'timed_calls':sum(sum(z['checked_calls'] for z in r['observations']) for r in cost),'strata':['parity unchanged','rank0..7','rank>=8 absent','rank>=8 present'],'counts':counts,'cpu_pinned':affinity[0],'cost_fixture_sha256':sha(fixture.read_bytes()),'scope':'two exact pre-existing ordinary scalar objects per graph, no actual bitmap or kernel state'},indent=2))
