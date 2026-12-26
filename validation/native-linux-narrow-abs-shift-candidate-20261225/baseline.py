import pathlib,sys,subprocess as S,json,hashlib,random,struct,statistics,tempfile,re,importlib.util,itertools
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);H=R/'hk_math_values_20261224';repo=H/'repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
pin=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text())['source_objects'][47]
source=(H/'ordinary_math_v23_remote_sources'/pin['source']).read_bytes();assert sha(source)==pin['source_sha256'];histpath=repo/'validation/native-linux-narrow-abs-20261224';hist=json.loads((histpath/'receipt.json').read_text())
header=repo/'tests/linux_reference/polynomial_locked/include/linux/math.h'
argv=sys.argv[:];sys.argv=[str(histpath/'run.py'),str(header),str(repo/'src/linux_narrow_abs_scalar_v1.hepta'),str(cc)]
g={'__file__':str(histpath/'run.py')};exec(compile((histpath/'run.py').read_text().split('\nwith tempfile.TemporaryDirectory() as td:')[0],str(histpath/'run.py'),'exec'),g);sys.argv=argv
model=g['model'];rng=random.Random(1192);rows=[];digest=hashlib.sha256()
for k in range(8):
 w=(8,8,16,16,32,32,8,8)[k];mask=(1<<w)-1;edges=[0,1,2,(1<<(w-1))-1,1<<(w-1),(1<<(w-1))+1,mask-1,mask]
 pairs=list(itertools.product(edges,repeat=2))
 if w==8:pairs+=list(itertools.product(range(256),repeat=2))
 else:pairs += [(rng.getrandbits(w),rng.getrandbits(w)) for _ in range(16000)]
 pairs += [(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(256)]
 for x,y in pairs:
  aa,dd,sa,sd=model(k,x,y);rows.append((k,x,y,aa,dd,sa,sd));digest.update(f"{k},{x},{y},{aa},{dd},{sa},{sd}\n".encode())
assert len(rows)==hist['rows'] and digest.hexdigest()==hist['transcript_sha256']
def data(rr):return b''.join(struct.pack('<5Q',*r[:5]) for r in rr)
groups={'signed':[r for r in rows if r[0]<7],'unsigned':[r for r in rows if r[0]==7]}
# Historical wrapped C functions, same public typed ABI as HIA for cost caller only.
base=g['base']
for fn,pre,arity in [('abs_ref','a',1),('diff_ref','d',2)]:
 base+=f"uint64_t {fn}(uint64_t k,uint64_t x"+(",uint64_t y" if arity==2 else "")+"){switch(k){"+''.join(f"case {j}:return {pre}{j}(x"+(",y" if arity==2 else "")+");" for j in range(8))+"default:return 0;}}\n"
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES=set(pin['exports']);total=len(re.findall(rb'^fn ',source,re.M))
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);c=t/'ref.c';c.write_text(base)
 for tag in groups:run('gcc','-std=gnu11','-O2','-fwrapv','-f'+tag+'-char','-shared','-fPIC',c,'-o',t/(tag+'.so'))
 run('gcc','-O2',P/'bench.c','-ldl','-o',t/'bench')
 costs=[];stats=[]
 for i,order in enumerate(('CHHC','HCCH'),1):
  o=H/f'ordinary_math_v23_independent_cold{i}'/'objects/47.o';assert sha(o.read_bytes())==pin['object_sha256'];lib=P/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==4;stats.append({'cold':i,'sha256':sha(lib.read_bytes()),'static':proof})
  for diff in (0,1):
   key=pin['exports'][diff];sym=['abs_ref','diff_ref'][diff]
   for tag,rr in groups.items():
    obs=[]
    for a in order:
     z=list(map(int,run(t/'bench',t/(tag+'.so') if a=='C' else lib,sym if a=='C' else key,str(diff),input=data(rr)).split()));assert z[0]==8*sum(r[3+diff] for r in rr)%2**64;obs.append([a,*z])
    costs.append({'cold':i,'kind':tag,'diff':diff,'rows':len(rr),'order':order,'observations':obs,'old_over_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'pin':pin,'original_rows':len(rows),'digest':digest.hexdigest(),'static':stats,'costs':costs,'timed_calls':sum(o['rows']*8*4 for o in costs)},indent=2))
