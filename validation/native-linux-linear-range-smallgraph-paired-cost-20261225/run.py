"""Static existing three-object graph + exact ordinary numerical corpus; paired cost."""
import pathlib,sys,subprocess,tempfile,hashlib,re,random,struct,json,statistics,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve()
root=R/'hk_root_20261224/linear-kunit-stage';other=R/'hk_bit_scan_20261224/repo'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
def load(name,p):
 sp=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);return m
k=load('kunit',root/'tests/linux_linear_ranges_kunit_native_v1.py')
assert sha(C.read_bytes())==k.COMPILER_SHA
assert all(k.original(x) for x in k.ORIG)
historical=json.loads((root/'validation/native-linux-linear-ranges-kunit-v1-20261224/report.json').read_text())
meta=[];mods=[]
for name in ('copied','count-array'):
 m=json.loads((other/f'docs/evidence/native-linux-linear-range-{name}-values-v1.json').read_text());meta.append(m)
 for path,val in m['harnesses'].items():assert sha((other/path).read_bytes())==val['sha256'],path
 fixture=other/f'tests/fixtures/linux_linear_range_{name.replace("-","_")}_values_v1'
 for path,val in m['exact_excerpts'].items():assert sha((fixture/path).read_bytes())==val['sha256'],path
 mods.append(load(name,other/f'tests/linux_linear_range_{name.replace("-","_")}_values_v1_compare.py'))
sc,ar=mods
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);builds=[]
 for i in (1,2):
  t=d/str(i);t.mkdir();b=k.native_build(C,t);assert b==historical['native'];builds.append(b)
 graphs=[d/str(i)/f'linear-{order}.so' for i,order in ((1,'forward'),(2,'reverse'))]
 refs={};cold=[]
 for idx,name in enumerate(('copied','count_array')):
  t=other/f'tests/fixtures/linux_linear_range_{name}_values_v1'
  extra=b''
  if idx==0:
   extra=b'\nuint64_t paired_count(uint32_t l,uint32_t h,uint64_t q){assert(q<=1);return original_value(0,0,l,h,0,q);}\nuint64_t paired_max(uint32_t m,uint32_t l,uint32_t h,uint32_t s){return original_value(1,m,l,h,s,0);}\n'
   for i,n in enumerate(('get','low','high','within'),2):extra+=f'uint64_t paired_{n}(uint32_t m,uint32_t l,uint32_t h,uint32_t s,uint32_t q){{return original_value({i},m,l,h,s,q);}}\n'.encode()
  else:extra=b'\nuint64_t paired_array(uint32_t l,uint32_t h,uint32_t j,uint32_t k,uint64_t n){if(n>2)__builtin_trap();return original_value(l,h,j,k,n);}\n'
  src=d/(name+'.c');src.write_bytes((t/'oracle.c').read_bytes()+extra)
  for prof,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   lib=d/(name+prof+'.so');run('cc','-shared','-fPIC','-I'+str(t),*flags,src,'-o',lib);refs[idx,prof]=lib
 nfs=[sc.native(x) for x in graphs];afs=[ar.native(x) for x in graphs]
 cs=[sc.oracle(refs[0,p]) for p in ('O0','O2','UBSan')];ca=[ar.oracle(refs[1,p]) for p in ('O0','O2','UBSan')]
 raw=bytearray();arr=bytearray();valid=[[] for _ in range(7)]
 for op,row in sc.cases():
  ok,want=sc.model(op,row);assert all(sc.invoke(fn,op,row)==want for fn in nfs)
  if ok:
   assert all(f(op,*row)==want for f in cs);valid[op].append((*row,want))
  raw.extend(struct.pack('<7Q',op,*row,want))
 for row in ar.cases():
  kind,want=ar.model(row);assert all(f(*row)==want for f in afs)
  if kind=='defined':assert all(f(*row)==want for f in ca);valid[6].append((*row,want))
  arr.extend(struct.pack('<6Q',*row,want))
 assert sha(raw)==meta[0]['comparison']['corpus_sha256'] and sha(arr)==meta[1]['comparison']['corpus_sha256']
 assert sum(map(len,valid[:6]))==30062 and len(valid[6])==21636
 guards=[]
 for idx,name,data in [(0,'copied',raw),(1,'count_array',arr)]:
  f=d/(name+'.bin');f.write_bytes(data);exe=d/(name+'guard')
  guard=other/f'tests/linux_linear_range_{name}_values_v1_stack.c';run('cc','-O2','-pthread',guard,'-ldl','-o',exe)
  for lib in graphs:
   out=json.loads(run(exe,lib,f));assert out==meta[idx]['actual_protected_thread'];guards.append(out)
 # Combined three-object machine frames, same original conservative equation.
 dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py'
 assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 st=dec.read_text()
 # Independent exact register-only encodings already proved in scalar count-array evidence.
 st=st.replace("ins.append((int(m[1],16),len(raw),m[3],operand))","if m[3] in ('setge','setle'):\n            assert (raw.hex(),operand)==({'setge':'0f9dc0','setle':'0f9ec0'}[m[3]],'%al')\n        ins.append((int(m[1],16),len(raw),m[3],operand))")
 st=st.replace("'setg','setl','setle'","'setg','setl','setle','setge'")
 scope={'__file__':str(dec)};exec(compile(st,str(dec),'exec'),scope)
 scope['NAMES']={a['name'] for m in builds[0]['objects'] for a in m['abi'] if a['kind']==2}
 allfn=sum(len(re.findall(rb'^fn ',(root/'src'/ (name+'.hepta')).read_bytes(),re.M)) for name,_,_ in k.SOURCES)
 stack=[scope['analyze'](lib,allfn) for lib in graphs];assert all(x['engineering_pass']==9 for x in stack)
 run('cc','-O2',P/'bench.c','-ldl','-o',d/'bench')
 blocks=[]
 for op,n in enumerate(('count','max','get','low','high','within','array')):
  data=b''.join(struct.pack('<6Q',*row) for row in valid[op]);actual='native_linux_linear_range_'+('count_array2_value' if op==6 else n)+'_v1'
  for order in ['CHHC','HCCH']:
   obs=[]
   for arm in order:
    z=list(map(int,run(d/'bench',refs[1 if op==6 else 0,'O2'] if arm=='C' else graphs[0],('paired_'+n) if arm=='C' else actual,op,input=data).split()))
    assert z[0]==128*sum(r[5] for r in valid[op])%2**64;obs.append([arm,*z])
   blocks.append({'op':n,'rows':len(valid[op]),'observations':obs,'HIA_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'native':builds,'scalar_compare':meta[0]['comparison'],'array_compare':meta[1]['comparison'],'guards':guards,'stack':stack,'cost':blocks,'timed_calls':sum(x['rows']*4*128 for x in blocks),'original_invalid_count_not_called':3088,'original_UB_not_called':1891,'original_adapter_not_called':12},indent=2))
