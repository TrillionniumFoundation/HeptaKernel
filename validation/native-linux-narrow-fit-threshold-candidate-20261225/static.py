import pathlib,sys,tempfile,subprocess,hashlib,json,re,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);H=R/'hk_math_values_20261224';repo=H/'repo'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
compiler=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';assert sha(compiler.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
baseline=json.loads((P/'baseline.json').read_text());idx=baseline['indices'];pins=baseline['pins'];srcs=[(H/'ordinary_math_v23_remote_sources'/p['source']).read_bytes() for p in pins];assert [sha(b) for b in srcs]==[p['source_sha256'] for p in pins]
old=b'''  q:u64 = call(eh,ed) {"function":"native_linux_div_u64_scalar_v1"}
  max:u64 = const() {"value":4294967295}
  fits:bool = compare.le(q,max)'''
new=b'''  dw:u64 = int.cast(ed) {"mode":"wrap"}
  shift_limit:u64 = const() {"value":32}
  limit:u64 = int.shl.checked(dw,shift_limit)
  fits:bool = compare.lt(eh,limit)'''
assert srcs[1].count(old)==1
source=srcs[1].replace(old,new);assert source.replace(new,old)==srcs[1]
(P/'candidate.hepta').write_bytes(source)
decoder=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(decoder.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',decoder);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n for p in pins for n in p['exports']}
out=[]
with tempfile.TemporaryDirectory(dir='/tmp') as td:
 d=pathlib.Path(td);objs=[]
 for i in (1,2):
  oldobjs=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in idx];assert [sha(o.read_bytes()) for o in oldobjs]==[p['object_sha256'] for p in pins]
  n=d/f'candidate{i}.o';n.write_bytes(run(compiler,input=source,env={'PATH':''}));objs.append(sha(n.read_bytes()))
  def abi(o):
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),o,d/'copy.o');return a.read_bytes()
  assert [(k,a,b) for k,(a,b) in enumerate(zip(abi(oldobjs[1]),abi(n))) if a!=b]==[(1616,3,2)] and len(abi(n))==len(abi(oldobjs[1]))
  for arm,oo in [('old',oldobjs),('new',[oldobjs[0],n,oldobjs[2]])]:
   rel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',o))) for o in oo];assert rel==([0,4,4] if arm=='old' else [0,3,4]),rel
   l=P/f'{arm}{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',l)
   count=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs);proof=st.analyze(l,count)
   out.append({'arm':arm,'cold':i,'sha256':sha(l.read_bytes()),'relocations':rel,'static':proof,'abi_sha256':sha(abi(n))})
 assert objs[0]==objs[1]
 print(json.dumps({'candidate_source_sha256':sha(source),'candidate_object_sha256':objs[0],'results':out,'strict_all':all(r['static']['engineering_pass']==7 for r in out)},indent=2))
