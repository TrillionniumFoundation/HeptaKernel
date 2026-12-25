import pathlib,sys,tempfile,subprocess,hashlib,json,struct,re,statistics,importlib.util,ctypes
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve()
s={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),s)
H,repo,orig,pins,indices,sha,run,unsigned,data=(s[k] for k in ('H','repo','orig','pins','indices','sha','run','unsigned','data'))
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
source=(P/'candidate.hepta').read_bytes();assert sha(source)=='da70b6cb0b2a542db587eeabd71bb2f4dcda5b58971afa763e11c0a1c72cfc19'
srcs=[(H/'ordinary_math_v23_remote_sources'/p['source']).read_bytes() for p in pins]
assert [sha(s) for s in srcs]==[p['source_sha256'] for p in pins]
# Other signed functions entirely byte-identical.
assert source.split(b'fn native_linux_mult_frac_i64_wrap_scalar_v1')[1]==srcs[1].split(b'fn native_linux_mult_frac_i64_wrap_scalar_v1')[1]
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py'
assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n for p in pins for n in p['exports']}
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);libs={};proof=[];guards=[];abi=[]
 for i in (1,2):
  oo=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in indices];assert [sha(o.read_bytes()) for o in oo]==[p['object_sha256'] for p in pins]
  n=d/f'new{i}.o';n.write_bytes(run(C,input=source,env={'PATH':''}));assert sha(n.read_bytes())=='a3fa1a551992a2f1b5c5ad8a9b48c53cb3dbbcdb0aa8abbb2cd07401c244d126'
  def abi_record(o):
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),o,d/'copy.o');return a.read_bytes()
  assert abi_record(n)==abi_record(oo[1]);abi.append(sha(abi_record(n)))
  for arm,objs in [('old',oo),('new',[oo[0],n,oo[2]])]:
   rel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',o))) for o in objs];assert rel==[0,5,4]
   lib=d/f'{arm}{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if i==1 else objs[::-1]),'-o',lib);libs[arm,i]=lib
   count=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs);p=st.analyze(lib,count);assert p['engineering_pass']==11;proof.append({'arm':arm,'cold':i,'elf':sha(lib.read_bytes()),'static':p})
 # No function invoked until both complete original graphs pass static.
 guardrows=pathlib.Path(sys.argv[2]).resolve();assert sha(guardrows.read_bytes())=='81ee8b8fdcec7572abe9dadcf3aefe53124b67e22d73dcb8987c1f16c65882a7'
 guard=repo/'validation/native-linux-math-abs-frac-buffer-stack-candidate-20261224/guard.c'
 for key,lib in libs.items():
  exe=d/f'guard{key[0]}{key[1]}';run('cc','-O2','-pthread',guard,lib,'-Wl,-rpath,'+str(d),'-o',exe)
  z=json.loads(run(exe,guardrows));assert z=={'calls':170069,'mismatches':0,'no_write_refusals':34481,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2};guards.append({'arm':key[0],'cold':key[1],'result':z})
 # New branch mutation valid input, wrong bypass of first quotient.
 bad=source.replace(b'small:bool = compare.lt(x,d)',b'small:bool = compare.gt(x,d)',1);assert bad!=source
 o=d/'bad.o';o.write_bytes(run(C,input=bad,env={'PATH':''}));p=d/'wrong.so';pack=H/'ordinary_math_v23_independent_cold1/objects';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',pack/'29.o',o,pack/'33.o','-o',p)
 f=ctypes.CDLL(str(p)).native_linux_mult_frac_u64_scalar_v1;f.argtypes=[ctypes.c_uint64]*3;f.restype=ctypes.c_uint64
 # Must use wrap-sensitive case; treating x>=d as q=0 changes result.
 x=(1<<64)-1;n=2;dv=1<<63;expected=orig.model(0,x,n,dv)[1];wrong=f(x,n,dv);assert wrong!=expected
 # Trap check on direct d=0 original and candidate in isolated child.
 traps=[]
 for key,lib in libs.items():
  z=subprocess.run([sys.executable,'-c','import resource,ctypes,sys; resource.setrlimit(resource.RLIMIT_CORE,(0,0));f=ctypes.CDLL(sys.argv[1]).native_linux_mult_frac_u64_scalar_v1;f.argtypes=[ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;f(7,3,0)',str(lib)],capture_output=True)
  assert z.returncode<0;traps.append([*key,z.returncode])
 assert len(set(z[-1] for z in traps))==1
 orig.refs(d);run('cc','-O2',P/'bench.c','-ldl','-o',d/'bench')
 costs=[]
 for label,rs in [('full',unsigned),('one_div_eligible',[r for r in unsigned if r[0]<r[2] or r[0]%r[2]==0]),('two_div_required',[r for r in unsigned if r[0]>=r[2] and r[0]%r[2]!=0])]:
  for pair in [('old','new'),('C','new')]:
   for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
    obs=[]
    for arm in order:
     z=list(map(int,run(d/'bench',d/'False_O2.so' if arm=='C' else libs[arm,i],'uf' if arm=='C' else orig.U,input=data(rs)).split()));assert z[0]==64*sum(r[3] for r in rs)%(1<<64);obs.append([arm,*z])
    costs.append({'corpus':label,'rows':len(rs),'pair':pair,'cold':i,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'pins':pins,'abi':abi,'strict':proof,'guard':guards,'direct_d0_traps':traps,'compiled_mutant':{'object':sha(o.read_bytes()),'input':[x,n,dv],'actual':wrong,'expected':expected},'cost':costs,'timed_calls':sum(a['rows']*4*64 for a in costs)},indent=2))
