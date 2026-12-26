import pathlib,sys,tempfile,subprocess,hashlib,struct,json,statistics,ctypes,re,importlib.util,math
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224';repo=H/'repo'
oldrun=repo/'validation/native-linux-int-sqrt-two-export-newton-candidate-20261224/run.py'
prior=oldrun.parent
K=H/'upstream_kunit_math/int_sqrt_kunit.c';C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
source=(P/'candidate.hepta').read_bytes();sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(source)=='b301c70f83253604e84a9342de8393e265d03aa4fba8b37c5977de9bec1c7b56'
# Reuse exact original source/typed/proof/KUnit and prior representative sample construction.
code=oldrun.read_text().split('\nwith tempfile.TemporaryDirectory() as tmp:')[0]
a="source=(here/'candidate.hepta').read_bytes();assert run(sys.executable,here/'author.py',oldsrc,newton)==source"
assert code.count(a)==1;code=code.replace(a,"source=pathlib.Path("+repr(str(P/'candidate.hepta'))+").read_bytes()")
s={'__file__':str(oldrun)}
args=sys.argv;sys.argv=[str(oldrun),str(H/'ordinary_math_v23_independent_cold1'),str(H/'ordinary_math_v23_remote_sources'),str(C),str(K)]
exec(compile(code,str(oldrun),'exec'),s);sys.argv=args
rows,csource,corpus,cost_data,typed,oldsrc,run,M,U=(s[k] for k in ('rows','csource','corpus','cost_data','typed','oldsrc','run','M','U'))
assert len(rows)==205942
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack);stack.NAMES={'native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1','native_linux_int_sqrt_u32_typed_v1','native_linux_int_sqrt64_typed_v1'}
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);graphs={};proof=[];guards=[];neg=[]
 def compile_one(b,p):p.write_bytes(run(C,input=b,env={'PATH':''}));return p
 def link(obs,p,ok=True):
  r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*map(str,obs),'-o',str(p)],capture_output=True);assert (r.returncode==0)==ok
 def abi(o):
  a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),o,d/'copy.o');return a.read_bytes()
 for i in (1,2):
  pack=H/f'ordinary_math_v23_independent_cold{i}'/'objects';oo=pack/'18.o';to=pack/'17.o'
  assert sha(oo.read_bytes())=='6784b8883f78e15ad4bb05854e92e941161e69a762263f2f7c6e79d053b5e899' and sha(to.read_bytes())=='f11e920b691e2152c779b230d3e5421297928790607637f4d9693e35020cd521'
  new=compile_one(source,d/f'new{i}.o');assert sha(new.read_bytes())=='8f449ba2fd097f1c61be63954d6cccbfaaa2be1dcd6b02ca1ae698979e5e21ce'
  assert abi(new)==abi(oo)
  for arm,o,fn in [('old',oo,4),('new',new,5)]:
   lib=d/f'{arm}{i}.so';obs=[o,to];link(obs if i==1 else obs[::-1],lib);graphs[arm,i]=lib
   st=stack.analyze(lib,fn);assert st['engineering_pass']==4;proof.append({'arm':arm,'cold':i,'elf':sha(lib.read_bytes()),'strict':st})
  if i==1:
   link([to],d/'missing.so',False);neg.append('missing-provider')
   badtyped=typed.read_bytes().replace(b'native_linux_int_sqrt64_v1(u64) -> (u64)',b'native_linux_int_sqrt64_v1(u64) -> (u32)');assert badtyped!=typed.read_bytes()
   r=subprocess.run([str(C)],input=badtyped,env={'PATH':''},capture_output=True);assert r.returncode!=0;neg.append('wrong-typed-import')
   # The only new initialization mutant removes final base-4 bit choice.
   bad=source.replace(b'shift4:u64 = const() {"value":2}',b'shift4:u64 = const() {"value":4}');assert bad!=source
   o=compile_one(bad,d/'wrong.o');libbad=d/'wrong.so';link([o,to],libbad)
   f=ctypes.CDLL(str(libbad)).native_linux_int_sqrt64_typed_v1;f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint32;assert f(15)!=3;neg.append({'actual_mutant':f(15),'expected':3,'source_object':sha(o.read_bytes())})
   # Preserve actual compiled wrong typed controls from original prior runner.
   for old,new,mode,v,w in [(b'  r:u64 = call(wide) {"function":"native_linux_int_sqrt32_v1"}\n  out:u32 = int.cast(r)',b'  r:u64 = call(wide) {"function":"native_linux_int_sqrt32_v1"}\n  one:u64 = const() {"value":1}\n  altered:u64 = int.add.wrap(r,one)\n  out:u32 = int.cast(altered)',0,81,9),(b'  r:u64 = call(n) {"function":"native_linux_int_sqrt64_v1"}\n  out:u32 = int.cast(r)',b'  r:u64 = call(n) {"function":"native_linux_int_sqrt64_v1"}\n  one:u64 = const() {"value":1}\n  altered:u64 = int.sub.wrap(r,one)\n  out:u32 = int.cast(altered)',1,2**40,2**20)]:
    assert typed.read_bytes().count(old)==1;bo=compile_one(typed.read_bytes().replace(old,new),d/f'badt{mode}.o');bl=d/f'badt{mode}.so';link([bo,d/'new1.o'],bl)
    fn=getattr(ctypes.CDLL(str(bl)),['native_linux_int_sqrt_u32_typed_v1','native_linux_int_sqrt64_typed_v1'][mode]);fn.argtypes=[ctypes.c_uint32 if mode==0 else ctypes.c_uint64];fn.restype=ctypes.c_uint32;assert fn(v)!=w;neg.append({'typed_mutant':mode,'actual':fn(v),'expected':w})
 csource+='\nu32 ft32(u32 x){return int_sqrt(x);}\n'
 p=d/'ref.c';p.write_text(csource);refs={};cfunc=[]
 for profile,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  lib=d/(profile+'.so');run('gcc','-shared','-fPIC',*flags,p,'-o',lib);refs[profile]=lib;l=ctypes.CDLL(str(lib));fs=[]
  for n in ('f32','f64','ft32','ft64'):
   f=getattr(l,n);f.argtypes=[ctypes.c_uint32 if n=='ft32' else ctypes.c_uint64];f.restype=ctypes.c_uint32 if n.startswith('ft') else ctypes.c_uint64;fs.append(f)
  cfunc.append(fs)
 for m,n,w in rows:assert all(f[m](n)==w and f[m+2](n)==w for f in cfunc)
 file=d/'corpus.bin';file.write_bytes(corpus);bad=d/'bad.bin';bad.write_bytes(struct.pack('<QQQ',1,0,1))
 for key,lib in graphs.items():
  exe=d/f'guard-{key[0]}{key[1]}';run('gcc','-O2','-std=gnu11','-pthread',prior/'guard.c',lib,'-Wl,-rpath,'+str(d),'-o',exe)
  result=json.loads(run(exe,file));assert result=={'calls':2*len(rows),'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
  z=subprocess.run([str(exe),str(bad)],capture_output=True);assert z.returncode==1 and json.loads(z.stdout)['mismatches']==2;guards.append({'arm':key[0],'cold':key[1],'result':result,'wrong_expected':json.loads(z.stdout)})
 run('cc','-O2',P/'bench.c','-ldl','-o',d/'bench')
 costs=[]
 # Both raw and typed caller widths, full original samples stratified by effective numeric input.
 for m in (0,1):
  for small in (True,False):
   mask=U if m==0 else M
   vals=[(n,w) for rm,n,w in rows if rm==m and ((n&mask)<=65536)==small]
   for kind,cn,nn in [(0,'f32' if m==0 else 'f64','native_linux_int_sqrt32_v1' if m==0 else 'native_linux_int_sqrt64_v1'),(1 if m==0 else 2,'ft32' if m==0 else 'ft64','native_linux_int_sqrt_u32_typed_v1' if m==0 else 'native_linux_int_sqrt64_typed_v1')]:
    data=b''.join(struct.pack('<QQ',*r) for r in vals)
    for pair in [('old','new'),('C','new')]:
     for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
      obs=[]
      for arm in order:
       z=list(map(int,run(d/'bench',refs['O2'] if arm=='C' else graphs[arm,i],cn if arm=='C' else nn,kind,input=data).split()));assert z[0]==8*sum(w for _,w in vals)%(1<<64);obs.append([arm,*z])
      costs.append({'width':32 if m==0 else 64,'stratum':'small' if small else 'large','kind':'raw' if kind==0 else 'typed','rows':len(vals),'input_sha':sha(data),'pair':pair,'cold':i,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'source_sha':sha(source),'full_corpus_sha':sha(corpus),'rows':len(rows),'prior_representative_sha':sha(cost_data),'strict':proof,'guard':guards,'negative':neg,'cost':costs,'timed_calls':sum(a['rows']*4*8 for a in costs)},indent=2))
