"""Same numeric originals/corpus as fixed paired-cost receipt; new standalone two-export alternative."""
import pathlib,sys,hashlib,subprocess,tempfile,json,statistics,ctypes,importlib.util,math,struct
P=pathlib.Path(__file__).resolve().parent
baseline=P.parent/'native-linux-binary-gcd-paired-cost-20261225'
# Reuse exact baseline fixture-generation code, not time-consuming run.
code=(baseline/'run.py').read_text().split('with tempfile.TemporaryDirectory(dir=')[0]
scope={'__file__':str(baseline/'run.py')}
exec(compile(code,str(baseline/'run.py'),'exec'),scope)
R,H,base,rows,corpus,packs,sha,run=(scope[k] for k in ('R','H','base','rows','corpus','packs','sha','run'))
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
decoder=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py'
assert sha(decoder.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',decoder);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack)
names={f'native_linux_binary_gcd{w}_value_v1' for w in (32,64)};stack.NAMES=names
src=(P/'candidate.hepta').read_bytes()
original=(H/'ordinary_math_v23_remote_sources/src/linux_binary_gcd_values_scalar_v1.hepta').read_bytes()
assert src.split(b'fn native_linux_binary_gcd64_value_v1')[0].replace(b'import native_linux_ffs64_nonzero_v1(u64) -> (u64) effects(trap)\n',b'')==original.split(b'fn native_linux_binary_gcd64_value_v1')[0].replace(b'import native_linux_ffs64_nonzero_v1(u64) -> (u64) effects(trap)\n',b'')
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp)
 (d/'ref.c').write_bytes(base);run('cc','-O2',baseline/'bench.c','-pthread','-ldl','-o',d/'bench')
 libs={}
 for profile,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  lib=d/(profile+'.so');run('gcc','-shared','-fPIC',*flags,d/'ref.c','-o',lib);libs[profile]=lib
 cold=[];new=[]
 def native(s,p):
  ob=run(C,input=s,env={'PATH':''});o=p/'candidate.o';o.write_bytes(ob);lib=p/'candidate.so'
  run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib)
  assert not run('nm','-u',lib).strip()
  return lib,sha(ob)
 for i in range(2):
  p=d/str(i);p.mkdir();lib,h=native(src,p);new.append(lib)
  static=stack.analyze(lib,2);assert static['engineering_pass']==2
  cold.append({'object':h,'elf':sha(lib.read_bytes()),'static':static})
 assert cold[0]==cold[1]
 def invoke(lib,n,w,mode):return run(d/'bench',lib,n,w,mode,input=corpus).decode().strip()
 guards=[];blocks=[]
 for w in (32,64):
  n=f'native_linux_binary_gcd{w}_value_v1'
  for profile,lib in libs.items():
   for k in ('binary','fallback'):assert invoke(lib,k+str(w),w,'guard')=='0';guards.append([w,k,profile])
  for i,lib in enumerate(new):assert invoke(lib,n,w,'guard')=='0';guards.append([w,'new',i])
  for i,lib in enumerate(packs):assert invoke(lib,n,w,'guard')=='0';guards.append([w,'old',i])
  for pair in [('old','new'),('C','new')]:
   for order in [pair+pair[::-1],pair[::-1]+pair]:
    obs=[]
    for arm in order:
     lib={'old':packs[0],'new':new[0],'C':libs['O2']}[arm]
     fn='binary'+str(w) if arm=='C' else n
     z=list(map(int,invoke(lib,fn,w,'cost').split()))
     assert z[0]==sum(math.gcd(a&((1<<w)-1),b&((1<<w)-1)) for a,b in rows)*16%2**64
     obs.append([arm,*z])
    blocks.append({'width':w,'pair':pair,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 # Valid-input mutation: return zero rather than final nonzero GCD, no invalid division.
 p=d/'mut';p.mkdir();wrong=src.replace(b'ret(out)',b'zout:u64 = const() {"value":0}\n  ret(zout)')
 assert wrong!=src;lib,h=native(wrong,p)
 f=ctypes.CDLL(str(lib)).native_linux_binary_gcd64_value_v1;f.argtypes=[ctypes.c_uint64]*2;f.restype=ctypes.c_uint64
 assert f(12,18)!=6
 # All pairs on complete reduced 8-bit domain, same machine entry.
 for lib in new:
  f=ctypes.CDLL(str(lib)).native_linux_binary_gcd64_value_v1;f.argtypes=[ctypes.c_uint64]*2;f.restype=ctypes.c_uint64
  assert all(f(a,b)==math.gcd(a,b) for a in range(256) for b in range(256))
 print(json.dumps({'source_sha':sha(src),'cold':cold,'rows':len(rows),'digest':sha(corpus),'guards':guards,'reduced_width_pairs_per_cold':65536,'mutant':h,'cost':blocks,'timed_calls':len(blocks)*4*16*len(rows),'compiler_sha':sha(C.read_bytes())},indent=2))
