import pathlib,sys,subprocess,tempfile,ctypes,hashlib,json
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
s=(P/'candidate.hepta').read_bytes();a=b'shift5:u64 = const() {"value":32}';assert s.count(a)==2
left,right=s.rsplit(a,1);bad=left+b'shift5:u64 = const() {"value":31}'+right
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);obs=[];run=lambda *a,**k:subprocess.check_output(list(map(str,a)),**k)
 for i,src in enumerate([bad,(H/'ordinary_math_v23_remote_sources/external/pr434/src/linux_bit_scan_v1.hepta').read_bytes()]):
  o=d/f'{i}.o';o.write_bytes(run(C,input=src,env={'PATH':''}));obs.append(o)
 lib=d/'bad.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*obs,'-o',lib)
 f=ctypes.CDLL(str(lib)).native_linux_rounddown_pow2_value_v1;f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint64
 actual=f(1<<63);assert actual!=1<<63
 print(json.dumps({'mutation':'down spread last shift32->31','object':sha(obs[0].read_bytes()),'input':1<<63,'expected':1<<63,'actual':actual},indent=2))
