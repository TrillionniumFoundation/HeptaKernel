import pathlib,sys,subprocess,tempfile,hashlib,ctypes,json
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
p=H/'repo/validation/native-linux-log2-round-power-spread-candidate-20261225/candidate.hepta'
s=p.read_bytes();assert sha(s)=='59ca285c1de3e1243bc4141b611a81a0cd80eeedfcb66e8a52e7493d5596059d'
a=b'shift4:u64 = const() {"value":16}';assert s.count(a)==2
l,r=s.rsplit(a,1);bad=l+b'shift4:u64 = const() {"value":15}'+r
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);o=d/'bad.o';o.write_bytes(subprocess.check_output([str(C)],input=bad,env={'PATH':''}))
 p=H/'ordinary_math_v23_independent_cold1/objects';assert sha((p/'25.o').read_bytes())=='188ee3948a37c61a51b16b9da4dac7dab3992af00c7ca39dc070978abb8b2ef0';assert sha((p/'91.o').read_bytes())=='940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'
 lib=d/'bad.so';subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',str(p/'25.o'),str(o),str(p/'91.o'),'-o',str(lib)])
 f=ctypes.CDLL(str(lib)).native_linux_rounddown_pow2_32_value_v1;f.argtypes=[ctypes.c_uint32];f.restype=ctypes.c_uint32
 actual=f(1<<31);assert actual!=1<<31
 print(json.dumps({'typed_caller':'native_linux_rounddown_pow2_32_value_v1','same_abi_wrong_provider_object':sha(o.read_bytes()),'input':1<<31,'expected':1<<31,'actual':actual},indent=2))
