import pathlib,sys,json,tempfile,ctypes,re,subprocess,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';remote=pathlib.Path(sys.argv[2]);cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:__import__('hashlib').sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
s=json.loads((P/'static.json').read_text());assert s['strict_all'];srcs=[(repo/q['source']).read_bytes() for q in s['pins']];new=(remote/'candidate.hepta').read_bytes();assert sha(new)==s['new_source_sha256']
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES=set(s['results'][0]['static']['entries']);total=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs)
M=2**64-1;MIN=-(1<<63)
mutations=[(2,b'result:u64 = int.sub.wrap(outbits,mask)',b'result:u64 = int.add.wrap(outbits,mask)',(2,-3,7,1)),(2,b'mag:u64 = int.sub.wrap(toggled,mask)',b'mag:u64 = int.add.wrap(toggled,mask)',(2,-3,7,1)),(3,b'bad:bool = bool.and(strict,amin)',b'bad:bool = bool.or(strict,amin)',(0,1,1,0)),(3,b'low:u64 = bit.and(fs,mask)',b'low:u64 = const() {"value":0}',(3,-(1<<62),1<<63,65)),(3,b'allowed:bool = compare.le(ns,limit)',b'allowed:bool = compare.lt(ns,limit)',(2,1,1,127))]
# Exact original runner helpers, import only safe pure functions (no main).
orig=repo/'validation/native-linux-signed-mul-shift-buffer-stack-candidate-20261224/run.py';raw=orig.read_text();a=raw.index('def mapped(');b=raw.index('\ndef main()',a);g={'U64':M,'U32':2**32-1,'MIN':MIN,'ERR':M-21,'C':ctypes,'struct':__import__('struct')};exec(compile(raw[a:b],str(orig),'exec'),g)
out=[]
with tempfile.TemporaryDirectory(dir='/tmp') as d:
 d=pathlib.Path(d);staged=[]
 for arm,ss in [('old',srcs),('new',[new]+srcs[1:])]:
  oo=[]
  for j,b in enumerate(ss):
   o=d/f'{arm}-base{j}.o';o.write_bytes(run(cc,input=b,env={'PATH':''}));oo.append(o)
  for j,(which,a,b,row) in enumerate(mutations+([(0,b'tlo:u64 = bit.and(t,mask)',b'tlo:u64 = bit.or(t,mask)',(2,1,1<<32,64))] if arm=='new' else [])):
   raw=ss[which];assert raw.count(a)==1;o=d/f'{arm}{j}.o';o.write_bytes(run(cc,input=raw.replace(a,b),env={'PATH':''}));lib=d/f'{arm}{j}.so';parts=oo[:];parts[which]=o;run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*parts,'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==7;staged.append((arm,j,lib,sha(o.read_bytes()),row))
 for arm,j,l,obj,row in staged:
  lib=ctypes.CDLL(str(l));f=lib.native_linux_signed_mul_shift_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];f.restype=ctypes.c_uint64;actual=g['checked'](f,*row);want=g['model'](*row);assert actual!=want;out.append({'arm':arm,'control':j,'row':row,'expected':want,'observed':actual,'object_sha256':obj,'strict_pass':7})
print(json.dumps(out,indent=2))
