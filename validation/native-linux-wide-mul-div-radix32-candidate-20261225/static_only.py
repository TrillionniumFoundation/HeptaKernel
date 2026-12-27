"""Both failed graph variants: compile/link and machine analysis only. No candidate call."""
import pathlib,sys,subprocess,tempfile,hashlib,re,json,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224';repo=H/'repo'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py'
assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack)
lock=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text());pins=[lock['source_objects'][i] for i in (82,83)]
stack.NAMES={x for p in pins for x in p['exports']};orig=(H/'ordinary_math_v23_remote_sources'/pins[0]['source']).read_bytes();ad=(H/'ordinary_math_v23_remote_sources'/pins[1]['source']).read_bytes()
assert sha(orig)==pins[0]['source_sha256'] and sha(ad)==pins[1]['source_sha256']
new=[(P/x).read_bytes() for x in ('candidate.hepta','candidate-fused.hepta')]
assert [sha(x) for x in new]==['29b13f8872729c166450a7cbe144d4e7c08c5213a601336bba28e02bd34535ce','5aa502177fb65708d9c30900514fd86eb288f1beee8fc3d8bfc10e14a8714beb']
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);out=[]
 for i in (1,2):
  obs=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in (82,83)]
  assert [sha(o.read_bytes()) for o in obs]==[p['object_sha256'] for p in pins]
  def abi(p):
   t=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(t),p,d/'copy.o');return t.read_bytes()
  for label,src in [('old',orig),('radix32',new[0]),('fused',new[1])]:
   if label=='old':o=obs[0]
   else:
    o=d/f'{label}{i}.o';o.write_bytes(run(C,input=src,env={'PATH':''}));assert abi(o)==abi(obs[0])
   lib=d/f'{label}{i}.so';oo=[o,obs[1]];run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib)
   nfn=sum(len(re.findall(rb'^fn ',b,re.M)) for b in (src,ad));s=stack.analyze(lib,nfn)
   assert (s['engineering_pass']==4)==(label=='old')
   out.append({'variant':label,'cold':i,'source_sha':sha(src),'object':sha(o.read_bytes()),'elf':sha(lib.read_bytes()),'strict':s,'operation':'compile and static only; no candidate execution'})
 print(json.dumps({'history':out,'candidate_calls':0,'production_changed':False,'full_graph_gate':'HOLD'},indent=2))
