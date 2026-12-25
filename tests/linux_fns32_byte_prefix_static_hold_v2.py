import pathlib,sys,subprocess,tempfile,hashlib,re,json,importlib.util
# SPDX-License-Identifier: GPL-2.0-only
# Static-only existing ordinary numeric caller composition. Compiler path is explicit.
R=pathlib.Path(__file__).resolve().parents[1];repo=R
C=pathlib.Path(sys.argv[1]).resolve()
S=R/'src'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
hist=json.loads((repo/'docs/evidence/native-linux-fns32-values-v1.json').read_text())
pins=hist['source_objects']
src=[(repo/'src/linux_fns32_values_v1.hepta').read_bytes(),(S/'linux_scalar_parity_fns_values_v1.hepta').read_bytes(),(S/'linux_bit_scan_v1.hepta').read_bytes()]
assert [sha(b) for b in src]==[pins[i]['source']['sha256'] for i in ('caller','fns','ffs')]
new=(S/'linux_fns64_byte_prefix_v2.hepta').read_bytes();assert sha(new)=='ae3225be6ba949320e29be3cb9172b00eb6f72da19d1b5963ad1da3be6c08e95'
dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);stack=importlib.util.module_from_spec(sp);sp.loader.exec_module(stack)
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);history=[]
 for i in (1,2):
  t=d/str(i);t.mkdir();obs=[]
  for j,b in enumerate(src):
   o=t/f'{j}.o';o.write_bytes(run(C,input=b,env={'PATH':''}));obs.append(o)
  assert [sha(o.read_bytes()) for o in obs]==[pins[k]['object']['sha256'] for k in ('caller','fns','ffs')]
  n=t/'new.o';n.write_bytes(run(C,input=new,env={'PATH':''}));assert sha(n.read_bytes())=='129932e5d1ee1e3ec810b38c3b0fdf8cff3e614735f2a9bb504e5e015a7e75fe'
  def abi(p):
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),p,d/'copy.o');return a.read_bytes()
  assert abi(n)==abi(obs[1])
  for name,oo,ss in [('old',obs,src),('new',[obs[0],n,obs[2]],[src[0],new,src[2]])]:
   rel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',o))) for o in oo];assert rel==[1,1,0]
   p=t/(name+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',p)
   stack.NAMES={l.split()[2] for l in run('nm','-n',p).decode().splitlines() if len(l.split())==3 and l.split()[1]=='T'}
   nfn=sum(len(re.findall(rb'^fn ',b,re.M)) for b in ss)
   result=stack.analyze(p,nfn);history.append({'name':name,'cold':i,'object_hashes':[sha(o.read_bytes()) for o in oo],'elf':sha(p.read_bytes()),'relocations':rel,'static':result})
 assert len(history)==4 and all(q['static']['engineering_pass']==(8 if q['name']=='old' else 7) for q in history)
 assert all(q['static']['entries']['native_linux_fns32_value_v1']['old_engineering_formula_bytes']==(13720 if q['name']=='old' else 16408) for q in history)
 print(json.dumps({'historical_pins':pins,'candidate_source_sha':sha(new),'history':history,'candidate_calls':0,'phase':'static-only until original complete graph passes'},indent=2))
