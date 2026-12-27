import pathlib,sys,json,hashlib,subprocess as S,re,tempfile,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);H=R/'hk_math_values_20261224';repo=H/'repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
lock=json.loads((repo/'compatibility/native-linux-signed-mul-shift-v1-linux-source-lock.json').read_text());histpath=repo/'validation/native-linux-signed-mul-shift-buffer-stack-candidate-20261224';hist=json.loads((histpath/'receipt.json').read_text())
pinpaths=[repo/x['path'] for x in lock['hia_dependencies']]+[histpath/'scalar.hepta',histpath/'candidate.hepta'];srcs=[x.read_bytes() for x in pinpaths]
expect=[x['object_sha256'] for x in lock['hia_dependencies']]+[hist['provider_object_sha256'],hist['adapter_object_sha256']]
assert [sha(b) for b in srcs]==[x['sha256'] for x in lock['hia_dependencies']]+[hist['provider_source_sha256'],hist['adapter_source_sha256']]
new=(pathlib.Path(sys.argv[2])/'candidate.hepta').read_bytes();assert sha(new)=='fbf4ac40fdd062ef8df22537ce0dd3c450d8eaf3f4852e7f8c33cf091c201d79';newobj='a2842af49f0444e3839da3ebcc5e8ce0e0bcbf4d68fd14f2154041871b0acdb4'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n.decode() for b in srcs for n in re.search(rb'exports\(([^)]+)\)',b).group(1).split(b',')};assert len(st.NAMES)==7
total=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs);out=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 d=pathlib.Path(t)
 for i in (1,2):
  oo=[]
  for j,raw in enumerate(srcs):
   o=d/f'old{i}-{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));assert sha(o.read_bytes())==expect[j];oo.append(o)
  no=d/f'new{i}.o';no.write_bytes(run(cc,input=new,env={'PATH':''}));assert sha(no.read_bytes())==newobj
  def abi(o):
   p=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(p),o,d/'copy.o');return p.read_bytes()
  assert abi(no)==abi(oo[0])
  for n,objs in [('old',oo),('new',[no]+oo[1:])]:
   rel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',x))) for x in objs];assert rel==[0,2,2,1]
   lib=P/f'{n}{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if i==1 else objs[::-1]),'-o',lib);proof=st.analyze(lib,total);out.append({'arm':n,'cold':i,'objects':[sha(o.read_bytes()) for o in objs],'elf_sha256':sha(lib.read_bytes()),'relocations':rel,'ABI_sha256':[sha(abi(o)) for o in objs],'static':proof})
 print(json.dumps({'pins':[{'source':p.relative_to(repo).as_posix(),'source_sha256':sha(s),'object_sha256':v} for p,s,v in zip(pinpaths,srcs,expect)],'candidate_ref':'375138deb27f8a7008383f2bc28659f2da7b4c06','candidate_blob':'d00af6ce9e3ac858cdf5c6a5a3cf217e625436cf','new_source_sha256':sha(new),'new_object_sha256':newobj,'strict_all':all(a['static']['engineering_pass']==7 for a in out),'results':out},indent=2))
