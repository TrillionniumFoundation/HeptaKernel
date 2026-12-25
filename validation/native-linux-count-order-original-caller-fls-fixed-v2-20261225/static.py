import pathlib,sys,json,hashlib,subprocess,re,importlib.util,tempfile
# Usage: python static.py /path/to/fixed-compiler /path/to/empty-output-dir > output/static.json
H=pathlib.Path(__file__).resolve().parent;repo=H.parents[1];rootstage=repo
compiler=pathlib.Path(sys.argv[1]).resolve();P=pathlib.Path(sys.argv[2]).resolve();P.mkdir(parents=True,exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(compiler.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
pins={'old':(repo/'src/linux_bit_scan_v1.hepta','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'),'new':(rootstage/'src/linux_fls_fixed_stages_v2.hepta','a5e6d46c72aa1e5b1ffd88afd40f93acb812c29175a4d19ce7e320989244a956','241f67b089242ee0d25b04c83b43e5c28604f3acb0da51b4e382b6940474e514'),'caller':(repo/'src/linux_count_order_values_v1.hepta','949bc761245f3897f84d70d585d944f374a00b2618f648770d9ba7c5edb48f3b','fd3ddd29b8099c81f8c338a5ea310ecde0c3f1012831e86fce5cf5edc646b998')}
srcs={n:p[0].read_bytes() for n,p in pins.items()};assert all(sha(srcs[n])==v[1] for n,v in pins.items())
dec=rootstage/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n.decode() for b in [srcs['old'],srcs['caller']] for n in re.search(rb'exports\(([^)]+)\)',b).group(1).split(b',')};assert len(st.NAMES)==7
out=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t)
 for i in (1,2):
  objs={}
  for n,p in pins.items():
   o=t/f'{n}{i}.o';o.write_bytes(run(compiler,input=srcs[n],env={'PATH':''}));assert sha(o.read_bytes())==p[2];objs[n]=o
  def abi(o):
   f=t/'abi';run('objcopy','--dump-section','.hia.abi='+str(f),o,t/'copy.o');return f.read_bytes()
  assert abi(objs['old'])==abi(objs['new'])
  for n in ('old','new'):
   oo=[objs[n],objs['caller']];rels=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',o))) for o in oo];assert rels==[0,2]
   lib=P/f'{n}{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib)
   total=sum(len(re.findall(rb'^fn ',srcs[x],re.M)) for x in (n,'caller'));proof=st.analyze(lib,total)
   out.append({'arm':n,'cold':i,'sha256':sha(lib.read_bytes()),'abi':[sha(abi(o)) for o in oo],'relocations':rels,'static':proof})
 assert len(out)==4 and all(z['static']['engineering_pass']==7 for z in out)
 print(json.dumps({'pins':{n:{'source':v[0].name,'source_sha256':v[1],'object_sha256':v[2]} for n,v in pins.items()},'compiler_sha256':sha(compiler.read_bytes()),'strict_all':all(z['static']['engineering_pass']==7 for z in out),'results':out},indent=2))
