import pathlib,sys,json,hashlib,subprocess,re,importlib.util,tempfile
# Usage: python static.py /path/to/fixed-compiler /path/to/output-dir > output/static.json
H=pathlib.Path(__file__).resolve().parent;repo=H.parents[1];stage=repo;prefix=repo
compiler=pathlib.Path(sys.argv[1]).resolve();P=pathlib.Path(sys.argv[2]).resolve();P.mkdir(parents=True,exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(compiler.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
pins={'old':(repo/'src/linux_bit_scan_v1.hepta','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a'),'new':(stage/'src/linux_ffs_onehot_stages_v3.hepta','ce0204948abb04e97f0d1b60a010e866e691002dcb6aa6fd735a6d2c87f9a145','3912e1ade3762949cf4039b4eb778e24ec493e31173b0fd8003cff9eed3871bd'),'v1':(repo/'src/linux_fns64_parallel_rank_v4.hepta','c117a2755ecb90142f58b1f1992672463567184b815e7998bdbaf89a5360ff04','9d9ff104acb3149baff645c9197912201e32c79e9f695335ab4fbe80167f48f9'),'v2':(prefix/'src/linux_fns64_byte_prefix_v2.hepta','ae3225be6ba949320e29be3cb9172b00eb6f72da19d1b5963ad1da3be6c08e95','129932e5d1ee1e3ec810b38c3b0fdf8cff3e614735f2a9bb504e5e015a7e75fe')}
srcs={n:p[0].read_bytes() for n,p in pins.items()};assert all(sha(srcs[n])==v[1] for n,v in pins.items())
dec=stage/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n.decode() for b in [srcs['old'],srcs['v1']] for n in re.search(rb'exports\(([^)]+)\)',b).group(1).split(b',')};assert len(st.NAMES)==7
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
  for v in ('v1','v2'):
   for n in ('old','new'):
    oo=[objs[n],objs[v]];rels=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',o))) for o in oo];assert rels==[0,1]
    lib=P/f'{v}-{n}{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib)
    total=sum(len(re.findall(rb'^fn ',srcs[x],re.M)) for x in (n,v));proof=st.analyze(lib,total)
    out.append({'caller':v,'arm':n,'cold':i,'sha256':sha(lib.read_bytes()),'abi':[sha(abi(o)) for o in oo],'relocations':rels,'static':proof})
 assert len(out)==8 and all(z['static']['engineering_pass']==7 for z in out)
 print(json.dumps({'caller_labels':{'v1':'parallel_rank_v4','v2':'byte_prefix_v2'},'provider_labels':{'old':'canonical','new':'onehot'},'pins':{n:{'source':v[0].name,'source_sha256':v[1],'object_sha256':v[2]} for n,v in pins.items()},'compiler_sha256':sha(compiler.read_bytes()),'strict_by_caller':{v:all(z['static']['engineering_pass']==7 for z in out if z['caller']==v) for v in ('v1','v2')},'results':out},indent=2))
