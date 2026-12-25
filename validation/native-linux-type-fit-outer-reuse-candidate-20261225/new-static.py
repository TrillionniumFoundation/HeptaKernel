import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util
P=pathlib.Path(__file__).resolve().parent
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('cc','run','sha','st','old','new','caller','blob'):globals()[n]=g[n]
assert json.loads((P/'old-static.json').read_text())['strict_all']
out=[]
for cold in (1,2):
 d=P/f'cold{cold}';o=d/'new.o';o.write_bytes(run(cc,input=new,env={'PATH':''}));assert sha(o.read_bytes())=='ade87537b4c194561d671b4f130c1d59fa751139e1d0c33de6e7def2b8977dca'
 def abi(obj):
  p=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(p),obj,d/'copy.o');return p.read_bytes()
 assert abi(d/'old.o')==abi(o)
 co=d/'caller.o';lib=P/f'new{cold}.so';objs=[co,o];run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
 rel=run('readelf','-Wr',co);assert len(re.findall(rb'R_X86_64_PLT32',rel))==2
 proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',b,re.M)) for b in (caller,new)))
 out.append({'cold':cold,'arm':'new','elf_sha256':sha(lib.read_bytes()),'objects':[sha(o.read_bytes()) for o in objs],'provider_abi_sha256':sha(abi(o)),'actual_caller_plt32':2,'static':proof})
print(json.dumps({'results':out,'strict_all':all(x['static']['engineering_pass']==5 for x in out),'candidate_blob':blob(new),'candidate_sha256':sha(new)},indent=2))
