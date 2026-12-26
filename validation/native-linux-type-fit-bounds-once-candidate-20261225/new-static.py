import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util
P=pathlib.Path(__file__).resolve().parent
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('cc','run','sha','st','old','blob'):globals()[n]=g[n]
assert json.loads((P/'old-static.json').read_text())['strict_all']
new=(P/'candidate.hepta').read_bytes();assert new.split(b'fn native_linux_type_overflows_value_v1')[0]==old.split(b'fn native_linux_type_overflows_value_v1')[0]
out=[]
for cold in (1,2):
 d=P/f'cold{cold}';o=d/'new.o';o.write_bytes(run(cc,input=new,env={'PATH':''}))
 def abi(obj):
  p=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(p),obj,d/'copy.o');return p.read_bytes()
 assert abi(d/'old.o')==abi(o)
 lib=P/f'new{cold}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib)
 proof=st.analyze(lib,len(re.findall(rb'^fn ',new,re.M)))
 out.append({'cold':cold,'arm':'new','elf_sha256':sha(lib.read_bytes()),'object_sha256':sha(o.read_bytes()),'abi_sha256':sha(abi(o)),'static':proof})
assert out[0]['object_sha256']==out[1]['object_sha256']
print(json.dumps({'results':out,'strict_all':all(x['static']['engineering_pass']==3 for x in out),'candidate_blob':blob(new),'candidate_sha256':sha(new)},indent=2))
