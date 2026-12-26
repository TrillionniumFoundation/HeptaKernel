import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util
P=pathlib.Path(__file__).resolve().parent
g={'__file__':str(P/'static.py')};exec(compile((P/'static.py').read_text().split('\nout=[]')[0],str(P/'static.py'),'exec'),g)
for n in ('cc','run','sha','st','srcs','names','blob'):globals()[n]=g[n]
assert json.loads((P/'old-static.json').read_text())['strict_all']
new=(P/'candidate.hepta').read_bytes();assert new.split(b'fn native_linux_min3_value_linked_v1')[0]==srcs[-1].split(b'fn native_linux_min3_value_linked_v1')[0] and new.split(b'fn native_linux_clamp_t_value_linked_v1')[1]==srcs[-1].split(b'fn native_linux_clamp_t_value_linked_v1')[1]
out=[]
for cold in (1,2):
 d=P/f'cold{cold}';objs=[d/f'{j}.o' for j in range(5)];o=d/'new.o';o.write_bytes(run(cc,input=new,env={'PATH':''}));oo=objs[:-1]+[o]
 def abi(obj):
  p=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(p),obj,d/'copy.o');return p.read_bytes()
 rel=lambda x:len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',x)))
 lib=P/f'new{cold}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if cold==1 else oo[::-1]),'-o',lib)
 total=sum(len(re.findall(rb'^fn ',s,re.M)) for s in srcs[:-1]+[new]);proof=st.analyze(lib,total)
 out.append({'cold':cold,'arm':'new','elf_sha256':sha(lib.read_bytes()),'objects':[sha(x.read_bytes()) for x in oo],'old_abi_hex':abi(objs[-1]).hex(),'new_abi_hex':abi(o).hex(),'old_plt32':rel(objs[-1]),'new_plt32':rel(o),'static':proof})
assert out[0]['objects']==out[1]['objects']
print(json.dumps({'results':out,'strict_all':all(x['static']['engineering_pass']==30 for x in out),'candidate_blob':blob(new),'candidate_sha256':sha(new)},indent=2))
