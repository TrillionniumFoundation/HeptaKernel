import pathlib,sys,json,tempfile,ctypes
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
source,pin,sha,run,st,total,cc,rows,model=[g[n] for n in ('source','pin','sha','run','st','total','cc','rows','model')];assert json.loads((P/'static.json').read_text())['strict_all']
old=source;new=(P/'candidate.hepta').read_bytes();mutations=[(b'compare.lt(right,left)',b'compare.le(right,left)'),(b'int.mul.wrap(mt,two)',b'int.add.wrap(mt,two)'),(b'int.add.wrap(sn0,snprod)',b'int.sub.wrap(sn0,snprod)'),(b'compare.lt(quotient_n,kt)',b'compare.gt(quotient_n,kt)')]
out=[]
with tempfile.TemporaryDirectory(dir='/tmp') as td:
 d=pathlib.Path(td);staged=[]
 for arm,raw in [('old',old),('new',new)]:
  for j,(a,b) in enumerate(mutations+([(b'sa:u32 = select(sl,szero,sone)',b'sa:u32 = select(sl,sone,sone)')] if arm=='new' else [])):
   assert raw.count(a)==1;mut=raw.replace(a,b);o=d/f'{arm}{j}.o';o.write_bytes(run(cc,input=mut,env={'PATH':''}));l=d/f'{arm}{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',l);proof=st.analyze(l,total);assert proof['engineering_pass']==1;staged.append((arm,j,l,sha(o.read_bytes())))
 for arm,j,l,obj in staged:
  f=getattr(ctypes.CDLL(str(l)),pin['exports'][0]);f.argtypes=[ctypes.c_uint32]*4;f.restype=ctypes.c_uint64;good=next((r[:4],r[4]|r[5]<<32,f(*r[:4])) for r in rows if f(*r[:4])!=(r[4]|r[5]<<32));assert good[1]!=good[2]
  out.append({'arm':arm,'control':j,'args':good[0],'expected':good[1],'observed':good[2],'object_sha256':obj,'strict_pass':1})
print(json.dumps(out,indent=2))
