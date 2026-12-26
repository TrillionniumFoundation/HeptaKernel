import pathlib,sys,json,tempfile,ctypes,re,subprocess
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
R,H,repo,srcs,pins,idx,sha,run,st,total,cc,rows=[g[n] for n in ('R','H','repo','srcs','pins','idx','sha','run','st','total','cc','rows')]
assert json.loads((P/'static.json').read_text())['strict_all']
old=srcs[-1];new=(P/'candidate.hepta').read_bytes()
mutations=[(b'low:u32 = int.cast(ay)',b'low:u32 = int.cast(ax)',(0,0,0,5,2),1,2),(b'n:u64 = int.sub.wrap(sum,one2)',b'n:u64 = int.add.wrap(sum,one2)',(1,0,0,4,2),1,2),(b'shift2:u64 = const() {"value":2}',b'shift2:u64 = const() {"value":4}',(2,6,6,2**31-1,2),0,4),(b'branch empty refuse() valid_div(dn,dd)',b'branch empty valid_div(dn,dd) refuse()',(0,0,0,5,2),1,2)]
out=[]
with tempfile.TemporaryDirectory(dir='/tmp') as td:
 d=pathlib.Path(td);oo=[H/'ordinary_math_v23_independent_cold1/objects'/f'{i:02d}.o' for i in idx[:-1]]
 staged=[]
 for arm,raw in [('old',old),('new',new)]:
  for j,(a,b,args,which,want) in enumerate(mutations+([(b'corrected:i64 = int.add.wrap(bv,bo)',b'corrected:i64 = int.sub.wrap(bv,bo)',None,0,None)] if arm=='new' else [])):
   assert raw.count(a)==1;mut=raw.replace(a,b);o=d/f'{arm}{j}.o';o.write_bytes(run(cc,input=mut,env={'PATH':''}));l=d/f'{arm}{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*oo,o,'-o',l);proof=st.analyze(l,total);assert proof['engineering_pass']==len(st.NAMES);staged.append((arm,j,args,which,want,l,sha(o.read_bytes())))
 # Only now run these mutants, every complete graph strict.
 for arm,j,args,which,want,l,obj in staged:
  fs=[getattr(ctypes.CDLL(str(l)),n) for n in pins[-1]['exports']]
  for f in fs:f.argtypes=[ctypes.c_uint64]*5;f.restype=ctypes.c_uint64
  if args is None:
   good=next((r[:5],k,r[5+k],fs[k](*r[:5])) for r in rows for k in (0,1) if fs[k](*r[:5])!=r[5+k]);args,which,want,got=good
  else:got=fs[which](*args);assert got!=want
  out.append({'arm':arm,'control':j,'args':args,'which':which,'expected':want,'observed':got,'object_sha256':obj,'strict_pass':len(st.NAMES)})
print(json.dumps(out,indent=2))
