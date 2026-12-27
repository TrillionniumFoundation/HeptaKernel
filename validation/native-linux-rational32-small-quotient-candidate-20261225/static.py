import pathlib,sys,json,tempfile,re
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
R,H,repo,source,pin,sha,run,st,total,cc=[g[n] for n in ('R','H','repo','source','pin','sha','run','st','total','cc')]
base=json.loads((P/'baseline.json').read_text());assert min(r['old_over_C'] for r in base['costs'])>1
old=b'''block term(tn:u32,td:u32,tmn:u32,tmd:u32,tn0:u32,td0:u32,tn1:u32,td1:u32)
  a:u32 = int.div.checked(tn,td)
  product:u32 = int.mul.wrap(a,td)
  rem:u32 = int.sub.wrap(tn,product)
  axn1:u32 = int.mul.wrap(a,tn1)
  axd1:u32 = int.mul.wrap(a,td1)
  n2:u32 = int.add.wrap(tn0,axn1)
  d2:u32 = int.add.wrap(td0,axd1)
  exceed_n:bool = compare.lt(tmn,n2)
  exceed_d:bool = compare.lt(tmd,d2)
  exceed:bool = bool.or(exceed_n,exceed_d)
  branch exceed limit_d(td,rem,tmn,tmd,tn0,td0,tn1,td1,a) loop(td,rem,tmn,tmd,tn1,td1,n2,d2)
'''
new=b'''block term(tn:u32,td:u32,tmn:u32,tmd:u32,tn0:u32,td0:u32,tn1:u32,td1:u32)
  less:bool = compare.lt(tn,td)
  difference:u32 = int.sub.wrap(tn,td)
  near:bool = compare.lt(difference,td)
  small:bool = bool.or(less,near)
  branch small short(tn,td,tmn,tmd,tn0,td0,tn1,td1,less,difference) full(tn,td,tmn,tmd,tn0,td0,tn1,td1)
block short(sn:u32,sd:u32,smn:u32,smd:u32,ssn0:u32,ssd0:u32,ssn1:u32,ssd1:u32,sl:bool,sdelta:u32)
  szero:u32 = const() {"value":0}
  sone:u32 = const() {"value":1}
  sa:u32 = select(sl,szero,sone)
  srem:u32 = select(sl,sn,sdelta)
  jump evaluate(sd,smn,smd,ssn0,ssd0,ssn1,ssd1,sa,srem)
block full(fn:u32,fd:u32,fmn:u32,fmd:u32,fn0:u32,fd0:u32,fn1:u32,fd1:u32)
  fa:u32 = int.div.checked(fn,fd)
  fproduct:u32 = int.mul.wrap(fa,fd)
  frem:u32 = int.sub.wrap(fn,fproduct)
  jump evaluate(fd,fmn,fmd,fn0,fd0,fn1,fd1,fa,frem)
block evaluate(ed:u32,emn:u32,emd:u32,en0:u32,ed0:u32,en1:u32,ed1:u32,ea:u32,erem:u32)
  axn1:u32 = int.mul.wrap(ea,en1)
  axd1:u32 = int.mul.wrap(ea,ed1)
  n2:u32 = int.add.wrap(en0,axn1)
  d2:u32 = int.add.wrap(ed0,axd1)
  exceed_n:bool = compare.lt(emn,n2)
  exceed_d:bool = compare.lt(emd,d2)
  exceed:bool = bool.or(exceed_n,exceed_d)
  branch exceed limit_d(ed,erem,emn,emd,en0,ed0,en1,ed1,ea) loop(ed,erem,emn,emd,en1,ed1,n2,d2)
'''
assert source.count(old)==1;candidate=source.replace(old,new);assert candidate.replace(new,old)==source;(P/'candidate.hepta').write_bytes(candidate)
# For every width8 explicit pair and edge width32, exact short quotient/remainder. No d=0 executed.
checks=0
for n in range(256):
 for d in range(1,256):
  less=n<d;delta=(n-d)&255;small=less or delta<d
  assert small==(n//d<=1)
  if small:assert (0 if less else 1,n if less else delta)==divmod(n,d)
  checks+=1
m=2**32-1
for n in (0,1,2,3,2**31-1,2**31,2**31+1,m-1,m):
 for d in (1,2,3,2**31-1,2**31,2**31+1,m-1,m):
  less=n<d;delta=(n-d)&m;small=less or delta<d;assert small==(n//d<=1)
  if small:assert (0 if less else 1,n if less else delta)==divmod(n,d)
  checks+=1
out=[];objs=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 d=pathlib.Path(t)
 for i in (1,2):
  o=d/f'new{i}.o';o.write_bytes(run(cc,input=candidate,env={'PATH':''}));objs.append(sha(o.read_bytes()));oldobj=H/f'ordinary_math_v23_independent_cold{i}'/'objects/53.o';assert sha(oldobj.read_bytes())==pin['object_sha256']
  def abi(o):
   p=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(p),o,d/'copy.o');return p.read_bytes()
  assert abi(o)==abi(oldobj) and b'R_X86_64_PLT32' not in run('readelf','-Wr',o)
  lib=P/f'new{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib);proof=st.analyze(lib,total);out.append({'cold':i,'sha256':sha(lib.read_bytes()),'abi_sha256':sha(abi(o)),'static':proof})
 assert objs[0]==objs[1]
 print(json.dumps({'source_sha256':sha(candidate),'object_sha256':objs[0],'proof_checks':checks,'strict_all':all(x['static']['engineering_pass']==1 for x in out),'results':out},indent=2))
