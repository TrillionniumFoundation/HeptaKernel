import pathlib,sys,json,tempfile,re
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
R,H,repo,srcs,pins,idx,sha,run,st,total,cc,rows=[g[n] for n in ('R','H','repo','srcs','pins','idx','sha','run','st','total','cc','rows')]
prior=json.loads((P/'baseline.json').read_text());assert min(a['old_over_C'] for a in prior['costs'])>1
source=srcs[0]
old=b'''  p0hi:u64 = int.shr.checked(p0,shift)
  p1lo:u64 = bit.and(p1,mask)
  p2lo:u64 = bit.and(p2,mask)
  p1hi:u64 = int.shr.checked(p1,shift)
  p2hi:u64 = int.shr.checked(p2,shift)
  partial:u64 = int.add.wrap(p0hi,p1lo)
  mid:u64 = int.add.wrap(partial,p2lo)
  midhi:u64 = int.shr.checked(mid,shift)
  h0:u64 = int.add.wrap(p3,p1hi)
  h1:u64 = int.add.wrap(h0,p2hi)
  h2:u64 = int.add.wrap(h1,midhi)
'''
new=b'''  p0hi:u64 = int.shr.checked(p0,shift)
  t:u64 = int.add.wrap(p2,p0hi)
  tlo:u64 = bit.and(t,mask)
  thi:u64 = int.shr.checked(t,shift)
  u:u64 = int.add.wrap(p1,tlo)
  uhi:u64 = int.shr.checked(u,shift)
  h0:u64 = int.add.wrap(p3,thi)
  h2:u64 = int.add.wrap(h0,uhi)
'''
assert source.count(old)==1;candidate=source.replace(old,new);assert candidate.replace(new,old)==source;(P/'candidate.hepta').write_bytes(candidate)
def high(a,b,c,w):
 B=1<<w;mask=B-1;wide=B*B-1
 a0,a1=a&mask,a>>w;b0,b1=b&mask,b>>w
 p0,p1,p2,p3=a0*b0,a0*b1,a1*b0,a1*b1
 t=p2+(p0>>w);u=p1+(t&mask)
 assert 0<=t<=wide and 0<=u<=wide
 h=p3+(t>>w)+(u>>w);lo=(a*b)&wide;added=(lo+c)&wide;return h+int(added<lo)
checks=0
for a in range(256):
 for b in range(256):
  for c in (0,1,255):
   assert high(a,b,c,4)==(a*b+c)>>8;checks+=1
for k,a,b,c,s,v in rows:assert high(a,b,c,32)==(a*b+c)>>64;checks+=1
out=[];objs=[]
with tempfile.TemporaryDirectory(dir='/tmp') as d:
 d=pathlib.Path(d)
 for i in (1,2):
  oo=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in idx];assert [sha(o.read_bytes()) for o in oo]==[p['object_sha256'] for p in pins];o=d/f'new{i}.o';o.write_bytes(run(cc,input=candidate,env={'PATH':''}));objs.append(sha(o.read_bytes()))
  def abi(p):
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),p,d/'copy.o');return a.read_bytes()
  assert abi(o)==abi(oo[0]);newobs=[o]+oo[1:]
  rel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',x))) for x in newobs];assert rel==[0,6,3]
  lib=P/f'new{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(newobs if i==1 else newobs[::-1]),'-o',lib);proof=st.analyze(lib,total);out.append({'cold':i,'sha256':sha(lib.read_bytes()),'abi_sha256':sha(abi(o)),'relocations':rel,'static':proof})
 assert objs[0]==objs[1]
 print(json.dumps({'source_sha256':sha(candidate),'object_sha256':objs[0],'exact_math_checks':checks,'strict_all':all(x['static']['engineering_pass']==len(st.NAMES) for x in out),'results':out},indent=2))
