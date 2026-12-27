import pathlib,sys,tempfile,subprocess,hashlib,struct,json,statistics
P=pathlib.Path(__file__).resolve().parent
scope={'__file__':str(P/'run.py')}
# Reuse exact previously checked source/row construction, no full rerun.
exec(compile((P/'run.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'run.py'),'exec'),scope)
H,C,source,csource,cost_data,sha,run=(scope[k] for k in ('H','C','source','csource','cost_data','sha','run'))
rows=[(n,w) for n,_,w in struct.iter_unpack('<QQQ',cost_data)];assert len(rows)==16384
data=b''.join(struct.pack('<2Q',*r) for r in rows)
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);libs={}
 for i in (1,2):
  pack=H/f'ordinary_math_v23_independent_cold{i}'/'objects';o=pack/'18.o';t=pack/'17.o';assert sha(o.read_bytes())=='6784b8883f78e15ad4bb05854e92e941161e69a762263f2f7c6e79d053b5e899' and sha(t.read_bytes())=='f11e920b691e2152c779b230d3e5421297928790607637f4d9693e35020cd521'
  n=d/f'new{i}.o';n.write_bytes(run(C,input=source,env={'PATH':''}));assert sha(n.read_bytes())=='8f449ba2fd097f1c61be63954d6cccbfaaa2be1dcd6b02ca1ae698979e5e21ce'
  for arm,oo in [('old',[o,t]),('new',[n,t])]:
   lib=d/f'{arm}{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib);libs[arm,i]=lib
 c=d/'ref.c';c.write_text(csource);so=d/'C.so';run('gcc','-shared','-fPIC','-O2',c,'-o',so);run('cc','-O2',P/'bench.c','-ldl','-o',d/'bench')
 costs=[]
 for k,cn,nn in [(0,'f64','native_linux_int_sqrt64_v1'),(2,'ft64','native_linux_int_sqrt64_typed_v1')]:
  for pair in [('old','new'),('C','new')]:
   for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
    obs=[]
    for arm in order:
     z=list(map(int,run(d/'bench',so if arm=='C' else libs[arm,i],cn if arm=='C' else nn,k,input=data).split()));assert z[0]==8*sum(w for _,w in rows)%(1<<64);obs.append([arm,*z])
    costs.append({'kind':'raw' if k==0 else 'typed','pair':pair,'cold':i,'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'prior_exact_input_sha':sha(cost_data),'rows':len(rows),'small_rows':sum(n<=65536 for n,_ in rows),'cost':costs,'timed_calls':len(rows)*8*4*len(costs)},indent=2))
