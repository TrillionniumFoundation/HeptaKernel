import pathlib,sys,json,tempfile,ctypes,struct,statistics,subprocess,resource
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
R,H,repo,source,pin,sha,run,st,total,cc,rows,data,groups,base,hist=[g[n] for n in ('R','H','repo','source','pin','sha','run','st','total','cc','rows','data','groups','base','hist')]
s=json.loads((P/'static.json').read_text());prior=json.loads((P/'baseline.json').read_text());assert s['strict_all']
replays=[json.loads((P/f'replay{i}.json').read_text()) for i in (1,2)];assert replays[0]==replays[1] and replays[0]['object_sha256']==s['object_sha256']
assert {k:v for k,v in replays[0].items() if k not in ('source_blob','object_sha256')}=={k:v for k,v in hist.items() if k not in ('source_blob','object_sha256')}
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
out=[];cost=[];controls=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);corpus=t/'guard.bin';corpus.write_bytes(b''.join(struct.pack('<7Q',*r) for r in rows))
 exe=t/'guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',P/'guard.c','-ldl','-o',exe)
 for i in (1,2):
  for arm in ('old','new'):
   lib=P/f'{arm}{i}.so';assert sha(lib.read_bytes())==(prior['static'][i-1]['sha256'] if arm=='old' else s['results'][i-1]['sha256'])
   z=json.loads(run(exe,lib,corpus));assert z=={'status':'PASS','actual_native_calls':4*len(rows),'actual_stack_bytes':16384,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2,'read_only_corpus':True};out.append({'arm':arm,'cold':i,'result':z})
 # Wrong width shift changes sign extension for exact narrow input.
 raw=(P/'candidate.hepta').read_bytes();bad=raw.replace(b'sixtyfour:u64 = const() {"value":64}',b'sixtyfour:u64 = const() {"value":63}');assert raw!=bad
 o=t/'mut.o';o.write_bytes(run(cc,input=bad,env={'PATH':''}));lib=t/'mut.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib);assert st.analyze(lib,total)['engineering_pass']==4
 l=ctypes.CDLL(str(lib));f=l.native_linux_narrow_abs_scalar_v1;f.argtypes=[ctypes.c_uint64]*2;f.restype=ctypes.c_uint64
 witness=next((k,x,aa,f(k,x)) for k,x,y,aa,dd,sa,sd in rows if f(k,x)!=aa);controls.append({'source_negative':'shift off by one','witness':witness,'object_sha256':sha(o.read_bytes())})
 c=t/'ref.c';c.write_text(base)
 for tag in groups:run('gcc','-std=gnu11','-O2','-fwrapv','-f'+tag+'-char','-shared','-fPIC',c,'-o',t/(tag+'.so'))
 bench=t/'bench';run('gcc','-O2',P/'bench.c','-ldl','-o',bench)
 for diff in (0,1):
  key=pin['exports'][diff];sym=['abs_ref','diff_ref'][diff]
  for tag,rr in groups.items():
   for pair in [('old','new'),('C','new')]:
    for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
     obs=[]
     for arm in order:
      lib=t/(tag+'.so') if arm=='C' else P/f'{arm}{i}.so';z=list(map(int,run(bench,lib,sym if arm=='C' else key,str(diff),input=data(rr)).split()));assert z[0]==8*sum(r[3+diff] for r in rr)%2**64;obs.append([arm,*z])
     cost.append({'pair':pair,'cold':i,'kind':tag,'diff':diff,'rows':len(rr),'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'original_nonidentity_fields_exact':True,'replay_sha256':[sha((P/f'replay{i}.json').read_bytes()) for i in (1,2)],'guard_corpus_sha256':sha(corpus.read_bytes()),'proof':out,'controls':controls,'cost':cost,'timed_calls':sum(a['rows']*8*4 for a in cost)},indent=2))
