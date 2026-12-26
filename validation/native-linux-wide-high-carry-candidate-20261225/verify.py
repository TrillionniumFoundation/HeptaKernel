import pathlib,sys,json,tempfile,struct,statistics,subprocess,resource
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
repo,pins,sha,run,rows,data,groups,csrc,histpath,hist,orig=[g[n] for n in ('repo','pins','sha','run','rows','data','groups','csrc','histpath','hist','orig')]
s=json.loads((P/'static.json').read_text());prior=json.loads((P/'baseline.json').read_text());assert s['strict_all']
replays=[json.loads((P/f'replay{i}/receipt.json').read_text()) for i in (1,2)];assert replays[0]==replays[1] and replays[0]['product_object_sha256']==s['object_sha256']
change={'product_source_sha256','product_object_sha256','linked_sha256','reverse_link_sha256'};assert {k:v for k,v in replays[0].items() if k not in change}=={k:v for k,v in hist.items() if k not in change}
corpus=P/'replay1/guard-rows.bin';assert sha(corpus.read_bytes())==hist['guard_rows_sha256'] and corpus.read_bytes()==(P/'replay2/guard-rows.bin').read_bytes()
resource.setrlimit(resource.RLIMIT_CORE,(0,0));out=[];cost=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t)
 for i in (1,2):
  for arm in ('old','new'):
   lib=P/f'{arm}{i}.so';assert sha(lib.read_bytes())==(prior['static'][i-1]['sha256'] if arm=='old' else s['results'][i-1]['sha256'])
   exe=t/f'{arm}{i}-guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',histpath/'guard.c',lib,'-Wl,-rpath,'+str(P),'-o',exe)
   z=json.loads(run(exe,corpus));assert z=={'calls':115374,'mismatches':0,'no_write_refusals':74,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2};out.append({'arm':arm,'cold':i,'result':z})
   if arm=='new' and i==1:
    b=bytearray(corpus.read_bytes()[:72]);struct.pack_into('<Q',b,64,struct.unpack_from('<Q',b,64)[0]^1);bad=t/'wrong.bin';bad.write_bytes(b);rr=subprocess.run([str(exe),str(bad)],capture_output=True);assert rr.returncode==1 and json.loads(rr.stdout)['mismatches']==1
 c=t/'ref.c';c.write_text(csrc);run('gcc','-std=gnu11','-O2','-DCONFIG_ARCH_SUPPORTS_INT128=1','-shared','-fPIC',c,'-o',t/'ref.so');bench=t/'bench';run('gcc','-O2',P/'bench.c','-ldl','-o',bench)
 for tag,rr in groups.items():
  high=tag=='high';sym='high_ref' if high else 'wide_ref';native=orig.HIGH if high else orig.SHIFT_NAMES[0]
  for pair in [('old','new'),('C','new')]:
   for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
    obs=[]
    for arm in order:
     lib=t/'ref.so' if arm=='C' else P/f'{arm}{i}.so';z=list(map(int,run(bench,lib,sym if arm=='C' else native,str(int(high)),input=data(rr)).split()));assert z[0]==8*sum(r[4] for r in rr)%2**64;obs.append([arm,*z])
    cost.append({'pair':pair,'cold':i,'kind':tag,'rows':len(rr),'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'original_nonidentity_fields_exact':True,'replay_sha256':[sha((P/f'replay{i}/receipt.json').read_bytes()) for i in (1,2)],'guard_corpus_sha256':sha(corpus.read_bytes()),'guards':out,'wrong_expected_guard_exit':1,'controls_sha256':sha((P/'controls.json').read_bytes()),'cost':cost,'timed_calls':sum(a['rows']*8*4 for a in cost)},indent=2))
