import pathlib,sys,json,tempfile,struct,statistics,subprocess,signal,resource
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
pin,sha,run,rows,data,base,hist,counts=[g[n] for n in ('pin','sha','run','rows','data','base','hist','counts')]
s=json.loads((P/'static.json').read_text());prior=json.loads((P/'baseline.json').read_text());assert s['strict_all']
replays=[json.loads((P/f'replay{i}.json').read_text()) for i in (1,2)];assert replays[0]==replays[1] and replays[0]['object_sha256']==s['object_sha256']
change={'object_sha256','source_blob'};assert {k:v for k,v in replays[0].items() if k not in change}=={k:v for k,v in hist.items() if k not in change}
resource.setrlimit(resource.RLIMIT_CORE,(0,0));out=[];cost=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);corpus=t/'guard.bin';corpus.write_bytes(data)
 exe=t/'guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',P/'guard.c','-ldl','-o',exe)
 for i in (1,2):
  for arm in ('old','new'):
   lib=P/f'{arm}{i}.so';assert sha(lib.read_bytes())==(prior['static'][i-1]['sha256'] if arm=='old' else s['results'][i-1]['sha256'])
   z=json.loads(run(exe,lib,corpus));assert z=={'status':'PASS','actual_native_calls':len(rows),'actual_stack_bytes':16384,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2,'read_only_corpus':True};out.append({'arm':arm,'cold':i,'result':z})
 bad=t/'wrong.bin';b=bytearray(data[:40]);struct.pack_into('<Q',b,32,struct.unpack_from('<Q',b,32)[0]^1);bad.write_bytes(b);r=subprocess.run([str(exe),str(P/'new1.so'),str(bad)],capture_output=True);assert r.returncode==-signal.SIGABRT
 c=t/'ref.c';c.write_text(base);run('gcc','-std=gnu11','-O2','-shared','-fPIC',c,'-o',t/'ref.so');bench=t/'bench';run('gcc','-O2',P/'bench.c','-ldl','-o',bench)
 for pair in [('old','new'),('C','new')]:
  for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
   obs=[]
   for arm in order:
    lib=t/'ref.so' if arm=='C' else P/f'{arm}{i}.so';z=list(map(int,run(bench,lib,'packed' if arm=='C' else pin['exports'][0],input=data).split()));assert z[0]==8*sum(r[4]|r[5]<<32 for r in rows)%2**64;obs.append([arm,*z])
   cost.append({'pair':pair,'cold':i,'rows':len(rows),'observations':obs,'new_ratio':statistics.mean(z[2] for z in obs if z[0]=='new')/statistics.mean(z[2] for z in obs if z[0]==pair[0])})
 print(json.dumps({'original_nonidentity_fields_exact':True,'replay_sha256':[sha((P/f'replay{i}.json').read_bytes()) for i in (1,2)],'guard_corpus_sha256':sha(corpus.read_bytes()),'proof':out,'wrong_expected_guard_exit':r.returncode,'controls_sha256':sha((P/'controls.json').read_bytes()),'cost':cost,'timed_calls':sum(a['rows']*8*4 for a in cost),'source_derived_iterations_quotient0_1_other':counts},indent=2))
