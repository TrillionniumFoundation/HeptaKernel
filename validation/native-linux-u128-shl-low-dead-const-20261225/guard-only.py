import pathlib,subprocess as S,json,hashlib,struct,statistics
P=pathlib.Path(__file__).resolve().parent;sha=lambda b:hashlib.sha256(b).hexdigest()
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
v=json.loads((P/'verify.json').read_text());assert v['native_graphs']==4
raw=(P/'rows.bin').read_bytes();assert sha(raw)==v['rows_sha256'];bad=bytearray(raw);struct.pack_into('<Q',bad,40,struct.unpack_from('<Q',bad,40)[0]^1);(P/'wrong.bin').write_bytes(bad)
results=[]
for cold in (1,2):
 for arm in ('old','new'):
  w=P/f'guard-{arm}{cold}';w.mkdir(exist_ok=True);lib=P/f'{arm}{cold}.so';(w/'libnumbers.so').write_bytes(lib.read_bytes());exe=w/'guard'
  S.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-fno-omit-frame-pointer','-fstack-usage','-pthread',str(P/'guard.c'),'-L'+str(w),'-l:libnumbers.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
  for label,path in [('positive',P/'rows.bin')]+([('bad',P/'wrong.bin')] if cold==1 and arm=='new' else []):
   r=S.run([str(exe),str(path)],capture_output=True,text=True,env={'PATH':''});assert r.returncode==(label=='bad'),(label,r.returncode,r.stderr)
   q=json.loads(r.stdout);assert q['calls']==v['original_rows'] and q['mismatches']==(label=='bad') and q['stack_bytes']==16384 and q['caller_reserve_verified']==4096 and q['guard_faults']==2 and q['refusal_count']==v['counts']['ub_refusal']+v['counts']['invalid_kind']
   results.append({'cold':cold,'arm':arm,'case':label,'exit':r.returncode,'lib_sha256':sha(lib.read_bytes()),'exe_sha256':sha(exe.read_bytes()),'scalar_invocations':2*q['calls'],**q})
print(json.dumps(results,indent=2))
