import pathlib,subprocess as S,sys,json,hashlib,struct,statistics
P=pathlib.Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()
assert json.loads((P/'static.json').read_text())['strict_all'];v=json.loads((P/'verify.json').read_text());assert v['regular_native_graphs']==4
raw=(P/'guard-rows.bin').read_bytes();assert sha(raw)==v['guard_sha256'];bad=bytearray(raw);struct.pack_into('<Q',bad,48,struct.unpack_from('<Q',bad,48)[0]^1);(P/'wrong.bin').write_bytes(bad)
results=[]
for i in (1,2):
 for arm in ('old','new'):
  w=P/f'guard-{arm}{i}';w.mkdir(exist_ok=True);lib=P/f'{arm}{i}.so';(w/'libnumbers.so').write_bytes(lib.read_bytes());exe=w/'guard'
  S.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-fno-omit-frame-pointer','-fstack-usage','-pthread',str(P/'guard.c'),'-L'+str(w),'-l:libnumbers.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
  for label,path in [('positive',P/'guard-rows.bin')]+([('bad',P/'wrong.bin')] if i==1 and arm=='new' else []):
   r=S.run([str(exe),str(path)],capture_output=True,text=True,env={'PATH':''});assert r.returncode==(label=='bad'),(label,r.returncode,r.stderr)
   q=json.loads(r.stdout);assert q['calls']==v['guard_rows'] and q['mismatches']==(label=='bad') and q['stack_bytes']==16384 and q['caller_reserve_verified']==4096 and q['guard_faults']==2
   results.append({'cold':i,'arm':arm,'case':label,'exit':r.returncode,'lib_sha256':sha(lib.read_bytes()),'exe_sha256':sha(exe.read_bytes()),**q})
(P/'guard.json').write_text(json.dumps(results,indent=2)+'\n')
S.check_call(['gcc','-O2','-Wall','-Wextra','-Werror',str(P/'bench.c'),'-ldl','-o',str(P/'bench')])
data=(P/'cost-rows.bin').read_bytes();rr=list(struct.iter_unpack('<4Q',data));cost=[]
for mode,kind in [(2,'u64'),(6,'i64')]:
 rows=[r for r in rr if r[0]==mode];raw=b''.join(struct.pack('<4Q',*r) for r in rows);want=32*sum(r[3] for r in rows)
 for cold in (1,2):
  sample=[]
  # C, old, new independently process-launched; counterbalance orders across cold.
  sequence=['C','old','new','new','old','C'] if cold==1 else ['C','new','old','old','new','C']
  for arm in sequence:
   lib=P/'refs/O2.so' if arm=='C' else P/f'{arm}{cold}.so';name=f'f{mode}' if arm=='C' else f'native_linux_check_mul_{kind}_flag_v1'
   s,n=map(int,S.check_output([str(P/'bench'),str(lib),name,str(int(arm=='C')),str(int(mode==6))],input=raw).split());assert s==want
   sample.append({'arm':arm,'checksum':s,'ns':n})
  med={a:statistics.median(x['ns'] for x in sample if x['arm']==a) for a in ('C','old','new')}
  cost.append({'mode':mode,'cold':cold,'rows':len(rows),'calls_per_process':32*len(rows),'samples':sample,'medians_ns':med,'new_over_old':med['new']/med['old'],'new_over_C':med['new']/med['C'],'old_over_C':med['old']/med['C']})
print(json.dumps({'guard':results,'cost':cost,'cost_scope':'original scalar unsigned/signed multiply flag caller; C original returns flag and stores its original result into a local scalar, HIA flag ABI has no result pointer; no adapter timing or production inference. Separate processes and C old/new counterbalanced ABBA/BAAB; input validation before timer.'},indent=2))
