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
S.check_call(['gcc','-O2','-Wall','-Wextra','-Werror',str(P/'bench.c'),'-ldl','-o',str(P/'bench')])
cost=[];rr=[r for r in struct.iter_unpack('<6Q',raw) if not r[4]&3];assert len(rr)==v['counts']['defined_original']
for kind,rows in [('defined_all',rr),('valid_shift',[r for r in rr if r[1]<64]),('defined_invalid_count',[r for r in rr if r[1]>127])]:
 data=b''.join(struct.pack('<6Q',*r) for r in rows);want=(128*sum(r[-1] for r in rows))&((1<<64)-1)
 for cold in (1,2):
  seq=['C','old','new','new','old','C'] if cold==1 else ['C','new','old','old','new','C'];samples=[]
  for arm in seq:
   lib=P/'refs/c1.so' if arm=='C' else P/f'{arm}{cold}.so';n='low' if arm=='C' else 'native_linux_u128_shl_check_low_v1'
   s,ns=map(int,S.check_output([str(P/'bench'),str(lib),n],input=data).split());assert s==want
   samples.append({'arm':arm,'checksum':s,'ns':ns})
  med={a:statistics.median(x['ns'] for x in samples if x['arm']==a) for a in ('C','old','new')}
  cost.append({'kind':kind,'cold':cold,'rows':len(rows),'calls_per_process':128*len(rows),'samples':samples,'median_ns':med,'new_over_old':med['new']/med['old'],'new_over_C':med['new']/med['C'],'old_over_C':med['old']/med['C']})
print(json.dumps({'guard':results,'cost':cost,'scope':'Original C low same ABI and strictly C-defined original rows only, independent balanced process old/new/C. Original UB and bad kind excluded benchmark entirely. Correctness prevalidated, no production claims.'},indent=2))
