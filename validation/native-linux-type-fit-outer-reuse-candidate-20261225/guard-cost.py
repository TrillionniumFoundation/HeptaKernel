import pathlib,subprocess as S,json,hashlib,struct,statistics
P=pathlib.Path(__file__).resolve().parent;sha=lambda b:hashlib.sha256(b).hexdigest()
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
v=json.loads((P/'verify.json').read_text());assert v['native_graphs']==4
raw=(P/'rows.bin').read_bytes();assert sha(raw)==v['rows_sha256'];bad=bytearray(raw);struct.pack_into('<Q',bad,32,struct.unpack_from('<Q',bad,32)[0]^1);(P/'wrong.bin').write_bytes(bad)
rr=list(struct.iter_unpack('<6Q',raw));ref=sum((r[4]>=2)+(r[5]>=2) for r in rr)
results=[]
for cold in (1,2):
 for arm in ('old','new'):
  w=P/f'guard-{arm}{cold}';w.mkdir(exist_ok=True);lib=P/f'{arm}{cold}.so';(w/'libnumbers.so').write_bytes(lib.read_bytes());exe=w/'guard'
  S.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-fno-omit-frame-pointer','-fstack-usage','-pthread',str(P/'guard.c'),'-L'+str(w),'-l:libnumbers.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
  for label,path in [('positive',P/'rows.bin')]+([('bad',P/'wrong.bin')] if cold==1 and arm=='new' else []):
   r=S.run([str(exe),str(path)],capture_output=True,text=True,env={'PATH':''});assert r.returncode==(label=='bad'),(label,r.returncode,r.stderr)
   q=json.loads(r.stdout);assert q['calls']==v['guard_rows'] and q['mismatches']==(label=='bad') and q['stack_bytes']==16384 and q['caller_reserve_verified']==4096 and q['guard_faults']==2 and q['refusal_or_unsupported_results']==ref
   results.append({'cold':cold,'arm':arm,'case':label,'exit':r.returncode,'lib_sha256':sha(lib.read_bytes()),'exe_sha256':sha(exe.read_bytes()),'scalar_invocations':2*q['calls'],**q})
# Original variable C outer functions, fixed table dispatcher matches 4-arg projection ABI.
d=P/'refs';src=(d/'ref.c').read_text();src+='\ntypedef bool(*F)(uint64_t);\n'
src+='static F ovtable[]={'+','.join(f'ov_{a}_{b}' if b!=8 else '0' for a in range(9) for b in range(9))+'};\n'
src+='static F casttable[]={'+','.join(f'cast_{a}_{b}' for a in range(9) for b in range(9))+'};\n'
src+='uint64_t dispatch_overflow(uint64_t m,uint64_t a,uint64_t b,uint64_t bits){(void)m;return ovtable[a*9+b](bits);}\nuint64_t dispatch_cast(uint64_t m,uint64_t a,uint64_t b,uint64_t bits){(void)m;return casttable[a*9+b](bits);}\n'
(d/'cost.c').write_text(src);S.check_call(['gcc','-std=gnu11','-shared','-fPIC','-O2','-fwrapv',str(d/'cost.c'),'-o',str(d/'cost.so')])
S.check_call(['gcc','-O2','-Wall','-Wextra','-Werror',str(P/'bench.c'),'-ldl','-o',str(P/'bench')])
dyn=rr[:2*v['original_rows']];cost=[]
tests=[('variable_overflow',[r for r in dyn if r[0]==0 and r[2]!=8],4,'native_linux_overflows_type_projection_v1','dispatch_overflow'),('variable_cast_identity',[r for r in dyn if r[0]==0],5,'native_linux_castable_type_projection_v1','dispatch_cast'),('literal_value_projection',[r for r in dyn if r[0]==1],5,'native_linux_castable_type_projection_v1',None)]
for kind,rows,col,hian,cn in tests:
 data=b''.join(struct.pack('<6Q',*r) for r in rows);want=32*sum(r[col] for r in rows)
 for cold in (1,2):
  seq=(['C','old','new','new','old','C'] if cold==1 else ['C','new','old','old','new','C']) if cn else (['old','new','new','old'] if cold==1 else ['new','old','old','new']);samples=[]
  for arm in seq:
   lib=d/'cost.so' if arm=='C' else P/f'{arm}{cold}.so';n=cn if arm=='C' else hian
   ss,ns=map(int,S.check_output([str(P/'bench'),str(lib),n,str(col)],input=data).split());assert ss==want
   samples.append({'arm':arm,'checksum':ss,'ns':ns})
  med={a:statistics.median(x['ns'] for x in samples if x['arm']==a) for a in set(seq)}
  cost.append({'kind':kind,'cold':cold,'rows':len(rows),'calls_per_process':32*len(rows),'samples':samples,'median_ns':med,'new_over_old':med['new']/med['old'],'new_over_C':med['new']/med['C'] if 'C' in med else None,'old_over_C':med['old']/med['C'] if 'C' in med else None})
print(json.dumps({'guard':results,'cost':cost,'C_dispatch_source_sha256':sha(src.encode()),'scope':'Actual original variable overflows_type and variable castable_to_type matching typed numeric dispatcher ABI, outer bool overflows and invalid types excluded. Literal projection lacks corresponding runtime C literal ABI, HIA old/new only. Original complete caller graph exactly preserved, no compiletime inference claim. Independent balanced processes.'},indent=2))
