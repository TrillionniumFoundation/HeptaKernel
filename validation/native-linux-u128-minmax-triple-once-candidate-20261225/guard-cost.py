import pathlib,subprocess as S,json,hashlib,struct,statistics
P=pathlib.Path(__file__).resolve().parent;sha=lambda b:hashlib.sha256(b).hexdigest()
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
v=json.loads((P/'verify.json').read_text());assert v['native_graphs']==4
raw=(P/'rows.bin').read_bytes();assert sha(raw)==v['rows_sha256'];bad=bytearray(raw);struct.pack_into('<Q',bad,56,struct.unpack_from('<Q',bad,56)[0]^1);(P/'wrong.bin').write_bytes(bad)
results=[]
for cold in (1,2):
 for arm in ('old','new'):
  w=P/f'guard-{arm}{cold}';w.mkdir(exist_ok=True);lib=P/f'{arm}{cold}.so';(w/'libnumbers.so').write_bytes(lib.read_bytes());exe=w/'guard'
  S.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-fno-omit-frame-pointer','-fstack-usage','-pthread',str(P/'guard.c'),'-L'+str(w),'-l:libnumbers.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
  for label,path in [('positive',P/'rows.bin')]+([('bad',P/'wrong.bin')] if cold==1 and arm=='new' else []):
   r=S.run([str(exe),str(path)],capture_output=True,text=True,env={'PATH':''});assert r.returncode==(label=='bad'),(label,r.returncode,r.stderr)
   q=json.loads(r.stdout);assert q['calls']==v['original_rows']+v['original_inverse_constant_O0_rows'] and q['mismatches']==(label=='bad') and q['stack_bytes']==16384 and q['caller_reserve_verified']==4096 and q['guard_faults']==2
   results.append({'cold':cold,'arm':arm,'case':label,'exit':r.returncode,'lib_sha256':sha(lib.read_bytes()),'exe_sha256':sha(exe.read_bytes()),'scalar_invocations':2*q['calls'],**q})
# Exact original value function with fixed-mode signatures for the matched benchmark only.
d=P/'refs';orig=(d/'c1.c').read_text();s=orig
for mode in range(3):
 for limb in ('low','high'):
  expr=f'value({mode},ah,al,bh,bl,ch,cl)'+('>>64' if limb=='high' else '')
  s+=f'\nuint64_t fixed_{limb}_{mode}(uint64_t ah,uint64_t al,uint64_t bh,uint64_t bl,uint64_t ch,uint64_t cl){{return (uint64_t)({expr});}}\n'
(d/'cost.c').write_text(s);S.check_call(['gcc','-std=gnu2x','-shared','-fPIC','-O2','-I',str(d),str(d/'cost.c'),'-o',str(d/'cost.so')])
S.check_call(['gcc','-O2','-Wall','-Wextra','-Werror',str(P/'bench.c'),'-ldl','-o',str(P/'bench')])
cost=[];rr=list(struct.iter_unpack('<9Q',raw))[:v['original_rows']]
for mode,kind in enumerate(('min3','max3','clamp')):
 rows=[r for r in rr if r[0]==mode];data=b''.join(struct.pack('<9Q',*r) for r in rows);want=(128*sum(r[-1]+r[-2] for r in rows))&((1<<64)-1)
 for cold in (1,2):
  seq=['C','old','new','new','old','C'] if cold==1 else ['C','new','old','old','new','C'];samples=[]
  for arm in seq:
   lib=d/'cost.so' if arm=='C' else P/f'{arm}{cold}.so';nm=[f'fixed_{x}_{mode}' if arm=='C' else f'native_linux_u128_{kind}_{x}_v1' for x in ('low','high')]
   s,n=map(int,S.check_output([str(P/'bench'),str(lib),*nm,str(mode)],input=data).split());assert s==want
   samples.append({'arm':arm,'checksum':s,'ns':n})
  med={a:statistics.median(x['ns'] for x in samples if x['arm']==a) for a in ('C','old','new')}
  cost.append({'kind':kind,'cold':cold,'rows':len(rows),'scalar_calls_per_process':256*len(rows),'samples':samples,'median_ns':med,'new_over_old':med['new']/med['old'],'new_over_C':med['new']/med['C'],'old_over_C':med['old']/med['C']})
print(json.dumps({'guard':results,'cost':cost,'C_fixed_mode_source_sha256':sha(s.encode()) if isinstance(s,str) else sha((d/'cost.c').read_bytes()),'scope':'Original C static value function, fixed mode low/high same exact ABI as original/candidate HIA, original dynamic rows and validated outputs before timer. Independent process counterbalanced old/new/C. Inverse O0-only rows included guard, excluded O2 benchmark. No production claims.'},indent=2))
