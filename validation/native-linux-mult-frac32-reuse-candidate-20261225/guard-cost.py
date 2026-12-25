import pathlib,subprocess as S,json,hashlib,struct,statistics
P=pathlib.Path(__file__).resolve().parent;sha=lambda b:hashlib.sha256(b).hexdigest()
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
v=json.loads((P/'verify.json').read_text());assert v['native_graphs']==4
raw=(P/'rows.bin').read_bytes();assert sha(raw)==v['rows_sha256'];bad=bytearray(raw)
# First row is d=0, corrupt only strict expectation to avoid invoking refused value.
struct.pack_into('<I',bad,24,struct.unpack_from('<I',bad,24)[0]^1);(P/'wrong.bin').write_bytes(bad)
results=[]
rr=list(struct.iter_unpack('<7I',raw));invocations=2*len(rr)+sum(r[2]!=0 for r in rr)+sum(r[5] for r in rr);ref=4*len(rr)-invocations
for cold in (1,2):
 for arm in ('old','new'):
  w=P/f'guard-{arm}{cold}';w.mkdir(exist_ok=True);lib=P/f'{arm}{cold}.so';(w/'libnumbers.so').write_bytes(lib.read_bytes());exe=w/'guard'
  S.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-fno-omit-frame-pointer','-fstack-usage','-pthread',str(P/'guard.c'),'-L'+str(w),'-l:libnumbers.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
  for label,path in [('positive',P/'rows.bin')]+([('bad',P/'wrong.bin')] if cold==1 and arm=='new' else []):
   r=S.run([str(exe),str(path)],capture_output=True,text=True,env={'PATH':''});assert r.returncode==(label=='bad'),(label,r.returncode,r.stderr)
   q=json.loads(r.stdout);assert q['calls']==v['original_rows'] and q['mismatches']==(label=='bad') and q['stack_bytes']==16384 and q['caller_reserve_verified']==4096 and q['guard_faults']==2 and q['scalar_invocations']==invocations and q['refusals']==ref
   results.append({'cold':cold,'arm':arm,'case':label,'exit':r.returncode,'lib_sha256':sha(lib.read_bytes()),'exe_sha256':sha(exe.read_bytes()),**q})
S.check_call(['gcc','-O2','-Wall','-Wextra','-Werror',str(P/'bench.c'),'-ldl','-o',str(P/'bench')])
cost=[]
for mode,kind,rows,idx in [(0,'unsigned_defined',[r for r in rr if r[2]],3),(1,'signed_wrap_defined',[r for r in rr if r[5]],4),(2,'signed_strict_ok_flags',rr,6)]:
 data=b''.join(struct.pack('<7I',*r) for r in rows);want=(64*sum(r[idx] for r in rows))&((1<<64)-1)
 for cold in (1,2):
  seq=(['C','old','new','new','old','C'] if cold==1 else ['C','new','old','old','new','C']) if mode!=2 else (['old','new','new','old'] if cold==1 else ['new','old','old','new']);samples=[]
  for arm in seq:
   lib=P/'refs/c1.so' if arm=='C' else P/f'{arm}{cold}.so';n=('uf' if mode==0 else 'sf') if arm=='C' else ['native_linux_mult_frac_u32_scalar_v1','native_linux_mult_frac_i32_wrap_scalar_v1','native_linux_mult_frac_i32_strict_ok_v1'][mode]
   s,ns=map(int,S.check_output([str(P/'bench'),str(lib),n,str(mode)],input=data).split());assert s==want
   samples.append({'arm':arm,'checksum':s,'ns':ns})
  med={a:statistics.median(x['ns'] for x in samples if x['arm']==a) for a in set(seq)}
  cost.append({'kind':kind,'cold':cold,'rows':len(rows),'calls_per_process':64*len(rows),'samples':samples,'median_ns':med,'new_over_old':med['new']/med['old'],'new_over_C':med['new']/med['C'] if 'C' in med else None,'old_over_C':med['old']/med['C'] if 'C' in med else None})
print(json.dumps({'guard':results,'cost':cost,'scope':'Same original C unsigned and fwrapv signed valid-domain ABI, exact original corpus. Strict-ok has no original standalone C flag ABI; compare HIA old/new only, no fabricated C cost. Undefined value rows never invoked in benchmark. Separate balanced processes, input checks before timer.'},indent=2))
