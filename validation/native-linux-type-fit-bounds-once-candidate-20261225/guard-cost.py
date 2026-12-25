import pathlib,subprocess as S,json,hashlib,struct,statistics
P=pathlib.Path(__file__).resolve().parent;sha=lambda b:hashlib.sha256(b).hexdigest()
assert all(json.loads((P/p).read_text())['strict_all'] for p in ('old-static.json','new-static.json'))
v=json.loads((P/'verify.json').read_text());assert v['native_graphs']==4
raw=(P/'rows.bin').read_bytes();bounds=(P/'bounds.bin').read_bytes();assert sha(raw)==v['rows_sha256'] and sha(bounds)==v['bounds_sha256']
guard=b''.join(struct.pack('<5Q',0,*r) for r in struct.iter_unpack('<4Q',raw))+b''.join(struct.pack('<5Q',1,*r,0) for r in struct.iter_unpack('<3Q',bounds));(P/'guard-rows.bin').write_bytes(guard)
bad=bytearray(guard);struct.pack_into('<Q',bad,32,struct.unpack_from('<Q',bad,32)[0]^1);(P/'wrong.bin').write_bytes(bad)
results=[]
for cold in (1,2):
 for arm in ('old','new'):
  w=P/f'guard-{arm}{cold}';w.mkdir(exist_ok=True);lib=P/f'{arm}{cold}.so';(w/'libnumbers.so').write_bytes(lib.read_bytes());exe=w/'guard'
  S.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-fno-omit-frame-pointer','-fstack-usage','-pthread',str(P/'guard.c'),'-L'+str(w),'-l:libnumbers.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
  for label,path in [('positive',P/'guard-rows.bin')]+([('bad',P/'wrong.bin')] if cold==1 and arm=='new' else []):
   r=S.run([str(exe),str(path)],capture_output=True,text=True,env={'PATH':''});assert r.returncode==(label=='bad'),(label,r.returncode,r.stderr)
   q=json.loads(r.stdout);assert q['calls']==v['original_rows']+v['invalid_encoding_refusals']+9 and q['scalar_invocations']==v['original_rows']+v['invalid_encoding_refusals']+18 and q['mismatches']==(label=='bad') and q['stack_bytes']==16384 and q['caller_reserve_verified']==4096 and q['guard_faults']==2 and q['refusals']==53
   results.append({'cold':cold,'arm':arm,'case':label,'exit':r.returncode,'lib_sha256':sha(lib.read_bytes()),'exe_sha256':sha(exe.read_bytes()),**q})
# Original constexpr branch numeric C projection, same three-argument dispatch ABI.
d=P/'refs';src=(d/'test.c').read_text();src+='\ntypedef bool(*F)(uint64_t);static F table[]={'+','.join(f'c_{a}_{b}' for a in range(9) for b in range(9))+'};\nuint64_t dispatch_fit(uint64_t v,uint64_t a,uint64_t b){return table[a*9+b](v);}\n'
(d/'cost.c').write_text(src);S.check_call(['gcc','-std=gnu11','-shared','-fPIC','-O2',str(d/'cost.c'),'-o',str(d/'cost.so')])
S.check_call(['gcc','-O2','-Wall','-Wextra','-Werror',str(P/'bench.c'),'-ldl','-o',str(P/'bench')])
rr=[r for r in struct.iter_unpack('<4Q',raw) if r[3]!=2];assert len(rr)==v['original_rows'];cost=[]
def isnegative(r):return 4<=r[1]<=7 and r[0]>=1<<63
for kind,rows in [('canonical_all',rr),('negative',[r for r in rr if isnegative(r)]),('nonnegative',[r for r in rr if not isnegative(r)])]:
 data=b''.join(struct.pack('<4Q',*r) for r in rows);want=64*sum(r[-1] for r in rows)
 for cold in (1,2):
  seq=['C','old','new','new','old','C'] if cold==1 else ['C','new','old','old','new','C'];samples=[]
  for arm in seq:
   lib=d/'cost.so' if arm=='C' else P/f'{arm}{cold}.so';n='dispatch_fit' if arm=='C' else 'native_linux_type_overflows_value_v1'
   ss,ns=map(int,S.check_output([str(P/'bench'),str(lib),n],input=data).split());assert ss==want
   samples.append({'arm':arm,'checksum':ss,'ns':ns})
  med={a:statistics.median(x['ns'] for x in samples if x['arm']==a) for a in ('C','old','new')}
  cost.append({'kind':kind,'cold':cold,'rows':len(rows),'calls_per_process':64*len(rows),'samples':samples,'median_ns':med,'new_over_old':med['new']/med['old'],'new_over_C':med['new']/med['C'],'old_over_C':med['old']/med['C']})
print(json.dumps({'guard':results,'guard_rows_sha256':sha(guard),'cost':cost,'C_dispatch_source_sha256':sha(src.encode()),'scope':'Original constexpr numeric C branch via same ABI typed dispatch and HIA old/new; only canonical input rows, invalid encoding excluded from cost; no full original outer compile-time inference claim. Balanced processes, correctness before timer.'},indent=2))
