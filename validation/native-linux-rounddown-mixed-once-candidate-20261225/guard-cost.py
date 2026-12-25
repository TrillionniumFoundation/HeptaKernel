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
   q=json.loads(r.stdout);assert q['calls']==v['total_rows_including_invalid_kinds'] and q['mismatches']==(label=='bad') and q['stack_bytes']==16384 and q['caller_reserve_verified']==4096 and q['guard_faults']==2 and q['refusal_count']==v['counts']['2']+v['counts']['4']+v['invalid_kind_rows']
   results.append({'cold':cold,'arm':arm,'case':label,'exit':r.returncode,'lib_sha256':sha(lib.read_bytes()),'exe_sha256':sha(exe.read_bytes()),'scalar_invocations':2*q['calls'],**q})
# Matched direct C four-argument wrapper selects original fixed-type C macro functions on valid type pairs.
d=P/'refs';c=(d/'ref.c').read_text();c+='\ntypedef uint64_t(*F)(uint64_t,uint64_t);static F table[]={'+','.join(f'p{a}_{b}' for a in range(8) for b in range(8))+'};\nuint64_t rounddown_c_value(uint64_t a,uint64_t b,uint64_t x,uint64_t y){return table[a*8+b](x,y);}\n'
(d/'cost.c').write_text(c);S.check_call(['gcc','-std=gnu11','-shared','-fPIC','-O2',str(d/'cost.c'),'-o',str(d/'cost.so')])
S.check_call(['gcc','-O2','-Wall','-Wextra','-Werror',str(P/'bench.c'),'-ldl','-o',str(P/'bench')])
rr=[r for r in struct.iter_unpack('<6Q',raw) if r[4]==0];assert len(rr)==v['counts']['0'];cost=[]
def norm(k,x):
 w=8<<(k&3);x&=(1<<w)-1;return x-(1<<w) if k>=4 and x>>(w-1) else x
for kind,rows in [('all_defined',rr),('negative_operand',[r for r in rr if norm(r[0],r[2])<0 or norm(r[1],r[3])<0]),('nonnegative_operands',[r for r in rr if norm(r[0],r[2])>=0 and norm(r[1],r[3])>=0])]:
 data=b''.join(struct.pack('<6Q',*r) for r in rows);want=(64*sum(r[-1] for r in rows))&((1<<64)-1)
 for cold in (1,2):
  seq=['C','old','new','new','old','C'] if cold==1 else ['C','new','old','old','new','C'];samples=[]
  for arm in seq:
   lib=d/'cost.so' if arm=='C' else P/f'{arm}{cold}.so';n='rounddown_c_value' if arm=='C' else 'native_linux_rounddown_mixed_value_v1'
   s,ns=map(int,S.check_output([str(P/'bench'),str(lib),n],input=data).split());assert s==want
   samples.append({'arm':arm,'checksum':s,'ns':ns})
  med={a:statistics.median(x['ns'] for x in samples if x['arm']==a) for a in ('C','old','new')}
  cost.append({'kind':kind,'cold':cold,'rows':len(rows),'calls_per_process':64*len(rows),'samples':samples,'median_ns':med,'new_over_old':med['new']/med['old'],'new_over_C':med['new']/med['C'],'old_over_C':med['old']/med['C']})
print(json.dumps({'guard':results,'cost':cost,'C_fixed_type_dispatch_source_sha256':sha(c.encode()),'scope':'Only original C-defined rows; four-arg same ABI old/new and C wrapper calls original typed macro function via exact 64-type table. No UB timed. Independent balanced processes, caller correctness validation outside timer, no production claim.'},indent=2))
