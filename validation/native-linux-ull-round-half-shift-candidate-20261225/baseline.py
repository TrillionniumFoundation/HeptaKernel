import pathlib,sys,subprocess as S,json,hashlib,random,struct,statistics,tempfile,re,importlib.util,itertools
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);H=R/'hk_math_values_20261224';repo=H/'repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386';lg=R/'hk_times_values_20261224/deps/usr/lib/gcc/x86_64-linux-gnu/14/32/libgcc.a'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
idx=(86,19,21,29,7,78);lock=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text());pins=[lock['source_objects'][i] for i in idx];srcs=[(H/'ordinary_math_v23_remote_sources'/p['source']).read_bytes() for p in pins];assert [sha(b) for b in srcs]==[p['source_sha256'] for p in pins]
histpath=repo/'validation/native-linux-ull-round-mixed-stack-candidate-20261224';hist=json.loads((histpath/'receipt.json').read_text())
header=repo/'tests/linux_reference/polynomial_locked/include/linux/math.h';generic=repo/'tests/linux_reference/reciprocal_div_locked/include/asm-generic/div64.h';x86=repo/'tests/linux_reference/reciprocal_div_locked/arch/x86/include/asm/div64.h'
argv=sys.argv[:];sys.argv=[str(histpath/'run.py'),str(header),str(generic),str(x86),str(repo),str(cc),str(qemu),str(lg)]
g={'__file__':str(histpath/'run.py')};exec(compile((histpath/'run.py').read_text().split('\nwith tempfile.TemporaryDirectory() as td:')[0],str(histpath/'run.py'),'exec'),g);sys.argv=argv
model=g['model'];common=g['common'];M=g['M'];rng=random.Random(572);rows=[];digest=hashlib.sha256()
edges=[0,1,2,3,4,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,M-1,M]
for a,b in itertools.product(range(8),repeat=2):
 for x,y in list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(64)]:
  for m in (0,1,2):
   flag,v=model(m,a,b,x,y);rows.append((m,a,b,x,y,flag,v));digest.update(f'{m},{a},{b},{x},{y},{flag},{v}\n'.encode())
assert len(rows)==hist['rows'] and digest.hexdigest()==hist['transcript_sha256']
def data(rr):return b''.join(struct.pack('<6Q',*r[:5],r[6]) for r in rr)
groups={'signed_half':[r for r in rows if not(r[5]&2) and r[0]==2 and common(r[2],6)>=4],'unsigned_half':[r for r in rows if not(r[5]&2) and r[0]==2 and common(r[2],6)<4],'other_modes':[r for r in rows if not(r[5]&2) and r[0]<2]}
base=g['hostbase']+'uint64_t round_ref(uint64_t m,uint64_t a,uint64_t b,uint64_t x,uint64_t y){switch(8*a+b){'+''.join(f'case {i}:return p{a}_{b}(m,x,y);' for i,(a,b) in enumerate(itertools.product(range(8),repeat=2)))+'default:return 0;}}\n'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n for p in pins for n in p['exports']};total=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs)
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);c=t/'ref.c';c.write_text(base);run('gcc','-std=gnu11','-O2','-fwrapv','-shared','-fPIC',c,'-o',t/'ref.so');run('gcc','-O2',P/'bench.c','-ldl','-o',t/'bench')
 costs=[];stats=[]
 for i,order in enumerate(('CHHC','HCCH'),1):
  oo=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{j:02d}.o' for j in idx];assert [sha(o.read_bytes()) for o in oo]==[p['object_sha256'] for p in pins];lib=P/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==len(st.NAMES);stats.append({'cold':i,'sha256':sha(lib.read_bytes()),'static':proof})
  for tag,rr in groups.items():
   obs=[]
   for a in order:
    z=list(map(int,run(t/'bench',t/'ref.so' if a=='C' else lib,'round_ref' if a=='C' else pins[-1]['exports'][1],input=data(rr)).split()));assert z[0]==8*sum(r[6] for r in rr)%2**64;obs.append([a,*z])
   costs.append({'cold':i,'kind':tag,'rows':len(rr),'order':order,'observations':obs,'old_over_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'pins':pins,'indices':idx,'original_rows':len(rows),'digest':digest.hexdigest(),'static':stats,'costs':costs,'timed_calls':sum(o['rows']*8*4 for o in costs)},indent=2))
