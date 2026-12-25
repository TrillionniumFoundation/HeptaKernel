import pathlib,sys,json,hashlib,subprocess as S,struct,statistics,ctypes as C,tempfile,re,importlib.util,resource
# Usage: python verify.py /path/to/fixed-compiler /path/to/pinned-qemu-i386 /path/to/static-output-dir [--no-cost]
H=pathlib.Path(__file__).resolve().parent;repo=H.parents[1];stage=repo
compiler=pathlib.Path(sys.argv[1]).resolve();qemu=pathlib.Path(sys.argv[2]).resolve();P=pathlib.Path(sys.argv[3]).resolve()
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**kw):return S.check_output([str(x) for x in a],**kw)
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
sys.path[:0]=[str(repo/'tests'),str(stage/'tests')];import linux_count_order_values_v1_compare as count;import linux_bit_scan_v1_cases as cases;import linux_bit_scan_v1_reference as ref
st=json.loads((P/'static.json').read_text());assert st['strict_all'] and sha((P/'static.json').read_bytes())==sha((H/'static.json').read_bytes());history=repo/'docs/evidence/native-linux-count-order-values-v1.json';history_data=json.loads(history.read_bytes());hist=history_data['comparison']
lockpath=repo/'compatibility/native-linux-count-order-values-v1-source-lock.json';lock=json.loads(lockpath.read_text());oldlock=repo/lock['prior_source_lock']['path'];assert sha(oldlock.read_bytes())==lock['prior_source_lock']['sha256']
for x in json.loads(oldlock.read_text())['files']:
 b=(repo/x['local_path']).read_bytes();assert sha(b)==x['sha256'] and len(b)==x['bytes'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==x['git_blob']
fix=repo/'tests/fixtures/linux_count_order_values_v1';assert sha((fix/'order.inc').read_bytes())==lock['original_extra_excerpt']['sha256']
rows=[(m,v,count.model(m,v)) for m,v in count.cases()];corpus=b''.join(struct.pack('<3Q',*r) for r in rows);assert sha(corpus)==hist['corpus_sha256'] 
inc=''.join(f'{{0x{v:x}ULL,0x{w:x}ULL}},\n' for m,v,w in rows if m==0).encode();assert sha(inc)==history_data['i386_rows_source']['sha256']
br=json.loads((stage/'validation/native-linux-bit-scan-v1-20261224/summary.json').read_text());bp=stage/'validation/native-linux-bit-scan-v1-20261224/summary.json';assert sha(bp.read_bytes())=='206a07e0e7d48359fb4457fe081492b85c47a0e66f9a6b02655264d923f58c7b'
assert sha(qemu.read_bytes())==lock['i386_qemu_sha256']
fls_rows=[(case,ref.evaluate(case['entry'],case['args'][0])) for case in cases.selected_cases()]
fls_corpus=b''.join(struct.pack('<3Q',ref.EXPORTS.index(case['entry']),case['args'][0],want) for case,want in fls_rows)
def bind_fls(lib):return dict(zip(ref.EXPORTS,count.bind(lib,ref.EXPORTS)))
out=[];i386=[];cost=[];controls=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);(t/'rows.inc').write_bytes(inc);(t/'count.bin').write_bytes(corpus);(t/'fls.bin').write_bytes(fls_corpus)
 c_refs=[];f_refs=[]
 for tag,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
  c=t/f'count-{tag}.so';run('gcc','-shared','-fPIC',*flags,'-Wall','-Wextra','-Werror','-I',fix,'-I',repo,fix/'oracle.c','-o',c);c_refs.append(count.bind(c,['original32','original_long']))
  f=t/f'fls-{tag}.so';run('gcc','-shared','-fPIC',*flags,'-Wall','-Wextra','-Werror','-I',stage,'-I',stage/'tests/fixtures/linux_bit_scan_v1_oracle',stage/'tests/linux_bit_scan_v1_linux_oracle.c','-o',f);f_refs.append(bind_fls(f))
 for tag,opt,bad in [('O0','-O0',False),('O2','-O2',False),('wrong','-O2',True)]:
  exe=t/f'i386-{tag}';run('gcc','-m32','-DTARGET32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror',*(['-DWRONG_EXPECT'] if bad else []),'-I',t,'-I',fix,'-I',repo,fix/'oracle.c','-o',exe)
  hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr
  z=S.run([str(qemu),str(exe)],capture_output=True);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr;i386.append({'tag':tag,'status':z.returncode,'elf_sha256':sha(exe.read_bytes()),'calls':0 if bad else 13084})
 gc=t/'guard-count';gf=t/'guard-fls'
 for exe,src in [(gc,repo/'tests/linux_count_order_values_v1_stack.c'),(gf,stage/'tests/linux_fls_fixed_stages_v2_stack.c')]:run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',src,'-o',exe,'-ldl')
 for a in st['results']:
  arm=a['arm'];i=a['cold'];lib=P/f'{arm}{i}.so';assert sha(lib.read_bytes())==a['sha256'];f=count.native(lib);b=bind_fls(lib)
  for m,v,w in rows:assert f[m](v)==w and all(r[m](v)==w for r in c_refs)
  h=hashlib.sha256()
  for case,w in fls_rows:
   n=case['entry'];x=case['args'][0];assert b[n](x)==w and all(r[n](x)==w for r in f_refs)
   h.update((json.dumps(dict(id=case['id'],entry=n,word=x,linux_original=w,hia_native=w,python_reference=w),sort_keys=True,separators=(',',':'))+'\n').encode())
  assert h.hexdigest()==br['original_differential']['comparison_rows']['sha256']
  guards={}
  for label,exe,path,n in [('count',gc,t/'count.bin',12828),('fls',gf,t/'fls.bin',10295)]:
   z=json.loads(run(exe,lib,path));assert z==dict(status='PASS',actual_native_calls=n,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);guards[label]=z
  out.append({'arm':arm,'cold':i,'count_rows':len(rows),'fls_rows':len(fls_rows),'C_count_profiles_per_row':3,'C_fls_profiles_per_row':3,'FLS_original_digest':h.hexdigest(),'guards':guards})
 # Exact old caller mutants are retained as original; new graph with wrong same-ABI FLS32 provider must also detect.
 raw=(stage/'src/linux_fls_fixed_stages_v2.hepta').read_bytes();caller=(repo/'src/linux_count_order_values_v1.hepta').read_bytes();idx=raw.index(b'fn native_linux_fls32_v1(');end=raw.index(b'\nend\n',idx)+5
 segment=raw[idx:end];before=b'absent_result:u64 = const() {"value":0}';after=b'absent_result:u64 = const() {"value":1}';assert segment.count(before)==1
 mutant=raw[:idx]+segment.replace(before,after)+raw[end:];o=t/'mut.o';o.write_bytes(run(compiler,input=mutant,env={'PATH':''}));call=t/'caller.o';call.write_bytes(run(compiler,input=caller,env={'PATH':''}));assert sha(call.read_bytes())==st['pins']['caller']['object_sha256']
 lib=t/'mut.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,call,'-o',lib)
 dec=stage/'tests/linux_priority_arrays_stack_v1.py';sp=importlib.util.spec_from_file_location('stack',dec);ss=importlib.util.module_from_spec(sp);sp.loader.exec_module(ss);ss.NAMES=set(count.NAMES+list(ref.EXPORTS));proof=ss.analyze(lib,7);assert proof['engineering_pass']==7
 f=count.native(lib);assert f[0](1)==1 and count.model(0,1)==0;controls.append({'wrong_same_ABI_provider':True,'input':1,'expected':0,'observed':1,'object_sha256':sha(o.read_bytes()),'strict_pass':7})
 exe=t/'bench';run('gcc','-O2',H/'bench.c','-ldl','-o',exe)
 for m in (() if '--no-cost' in sys.argv[4:] else (0,1)):
  rr=[(v,w) for mode,v,w in rows if mode==m];dat=b''.join(struct.pack('<2Q',*r) for r in rr)
  for pair in [('old','new'),('C','new')]:
   for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
    obs=[]
    for arm in order:
     lib=t/'count-O2.so' if arm=='C' else P/f'{arm}{i}.so';name=['original32','original_long'][m] if arm=='C' else count.NAMES[m]
     s,ns=map(int,run(exe,lib,name,input=dat).split());assert s==512*sum(w for v,w in rr)%(1<<64);obs.append([arm,s,ns])
    cost.append({'mode':m,'rows':len(rr),'pair':pair,'cold':i,'observations':obs,'new_ratio':statistics.mean(o[2] for o in obs if o[0]=='new')/statistics.mean(o[2] for o in obs if o[0]==pair[0])})
print(json.dumps({'count_original_corpus_sha256':sha(corpus),'fls_corpus_sha256':sha(fls_corpus),'count_lock_sha256':sha(lockpath.read_bytes()),'prior_count_report_sha256':sha(history.read_bytes()),'static_sha256':sha((P/'static.json').read_bytes()),'actual_replays':out,'i386':i386,'controls':controls,'cost':cost,'timed_calls':sum(r['rows']*512*4 for r in cost),'scope':'two exact pre-existing ordinary scalar objects, no actual bitmap or kernel state'},indent=2))
