"""Fresh, fixed remote text, strict-first original narrow arithmetic replay. No timing run."""
import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,tempfile,random,struct,ctypes as C,resource,signal,itertools
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);B=R/'hk_bit_scan_20261224'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
pins=json.loads((P/'remote-pins.json').read_text())
for q in pins:
 b=(P/q['name']).read_bytes();assert sha(b)==q['sha256'] and blob(b)==q['blob']
prev=json.loads((P/'prior-static.json').read_text());base=json.loads((P/'prior-baseline.json').read_text());hist=json.loads((P/'original-receipt.json').read_text());prior=json.loads((P/'prior-receipt.json').read_text())
cc=B/'qualified_tools/disjoint/compiler-rebuilt-2';assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES=set(base['pin']['exports'])
srcs={n:(P/(n+'.hepta')).read_bytes() for n in ('old','candidate')};expected={'old':base['pin']['object_sha256'],'candidate':prev['object_sha256']}
total=len(re.findall(rb'^fn ',srcs['old'],re.M));assert total==len(re.findall(rb'^fn ',srcs['candidate'],re.M))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
# Same exact prior real mutations, plus previous helper off-by-one.
mutations=[('original-abs-char',b'compare.eq(fk,six)',b'compare.eq(fk,seven)'),('original-diff-branch',b'compare.gt(xx,yy)',b'compare.lt(xx,yy)'),('original-strict-flag',b'compare.eq(low,signbit)',b'compare.ne(low,signbit)')]
newmut=('new-sign-extension-shift',b'sixtyfour:u64 = const() {"value":64}',b'sixtyfour:u64 = const() {"value":63}')
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 t=pathlib.Path(tmp);graphs=[];mutgraphs=[];libs={};mutlibs={}
 for i in (1,2):
  d=t/f'cold{i}';d.mkdir()
  for n,b in srcs.items():
   o=d/(n+'.o');o.write_bytes(run(cc,input=b,env={'PATH':''}));assert sha(o.read_bytes())==expected[n];lib=d/(n+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib)
   proof=st.analyze(lib,total);assert proof['engineering_pass']==4
   old=base['static'][i-1] if n=='old' else prev['results'][i-1];assert old['sha256']==sha(lib.read_bytes()) and old['static']==proof
   libs[n,i]=lib;graphs.append({'arm':n,'cold':i,'object_sha256':sha(o.read_bytes()),'elf_sha256':sha(lib.read_bytes()),'strict':proof})
   for tag,a,z in mutations+([newmut] if n=='candidate' else []):
    assert b.count(a)==1 or tag=='original-diff-branch';mut=b.replace(a,z,1);assert mut!=b
    mo=d/(n+'-'+tag+'.o');mo.write_bytes(run(cc,input=mut,env={'PATH':''}));ml=d/(n+'-'+tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',mo,'-o',ml)
    mp=st.analyze(ml,total);assert mp['engineering_pass']==4
    mutlibs[n,i,tag]=ml;mutgraphs.append({'arm':n,'cold':i,'tag':tag,'object_sha256':sha(mo.read_bytes()),'elf_sha256':sha(ml.read_bytes()),'engineering_pass':mp['engineering_pass']})
 # No HIA code executed before all 4 regular and 14 negative graphs strict PASS.
 c_ref= P/'original-run.py';oldargv=sys.argv[:];sys.argv=[str(c_ref),str(P/'math.h'),str(P/'old.hepta'),str(cc)]
 g={'__file__':str(c_ref)};exec(compile(c_ref.read_text().split('\nwith tempfile.TemporaryDirectory() as td:')[0],str(c_ref),'exec'),g);sys.argv=oldargv
 model=g['model'];rng=random.Random(1192);rows=[];digest=hashlib.sha256()
 for k in range(8):
  w=(8,8,16,16,32,32,8,8)[k];mask=(1<<w)-1;edges=[0,1,2,(1<<(w-1))-1,1<<(w-1),(1<<(w-1))+1,mask-1,mask]
  pairs=list(itertools.product(edges,repeat=2))
  if w==8:pairs+=list(itertools.product(range(256),repeat=2))
  else:pairs += [(rng.getrandbits(w),rng.getrandbits(w)) for _ in range(16000)]
  pairs += [(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(256)]
  for x,y in pairs:
   aa,dd,sa,sd=model(k,x,y);rows.append((k,x,y,aa,dd,sa,sd));digest.update(f"{k},{x},{y},{aa},{dd},{sa},{sd}\n".encode())
 assert len(rows)==hist['rows'] and digest.hexdigest()==hist['transcript_sha256']
 corpus=t/'guard.bin';corpus.write_bytes(b''.join(struct.pack('<7Q',*r) for r in rows));assert sha(corpus.read_bytes())==prior['guard_corpus_sha256']
 exe=t/'guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',P/'guard.c','-ldl','-o',exe)
 guards=[];replays=[];mutants=[]
 for i in (1,2):
  for n in srcs:
   # Reexecute exact original locked public C test body from the freshly fetched text, in separate process.
   rr=run(sys.executable,c_ref,P/'math.h',P/(n+'.hepta'),cc);got=json.loads(rr)
   expected_receipt=hist if n=='old' else json.loads((P/f'prior-replay{i}.json').read_text())
   assert got==expected_receipt
   replays.append({'arm':n,'cold':i,'receipt_sha256':sha(rr),'actual':got})
   z=json.loads(run(exe,libs[n,i],corpus));assert z==prior['proof'][0]['result'];guards.append({'arm':n,'cold':i,'result':z})
   # Execute separately staged exact compiled original controls; they already passed all strict gates.
   for j,(tag,a,b) in enumerate(mutations):
    arm=mutlibs[n,i,tag];r=hist['compiled_mutants'][j];L=C.CDLL(str(arm));f=getattr(L,r['symbol'])
    ins=[[6,128],[0,127,128],[4,1]][j];f.argtypes=[C.c_uint64]*len(ins);f.restype=C.c_bool if j==2 else C.c_uint64
    got=f(*ins);assert got==r['actual'] and got!=r['expected'];mutants.append({'arm':n,'cold':i,'tag':tag,'actual':got,'expected':r['expected']})
   if n=='candidate':
    L=C.CDLL(str(mutlibs[n,i,newmut[0]]));f=L.native_linux_narrow_abs_scalar_v1;f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;got=f(0,129);assert got==129 and model(0,129,0)[0]==127
    mutants.append({'arm':n,'cold':i,'tag':newmut[0],'actual':got,'expected':127})
 # Existing exact guard fixture has assert failures, wrong expectation should exit SIGABRT.
 bad=t/'wrong.bin';b=bytearray(corpus.read_bytes()[:56]);struct.pack_into('<Q',b,24,struct.unpack_from('<Q',b,24)[0]^1);bad.write_bytes(b)
 r=S.run([str(exe),str(libs['candidate',1]),str(bad)],capture_output=True);assert r.returncode==-signal.SIGABRT
 print(json.dumps({'pins':pins,'cold_regular_graphs':graphs,'cold_mutant_graphs':mutgraphs,'full_original_C_replays':replays,'guard_corpus_sha256':sha(corpus.read_bytes()),'guards':guards,'actual_compiled_mutants':mutants,'wrong_expected_guard_exit':r.returncode,'original_rows':len(rows),'performance_replayed':False,'scope':'Independent exact original anonymous integer values only; no actual kernel/system or altered defaults.'},indent=2))
