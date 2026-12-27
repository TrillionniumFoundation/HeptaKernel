"""Strict first complete six-object fixed remote anonymous value replay, no timing rerun."""
import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,tempfile,random,struct,ctypes as C,resource,signal,itertools
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);B=R/'hk_bit_scan_20261224'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
pins=json.loads((P/'remote-pins.json').read_text())
for q in pins:
 b=(P/q['name']).read_bytes();assert sha(b)==q['sha256'] and blob(b)==q['blob']
prev=json.loads((P/'prior-static.json').read_text());base=json.loads((P/'prior-baseline.json').read_text());hist=json.loads((P/'original-receipt.json').read_text());prior=json.loads((P/'prior-receipt.json').read_text());pc=json.loads((P/'prior-controls.json').read_text());pr=json.loads((P/'prior-replay.json').read_text())
cc=B/'qualified_tools/disjoint/compiler-rebuilt-2';assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386';assert sha(qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
lg=R/'hk_times_values_20261224/deps/usr/lib/gcc/x86_64-linux-gnu/14/32/libgcc.a';assert sha(lg.read_bytes())=='fc707ec6a04be5934c396ec937cd7cbf96ebcfb745414010e686f40d42e218f0'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n for p in base['pins'] for n in p['exports']};assert len(st.NAMES)==28
srcs=[(P/f'old{i}.hepta').read_bytes() for i in range(6)];new=(P/'candidate.hepta').read_bytes();ex=[p['object_sha256'] for p in base['pins']];total=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs);assert total==sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs[:-1]+[new])
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
mutations=[(b'low:u32 = int.cast(ay)',b'low:u32 = int.cast(ax)'),(b'n:u64 = int.sub.wrap(sum,one2)',b'n:u64 = int.add.wrap(sum,one2)'),(b'shift2:u64 = const() {"value":2}',b'shift2:u64 = const() {"value":4}'),(b'branch empty refuse() valid_div(dn,dd)',b'branch empty valid_div(dn,dd) refuse()')]
additional=(b'corrected:i64 = int.add.wrap(bv,bo)',b'corrected:i64 = int.sub.wrap(bv,bo)')
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 t=pathlib.Path(tmp);graphs=[];mutgraphs=[];libs={};mutlibs={};missing=[]
 for i in (1,2):
  d=t/f'cold{i}';d.mkdir();objects=[]
  for j,raw in enumerate(srcs):
   o=d/f'old{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));assert sha(o.read_bytes())==ex[j];objects.append(o)
  o=d/'candidate.o';o.write_bytes(run(cc,input=new,env={'PATH':''}));assert sha(o.read_bytes())==prev['object_sha256']
  for n,raw,oo in [('old',srcs[-1],objects),('new',new,objects[:-1]+[o])]:
   lib=d/(n+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib)
   proof=st.analyze(lib,total);assert proof['engineering_pass']==28
   old=base['static'][i-1] if n=='old' else prev['results'][i-1];assert old['sha256']==sha(lib.read_bytes()) and old['static']==proof
   libs[n,i]=lib;graphs.append({'arm':n,'cold':i,'objects':[sha(o.read_bytes()) for o in oo],'elf_sha256':sha(lib.read_bytes()),'strict':proof})
   # Prior missing provider contract, link-only. Signed half no longer imports old math64 divider.
   for j in range(5):
    remove=oo[:j]+oo[j+1:];res=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*map(str,remove),'-o',str(d/f'{n}-missing{j}.so')],capture_output=True)
    accepted=n=='new' and j==3;assert (res.returncode==0)==accepted;missing.append({'arm':n,'cold':i,'omit':j,'link_exit':res.returncode,'accepted_unused_provider_only':accepted,'native_calls':0})
   for j,(a,z) in enumerate(mutations+([additional] if n=='new' else [])):
    assert raw.count(a)==1;mut=raw.replace(a,z,1);mo=d/f'{n}-{j}.o';mo.write_bytes(run(cc,input=mut,env={'PATH':''}));ml=d/f'{n}-{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo[:-1]+[mo] if i==1 else [mo]+oo[:-1][::-1]),'-o',ml)
    mproof=st.analyze(ml,total);assert mproof['engineering_pass']==28;expect=next(q for q in pc if q['arm']==n and q['control']==j);assert sha(mo.read_bytes())==expect['object_sha256']
    mutlibs[n,i,j]=ml;mutgraphs.append({'arm':n,'cold':i,'control':j,'object_sha256':sha(mo.read_bytes()),'elf_sha256':sha(ml.read_bytes()),'strict_pass':mproof['engineering_pass']})
 # Only now any HIA code invocation. Re-run immutable original C fixture text, change only paths and dependency-deletion metadata.
 orig=P/'original-run.py';raw=orig.read_text()
 argv=sys.argv[:];sys.argv=[str(orig),str(P/'math.h'),str(P/'generic.h'),str(P/'x86.h'),str(P),str(cc),str(qemu),str(lg)]
 g={'__file__':str(orig)};exec(compile(raw.split('\nwith tempfile.TemporaryDirectory() as td:')[0],str(orig),'exec'),g);sys.argv=argv
 model=g['model'];M=g['M'];rng=random.Random(572);rows=[];digest=hashlib.sha256();edges=[0,1,2,3,4,127,128,255,256,32767,32768,65535,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,M-1,M]
 for a,b in itertools.product(range(8),repeat=2):
  for x,y in list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(64)]:
   for m in (0,1,2):
    f,v=model(m,a,b,x,y);rows.append((m,a,b,x,y,f,v));digest.update(f'{m},{a},{b},{x},{y},{f},{v}\n'.encode())
 assert len(rows)==hist['rows'] and digest.hexdigest()==hist['transcript_sha256']
 rr=rows+[(m,a,b,M,M,1,0) for m,a,b in [(3,0,0),(0,8,0),(0,0,8),(M,0,0)]];corpus=t/'guard.bin';corpus.write_bytes(b''.join(struct.pack('<7Q',*r) for r in rr));assert sha(corpus.read_bytes())==prior['guard_corpus_sha256']
 def sub(a,b):
  global raw
  assert raw.count(a)==1,a;raw=raw.replace(a,b)
 sub("paths=[root/'src'/x for x in ['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_math64_div_scalar_v1.hepta','linux_div_u64_scalar_v1.hepta','linux_ull_round_mixed_scalar_v1.hepta']]","paths=[root/f'old{i}.hepta' for i in range(6)]")
 sub("oldpaths=paths[:];paths[-1]=root/'validation/native-linux-ull-round-mixed-stack-candidate-20261224/candidate.hepta';paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'","oldpaths=paths[:];paths[-1]=root/'candidate.hepta'")
 sub("for i in range(5):link(f'missing{i}',obs[:i]+obs[i+1:],False)","for i in range(5):link(f'oldmissing{i}',oldobs[:i]+oldobs[i+1:],False)\n for i in range(5):\n  if i!=3:link(f'newmissing{i}',obs[:i]+obs[i+1:],False)\n  else:subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/'newmissing-unused.so'),*map(str,obs[:i]+obs[i+1:])])")
 sub("assert len(plt)==6 and all(plt.values())","assert len(plt)==5 and all(plt.values())")
 adapted=t/'adapted.py';adapted.write_text(raw);replays=[]
 for i in (1,2):
  out=run(sys.executable,adapted,P/'math.h',P/'generic.h',P/'x86.h',P,cc,qemu,lg);got=json.loads(out)
  change={'objects','source_blobs','actual_plt32_by_import'};assert {k:v for k,v in got.items() if k not in change}=={k:v for k,v in hist.items() if k not in change}
  mp={q['name']:q['path'] for q in pins};mp['candidate.hepta']='candidate.hepta'
  for k in ('objects','source_blobs'):got[k]={mp[pathlib.Path(path).name]:v for path,v in got[k].items()}
  assert got=={k:v for k,v in pr.items() if k!='raw_private_replay_sha256'}
  replays.append({'cold':i,'raw_receipt_sha256':sha(out),'normalized_actual':got})
 exe=t/'guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',P/'guard.c','-ldl','-o',exe);guards=[]
 for i in (1,2):
  for n in ('old','new'):
   z=json.loads(run(exe,libs[n,i],corpus));assert z==prior['proof'][0]['result'];guards.append({'arm':n,'cold':i,'result':z})
 bad=t/'wrong.bin';b=bytearray(corpus.read_bytes()[:56]);struct.pack_into('<Q',b,48,struct.unpack_from('<Q',b,48)[0]^1);bad.write_bytes(b);r=S.run([str(exe),str(libs['new',1]),str(bad)],capture_output=True);assert r.returncode==-signal.SIGABRT
 mutants=[]
 for (n,i,j),l in mutlibs.items():
  wanted=next(q for q in pc if q['arm']==n and q['control']==j);f=getattr(C.CDLL(str(l)),base['pins'][-1]['exports'][wanted['which']]);f.argtypes=[C.c_uint64]*5;f.restype=C.c_uint64
  got=f(*wanted['args']);assert got==wanted['observed'] and got!=wanted['expected'];mutants.append({'arm':n,'cold':i,'control':j,'observed':got,'expected':wanted['expected'],'args':wanted['args']})
 print(json.dumps({'pins':pins,'cold_full_graphs':graphs,'cold_mutant_graphs':mutgraphs,'missing_provider_link_only':missing,'original_c_replays':replays,'actual_guards':guards,'actual_mutants':mutants,'wrong_guard_expected_exit':r.returncode,'original_corpus_digest':digest.hexdigest(),'guard_corpus_sha256':sha(corpus.read_bytes()),'performance_replayed':False,'scope':'Original six-object anonymous values, no actual system, no provider object retirement.'},indent=2))
