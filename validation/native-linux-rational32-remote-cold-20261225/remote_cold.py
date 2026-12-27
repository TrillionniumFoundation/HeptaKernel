"""Fixed remote original and candidate numerical rational32 replay; no timing run."""
import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,tempfile,struct,ctypes as C,resource,signal
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);B=R/'hk_bit_scan_20261224'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
pins=json.loads((P/'remote-pins.json').read_text())
for q in pins:
 b=(P/q['name']).read_bytes();assert sha(b)==q['sha256'] and blob(b)==q['blob']
prev=json.loads((P/'prior-static.json').read_text());base=json.loads((P/'prior-baseline.json').read_text());hist=json.loads((P/'original-receipt.json').read_text());prior=json.loads((P/'prior-receipt.json').read_text());pc=json.loads((P/'prior-controls.json').read_text())
cc=B/'qualified_tools/disjoint/compiler-rebuilt-2';assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386';assert sha(qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES=set(base['pin']['exports'])
srcs={n:(P/(n+'.hepta')).read_bytes() for n in ('old','candidate')};expected={'old':base['pin']['object_sha256'],'candidate':prev['object_sha256']};total=len(re.findall(rb'^fn ',srcs['old'],re.M));assert total==len(re.findall(rb'^fn ',srcs['candidate'],re.M))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
mutations=[(b'compare.lt(right,left)',b'compare.le(right,left)'),(b'int.mul.wrap(mt,two)',b'int.add.wrap(mt,two)'),(b'int.add.wrap(sn0,snprod)',b'int.sub.wrap(sn0,snprod)'),(b'compare.lt(quotient_n,kt)',b'compare.gt(quotient_n,kt)')]
additional=(b'sa:u32 = select(sl,szero,sone)',b'sa:u32 = select(sl,sone,sone)')
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 t=pathlib.Path(tmp);graphs=[];mutgraphs=[];libs={};mutlibs={}
 for i in (1,2):
  d=t/f'cold{i}';d.mkdir()
  for arm,b in srcs.items():
   o=d/(arm+'.o');o.write_bytes(run(cc,input=b,env={'PATH':''}));assert sha(o.read_bytes())==expected[arm]
   lib=d/(arm+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==1
   old=base['static'][i-1] if arm=='old' else prev['results'][i-1];assert old['sha256']==sha(lib.read_bytes()) and old['static']==proof
   libs[arm,i]=lib;graphs.append({'arm':arm,'cold':i,'object_sha256':sha(o.read_bytes()),'elf_sha256':sha(lib.read_bytes()),'strict':proof})
   for j,(a,z) in enumerate(mutations+([additional] if arm=='candidate' else [])):
    assert b.count(a)==1;mo=d/f'{arm}-{j}.o';mo.write_bytes(run(cc,input=b.replace(a,z,1),env={'PATH':''}));ml=d/f'{arm}-{j}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',mo,'-o',ml)
    mp=st.analyze(ml,total);assert mp['engineering_pass']==1
    want=next(x for x in pc if x['arm']==('new' if arm=='candidate' else 'old') and x['control']==j);assert sha(mo.read_bytes())==want['object_sha256'];mutlibs[arm,i,j]=ml;mutgraphs.append({'arm':arm,'cold':i,'control':j,'object_sha256':sha(mo.read_bytes()),'elf_sha256':sha(ml.read_bytes()),'strict_pass':1})
 # All 4 regular plus 18 mutant complete one-object graphs passed original strict before any native calls.
 orig=P/'original-run.py';argv=sys.argv[:];sys.argv=[str(orig),str(P/'rational.c'),str(P/'old.hepta'),str(cc),str(qemu)]
 g={'__file__':str(orig)};exec(compile(orig.read_text().split('\nwith tempfile.TemporaryDirectory() as td:')[0],str(orig),'exec'),g);sys.argv=argv
 model=g['model'];rows=[(*r,*model(*r)) for r in g['corpus']];assert sha(b''.join(struct.pack('<6I',*r) for r in rows))==hist['transcript_sha256'] and len(rows)==hist['rows']
 data=b''.join(struct.pack('<5Q',*r[:4],r[4]|r[5]<<32) for r in rows);corpus=t/'guard.bin';corpus.write_bytes(data);assert sha(data)==prior['guard_corpus_sha256']
 exe=t/'guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',P/'guard.c','-ldl','-o',exe);guards=[];replays=[];mutants=[]
 for i in (1,2):
  for arm in srcs:
   raw=run(sys.executable,orig,P/'rational.c',P/(arm+'.hepta'),cc,qemu);got=json.loads(raw);want=hist if arm=='old' else json.loads((P/f'prior-replay{i}.json').read_text());assert got==want
   replays.append({'arm':arm,'cold':i,'receipt_sha256':sha(raw),'actual':got})
   z=json.loads(run(exe,libs[arm,i],corpus));assert z==prior['proof'][0]['result'];guards.append({'arm':arm,'cold':i,'result':z})
   for j in range(4+(arm=='candidate')):
    wanted=next(x for x in pc if x['arm']==('new' if arm=='candidate' else 'old') and x['control']==j);f=getattr(C.CDLL(str(mutlibs[arm,i,j])),base['pin']['exports'][0]);f.argtypes=[C.c_uint32]*4;f.restype=C.c_uint64;got=f(*wanted['args']);assert got==wanted['observed'] and got!=wanted['expected'];mutants.append({'arm':arm,'cold':i,'control':j,'args':wanted['args'],'actual':got,'expected':wanted['expected']})
 bad=t/'wrong.bin';b=bytearray(data[:40]);struct.pack_into('<Q',b,32,struct.unpack_from('<Q',b,32)[0]^1);bad.write_bytes(b);r=S.run([str(exe),str(libs['candidate',1]),str(bad)],capture_output=True);assert r.returncode==-signal.SIGABRT
 print(json.dumps({'pins':pins,'cold_regular_graphs':graphs,'cold_mutant_graphs':mutgraphs,'full_original_C_replays':replays,'guard_corpus_sha256':sha(data),'guards':guards,'actual_compiled_mutants':mutants,'wrong_expected_guard_exit':r.returncode,'original_rows':len(rows),'performance_replayed':False,'scope':'Exact original anonymous u32 rational numbers only; no actual system/64-bit adapter or kernel change.'},indent=2))
