"""Pinned remote exact three-object anonymous wide multiply/shift replay. No wide division source read."""
import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,tempfile,ctypes as C,resource,struct,shutil
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);B=R/'hk_bit_scan_20261224'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
pins=json.loads((P/'remote-pins.json').read_text())
for q in pins:
 b=(P/q['name']).read_bytes();assert sha(b)==q['sha256'] and blob(b)==q['blob']
prev=json.loads((P/'prior-static.json').read_text());base=json.loads((P/'prior-baseline.json').read_text());hist=json.loads((P/'original-receipt.json').read_text());prior=json.loads((P/'prior-receipt.json').read_text());pc=json.loads((P/'prior-controls.json').read_text())
cc=B/'qualified_tools/disjoint/compiler-rebuilt-2';assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n for p in base['pins'] for n in p['exports']};assert len(st.NAMES)==6
srcs=[(P/n).read_bytes() for n in ('old.hepta','shift.hepta','adapter.hepta')];new=(P/'candidate.hepta').read_bytes();ex=[p['object_sha256'] for p in base['pins']];total=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs);assert total==sum(len(re.findall(rb'^fn ',b,re.M)) for b in [new]+srcs[1:])
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
M=2**64-1
mutations=[(0,b'carry:bool = compare.lt(added,low)',b'carry:bool = compare.lt(low,added)'),(1,b'combined:u64 = bit.or(from_low,from_hi)',b'combined:u64 = bit.and(from_low,from_hi)'),(2,b'masked:u64 = bit.and(fs,mask63)',b'masked:u64 = const() {"value":0}'),(2,b'high_shift:bool = compare.le(es,bit32)',b'high_shift:bool = compare.le(bit32,es)'),(2,b'valid_native:bool = compare.le(ns,maxshift)',b'valid_native:bool = compare.lt(ns,maxshift)')]
additional=(0,b'tlo:u64 = bit.and(t,mask)',b'tlo:u64 = bit.or(t,mask)')
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 t=pathlib.Path(tmp);graphs=[];mutgraphs=[];libs={};mutlibs={};baddeps=[]
 for i in (1,2):
  d=t/f'cold{i}';d.mkdir();objects=[]
  for j,raw in enumerate(srcs):
   o=d/f'old{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));assert sha(o.read_bytes())==ex[j];objects.append(o)
  o=d/'candidate.o';o.write_bytes(run(cc,input=new,env={'PATH':''}));assert sha(o.read_bytes())==prev['object_sha256']
  for n,ss,oo in [('old',srcs,objects),('new',[new]+srcs[1:],[o]+objects[1:])]:
   lib=d/(n+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==6
   old=base['static'][i-1] if n=='old' else prev['results'][i-1];assert sha(lib.read_bytes())==old['sha256'] and proof==old['static']
   libs[n,i]=lib;graphs.append({'arm':n,'cold':i,'objects':[sha(o.read_bytes()) for o in oo],'elf_sha256':sha(lib.read_bytes()),'strict':proof})
   # Original wrong type and missing product controls, no execution.
   miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*map(str,oo[1:]),'-o',str(d/f'{n}-missing.so')],capture_output=True);assert miss.returncode!=0 and b'native_linux_wide_product_low_v1' in miss.stderr and b'native_linux_wide_product_high_v1' in miss.stderr
   wrong=ss[1].replace(b'native_linux_wide_product_high_v1(u64,u64,u64)',b'native_linux_wide_product_high_v1(u64,u64,u32)');assert wrong!=ss[1];bad=S.run([str(cc)],input=wrong,env={'PATH':''},capture_output=True);assert bad.returncode!=0
   baddeps.append({'arm':n,'cold':i,'missing_product_exit':miss.returncode,'typed_mismatch_exit':bad.returncode,'native_calls':0})
   for j,(which,a,z) in enumerate(mutations+([additional] if n=='new' else [])):
    raw=ss[which];assert raw.count(a)==1;mo=d/f'{n}-{j}.o';mo.write_bytes(run(cc,input=raw.replace(a,z,1),env={'PATH':''}));ml=d/f'{n}-{j}.so';parts=oo[:];parts[which]=mo;run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(parts if i==1 else parts[::-1]),'-o',ml)
    mp=st.analyze(ml,total);assert mp['engineering_pass']==6;expect=next(q for q in pc if q['arm']==n and q['control']==j);assert sha(mo.read_bytes())==expect['object_sha256'];mutlibs[n,i,j]=ml;mutgraphs.append({'arm':n,'cold':i,'control':j,'object_sha256':sha(mo.read_bytes()),'elf_sha256':sha(ml.read_bytes()),'strict_pass':6})
 # No native execution before all 4 regular and 22 mutant graphs pass the same complete strict gate.
 # Adapt only remote input filenames and lineage verification. Preserve historical prior wide-div lock metadata WITHOUT fetching/reading that excluded source.
 raw=(P/'original-run.py').read_text()
 def sub(a,b):
  global raw
  assert raw.count(a)==1,a;raw=raw.replace(a,b)
 sub('sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tests"))','sys.path.insert(0,str(Path(__file__).resolve().parent))')
 sub('ROOT=Path(__file__).resolve().parents[2]','ROOT=Path('+repr(str(P))+')')
 sub("PRODUCT=ROOT/'src/linux_wide_product_scalar_v1.hepta'","OLD_PRODUCT=ROOT/'old.hepta'\nPRODUCT=ROOT/'candidate.hepta'")
 sub("OLD_SHIFT=ROOT/'src/linux_wide_mul_shift_scalar_v1.hepta'","OLD_SHIFT_SHA="+repr(hist['old_shift_object_sha256']))
 sub("OLD_ADAPTER=ROOT/'src/linux_wide_mul_shift_values_v1.hepta'","OLD_ADAPTER_SHA="+repr(hist['old_adapter_object_sha256']))
 sub("SHIFT=Path(__file__).with_name('scalar.hepta')","SHIFT=ROOT/'shift.hepta'")
 sub("ADAPTER=Path(__file__).with_name('candidate.hepta')","ADAPTER=ROOT/'adapter.hepta'")
 sub("LOCK=ROOT/'compatibility/native-linux-wide-mul-shift-v1-linux-source-lock.json'","LOCK=ROOT/'source-lock.json'")
 a=raw.index('def verify_lock():');b=raw.index('\ndef source_c():',a)
 raw=raw[:a]+'''def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert lock['prior_wide_arithmetic']['git_blob']=='581035503b3454b8cbb5fce7a286adecbe9e0261'
    # Prior excluded wide-div artifact linkage is historical metadata only; it is NOT opened/compiled here.
    r={};files={'include/linux/math64.h':'math64.h','include/vdso/math64.h':'vdso.h'}
    for item in lock['files']:
        data=(ROOT/files[item['upstream_path']]).read_bytes()
        assert sha(data)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\\0'+data).hexdigest()==item['git_blob']
        r[item['upstream_path']]=data.decode()
    assert sha(OLD_PRODUCT.read_bytes())=='a79075931361a54621b70bb3af631c26a7d56516be76443ea6945ddf942458c5'
    return r
'''+raw[b:]
 sub("oldp,olda=td/'oldp.o',td/'olda.o';make_obj(compiler,OLD_SHIFT.read_bytes(),oldp);make_obj(compiler,OLD_ADAPTER.read_bytes(),olda);pairs.append(link(td/'old.so',p,oldp,olda))","oldprod=td/'oldprod.o';make_obj(compiler,OLD_PRODUCT.read_bytes(),oldprod);pairs.append(link(td/'old.so',oldprod,s,x))")
 sub('sha(oldp.read_bytes())','OLD_SHIFT_SHA');sub('sha(olda.read_bytes())','OLD_ADAPTER_SHA')
 adapted=t/'adapted.py';adapted.write_text(raw);shutil.copyfile(P/'helper.py',t/'test_linux_int_pow_v1_native.py')
 replays=[];corpuses=[]
 for i in (1,2):
  output=t/f'replay{i}';out=run(sys.executable,adapted,'--compiler',cc,'--build',output)
  got=json.loads((output/'receipt.json').read_text());wanted=json.loads((P/f'prior-replay{i}.json').read_text());assert got==wanted
  corp=output/'guard-rows.bin';assert sha(corp.read_bytes())==hist['guard_rows_sha256'];corpuses.append(corp);replays.append({'cold':i,'receipt_sha256':sha((output/'receipt.json').read_bytes()),'actual':got})
 assert corpuses[0].read_bytes()==corpuses[1].read_bytes()
 # Load only fixed local pure comparison helpers from exact runner prefix; no original main executed by import.
 sys.path.insert(0,str(t));mod={'__file__':str(adapted),'__name__':'replay_helpers'};exec(compile(raw,str(adapted),'exec'),mod)
 checked=mod['checked'];model=mod['model'];guards=[];actual=[]
 for i in (1,2):
  for n in ('old','new'):
   lib=libs[n,i];exe=t/f'{n}{i}-guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',P/'guard.c',lib,'-Wl,-rpath,'+str(lib.parent),'-o',exe)
   z=json.loads(run(exe,corpuses[i-1]));assert z==prior['guards'][0]['result'];guards.append({'arm':n,'cold':i,'result':z})
   if n=='new' and i==1:
    b=bytearray(corpuses[0].read_bytes()[:72]);struct.pack_into('<Q',b,64,struct.unpack_from('<Q',b,64)[0]^1);bad=t/'wrong.bin';bad.write_bytes(b);r=S.run([str(exe),str(bad)],capture_output=True);assert r.returncode==1 and json.loads(r.stdout)['mismatches']==1
 for (n,i,j),l in mutlibs.items():
  wanted=next(q for q in pc if q['arm']==n and q['control']==j);lib=C.CDLL(str(l))
  if 'high_witness' in wanted:
   a,b,c,expect,obs=wanted['high_witness'];f=lib.native_linux_wide_product_high_v1;f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;v=f(a,b,c);assert v==obs and v!=expect;actual.append({'arm':n,'cold':i,'control':j,'input':[a,b,c],'expected':expect,'observed':v})
  else:
   f=lib.native_linux_wide_mul_shift_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;got=checked(f,*wanted['row']);assert list(got)==wanted['observed'] and list(got)!=wanted['expected'] and list(model(*wanted['row']))==wanted['expected'];actual.append({'arm':n,'cold':i,'control':j,'row':wanted['row'],'expected':wanted['expected'],'observed':got})
 print(json.dumps({'pins':pins,'cold_regular_graphs':graphs,'cold_mutant_graphs':mutgraphs,'bad_dependencies':baddeps,'full_original_C_replays':replays,'actual_guards':guards,'actual_mutants':actual,'wrong_expected_guard_exit':1,'guard_corpus_sha256':hist['guard_rows_sha256'],'historical_excluded_lineage_metadata_only':True,'historical_legacy_receipt_identities_only':True,'performance_replayed':False,'scope':'Only approved ordinary three-object wide product/shift values. Excluded wide division source never downloaded, opened, compiled or executed.'},indent=2))
