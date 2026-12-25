"""Strict-first fixed remote historical signed numeric shift graph. No excluded wide-div source access."""
import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,tempfile,ctypes as C,resource,struct,shutil
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);B=R/'hk_bit_scan_20261224'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
pins=json.loads((P/'remote-pins.json').read_text())
for q in pins:
 b=(P/q['name']).read_bytes();assert sha(b)==q['sha256'] and blob(b)==q['blob']
prev=json.loads((P/'prior-static.json').read_text());hist=json.loads((P/'original-receipt.json').read_text());prior=json.loads((P/'prior-receipt.json').read_text());pc=json.loads((P/'prior-controls.json').read_text())
cc=B/'qualified_tools/disjoint/compiler-rebuilt-2';assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES=set(prev['results'][0]['static']['entries']);assert len(st.NAMES)==7
srcs=[(P/f'old{i}.hepta').read_bytes() for i in range(4)];new=(P/'candidate.hepta').read_bytes();ex=[p['object_sha256'] for p in prev['pins']];total=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs);assert total==sum(len(re.findall(rb'^fn ',b,re.M)) for b in [new]+srcs[1:])
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
mutations=[(2,b'result:u64 = int.sub.wrap(outbits,mask)',b'result:u64 = int.add.wrap(outbits,mask)'),(2,b'mag:u64 = int.sub.wrap(toggled,mask)',b'mag:u64 = int.add.wrap(toggled,mask)'),(3,b'bad:bool = bool.and(strict,amin)',b'bad:bool = bool.or(strict,amin)'),(3,b'low:u64 = bit.and(fs,mask)',b'low:u64 = const() {"value":0}'),(3,b'allowed:bool = compare.le(ns,limit)',b'allowed:bool = compare.lt(ns,limit)')]
additional=(0,b'tlo:u64 = bit.and(t,mask)',b'tlo:u64 = bit.or(t,mask)')
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 t=pathlib.Path(tmp);graphs=[];mutgraphs=[];libs={};mutlibs={};baddeps=[]
 for i in (1,2):
  d=t/f'cold{i}';d.mkdir();objects=[]
  for j,raw in enumerate(srcs):
   o=d/f'old{j}.o';o.write_bytes(run(cc,input=raw,env={'PATH':''}));assert sha(o.read_bytes())==ex[j];objects.append(o)
  o=d/'candidate.o';o.write_bytes(run(cc,input=new,env={'PATH':''}));assert sha(o.read_bytes())==prev['new_object_sha256']
  for n,ss,oo in [('old',srcs,objects),('new',[new]+srcs[1:],[o]+objects[1:])]:
   lib=d/(n+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==7
   old=next(a for a in prev['results'] if a['cold']==i and a['arm']==n);assert sha(lib.read_bytes())==old['elf_sha256'] and proof==old['static']
   libs[n,i]=lib;graphs.append({'arm':n,'cold':i,'objects':[sha(p.read_bytes()) for p in oo],'elf_sha256':sha(lib.read_bytes()),'strict':proof})
   missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*map(str,oo[2:]),'-o',str(d/f'{n}-missing.so')],capture_output=True);assert missing.returncode!=0 and b'native_linux_wide_product_low_v1' in missing.stderr and b'native_linux_wide_product_high_v1' in missing.stderr
   wrong=ss[2].replace(b'native_linux_wide_product_high_v1(u64,u64,u64)',b'native_linux_wide_product_high_v1(u64,u64,u32)');assert wrong!=ss[2];bad=S.run([str(cc)],input=wrong,env={'PATH':''},capture_output=True);assert bad.returncode!=0
   baddeps.append({'arm':n,'cold':i,'missing_product_exit':missing.returncode,'typed_mismatch_exit':bad.returncode,'native_calls':0})
   for j,(which,a,z) in enumerate(mutations+([additional] if n=='new' else [])):
    raw=ss[which];assert raw.count(a)==1;mo=d/f'{n}-{j}.o';mo.write_bytes(run(cc,input=raw.replace(a,z,1),env={'PATH':''}));ml=d/f'{n}-{j}.so';parts=oo[:];parts[which]=mo;run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(parts if i==1 else parts[::-1]),'-o',ml)
    mp=st.analyze(ml,total);assert mp['engineering_pass']==7;want=next(a for a in pc if a['arm']==n and a['control']==j);assert sha(mo.read_bytes())==want['object_sha256'];mutlibs[n,i,j]=ml;mutgraphs.append({'arm':n,'cold':i,'control':j,'object_sha256':sha(mo.read_bytes()),'strict_pass':7})
 # Full four-object 7-export regular and 22 negative graphs admitted, now actual C and HIA calls.
 # Only use the exact ordinary C construction function from pinned wide-run, not excluded lineage verification.
 wide=(P/'wide-run.py').read_text();a=wide.index('def source_c():');b=wide.index('\ndef refs(',a)
 helper='import pathlib,re\nROOT=pathlib.Path('+repr(str(P))+')\ndef verify_lock():\n    return {"include/linux/math64.h":(ROOT/"math64.h").read_text(),"include/vdso/math64.h":(ROOT/"vdso.h").read_text()}\n'+wide[a:b]
 (t/'test_linux_wide_mul_shift_v1_native.py').write_text(helper);shutil.copyfile(P/'helper.py',t/'test_linux_int_pow_v1_native.py')
 raw=(P/'original-run.py').read_text()
 def sub(a,b):
  global raw
  assert raw.count(a)==1,a;raw=raw.replace(a,b)
 sub('sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tests"))','sys.path.insert(0,str(Path(__file__).resolve().parent))')
 sub('ROOT=Path(__file__).resolve().parents[2]','ROOT=Path('+repr(str(P))+')')
 sub("PROVIDER=Path(__file__).with_name('scalar.hepta')","PROVIDER=ROOT/'old2.hepta'")
 sub("ADAPTER=Path(__file__).with_name('candidate.hepta')","ADAPTER=ROOT/'old3.hepta'")
 sub("LOCK=ROOT/'compatibility/native-linux-signed-mul-shift-v1-linux-source-lock.json'","LOCK=ROOT/'source-lock.json'")
 sub("OLD_PROVIDER=ROOT/'src/linux_signed_mul_shift_scalar_v1.hepta'","OLD_PROVIDER_SHA="+repr(hist['old_provider_object_sha256']))
 sub("OLD_ADAPTER=ROOT/'src/linux_signed_mul_shift_values_v1.hepta'","OLD_ADAPTER_SHA="+repr(hist['old_adapter_object_sha256']))
 sub("b=(ROOT/item['path']).read_bytes()","paths={'tests/linux_reference/div_u64_locked/include/linux/math64.h':'math64.h','tests/linux_reference/int_pow_locked/include/linux/math.h':'math.h','src/linux_wide_product_scalar_v1.hepta':'old0.hepta','src/linux_wide_mul_shift_scalar_v1.hepta':'old1.hepta'}\n        b=(ROOT/paths[item['path']]).read_bytes()")
 sub("header=(ROOT/lock['files'][0]['path']).read_text()","header=(ROOT/'math64.h').read_text()")
 sub("abs_header=(ROOT/lock['files'][1]['path']).read_text()","abs_header=(ROOT/'math.h').read_text()")
 sub("deps=[(ROOT/i['path']).read_bytes() for i in lock['hia_dependencies']]","old_product=(ROOT/'old0.hepta').read_bytes();deps=[(ROOT/'candidate.hepta').read_bytes(),(ROOT/'old1.hepta').read_bytes()]")
 sub("for obj,dep in zip([d0,d1],lock['hia_dependencies']):assert sha(obj.read_bytes())==dep['object_sha256']","assert sha(d0.read_bytes())=='a2842af49f0444e3839da3ebcc5e8ce0e0bcbf4d68fd14f2154041871b0acdb4'\n        assert sha(d1.read_bytes())==lock['hia_dependencies'][1]['object_sha256']")
 sub("oldp,olda=td/'oldp.o',td/'olda.o';make_obj(compiler,OLD_PROVIDER.read_bytes(),oldp);make_obj(compiler,OLD_ADAPTER.read_bytes(),olda);pairs.append(link(td/'old.so',d0,d1,oldp,olda))","oldprod=td/'oldprod.o';make_obj(compiler,old_product,oldprod);pairs.append(link(td/'old.so',oldprod,d1,p,x))")
 sub('sha(oldp.read_bytes())','OLD_PROVIDER_SHA');sub('sha(olda.read_bytes())','OLD_ADAPTER_SHA')
 adapted=t/'adapted.py';adapted.write_text(raw);replays=[];corpuses=[]
 for i in (1,2):
  d=t/f'replay{i}';out=run(sys.executable,adapted,'--compiler',cc,'--build',d);got=json.loads((d/'receipt.json').read_text());wanted=json.loads((P/f'prior-replay{i}.json').read_text());assert got==wanted
  corp=d/'guard-rows.bin';assert sha(corp.read_bytes())==hist['guard_rows_sha256'];corpuses.append(corp);replays.append({'cold':i,'receipt_sha256':sha((d/'receipt.json').read_bytes()),'actual':got})
 assert corpuses[0].read_bytes()==corpuses[1].read_bytes()
 sys.path.insert(0,str(t));mod={'__file__':str(adapted),'__name__':'numeric_helpers'};exec(compile(raw,str(adapted),'exec'),mod);checked=mod['checked'];model=mod['model']
 guards=[];actual=[]
 for i in (1,2):
  for n in ('old','new'):
   lib=libs[n,i];exe=t/f'{n}{i}-guard';run('gcc','-O2','-std=gnu11','-pthread','-Wall','-Wextra','-Werror',P/'guard.c',lib,'-Wl,-rpath,'+str(lib.parent),'-o',exe);z=json.loads(run(exe,corpuses[i-1]));assert z==prior['guards'][0]['result'];guards.append({'arm':n,'cold':i,'result':z})
   if n=='new' and i==1:
    rawdata=corpuses[0].read_bytes();b=next(bytearray(rawdata[j:j+64]) for j in range(0,len(rawdata),64) if struct.unpack_from('<Q',rawdata,j+48)[0]==0);struct.pack_into('<Q',b,56,struct.unpack_from('<Q',b,56)[0]^1);bad=t/'wrong.bin';bad.write_bytes(b);r=S.run([str(exe),str(bad)],capture_output=True);assert r.returncode==1 and json.loads(r.stdout)['mismatches']==1
 for (n,i,j),l in mutlibs.items():
  wanted=next(q for q in pc if q['arm']==n and q['control']==j);f=C.CDLL(str(l)).native_linux_signed_mul_shift_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;got=checked(f,*wanted['row']);assert list(got)==wanted['observed'] and list(got)!=wanted['expected'] and list(model(*wanted['row']))==wanted['expected'];actual.append({'arm':n,'cold':i,'control':j,'row':wanted['row'],'expected':wanted['expected'],'observed':got})
 print(json.dumps({'pins':pins,'cold_regular_graphs':graphs,'cold_mutant_graphs':mutgraphs,'bad_dependencies':baddeps,'full_original_C_replays':replays,'actual_guards':guards,'actual_mutants':actual,'wrong_expected_guard_exit':1,'guard_corpus_sha256':hist['guard_rows_sha256'],'legacy_original_source_object_identity_historical_only':True,'wide_division_source_opened_or_executed':False,'performance_replayed':False,'scope':'Exact historical original four-object signed numeric graph; no actual systems, addresses, kernel data; no removed object.'},indent=2))
