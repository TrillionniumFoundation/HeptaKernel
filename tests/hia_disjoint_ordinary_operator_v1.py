#!/usr/bin/env python3
"""Bounded synthetic validation of fixed compiler integer operators; non-kernel."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,resource,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE='79b4933583f34a167f40675e621b48489cfc463446993c641fdf057e178070f8';OBJ='5c1dbe6139d11a3cb6025837b04ba2994cbc8b8eabccde070414761f93de6cdb'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(x) for x in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-2500:]))
 return p.stdout
def signed64(x):return x if x<1<<63 else x-(1<<64)
def main():
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 source=(R/'src/hia_ordinary_operator_v1.hepta').read_bytes();assert sha(source)==SOURCE
 rng=random.Random(20261224);edges=[0,1,2,7,8,31,32,63,64,127,128,255,256,1<<31,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,(1<<64)-2,(1<<64)-1]
 rows=[(x,y) for x in edges for y in edges]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(4096)]
 records=b''.join(struct.pack('<QQ',x,y) for x,y in rows);legal_div=sum(signed64(y)!=0 and not(signed64(x)==-(1<<63) and signed64(y)==-1) for x,y in rows)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);obj=run(comp,input=source,env={'PATH':''});assert sha(obj)==OBJ and obj==run(comp,input=source,env={'PATH':''});(d/'operator.o').write_bytes(obj);so=d/'operator.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'operator.o','-o',so)
  assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
  fixture=R/'tests/fixtures/hia_disjoint_ordinary_operator_v1/consumer.c';(d/'consumer.c').write_bytes(fixture.read_bytes());(d/'rows.bin').write_bytes(records)
  profiles=[];calls_per=3*65536+5*len(rows)+legal_div
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
   co=d/f'{name}.o';exe=d/f'{name}'
   run('cc','-std=c11',*opts,'-ffile-prefix-map='+str(d)+'=.',f'-DROWS={len(rows)}','-c','consumer.c','-o',co,cwd=d)
   run('cc',*opts,co,'-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:operator.so','-o',exe,cwd=d)
   child=subprocess.run([str(exe)],capture_output=True);assert child.returncode==0,(name,child.returncode,child.stderr)
   wrong=subprocess.run([str(exe),'wrong'],capture_output=True);assert wrong.returncode==7
   profiles.append({'profile':name,'consumer_object_sha256':sha(co.read_bytes()),'consumer_elf_sha256':sha(exe.read_bytes()),'actual_calls':calls_per,'exit':0,'harness_forced_wrong_exit':wrong.returncode})
  wrongexe=d/'wrong-expectation';run('cc','-std=c11','-O2','-DWRONG_EXPECTED','-ffile-prefix-map='+str(d)+'=.',f'-DROWS={len(rows)}','consumer.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:operator.so','-o',wrongexe,cwd=d)
  wrong_c=subprocess.run([str(wrongexe)],capture_output=True);assert wrong_c.returncode==2
  # Direct checked-operation negative controls in isolated ordinary processes,
  # never perform corresponding UB in portable C positive fixture.
  cases=[('i64_div_zero','native_hia_ordinary_i64_div_v1',[1,0],True),('i64_div_min_neg1','native_hia_ordinary_i64_div_v1',[-(1<<63),-1],True),('u64_shift_64','native_hia_ordinary_u64_shift_v1',[1,64],False),('u64_shift_max','native_hia_ordinary_u64_shift_v1',[1,(1<<64)-1],False)]
  negatives=[]
  for label,name,args,signed in cases:
   t='ctypes.c_int64' if signed else 'ctypes.c_uint64'
   code=f'import ctypes,sys;l=ctypes.CDLL(sys.argv[1]);f=getattr(l,{name!r});f.argtypes=[{t}]*2;f.restype={t};v=f({args[0]},{args[1]});print(v)'
   child=subprocess.run([sys.executable,'-c',code,str(so)],capture_output=True)
   negatives.append({'name':label,'exit':child.returncode,'stdout_sha256':sha(child.stdout),'stderr_sha256':sha(child.stderr),'actual_stdout':child.stdout.decode(errors='replace'),'trapped':child.returncode<0})
  # A real value mismatch mutant, not just the explicit forced harness exit.
  needle=b'add8:u8 = int.add.wrap(a8,b8)';assert source.count(needle)==1;mut=run(comp,input=source.replace(needle,b'add8:u8 = int.sub.wrap(a8,b8)'),env={'PATH':''});(d/'wrong.o').write_bytes(mut);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so')
  wronglib=ctypes.CDLL(str(d/'wrong.so'));wf=wronglib.native_hia_ordinary_u8_arithmetic_v1;wf.argtypes=[ctypes.c_uint64]*2;wf.restype=ctypes.c_uint64
  goodlib=ctypes.CDLL(str(so));gf=goodlib.native_hia_ordinary_u8_arithmetic_v1;gf.argtypes=wf.argtypes;gf.restype=wf.restype
  assert wf(0,1)!=gf(0,1)
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_ordinary_'+n+'_v1' for n in ('u8_arithmetic','u8_compare','u8_shiftdiv','i64_wrap_compare','i64_div','u64_shift')}
  try:static=sm.analyze(so,6)
  except AssertionError as exc:static={'status':'HOLD_UNCHANGED_STRICT_DECODER','reason':str(exc)}
  guard=R/'tests/fixtures/hia_disjoint_ordinary_operator_v1/guard.c';gx=d/'guard';run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',guard,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:operator.so','-o',gx)
  g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':8,'guard_faults':2}
  report={'schema':'hia-disjoint-ordinary-operator-v1','status':'PASS_BOUNDED_OPERATOR_VALUES' if all(x['trapped'] for x in negatives) else 'HOLD_CHECKED_OPERATOR_NEGATIVE','compiler_sha256':COMP,'source_sha256':SOURCE,'object_sha256':OBJ,'linked_elf_sha256':sha(so.read_bytes()),'consumer_source_sha256':sha(fixture.read_bytes()),'actual_pure_u8_pairs_each_profile':65536,'actual_wide_rows_each_profile':len(rows),'actual_legal_signed_division_each_profile':legal_div,'wide_input_transcript_sha256':sha(records),'actual_calls_total':calls_per*3,'profiles':profiles,'actual_checked_negative_controls':negatives,'compiled_wrong_add_object_sha256':sha(mut),'wrong_add_witness':[0,1],'strict_static':static,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'actual_corrupt_C_expectation_exit':wrong_c.returncode,'scope':'Synthetic ordinary scalar compiler operator values, full u8 pair cross product and fixed wide signed/unsigned edges/seeded sample. Actual external C oracles use portable unsigned wrap and signed defined division only. Out-of-domain checked calls isolated. No actual kernel/hardware/privilege/network/device or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_calls_total','actual_checked_negative_controls','strict_static')}))
if __name__=='__main__':main()
