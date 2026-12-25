#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI independent fused final-state candidate, preserve original fixed-loop evidence."""
import argparse,ctypes,hashlib,importlib.util,json,re,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_dhry_fixed_loop_control_native_v1.py';REF=R/'validation/native-linux-dhry-fixed-loop-control-v1-20261224/report.json'
OLD='fa4d2bf04f652bdf01a58400455964e13ae87988caca7bca0f07daefb612a2fc';OLD_OBJ='9e86af67feaaae530b042b75e6fa0a4c6995d2d7f0faa0e9b5d9e7d651db2fab'
NEW='b402b92ba7ecb3b43f0447d1ff84637a2145c7668ae4fe50a0cb942514b259c2';NEW_OBJ='920c4e2b875321d0cf8c43277c94882bfbc4df3ea259be6c26e47df688d48051'
def sha(b):return hashlib.sha256(b).hexdigest()
def rep(s,b,a):
 assert s.count(b)==1,(b,s.count(b));return s.replace(b,a)
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve()
 assert sha(comp.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 assert sha(BASE.read_bytes())=='6edbc2a87ac0b2853fe68f484a4bcde8082e0e6cfac458ecb6c2082a0f264cc5' and sha(REF.read_bytes())=='5bf8d506bf0607fa6d59201af2b1d49681787dab0a39ce1c80cc3abca2b2bc27'
 assert run(sys.executable,R/'tools/author_linux_dhry_fixed_loop_fused_alt_v1.py','--check').decode().strip()==NEW
 sp=importlib.util.spec_from_file_location('base',BASE);base=importlib.util.module_from_spec(sp);sp.loader.exec_module(base)
 sp=importlib.util.spec_from_file_location('joint',R/'tests/linux_dhry_supplied_original_loop_joint_v1.py');j=importlib.util.module_from_spec(sp);sp.loader.exec_module(j)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  inputs=['tests/linux_dhry_supplied_original_loop_joint_v1.py','validation/native-linux-dhry-supplied-original-loop-joint-v1-20261224/report.json','src/linux_dhry_fixed_loop_control_v1.hepta','src/linux_dhry_fixed_loop_fused_alt_v1.hepta','tools/author_linux_dhry_fixed_loop_fused_alt_v1.py','tests/linux_priority_arrays_stack_v1.py','tests/fixtures/linux_dhry_values_v1/loop_control_guard.c']+['src/'+n+'.hepta' for n in j.MODULES]
  for path in inputs:
   dest=d/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes((R/path).read_bytes())
  s=BASE.read_text();s=rep(s,OLD,NEW);s=rep(s,OLD_OBJ,NEW_OBJ);s=rep(s,'src/linux_dhry_fixed_loop_control_v1.hepta','src/linux_dhry_fixed_loop_fused_alt_v1.hepta');s=rep(s,'tools/author_linux_dhry_fixed_loop_control_v1.py','tools/author_linux_dhry_fixed_loop_fused_alt_v1.py')
  s=rep(s,"assert rel.count(b'R_X86_64_PLT32')==8,rel","assert b'R_X86_64_' not in rel")
  s=rep(s,"missing=subprocess.run(['ld','-shared','--no-undefined',str(own),*[str(o) for o in objs if o.stem!='linux_dhry_supplied_proc245_v1'],'-o',str(d/'missing.so')],capture_output=True);assert missing.returncode!=0","missing=subprocess.run(['ld','-shared','--no-undefined',str(own),'-o',str(d/'standalone.so')],capture_output=True);assert missing.returncode==0")
  start=s.index("  source=(R/'src/linux_dhry_supplied_proc245_v1.hepta')");end=s.index('  dec=R/',start)
  s=s[:start]+"""  needle=b'eighteen:u32 = const() {"value":18}';assert src.count(needle)==1;wrong=compiled(src.replace(needle,b'eighteen:u32 = const() {"value":19}'),'wrong-direct')
  wf,_,_=link('wrong',[wrong,*objs]);a0=View(aa);r0=View(rr);m0=View(mm);assert wf(a0.p,a0.n,r0.p,r0.n,m0.p,m0.n)==0 and r0.value()!=model(aa,rr,1)[1] and struct.unpack_from('<I',r0.value(),59)[0]==19
"""+s[end:]
  s=rep(s,"'actual_PLT32_relocations':8","'actual_PLT32_relocations':0")
  s=rep(s,"'wrong_provider_object_sha256':sha(wrong.read_bytes()),'missing_provider_link_exit':missing.returncode","'wrong_direct_object_sha256':sha(wrong.read_bytes()),'standalone_link_exit':missing.returncode")
  script=d/'tests/alternate.py';script.write_text(s);receipt=d/'alternate.json';run(sys.executable,script,'--compiler',comp,'--report',receipt);old=json.loads(REF.read_bytes());new=json.loads(receipt.read_bytes())
  for k in ('canonical_runs','canonical_native_calls','canonical_inner_iterations_per_order','canonical_full_transcript_sha256','canonical_full_transcript_bytes','fixed_func2_label_projection_actual_checks','extra_independent_model_rows','extra_iterations_per_order','extra_transcript_sha256','malformed_no_write','actual_guard_profiles'):assert old[k]==new[k],k
  name='native_linux_dhry_fixed_loop_control_v1';old_bounds=[x['entries'][name]['old_engineering_formula_bytes'] for x in old['static_stack_profiles']];new_bounds=[x['entries'][name]['old_engineering_formula_bytes'] for x in new['static_stack_profiles']];assert all(x>16384 for x in old_bounds) and all(x<=16384 for x in new_bounds)
  raw=(R/'src/linux_dhry_fixed_loop_fused_alt_v1.hepta').read_bytes();obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==NEW_OBJ and obj==run(comp,input=raw,env={'PATH':''});(d/'standalone.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'standalone.o','-o',d/'standalone.so')
  l=ctypes.CDLL(str(d/'standalone.so'));f=l.native_linux_dhry_fixed_loop_control_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64
  for n in old['canonical_runs']:
   aa=bytearray(10200);struct.pack_into('<I',aa,1828,10);aa=bytes(aa);rr=struct.pack('<4I',1,0,2,40)+b'DHRYSTONE PROGRAM, SOME STRING'.ljust(31,b'\0')+bytes(47);mm=struct.pack('<I',n)+bytes(32)
   x,y,z=base.View(aa),base.View(rr),base.View(mm);assert f(x.p,x.n,y.p,y.n,z.p,z.n)==0 and (x.value(),y.value(),z.value())==base.model(aa,rr,n)
  (d/'guard.c').write_bytes((R/'tests/fixtures/linux_dhry_values_v1/loop_control_guard.c').read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:standalone.so','-o','guard-standalone',cwd=d);g=json.loads(run(d/'guard-standalone'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':2}
  out={'schema':'ordinary-dhry-fixed-loop-fused-same-ABI-alt-v1','status':'PASS','baseline_receipt_sha256':sha(REF.read_bytes()),'temporary_runner_sha256':sha(script.read_bytes()),'alternate_receipt_sha256':sha(receipt.read_bytes()),'old_source_object':[OLD,OLD_OBJ],'new_source_object':[NEW,NEW_OBJ],'original_semantics_same':{k:new[k] for k in ('canonical_native_calls','canonical_full_transcript_sha256','canonical_full_transcript_bytes','extra_independent_model_rows','extra_transcript_sha256','malformed_no_write')},'old_typed_PLT32':8,'new_typed_PLT32':0,'old_bounds':old_bounds,'new_bounds':new_bounds,'old_actual_guard':old['actual_guard_profiles'],'new_actual_guard':new['actual_guard_profiles'],'standalone_guard':g,'standalone_extra_canonical_calls':len(old['canonical_runs']),'new_static_profiles':new['static_stack_profiles'],'compiled_wrong_direct_object':new['wrong_direct_object_sha256'],'scope':'Fixed-label ordinary benchmark final-state algebraic projection of n iterations on supplied copied views, independent same-ABI alternative. By original fixed-label loop invariant, arrays write six fixed cells and increment one cell n times; records get same final two symbolic values each iteration, metadata fixed. Therefore fused alternative does not execute original per-iteration calls or preserve benchmark timing/instruction distribution; original HIA control and typed proof retained. No actual kernel timing/allocation/real pointers/state; no provider stack gate lowered.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','old_bounds':old_bounds,'new_bounds':new_bounds,'same_canonical':True,'same_extra':128}))
if __name__=='__main__':main()
