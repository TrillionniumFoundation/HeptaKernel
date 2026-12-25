#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact stock initial counts as copied-value witnesses; no stock timing or runtime admission claim."""
import argparse,ctypes,hashlib,importlib.util,json,re,shutil,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];JOINT=R/'tests/linux_dhry_supplied_original_loop_joint_v1.py'
OLD_FUSED=('b402b92ba7ecb3b43f0447d1ff84637a2145c7668ae4fe50a0cb942514b259c2','920c4e2b875321d0cf8c43277c94882bfbc4df3ea259be6c26e47df688d48051')
OLD_CONTROL=('fa4d2bf04f652bdf01a58400455964e13ae87988caca7bca0f07daefb612a2fc','9e86af67feaaae530b042b75e6fa0a4c6995d2d7f0faa0e9b5d9e7d651db2fab')
NEW=('dc7f3520245825007611a0764da97310c948a2fe38181951e0069b1070fd1911','6f66d8af8db44a86bc50666a6974790298dfadb11f3d73197607821fa2ce8bcd')
def sha(b):return hashlib.sha256(b).hexdigest()
def rep(s,b,a):
 assert s.count(b)==1,(b,s.count(b));return s.replace(b,a)
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--providers-root',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();pr=a.providers_root.resolve();assert sha(comp.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 assert sha(JOINT.read_bytes())=='ad5d02f1611dbecf494f4ec4494ccb82d1d6567de66e074c25d9165d70374ecf'
 source=(R/'tests/linux_reference/dhry_values_locked/lib/dhry_run.c').read_bytes();assert sha(source)=='2ee28126bd9cd9a331f1848dc865ee425866cb43cffa91f42ff8b33297af9f9b' and hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()=='4a6d05ce436190b60d3d64d057d877260bbbe9e6'
 first=int(re.search(rb'#define DHRY_VAX\s+(\d+)',source).group(1));assert first==1757 and b'for (i = DHRY_VAX; i > 0; i <<= 1)' in source and b'if (n != -EAGAIN)' in source
 nrows=[first,first*2,first*4];assert nrows==[1757,3514,7028] and first*8==14056
 orig1=(R/'tests/linux_reference/dhry_values_locked/lib/dhry_1.c').read_bytes();assert sha(orig1)=='c6381966893c96d0cf857ab99605c1747e004af05903e1d87df407922e111767' and b'User_Time < 2 * MSEC_PER_SEC' in orig1
 sp=importlib.util.spec_from_file_location('joint',JOINT);j=importlib.util.module_from_spec(sp);sp.loader.exec_module(j)
 bpath=R/'tests/linux_dhry_fixed_loop_control_native_v1.py';assert sha(bpath.read_bytes())=='6edbc2a87ac0b2853fe68f484a4bcde8082e0e6cfac458ecb6c2082a0f264cc5';sp=importlib.util.spec_from_file_location('base',bpath);base=importlib.util.module_from_spec(sp);sp.loader.exec_module(base)
 assert run(sys.executable,R/'tools/author_linux_dhry_fixed_loop_fused_admission_v2.py','--check').decode().strip()==NEW[0]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  inputs=['tests/linux_dhry_supplied_scalar_native_v1.py','tests/linux_priority_arrays_stack_v1.py']+['src/'+n+'.hepta' for n in j.MODULES]
  for name in inputs:
   dst=d/name;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes((R/name).read_bytes())
  shutil.copytree(R/'tests/linux_reference/dhry_values_locked',d/'tests/linux_reference/dhry_values_locked')
  fixture=R/'tests/fixtures/linux_dhry_values_v1/benchmark_loop.c';c=rep(fixture.read_text(),'int rows[]={1,2,3,16,128,1024}','int rows[]={1757,3514,7028}')
  path=d/'tests/fixtures/linux_dhry_values_v1/benchmark_loop.c';path.parent.mkdir(parents=True,exist_ok=True);path.write_text(c)
  s=rep(JOINT.read_text(),'nrows=[1,2,3,16,128,1024]','nrows=[1757,3514,7028]');test=d/'tests/stock_value_replay.py';test.write_text(s);receipt=d/'actual_stock_values.json';run(sys.executable,test,'--compiler',comp,'--providers-root',pr,'--report',receipt);original=json.loads(receipt.read_bytes());assert original['runs_per_profile']==nrows and len(original['profiles'])==9
  def compiled(path,pins,name):
   raw=path.read_bytes();assert sha(raw)==pins[0];o=run(comp,input=raw,env={'PATH':''});assert sha(o)==pins[1] and o==run(comp,input=raw,env={'PATH':''});p=d/(name+'.o');p.write_bytes(o);return p
  old_f=compiled(R/'src/linux_dhry_fixed_loop_fused_alt_v1.hepta',OLD_FUSED,'old-fused');old_c=compiled(R/'src/linux_dhry_fixed_loop_control_v1.hepta',OLD_CONTROL,'old-control');new=compiled(R/'src/linux_dhry_fixed_loop_fused_admission_v2.hepta',NEW,'new')
  providers=[compiled(R/'src'/(n+'.hepta'),pins,n) for n,pins in j.MODULES.items()]
  def link(name,objects):
   so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so)
   assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   l=ctypes.CDLL(str(so));f=l.native_linux_dhry_fixed_loop_control_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;return f,sha(so.read_bytes())
  old1=link('old-fused',[old_f]);old2=link('old-control',[old_c,*providers]);candidate=[link('new-standalone',[new]),link('new-joint',[*providers[::-1],new])]
  def inputs(n):
   aa=bytearray(10200);struct.pack_into('<I',aa,1828,10);aa=bytes(aa);rr=struct.pack('<4I',1,0,2,40)+b'DHRYSTONE PROGRAM, SOME STRING'.ljust(31,b'\0')+bytes(47);mm=struct.pack('<I',n)+bytes(32);return aa,rr,mm
  def invoke(f,initial,accepted):
   a0,r0,m0=(base.View(v) for v in initial);ret=f(a0.p,a0.n,r0.p,r0.n,m0.p,m0.n);out=(a0.value(),r0.value(),m0.value())
   if accepted:assert ret==0 and out==base.model(initial[0],initial[1],struct.unpack_from('<I',initial[2])[0])
   else:assert ret==base.BAD and out==initial
   return out
  full=bytearray()
  for n in nrows:
   ini=inputs(n);invoke(old1[0],ini,False);invoke(old2[0],ini,False);x=invoke(candidate[0][0],ini,True);assert invoke(candidate[1][0],ini,True)==x
   arrays,records,meta=x;v=struct.unpack('<9I',meta);A=struct.unpack_from('<4I',records);B=struct.unpack_from('<4I',records,47);full+=struct.pack('<17I',*v[:5],*A,*B,*v[5:])+arrays+records[16:47]+records[63:94]+b"DHRYSTONE PROGRAM, 1'ST STRING".ljust(31,b'\0')+b"DHRYSTONE PROGRAM, 2'ND STRING".ljust(31,b'\0')
  assert all(sha(full)==p['transcript_sha256'] and len(full)==p['transcript_bytes'] for p in original['profiles'])
  for n in [1,1024,1025,8192]:
   ini=inputs(n);invoke(candidate[0][0],ini,True);invoke(candidate[1][0],ini,True);invoke(old1[0],ini,n<=1024);invoke(old2[0],ini,n<=1024)
  for n in [0,8193,14056,2147483647]:
   for f,_ in candidate:invoke(f,inputs(n),False)
  # Expanded domain retains original signed32 increment bound/no-write.
  ini=inputs(first);aa=bytearray(ini[0]);struct.pack_into('<i',aa,1828,2147483647-first+1)
  for f,_ in candidate:invoke(f,(bytes(aa),ini[1],ini[2]),False)
  guard=R/'tests/fixtures/linux_dhry_values_v1/loop_control_guard.c';gs=rep(guard.read_text(),'unsigned counts[]={1,2,3,16,128,1024};','unsigned counts[]={1024,1025,1757,3514,7028,8192};');(d/'guard.c').write_text(gs)
  guards=[]
  for order in ('new-standalone','new-joint'):
   exe='guard-'+order;run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+order+'.so','-o',exe,cwd=d)
   g=json.loads(run(d/exe));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':2};guards.append(g)
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';t=dec.read_text();anchor="        if m[3]=='cmovne':";t=rep(t,anchor,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+anchor);t=rep(t,"'setg','setl'","'setg','setge','setl'");patch=d/'stack.py';patch.write_text(t);sp=importlib.util.spec_from_file_location('stack',patch);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_dhry_fixed_loop_control_v1'};stack=sm.analyze(d/'new-standalone.so',6);assert stack['engineering_pass']==1
  report={'schema':'ordinary-dhry-stock-first-counts-value-admission-v2','status':'PASS_VALUE_ADMISSION_ONLY','original_run_file_blob':'4a6d05ce436190b60d3d64d057d877260bbbe9e6','original_run_file_sha256':sha(source),'original_score_minimum_ms':2000,'first_three_original_auto_counts':nrows,'next_auto_count_not_admitted':14056,'old_control_pins':OLD_CONTROL,'old_fused_pins':OLD_FUSED,'new_admission_pins':NEW,'actual_original_C_loop_and_HIA_helper_receipt_sha256':sha(receipt.read_bytes()),'temporary_runner_sha256':sha(test.read_bytes()),'temporary_guard_rows_fixture_sha256':sha(path.read_bytes()),'actual_original_and_helper_profiles':original['profiles'],'actual_helper_native_boundary_calls':original['native_boundary_calls_total'],'actual_new_HIA_first_three_value_calls':6,'same_full_original_transcript_sha256':sha(full),'same_full_original_transcript_bytes':len(full),'old_both_first_three_no_write':6,'expanded_cap':8192,'new_invalid_controls_no_write':10,'new_actual_guard_profiles':guards,'new_standalone_stack':stack,'expanded_fixture_guard_sha256':sha(gs.encode()),'initial_outer_replay_history':'First inner original/HIA-helper original count replay passed; outer join stopped on dict iteration unpack error before expanded HIA checks. Corrected items enumeration only and reran all original and native checks.', 'scope':'First three stock default iteration counts as supplied fixed-label numerical values only. New separate same-ABI 1..8192 variant preserves original old1..1024 domains. Exact original C inner loop and actual HIA helper host reference, real guards; independent fused final-state variant not timed original loop, cannot score DMIPS or claim default auto completion, actual kernel timer/allocator/runtime absent.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'counts':nrows,'native_helper_actual_calls':report['actual_helper_native_boundary_calls'],'conservative_new':stack['entries']['native_linux_dhry_fixed_loop_control_v1']['old_engineering_formula_bytes']}))
if __name__=='__main__':main()
