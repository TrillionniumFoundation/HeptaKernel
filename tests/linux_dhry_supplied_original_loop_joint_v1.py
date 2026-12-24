#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original Dhrystone benchmark fixed loop with real HIA helper co-link and C loop control."""
import argparse,hashlib,importlib.util,json,re,struct,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];BASE=R/'tests/linux_dhry_supplied_scalar_native_v1.py'
MODULES={
'linux_dhry_supplied_scalar_v1':('c07059076da196c9371c8406ee11d22291ab19ff59d0dc7f2ad3808267e383b4','64abab04faa9ba06dfa4c7a7ed0128a57b06683743f71e76fec5c48b308b377e'),
'linux_dhry_supplied_proc8_v1':('fe63baaab7aecceb979984a5dd7cff24557137d906217cfcf3b1b8de2b55f3b1','83bb8846ed5f7b47c696a4556ebb0b1cc2ae5a434f6d8460cce3d4c0765cf7b4'),
'linux_dhry_supplied_func2_stack_alt_v1':('9475cd6f2b71dcf6c3e46d2f56b92fff4a884bbeaf5fac4de83ecabe906341b2','37b3d88b72b237a465df604983799efe65468e525e8c4f0c0498325ff3ed7238'),
'linux_dhry_supplied_proc245_v1':('4300f0528e5adf29782f2bb79954c8599e41a66c0ec38be48a9ea9a362322c90','bed2f2b085b7bc24d9f7b00fcc2e0cbeac5e4eb096ef805f4a1e21c22c956c0d'),
'linux_dhry_supplied_record_projection_v1':('d87aa6befae305dff3077cc271e16404d00e8a293262628ab2bc80b65503e4ab','77c7b2a4bc6dab24c4b033234d4ad2bcd5eda1f5e764603051e8073590ac70d1')}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--providers-root',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();pr=a.providers_root.resolve()
 assert sha(BASE.read_bytes())=='05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f'
 sp=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMP
 h,orig1,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b'typedef enum {'):h.index(b'extern int Int_Glob;')]
 prod=b'\n'.join([m.body(orig2,x) for x in (b'static Boolean Func_3(',b'void Proc_6(',b'void Proc_7(',b'void Proc_8(',b'Enumeration Func_1(',b'Boolean Func_2(')]+[m.body(orig1,x) for x in (b'static void Proc_3(',b'static void Proc_1(',b'static void Proc_2(',b'static void Proc_4(',b'static void Proc_5(')])
 init=orig1[orig1.index(b'\tPtr_Glob->Ptr_Comp = Next_Ptr_Glob;'):orig1.index(b'\n\tpr_debug("Dhrystone Benchmark')]
 loop=orig1[orig1.index(b'\tfor (Run_Index = 1; Run_Index <= Number_Of_Runs; ++Run_Index) {'):orig1.index(b'\n\t/**************/\n\t/* Stop timer')]
 st=(pr/'tests/linux_reference/string_locked/lib/string.c').read_bytes();assert sha(st)=='708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497'
 strings=m.body(st,b'int strcmp(')+b'\n'+m.body(st,b'char *strcpy(')
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);fixture=R/'tests/fixtures/linux_dhry_values_v1/benchmark_loop.c';(d/'host.c').write_bytes(fixture.read_bytes())
  for name,b in [('types.inc',decl),('original_init.inc',init),('original_loop.inc',loop),('original_helpers.inc',prod),('original_string.inc',strings)]:(d/name).write_bytes(b+b'\n')
  objs=[];fn_count=0
  for name,pins in MODULES.items():
   b=(R/'src'/(name+'.hepta')).read_bytes();assert sha(b)==pins[0];fn_count+=len(re.findall(rb'^fn ',b,re.M));ob=run(comp,input=b,env={'PATH':''});assert sha(ob)==pins[1] and ob==run(comp,input=b,env={'PATH':''});o=d/(name+'.o');o.write_bytes(ob);objs.append(o)
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';t=dec.read_text();anchor="        if m[3]=='cmovne':";assert t.count(anchor)==1;t=t.replace(anchor,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+anchor);anchor="'setg','setl'";assert t.count(anchor)==1;t=t.replace(anchor,"'setg','setge','setl'");patch=d/'stack.py';patch.write_text(t);sp=importlib.util.spec_from_file_location('stack',patch);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  static=[]
  for order,objects in [('forward',objs),('reverse',objs[::-1])]:
   so=d/(order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   sm.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'};assert len(sm.NAMES)==11
   s=sm.analyze(so,fn_count);assert s['engineering_pass']==11;static.append({'order':order,'elf_sha256':sha(so.read_bytes()),'stack':s})
  profiles=[];canonical=None;nrows=[1,2,3,16,128,1024];nbytes=17*4+10200+4*31
  for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   for variant in ('original','forward','reverse'):
    exe=variant+'-'+name;native=variant!='original'
    run('cc','-std=gnu11','-fno-builtin','-pthread','-ffile-prefix-map='+str(d)+'=.','-I.',*flags,'-DHOST_NATIVE='+str(int(native)),'host.c',*(['-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+variant+'.so'] if native else []),'-o',exe,cwd=d)
    if native:
     imports=run('nm','-D',d/exe);assert all(re.search(rb'\bU '+v.encode()+rb'$',imports,re.M) for v in ('native_linux_dhry_proc1_supplied_two_records_v1','native_linux_dhry_proc8_supplied_v1','native_linux_dhry_func2_supplied_v1','native_linux_dhry_proc2_supplied_v1','native_linux_dhry_proc7_supplied_v1','native_linux_dhry_proc4_supplied_v1','native_linux_dhry_proc5_supplied_v1','native_linux_dhry_func1_supplied_v1'))
    output=run(d/exe);assert len(output)==nbytes*len(nrows)
    for i,n in enumerate(nrows):
     v=struct.unpack_from('<17I',output,i*nbytes);assert v==(n,5,1,65,66,1,0,2,17,1,0,1,18,5,13,7,1)
     assert struct.unpack_from('<I',output,i*nbytes+68+200+(8*50+7)*4)[0]==n+10
    if canonical is None:canonical=output
    else:assert output==canonical
    profiles.append({'profile':exe,'exit':0,'transcript_sha256':sha(output),'transcript_bytes':len(output),'actual_guard_faults':2,'stack_bytes':16384,'caller_reserve_bytes':4096,'actual_native_boundary_calls':9*sum(nrows) if native else 0})
  # Actual causal wrong HIA proc5 response flips 'A'; fixed original loop must fail before full output.
  source=(R/'src/linux_dhry_supplied_proc245_v1.hepta').read_bytes();needle=b'char_a_false:u64 = const() {"value":279172874240}';assert source.count(needle)==1
  wrong=run(comp,input=source.replace(needle,b'char_a_false:u64 = const() {"value":283467841536}'),env={'PATH':''});wo=d/'wrong.o';wo.write_bytes(wrong);other=[wo if o.stem=='linux_dhry_supplied_proc245_v1' else o for o in objs];run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*other,'-o',d/'wrong.so')
  run('cc','-std=gnu11','-O2','-pthread','-fno-builtin','-I.','-DHOST_NATIVE=1','host.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:wrong.so','-o','wrong-run',cwd=d)
  w=subprocess.run([str(d/'wrong-run')],capture_output=True);assert w.returncode!=0 and w.stdout!=canonical
  out={'schema':'ordinary-dhry-original-loop-hia-helper-joint-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':m.PINS,'original_init_sha256':sha(init),'exact_original_loop_sha256':sha(loop),'original_helper_bodies_sha256':sha(prod),'original_strcpy_strcmp_sha256':sha(strings),'host_fixture_sha256':sha(fixture.read_bytes()),'compiler_sha256':m.COMP,'module_source_and_object_pins':MODULES,'five_objects_eleven_exports':True,'static_link_profiles':static,'profiles':profiles,'runs_per_profile':nrows,'total_iterations_per_profile':sum(nrows),'native_boundary_calls_total':sum(p['actual_native_boundary_calls'] for p in profiles),'wrong_proc5_compiled_object':sha(wrong),'wrong_run_exit':w.returncode,'scope':'Exact pinned original benchmark loop C control and initialization/strcpy/strcmp, five HIA ordinary supplied helper objects actually linked and called, local zeroed synthetic benchmark arrays/records only. The C adapter maps null unused initial B peer to symbolic zero before it is overwritten, and maps output pointers only to benchmark record indices. Real host 16KiB+4KiB guarded stacks and full result bytes, not actual Linux benchmark integration or native main loop, no kernel time/allocation/logs or pointer values in HIA.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','profiles':len(profiles),'iterations_per_profile':sum(nrows),'native_boundary_calls':out['native_boundary_calls_total'],'conservative_pass':11}))
if __name__=='__main__':main()
