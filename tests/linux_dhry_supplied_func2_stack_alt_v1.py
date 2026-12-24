#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same original finite Dhrystone public benchmark fixture, exact same-ABI stack alternate."""
import argparse,hashlib,importlib.util,json,re,shutil,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
BASE=R/'tests/linux_dhry_supplied_func2_native_v1.py';BASE_REPORT=R/'validation/native-linux-dhry-supplied-func2-v1-20261224/report.json'
OLD='48a842af60683b436d6e077196fe0482d8b7a596f5492806bf3fc9da3c237f88';OLD_OBJ='1d52b5d38b24f999d23394e52d8182be74ec5ed58cf2f27bc3d87a7353e60a8a'
NEW='9475cd6f2b71dcf6c3e46d2f56b92fff4a884bbeaf5fac4de83ecabe906341b2';NEW_OBJ='37b3d88b72b237a465df604983799efe65468e525e8c4f0c0498325ff3ed7238'
def sha(b):return hashlib.sha256(b).hexdigest()
def replace(s,b,a):
 assert s.count(b)==1,(b,s.count(b));return s.replace(b,a)
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--providers-root',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args()
 comp=a.compiler.resolve();pr=a.providers_root.resolve();assert sha(comp.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 assert sha(BASE.read_bytes())=='fde1f1b6493e1a53066c179bdab3ddf79fdd0e12ae73738ec85dd8cb9a2eef57' and sha(BASE_REPORT.read_bytes())=='1717c5c105d6fa99a1923373f422defcfbeaa9177dfc95bcb9ce226f0de909ae'
 sp=importlib.util.spec_from_file_location('old',BASE);old=importlib.util.module_from_spec(sp);sp.loader.exec_module(old)
 assert run(sys.executable,R/'tools/author_linux_dhry_supplied_func2_stack_alt_v1.py','--check').decode().strip()==NEW
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for name in ['tests/linux_dhry_supplied_scalar_native_v1.py','tests/fixtures/linux_dhry_values_v1/func2_guard.c','src/linux_dhry_supplied_func2_v1.hepta','src/linux_dhry_supplied_func2_stack_alt_v1.hepta','tools/author_linux_dhry_supplied_func2_stack_alt_v1.py']:
   dest=d/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes((R/name).read_bytes())
  shutil.copytree(R/'tests/linux_reference/dhry_values_locked',d/'tests/linux_reference/dhry_values_locked')
  s=BASE.read_text();s=replace(s,OLD,NEW);s=replace(s,OLD_OBJ,NEW_OBJ)
  s=replace(s,'src/linux_dhry_supplied_func2_v1.hepta','src/linux_dhry_supplied_func2_stack_alt_v1.hepta')
  s=replace(s,'tools/author_linux_dhry_supplied_func2_v1.py','tools/author_linux_dhry_supplied_func2_stack_alt_v1.py')
  s=replace(s,'assert rel.count(b"R_X86_64_PLT32")==1 and b"native_linux_strcmp_v1" in rel','assert b"R_X86_64_" not in rel') if 'assert rel.count(b"R_X86_64_PLT32")' in s else replace(s,"assert rel.count(b'R_X86_64_PLT32')==1 and b'native_linux_strcmp_v1' in rel","assert b'R_X86_64_' not in rel")
  s=replace(s,"native=[link('forward',[own,*objs]),link('reverse',[*objs[::-1],own])]","native=[link('forward',[own]),link('reverse',[*objs[::-1],own])]")
  s=replace(s,"missing=subprocess.run(['ld','-shared','--no-undefined',str(own),*[str(x) for x in objs[1:]],'-o',str(d/'missing.so')],capture_output=True);assert missing.returncode!=0 and b'native_linux_strcmp_v1' in missing.stderr","missing=subprocess.run(['ld','-shared','--no-undefined',str(own),'-o',str(d/'standalone.so')],capture_output=True);assert missing.returncode==0")
  begin=s.index('  ccname=next(iter(PROVIDERS))');end=s.index('  x,y,g,ch=rows[0]',begin)
  s=s[:begin]+"""  needle=b'o_greater:bool = compare.gt(o_av,o_bv)';assert src.count(needle)==1
  wrong=compile(src.replace(needle,b'o_greater:bool = compare.lt(o_av,o_bv)'),'wrong-direct-compare');wf,_=link('wrong',[wrong])
"""+s[end:]
  s=replace(s,"'actual_PLT32_import_count':1","'actual_PLT32_import_count':0")
  s=replace(s,"'missing_provider_link_exit':missing.returncode","'standalone_link_exit':missing.returncode")
  s=replace(s,"'wrong_provider_object_sha256':sha(wrong.read_bytes())","'wrong_direct_compare_object_sha256':sha(wrong.read_bytes())")
  script=d/'tests/alternate_replay.py';script.write_text(s);report=d/'alternate.json';run(sys.executable,script,'--compiler',comp,'--providers-root',pr,'--report',report)
  prev=json.loads(BASE_REPORT.read_bytes());new=json.loads(report.read_bytes())
  for key in ('finite_rows','true_rows','native_actual_calls','original_C_calls','transcript_sha256','malformed_candidate_no_write','original_equal_byte_control','actual_guard_profiles','original_dhry_bodies_sha256','original_strcmp_body_sha256'):assert prev[key]==new[key],key
  assert prev['actual_PLT32_import_count']==1 and new['actual_PLT32_import_count']==0 and new['standalone_link_exit']==0
  # Original stack decoder refused setge. Temporary copy recognizes only exact register AL bytes.
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';t=dec.read_text()
  t=replace(t,"        if m[3]=='cmovne':","        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n        if m[3]=='cmovne':");t=replace(t,"'setg','setl'","'setg','setge','setl'");patch=d/'stack.py';patch.write_text(t);sp=importlib.util.spec_from_file_location('stack',patch);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
  objs=[];counts=[]
  def obj(path,pins):
   b=path.read_bytes();assert sha(b)==pins[0];data=run(comp,input=b,env={'PATH':''});assert sha(data)==pins[1] and data==run(comp,input=b,env={'PATH':''});o=d/(path.stem+'.o');o.write_bytes(data);return o,len(re.findall(rb'^fn ',b,re.M))
  for name,pins in old.PROVIDERS.items():
   o,c=obj(pr/'src'/(name+'.hepta'),pins);objs.append(o);counts.append(c)
  oa,oc=obj(R/'src/linux_dhry_supplied_func2_v1.hepta',(OLD,OLD_OBJ));na,nc=obj(R/'src/linux_dhry_supplied_func2_stack_alt_v1.hepta',(NEW,NEW_OBJ))
  rows=[];export='native_linux_dhry_func2_supplied_v1'
  for variant,own,c in [('old',oa,oc),('new',na,nc)]:
   for order,ins in [('forward',[own,*objs]),('reverse',[*objs[::-1],own])]:
    so=d/f'{variant}-{order}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*ins,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so)
    m.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'}
    stack=m.analyze(so,c+sum(counts));entry=stack['entries'][export];assert entry['old_16KiB_engineering_bound_pass']==(variant=='new')
    rows.append({'variant':variant,'order':order,'elf_sha256':sha(so.read_bytes()),'stack_entry':entry,'all_exports':len(m.NAMES),'other_old_hold':stack['engineering_hold']-(variant=='old')})
  so=d/'standalone.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',na,'-o',so);m.NAMES={export};st=m.analyze(so,nc);assert st['engineering_pass']==1
  out={'schema':'ordinary-dhry-func2-finite-stack-alt-v1','status':'PASS','baseline_receipt_sha256':sha(BASE_REPORT.read_bytes()),'temporary_replay_sha256':sha(script.read_bytes()),'alt_receipt_sha256':sha(report.read_bytes()),'old_source_object':[OLD,OLD_OBJ],'new_source_object':[NEW,NEW_OBJ],'same_finite_rows':new['finite_rows'],'same_original_C_calls':new['original_C_calls'],'same_native_actual_calls':new['native_actual_calls'],'same_transcript_sha256':new['transcript_sha256'],'same_malformed_no_write':new['malformed_candidate_no_write'],'same_actual_guard_profiles':new['actual_guard_profiles'],'old_import_PLT32':1,'new_import_PLT32':0,'wrong_direct_compare_object_sha256':new['wrong_direct_compare_object_sha256'],'stack_rows':rows,'new_standalone_stack':st,'temporary_narrow_decoder_sha256':sha(patch.read_bytes()),'history':'Original existing narrow decoder rejected setge, exact original provider-chain static raw11744/engineering39352 HOLD. Initial alternate compile rejected twice before unique SSA and exact add opcode correction; both original corpora and 16KiB guard unchanged. Same ABI alternate never co-linked with old same-named export.','scope':'Only finite fixed copied 31-byte benchmark strings and prior benchmark numerical values. New alternate scans entire explicitly supplied 31-byte views for NUL and first compare result; no read outside view or change to original candidate. No actual file/log/real parser/kernel system state. Other exact provider stack HOLD entries not lowered.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','rows':new['finite_rows'],'old_bound':rows[0]['stack_entry']['old_engineering_formula_bytes'],'new_bound':rows[2]['stack_entry']['old_engineering_formula_bytes']}))
if __name__=='__main__':main()
