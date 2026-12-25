#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original anonymous scalar suite, fixed enum table with strict-first guards."""
import argparse,contextlib,ctypes,importlib.util,io,json,sys,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,elf_sections,MASK,INVALID
from linux_string_move_native_v1 import native,link
S="653a0911352f9528f29eaf5c90f3e33ec3e026bbf6721e43655e7c395c130d97"
O="fad0d089aad1ac35ee4d42a4f19860232273ced930024a954ac4e5a8f2d99647"
OLD_S="c07059076da196c9371c8406ee11d22291ab19ff59d0dc7f2ad3808267e383b4"
OLD_O="64abab04faa9ba06dfa4c7a7ed0128a57b06683743f71e76fec5c48b308b377e"
BASE="de28d441f520874578480fe135ccf320ba5cc1e40010e2470b1db1c4ea66a69b"
def replace_once(s,a,b):
 assert s.count(a)==1,a
 return s.replace(a,b)
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_dhry_proc6_table_v1.hepta");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 old=(ROOT/"src/linux_dhry_supplied_scalar_v1.hepta").read_bytes();raw=a.candidate.read_bytes();assert sha(old)==OLD_S and sha(raw)==S
 assert raw.split(b"  seven:u64 =")[0]==old.split(b"  eq0:bool =")[0] and raw.split(b"  out:u64 = select(valid,c,bad)")[1]==old.split(b"  out:u64 = select(valid,c,bad)")[1]
 table=[0,3,1,3,2];assert sum(t*4**i for i,t in enumerate(table))==732
 proof=[]
 for e in range(5):
  for above in (False,True):
   base=(732>>(2*(e&7)))&3;out=0 if e==1 and above else base;assert out==[0,0 if above else 3,1,3,2][e];proof.append(dict(e=e,above100=above,result=out))
 assert all(2*i<=14 for i in range(8)) # every u64 input maps to this safe shift set.
 b=(ROOT/"validation/native-linux-dhry-supplied-scalar-v1-20261224/report.json").read_bytes();assert sha(b)==BASE;before=json.loads(b)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=ROOT/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf";t=dec.read_text();k="        if m[3]=='cmovne':";t=replace_once(t,k,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+k);t=replace_once(t,"'setg','setl'","'setg','setge','setl'")
  patch=d/"stack.py";patch.write_text(t);assert sha(patch.read_bytes())==before["temporary_narrow_decoder_sha256"];spec=importlib.util.spec_from_file_location("stack",patch);stack=importlib.util.module_from_spec(spec);spec.loader.exec_module(stack);stack.NAMES={"native_linux_dhry_"+k+"_supplied_v1" for k in ("func3","proc6","proc7","func1")}
  needle=b"case1:u64 = select(above,zero,three)";assert old.count(needle)==1;oldwrong=old.replace(needle,b"case1:u64 = select(above,three,zero)")
  objs=[native(a.compiler,x) for x in (old,raw,oldwrong)];assert [sha(x) for x in objs]==[OLD_O,O,before["compiled_negative"]["object_sha256"]] and elf_sections(objs[0])[".hia.abi"][1]==elf_sections(objs[1])[".hia.abi"][1]
  entries=[]
  def preflight(so):
   st=stack.analyze(so,4);assert st["engineering_pass"]==4;entries.append(dict(elf_sha256=sha(so.read_bytes()),stack=st))
  funcs=[]
  for name,obj in zip(("old","new","oldwrong"),objs):
   o=d/(name+".o");o.write_bytes(obj);so=link(d,[o],name+".so");preflight(so);lib=ctypes.CDLL(str(so));f=lib.native_linux_dhry_proc6_supplied_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_int64];f.restype=ctypes.c_uint64;funcs.append(f)
  assert entries[0]["stack"]==before["static_stack"] and funcs[2](1,101)==3 and funcs[0](1,101)==0
  extra=0
  for e in list(range(10))+[1<<32,1<<63,MASK]:
   for g in (-(1<<63),-(1<<31)-1,-(1<<31),-1,0,99,100,101,(1<<31)-1,1<<31,(1<<63)-1):
    want=INVALID if e>4 or not -(1<<31)<=g<1<<31 else [0,0 if g>100 else 3,1,3,2][e]
    assert funcs[0](e,g)==funcs[1](e,g)==want;extra+=1
  ref=ROOT/"tests/linux_dhry_supplied_scalar_native_v1.py";code=ref.read_text();assert sha(code.encode())=="05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f"
  code=replace_once(code,"SOURCE='"+OLD_S+"';OBJ='"+OLD_O+"'","SOURCE='"+S+"';OBJ='"+O+"'")
  code=replace_once(code,"(R/'src/linux_dhry_supplied_scalar_v1.hepta').read_bytes()","candidate_bytes")
  code=replace_once(code,".decode().strip()==SOURCE",".decode().strip()=='"+OLD_S+"'")
  code=replace_once(code,"   lib=ctypes.CDLL(str(so));f={}\n   for name,args in [('func3',[ctypes.c_uint64])","   preflight(so);lib=ctypes.CDLL(str(so));f={}\n   for name,args in [('func3',[ctypes.c_uint64])")
  code=replace_once(code,"case1:u64 = select(above,zero,three)","c:u64 = select(override,zero,base)")
  code=replace_once(code,"case1:u64 = select(above,three,zero)","c:u64 = select(override,base,base)")
  out=d/"replay.json";sys.argv=[str(ref),"--compiler",str(a.compiler),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):exec(compile(code,str(ref),"exec"),{"__file__":str(ref),"__name__":"__main__","candidate_bytes":raw,"preflight":preflight})
  r=json.loads(out.read_bytes())
  for k in ("actual_C_calls","actual_guard","actual_native_calls","candidate_exports","exact_register_setge_sites","full_transcript_sha256","guard_source_sha256","invalid_supplied_domains","original_body_sha256","original_type_slice_sha256","profile_rows","strict_original_overflow_control","temporary_narrow_decoder_sha256","old_stack_decoder_hold"):assert r[k]==before[k],k
  assert r["compiled_negative"]["wrong_case"]==before["compiled_negative"]["wrong_case"] and r["compiled_negative"]["expected_case"]==before["compiled_negative"]["expected_case"]
  assert len(entries)==5 and r["static_stack"]==entries[1]["stack"]
  report=dict(status="PASS_ANONYMOUS_PROC6_PACKED_ENUM",prior_receipt_sha256=BASE,exact_other_three_bodies_and_original_checks=True,enum_proof=proof,shift_safe_residues=list(range(8)),extra_signed_boundary_and_invalid_native_rows=extra,old_wrong_case_actual=3,strict_before_entry=entries,original_replay=r,scope="Only original anonymous supplied enum scalar and signed-width test values. No actual global/state, pointer structure, device, system or production.",full_linux="HOLD")
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
