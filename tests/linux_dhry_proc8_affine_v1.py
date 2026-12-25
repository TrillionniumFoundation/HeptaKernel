#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first original copied numerical matrix replay; exact affine offsets."""
import argparse,contextlib,importlib.util,io,json,sys,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,elf_sections
from linux_string_move_native_v1 import native,link
S="02af8a9fbfeb6fba635ed01bb4b5f6d70370f51c6944faa7f2509431ee124e49"
O="5307b6d374a3c49338ac5d60e39110ffde16288eed52f849ef021f5c3d7fbb32"
OLD_S="fe63baaab7aecceb979984a5dd7cff24557137d906217cfcf3b1b8de2b55f3b1"
OLD_O="83bb8846ed5f7b47c696a4556ebb0b1cc2ae5a434f6d8460cce3d4c0765cf7b4"
BASE="a8a442dc3c8839ec2d3b75de29f4e43923f8b5d6bc23302ee3e14dbb146cf42b"
def replace_once(s,a,b):
 assert s.count(a)==1,a
 return s.replace(a,b)
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_dhry_proc8_affine_v1.hepta");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 old=(ROOT/"src/linux_dhry_supplied_proc8_v1.hepta").read_bytes();raw=a.candidate.read_bytes();assert sha(old)==OLD_S and sha(raw)==S
 assert raw.split(b"  read:readbuf =")[1]==old.split(b"  read:readbuf =")[1] and raw.split(b"block project(")[0]==old.split(b"block project(")[0]
 # Exhaust the only nineteen accepted first inputs for all seven ordered offsets.
 proof=[]
 for i in range(1,20):
  old_indexes=[i*4,(i+1)*4,(i+30)*4,(i*50+i)*4+200,(i*50+i+1)*4+200,(i*50+i-1)*4+200,((i+20)*50+i)*4+200]
  x=4*i;d=204*i+200;new=[x,x+4,x+120,d,d+4,d-4,d+4000];assert old_indexes==new and len(set(new))==7 and all(0<=j<=10196 for j in new);proof.append(dict(loc=i,ordered_write_offsets=new,read_offset=new[5]))
 b=(ROOT/"validation/native-linux-dhry-supplied-proc8-v1-20261224/report.json").read_bytes();assert sha(b)==BASE;before=json.loads(b)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=ROOT/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf";t=dec.read_text();k="        if m[3]=='cmovne':";t=replace_once(t,k,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+k);t=replace_once(t,"'setg','setl'","'setg','setge','setl'")
  patch=d/"stack_narrow.py";patch.write_text(t);assert sha(patch.read_bytes())==before["decoder_temporary_sha256"]
  spec=importlib.util.spec_from_file_location("stack",patch);stack=importlib.util.module_from_spec(spec);spec.loader.exec_module(stack);stack.NAMES={"native_linux_dhry_proc8_supplied_v1"}
  objs=[native(a.compiler,x) for x in (old,raw)];assert [sha(x) for x in objs]==[OLD_O,O] and elf_sections(objs[0])[".hia.abi"][1]==elf_sections(objs[1])[".hia.abi"][1]
  entries=[]
  def preflight(so):
   st=stack.analyze(so,3);assert st["engineering_pass"]==1;entries.append(dict(elf_sha256=sha(so.read_bytes()),stack=st))
  for name,obj in zip(("old","new"),objs):
   o=d/(name+".o");o.write_bytes(obj);preflight(link(d,[o],name+".so"))
  assert entries[0]["stack"]==before["static_stack"]
  ref=ROOT/"tests/linux_dhry_supplied_proc8_native_v1.py";code=ref.read_text();assert sha(code.encode())=="9d6ce4cb08ed1ab9554a8c3654439be076ee86b755d2db80e5f72804d192c15d"
  code=replace_once(code,"SOURCE='"+OLD_S+"';OBJ='"+OLD_O+"'","SOURCE='"+S+"';OBJ='"+O+"'")
  code=replace_once(code,"(R/'src/linux_dhry_supplied_proc8_v1.hepta').read_bytes()","candidate_bytes")
  code=replace_once(code,".decode().strip()==SOURCE",".decode().strip()=='"+OLD_S+"'")
  code=replace_once(code,";lib=ctypes.CDLL(str(so));f=lib.native_linux_dhry_proc8_supplied_v1",";preflight(so);lib=ctypes.CDLL(str(so));f=lib.native_linux_dhry_proc8_supplied_v1")
  out=d/"replay.json";sys.argv=[str(ref),"--compiler",str(a.compiler),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):exec(compile(code,str(ref),"exec"),{"__file__":str(ref),"__name__":"__main__","candidate_bytes":raw,"preflight":preflight})
  r=json.loads(out.read_bytes())
  for k in ("actual_native_differential_calls","actual_original_C_calls","benchmark_expected_feedback_calls","benchmark_loop_final_cell","changed_bytes","exact_original_body_sha256","exact_original_types_sha256","full_transcript_sha256","invalid_no_write","strict_original_defined_rows","strict_original_overflow_control","actual_guard","guard_source_sha256","decoder_temporary_sha256"):assert r[k]==before[k],k
  assert len(entries)==4 and r["static_stack"]==entries[1]["stack"]
  result=dict(status="PASS_ORDINARY_PROC8_AFFINE",prior_receipt_sha256=BASE,exact_validation_and_read_write_suffix=True,offset_proof=proof,strict_before_entry=entries,original_replay=r,scope="Original bounded anonymous copied numeric 10200-byte benchmark array only; no actual system, pointer structure, allocator, real data, or production.",full_linux="HOLD")
  a.report.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
