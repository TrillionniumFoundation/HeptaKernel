#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original anonymous benchmark scalar wrap-fold alternative, strict first."""
import argparse,contextlib,importlib.util,io,json,sys,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,elf_sections
from linux_string_move_native_v1 import native,link
S="212b4901d6ed487c284e2b9e9af5830835f512b1478b7616f814edbf5b409493"
O="bed9c9e92cff77229216369bae76e737ac3c4a530094861f0c87a2673655e3fd"
OLD_S="4300f0528e5adf29782f2bb79954c8599e41a66c0ec38be48a9ea9a362322c90"
OLD_O="bed2f2b085b7bc24d9f7b00fcc2e0cbeac5e4eb096ef805f4a1e21c22c956c0d"
BASE="601938f9b720207d3b0f788b915b7d82849036febcf183a037cd2d33d7e80ea8"
def replace_once(s,a,b):
 assert s.count(a)==1,a
 return s.replace(a,b)
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_dhry_proc245_fold_v1.hepta");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 old=(ROOT/"src/linux_dhry_supplied_proc245_v1.hepta").read_bytes();raw=a.candidate.read_bytes();assert sha(old)==OLD_S and sha(raw)==S
 assert raw.split(b"  nine:u32 =")[0]==old.split(b"  ten:u32 =")[0] and raw.split(b"  actual:u32 =")[1]==old.split(b"  actual:u32 =")[1]
 # Modular associativity also holds when r+10 wraps but r+9 does not:
 # ((r+10 mod 2**32)-1-g) mod 2**32 == (r+9-g) mod 2**32.
 # The original defined C domain is NOT expanded; keep all original reference tests.
 mask=(1<<32)-1;edge=[0,1,9,10,mask-10,mask-9,mask-8,mask-1,mask]
 for r in edge:
  for g in edge:assert ((((r+10)&mask)-1-g)&mask)==((r+9-g)&mask)
 b=(ROOT/"validation/native-linux-dhry-supplied-proc245-v1-20261224/report.json").read_bytes();assert sha(b)==BASE;before=json.loads(b)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=ROOT/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf";t=dec.read_text();k="        if m[3]=='cmovne':";t=replace_once(t,k,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+k);t=replace_once(t,"'setg','setl'","'setg','setge','setl'")
  patch=d/"stack.py";patch.write_text(t);assert sha(patch.read_bytes())==before["temporary_decoder_sha256"];spec=importlib.util.spec_from_file_location("stack",patch);stack=importlib.util.module_from_spec(spec);spec.loader.exec_module(stack);stack.NAMES={"native_linux_dhry_"+k+"_supplied_v1" for k in ("proc2","proc4","proc5")}
  objs=[native(a.compiler,x) for x in (old,raw)];assert [sha(x) for x in objs]==[OLD_O,O] and elf_sections(objs[0])[".hia.abi"][1]==elf_sections(objs[1])[".hia.abi"][1]
  entries=[]
  def preflight(so):
   st=stack.analyze(so,3);assert st["engineering_pass"]==3;entries.append(dict(elf_sha256=sha(so.read_bytes()),stack=st))
  for name,obj in zip(("old","new"),objs):
   o=d/(name+".o");o.write_bytes(obj);preflight(link(d,[o],name+".so"))
  assert entries[0]["stack"]==before["static_stack"]
  ref=ROOT/"tests/linux_dhry_supplied_proc245_native_v1.py";code=ref.read_text();assert sha(code.encode())=="fd74615b0caf5cbb56e25eecbe835feb7c627a6d425cd8202e35b7f9306a088c"
  code=replace_once(code,"SOURCE='"+OLD_S+"';OBJ='"+OLD_O+"'","SOURCE='"+S+"';OBJ='"+O+"'")
  code=replace_once(code,"(R/'src/linux_dhry_supplied_proc245_v1.hepta').read_bytes()","candidate_bytes")
  code=replace_once(code,".decode().strip()==SOURCE",".decode().strip()=='"+OLD_S+"'")
  code=replace_once(code,";lib=ctypes.CDLL(str(so));out={}\n   for k,args in [('proc2',[ctypes.c_int64",";preflight(so);lib=ctypes.CDLL(str(so));out={}\n   for k,args in [('proc2',[ctypes.c_int64")
  out=d/"replay.json";sys.argv=[str(ref),"--compiler",str(a.compiler),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):exec(compile(code,str(ref),"exec"),{"__file__":str(ref),"__name__":"__main__","candidate_bytes":raw,"preflight":preflight})
  r=json.loads(out.read_bytes())
  for k in ("actual_guard","guard_source_sha256","invalid_adapter_values","original_body_sha256","original_type_slice_sha256","profile_rows","total_native_calls","total_original_C_calls","transcript_sha256","strict_original_overflow_control","temporary_decoder_sha256"):assert r[k]==before[k],k
  assert len(entries)==4 and r["static_stack"]==entries[1]["stack"]
  report=dict(status="PASS_ANONYMOUS_PROC245_WRAP_FOLD",prior_receipt_sha256=BASE,proof="Modulo 2^32 associative group: ((r+10)-1-g) = r+9-g; original C-defined domain and strict overflow controls unchanged",boundary_proof_rows=len(edge)**2,exact_original_checks_and_other_two_functions=True,strict_before_entry=entries,original_replay=r,scope="Original fixed anonymous supplied scalar benchmark only; no real global, pointer, system, allocator, kernel or production.",full_linux="HOLD")
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
