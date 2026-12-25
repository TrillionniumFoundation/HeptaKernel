#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original anonymous numeric scalar suite, strict-first packed selection."""
import argparse,contextlib,ctypes,importlib.util,io,json,sys,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,elf_sections,INVALID
from linux_string_move_native_v1 import native,link
S="3e23d2a372d191f2f0a2edfab90be5855243ef01cfb16e900486d19eaae5e79c"
O="df57d993ae36e581f41de1ddd86b6ef892f8efa2c90acb3630b091224365f4e4"
OLD_S="c07059076da196c9371c8406ee11d22291ab19ff59d0dc7f2ad3808267e383b4"
OLD_O="64abab04faa9ba06dfa4c7a7ed0128a57b06683743f71e76fec5c48b308b377e"
BASE="de28d441f520874578480fe135ccf320ba5cc1e40010e2470b1db1c4ea66a69b"
def replace_once(s,a,b):
 assert s.count(a)==1,a
 return s.replace(a,b)
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 old=(ROOT/"src/linux_dhry_supplied_scalar_v1.hepta").read_bytes();raw=(ROOT/"src/linux_dhry_func1_packed_v1.hepta").read_bytes();assert sha(old)==OLD_S and sha(raw)==S
 assert raw.split(b"  ahi:u64 =")[0]==old.split(b"  e:u64 = select(same,one,zero)")[0] and raw[raw.index(b"  packed:u64 = select(same") :].split(b"  bad:u64 = const()",1)[1]==old[old.index(b"  e:u64 = select(same,one,zero)"):].split(b"  bad:u64 = const()",1)[1]
 b=(ROOT/"validation/native-linux-dhry-supplied-scalar-v1-20261224/report.json").read_bytes();assert sha(b)==BASE;before=json.loads(b)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);dec=ROOT/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf";t=dec.read_text();k="        if m[3]=='cmovne':";t=replace_once(t,k,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+k);t=replace_once(t,"'setg','setl'","'setg','setge','setl'")
  patch=d/"stack.py";patch.write_text(t);assert sha(patch.read_bytes())==before["temporary_narrow_decoder_sha256"];spec=importlib.util.spec_from_file_location("stack",patch);stack=importlib.util.module_from_spec(spec);spec.loader.exec_module(stack);stack.NAMES={"native_linux_dhry_"+k+"_supplied_v1" for k in ("func3","proc6","proc7","func1")}
  needle=b"case1:u64 = select(above,zero,three)";assert old.count(needle)==raw.count(needle)==1
  oldwrong=old.replace(needle,b"case1:u64 = select(above,three,zero)");newwrong=raw.replace(needle,b"case1:u64 = select(above,three,zero)")
  procneedle=b"  equal_packed:u64 = bit.or(ahi,one)";assert raw.count(procneedle)==1;badproj=raw.replace(procneedle,b"  equal_packed:u64 = bit.or(ahi,zero)")
  objs=[native(a.compiler,x) for x in (old,raw,oldwrong,newwrong,badproj)];assert [sha(x) for x in objs[:3]]==[OLD_O,O,before["compiled_negative"]["object_sha256"]] and elf_sections(objs[0])[".hia.abi"][1]==elf_sections(objs[1])[".hia.abi"][1]
  entries=[];sos=[]
  def preflight(so):
   st=stack.analyze(so,4);assert st["engineering_pass"]==4;entries.append(dict(elf_sha256=sha(so.read_bytes()),stack=st))
  for name,obj in zip(("old","new","oldwrong","newwrong","badproj"),objs):
   o=d/(name+".o");o.write_bytes(obj);so=link(d,[o],name+".so");preflight(so);sos.append(so)
  assert entries[0]["stack"]==before["static_stack"]
  libs=[ctypes.CDLL(str(so)) for so in sos];funcs=[]
  for lib in libs:
   f=lib.native_linux_dhry_func1_supplied_v1;f.argtypes=[ctypes.c_uint64]*3;f.restype=ctypes.c_uint64;funcs.append(f)
  for lib,want in zip(libs[:4],(0,0,3,3)):
   f=lib.native_linux_dhry_proc6_supplied_v1;f.argtypes=[ctypes.c_uint64,ctypes.c_int64];f.restype=ctypes.c_uint64;assert f(1,101)==want
  assert funcs[4](0,0,7)==0 and funcs[0](0,0,7)==funcs[1](0,0,7)==1
  edge=[0,1,2,127,128,254,255,256,257,1<<32,1<<63,(1<<64)-1];extra=0
  for x in edge:
   for y in edge:
    for p in edge:
     same=x==y;oldmath=((((x if same else p)<<32)&((1<<64)-1))|int(same));newmath=(((x<<32)&((1<<64)-1))|1) if same else ((p<<32)&((1<<64)-1))
     assert oldmath==newmath
     want=oldmath if max(x,y,p)<=255 else INVALID
     assert funcs[0](x,y,p)==funcs[1](x,y,p)==want;extra+=1
  ref=ROOT/"tests/linux_dhry_supplied_scalar_native_v1.py";code=ref.read_text();assert sha(code.encode())=="05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f"
  code=replace_once(code,"SOURCE='"+OLD_S+"';OBJ='"+OLD_O+"'","SOURCE='"+S+"';OBJ='"+O+"'")
  code=replace_once(code,"(R/'src/linux_dhry_supplied_scalar_v1.hepta').read_bytes()","candidate_bytes")
  code=replace_once(code,".decode().strip()==SOURCE",".decode().strip()=='"+OLD_S+"'")
  code=replace_once(code,"   lib=ctypes.CDLL(str(so));f={}\n   for name,args in [('func3',[ctypes.c_uint64])","   preflight(so);lib=ctypes.CDLL(str(so));f={}\n   for name,args in [('func3',[ctypes.c_uint64])")
  out=d/"replay.json";sys.argv=[str(ref),"--compiler",str(a.compiler),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):exec(compile(code,str(ref),"exec"),{"__file__":str(ref),"__name__":"__main__","candidate_bytes":raw,"preflight":preflight})
  r=json.loads(out.read_bytes())
  for k in ("actual_C_calls","actual_guard","actual_native_calls","candidate_exports","exact_register_setge_sites","full_transcript_sha256","guard_source_sha256","invalid_supplied_domains","original_body_sha256","original_type_slice_sha256","profile_rows","strict_original_overflow_control","temporary_narrow_decoder_sha256","old_stack_decoder_hold"):assert r[k]==before[k],k
  assert r["compiled_negative"]["wrong_case"]==before["compiled_negative"]["wrong_case"] and r["compiled_negative"]["expected_case"]==before["compiled_negative"]["expected_case"]
  assert len(entries)==7 and r["static_stack"]==entries[1]["stack"]
  report=dict(status="PASS_ANONYMOUS_FUNC1_PACKED_SELECT",prior_receipt_sha256=BASE,exact_other_three_bodies_and_original_checks=True,proof="For the same boolean predicate, two independent selects commute with the subsequent fixed shift and OR: select(eq,(a<<32)|1,prior<<32). Shift count is exactly 32 for every input, with the same modulo 2^64 shift projection. Original input bounds and sentinel select remain byte-identical.",extra_boundary_and_invalid_triples=extra,projection_negative=dict(actual=0,expected=1,object_sha256=sha(objs[4])),strict_before_entry=entries,original_replay=r,scope="Only original anonymous supplied signed-width scalar values, no actual process, global state, memory region, device, system or kernel.",full_linux="HOLD")
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
