#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first replay of exact existing deterministic supplied-word projection tests."""
import argparse,contextlib,io,json,subprocess,sys,tempfile,shutil,os
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,elf_sections
from linux_string_move_native_v1 import native,link
import linux_priority_arrays_stack_v1 as stack
S="3533073e494182e6c72e3b43d452c5b1000e84dfbab8befac502d343f19a59d3"
O="2370471f70b48b0194a23b0cf00595f890646a3e33b182ee2089be0ee1a38767"
OLD_S="9addceffbc9ca4f389397c605b17639ee4f65fde009e9440563ae7d12fb2bd01"
OLD_O="04e0d65ff06461f9db04a3950015cf0b3aaad6292911fd57a4d3a41a93b2e988"
BASE="03f9cddd98a6bd91db1d7515b13b15e65ac02ae83069dbe959a7fdad06ea7bd4"
BE="5d25c433de400624739399d4b0b817a879886c1392a6728a0622a9d8defa7b92"
def replace_once(s,a,b):
 assert s.count(a)==1,a
 return s.replace(a,b)
def main():
 p=argparse.ArgumentParser()
 for n in ("compiler","sparc-root","qemu-sparc","qemu-sparc64","report"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_taus113_word_projection_fast_v1.hepta")
 p.add_argument("--author",type=Path,default=ROOT/"tools/author_linux_taus113_word_projection_fast_v1.py");a=p.parse_args()
 assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
 oldp=ROOT/"src/linux_taus113_supplied_bytes_v1.hepta";old=oldp.read_bytes();raw=a.candidate.read_bytes();assert sha(old)==OLD_S and sha(raw)==S
 assert raw.split(b"fn word_bytes(")[0]==old.split(b"fn word_bytes(")[0] and raw.split(b"block loop(l_output:mutbuf,")[1]==old.split(b"block loop(l_output:mutbuf,")[1]
 b=(ROOT/"validation/native-linux-taus113-supplied-bytes-v1-20261224/report.json").read_bytes();assert sha(b)==BASE;before=json.loads(b)
 z=(ROOT/"validation/native-linux-taus113-supplied-bytes-be-v1-20261224/report.json").read_bytes();assert sha(z)==BE;before_be=json.loads(z)
 stack.NAMES={"native_linux_taus113_supplied_bytes_v1"};entries=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);objs=[native(a.compiler,s) for s in (old,raw)];assert [sha(x) for x in objs]==[OLD_O,O] and elf_sections(objs[0])[".hia.abi"][1]==elf_sections(objs[1])[".hia.abi"][1]
  def preflight(so):
   st=stack.analyze(so,3);assert st["engineering_pass"]==1;entries.append(dict(elf_sha256=sha(so.read_bytes()),strict=st))
  for name,obj in zip(("old","new"),objs):
   o=d/(name+".o");o.write_bytes(obj);preflight(link(d,[o],name+".so"))
  assert entries[0]["strict"]==before["conservative_stack"]
  # Preserve the prior exact failed source generation, compiler exit and empty output.
  bad=d/"initial.hepta";subprocess.run([sys.executable,str(a.author),"--old",str(oldp),"--output",str(bad),"--initial-collision"],check=True)
  assert sha(bad.read_bytes())=="9bfb8449b7d00bd6890d56001559e9b914c22cedb343c0a1af6360dbcf97de09"
  fail=subprocess.run([str(a.compiler)],input=bad.read_bytes(),env={"PATH":""},capture_output=True);assert fail.returncode==2 and fail.stdout==b""
  # Transform only the exact trusted harness source identity and insert preflight
  # immediately before loading. All corpus/original C explanations unchanged.
  host=ROOT/"tests/linux_taus113_supplied_bytes_native_v1.py";code=host.read_text();assert sha(code.encode())=="f9774d1fc477ca130e2084ba27abd6a60973692a94d3e80f1d1fc303cff66a9b"
  code=replace_once(code,"SOURCE='"+OLD_S+"';OBJECT='"+OLD_O+"'","SOURCE='"+S+"';OBJECT='"+O+"'")
  code=replace_once(code,"(ROOT/'src/linux_taus113_supplied_bytes_v1.hepta').read_bytes()","candidate_bytes")
  code=replace_once(code,".decode().strip()==SOURCE",".decode().strip()=='"+OLD_S+"'")
  code=replace_once(code,"            lib=ctypes.CDLL(str(so));f=lib.native_linux_taus113_supplied_bytes_v1","            preflight(so)\n            lib=ctypes.CDLL(str(so));f=lib.native_linux_taus113_supplied_bytes_v1")
  out=d/"host.json";sys.argv=[str(host),"--compiler",str(a.compiler),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):exec(compile(code,str(host),"exec"),{"__file__":str(host),"__name__":"__main__","candidate_bytes":raw,"preflight":preflight})
  actual=json.loads(out.read_bytes())
  for k in ("exact_byte_body_sha256","exact_step_sha256","generated_bytes","actual_guard","guard_source_sha256","guard_consumer_sha256","original_host_adapter_sha256","original_profiles","rows","native_calls","original_C_calls","partial_tail_rows","transcript_sha256","malformed_no_write"):assert actual[k]==before[k],k
  assert actual["wrong_tail_compiled"]["actual"]==before["wrong_tail_compiled"]["actual"] and actual["wrong_tail_compiled"]["expected"]==before["wrong_tail_compiled"]["expected"]
  # Exact existing actual BE C target reference, replacing only object/source and
  # checking strict before the ordinary host projection call.
  be=ROOT/"tests/linux_taus113_supplied_bytes_be_reference_v1.py";code2=be.read_text();assert sha(code2.encode())=="fdccefbcdc8a650f74d8b70b62813ceb9209173ce56f0aff74360c50a45221eb"
  code2=replace_once(code2,"(ROOT/'src/linux_taus113_supplied_bytes_v1.hepta').read_bytes()","candidate_bytes").replace(OLD_S,S).replace(OLD_O,O)
  code2=replace_once(code2,"        l=ctypes.CDLL(str(d/'native.so'))","        preflight(d/'native.so')\n        l=ctypes.CDLL(str(d/'native.so'))")
  out=d/"be.json";sys.argv=[str(be),"--compiler",str(a.compiler),"--sparc-root",str(a.sparc_root),"--qemu-sparc",str(a.qemu_sparc),"--qemu-sparc64",str(a.qemu_sparc64),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):exec(compile(code2,str(be),"exec"),{"__file__":str(be),"__name__":"__main__","candidate_bytes":raw,"preflight":preflight})
  actual_be=json.loads(out.read_bytes())
  for k in ("actual_BE_original_profiles","rows_per_positive_profile","original_C_positive_calls","generated_bytes_per_profile","partial_tail_rows","native_calls","input_and_expected_sha256","embedded_byte_count"):assert actual_be[k]==before_be[k],k
  assert len(entries)==5 and actual["conservative_stack"]==entries[1]["strict"]
  report=dict(status="PASS_ANONYMOUS_WORD_PROJECTION",prior_host_receipt_sha256=BASE,prior_BE_receipt_sha256=BE,exact_recurrence_and_partial_body=True,initial_harness_history="Initial exact replacement marker also matched original C loader: assertion stopped before any candidate caller invocation; narrowed marker to native specific symbol only.",initial_compiler_failure=dict(source_sha256=sha(bad.read_bytes()),exit=fail.returncode,stdout_sha256=sha(fail.stdout)),preflight_before_entries=entries,original_host_replay=actual,original_BE_replay=actual_be,scope="Existing anonymous supplied numerical words and exact fixed four-byte LE/BE projections; original partial loop and numerical recurrence unchanged, no actual random source/entropy/security/system/kernel/production.",full_linux="HOLD")
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
