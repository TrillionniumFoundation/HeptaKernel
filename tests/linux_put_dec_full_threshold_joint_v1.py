#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact three-object anonymous numeric scratch caller, strict before replay."""
import argparse,contextlib,io,json,sys,tempfile,shutil,os
from pathlib import Path
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA,elf_sections
import linux_put_dec_full_values_native_v1 as prior
import linux_priority_arrays_stack_v1 as stack
from linux_put_dec_reverse_threshold_v1 import S,O
BASE="073ebc6c7c0a147d15c7da19e9acad79e2c5eab02dd089ec816b98ee22243f25"
def main():
 p=argparse.ArgumentParser()
 for n in ("compiler","qemu-i386","report"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_put_dec_reverse_threshold_v1.hepta")
 a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and sha(a.candidate.read_bytes())==S
 assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+6*(1<<20) and os.statvfs(ROOT).f_favail>=70000
 b=(ROOT/"validation/native-linux-put-dec-full-v1-20261224/report.json").read_bytes();assert sha(b)==BASE;old=json.loads(b)
 rows=[dict(module=m,source=(ROOT/"src"/(m+".hepta")).read_bytes(),source_sha256=s,object_sha256=o) for m,s,o in prior.PINS]
 rows.append(dict(module=prior.SRC.stem,source=prior.SRC.read_bytes(),source_sha256=prior.S,object_sha256=prior.O))
 new=dict(module="linux_put_dec_reverse_threshold_v1",source=a.candidate.read_bytes(),source_sha256=S,object_sha256=O)
 old_obj=prior.native(a.compiler,rows[1]["source"]);new_obj=prior.native(a.compiler,new["source"]);assert (sha(old_obj),sha(new_obj))==(rows[1]["object_sha256"],O) and elf_sections(old_obj)[".hia.abi"][1]==elf_sections(new_obj)[".hia.abi"][1]
 stack.NAMES={"native_linux_put_dec_full_values_v1","native_linux_put_dec_helper4_values_v1","native_linux_div_u64_scalar_v1","native_linux_div_u64_remainder_scalar_v1","native_linux_put_dec_reverse_values_v1"}
 real=prior.build_graph;preflight=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for name,rr in (("old",rows),("threshold",[rows[0],new,rows[2]])):
   for rev in (False,True):
    order="reverse" if rev else "forward";q=d/name/order;q.mkdir(parents=True)
    _,g=real(a.compiler,rr[::-1] if rev else rr,q,5,3);s=stack.analyze(q/"ordinary-lib.so",5);assert s["engineering_pass"]==5
    if name=="old":
     ref=next(x for x in old["orders"] if x["order"]==order);assert g["linked_sha256"]==ref["graph"]["linked_sha256"] and s==ref["static_stack"]
    preflight.append(dict(provider=name,order=order,graph=g,strict=s))
  actual=[]
  def graph(comp,rr,q,expected_exports,expected_imports,mutated=None):
   assert expected_exports==5 and expected_imports==3
   replaced=[new if r["module"]==rows[1]["module"] else r for r in rr];assert sum(x is new for x in replaced)==1
   f,g=real(comp,replaced,q,5,3,mutated)
   s=stack.analyze(q/"ordinary-lib.so",5);assert s["engineering_pass"]==5
   if mutated is None:
    ref=next(x for x in preflight if x["provider"]=="threshold" and x["order"]==q.name)
    assert s==ref["strict"] and g==ref["graph"]
   actual.append(dict(order=q.name,graph=g,strict_before_entry=s));return f,g
  prior.build_graph=graph
  out=d/"replay.json";sys.argv=[sys.argv[0],"--compiler",str(a.compiler),"--qemu-i386",str(a.qemu_i386),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):prior.main()
  result=json.loads(out.read_bytes());assert len(actual)==3
  for k in ("profiles","actual_original_C_calls","native_actual_calls","invalid_no_write","original_excerpts_sha256","fixture_sha256","guard_source_sha256","source_sha256","object_sha256"):assert result[k]==old[k],k
  for x,y in zip(result["orders"],old["orders"]):
   for k in ("order","native_actual_calls","invalid_no_write","physical_tail_diff_rows","stream","actual_guard"):assert x[k]==y[k],k
  result["providers"]=[prior.PINS[0],[new["module"],S,O]]
  report=dict(status="PASS_ORDINARY_FULL_DECIMAL_THRESHOLD_GRAPH",prior_receipt_sha256=BASE,exact_caller_sha256=prior.S,exact_caller_object_sha256=prior.O,exact_provider_abi_sha256=sha(elf_sections(old_obj)[".hia.abi"][1]),preflight_all_orders=preflight,actual_strict_before_entry=actual,original_full_replay=result,scope="Existing exact anonymous numeric scratch three-object graph only. The caller's helper4 invokes reverse mode2 (unchanged algorithm), not mode0 optimized length. No caller speed claim, actual formatting, logs, system, kernel, or production selection.",full_linux="HOLD")
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
