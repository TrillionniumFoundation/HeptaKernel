#!/usr/bin/env python3
"""Actual delta identity gate and deliberately wrong artifact controls."""
import argparse,importlib.util,json,hashlib
from pathlib import Path

def main():
 p=argparse.ArgumentParser()
 for s in ("repo","v14-a","v14-b","v16-a","v16-b","prior114-a","compat-large","remaining-scale","compat-remaining"):p.add_argument("--"+s,type=Path,required=True)
 a=p.parse_args();spec=importlib.util.spec_from_file_location("ledger_v2",a.repo/"tools/verify_linux_abi_value_export_ledger_v2.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 dirs=[a.compat_large,a.remaining_scale,a.compat_remaining]
 res=m.build(a.repo,a.v14_a,a.v14_b,a.v16_a,a.v16_b,dirs)
 expected=json.loads((a.repo/"compatibility/linux-abi-value-export-ledger-v2.json").read_bytes());assert res==expected
 tests={}
 def refuse(fn,why,name):
  try:fn()
  except ValueError as exc:
   assert why in str(exc),str(exc);tests[name]=str(exc)
  else:raise AssertionError(name)
 refuse(lambda:m.build(a.repo,a.v14_a,a.v14_b,a.prior114_a,a.v16_b,dirs),"v16 provider identity mismatch","wrong_prior_114_provider")
 refuse(lambda:m.build(a.repo,a.v14_a,a.v14_b,a.v16_a,a.v16_b,[dirs[2],dirs[1],dirs[0]]),"standalone object identity","wrong_same_name_standalone")
 refuse(lambda:m.build(a.repo,a.v14_a,a.v14_b,a.v16_a,a.v16_b,dirs[:2]),"standalone unit count","missing_standalone_scope")
 b=(json.dumps(res,indent=2,sort_keys=True)+"\n").encode()
 assert len(tests)==3
 print(json.dumps({"status":"PASS_ACTUAL_DELTA_LEDGER_AND_3_REFUSALS","ledger_sha256":hashlib.sha256(b).hexdigest(),"controls":tests,
 "joint_symbols":res["current_joint_symbols"],"joint_object_pairs":res["actual_joint_object_pairs"],"independent_total":res["independent_total"],"standalone_only_pairs":res["standalone_only_actual_object_pairs"],"dynamic_suites_reexecuted":0},indent=2,sort_keys=True))
if __name__=="__main__":main()
