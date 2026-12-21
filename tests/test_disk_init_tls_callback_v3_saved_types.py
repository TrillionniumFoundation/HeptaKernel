#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict integer-typed replay of frozen TLS callback v3 host records.

The original host execution and its source bindings remain unchanged. This
revision strengthens saved evidence parsing; it never executes a subject.
"""
from __future__ import annotations
import argparse,copy,gzip,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("strict replay requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import test_disk_init_tls_callback_v3_host as original
identity,sha=original.identity,original.sha
cases,predict,successful,transport_check=original.cases,original.predict,original.successful,original.transport_check
model,roots,OPERATIONS=original.model,original.roots,original.OPERATIONS
SCHEMA="heptakernel.disk-init-tls-callback-v3-saved-types.v2"

def strict_row(row):
 assert type(row) is dict
 assert type(row["result"]) is int
 assert type(row["scalar"]) is int
 assert type(row["lengths"]) is list and len(row["lengths"])==4
 assert all(type(value) is int for value in row["lengths"])

def replay(report):
 output=Path(report["output"]);seed=(output/"seed.bin").read_bytes();assert len(seed)==32
 campaign=cases(seed);pointers={};finished={};allocated=set();counts={name:0 for name in OPERATIONS}
 accepted=reused=failed=owner_changed_failures=0;backing=0
 with gzip.open(output/"calls.jsonl.gz","rt") as stream:
  for case,line in zip(campaign,stream,strict=True):
   row=json.loads(line)
   strict_row(row)
   for key in ("name","operation","scalar","previous","transport"):assert row[key]==case[key]
   assert row["lengths"]==list(case["lengths"]) and row["before"]==[r.hex() for r in case["before"]]
   assert len(row["pointers"])==4 and all(type(p) is int and p>0 for p in row["pointers"]) and len(set(row["pointers"]))==4
   status,after=predict(case["operation"],case["before"],case["lengths"],case["scalar"])
   assert row["result"]==status and row["after"]==[roots.Root.guarded(r).hex() for r in after]
   previous=case["previous"]
   if previous is None:assert not allocated.intersection(row["pointers"]);allocated.update(row["pointers"])
   else:
    assert row["pointers"]==pointers[previous];transport_check(finished[previous],case["before"],case["transport"]);reused+=1
   pointers[case["name"]]=row["pointers"];finished[case["name"]]=after
   counts[case["operation"]]+=1;accepted+=successful(case["operation"],status,after)
   failed+=model.word(after[3],16)==9
   owner_changed_failures+=case["operation"]=="route" and model.word(after[3],16)==9 and case["before"][3][640:1920]!=after[3][640:1920]
   backing+=sum(map(len,case["before"]))
 return dict(calls=len(campaign),calls_by_entry=counts,accepted=accepted,refused=len(campaign)-accepted,
  same_allocation_calls=reused,failed_state_observations=failed,
  data_only_provider_changes_retained_on_failure=owner_changed_failures,
  complete_backing_bytes=backing,complete_guard_bytes=len(campaign)*4*2*64,
  complete_records_replayed=len(campaign),real_privileged_provider_calls=0,guest_executions=0)

def negative_cases(report):
 with gzip.open(Path(report["output"])/"calls.jsonl.gz","rt") as stream:
  rows=[json.loads(line) for line in stream]
 controls=[]
 for field in ("result","scalar"):
  selected=next((i,row) for i,row in enumerate(rows) if row[field] in (0,1) and type(row[field]) is int)
  index,row=selected
  for kind in ("bool","float"):
   changed=copy.deepcopy(row);changed[field]=bool(row[field]) if kind=="bool" else float(row[field])
   assert changed[field]==row[field] and type(changed[field]) is not int
   controls.append(dict(name=field+"-"+kind,trace_index=index,field=field,
    ordinary_equality_would_accept=True,row=changed))
 for position in range(4):
  for kind in ("bool","float"):
   selected=next(((i,row) for i,row in enumerate(rows) if row["lengths"][position] in (0,1)),None)
   if kind=="float" or selected is None:selected=(0,rows[0])
   index,row=selected;changed=copy.deepcopy(row);value=row["lengths"][position]
   changed["lengths"][position]=bool(value) if kind=="bool" else float(value)
   controls.append(dict(name="length-"+str(position)+"-"+kind,trace_index=index,
    field="lengths",position=position,ordinary_equality_would_accept=changed["lengths"]==row["lengths"],row=changed))
 return controls

def reject_controls(controls):
 results=[]
 for control in controls:
  try:strict_row(control["row"])
  except AssertionError:results.append(dict(name=control["name"],refused=True))
  else:raise AssertionError(("invalid saved type accepted",control["name"]))
 assert len(results)==12
 return results

def inputs():
 return {str(path.relative_to(ROOT)):identity(path) for path in (Path(__file__),Path(original.__file__))}

def run(host_report,output):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 before=identity(host_report);host=json.loads(Path(host_report).read_bytes())
 original.verify(host)
 observed=replay(host);assert observed==host["observations"]
 controls=negative_cases(host);raw=(json.dumps(controls,sort_keys=True,indent=2)+"\n").encode()
 path=output/"integer-type-negative-controls.json";path.write_bytes(raw)
 result=dict(schema=SCHEMA,status="PASS",output=str(output),host_report=before,source_inputs=inputs(),
  strict_replay=observed,negative_controls=identity(path),negative_results=reject_controls(controls),
  negative_controls_count=12,new_subject_calls=0,new_guest_executions=0,
  original_host_report_and_trace_preserved=True,full_linux_acceptance="HOLD")
 assert identity(host_report)==before
 (output/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 return result

def verify(report):
 assert report["schema"]==SCHEMA and report["status"]=="PASS" and inputs()==report["source_inputs"]
 assert report["host_report"]==identity(report["host_report"]["path"])
 host=json.loads(Path(report["host_report"]["path"]).read_bytes());original.verify(host)
 assert replay(host)==report["strict_replay"]==host["observations"]
 row=report["negative_controls"];assert identity(row["path"])==row
 controls=json.loads(Path(row["path"]).read_bytes());assert controls==negative_cases(host)
 assert reject_controls(controls)==report["negative_results"]
 assert report["negative_controls_count"]==12 and type(report["negative_controls_count"]) is int
 assert report["new_subject_calls"]==report["new_guest_executions"]==0
 assert report["original_host_report_and_trace_preserved"] is True and report["full_linux_acceptance"]=="HOLD"
 return report

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--host-report",type=Path)
 p.add_argument("--output",type=Path);p.add_argument("--verify",type=Path);a=p.parse_args()
 if a.verify:report=verify(json.loads(a.verify.read_bytes()))
 else:
  assert a.host_report and a.output;report=run(a.host_report,a.output)
 print(json.dumps(dict(status=report["status"],complete_records_replayed=report["strict_replay"]["calls"],
  negative_controls=report["negative_controls_count"],new_subject_calls=0),sort_keys=True))
if __name__=="__main__":main()
