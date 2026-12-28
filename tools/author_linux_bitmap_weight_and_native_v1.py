#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-file derivations and exact original inputs for the WeightAnd native entry."""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import stat
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("WeightAnd provenance requires assertions")
ROOT=Path(__file__).resolve().parents[1]
FIXTURE="tests/fixtures/linux_bitmap_weight_and_native_v1/"
MANIFEST=FIXTURE+"frozen-source63.json"
MANIFEST_SHA256="3498d1b8c33fdea54306d6b36b81942fbc9406f598f60085befec7496b87764f"
PLAN=FIXTURE+"source-derivation.json"
PLAN_SHA256="6fe0d32583ce021c136b9b586725a3336bcf1c7a6269e664662def2ab9ca3146"
OWN_PATHS=(
 "tests/linux_bitmap_weight_and_native_cases_v1.py",
 "tests/test_linux_bitmap_weight_and_native_cases_v1.py",
 "tests/linux_bitmap_weight_and_native_v1.py",
 "tools/author_linux_bitmap_weight_and_native_v1.py",
 "tools/linux_bitmap_weight_and_native_v1.mk",MANIFEST,PLAN)
PARENTS=(
 "tests/linux_bitmap_predicates_native_cases.py",
 "tests/linux_bitmap_bitremap_native_v1.py")
SCHEMA="heptakernel.bitmap-weight-and-native-source.v1"
def identity(raw):
 assert type(raw) is bytes
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
   git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest())
def read(root,name):
 assert type(name) is str and name and Path(name).as_posix()==name
 relative=Path(name)
 assert not relative.is_absolute() and ".." not in relative.parts
 root=Path(root)
 assert root.is_absolute() and root.resolve(strict=True)==root and root.is_dir()
 path=root/relative
 assert path.resolve(strict=True)==path
 before=path.lstat()
 assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
 raw=path.read_bytes();after=path.lstat()
 for key in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns"):
  assert getattr(before,key)==getattr(after,key)
 assert len(raw)==before.st_size
 return raw,stat.S_IMODE(before.st_mode)
def checked(root,pin):
 assert type(pin) is dict and set(pin)=={"path","bytes","sha256","git_blob","mode"}
 assert type(pin["bytes"]) is int and pin["bytes"]>=0 and type(pin["mode"]) is int and pin["mode"]==0o644
 raw,mode=read(root,pin["path"])
 assert mode==pin["mode"] and identity(raw)=={k:pin[k] for k in ("bytes","sha256","git_blob")}
 return raw
def strict_json(raw):
 def pairs(items):
  value={}
  for key,item in items:
   assert key not in value,"duplicate JSON key";value[key]=item
  return value
 def reject(value):raise AssertionError("noninteger JSON token")
 return json.loads(raw,object_pairs_hook=pairs,parse_float=reject,parse_constant=reject)
def frozen_sources(root=ROOT):
 raw,mode=read(root,MANIFEST)
 assert mode==0o644 and hashlib.sha256(raw).hexdigest()==MANIFEST_SHA256
 pins=strict_json(raw)
 assert type(pins) is list and len(pins)==63 and len({p["path"] for p in pins})==63
 assert [p["path"] for p in pins]==sorted(p["path"] for p in pins)
 assert sum(p["bytes"] for p in pins)==1969002
 for pin in pins:checked(root,pin)
 return pins
def derive(parent,recipe):
 assert type(parent) is bytes and type(recipe) is dict
 assert identity(parent)=={k:recipe["parent"][k] for k in ("bytes","sha256","git_blob")}
 body=parent.decode("utf-8")
 assert type(recipe["edits"]) is list and recipe["edits"]
 for step in recipe["edits"]:
  assert set(step)=={"before","after","count","input","output"}
  before,after,count=step["before"],step["after"],step["count"]
  assert type(before) is str and type(after) is str and before and after and before!=after
  assert type(count) is int and count>0 and body.count(before)==count
  assert identity(body.encode())==step["input"]
  body=body.replace(before,after)
  assert identity(body.encode())==step["output"]
 result=body.encode()
 assert identity(result)=={k:recipe["derived"][k] for k in ("bytes","sha256","git_blob")}
 for step in reversed(recipe["edits"]):
  assert body.count(step["after"])==step["count"]
  body=body.replace(step["after"],step["before"])
 assert body.encode()==parent,"complete parent inverse"
 return result
def whole_nodes(raw,node_type):
 source=raw.decode();lines=source.splitlines(keepends=True)
 result={}
 for node in ast.parse(source).body:
  if isinstance(node,node_type):
   first=min([node.lineno]+[d.lineno for d in getattr(node,"decorator_list",[])])
   result[node.name]="".join(lines[first-1:node.end_lineno]).encode()
 return result
def check(root=ROOT):
 root=Path(root);pins=frozen_sources(root)
 raw,mode=read(root,PLAN)
 assert mode==0o644 and hashlib.sha256(raw).hexdigest()==PLAN_SHA256
 plan=strict_json(raw)
 assert plan["schema"]==SCHEMA+".derivations" and plan["frozen_source63_sha256"]==MANIFEST_SHA256
 assert [r["name"] for r in plan["recipes"]]==["adapter","runner"]
 checks=[]
 before={}
 for row in plan["recipes"]:
  parent=checked(root,row["parent"]);current=checked(root,row["derived"])
  assert derive(parent,row)==current
  before[row["parent"]["path"]]=parent;before[row["derived"]["path"]]=current
  old,new=whole_nodes(parent,ast.FunctionDef),whole_nodes(current,ast.FunctionDef)
  if row["name"]=="adapter":
   assert set(new)==set(old)|{"integration_data_paths"}
   assert old["_checked_pin"]==new["_checked_pin"]
   retained=["_checked_pin"]
  else:
   assert set(new)==set(old)
   retained=sorted(set(old)-{"source_paths","campaign_alignments"})
   for name in retained:assert old[name]==new[name],name
   old_classes,new_classes=whole_nodes(parent,ast.ClassDef),whole_nodes(current,ast.ClassDef)
   assert old_classes==new_classes and set(old_classes)=={"GuardedRoot"}
   for name in ("build","run_host","verify_host","loaded_exports","validate_observation","no_execution"):
    assert name in retained
  checks.append(dict(name=row["name"],parent=row["parent"],derived=row["derived"],
   replacements=len(row["edits"]),complete_forward_and_reverse=True,
   retained_complete_functions=retained,retained_complete_function_count=len(retained)))
 for name,data in before.items():assert read(root,name)[0]==data
 for name in OWN_PATHS:
  _,mode=read(root,name);assert mode==0o644
 return dict(schema=SCHEMA,status="SOURCE_DERIVATION_PASS",original_source_files=63,
  original_source_bytes=1969002,original_source_manifest_sha256=MANIFEST_SHA256,
  complete_original_source_bytes_modes_preserved=True,derivations=checks,
  original_source_abi_qualification_fields_unchanged=True,
  compiler_invocations=0,native_subject_calls=0,guest_executions=0,
  full_linux_acceptance="HOLD")
def source_paths(root=ROOT):
 root=Path(root);check(root)
 return {root/name for name in OWN_PATHS+PARENTS}
def main():
 import argparse
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--root",type=Path,default=ROOT)
 p.add_argument("--output",type=Path)
 a=p.parse_args();report=check(a.root)
 text=json.dumps(report,sort_keys=True,indent=2)+"\n"
 if a.output is not None:
  assert a.output.is_absolute() and not a.output.exists()
  with a.output.open("x") as stream:stream.write(text)
 print(json.dumps({k:report[k] for k in ("schema","status","original_source_files","compiler_invocations","native_subject_calls","guest_executions")},sort_keys=True))
if __name__=="__main__":main()
