#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind saved ordinary stat objects and sources to a completed runtime102."""
from pathlib import Path
import argparse, hashlib, json, sys
assert __debug__ and not sys.flags.optimize
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-report","runs","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();before=identity(a.runtime_report);r=json.loads(a.runtime_report.read_bytes())
    assert r["status"]=="BUILT" and r["native_linked_object_count"]==102
    inv=r["inventory_extension"];paths=inv["object_paths"];digests=inv["object_sha256"]
    assert len(paths)==len(set(paths))==len(digests)==102
    assert (inv["original_native_objects"],inv["added_native_objects"],inv["current_native_objects"])==(101,1,102)
    assert inv["original_inventory_preserved"] and inv["original_object_order_preserved"]
    objects=[identity(p) for p in paths];assert [x["sha256"] for x in objects]==digests
    baseline_id=r["baseline_report"];assert identity(baseline_id["path"])==baseline_id
    baseline=json.loads(Path(baseline_id["path"]).read_bytes())
    assert baseline["status"]=="BUILT" and baseline["native_linked_object_count"]==101
    assert baseline["native"]["object_paths"]==paths[:101]
    assert baseline["native"]["object_sha256"]==digests[:101]
    images={key:r["executable"][key] for key in ("linked","image")}
    for row in images.values():assert identity(row["path"])==row
    subjects={}
    for name,source in (("fstat","src/x86_vfs_fstat.hepta"),("path-stat","src/x86_vfs_path_stat.hepta"),("newfstatat","src/x86_vfs_newfstatat.hepta")):
        report_path=a.runs/name/"report.json";d=json.loads(report_path.read_bytes());assert d["status"]=="PASS"
        n=d["native"] if name=="fstat" else d["compiled_build"]["objects"]["path_stat" if name=="path-stat" else name]
        obj=identity(n["path"]);assert obj["sha256"]==n["object_sha256"]
        source_row=r["source_inputs"][source];assert identity(source_row["path"])==source_row
        assert source_row["sha256"]==n["source_sha256"] and baseline["source_inputs"][source]==source_row
        frozen=Path(r["output"])/"inputs"/source;assert identity(frozen)["sha256"]==source_row["sha256"]
        matches=[dict(index=i,**row) for i,row in enumerate(objects) if row["sha256"]==obj["sha256"]]
        subjects[name]=dict(component_report=identity(report_path),component_object=obj,source=source_row,
            candidate_source_snapshot=identity(frozen),exact_complete_object_matches=matches,
            complete_object_member_of_runtime=bool(matches),
            binding_scope="exact complete object plus source" if matches else "source identity only; no standalone-object execution credit for the image")
    assert identity(a.runtime_report)==before and identity(baseline_id["path"])==baseline_id
    for row in objects:assert identity(row["path"])==row
    result=dict(schema="heptakernel.vfs-stat-runtime102-binding.v1",status="BOUND",
        candidate_report=before,baseline_report=baseline_id,images=images,native_objects_checked=102,subjects=subjects,
        original_runtime_verifier_rerun=False,binding_only=True,candidate_source_and_object_identity_reread=True,
        new_native_calls=0,guest_executions=0,privileged_executions=0,
        default_runtime_adopted_by_this_batch=False,full_linux_acceptance="HOLD")
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open("x") as out:json.dump(result,out,sort_keys=True,indent=2);out.write("\n")
    print(json.dumps(dict(status="BOUND",output=str(a.output),
        exact_object_subjects=[n for n,v in subjects.items() if v["complete_object_member_of_runtime"]],
        source_only_subjects=[n for n,v in subjects.items() if not v["complete_object_member_of_runtime"]]),sort_keys=True))
if __name__=="__main__":main()
