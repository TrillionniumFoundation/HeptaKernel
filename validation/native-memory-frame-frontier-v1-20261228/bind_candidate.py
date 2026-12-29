#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the completed ordinary memory/frame observations to retained runtime102 objects."""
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
    objects=[identity(path) for path in paths]
    assert [x["sha256"] for x in objects]==digests
    baseline_id=r["baseline_report"];assert identity(baseline_id["path"])==baseline_id
    base=json.loads(Path(baseline_id["path"]).read_bytes())
    assert base["status"]=="BUILT" and base["native_linked_object_count"]==101
    assert base["native"]["object_paths"]==paths[:101] and base["native"]["object_sha256"]==digests[:101]
    images={key:r["executable"][key] for key in ("linked","image")}
    for row in images.values():assert identity(row["path"])==row
    def bind_object(row):
        obj=identity(row["path"]);assert obj["sha256"]==row["object_sha256"]
        matches=[dict(index=i,**entry) for i,entry in enumerate(objects) if entry["sha256"]==obj["sha256"]]
        return dict(component_object=obj,source_sha256=row["source_sha256"],
                    exact_complete_object_matches=matches,complete_object_member_of_runtime=bool(matches))
    subjects={}
    for name in ("memory-admit","memory-start","frame-bridge"):
        host_path=a.runs/name/"host/report.json";host=json.loads(host_path.read_bytes())
        assert host["status"]=="PASS" and host["runtime_qualified"] is False and host["full_linux_acceptance"]=="HOLD"
        if name=="frame-bridge":
            assert host["runtime_report"]==baseline_id and host["actual_cpl3_entries"]==0
            assert host["native_frame_bridge"]==base["native"]["frame_bridge"]
            assert host["native_graph"]==base["native"]["ordinary_graph"]["linked"]
            caller=host["native_frame_bridge"]["native"]
            providers={}
            graph=identity(host["native_graph"]["path"])
            assert graph["sha256"]==host["native_graph"]["shared_sha256"]
            native_id=None
        else:
            native_id=host["native_report"];assert identity(native_id["path"])==native_id
            native=json.loads(Path(native_id["path"]).read_bytes())
            assert native["status"]=="COMPILED" and native["native_object_count"]==5
            caller=native["caller"]
            providers={symbol:bind_object(row) for symbol,row in native["providers"].items()}
            graph=native["shared_library"];assert identity(graph["path"])==graph
        own=bind_object(caller)
        source_matches=[(relative,row) for relative,row in r["source_inputs"].items() if row["sha256"]==caller["source_sha256"]]
        assert len(source_matches)==1,(name,source_matches)
        relative,source=source_matches[0]
        assert identity(source["path"])==source and base["source_inputs"][relative]==source
        frozen=Path(r["output"])/"inputs"/relative
        assert identity(frozen)["sha256"]==source["sha256"]
        subjects[name]=dict(component_report=identity(host_path),native_report=native_id,ordinary_graph=graph,
            source_relative=relative,source=source,candidate_source_snapshot=identity(frozen),
            caller=own,original_providers=providers,
            binding_scope="complete caller/provider object identity plus source; host buffer observations only",
            actual_candidate_image_executions_by_this_batch=0)
    assert identity(a.runtime_report)==before and identity(baseline_id["path"])==baseline_id
    for row in objects:assert identity(row["path"])==row
    result=dict(schema="heptakernel.memory-frame-runtime102-binding.v1",status="BOUND",
        candidate_report=before,baseline_report=baseline_id,images=images,native_objects_checked=102,
        candidate_objects=objects,subjects=subjects,
        original_runtime_verifier_rerun=False,binding_only=True,candidate_source_and_object_identity_reread=True,
        new_native_calls=0,guest_executions=0,privileged_executions=0,
        default_runtime_adopted_by_this_batch=False,full_linux_acceptance="HOLD")
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open("x") as out:json.dump(result,out,sort_keys=True,indent=2);out.write("\n")
    print(json.dumps(dict(status="BOUND",output=str(a.output),subjects={name:dict(
        caller_indexes=[x["index"] for x in row["caller"]["exact_complete_object_matches"]],
        provider_indexes={symbol:[x["index"] for x in entry["exact_complete_object_matches"]]
                          for symbol,entry in row["original_providers"].items()},
        source=row["source_relative"]) for name,row in subjects.items()}),sort_keys=True))

if __name__=="__main__":main()
