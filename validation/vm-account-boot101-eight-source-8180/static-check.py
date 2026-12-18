#!/usr/bin/env python3
"""Static source/JSON checks only; no candidate imports or calls."""
import ast, hashlib, json
from pathlib import Path
root=Path("/tmp/heptakernel-8180-boot-eight-source")
base=json.loads((root/"baselines.json").read_text())
rows=json.loads((root/"candidate-artifacts.json").read_text())
def identity(raw):
    if isinstance(raw,str): raw=raw.encode()
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def constants(raw):
    values={}
    for node in ast.parse(raw).body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            try: values[node.targets[0].id]=ast.literal_eval(node.value)
            except (ValueError,TypeError): pass
    return values
b=constants(rows["builder"]["raw"]); c=constants(rows["context"]["raw"])
assert b["ACTUAL_BINDING"] is c["ACTUAL_BINDING"] is None
fixed=b["FIXED_INPUTS"]
assert fixed==constants(base["builder"]["raw"])["FIXED_INPUTS"] and len(fixed)==18
labels=b["REPLACEMENT_LABELS"]; prefix=b["EIGHT_PREFIX"]
paths=set(fixed)|{prefix+"/prerequisites/component-stack-report.json",prefix+"/prerequisites/component-stack-review.json"}
paths|={prefix+"/prerequisites/replacement-objects/"+label+".o" for label in labels}
paths|={b["ENTRY"],b["BOUND_TEMPLATE"],b["WORKFLOW"]}
assert len(paths)==b["SOURCE_COUNT"]==31
wf=rows["workflow"]["raw"]
push=[x[len("      - "):] for x in wf.splitlines() if x.startswith("      - ") and not x.startswith("      - name:")]
sparse=[x[len("            /"):] for x in wf.splitlines() if x.startswith("            /")]
assert set(push)==set(sparse)==paths and len(push)==len(sparse)==31
assert b["RAW_FILE_COUNT"]==c["RAW_FILE_COUNT"]==175 and b["PHYSICAL_FILE_COUNT"]==197
assert sum([32,7,64,35,1,3,24,4,3])+2==175
assert 175+9*2+2+2==197
contract=json.loads(rows["output_contract"]["raw"]); planned=contract["native_object_paths"]
assert len(planned)==100 and [r["index"] for r in planned]==list(range(100))
assert {r["label"] for r in planned if r["identity"] is None}==set(labels)
assert all(r["mode"]==0o600 for r in planned)
old={r["label"]:r for r in base["output_contract"]["value"]["native_object_paths"]}
for r in planned:
    if r["label"] in labels:
        assert r["historical_parent_identity"]==old[r["label"]]["identity"]
        assert {k:v for k,v in r.items() if k not in ("identity","historical_parent_identity","identity_from")}=={k:v for k,v in old[r["label"]].items() if k!="identity"}
    else: assert r==old[r["label"]]
assert len([r for r in planned if r["identity"] is not None])==92
assert c["OUTPUT_CONTRACT"]==dict(path=rows["output_contract"]["path"],**identity(rows["output_contract"]["raw"]))
assert contract["producers"]["collector"]==dict(path=rows["builder"]["path"],**identity(rows["builder"]["raw"]))
assert contract["producers"]["workflow"]==dict(path=rows["workflow"]["path"],**identity(rows["workflow"]["raw"]))
assert b["COMPONENT_DRIVER"]==c["COMPONENT_DRIVER"]==base["driver"]["id"]
assert c["HELPER_SOURCES"]==constants(base["context"]["raw"])["HELPER_SOURCES"]
assert c["ORIGIN_INPUTS"]==constants(base["context"]["raw"])["ORIGIN_INPUTS"]
for name,row in rows.items():
    assert identity(row["raw"])=={k:row[k] for k in ("bytes","sha256","git_blob")}
    assert (root/"candidate"/row["path"]).read_bytes()==row["raw"].encode()
relation=json.loads(rows["source_relation"]["raw"])
for name in ("builder","context","workflow"):
    value=base[name]["raw"]
    for change in relation[name]["changes"]:
        assert value.count(change["before"])==1
        value=value.replace(change["before"],change["after"],1)
    assert value==rows[name]["raw"]
    for change in reversed(relation[name]["changes"]):
        assert value.count(change["after"])==1
        value=value.replace(change["after"],change["before"],1)
    assert value==base[name]["raw"]
assert relation["output_contract"]["before_text"]==base["output_contract"]["raw"]
assert relation["output_contract"]["after_text"]==rows["output_contract"]["raw"]
report=dict(
 schema="heptakernel.vm-account-boot101-eight-static-data-check.v1",
 status="STATIC_TEXT_AND_DATA_CHECK_PASS",source_checkpoint=base["checkpoint"],
 source_files={name:{k:v for k,v in row.items() if k!="raw"} for name,row in rows.items()},
 whole_inverse_verified_by_recorded_derivation=True,
 workflow_push_sparse_and_source_paths_equal=True,
 runtime_source_roles=31,unchanged_fixed_source_roles=18,future_qualified_report_roles=2,
 additional_complete_object_inputs=8,own_active_source_aliases=3,
 original_saved_files=175,physical_output_files=197,
 direct_groups=[32,7,64,35,1,3,24,4,3],outer_packet_files=20,
 native_contract_rows=100,retained_parent_plus_seed_fixed_rows=92,future_replacement_identity_rows=8,
 actual_binding_none_in_both_sources=True,original_helper_sources_unchanged=True,
 historical_origin_pins_unchanged=True,candidate_imports=0,candidate_function_calls=0,
 compiler_linker_objdump_Analyzer_native_guest_calls=0,
 actual_component_report=None,actual_boot101=None,actual_whole_budget=None)
(root/"static-check-report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(dict(status=report["status"],report=identity((root/"static-check-report.json").read_bytes()),
                     runtime_roles=31,saved=175,physical=197,candidate_calls=0),sort_keys=True))

