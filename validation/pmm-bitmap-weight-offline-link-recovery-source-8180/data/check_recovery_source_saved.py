#!/usr/bin/env python3
"""Read-only recovery admission and source checks; no prepare/main/process helper is selected."""
import ast
import hashlib
import json
from pathlib import Path

HERE=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-actual-01")
OLD=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-01")
EXPECTED_SOURCE="712bc54b169727c330cdcf7433de50b28529a0e5"
EXPECTED_CONFIG="ba613699fe44dc7d0ee0dab9405a7a71a18093fc"
EXPECTED_PREPARER="008d4485350f9f3962749cbb6ebcb925b419489c"
NAMES={"need","identity","parse_elf","dynamic_dependencies","elf","metadata","object_record","signature",
       "align","strict_elf","relocation_rows","admit_objects","planned_layout","patched_sections",
       "program_headers","verify_image","safe_relative","read_pinned","canonical_directory","inventory",
       "checked_budget","unchanged_original_attempt","admit_saved_first"}

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def main():
    source=HERE/"source/observe_four_remaining_links.py.in"
    raw=source.read_bytes()
    assert identity(raw)["git_blob"]==EXPECTED_SOURCE
    cfg_raw=(HERE/"source/recovery-config.json").read_bytes()
    assert identity(cfg_raw)["git_blob"]==EXPECTED_CONFIG
    cfg=json.loads(cfg_raw)
    preparer=(HERE/"source/prepare_four_remaining_links.py.in").read_bytes()
    assert identity(preparer)["git_blob"]==EXPECTED_PREPARER
    ast.parse(preparer)
    tree=ast.parse(raw)
    selected=[n for n in tree.body if isinstance(n,(ast.Import,ast.ImportFrom))
              or isinstance(n,ast.Assign) and any(isinstance(t,ast.Name)
                 and t.id in ("PROFILE","LIBRARY_IDS","MAX_ALL","MAX_FILE","FINAL_RESERVE") for t in n.targets)
              or isinstance(n,ast.FunctionDef) and n.name in NAMES]
    assert {n.name for n in selected if isinstance(n,ast.FunctionDef)}==NAMES
    ns={"__name__":"recovery_saved_data_only"}
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(source),"exec"),ns)
    ns["CONFIG"]=cfg
    before=ns["inventory"](OLD,hash_bytes=True)
    target=Path(cfg["roots"]["task"])
    assert not target.exists()
    parsed,typed=ns["admit_objects"]({p:(OLD/"work"/p).read_bytes() for p in cfg["objects"]},cfg)
    binding,carried=ns["admit_saved_first"](parsed)
    assert binding["relocations"]==499 and binding["whole_metadata"]==cfg["whole_metadata"]
    assert carried["original_status"]=="FAIL" and carried["original_ld_calls"]==1 and carried["replayed"] is False
    changes=[]
    def mutate(label,fn):
        modified=json.loads(cfg_raw)
        fn(modified)
        ns["CONFIG"]=modified
        message=None
        try:ns["admit_saved_first"](parsed)
        except ValueError as e:message=str(e)
        assert message is not None,label
        changes.append({"case":label,"rejected":True,"error":message})
    mutate("wrong_prior_source",lambda c:c["original_attempt"]["source"].update(git_blob="0"*40))
    mutate("wrong_saved_image",lambda c:c["original_attempt"]["image"].update(sha256="0"*64))
    mutate("different_prior_failure",lambda c:c["original_attempt"].update(sole_failure="unrelated failure"))
    mutate("missing_original_member",lambda c:c["original_attempt"]["complete_inventory"].pop("output/report.json"))
    mutate("reordered_remaining_commands",lambda c:c["recovery_commands"].reverse())
    mutate("changed_original_argv",lambda c:c["commands"][1]["logical_argv"].append("--version"))
    ns["CONFIG"]=cfg
    budget=ns["checked_budget"](complete=True)
    pending=sum(x["identity"]["bytes"] for x in cfg["files"].values())+len(raw)+len(cfg_raw)
    staged=ns["checked_budget"](pending)
    assert ns["inventory"](OLD,hash_bytes=True)==before and not target.exists()
    base=(OLD/"source/observe.py").read_bytes()
    base_nodes={n.name:ast.get_source_segment(base.decode(),n) for n in ast.parse(base).body if isinstance(n,ast.FunctionDef)}
    nodes={n.name:ast.get_source_segment(raw.decode(),n) for n in tree.body if isinstance(n,ast.FunctionDef)}
    changed=sorted(n for n in base_nodes if base_nodes[n]!=nodes[n])
    assert changed==["main","run_link","unchanged_inputs","verify_image"]
    assert set(nodes)-set(base_nodes)=={"unchanged_original_attempt","admit_saved_first"}
    original12=["need","identity","parse_elf","dynamic_dependencies","elf","metadata","object_record","signature",
                "owned_child_pids","begin_child_ownership","close_owned_descendants","wrapper_stop_signal"]
    assert all(nodes[n]==base_nodes[n] for n in original12)
    result={"schema":"heptakernel.pmm-weight-four-recovery-readonly-source-check.v1",
            "status":"READONLY_PRIOR_ADMISSION_AND_SOURCE_CHECK_PASS",
            "source":identity(raw),"config":identity(cfg_raw),"preparer":identity(preparer),
            "old_source":identity(base),"changed_original_definitions":changed,
            "all_12_original_functions_exact":True,"original_first_still_FAIL":True,
            "saved_first_image_binding":identity((json.dumps(binding,sort_keys=True,indent=2)+"\n").encode()),
            "original_66_files_unchanged":True,"remaining_four_root_absent":True,
            "negative_controls":changes,"initial_whole_budget":budget,
            "whole_budget_reserving_new55_plus_source_config":staged,
            "preparer_invocations":0,"linker_calls":0,"compiler_calls":0,"native_calls":0,"guest_calls":0}
    out=HERE/"data/recovery-source-check.json"
    assert not out.exists()
    out.write_bytes((json.dumps(result,sort_keys=True,indent=2)+"\n").encode())
    print(json.dumps({"status":result["status"],"report":identity(out.read_bytes()),
                      "rejected_controls":len(changes),"subject_calls":0},sort_keys=True))

if __name__=="__main__":main()
