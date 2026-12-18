#!/usr/bin/env python3
"""Final frozen source relation and request checks; data reads only."""
from pathlib import Path
import ast, hashlib, json
R=Path("/workspace/scratch/8180d1087e74/pmm-offline-independent-review-01")
P=Path("/workspace/scratch/8180d1087e74/pmm-weight-offline-link-source-01")

def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}

def defs(b):
    s=b.decode()
    lines=s.splitlines(keepends=True)
    return {n.name:"".join(lines[n.lineno-1:n.end_lineno]) for n in ast.parse(s).body if isinstance(n,ast.FunctionDef)}

refs={
"final_observer.py.txt":"554695cdc901bddb4bcedfcc82bfa145cfabfe38",
"final_preparer.py.txt":"8bb29e26cee8da15768108122a405098bc06da0d",
"final_relation.json":"a5c9b25be749c164a7cb5e3bfc4fc15df294f65b",
"final_plan.json":"d8dd97b9b5237211572a50ebbe3ae451cdb7f08d",
"final_request.json":"4926e3c7f023027d47e5b0ecfe28ee8a69351827",
"final_contract.json":"c8e14db1d1f2596e6fcfc9bc78f9ee83a97625c0",
"final_hydration.json":"1a6282dc1d0f6ffa5ec03dbf67e2745a96918286",
"configuration.json":"b2d4fc2a6abcbaa3f200dff373766b518e440e8d"}
readback={}
raw={}
for name,blob in refs.items():
    raw[name]=(R/name).read_bytes()
    readback[name]=identity(raw[name])
    assert readback[name]["git_blob"]==blob
old=(R/"observer.py.txt").read_bytes()
new=raw["final_observer.py.txt"]
old_pre=(R/"final-preparer.py.txt").read_bytes()
new_pre=raw["final_preparer.py.txt"]
relation=json.loads(raw["final_relation.json"])
request=json.loads(raw["final_request.json"])
plan=json.loads(raw["final_plan.json"])
contract=json.loads(raw["final_contract.json"])
hydration=json.loads(raw["final_hydration.json"])
cfg=json.loads(raw["configuration.json"])
olddefs=defs(old)
newdefs=defs(new)
assert set(olddefs)==set(newdefs)
changed=[n for n in olddefs if olddefs[n]!=newdefs[n]]
assert changed==["verify_image"]
revision=relation["new_output_gate_one_complete_function_inverse"]
assert identity(old)==revision["original"] and identity(new)==revision["candidate"]
assert revision["original_definition"]==olddefs["verify_image"]
assert revision["candidate_definition"]==newdefs["verify_image"]
assert new.decode().count(revision["candidate_definition"])==1
assert new.decode().replace(revision["candidate_definition"],revision["original_definition"],1)==old.decode()
pin=relation["preparer_pin_change"]
assert identity(old_pre)==pin["original"] and identity(new_pre)==pin["candidate"]
assert new_pre.decode().count(pin["candidate_literal"])==1
assert new_pre.decode().replace(pin["candidate_literal"],pin["original_literal"],1)==old_pre.decode()
assert relation["preparation_selected_functions"]==["need","identity","inventory","checked_budget","read_pinned","safe_relative","canonical_directory","save_new","save_json"]
for name in relation["data_check_scope"]["all14_data_helper_definitions_unchanged"]:
    assert olddefs[name]==newdefs[name]
preserved=[]
all_old={}
for fn in ("original-driver.py.txt","original-elf.py.txt","original-metadata.py.txt","original-ownership.py.txt"):
    b=(P/"inputs"/fn).read_bytes()
    all_old[identity(b)["git_blob"]]=defs(b)
for row in relation["unchanged_complete_original_definitions"]:
    name=row["name"]
    assert row["candidate_definition"]==newdefs[name]
    assert row["original_definition"]==all_old[row["original_source"]["git_blob"]][name]
    assert row["candidate_definition"]==row["original_definition"]
    assert identity(row["candidate_definition"].encode())==row["definition_identity"]
    preserved.append(name)
assert len(preserved)==12
for doc in (relation,request,plan,contract):
    for key,file in (("source","final_observer.py.txt"),("preparer","final_preparer.py.txt"),("configuration","configuration.json")):
        assert {k:doc[key][k] for k in ("bytes","sha256","git_blob")}==readback[file]
assert request["commands"]==plan["commands"] and len(request["commands"])==5
task=cfg["roots"]["task"]
prefix=[task+"/tools/libs/ld-linux-x86-64.so.2","--inhibit-cache","--glibc-hwcaps-mask","","--library-path",task+"/tools/libs",task+"/tools/ld.bfd"]
env={"PATH":"","LC_ALL":"C","LANG":"C","TZ":"UTC"}
for frozen, command in zip(cfg["commands"],request["commands"],strict=True):
    assert command["variant"]==frozen["variant"]
    assert command["argv"]==prefix+frozen["logical_argv"][1:]
    assert command["cwd"]==task+"/work" and command["environment"]==env
    assert command["produced_image"]=="work/"+frozen["target"]
    assert command["produced_map"]=="work/"+frozen["map"]
    assert command["expected_image_mode"]==0o700 and command["expected_map_mode"]==0o600
    assert command["expected_objects"]==len(frozen["objects"])
    assert command["expected_relocations"]==frozen["relocations"]
assert request["observer"]==plan["observer"]
source_pin={"HEPTAKERNEL_OFFLINE_LINK_SOURCE_BYTES":str(identity(new)["bytes"]),
            "HEPTAKERNEL_OFFLINE_LINK_SOURCE_SHA256":identity(new)["sha256"],
            "HEPTAKERNEL_OFFLINE_LINK_SOURCE_GIT_BLOB":identity(new)["git_blob"]}
assert request["observer"]["environment"]==env|source_pin
assert request["observer"]["argv"]==["/usr/bin/python3","-I","-S","-B",task+"/source/observe.py"]
assert request["observer"]["cwd"]==task
assert request["time_boundary"]==plan["time_boundary"]
assert request["time_boundary"]["whole_observer_seconds"]==600
assert request["time_boundary"]["per_ld_seconds"]==60
assert request["time_boundary"]["work_cutoff_from_main_start_seconds"]==585
assert request["time_boundary"]["ownership_cleanup_seconds_at_most"]==10
assert request["actual_session"] is None and request["actual_terminal"] is None
assert all(v==0 for v in request["forbidden_operations"].values())
assert request["maximum_invocations"]==5
hydrated=[]
for row in hydration["files"]:
    b=(P/row["local"]).read_bytes()
    assert identity(b)==row["identity"]
    hydrated.append({"local":row["local"],"identity":identity(b)})
calls=[n for n in ast.walk(ast.parse(new)) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
       and isinstance(n.func.value,ast.Name) and n.func.value.id=="subprocess"]
assert len(calls)==1 and calls[0].func.attr=="Popen"
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in ("exec","eval")
               for n in ast.walk(ast.parse(new)))
out={"schema":"heptakernel.pmm-offline-final-source-request-independent-check.v1",
     "status":"FINAL_SOURCE_RELATION_AND_REQUEST_STATIC_PASS",
     "readback":readback,"only_changed_observer_function":changed,
     "complete_inverse_to_reviewed_observer":True,"preparer_only_observer_pin_changed":True,
     "unchanged_original_functions":preserved,"unchanged_data_helpers":14,
     "exact_command_argv_cwd_environment_and_output_paths":5,
     "fixed_hydration_files_checked":hydrated,
     "subprocess_call_sites":1,"subprocess_kind":"Popen",
     "new_output_assertions_reviewed":["exact allocated output section set",
         "nonallocated SHT_SYMTAB and SHT_STRTAB types/links/index",
         "two PT_LOAD extents exactly equal fixed script regions"],
     "data_evidence":{"independent_report":"944c6a7d2aa4ffdefeefad5af8aa811bd7d7e88a",
         "independent_equations":"989420bbdf55e2372317cf11816a4bdd2484a8fd",
         "original_data_report":"aac264833115518f13c11bd71b3f26ec1c05bcad"},
     "subject_calls":0,"observer_functions_executed":0,"actual_images":None,
     "limitations":["Source and saved-data review only; final verify_image has not been run.",
        "600-second timer is internal to the observer; no independent external supervisor is supplied.",
        "Actual link success, descendant custody and complete original tool terminal remain future evidence.",
        "Map text is preserved and hashed, not semantically parsed.",
        "No kernel activation, instruction-padding semantics, whole-kernel stack, IRQ or SMP claim."]}
(R/"final-static-check.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
print(json.dumps({"status":out["status"],"result":identity((R/"final-static-check.json").read_bytes()),"subject_calls":0},sort_keys=True))
