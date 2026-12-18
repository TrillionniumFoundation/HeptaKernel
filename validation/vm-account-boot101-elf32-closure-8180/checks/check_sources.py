#!/usr/bin/env python3
"""Finite source/AST check only; never imports a candidate module."""
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

ROOT = Path(__file__).resolve().parent
PLAN = json.loads((ROOT / "input-plan.json").read_bytes())

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(root, row):
    path = root / row["path"]
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and not path.is_symlink(), "regular file")
    raw = path.read_bytes()
    need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "whole identity: " + row["path"])
    need(stat.S_IMODE(st.st_mode) == 0o600, "private staged mode")
    return raw

def literal(tree, name):
    values = [n.value for n in tree.body if isinstance(n, ast.Assign)
              and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
              and n.targets[0].id == name]
    need(len(values) == 1, "one top-level assignment: " + name)
    return ast.literal_eval(values[0])

def pin(row):
    return {k: row[k] for k in ("path", "bytes", "sha256", "git_blob")}

def exact(row):
    return {k: row[k] for k in ("bytes", "sha256", "git_blob")}

fixed = PLAN["fixed_sources"]
need(len(fixed) == 36 and len({r["path"] for r in fixed}) == 36, "36 exact fixed paths")
fixed_raw = {r["path"]: read(ROOT / "sources", r) for r in fixed}
candidates = PLAN["candidates"]
candidate_raw = {role: read(ROOT / "sources", row) for role, row in candidates.items()}
references = {role: read(ROOT / "references", row) for role, row in PLAN["references"].items()}
relation = json.loads((ROOT / "source-relation.json").read_bytes())
need(identity((ROOT / "source-relation.json").read_bytes()) == exact(PLAN["source_relation"]), "whole relation")
checks = []
for row in relation["files"]:
    role = row["role"]
    old = read(ROOT / "baselines", row["baseline"]).decode()
    new = candidate_raw[role].decode()
    transformed = old
    for change in row["patches"]:
        need(transformed.count(change["before"]) == 1, "unique forward context")
        transformed = transformed.replace(change["before"], change["after"])
    need(transformed == new, "whole forward")
    for change in reversed(row["patches"]):
        need(transformed.count(change["after"]) == 1, "unique inverse context")
        transformed = transformed.replace(change["after"], change["before"])
    need(transformed == old, "whole inverse")
    if role != "output_contract":
        old_tail = old[old.index("\ndef "):]
        new_tail = new[new.index("\ndef "):]
        need(old_tail == new_tail, "complete unchanged definition/CLI suffix")
        old_tree = ast.parse(old)
        new_tree = ast.parse(new)
        old_defs = [n for n in old_tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        new_defs = [n for n in new_tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        need([n.name for n in old_defs] == [n.name for n in new_defs], "same top-level definitions")
        for a,b in zip(old_defs,new_defs):
            need(ast.get_source_segment(old,a) == ast.get_source_segment(new,b), "whole definition")
        need(literal(new_tree,"ACTUAL_BINDING") is None, "unfilled actual gate")
        checks.append({"role":role,"complete_definitions":len(new_defs),
                       "complete_suffix_bytes":len(new_tail.encode()),
                       "whole_forward":True,"whole_inverse":True,"actual_binding":None})
    else:
        ast_free = json.loads(new)
        need(ast_free["status"] == "SOURCE_ONLY", "source-only output contract")
        checks.append({"role":role,"whole_forward":True,"whole_inverse":True})
trees = {role:ast.parse(raw) for role,raw in candidate_raw.items() if role!="output_contract"}
all_python = []
unique = dict(fixed_raw)
unique.update({candidates[k]["path"]:raw for k,raw in candidate_raw.items() if k!="output_contract"})
for path,raw in unique.items():
    if path.endswith((".py",".py.in",".py.txt")):
        ast.parse(raw)
        all_python.append(path)
need(sum(x.get("complete_definitions",0) for x in checks) == 62, "62 original definitions")
ct,en,ob,sr = (trees[k] for k in ("context","encloser","observer","saved-review"))
contract = json.loads(candidate_raw["output_contract"])
need(literal(ct,"HELPER_SOURCES") == literal(ob,"HELPER_SOURCES"), "same exact six helpers")
need(literal(en,"CONTEXT") == pin(candidates["context"]) == literal(ob,"CONTEXT_BASE"), "context pin")
need(literal(en,"NATIVE") == literal(ct,"HELPER_SOURCES")["native"], "native pin")
need(literal(en,"RUNTIME") == literal(ct,"HELPER_SOURCES")["runtime"], "runtime pin")
for tree in (ct,en,ob):
    need(literal(tree,"OUTPUT_CONTRACT") == pin(candidates["output_contract"]), "output contract pin")
need(literal(sr,"ENCLOSER") == pin(candidates["encloser"]), "encloser pin")
need(literal(sr,"SOURCE_COMMIT") == PLAN["expected_source_checkpoint"], "expected source")
need(literal(sr,"RUN_ID") == PLAN["expected_run_id"], "expected run")
need(literal(sr,"BUILDER") == exact(PLAN["references"]["bound_builder"]), "actual builder identity")
need(literal(sr,"WORKFLOW") == exact(PLAN["references"]["workflow"]), "actual workflow identity")
template = ast.parse(references["builder_template"])
bound = ast.parse(references["bound_builder"])
need(literal(template,"ACTUAL_BINDING") is None, "builder template remains unbound")
need(type(literal(bound,"ACTUAL_BINDING")) is dict, "existing reviewed component binding")
builder_fixed = literal(template,"FIXED_INPUTS")
need(len(builder_fixed)==18, "18 original builder fixed source slots")
for key in ("NATIVE","RUNTIME"):
    p=literal(en,key)
    row=builder_fixed[p["path"]]
    need({k:row[k] for k in ("bytes","sha256","git_blob")}==exact(p), "same helper in actual builder")
need(contract["producers"]["collector"]==pin(PLAN["references"]["builder_template"]), "producer builder")
need(contract["producers"]["workflow"]==pin(PLAN["references"]["workflow"]), "canonical producer workflow")
need(contract["graph_provenance"]["complete_original_saved_files"]==175
     and contract["graph_provenance"]["complete_source_inputs"]==31
     and contract["graph_provenance"]["complete_physical_output_files"]==197, "unchanged output cardinalities")
physical=[]
for p in sorted(ROOT.rglob("*")):
    if p.is_file():
        st=p.lstat()
        need(stat.S_ISREG(st.st_mode) and not p.is_symlink(), "regular own file")
        physical.append({"path":p.relative_to(ROOT).as_posix(),"bytes":st.st_size,"mode":stat.S_IMODE(st.st_mode)})
report={"schema":"heptakernel.vm-account-boot101-ELF32-downstream-source-checks.v1",
        "status":"AST_AND_COMPLETE_FIXED_SOURCE_CHECKS_PASS",
        "python":{"executable":sys.executable,"version":sys.version},
        "expected_source_checkpoint":PLAN["expected_source_checkpoint"],
        "expected_run_id":PLAN["expected_run_id"],
        "candidates":candidates,"fixed_sources":fixed,"fixed_source_count":len(fixed),
        "fixed_source_bytes":sum(len(x) for x in fixed_raw.values()),
        "source_relation":PLAN["source_relation"],"source_checks":checks,
        "parsed_Python_files":all_python,"parsed_Python_count":len(all_python),
        "complete_original_definitions_unchanged":62,"actual_None_gates":4,
        "complete_source_pin_equations":True,"physical_inventory_before_report":physical,
        "physical_bytes_before_report":sum(x["bytes"] for x in physical),
        "candidate_module_bodies_executed":0,"Analyzer_calls":0,"objdump_calls":0,
        "compiler_calls":0,"linker_calls":0,"native_calls":0,"guest_calls":0,
        "actual_new_boot_result":None,"actual_seven_outputs":None}
raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
out=ROOT/"source-checks.json"
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"wb") as f:
    f.write(raw); f.flush(); os.fsync(f.fileno())
print(json.dumps({"status":report["status"],"fixed_source_count":36,
                  "fixed_source_bytes":report["fixed_source_bytes"],
                  "definitions":62,"report":identity(raw)},sort_keys=True))
