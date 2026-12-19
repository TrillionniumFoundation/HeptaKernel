#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite checks of the new consumer with synthetic Git/Kconfig ledgers."""
from __future__ import annotations
import base64
import copy
import hashlib
import json
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"tools/linux_kbuild_inventory_profiles.py"
EXPECTED={"bytes":29597,"sha256":"378f0a100adfc4c55e08cb6bcac0070119b1069693e9ee9a2296e9067205e128",
          "git_blob":"4f6aa84df5d3590ff9791de9e27686e1493dab1d"}
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
raw_source=SOURCE.read_bytes()
assert identity(raw_source)==EXPECTED
M=types.ModuleType("new_consumer_finite_data")
M.__file__=str(SOURCE)
exec(compile(raw_source,str(SOURCE),"exec",dont_inherit=True,optimize=0),M.__dict__)
selector,bundle,source_relation=M.load_selector(ROOT)
checks=0
controls=[]
def check(value,label):
    global checks
    checks+=1
    if not value: raise AssertionError(label)
def rejected(label,call,reason):
    try: call()
    except (M.InventoryProfileError,ValueError) as error:
        check(reason in str(error),label+" specific refusal")
        controls.append({"label":label,"result":"REJECTED","reason":str(error)})
    else: raise AssertionError("accepted negative: "+label)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def line(row):
    return (json.dumps(row,ensure_ascii=True,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
def encoded(path):
    try: display=path.decode("utf-8")
    except UnicodeDecodeError: display=None
    return {"path":display,"path_b64":base64.b64encode(path).decode("ascii")}

leaves={}
for path in [b"Kconfig",b"arch/x86/Kconfig",b"arch/um/Kconfig",b"arch/sparc/Kconfig",
             b"arch/x86/um/Kconfig",b"arch/um/um/Kconfig",b"shared/Kconfig",b"shared/sibling",
             b"help/Kconfig",b"continued/Kconfig",b"mixed/Kconfig",b"orphan/Kconfig",
             b"z/\xff",b"x.c",b"x/leaf"]:
    data=b"synthetic fixture: "+path+b"\n"
    leaves[path]={**encoded(path),"mode":"100755" if path==b"x.c" else "100644",
                  "type":"blob","oid":identity(data)["git_blob"],"size":len(data)}
leaves[b"symlink/Kconfig"]={**encoded(b"symlink/Kconfig"),"mode":"120000","type":"blob",
                           "oid":identity(b"../Kconfig")["git_blob"],"size":10}
leaves[b"submodule"]={**encoded(b"submodule"),"mode":"160000","type":"commit","oid":"1"*40,"size":None}
directory_names={b"empty"}
for path in leaves:
    parts=path.split(b"/")
    directory_names.update(b"/".join(parts[:n]) for n in range(1,len(parts)))
directory_ids={}
# Independently construct hierarchical canonical Git bytes, including empty
# directories, non-UTF8 names, gitlinks, symlinks and x.c versus directory x/.
def tree_object(parent):
    entries=[]
    for path,row in leaves.items():
        directory,_,name=path.rpartition(b"/")
        if directory==parent:
            entries.append((name,row["mode"].encode()+b" "+name+b"\0"+bytes.fromhex(row["oid"])))
    for path in directory_names:
        directory,_,name=path.rpartition(b"/")
        if directory==parent:
            entries.append((name+b"/",b"40000 "+name+b"\0"+bytes.fromhex(tree_object(path))))
    payload=b"".join(body for _,body in sorted(entries))
    oid=hashlib.sha1(b"tree "+str(len(payload)).encode()+b"\0"+payload).hexdigest()
    directory_ids[parent]=oid
    return oid
fixture_root=tree_object(b"")
directory_rows=[{**encoded(p),"mode":"040000","type":"tree","oid":directory_ids[p]}
                for p in sorted(directory_names)]
original_edges=[]
literal_edges=[]
def add(parent,number,kind,operand,resolution,target=None,context="DIRECTIVE_LEXICAL_CANDIDATE"):
    row={**encoded(parent),"blob_oid":leaves[parent]["oid"],"line":number,
         "kind":kind,"operand_b64":M.encode(operand)}
    hit=leaves.get(target)
    original_edges.append(row)
    literal_edges.append({**row,"resolution":resolution,"source_context":context,
        "target_path_b64":M.encode(target) if target is not None else None,
        "target_oid":hit["oid"] if hit is not None else None,
        "target_mode":hit["mode"] if hit is not None else None})

# Expected literal resolutions are independent data, not calls to the resolver.
add(b"Kconfig",1,"source",b'"arch/$(SRCARCH)/Kconfig"',"UNRESOLVED_VARIABLE_GLOB_OR_ESCAPE")
add(b"Kconfig",2,"source",b'"shared/Kconfig"',"TRACKED_REGULAR_LITERAL",b"shared/Kconfig")
add(b"Kconfig",3,"osource",b'"optional/Kconfig"',"OPTIONAL_UNTRACKED_LITERAL",b"optional/Kconfig")
add(b"Kconfig",4,"source",b'"/escape"',"OUTSIDE_TRACKED_TREE")
add(b"Kconfig",5,"source",b'"symlink/Kconfig"',"TRACKED_NONREGULAR_LITERAL",b"symlink/Kconfig")
for n,path,context in [(6,b"help/Kconfig","HELP_TEXT_LEXICAL_ONLY"),
                       (7,b"continued/Kconfig","UNRESOLVED_PHYSICAL_CONTINUATION"),
                       (8,b"mixed/Kconfig","UNRESOLVED_MIXED_HELP_INDENTATION")]:
    add(b"Kconfig",n,"source",b'"'+path+b'"',"TRACKED_REGULAR_LITERAL",path,context)
add(b"Kconfig",9,"source",b'"bad/[a]/Kconfig"',"UNRESOLVED_VARIABLE_GLOB_OR_ESCAPE")
add(b"Kconfig",10,"source",b'"arch/$(HEADER_ARCH)/um/Kconfig"',"UNRESOLVED_VARIABLE_GLOB_OR_ESCAPE")
add(b"Kconfig",11,"source",b'"shared/Kconfig"',"TRACKED_REGULAR_LITERAL",b"shared/Kconfig")
add(b"Kconfig",12,"source",b"'single-quoted'","UNRESOLVED_LITERAL_SYNTAX")
add(b"Kconfig",13,"source",b'"z/\xff"',"TRACKED_REGULAR_LITERAL",b"z/\xff")
add(b"shared/Kconfig",1,"rsource",b'"../Kconfig"',"TRACKED_REGULAR_LITERAL",b"Kconfig")
add(b"shared/Kconfig",2,"rsource",b'"sibling"',"TRACKED_REGULAR_LITERAL",b"shared/sibling")
add(b"shared/Kconfig",3,"orsource",b'"../absent/Kconfig"',"OPTIONAL_UNTRACKED_LITERAL",b"absent/Kconfig")
add(b"shared/Kconfig",4,"rsource",b'"../../../escape"',"OUTSIDE_TRACKED_TREE")
add(b"shared/Kconfig",5,"source",b'"arch/$(ARCH)/Kconfig"',"UNRESOLVED_VARIABLE_GLOB_OR_ESCAPE")
add(b"arch/x86/Kconfig",1,"source",b'"arch/${HEADER_ARCH}/um/Kconfig"',"UNRESOLVED_VARIABLE_GLOB_OR_ESCAPE")
add(b"arch/um/Kconfig",1,"source",b'"arch/$HEADER_ARCH/um/Kconfig"',"UNRESOLVED_VARIABLE_GLOB_OR_ESCAPE")
add(b"arch/um/Kconfig",2,"source",b'"shared/Kconfig"',"TRACKED_REGULAR_LITERAL",b"shared/Kconfig")
add(b"arch/x86/um/Kconfig",1,"source",b'"arch/um/Kconfig"',"TRACKED_REGULAR_LITERAL",b"arch/um/Kconfig")
add(b"orphan/Kconfig",1,"source",b'"shared/sibling"',"TRACKED_REGULAR_LITERAL",b"shared/sibling")

payloads={
 "source-paths.jsonl":b"".join(line(leaves[p]) for p in sorted(leaves)),
 "directory-objects.jsonl":b"".join(line(row) for row in directory_rows),
 "kconfig-source-edges.jsonl":b"".join(line(row) for row in original_edges),
 "kconfig-literal-targets.jsonl":b"".join(line(row) for row in literal_edges),
}
base={
 "schema":"heptakernel.pinned-linux-tree-inventory.v1",
 "status":"PARTIAL_SOURCE_INVENTORY_NOT_LINUX_IMPLEMENTATION",
 "linux_commit":M.LINUX_COMMIT,"linux_root_tree":fixture_root,
 "inventory_complete":False,"linux_full_rewrite_complete":False,
 "source_paths_sha256":sha(payloads["source-paths.jsonl"]),
 "directory_objects_sha256":sha(payloads["directory-objects.jsonl"]),
 "kconfig_source_edges_sha256":sha(payloads["kconfig-source-edges.jsonl"]),
 "git_tree_objects_verified":len(directory_names)+1,
 "counts":{"tracked_paths":len(leaves),"directory_tree_objects":len(directory_names),
           "kconfig_source_edges":len(original_edges)},
}
literal={
 "schema":"heptakernel.linux-kconfig-literal-targets.v1",
 "status":"PARTIAL_LITERAL_TARGETS_NOT_ACTIVE_KCONFIG_GRAPH",
 "linux_commit":M.LINUX_COMMIT,"linux_root_tree":fixture_root,
 "inventory_complete":False,"full_rewrite_complete":False,
 "upstream_paths_sha256":base["source_paths_sha256"],
 "upstream_edges_sha256":base["kconfig_source_edges_sha256"],
 "source_sha256":sha(payloads["kconfig-literal-targets.jsonl"]),
 "counts":{"all_lexical_edges":len(literal_edges)},
}
legacy_members=[{"arch_profile":arch,"path_b64":M.encode(b"Kconfig"),
                 "oid":leaves[b"Kconfig"]["oid"],"depth":0,
                 "first_parent_b64":None,"first_parent_line":None} for arch in M.ARCHES]
legacy_union=[{"path_b64":M.encode(b"Kconfig"),"oid":leaves[b"Kconfig"]["oid"],
               "arch_profiles":list(M.ARCHES)}]
payloads["kconfig-arch-matrix-memberships.jsonl"]=b"".join(line(x) for x in legacy_members)
payloads["kconfig-arch-matrix-union.jsonl"]=b"".join(line(x) for x in legacy_union)
legacy={
 "schema":"heptakernel.linux-kconfig-arch-matrix.v1",
 "status":"PARTIAL_LEXICAL_ARCH_ROOT_REACHABILITY_NOT_EVALUATED",
 "linux_commit":M.LINUX_COMMIT,"linux_root_tree":fixture_root,
 "inventory_complete":False,"full_rewrite_complete":False,
 "source_paths_sha256":base["source_paths_sha256"],
 "source_literal_sha256":literal["source_sha256"],
 "membership_sha256":sha(payloads["kconfig-arch-matrix-memberships.jsonl"]),
 "union_sha256":sha(payloads["kconfig-arch-matrix-union.jsonl"]),
 "profiles":[{"arch_profile":arch,"reachable_files":1,"lexical_edges":len(literal_edges)}
             for arch in M.ARCHES],
 "counts":{"architecture_profiles":21,"membership_rows":21,
           "union_reachable_files":1,"intersection_reachable_files":1},
}
payloads["report.json"]=line(base)
payloads["kconfig-literal-targets-report.json"]=line(literal)
payloads["kconfig-arch-matrix-report.json"]=line(legacy)
before={name:identity(data) for name,data in payloads.items()}
inventory=M.validate_inventory(payloads,expected_root=fixture_root)
check(inventory["verified_tree_objects"]==len(directory_names)+1,"all synthetic trees")
check(inventory["inputs"]==before,"all original input identities")
check(inventory["source_line_content_rechecked"] is False,"source content qualification remains false")

common={b"Kconfig",b"shared/Kconfig",b"shared/sibling",b"z/\xff"}
cases=[
 ("x86_64",selector.request_for("x86_64",host="x86_64"),common|{b"arch/x86/Kconfig"},"undefined"),
 ("i386",selector.request_for("i386",host="x86_64"),common|{b"arch/x86/Kconfig"},"undefined"),
 ("sparc64",selector.request_for("sparc64",host="x86_64"),common|{b"arch/sparc/Kconfig"},"undefined"),
 ("um-x86",selector.request_for("um",host="x86_64"),common|{b"arch/um/Kconfig",b"arch/x86/um/Kconfig"},"known"),
 ("um-unprovided-host",selector.request_for("um"),common|{b"arch/um/Kconfig"},"unresolved"),
 ("unsupported-ARCH",selector.request_for("aarch64",host="x86_64"),set(),"undefined"),
]
results=[]
for label,request,expected_paths,header_state in cases:
    profile=selector.derive(bundle,request)
    edges,files,report=M.project_inventory(inventory,profile)
    observed={M.decode(row["path_b64"]):row for row in files}
    check(set(observed)==expected_paths,label+" exact reachable set")
    check(report["selector_bindings"]["HEADER_ARCH"]["state"]==header_state,label+" header state")
    check(len(edges)==len(literal_edges),label+" all source edges retained")
    check(not report["undefined_or_unresolved_values_defaulted"],label+" no invented defaults")
    check(report["full_Kconfig_evaluated"] is False and report["activated_config"] is False,label+" partial scope")
    for original,new in zip(literal_edges,edges):
        check(all(new[k]==v for k,v in original.items()),label+" original field preservation")
    if expected_paths:
        check(observed[b"Kconfig"]["depth"]==0,label+" root depth")
        check(observed[b"shared/Kconfig"]["depth"]==1 and observed[b"shared/sibling"]["depth"]==2,label+" minimum BFS depths")
        check(observed[b"shared/sibling"]["first_parent_line"]==2,label+" original parent witness")
    check(b"arch/um/um/Kconfig" not in observed,label+" no invented UML headers")
    check(all(p not in observed for p in (b"help/Kconfig",b"continued/Kconfig",b"mixed/Kconfig",
                                        b"symlink/Kconfig",b"orphan/Kconfig")),label+" exclusions")
    if header_state!="known":
        check(all("HEADER_ARCH" in row["selector_unresolved_variables"]
                  and b"$" in M.decode(row["selector_operand_b64"])
                  for row in edges if row["line"]==10 and M.decode(row["path_b64"])==b"Kconfig"),label+" unknown header retained")
    if label=="um-x86":
        check(observed[b"arch/x86/um/Kconfig"]["depth"]==1,"UML shortcut retains minimum root depth")
    results.append({"id":label,"request":request,"report":report,
                    "reachable_files":files,"all_edges":edges})

values={"SRCARCH":{"state":"known","value":"x86"},
        "HEADER_ARCH":{"state":"undefined","value":""}}
operand=b"$(SRCARCH) ${SRCARCH} $SRCARCH $(HEADER_ARCH) ${HEADER_ARCH} $HEADER_ARCH $SRCARCH_more $(OTHER)"
expanded,changed,unknown=M.partial_expand(operand,values)
check(expanded==b"x86 x86 x86 $(HEADER_ARCH) ${HEADER_ARCH} $HEADER_ARCH $SRCARCH_more $(OTHER)","only exact supported substitutions")
check(changed==["SRCARCH"] and unknown==["HEADER_ARCH"],"substitution provenance")
values["HEADER_ARCH"]={"state":"known","value":""}
check(M.partial_expand(b"$(HEADER_ARCH)",values)==(b"$(HEADER_ARCH)",[],["HEADER_ARCH"]),"empty header retained")

rejected("synthetic-tree-refused-by-public-fixed-Linux-root",lambda:M.validate_inventory(payloads),"base inventory scope")
rejected("duplicate-JSON-key",lambda:M.json_value(b'{"a":1,"a":2}'),"duplicate JSON key")
rejected("nonfinite-JSON",lambda:M.json_value(b'{"a":NaN}'),"nonfinite")
rejected("truncated-JSONL",lambda:M.rows(b"{}",10),"truncated")
rejected("noncanonical-base64",lambda:M.decode("Zh=="),"canonical")
bad=copy.deepcopy(payloads)
bad["kconfig-arch-matrix-memberships.jsonl"]+=b"\n"
rejected("legacy-complete-membership-hash",lambda:M.validate_inventory(bad,fixture_root),"legacy complete output hashes")
bad=copy.deepcopy(payloads)
mut=copy.deepcopy(literal_edges)
mut[0].update(resolution="TRACKED_REGULAR_LITERAL",target_path_b64=M.encode(b"arch/x86/Kconfig"),
              target_oid=leaves[b"arch/x86/Kconfig"]["oid"],target_mode="100644")
bad["kconfig-literal-targets.jsonl"]=b"".join(line(x) for x in mut)
lr=copy.deepcopy(literal);lr["source_sha256"]=sha(bad["kconfig-literal-targets.jsonl"])
bad["kconfig-literal-targets-report.json"]=line(lr)
rejected("forged-literal-resolution",lambda:M.validate_inventory(bad,fixture_root),"original literal resolution")
bad=copy.deepcopy(payloads)
changed_leaves=copy.deepcopy(leaves)
changed_leaves[b"x.c"]["oid"]="2"*40
bad["source-paths.jsonl"]=b"".join(line(changed_leaves[p]) for p in sorted(changed_leaves))
br=copy.deepcopy(base);br["source_paths_sha256"]=sha(bad["source-paths.jsonl"]);bad["report.json"]=line(br)
lr=copy.deepcopy(literal);lr["upstream_paths_sha256"]=br["source_paths_sha256"];bad["kconfig-literal-targets-report.json"]=line(lr)
rejected("Merkle-refuses-source-OID-change-despite-updated-ledger-digest",lambda:M.validate_inventory(bad,fixture_root),"complete Git tree reconstruction")
bad=copy.deepcopy(payloads)
lr=copy.deepcopy(literal);lr["upstream_edges_sha256"]="0"*64;bad["kconfig-literal-targets-report.json"]=line(lr)
rejected("stale-original-edge-binding",lambda:M.validate_inventory(bad,fixture_root),"literal upstream ledger bindings")
batch={"schema":"heptakernel.linux-kbuild-inventory-requests.v1",
       "host_input_scope":"EXPLICIT_FIXTURE_DATA_NOT_OBSERVED_HOST",
       "profiles":[{"id":"same","request":cases[0][1]},{"id":"same","request":cases[1][1]}]}
rejected("duplicate-profile-id",lambda:M.request_batch(line(batch)),"unique safe profile identity")
batch["profiles"]=[{"id":"../escape","request":cases[0][1]}]
rejected("unsafe-profile-output-path",lambda:M.request_batch(line(batch)),"unique safe profile identity")
batch["profiles"]=[]
rejected("empty-profile-batch",lambda:M.request_batch(line(batch)),"profile bound")
check({name:identity(data) for name,data in payloads.items()}==before,"all original fixture bytes unchanged")
check(identity(SOURCE.read_bytes())==EXPECTED,"consumer complete input reread")
readback=selector.verify_inputs(bundle)
output=ROOT/"build/linux-kbuild-consumer-finite-data/data-result.json"
output.parent.mkdir(parents=True,exist_ok=True)
report={
 "schema":"heptakernel.linux-kbuild-consumer-finite-data.v1",
 "status":"PASS_NEW_CONSUMER_SYNTHETIC_DATA_ONLY",
 "consumer":EXPECTED,"method_source":identity(Path(__file__).read_bytes()),
 "fixed_selector_source":source_relation["selector"],"fixed_source_readback":readback,
 "profile_cases":len(cases),"assertions":checks,"negative_controls":controls,
 "negative_control_count":len(controls),"synthetic_tree":fixture_root,
 "synthetic_tracked_paths":len(leaves),"synthetic_directory_objects":len(directory_names),
 "synthetic_lexical_edges":len(literal_edges),"synthetic_original_input_identities":before,
 "results":results,"actual_full_Linux_inventory_consumed":False,
 "public_consumer_CLI_run":False,"old_inventory_methods_called":False,
 "old_project_modules_imported":False,"new_selector_derivations":len(cases),
 "make_calls":0,"shell_macro_calls":0,"compiler_calls":0,"native_calls":0,
 "full_Kconfig_evaluated":False,"inventory_complete":False,"full_rewrite_complete":False,
}
with output.open("xb") as stream:
    stream.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode("ascii"))
print(json.dumps({"status":report["status"],"profiles":len(cases),"assertions":checks,
                  "negative_controls":len(controls),"output":str(output),
                  "full_Linux_inventory_consumed":False,"native_calls":0},sort_keys=True))
