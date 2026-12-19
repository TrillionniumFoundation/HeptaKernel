from pathlib import Path
import ast,hashlib,json,re,textwrap
root=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-old-compiler-custody-k-01/publication/validation/x86-ready-claim-kernel-compiler-custody-8180/inputs/hepta")
work=Path("/tmp/heptakernel-8180-compiler-reconstruction-k-01")
new=(work/"reconstruct_ready_kernel_compiler_source.py").read_bytes()
relations=json.loads((work/"source-definition-relations.json").read_bytes())
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
assert identity(new)==relations["constructor"]
def definitions(raw):
 text=raw.decode("utf-8");lines=text.splitlines(keepends=True);tree=ast.parse(text)
 out={}
 for node in tree.body:
  if isinstance(node,(ast.FunctionDef,ast.ClassDef)):
   assert node.name not in out
   out[node.name]="".join(lines[node.lineno-1:node.end_lineno])
   if isinstance(node,ast.ClassDef):
    for method in node.body:
     if isinstance(method,ast.FunctionDef):
      name=node.name+"."+method.name
      assert name not in out
      out[name]="".join(lines[method.lineno-1:method.end_lineno])
 return tree,out
new_tree,new_defs=definitions(new)
sources={}
for path,expected in relations["pinned_inputs"].items():
 raw=(root/path).read_bytes();assert identity(raw)==expected
 sources[path]=definitions(raw)
pin_nodes=[n for n in new_tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="PINNED_FILES" for t in n.targets)]
assert len(pin_nodes)==1 and ast.literal_eval(pin_nodes[0].value)==relations["pinned_inputs"]
verified=[];selected=set()
for row in relations["definitions"]:
 original=sources[row["path"]][1][row["definition"]]
 if row["definition"].startswith("Code."):
  dest="DataCode."+row["definition"].split(".",1)[1]
  assert new_defs[dest]==original
  original=textwrap.dedent(original)
 assert identity(original.encode())==row["input"]
 changed=original
 for edit in row["edits"]:
  if "before" in edit:
   assert changed.count(edit["before"])==1
   changed=changed.replace(edit["before"],edit["after"],1)
  else:
   changed,count=re.subn(edit["regex"],edit["replacement"],changed)
   assert count==edit["count"]
 assert identity(changed.encode())==row["output"]
 if row["definition"].startswith("Code."):
  dest="DataCode."+row["definition"].split(".",1)[1]
 else:
  dest=ast.parse(changed).body[0].name
 assert dest not in selected;selected.add(dest)
 assert (textwrap.dedent(new_defs[dest]) if row["definition"].startswith("Code.") else new_defs[dest])==changed
 verified.append({"input_path":row["path"],"original_definition":row["definition"],
                  "new_definition":dest,"changes":len(row["edits"]),"exact_relation":True})
assert len(verified)==54
dc=next(n for n in new_tree.body if isinstance(n,ast.ClassDef) and n.name=="DataCode")
assert not dc.bases and not dc.keywords and not dc.decorator_list
assert all(isinstance(n,ast.FunctionDef) for n in dc.body)
assert len(dc.body)==22 and "__new__" not in [n.name for n in dc.body]
imports=[ast.unparse(n) for n in ast.walk(new_tree) if isinstance(n,(ast.Import,ast.ImportFrom))]
assert imports==["from __future__ import annotations","import argparse","import ast","from copy import deepcopy","import hashlib","import json","import os","from pathlib import Path","import platform","import re","import resource","import signal","import stat","import struct","import sys","import time"]
forbidden={"eval","exec","compile","__import__","verify_program","Code","render_assembly","assemble_program","execute_program","candidate_child","candidate_seed","candidate_invoke","candidate_compile_stage","native_encoding_scope"}
bad=[ast.unparse(n.func) for n in ast.walk(new_tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in forbidden]
assert not bad
constants={n.targets[0].id:n.value for n in new_tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
assert ast.literal_eval(constants["EXPECTED_SOURCE_SHA256"])=="42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715"
assert ast.literal_eval(constants["HEADER"])==b"hia-asm.v1 hepta.hia.program.v8 selfhost\n"
assert ast.literal_eval(constants["DERIVED_HEADER"])==b"hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec\n"
assert ast.literal_eval(constants["EXPECTED_SHAPE"])=={"functions":133,"blocks":1847,"ops":9560}
qtree=sources["tools/qualify_hia_kernel_selfhost_invlpg.py"][0]
profile=next(n.value for n in qtree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="PROFILE" for t in n.targets))
assert ast.literal_eval(constants["PROFILE"])==ast.literal_eval(profile)
assert identity((work/"reconstruct_ready_kernel_compiler_source.py").read_bytes())==identity(new)
report={"schema":"heptakernel.kernel-compiler-constructor-static-peer.v1",
 "status":"PASS_EXACT_SOURCE_RELATIONS_NO_CONSTRUCTOR_EXECUTION",
 "constructor":identity(new),"relations":identity((work/"source-definition-relations.json").read_bytes()),
 "source_files":len(sources),"source_bytes":sum(row["bytes"] for row in relations["pinned_inputs"].values()),
 "copied_definitions":verified,"definition_count":len(verified),"new_DataCode_method_count":len(dc.body),
 "original_Code_new_excluded":True,"all_22_method_raw_indented_spans_unchanged":True,
 "relation_method_hash_representation":"textwrap.dedent of the complete original/new method span","only_standard_library_imports":imports,
 "forbidden_direct_calls":bad,"pinned_input_map_equal":True,
 "historical_hash_and_two_header_constants_equal":True,
 "constructor_source_reread_equal":True,"project_modules_imported":0,
 "constructor_runs":0,"compiler_calls":0,"native_calls":0,"guest_boots":0,
 "constructed_source_actual_hash_observed":False}
print(json.dumps(report,sort_keys=True,indent=2))
