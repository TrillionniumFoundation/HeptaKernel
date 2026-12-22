#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze the new retirement observer against complete original guard/replay code."""
from __future__ import annotations
import argparse,ast,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/"tests/directory_workspace327_runtime_support.py"
BASE_RUNNER=ROOT/"tests/test_directory_workspace327.py"
DESTINATION=ROOT/"tests/directory_workspace327_claim_retirement_runtime_support.py"
RUNNER=ROOT/"tests/test_directory_workspace327_claim_retirement.py"
PINS={"tests/directory_workspace327_runtime_support.py":"b0e01c3d2ff96da07a28e035e6dcbed2b244690b958fe4de831a898c880b0fb3",
 "tests/test_directory_workspace327.py":"6ddcd6fa8b23c227a8aa0ca0c79185bfb0d3a7c93f67ce9f3181f1535332ad44"}
HEADER='#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-2.0-only\n"""Exact full-root observations for the new eight-object ordinary retirement graph."""\nfrom __future__ import annotations\nimport ast,copy,ctypes as C,errno,fcntl,hashlib,json,os,struct,sys,types,zlib\nfrom pathlib import Path\nif sys.flags.optimize or not __debug__:raise SystemExit("Native observations require assertions")\nROOT=Path(__file__).resolve().parents[1]\nsys.path[:0]=[str(ROOT/\'tests\'),str(ROOT/\'tools\')]\nimport directory_workspace327_claim_retirement_build_support as native\nimport directory_workspace327_claim_retirement_cases as cases\nimport directory_workspace327_claim_retirement_reference as model\nimport author_directory_workspace327_claim_retirement_reference as model_author\nimport author_directory_workspace327_claim_retirement_runtime as adapter_author\nimport directory_workspace327_runtime_support as component\nsha,identity,write_json=native.sha,native.identity,native.write_json\nGUARD=4096\nMAX_BUFFER=2*1024*1024\nEXPECTED_ENTRIES={\'check\':1125,\'prepare\':493,\'validate\':749,\'claim\':34}\nEXPECTED_CASES=2401\n_ALIASES=dict(native=native,cases=cases,model=model,model_author=model_author,adapter_author=adapter_author,component=component)\n_MODULES=(native,cases,model,model_author,native.owner_v2,native.author,*component._MODULES)\n_BINDINGS={module.__name__:{name:(value,value.__code__) if isinstance(value,types.FunctionType) else (value,None)\n for name,value in vars(module).items() if isinstance(value,(types.FunctionType,types.ModuleType))}\n for module in _MODULES}\nCONTROL_PLANS=(\n (\'retirement-last-leaf\',\'retirement/retained-prepare\',1,model.CANDIDATE_OFFSETS[1]+1894*8,bytes(8)),\n (\'retirement-snapshot-alias\',\'retirement/retained-prepare\',1,model.SNAPSHOT_AT+model.CURRENT_OFFSETS[0]+1552*8,struct.pack(\'<Q\',1)),\n (\'claim-tail-not-zero\',\'claim/retained-first\',2,cases.fixture.LOGICAL_BYTES,b\'\\x7f\'))\n\n'
CUSTOM=json.loads('{"function_bindings":"def function_bindings():\\n    for name,original in _ALIASES.items():\\n        assert globals()[name] is original,(\'module-alias\',name)\\n    result={}\\n    for module in _MODULES:\\n        observed={}\\n        for name,(original,code) in _BINDINGS[module.__name__].items():\\n            actual=getattr(module,name)\\n            assert actual is original,(module.__name__,name,\'identity\')\\n            if code is not None:\\n                assert actual.__code__ is code,(module.__name__,name,\'code\')\\n                assert actual.__globals__ is vars(sys.modules[actual.__module__])\\n                observed[name]=dict(module=actual.__module__,name=actual.__name__,\\n                    filename=actual.__code__.co_filename,first_line=actual.__code__.co_firstlineno)\\n        result[module.__name__]=observed\\n    assert cases.model is model and cases.fixture is component.cases\\n    assert model.mapping_model is component.mapping_model\\n    assert (model.WORKSPACE_FIRST,model.WORKSPACE_AFTER,model.GUARD_WORDS)==(1568,1895,(1567,1895))\\n    assert (model.INPUT_MAGIC,model.RECORD_MAGIC)==(3551430469906352968,3553963744696748872)\\n    assert cases.SIZES=={**model.SIZES,\'claim\':(16384,24640,1339392)}\\n    return result\\n","source_binding":"def source_binding():\\n    return dict(schema=\'heptakernel.directory-workspace327-claim-retirement-observer-source.v1\',\\n        model_derivation=model_author.check(),adapter_derivation=adapter_author.check(),\\n        original327_models=component.source_binding(),new_graph=native.source_binding(),\\n        live_function_bindings=function_bindings(),\\n        independent_python_model=True,hia_not_interpreted_for_expectations=True,\\n        current_word_controls_selected_boundaries=True,all327_leaf_ad_words_tested_both_roots=True,\\n        every_current_and_candidate_word_individually_mutated=False,\\n        subject_entry_calls=0,privileged_calls=0,guest_executions=0)\\n","source_paths":"def source_paths():\\n    paths=set(native.source_paths())|set(component.source_paths())|{\\n        ROOT/\'tests/test_directory_workspace327_claim_retirement.py\',\\n        ROOT/\'tests/test_directory_workspace327_claim_retirement_source.py\',\\n        ROOT/\'tests/directory_workspace327_claim_retirement_source_audit.py\',\\n        Path(__file__).resolve(),Path(cases.__file__).resolve(),Path(model.__file__).resolve(),\\n        Path(model_author.__file__).resolve(),Path(adapter_author.__file__).resolve(),model_author.ORIGINAL}\\n    pending=list(paths);seen=set()\\n    while pending:\\n        p=pending.pop().resolve()\\n        assert p.is_relative_to(ROOT) and p.is_file(),p\\n        if p in seen:continue\\n        seen.add(p)\\n        if p.suffix!=\'.py\':continue\\n        for node in ast.walk(ast.parse(p.read_bytes())):\\n            names=[]\\n            if isinstance(node,ast.Import):names=[a.name for a in node.names]\\n            elif isinstance(node,ast.ImportFrom) and node.module:names=[node.module,*[node.module+\'.\'+a.name for a in node.names]]\\n            for name in names:\\n                suffix=Path(*name.split(\'.\')).with_suffix(\'.py\')\\n                for candidate in (ROOT/suffix,ROOT/\'tests\'/suffix,ROOT/\'tools\'/suffix):\\n                    if candidate.is_file():pending.append(candidate)\\n    return sorted(seen)\\n"}')
EDITS=json.loads("{\"FrozenLibrary\":[[\"directory-workspace327-subject\",\"directory-workspace327-claim-retirement-subject\"],[\"heptakernel.directory-workspace327-sealed-library.v1\",\"heptakernel.directory-workspace327-claim-retirement-sealed-library.v1\"]],\"observation_matches\":[[\"heptakernel.directory-workspace327-native-observation.v1\",\"heptakernel.directory-workspace327-claim-retirement-native-observation.v1\"]],\"gate_controls\":[[\"heptakernel.directory-workspace327-negative-gates.v1\",\"heptakernel.directory-workspace327-claim-retirement-negative-gates.v1\"],[\"('missing-memory',tuple(i for i,role in enumerate(native.LINK_ORDER) if role!='memory'))\",\"('missing-mapping',tuple(i for i,role in enumerate(native.LINK_ORDER) if role!='mapping'))\"],[\"('missing-reservation',tuple(range(6)))\",\"('missing-domain-owner',tuple(i for i,role in enumerate(native.LINK_ORDER) if role!='domain_owner'))\"],[\"('duplicate-e820',(*range(7),5))\",\"('duplicate-e820',(*range(8),6))\"]],\"verify_gate_controls\":[[\"heptakernel.directory-workspace327-negative-gates.v1\",\"heptakernel.directory-workspace327-claim-retirement-negative-gates.v1\"],[\"plans=(('missing-memory',[0,1,3,4,5,6]),('missing-reservation',[0,1,2,3,4,5]),('duplicate-e820',[0,1,2,3,4,5,6,5]))\",\"plans=(('missing-mapping',[0,1,3,4,5,6,7]),('missing-domain-owner',[0,1,2,3,4,6,7]),('duplicate-e820',[0,1,2,3,4,5,6,7,6]))\"]]}")
RUNNER_EDITS=(("directory_workspace327_runtime_support","directory_workspace327_claim_retirement_runtime_support"),
 ("heptakernel.directory-workspace327-","heptakernel.directory-workspace327-claim-retirement-"),
 ("==(29,5)","==(34,6)"))
def sha(raw):return hashlib.sha256(raw).hexdigest()
def definitions(source):
 return {node.name:ast.get_source_segment(source,node) for node in ast.parse(source).body
         if isinstance(node,(ast.FunctionDef,ast.ClassDef))}
def transform(before,edits):
 after=before;proof=[]
 for old,new in edits:
  count=after.count(old);assert count and new not in after,old
  after=after.replace(old,new);proof.append(dict(old=old,new=new,occurrences=count))
 inverse=after
 for change in reversed(proof):
  assert inverse.count(change["new"])==change["occurrences"]
  inverse=inverse.replace(change["new"],change["old"])
 assert inverse==before
 return after,proof
def render():
 inputs={}
 for name,wanted in PINS.items():
  raw=(ROOT/name).read_bytes();assert sha(raw)==wanted
  inputs[name]=dict(bytes=len(raw),sha256=sha(raw))
 before=definitions(BASE.read_text());parts=[];proof={}
 assert set(CUSTOM)=={"function_bindings","source_binding","source_paths"}
 assert set(EDITS)<=set(before)
 for name,original in before.items():
  if name in CUSTOM:
   parts.append(CUSTOM[name].rstrip()+"\n\n")
   continue
  altered,changes=transform(original,EDITS.get(name,()))
  proof[name]=dict(original_bytes=len(original.encode()),original_sha256=sha(original.encode()),
    derived_bytes=len(altered.encode()),derived_sha256=sha(altered.encode()),edits=changes,
    complete_inverse_equal=True,whole_function_unchanged=not changes)
  parts.append(altered+"\n\n")
 runtime=HEADER+"".join(parts)
 assert set(definitions(runtime))==set(before)
 runner,runner_edits=transform(BASE_RUNNER.read_text(),RUNNER_EDITS)
 return runtime,runner,dict(schema="heptakernel.directory-workspace327-claim-retirement-observer-derivation.v1",
   inputs=inputs,complete_retained_definitions=proof,new_binding_functions=sorted(CUSTOM),
   runtime=dict(bytes=len(runtime.encode()),sha256=sha(runtime.encode())),
   runner=dict(bytes=len(runner.encode()),sha256=sha(runner.encode()),complete_file_inverse=True,edits=runner_edits),
   source_only=True,new_hia_compiler_processes=0,new_subject_calls=0,new_guest_executions=0)
def check_bytes(runtime,runner):
 expected_runtime,expected_runner,proof=render()
 assert runtime==expected_runtime and runner==expected_runner
 return proof
def check():return check_bytes(DESTINATION.read_text(),RUNNER.read_text())
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--check",action="store_true");args=parser.parse_args()
 if args.check:proof=check()
 else:
  runtime,runner,proof=render();DESTINATION.write_text(runtime);RUNNER.write_text(runner);check()
 print(json.dumps({"status":"PASS","retained_definitions":len(proof["complete_retained_definitions"]),"runner_complete_inverse":True,
  "runtime":proof["runtime"],"runner":proof["runner"],"new_native_calls":0,"guest_executions":0},sort_keys=True))
if __name__=="__main__":main()
