#!/usr/bin/env python3
"""Select unchanged pure byte readers and verify six saved ELF objects; no external process."""
import ast,base64,hashlib,json,pathlib,re,struct,time,types
ROOT=pathlib.Path(__file__).resolve().parent
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
  "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def need(ok,msg):
 if not ok:raise ValueError(msg)
def selected(raw,functions,constants):
 tree=ast.parse(raw)
 body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in functions
       or isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)
       and n.targets[0].id in constants]
 assert {n.name for n in body if isinstance(n,ast.FunctionDef)}==set(functions)
 assert {n.targets[0].id for n in body if isinstance(n,ast.Assign)}==set(constants)
 ns={"re":re,"struct":struct,"hashlib":hashlib,"json":json}
 exec(compile(ast.Module(body=body,type_ignores=[]),"<fixed-pure-data-definitions>","exec"),ns)
 return ns
started=time.monotonic()
payload=json.loads((ROOT/"graph-data-inputs.json").read_bytes())
files={}
for label,row in payload.items():
 raw=row["text"].encode() if "text" in row else base64.b64decode(row["base64"],validate=True)
 assert identity(raw)==row["identity"],label
 files[label]=raw
observer=selected(files["observer"],{"typed_graph","metadata_controls","qualify_saved_objects"},set())
frame=selected(files["frame"],{"need","identity","source_signatures","canonical_object"},
 {"ELF_HEADER","SECTION","SYMBOL","TYPE_IDS","EFFECT_BITS"})
graph=selected(files["graph"],{"need","identity","metadata","object_record","signature"},{"PROFILE"})
baseline=selected(files["graph_original"],{"need","identity","metadata","object_record","signature"},{"PROFILE"})
elf=selected(files["elf"],{"sha","elf"},set())["elf"]
h=types.SimpleNamespace(need=need,identity=identity,serial=lambda x:(json.dumps(x,sort_keys=True,indent=2)+"\n").encode())
config=json.loads(files["config"])
objects,signatures,canonical,receipts=observer["qualify_saved_objects"](h,files,config,frame,elf)
controls=observer["metadata_controls"](h,objects,graph,baseline,elf)
typed=observer["typed_graph"](h,objects,graph,elf,config)
assert controls["rejected"]==57 and controls["positive_objects"]==6
assert typed["exports"]==12 and typed["imports"]==6 and typed["actual_external_CALL_relocations"]==7
assert sum(c["metadata"]["bytes"] for c in canonical.values())==5952
report={"schema":"heptakernel.pmm-weight-six-object-source-saved-data-regression.v1",
 "status":"SIX_ORIGINAL_OBJECTS_AND_57_CONTROLS_PASS","method":identity(pathlib.Path(__file__).read_bytes()),
 "inputs":{k:identity(v) for k,v in files.items()},"configuration":identity(files["config"]),
 "canonical_objects":canonical,"source_signatures":signatures,"prior_receipts":receipts,
 "typed_graph":typed,"metadata_controls":controls,"HIA_compiler_GCC_linker_native_calls":0,
 "modified_ELF_executions":0,"seconds":round(time.monotonic()-started,6)}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
(ROOT/"graph-data-review.json").write_bytes(raw)
print(json.dumps({"status":report["status"],"report":identity(raw),"method":report["method"],
 "objects":6,"exports":12,"imports":6,"CALLs":7,"metadata_bytes":5952,"rejects":57,
 "external_processes":0,"seconds":report["seconds"]},sort_keys=True))
