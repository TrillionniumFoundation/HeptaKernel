from pathlib import Path, PurePosixPath
import ast, builtins, hashlib, json, re, struct
ROOT=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-catalog-adoption-01")
BUILDER=Path("/workspace/scratch/8180d1087e74/source-review-02/pit-compile-preparation-01/tools/build_hia_libraries.py")
OBJECTS={"ready-bit-scan":Path("/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-unit-01/candidate.o"),"bit-scan":Path("/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-unit-01/provider.o")}
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def require(ok,message):
 if not ok: raise ValueError(message)
paths={"before":ROOT/"catalog-before.json","after":ROOT/"catalog-after.json","builder":BUILDER}
raw={k:p.read_bytes() for k,p in paths.items()}
pins={"before":"ca558bd5143636bd7c59e7f44c3fc17b0a9f7c58","after":"f5393d7edcb5149192b02585e1193f8de0feb0ff","builder":"9409ff448da41343935c761ab458cefb1dce706a"}
require(all(identity(raw[k])["git_blob"]==v for k,v in pins.items()),"complete fixed text inputs")
functions={"need","identity","canonical_object","reject_constant","unique_object","digest_shape","source_parts","abi_signature","validate_abi_row","dependency_graph","validate_manifest","requested_component_names","resolve_components","select_components","require_identity"}
constants={"SOURCE_PROFILE","METADATA_PROFILE","METADATA_PROFILE_V2","MAX_COMPONENTS","MAX_MANIFEST_COMPONENTS","MAX_SOURCE","MAX_FILE","ELF_HEADER","SECTION","SYMBOL","RELA"}
nodes=[]; seen=set()
for node in ast.parse(raw["builder"]).body:
 name=node.name if isinstance(node,ast.FunctionDef) else node.targets[0].id if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) else None
 if (isinstance(node,ast.FunctionDef) and name in functions) or (isinstance(node,ast.Assign) and name in constants):
  require(name not in seen,"unique selected declaration");seen.add(name);nodes.append(node)
require(seen==functions|constants,"exact selected data declarations")
scope={"__builtins__":{k:getattr(builtins,k) for k in ("all","any","bytearray","bytes","dict","enumerate","int","len","list","range","set","str","tuple","type","ValueError","zip")},"hashlib":hashlib,"re":re,"struct":struct,"PurePosixPath":PurePosixPath}
exec(compile(ast.Module(body=nodes,type_ignores=[]),"<fixed data declarations>","exec",dont_inherit=True,optimize=0),scope)
require(not any(k in scope for k in ("build","run_compiler","main","load_manifest","limits")),"execution entry points absent")
old=json.loads(raw["before"],object_pairs_hook=scope["unique_object"],parse_constant=scope["reject_constant"])
new=json.loads(raw["after"],object_pairs_hook=scope["unique_object"],parse_constant=scope["reject_constant"])
scope["validate_manifest"](old);scope["validate_manifest"](new)
require(len(old["components"])==5 and len(new["components"])==6 and new["components"][:5]==old["components"],"previous five rows retained")
require(all(old[k]==new[k] for k in ("schema","source_profile","compiler","metadata_profile")),"fixed compiler and profiles")
for row in old["components"]:
 require(scope["resolve_components"](old,row["id"])==scope["resolve_components"](new,row["id"]),"old selection unchanged")
selected=scope["resolve_components"](new,"ready-bit-scan")
require(selected["resolved"]==["bit-scan","ready-bit-scan"],"one explicit provider first")
all_selection=scope["resolve_components"](new,"all")
require(len(all_selection["resolved"])==6 and len(set(all_selection["resolved"]))==6,"six total without duplicated provider")
checked=[]; object_raw={}
for row in scope["select_components"](new,"ready-bit-scan"):
 b=OBJECTS[row["id"]].read_bytes();object_raw[row["id"]]=b
 scope["require_identity"](b,row["expected_object"],"existing object")
 imports=row.get("imports",[])
 metadata={"source_export_order":[x["name"] for x in row["exports"]],"source_import_order":[x["name"] for x in imports],"exports":{x["name"]:x for x in row["exports"]},"imports":{x["name"]:x for x in imports}}
 config={**new["metadata_profile"],"records":len(row["exports"])+len(imports),"external_calls":sum(x["call_sites"] for x in imports)}
 canonical=scope["canonical_object"](b,metadata,config,row.get("expected_relocations",[]))
 require(all(canonical[k][f]==row["expected_"+k][f] for k in ("text","metadata") for f in ("bytes","sha256")),"whole section identities")
 checked.append({"id":row["id"],"object":identity(b),"canonical":canonical})
require(all(paths[k].read_bytes()==b for k,b in raw.items()),"text input reread")
require(all(OBJECTS[k].read_bytes()==b for k,b in object_raw.items()),"object input reread")
report={"schema":"heptakernel.ready-library-catalog-data.v1","status":"PASS_SIX_ENTRY_SCHEMA_AND_SELECTED_COMPLETE_OBJECTS_NO_BUILD","inputs":{k:identity(b) for k,b in raw.items()},"previous_five_rows_retained":True,"old_selections_unchanged":True,"selected":selected,"all_selection":all_selection,"components":checked,"selected_original_functions":sorted(functions),"selected_original_constants":sorted(constants),"builder_module_imported":False,"new_compiler_calls":0,"new_linker_calls":0,"new_native_calls":0,"full_six_component_build_run":False,"full_source_bodies_reparsed":False}
result=(json.dumps(report,indent=2)+"\n").encode()
with (ROOT/"data-result.json").open("xb") as f: f.write(result)
require((ROOT/"data-result.json").read_bytes()==result,"report readback")
print(json.dumps({"status":report["status"],"report":identity(result),"components":6,"objects_checked":2,"compiler_calls":0,"native_calls":0}))
