import ast,hashlib,json,pathlib
p=pathlib.Path("/tmp/heptakernel-8180-machine-flags-join-k-01/join_machine_flags_saved_results.py")
raw=p.read_bytes()
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
expected={"bytes":40224,"sha256":"0d9bb0805b869b6556ceeb230b87d3f3bb9ec6d700c2e1034463209d2bbae380","git_blob":"4388e4706c8e5f1b36ae4b80e653c290fb23f597"}
assert identity(raw)==expected
tree=ast.parse(raw)
imports=[]
for node in ast.walk(tree):
 if isinstance(node,ast.Import): imports.extend(x.name for x in node.names)
 if isinstance(node,ast.ImportFrom): imports.append(node.module)
 if isinstance(node,ast.Call) and isinstance(node.func,ast.Name): assert node.func.id not in {"exec","eval","compile","__import__"}
assert sorted(imports)==["hashlib","json","os","pathlib","stat","sys","time"]
pins=ast.literal_eval(next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="PINS" for t in n.targets)))
checked={}
for name,pin in pins.items():
 b=(p.parent/"inputs"/pin["file"]).read_bytes()
 assert identity(b)=={k:pin[k] for k in ("bytes","sha256","git_blob")}
 checked[name]=identity(b)
print(json.dumps({"status":"NEW_SOURCE_AST_AND_FIXED_INPUTS_PASS","method":identity(raw),"inputs":checked,"input_count":len(checked),"input_bytes":sum(x["bytes"] for x in checked.values()),"imports":imports,"join_function_invocations":0,"old_method_calls":0,"target_calls":0},sort_keys=True))
