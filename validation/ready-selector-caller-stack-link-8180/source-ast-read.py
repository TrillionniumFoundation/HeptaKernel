import ast,hashlib,json,pathlib
p=pathlib.Path("/tmp/heptakernel-8180-caller-stack-link-k-01/review_caller_stack_evidence.py")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
raw=p.read_bytes()
assert ident(raw)=={"bytes":33668,"sha256":"a3cdf2b85306097318460b7c6e29c6fa70ce65ecd08cbcf5837818b3e9ef8b2b","git_blob":"49981fd77714b1db0c480d8307f2da879c357f43"}
tree=ast.parse(raw)
imports=[]
for n in ast.walk(tree):
 if isinstance(n,ast.Import): imports.extend(x.name for x in n.names)
 if isinstance(n,ast.ImportFrom): imports.append(n.module)
 if isinstance(n,ast.Call) and isinstance(n.func,ast.Name): assert n.func.id not in {"exec","eval","compile","__import__"}
assert sorted(imports)==["hashlib","json","os","pathlib","re","stat","sys"]
pins=ast.literal_eval(next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="PINS" for t in n.targets)))
inputs={}
for role,pin in pins.items():
 path=pathlib.Path(pin["path"]) if "path" in pin else p.parent/pin["file"]
 b=path.read_bytes()
 assert ident(b)=={k:pin[k] for k in ("bytes","sha256","git_blob")}
 inputs[role]=ident(b)
print(json.dumps({"status":"SOURCE_AST_AND_SIX_FIXED_INPUTS_PASS","method":ident(raw),"inputs":inputs,"input_bytes":sum(x["bytes"] for x in inputs.values()),"method_invocations":0,"target_invocations":0},sort_keys=True))
