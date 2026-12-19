import ast,hashlib,json,pathlib,re
method=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-decode-k-01/decode_ready_caller_prefixes.py")
paths={"object":"/tmp/heptakernel-8180-next-nine-compile-01/pairs/stack_bounded_dispatch/output-1","disassembly":"/tmp/heptakernel-8180-ready-static-data-k-02/data-01/disassembly.stdout","source":"/tmp/heptakernel-8180-next-nine-compile-01/pairs/stack_bounded_dispatch/input.hepta","stack":"/tmp/heptakernel-8180-caller-stack-link-k-01/inputs/stack-result.json","scope":"/tmp/heptakernel-8180-caller-prefix-decode-k-01/inputs/proposed-scope.json","baseline":"/tmp/heptakernel-8180-caller-prefix-decode-k-01/inputs/baseline-decoder.py.txt"}
copied=["Refusal","require","identity","stable_read","reg","set_access","Bytes","modrm","immediate","flags_for","decode_one","decode_interval","split_att_operands","att_register","att_operand","normalize_att","projected_decode","json_bytes","write_new"]
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
raw=method.read_bytes()
assert identity(raw)=={"bytes":53756,"sha256":"5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349","git_blob":"e50502bd71132f7e8d4d973bb912dc99105fb20c"}
tree=ast.parse(raw)
imports=[]
for n in ast.walk(tree):
 if isinstance(n,ast.Import): imports.extend(x.name for x in n.names)
 if isinstance(n,ast.ImportFrom): imports.append(n.module)
 if isinstance(n,ast.Call) and isinstance(n.func,ast.Name): assert n.func.id not in {"eval","exec","compile","__import__"}
assert sorted(imports)==["argparse","collections","hashlib","json","os","re","stat","struct","sys","traceback"]
pins=ast.literal_eval(next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="PINS" for t in n.targets)))
data={}
for role,pin in pins.items():
 data[role]=pathlib.Path(paths[role]).read_bytes()
 assert identity(data[role])==pin
old=data["baseline"].decode("ascii")
oldtree=ast.parse(old)
olddefs={n.name:ast.get_source_segment(old,n) for n in oldtree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
newtext=raw.decode("ascii")
newdefs={n.name:ast.get_source_segment(newtext,n) for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
for name in copied: assert olddefs[name]==newdefs[name],name
scope=json.loads(data["scope"])
lines=data["disassembly"].decode("ascii").splitlines(keepends=True)
slices=[]
for p in scope["prefixes"]:
 selected=[]
 for line in lines:
  m=re.match(r"\s*([0-9a-f]+):\t",line)
  if m and p["entry"]<=int(m[1],16)<p["end"]: selected.append(line)
 b="".join(selected).encode("ascii")
 assert len(selected)==p["listing_instruction_rows"]
 assert identity(b)==p["complete_saved_listing_slice"]
 slices.append({"name":p["name"],"rows":len(selected),"identity":identity(b)})
print(json.dumps({"status":"NEW_SOURCE_AST_COPY_AND_SIX_INPUT_PINS_PASS","source":identity(raw),"inputs":{k:identity(v) for k,v in data.items()},"input_bytes":sum(len(v) for v in data.values()),"copied_complete_definitions":len(copied),"saved_listing_slice_pins":slices,"imports":imports,"new_decoder_invocations":0,"old_decoder_invocations":0,"target_execution":0},sort_keys=True))
