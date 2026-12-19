#!/usr/bin/env python3
"""Read only: literal JSON field paths in source AST; never call checker functions."""
import ast,hashlib,json,os
from pathlib import Path
BASE=Path("/tmp/heptakernel-8180-f11-composition-k-01")
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
meta=json.loads((BASE/"fixed-input-origins.json").read_bytes());fixed=meta["fixed"]
s=(BASE/"join_f11_conditional.py").read_bytes()
assert ident(s)=={"bytes":123799,"sha256":"f6ba1838575a0b434872030b01c3101974197f84c9ffe9a9b6b8b80acb8d23b7","git_blob":"cbb0ff66c70e7e319cfabe61b57565927103a55c"}
data={};before={}
for role,pin in fixed.items():
 b=Path(pin["path"]).read_bytes();assert ident(b)=={k:pin[k] for k in ident(b)};before[role]=ident(b)
 if b[:1] in (b"{",b"["):data[role]=json.loads(b,parse_float=lambda n:{"uninterpreted_decimal":n})
aliases={k:(k,[]) for k in data}
aliases.update({"f":("flags",["function"]),"rel":("tail",["conditional_relation"]),"ep":("tail",["explicit_premises"]),"te":("tail_interface",["tail_entry"]),"normal":("tail_interface",["normal_cmpxchg64"]),"contract":("tail_interface",[]),"reader_ex":("reader_original",[]),"reader_recipe":("reader_recipe",[]),"sx":("shifts_original",[]),"sq":("shifts_recipe",[]),"tx":("tail_original",[]),"tq":("tail_recipe",[]),"px":("tail_peer_original",[]),"pv":("tail_peer_original",["reviewer_v2"]),"fq":("flags_recipe",[])})
def chain(n):
 keys=[]
 while isinstance(n,ast.Subscript):
  if not isinstance(n.slice,ast.Constant) or type(n.slice.value) not in (str,int):return None
  keys.insert(0,n.slice.value);n=n.value
 return (n.id,keys) if isinstance(n,ast.Name) else None
out=[];missing=[]
for fn in ast.parse(s).body:
 if not isinstance(fn,ast.FunctionDef):continue
 amap=dict(aliases)
 if fn.name=="whole_saved_origins":amap["fx"]=("flags_original",[])
 if fn.name=="boundary_primitive_tail_join":amap["fx"]=("tail_interface",["fixed_evidence"]);amap["paper"]=("primitive",[])
 if fn.name=="saved_shift_alignment_join":amap["paper"]=("paper",[])
 for n in ast.walk(fn):
  if not isinstance(n,ast.Subscript):continue
  item=chain(n)
  if not item or item[0] not in amap:continue
  role,prefix=amap[item[0]];path=prefix+item[1];v=data[role]
  try:
   for key in path:v=v[key]
   rec={"function":fn.name,"line":n.lineno,"role":role,"path":path,"type":type(v).__name__}
   if isinstance(v,(bool,type(None),str,int)) and len(str(v))<=160:rec["literal_value"]=v
   out.append(rec)
  except (KeyError,IndexError,TypeError) as e:missing.append({"function":fn.name,"line":n.lineno,"role":role,"path":path,"error":str(e)})
for role,pin in fixed.items():assert ident(Path(pin["path"]).read_bytes())==before[role]
assert (BASE/"join_f11_conditional.py").read_bytes()==s
r={"schema":"heptakernel.f11-composition-literal-path-inspection.v1","scope":"AST literal subscript presence/type only; no checker, proof, decoder or target call","source":ident(s),"complete_input_hashes":before,"static_path_records":out,"missing_static_paths":missing,"dynamic_paths_not_evaluated":True,"whole_postreads_equal":True,"checker_calls":0}
b=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode()
fd=os.open(BASE/"literal-path-inspection-01.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"wb") as f:f.write(b)
print(json.dumps({"report":ident(b),"records":len(out),"missing":missing,"checker_calls":0},sort_keys=True))
