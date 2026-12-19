import ast,hashlib,json
from pathlib import Path
p=Path("/tmp/heptakernel-8180-helper-flags-k-01/check_ready_helper_flags_dataflow.py")
raw=p.read_bytes()
ident={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
assert ident=={"bytes":31147,"sha256":"6beab43f49415d3fec684027927f9d53f1e7343c1a3bc5cac21f630e07eeace6","git_blob":"c00085d96ca32c4f384aabd3495e7a34ce00075d"}
tree=ast.parse(raw)
imports=[n.names[0].name for n in tree.body if isinstance(n,ast.Import)]
assert imports==["argparse","collections","hashlib","json","os","re","stat","struct","sys","traceback"]
print(json.dumps({"status":"SOURCE_WHOLE_IDENTITY_AND_AST_PASS","source":ident,"imports":imports,"top_definitions":[n.name for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))],"dataflow_calls":0,"target_calls":0},sort_keys=True))
