import ast,hashlib,json
from pathlib import Path
p=Path("/tmp/heptakernel-8180-source-machine-join-k-01/join_ready_source_machine_evidence.py")
raw=p.read_bytes()
ident={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
assert ident=={"bytes":25005,"sha256":"04f57f24fc079a7a3c7b63178cd9bc29edbf40c9182ec8eb3ed8eb067ffe3191","git_blob":"9422e638c2c5582435f4a4faf5ad08bbde0f2618"}
tree=ast.parse(raw)
print(json.dumps({"status":"SOURCE_IDENTITY_AST_PASS","source":ident,"top_definitions":[n.name for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))],"join_calls":0,"BDD_decoder_target_calls":0},sort_keys=True))
