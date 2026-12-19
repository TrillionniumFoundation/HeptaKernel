# SPDX-License-Identifier: GPL-2.0-only
"""Parse the new review method as data, without importing it."""
import ast, hashlib, json, sys
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-next-nine-stack-data-peer-01")
def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
raw=(ROOT/"review-stack-difference.py").read_bytes()
assert ident(raw)=={"bytes":40693,"sha256":"204cf477b9992a0d37cb852e2a79f59c879c8f66abe4d975922acb0cbff4f5e8","git_blob":"6c0fbec6d10652ce792c08a7c0e07e555e5e6f1f"}
plan_raw=(ROOT/"inputs.json").read_bytes()
assert ident(plan_raw)=={"bytes":7741,"sha256":"5958bc91c9dac3699ce7e0a709b7dd2ff31c7f4888dc4ced3cfb3ee8983d8806","git_blob":"1288627d2ac6710a2e5a35aa73fc1707ff59e8bb"}
tree=ast.parse(raw,filename=str(ROOT/"review-stack-difference.py"))
imports=[]
for node in ast.walk(tree):
    if isinstance(node,ast.Import): imports.extend(x.name for x in node.names)
    elif isinstance(node,ast.ImportFrom): imports.append(node.module)
    elif isinstance(node,ast.Call):
        if isinstance(node.func,ast.Name): assert node.func.id not in {"eval","exec","compile","__import__"}
        elif isinstance(node.func,ast.Attribute): assert node.func.attr not in {"Popen","system","fork","execve","dlopen","CDLL"}
assert set(imports)=={"collections","hashlib","json","os","re","resource","stat","struct","sys","pathlib"}
assert not (ROOT/"analysis-01").exists()
p=json.loads((ROOT/"preparation.json").read_bytes())
assert p["status"]=="COMPLETE_FIXED_DATA_COPIES_POSTREAD_EQUAL" and p["file_count"]==19 and p["file_bytes"]==1299566
assert not (ROOT/"preparation-failure.json").exists()
print(json.dumps({"status":"SOURCE_AST_AND_FIXED_PLAN_PREFLIGHT_PASS","method":ident(raw),
                  "plan":ident(plan_raw),"AST_nodes":sum(1 for _ in ast.walk(tree)),
                  "imports":sorted(set(imports)),"method_invocations":0,
                  "compiler_calls":0,"target_calls":0,"python":sys.version},sort_keys=True))
