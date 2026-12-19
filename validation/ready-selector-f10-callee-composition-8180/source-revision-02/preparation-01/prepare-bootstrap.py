# SPDX-License-Identifier: MIT
import ast,hashlib,json,os,pathlib,stat
R=pathlib.Path("/tmp/heptakernel-8180-f10-callee-compose-l-01")
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
B=R/"preparation-01/preparation-bundle.json"
raw=B.read_bytes();assert identity(raw)["git_blob"]=="0b659cb63a4559daa691031eb8645791447d9262"
bundle=json.loads(raw)
changed=[]
for m in bundle["materials"]:
    p=pathlib.Path(m["path"])
    if str(p).startswith(str(R/"source-stage/materials")+"/"):
        s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1
        assert identity(p.read_bytes())=={k:m[k] for k in ("bytes","sha256","git_blob")}
        p.chmod(0o600);changed.append(str(p))
for p in (R,R/"source-stage",R/"source-stage/materials",R/"preparation-01"):
    assert p.is_dir() and not p.is_symlink();p.chmod(0o700)
P=R/"preparation-01/prepare-new-data.py"
method=P.read_bytes();assert identity(method)["git_blob"]=="edf039b21a68a7df5dcf26a14dcdc12dae721875"
tree=ast.parse(method.decode("ascii"),filename=str(P));P.chmod(0o600);B.chmod(0o600)
assert len(changed)==33
fresh=[R/"data-01",R/"observation-01.stdout",R/"observation-01.stderr",R/"inputs",R/"input-plan.json",R/"observe-callee-composition-once.py"]
assert all(not p.exists() and not p.is_symlink() for p in fresh)
print(json.dumps({"schema":"heptakernel.f10-callee-preparation-static-bootstrap.v1","status":"NEW_TRANSPORT_WHOLE_PINS_MODES_AND_PREPARER_AST_MATCH","preparer":identity(method),"bundle":identity(raw),"new_text_files":len(changed),"fresh_paths":[str(p) for p in fresh],"preparer_AST_definitions":len([n for n in tree.body if isinstance(n,ast.FunctionDef)]),"observer_or_module_calls":0},sort_keys=True))
