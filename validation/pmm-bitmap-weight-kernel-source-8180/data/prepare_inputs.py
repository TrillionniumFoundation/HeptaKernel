#!/usr/bin/env python3
"""Pure saved-byte materialization only; no candidate or archive entry is run."""
import base64, hashlib, json, os
from pathlib import Path, PurePosixPath
ROOT = Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-integration-source-01")
def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
p=json.loads((ROOT/"prepare-inputs.json").read_bytes())
target=Path(p["root"]); assert target.resolve()==target and not target.exists()
os.umask(0o077)
target.mkdir(parents=True, mode=0o700)
rows=[]
for row in p["files"]:
    rel=PurePosixPath(row["path"]); assert not rel.is_absolute() and ".." not in rel.parts and str(rel)==row["path"]
    raw=row["text"].encode() if "text" in row else base64.b64decode(row["base64"],validate=True)
    assert ident(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")}
    dst=target/str(rel);dst.parent.mkdir(parents=True,exist_ok=True)
    with dst.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    dst.chmod(row["mode"]);assert dst.read_bytes()==raw and dst.stat().st_mode&0o777==row["mode"]
    rows.append({"label":row["label"],"path":str(dst),"mode":row["mode"],**ident(raw)})
prior=p["compiler_directory"]; base=Path(prior["root"])
seen=sorted(str(x.relative_to(base)) for x in base.rglob("*") if x.is_file())
assert seen==sorted(x["path"] for x in prior["files"])
for row in prior["files"]:
    path=base/row["path"];assert path.resolve()==path and not path.is_symlink()
    assert ident(path.read_bytes())=={k:row[k] for k in ("bytes","sha256","git_blob")}
r={"schema":"heptakernel.pmm-weight-kernel-input-materialization-observation.v1",
   "status":"FULL_INPUT_BYTES_PASS","root":str(target),"files":rows,
   "compiler_root":str(base),"compiler_files":len(prior["files"]),
   "compiler_bytes":sum(x["bytes"] for x in prior["files"]),
   "candidate_or_HIA_or_native_or_guest_calls":0}
out=ROOT/"input-materialization.json"
with out.open("x") as f:json.dump(r,f,indent=2,sort_keys=True);f.write("\n")
print(json.dumps({"status":r["status"],"files":len(rows),"input_bytes":sum(x["bytes"] for x in rows),
                  "compiler_files":r["compiler_files"],"compiler_bytes":r["compiler_bytes"],
                  "receipt":ident(out.read_bytes()),"candidate_calls":0},sort_keys=True))
