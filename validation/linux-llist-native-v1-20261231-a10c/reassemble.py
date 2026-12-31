#!/usr/bin/env python3
"""Reassemble exact archive bytes from published parts; never execute archive contents."""
from pathlib import Path
import argparse,hashlib,json,os
def require(value,message):
    if not value:raise ValueError(message)
def identity(path):
    raw=path.read_bytes()
    return len(raw),hashlib.sha256(raw).hexdigest(),hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--manifest",type=Path,default=Path(__file__).with_name("publication-plan.json"))
p.add_argument("--parts",type=Path,default=Path(__file__).resolve().parent)
p.add_argument("--output",type=Path,required=True)
args=p.parse_args()
manifest=json.loads(args.manifest.read_bytes())
expected=manifest["archive"]
require(not args.output.exists(),"Output must be fresh")
offset=0;sha256=hashlib.sha256()
with args.output.open("xb") as stream:
    for part in sorted(manifest["parts"],key=lambda row:row["offset"]):
        name=Path(part["repository_path"]).name
        require(part["offset"]==offset and name not in ("",".",".."),"Noncontiguous part plan")
        source=args.parts/name
        length,digest,git=identity(source)
        require((length,digest,git)==(part["bytes"],part["sha256"],part["git_blob_sha1"]),"Part identity differs: "+name)
        with source.open("rb") as chunk:
            while True:
                raw=chunk.read(1048576)
                if not raw:break
                stream.write(raw);sha256.update(raw);offset+=len(raw)
    stream.flush();os.fsync(stream.fileno())
require((offset,sha256.hexdigest())==(expected["bytes"],expected["sha256"]),"Reassembled archive differs")
require(identity(args.output)==(expected["bytes"],expected["sha256"],expected["git_blob_sha1"]),"Reassembled persisted identity differs")
print(json.dumps(dict(status="PASS",output=str(args.output.resolve()),bytes=offset,sha256=sha256.hexdigest(),
    git_blob_sha1=expected["git_blob_sha1"],compiler_invocations=0,native_library_calls=0),sort_keys=True))
