#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Split the completed immutable XZ for Git transport without rereading a full tar."""
import hashlib,json,pathlib,sys
base=pathlib.Path(sys.argv[1]).resolve()
root=base/"source/validation/exec-joint-path-admit-v1-20261231/completed-source-data"
part_size=131072
parts=[];joined=hashlib.sha256();total=0
with (root/"evidence.tar.xz").open("rb") as source:
    for i in range(1000):
        value=source.read(part_size)
        if not value:break
        name="evidence.tar.xz.part-"+str(i).zfill(4)
        p=root/name
        with p.open("xb") as f:f.write(value)
        assert p.read_bytes()==value
        parts.append(dict(path=name,bytes=len(value),sha256=hashlib.sha256(value).hexdigest()))
        joined.update(value);total+=len(value)
    else:raise ValueError("too many parts")
raw=(root/"manifest.json").read_bytes();manifest=json.loads(raw)
assert total==manifest["archive"]["bytes"] and joined.hexdigest()==manifest["archive"]["sha256"]
index=dict(schema="heptakernel.disk-init-exec-joint-admit-publication.v1",archive=manifest["archive"],
    manifest=dict(path="manifest.json",bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()),
    part_size_limit=part_size,parts=parts)
(root/"publication-index.json").write_text(json.dumps(index,indent=2,sort_keys=True)+"\n")
print(json.dumps(index,sort_keys=True))
