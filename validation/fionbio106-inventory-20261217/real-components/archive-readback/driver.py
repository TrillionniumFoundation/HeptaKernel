#!/usr/bin/env python3
"""Read every preserved archive member; execute no native subject."""
import hashlib,io,json,tarfile
from pathlib import Path
SPECS=json.loads("[{\"kind\":\"archive\",\"archive\":{\"bytes\":8979030,\"path\":\"/data/heptakernel-284970-build/fionbio106-inventory-eba0b32-components-v2/artifacts.tar.gz\",\"sha256\":\"86967ae26188fded24b5bf6ac92dd5e2462c777975c22a80a2929bcdeed0fb5f\"},\"version\":\"2067:27348743:8979030:1797547298929390345:1797547298929390345\",\"manifest\":{\"bytes\":102986,\"path\":\"/data/heptakernel-284970-build/fionbio106-inventory-eba0b32-components-v2/artifact-manifest.json\",\"sha256\":\"392c316f6f9b1c4a73ca4d785cf648e2ea9fa218cd6450a08f4dcda13831ac1e\"},\"files\":386},{\"kind\":\"stack_failed_archive\",\"archive\":{\"bytes\":724657,\"path\":\"/data/heptakernel-284970-build/fionbio106-stack-preflight19-v1/artifacts.tar.gz\",\"sha256\":\"be327664dff340028dbc058ba4df0105dbf4f443d54b09393e1d0f8c33aa9c68\"},\"version\":\"2067:27418106:724657:1797547825867795552:1797547825867795552\",\"manifest\":{\"bytes\":5009,\"path\":\"/data/heptakernel-284970-build/fionbio106-stack-preflight19-v1/artifact-manifest.json\",\"sha256\":\"e57527c6b6d4c63d4cdea494a76dfef2cd7fb95b1e4618d0b8091097d6100efc\"},\"files\":18},{\"kind\":\"stack_passed_archive\",\"archive\":{\"bytes\":1171680,\"path\":\"/data/heptakernel-284970-build/fionbio106-stack-preflight19-v2/artifacts.tar.gz\",\"sha256\":\"66fe449f711fd43a24d33adbaf2a73e945da8ac5ba902db574e5db47c63d0c14\"},\"version\":\"2067:27421243:1171680:1797548259739862654:1797548259739862654\",\"manifest\":{\"bytes\":6273,\"path\":\"/data/heptakernel-284970-build/fionbio106-stack-preflight19-v2/artifact-manifest.json\",\"sha256\":\"146c01a2f1c8b97266d8b305959fb252f30dffb2700650aacaa92abfc18060ed\"},\"files\":23}]")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def version(path):
    s=path.stat()
    return ":".join(map(str,(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)))
results=[]
for spec in SPECS:
    a=spec["archive"];p=Path(a["path"]);before=version(p)
    assert before==spec["version"]
    data=p.read_bytes()
    assert len(data)==a["bytes"] and sha(data)==a["sha256"]
    m=spec["manifest"];saved=Path(m["path"]).read_bytes()
    assert len(saved)==m["bytes"] and sha(saved)==m["sha256"]
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as archive:
        members=archive.getmembers();names=[row.name for row in members]
        assert len(names)==len(set(names))==spec["files"]+1
        assert all(row.isfile() for row in members)
        recorded=archive.extractfile("artifact-manifest.json").read()
        assert recorded==saved
        manifest=json.loads(recorded)
        assert len(manifest["files"])==spec["files"]
        assert set(names)==set(manifest["files"])|{"artifact-manifest.json"}
        total=0
        for name,row in manifest["files"].items():
            member=archive.getmember(name);raw=archive.extractfile(member).read()
            assert len(raw)==member.size==row["bytes"] and sha(raw)==row["sha256"],name
            total+=len(raw)
    assert version(p)==before and sha(p.read_bytes())==a["sha256"]
    assert Path(m["path"]).read_bytes()==saved
    results.append(dict(kind=spec["kind"],archive=a,version=before,
        archive_members=spec["files"]+1,manifest_files=spec["files"],
        all_member_bytes_read=total+len(saved),complete_members_and_sha256_verified=True))
print(json.dumps(dict(schema="heptakernel.fionbio106-original-archives-readback.v1",
    status="PASS",archives=results,new_native_calls=0,new_native_compilations=0,
    new_guest_executions=0,original_artifact_writes=0),sort_keys=True),flush=True)
