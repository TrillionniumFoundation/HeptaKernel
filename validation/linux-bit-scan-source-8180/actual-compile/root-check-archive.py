import base64,gzip,hashlib,io,json,stat,tarfile
from pathlib import Path
R=Path("/tmp/heptakernel-bit-scan-compile-seal-8180-02")
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def check(b,x):
 i=ident(b);assert all(i[k]==x[k] for k in i);return i
raw=(R/"archive-manifest.json").read_bytes();assert ident(raw)["git_blob"]=="71b00dc93d9ca6cea526b28f66c744ee9a2d38ad";m=json.loads(raw)
enc=Path(m["canonical_base64"]["path"]).read_bytes();check(enc,m["canonical_base64"]);assert enc.endswith(b"\n") and b"\n" not in enc[:-1]
a=base64.b64decode(enc[:-1],validate=True);assert base64.b64encode(a)+b"\n"==enc;check(a,m["archive"]);assert Path(m["archive"]["path"]).read_bytes()==a
raw=gzip.decompress(a);check(raw,m["expanded_tar"]);assert len(raw)<134217728
expected={x["path"]:x for x in m["members"]};assert len(expected)==47
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
 entries=tf.getmembers();assert len(entries)==47 and {x.name for x in entries}==set(expected)
 for e in entries:
  x=expected[e.name];assert e.isfile() and e.size==x["bytes"] and stat.S_IMODE(e.mode)==x["mode"]
  with tf.extractfile(e) as f:b=f.read(e.size+1)
  check(b,x);p=Path(x["source"]);assert p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==x["mode"] and p.read_bytes()==b
assert m["qualification_count"]==0 and m["new_subject_calls"]==0
print(json.dumps(dict(status="ROOT_FULL_ARCHIVE_AND_CURRENT_RETAINED_BYTES_PASS",archive=ident(a),tar=ident(raw),members=47,original_task_files=40,all47_current_source_bytes_and_modes_match=True,original_shared49_postcheck=False,new_subject_calls=0)))
