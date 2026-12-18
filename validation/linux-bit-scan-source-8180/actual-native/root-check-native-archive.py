import base64,gzip,hashlib,io,json,stat,tarfile
from pathlib import Path
R=Path("/tmp/heptakernel-bit-scan-native-seal-8180-01")
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def check(b,x):
 i=ident(b);assert all(i[k]==x[k] for k in i);return i
b=(R/"archive-manifest.json").read_bytes();assert ident(b)["git_blob"]=="609eabfd4ab593dff1fa97abc5396e3d08610b49";m=json.loads(b)
enc=Path(m["canonical_base64"]["path"]).read_bytes();check(enc,m["canonical_base64"]);a=base64.b64decode(enc[:-1],validate=True);assert base64.b64encode(a)+b"\n"==enc
check(a,m["archive"]);assert Path(m["archive"]["path"]).read_bytes()==a;raw=gzip.decompress(a);check(raw,m["expanded_tar"]);assert len(raw)==204800
expected={x["path"]:x for x in m["members"]};assert len(expected)==15
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
 entries=tf.getmembers();assert len(entries)==15 and {e.name for e in entries}==set(expected)
 for e in entries:
  x=expected[e.name];assert e.isfile() and e.size==x["bytes"] and stat.S_IMODE(e.mode)==x["mode"]
  with tf.extractfile(e) as f:b=f.read(e.size+1)
  check(b,x);p=Path(x["source"]);assert p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==x["mode"] and p.read_bytes()==b
b=(R/"custody.json").read_bytes();assert ident(b)["git_blob"]=="d956c8e016564ef56ab7531efadccab00a0830d8";post=json.loads(b)["postchecked_original_inventory"];assert len(post)==132
for path,x in post.items():
 p=Path(path);assert p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==x["mode"];check(p.read_bytes(),x)
print(json.dumps(dict(status="ROOT_FULL_NATIVE_ARCHIVE_AND_POST_INPUTS_PASS",members=15,original_native_files=14,post_files=132,archive=ident(a),tar=ident(raw),subject_calls=0)))
