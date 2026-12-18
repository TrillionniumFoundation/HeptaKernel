import base64,hashlib,io,json,lzma,stat,tarfile
from pathlib import Path
R=Path("/tmp/heptakernel-reciprocal-compile-seal-8180-02")
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def verify(b,e):
 i=ident(b);assert all(i[k]==e[k] for k in i);return i
b=(R/"archive-manifest.json").read_bytes();assert ident(b)["git_blob"]=="191b238b4163e0959f37f5dbc6af9ec17c6dc511";m=json.loads(b)
parts=[]
for x in m["parts"]:
 b=(R/x["path"]).read_bytes();verify(b,x);parts.append(b)
encoded=b"".join(parts);verify(encoded,m["complete_base64"]);assert (R/m["complete_base64"]["path"]).read_bytes()==encoded
assert encoded.endswith(b"\n") and b"\n" not in encoded[:-1]
archive=base64.b64decode(encoded[:-1],validate=True);verify(archive,m["archive"]);assert base64.b64encode(archive)+b"\n"==encoded and (R/m["archive"]["path"]).read_bytes()==archive
z=lzma.LZMADecompressor();raw=z.decompress(archive,max_length=134217729);assert z.eof and not z.unused_data and len(raw)<=134217728;verify(raw,m["uncompressed_tar"])
expected={x["path"]:x for x in m["members"]};assert len(expected)==68;files=dirs=0
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
 entries=tf.getmembers();assert len(entries)==68 and {e.name for e in entries}==set(expected)
 for e in entries:
  x=expected[e.name];assert stat.S_IMODE(e.mode)==x["mode"]
  p=Path(m["root"])/e.name
  assert not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==x["mode"]
  if x["kind"]=="directory":assert e.isdir() and p.is_dir();dirs+=1
  else:
   assert e.isfile() and e.size==x["bytes"] and p.is_file()
   with tf.extractfile(e) as f:b=f.read(e.size+1)
   verify(b,x);assert p.read_bytes()==b;files+=1
assert files==48 and dirs==20
print(json.dumps(dict(status="ROOT_RECIPROCAL_FULL_ARCHIVE_AND_RETAINED_SCENE_PASS",files=files,directories=dirs,archive=ident(archive),tar=ident(raw),original_failure_preserved="6bb136f69215e187e7f26f6d0e0b33ad9ab97eb4",new_subject_calls=0)))
