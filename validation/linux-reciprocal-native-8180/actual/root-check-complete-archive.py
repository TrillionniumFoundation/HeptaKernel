import base64, hashlib, io, json, lzma, os, stat, tarfile
from pathlib import Path
P=json.loads("{\"root\":\"/tmp/heptakernel-reciprocal-native-8180-01\",\"seal_root\":\"/tmp/heptakernel-reciprocal-native-seal-8180-01\",\"manifest\":{\"bytes\":9236,\"git_blob\":\"21514cfc9dca51bcc09a9dfd34c6334af8b0fdc5\",\"sha256\":\"3976f2d22f739965836605e79d03db989093acc6bee654d43d75d652dd80b173\"},\"archive\":{\"local_path\":\"/tmp/heptakernel-reciprocal-native-seal-8180-01/native-scene.tar.xz\",\"bytes\":44516,\"git_blob\":\"d9b5eced95aa257a14700c3a8edc4e5363a6b4ed\",\"sha256\":\"286ade0c0bca96562157c096702099e262aae517578523b4e574b0c8c5a33ef1\",\"manifest\":{\"bytes\":9236,\"git_blob\":\"21514cfc9dca51bcc09a9dfd34c6334af8b0fdc5\",\"sha256\":\"3976f2d22f739965836605e79d03db989093acc6bee654d43d75d652dd80b173\"},\"task_root\":\"/tmp/heptakernel-reciprocal-native-8180-01\",\"task_files\":21,\"member_count\":25,\"all_member_bytes_and_modes_verified\":true,\"complete_base64\":{\"bytes\":59357,\"git_blob\":\"52103436f1ec3ef80ed1e8fe6c25b13624ede12b\",\"sha256\":\"b836f4195ae60837a0ab2ad12650e65d98c2fde2a625d33b7e6ba7b39d813e8c\"},\"parts\":[{\"bytes\":24000,\"git_blob\":\"452e687d7939a6ef1d9efb3e24f1318783695d26\",\"mode\":384,\"path\":\"transport/part-001.b64\",\"sha256\":\"f3d526134d965c625e8a47c256dea4a881d5f32da9b893285204221ad6f6651f\"},{\"bytes\":24000,\"git_blob\":\"5235ffa9986bb5aaf4381675983ce7606c8509ad\",\"mode\":384,\"path\":\"transport/part-002.b64\",\"sha256\":\"f35c7b667a10c73f808e5e4b710616070b0d203c5754dc356ad60485d63e7eb9\"},{\"bytes\":11357,\"git_blob\":\"420cf0697c0df141499efb24ca2fae215517bdcb\",\"mode\":384,\"path\":\"transport/part-003.b64\",\"sha256\":\"a53aa089016c49811a815ba9d3348604bbd0bd84214e5f030e7bb666bb5910e1\"}],\"uncompressed_tar\":{\"bytes\":337920,\"git_blob\":\"e939cb859f8c707eab02c2ae1cf86842480a0dd9\",\"sha256\":\"fe88b6bc886af85de6e70fcc2adef9090dd23d9bbf42af75e4e16c76d0e2e02d\"},\"uncompressed_tar_written_to_disk\":false},\"post\":{\"bytes\":61780,\"git_blob\":\"0ef8d333f2dce9fc56c0485005a62888656922db\",\"sha256\":\"21c0fc5c74c4518f120b993a28a73635d6af052c3f2ac2cffba081f90fa8237c\"}}")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def check(b, expected):
 actual=ident(b)
 assert all(actual[k]==expected[k] for k in ("bytes","sha256","git_blob")), (actual,expected)
 return b
def read(p,expected):
 p=Path(p); assert not p.is_symlink() and p.is_file(),str(p)
 if "mode" in expected: assert stat.S_IMODE(p.stat().st_mode)==expected["mode"],str(p)
 return check(p.read_bytes(),expected)
root=Path(P["root"]);seal=Path(P["seal_root"])
manifest=json.loads(read(seal/"archive-manifest.json",P["manifest"]))
post=json.loads(read(root/"actual-review/post-inputs.json",P["post"]))
archive=read(seal/"native-scene.tar.xz",P["archive"])
parts=b"".join(read(seal/x["path"],x) for x in manifest["parts"])
check(parts,manifest["complete_base64"])
assert parts.endswith(b"\n") and base64.b64encode(archive)+b"\n"==parts
assert base64.b64decode(parts[:-1],validate=True)==archive
raw=lzma.decompress(archive);check(raw,manifest["uncompressed_tar"])
expected={x["path"]:x for x in manifest["members"]};assert len(expected)==manifest["member_count"]
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
 members=tf.getmembers(); assert len(members)==len(expected) and {x.name for x in members}==set(expected)
 for member in members:
  row=expected[member.name]; assert member.mode==row["mode"]
  source=root if member.name=="." else root/member.name
  assert not source.is_symlink() and stat.S_IMODE(source.stat().st_mode)==row["mode"]
  if row["kind"]=="directory": assert member.isdir() and source.is_dir()
  else:
   assert member.isfile();payload=tf.extractfile(member).read();check(payload,row)
   assert payload==read(source,row)
files={str(x.relative_to(root)) for x in root.rglob("*") if x.is_file()}
assert files=={x["path"] for x in manifest["members"] if x["kind"]=="file"}
rows=post["original137_inputs"];assert len(rows)==137
for path,row in rows.items(): read(path,row)
print(json.dumps({"status":"ROOT_COMPLETE_RECIPROCAL_NATIVE_ARCHIVE_AND_POST_INPUT_PASS","archive":ident(archive),"whole_tar":ident(raw),"archive_members":len(expected),"regular_files":len(files),"original_inputs_rechecked":len(rows),"all_member_bytes_and_modes_equal":True,"all_current_input_bytes_and_modes_equal":True,"all_base64_parts_inverse_equal":True,"new_subject_calls":0},sort_keys=True))
