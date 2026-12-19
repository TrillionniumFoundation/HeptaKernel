import base64,gzip,hashlib,io,json,os,pathlib,tarfile
root=pathlib.Path("/tmp/heptakernel-8180-f12-pre-atomic-publication-r-01/custody")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def triple(x):
 return {k:x[k] for k in ("bytes","sha256","git_blob")}
manifest_raw=(root/"archive-manifest.json").read_bytes()
assert ident(manifest_raw)=={"bytes":14990,"sha256":"a1838926634f793b8615b7ab8bfacefa9431504c5bdada258917858e48780445","git_blob":"704e104477fa74be5697cbfb3891610ede5c9736"}
m=json.loads(manifest_raw);parts=[];captured=[(root/"archive-manifest.json",manifest_raw)]
for row in m["parts"]:
 p=root/row["path"];b=p.read_bytes();assert ident(b)==triple(row);captured.append((p,b));parts.append(b.strip())
compressed=base64.b64decode(b"".join(parts),validate=True)
assert ident(compressed)==m["gzip"] and len(parts)==11
assert (root/"original-data.tar.gz").read_bytes()==compressed
with gzip.GzipFile(fileobj=io.BytesIO(compressed),mode="rb") as f:
 tar=f.read(m["raw_tar"]["bytes"]+1)
assert ident(tar)==m["raw_tar"]
expected={x["archive_member"]:x for x in m["members"]};assert len(expected)==len(m["members"])==38
observed=[];contents={}
with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
 members=tf.getmembers()
 assert len(members)==38 and len({x.name for x in members})==38
 for entry in members:
  assert entry.isfile() and not entry.issym() and not entry.islnk() and entry.mode==0o600
  assert entry.name in expected and not entry.name.startswith("/") and ".." not in pathlib.PurePosixPath(entry.name).parts
  raw=tf.extractfile(entry).read()
  assert ident(raw)==triple(expected[entry.name])
  observed.append({"archive_member":entry.name,**ident(raw),"regular":True,"mode":"0600"})
  contents[entry.name]=raw
assert sum(x["bytes"] for x in observed)==10596687
proof=json.loads(contents["data-01/f12-pre-atomic-proof-result.json"])
original_bytes=[b for b in contents.values() if ident(b)["git_blob"]=="66c73843a036e3987ce728c925ca4729816c0b82"]
assert len(original_bytes)==1;original=json.loads(original_bytes[0])
assert original["original_initial"]["chunk_id"]=="21b5c0" and original["session"]==34689
assert original["original_terminal"]["chunk_id"]=="5e3dbb" and original["original_terminal"]["exit_code"]==0
assert original["failure_json_absent_after_terminal"] is True and original["stderr"]["complete_text"]==""
assert ident(contents["data-01/f12-pre-atomic-proof-result.json"])==triple(original["result"])
assert proof["status"]=="CONDITIONAL_FIXED_F12_PRE_ATOMIC_REFINEMENT_PASS"
for p,b in captured:
 assert p.read_bytes()==b
out={"schema":"heptakernel.f12-pre-atomic-root-complete-custody-read.v1","status":"ALL_38_ORIGINAL_MEMBERS_AND_STREAM_LINEAGE_BOUND","manifest":ident(manifest_raw),"gzip":ident(compressed),"raw_tar":ident(tar),"members":observed,"member_bytes":10596687,"parts":11,"whole_part_and_manifest_postreads":12,"original_initial":"21b5c0","original_terminal":"5e3dbb","session":34689,"exit_code":0,"complete_result":ident(contents["data-01/f12-pre-atomic-proof-result.json"]),"archive_extractions":0,"old_producer_calls":0,"target_calls":0}
raw=(json.dumps(out,sort_keys=True,indent=2)+"\n").encode()
path="/tmp/heptakernel-8180-f12-boundary-join-root-01/preproof-archive-read.json"
fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:
 f.write(raw);f.flush();os.fsync(f.fileno())
assert pathlib.Path(path).read_bytes()==raw
print(json.dumps({"status":out["status"],"report":ident(raw),"members":38,"member_bytes":10596687,"scope":{"extractions":0,"old_methods":0,"targets":0}},sort_keys=True))
