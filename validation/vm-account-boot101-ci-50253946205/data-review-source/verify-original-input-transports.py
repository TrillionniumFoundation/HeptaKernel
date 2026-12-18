import base64,hashlib,io,json,pathlib,tarfile,zlib
R=pathlib.Path("/tmp/heptakernel-8180-boot101-custody-50253946205")
I=R/"original-files/__w/_temp/heptakernel-vm-account-boot101-build/run/inputs"
T=I/"validation/vm-stat-account-linked99-ci-50187173430/original-graph-transports"
def need(b,m):
 if not b: raise ValueError(m)
def ident(b): return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
spec=json.loads((T/"transports.json").read_bytes())
report_raw=(I/"validation/vm-stat-account-boot-build-source-8180/inputs/original99-report.json").read_bytes()
expected=dict(json.loads(report_raw)["artifacts"]);expected["report.json"]={**ident(report_raw),"mode":0o600}
allrows={};groups=[]
for g in spec["groups"]:
 encoded=(T/g["name"]).read_bytes();need(ident(encoded)==g["transport"],"transport pin")
 packed=base64.b64decode(encoded,validate=False);need(base64.b64encode(packed)+b"\n"==encoded,"canonical encoding")
 need(ident(packed)==g["compressed"],"original compressed identity")
 d=zlib.decompressobj(31);plain=d.decompress(packed,134217729)
 need(d.eof and not d.unconsumed_tail and not d.unused_data and ident(plain)==g["decompressed"],"whole original gzip and TAR")
 rows={}
 with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as tf:
  for m in tf.getmembers():
   need(m.isreg() and m.name.startswith("graph/") and "\\" not in m.name and ".." not in pathlib.PurePosixPath(m.name).parts,"original regular member")
   name=m.name[6:];need(name in expected and name not in allrows and name not in rows,"exact unique original member")
   need(m.size<=67108864,"member bound")
   raw=tf.extractfile(m).read(67108865)
   row={**ident(raw),"mode":m.mode}
   need(row==expected[name] and len(raw)==m.size,"original whole identity/mode")
   rows[name]=row;allrows[name]=row
 need(len(rows)==g["regular_member_count"] and sum(x["bytes"] for x in rows.values())==g["regular_member_bytes"],"group full inventory")
 groups.append({"label":g["label"],"transport":g["transport"],"compressed":g["compressed"],"decompressed":g["decompressed"],"regular_members":len(rows),"all_members_match_original_report":True})
need(allrows==expected and len(allrows)==159,"complete historical159")
out={"schema":"heptakernel.boot101-failed-original-input-transports-byte-review.v1","status":"COMPLETE_ORIGINAL_INPUT_TRANSPORT_BYTES_PASS","original_report":ident(report_raw),"groups":groups,"original_files":len(allrows),"original_file_bytes":sum(x["bytes"] for x in allrows.values()),"new_subjects":0}
raw=(json.dumps(out,indent=2,sort_keys=True)+"\n").encode();p=R/"input-transports-custody.json"
need(not p.exists(),"fresh derived receipt");p.write_bytes(raw);need(p.read_bytes()==raw,"whole readback")
print(json.dumps({"receipt":ident(raw),"summary":out},indent=2))
