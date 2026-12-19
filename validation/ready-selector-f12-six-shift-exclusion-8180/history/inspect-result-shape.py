# SPDX-License-Identifier: MIT
# New read-only inspection of a saved result; no producer is imported.
import hashlib,json,os,pathlib,stat
P=pathlib.Path("/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/data-01/f12-pre-atomic-proof-result.json")
fd=os.open(P,os.O_RDONLY|os.O_NOFOLLOW)
try:
 a=os.fstat(fd); assert stat.S_ISREG(a.st_mode) and a.st_size==3831708
 b=os.read(fd,a.st_size+1); z=os.fstat(fd); assert len(b)==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
finally:os.close(fd)
id={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(("blob "+str(len(b))+"\0").encode()+b).hexdigest()}
assert id=={"bytes":3831708,"sha256":"42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe","git_blob":"5aa552d0407f5ffc3aa12d108b6d393dceac3c9f"}
def pairs(v):
 d={}
 for k,x in v:
  assert k not in d
  d[k]=x
 return d
def bad(x):raise ValueError(x)
r=json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
out={"identity":id,"keys":list(r),"blocks":[],"entry_relation_keys":list(r["entry_relation"]),"entry_relation_shapes":{k:{"type":type(v).__name__,"length":len(v) if hasattr(v,"__len__") else None} for k,v in r["entry_relation"].items()},"observer_keys":list(r["observer"])}
for block in r["blocks"]:
 row={"name":block["name"],"keys":list(block),"source_paths":len(block["source_paths"]),"machine_paths":len(block["machine_paths"]),"matches":block["all_matches"]}
 row["source_first_keys"]=list(block["source_paths"][0])
 row["machine_first_keys"]=list(block["machine_paths"][0])
 row["trace_first_keys"]=list(block["machine_paths"][0]["trace"][0])
 row["assignment_names"]=[x["name"] for x in block["machine_paths"][0]["assigned"]]
 out["blocks"].append(row)
for k,v in r["entry_relation"].items():
 if isinstance(v,list) and v and isinstance(v[0],dict):out["entry_relation_shapes"][k]["first_keys"]=list(v[0])
print(json.dumps(out,sort_keys=True,indent=2))
