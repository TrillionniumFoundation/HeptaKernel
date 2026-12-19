import hashlib,json,os,stat,sys
spec=json.loads(sys.argv[1])
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def pairs(items):
 out={}
 for key,value in items:
  assert key not in out
  out[key]=value
 return out
def bad(value):raise ValueError("noninteger number")
def read(path,maximum,expected=None):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and 0<=a.st_size<=maximum
  pieces=[];total=0
  while True:
   p=os.read(fd,min(65536,maximum+1-total))
   if not p:break
   pieces.append(p);total+=len(p);assert total<=maximum
  b=os.fstat(fd)
  assert (a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_mode,b.st_size,b.st_mtime_ns,b.st_ctime_ns) and total==a.st_size
  raw=b"".join(pieces);got=identity(raw)
  assert expected is None or got==expected
  return raw,got,stat.S_IMODE(a.st_mode)
 finally:os.close(fd)
rows=[]
for row in spec["inputs"]:
 raw,got,mode=read(row["path"],row["identity"]["bytes"],row["identity"])
 assert mode==0o600
 rows.append({"role":row["role"],"path":row["path"],**got,"mode":"0600"})
root=spec["root"];assert os.listdir(root+"/data-01")==["suffix-decoded-report.json"]
outputs={}
for role,name in (("report","data-01/suffix-decoded-report.json"),("stdout","data-01.stdout"),("stderr","data-01.stderr")):
 raw,got,mode=read(root+"/"+name,4194304)
 assert mode==0o600
 outputs[role]={"path":root+"/"+name,**got,"mode":"0600"}
 if role=="report":report=json.loads(raw,object_pairs_hook=pairs,parse_float=bad,parse_constant=bad)
 else:outputs[role]["complete_text"]=raw.decode("ascii")
assert outputs["stderr"]["bytes"]==0
summary=json.loads(outputs["stdout"]["complete_text"],object_pairs_hook=pairs,parse_float=bad,parse_constant=bad)
assert summary["report"]=={k:outputs["report"][k] for k in ("bytes","sha256","git_blob")}
assert report["method"]==spec["inputs"][0]["identity"]
assert report["inputs"]==spec["pins"]
assert report["complete_postreads_equal"] is True
assert report["instruction_count"]==len(report["instructions"])==154
assert report["interval"]["start"]==57743 and report["interval"]["end"]==58697
assert report["data_controls"]["total_rejections"]==160
assert report["graph"]["returns"]==[58656,58696] and report["graph"]["traps"]==[58476]
assert report["saved_prefix_join"]["combined_instruction_count"]==331
assert report["saved_prefix_join"]["combined_raw_bytes"]==1999
assert summary["status"]==report["status"]=="FIXED_F31_SUFFIX_RAW_DECODE_AND_SAVED_PREFIX_JOIN_PASS"
assert all(value is False for value in report["scope"].values())
print(json.dumps({"schema":"heptakernel.f31-suffix-original-output-inventory.v1","status":"SAVED_OUTPUT_DATA_READBACK_PASS","inputs":rows,"outputs":outputs,"summary":summary,"edge_count":report["graph"]["edge_count"],"new_decoder_reruns":0,"target_calls":0},sort_keys=True))
