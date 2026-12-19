import hashlib,json,os,stat,sys
spec=json.loads(sys.argv[1])
def ident(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def pin(row): return {k:row[k] for k in ("bytes","sha256","git_blob")}
def read(path,limit):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  a=os.fstat(fd)
  if not stat.S_ISREG(a.st_mode) or not 0<=a.st_size<=limit: raise ValueError("bounded input")
  parts=[];total=0
  while True:
   chunk=os.read(fd,min(65536,limit+1-total))
   if not chunk:break
   total+=len(chunk)
   if total>limit:raise ValueError("input bound")
   parts.append(chunk)
  b=os.fstat(fd)
  if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns) or total!=a.st_size:raise ValueError("changed input")
  return b"".join(parts)
 finally:os.close(fd)
def write(path,raw):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  v=memoryview(raw)
  while v:
   n=os.write(fd,v)
   if n<=0:raise ValueError("short write")
   v=v[n:]
  os.fsync(fd)
 finally:os.close(fd)
 if read(path,len(raw))!=raw:raise ValueError("readback")
source=spec["source"]["raw"].encode("ascii")
if ident(source)!=pin(spec["source"]):raise ValueError("source pin")
contents=[]
for row in spec["inputs"]:
 raw=row["raw"].encode("ascii") if "raw" in row else read(row["existing"],row["bytes"])
 if ident(raw)!=pin(row):raise ValueError("input pin "+row["role"])
 contents.append((row,raw))
base=spec["base"];os.mkdir(base,0o700);os.mkdir(base+"/inputs",0o700)
write(base+"/join_ready_f31_proof_flags.py",source)
inventory=[]
for row,raw in contents:
 destination=base+"/inputs/"+row["filename"];write(destination,raw)
 if "existing" in row and read(row["existing"],row["bytes"])!=raw:raise ValueError("original postread")
 inventory.append({"role":row["role"],"path":destination,**ident(raw),"mode":"0600"})
print(json.dumps({"status":"FIXED_INPUTS_STAGED_AS_DATA","source":{"path":base+"/join_ready_f31_proof_flags.py",**ident(source)},"inputs":inventory,"input_count":len(inventory),"input_bytes":sum(x["bytes"] for x in inventory),"new_join_invocations":0,"old_programs_or_targets_invoked":0},sort_keys=True))
