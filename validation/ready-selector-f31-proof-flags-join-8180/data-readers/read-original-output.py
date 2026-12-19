import hashlib,json,os,stat,sys
spec=json.loads(sys.argv[1])
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path,limit):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  st=os.fstat(fd)
  if not stat.S_ISREG(st.st_mode) or not 0<=st.st_size<=limit:raise ValueError("bounded data file")
  raw=b"" 
  while len(raw)<=limit:
   q=os.read(fd,min(65536,limit+1-len(raw)))
   if not q:break
   raw+=q
  end=os.fstat(fd)
  if len(raw)!=st.st_size or (st.st_dev,st.st_ino,st.st_mtime_ns,st.st_ctime_ns)!=(end.st_dev,end.st_ino,end.st_mtime_ns,end.st_ctime_ns):raise ValueError("file changed")
  return raw,format(stat.S_IMODE(st.st_mode),"04o")
 finally:os.close(fd)
base=spec["base"];out=base+"/data-01"
entries=sorted(os.listdir(out))
if entries!=["join-report.json"]:raise ValueError("output entries or failure marker")
items={}
for role,path in (("report",out+"/join-report.json"),("stdout",base+"/data-01.stdout"),("stderr",base+"/data-01.stderr")):
 raw,mode=read(path,4*1024*1024)
 items[role]={"path":path,**identity(raw),"mode":mode}
 if role=="report":report=json.loads(raw)
 if role=="stdout":stdout=raw.decode("ascii");summary=json.loads(raw)
 if role=="stderr":stderr=raw.decode("ascii")
if stderr or summary["report"]!={k:items["report"][k] for k in ("bytes","sha256","git_blob")}:raise ValueError("streams/report binding")
for row in spec["inputs"]:
 raw,mode=read(row["path"],row["bytes"])
 if identity(raw)!={k:row[k] for k in ("bytes","sha256","git_blob")}:raise ValueError("input after original")
raw,_=read(spec["source"]["path"],128*1024)
if identity(raw)!={k:spec["source"][k] for k in ("bytes","sha256","git_blob")}:raise ValueError("source after original")
print(json.dumps({"status":"WHOLE_ORIGINAL_JOIN_OUTPUTS_READ_BACK","outputs":items,"complete_stdout":stdout,"complete_stderr":stderr,"summary":summary,"report_status":report["status"],"report_counts":report["counts"],"input_source_postreads_equal":True,"entries":entries,"failure_marker":False,"new_join_invocations":0,"target_invocations":0},sort_keys=True))
