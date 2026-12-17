import sys,json,pathlib,hashlib,base64,os,stat
s=json.load(sys.stdin)
source=pathlib.Path(s["source"])
out=pathlib.Path(s["output"])
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def save(p,b):
 made=False
 try:
  with p.open("xb") as f:
   made=True;f.write(b);f.flush();os.fsync(f.fileno())
  p.chmod(0o600)
  if p.read_bytes()!=b or stat.S_IMODE(p.stat().st_mode)!=0o600:raise ValueError("transport copy readback")
  return identity(b)
 except BaseException:
  if made:
   try:p.unlink()
   except BaseException:pass
  raise
def stable_version(st):return ":".join(str(x) for x in (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns))
out.mkdir(mode=0o700)
try:
 fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,"rb") as f:
  st=os.fstat(f.fileno())
  if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or stable_version(st)!=s["source_version"]:raise ValueError("pinned original file version differs")
  if st.st_size!=s["expected"]["bytes"] or st.st_size>134217728:raise ValueError("original file size differs")
  digest=hashlib.sha256();git=hashlib.sha1(b"blob "+str(st.st_size).encode()+b"\0")
  offset=0;rows=[]
  while True:
   b=f.read(46080)
   if not b:break
   digest.update(b);git.update(b)
   encoded=base64.b64encode(b)
   if len(encoded)>61440 or base64.b64decode(encoded,validate=True)!=b:raise ValueError("strict transport encoding differs")
   name="part-"+str(len(rows)).zfill(6)+".b64"
   tid=save(out/name,encoded)
   rows.append({"index":len(rows),"offset":offset,"end_offset":offset+len(b),"original_bytes":identity(b),"transport":tid,"path":name,"mode":384})
   offset+=len(b)
  observed={"bytes":offset,"sha256":digest.hexdigest(),"git_blob":git.hexdigest()}
  if observed!=s["expected"] or stable_version(os.fstat(f.fileno()))!=s["source_version"]:raise ValueError("complete original bytes changed")
 if stable_version(source.stat())!=s["source_version"]:raise ValueError("original pathname changed")
 for row in rows:
  if identity((out/row["path"]).read_bytes())!=row["transport"]:raise ValueError("final transport readback differs")
 report={"schema":"heptakernel.original-data-base64-chunks.v1","status":"COMPLETE_ORIGINAL_DATA_TRANSPORT_READBACK_PASS","source":str(source),"source_version":s["source_version"],"original":observed,"raw_chunk_bytes":46080,"base64_chunk_characters":61440,"transport_files":len(rows),"parts":rows,"all_transport_files_mode_0600":True,"all_transport_files_reread":True,"original_archive_bytes_modified":False,"archive_decompression_calls":0,"artifact_source_or_code_executed":False,"model_calls":0,"compiler_calls":0,"subject_entries":0}
 data=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
 rid=save(out/"report.json",data)
 print(json.dumps({"status":report["status"],"source":observed,"parts":len(rows),"report":rid,"report_path":str(out/"report.json")},sort_keys=True),flush=True)
except BaseException as e:
 failure={"schema":"heptakernel.original-data-base64-chunks-failure.v1","status":"FAILED","error_type":type(e).__name__,"model_calls":0,"compiler_calls":0,"subject_entries":0}
 try:save(out/"failure.json",(json.dumps(failure,sort_keys=True,indent=2)+"\n").encode())
 except BaseException:pass
 print(json.dumps(failure,sort_keys=True),flush=True)
 sys.exit(1)
