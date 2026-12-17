import sys,json,pathlib,os,time,hashlib,urllib.request,zipfile,stat,zlib
spec=json.load(sys.stdin)
root=pathlib.Path(spec["destination"])
root.mkdir(parents=True,mode=0o700,exist_ok=False)
started=time.time()
def ident_bytes(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def write_bytes(path,b):
 path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
 with path.open("xb") as f:
  f.write(b);f.flush();os.fsync(f.fileno())
 path.chmod(0o600)
 if path.read_bytes()!=b:raise ValueError("saved data reread differs")
 return ident_bytes(b)
def safe_name(name):
 p=pathlib.PurePosixPath(name)
 if not name or name.startswith("/") or "\\" in name or ":" in name or any(x in ("",".","..") for x in name.split("/") if x!="") or any(x==".." for x in p.parts):
  raise ValueError("unsafe ZIP member name")
 return p
try:
 write_bytes(root/"recovery-script.py",spec["script"].encode())
 for name,raw in spec["raw_custody"].items():write_bytes(root/"custody"/name,raw.encode("utf-8"))
 descriptor={k:spec[k] for k in ("run_id","job_id","artifact_id","file_id","expected_bytes","expected_sha256","destination")}
 descriptor["resumed_terminal_transfer"]=spec["resume"]
 write_bytes(root/"download-descriptor.json",(json.dumps(descriptor,sort_keys=True,indent=2)+"\n").encode())
 tr=spec["transfer"]
 if tr["file_id"]!=spec["file_id"] or tr.get("workspace_path") is not None:raise ValueError("transfer identity or placement differs")
 url=tr["download_url"]
 if not isinstance(url,str) or not url.startswith("https://"):raise ValueError("expected authorized HTTPS transfer")
 headers=tr.get("headers") or {}
 if not isinstance(headers,dict):raise ValueError("transfer headers must be object")
 partial=root/"original.zip.partial"
 total=0;sha=hashlib.sha256();git=hashlib.sha1(b"blob "+str(spec["expected_bytes"]).encode()+b"\0")
 # Resume only a terminal earlier transfer; keep its exact partial bytes unchanged.
 resume=spec["resume"]
 source=pathlib.Path(resume["path"])
 if not source.is_absolute() or source==partial:raise ValueError("separate absolute partial required")
 fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,"rb") as prefix,partial.open("xb") as f:
  original_stat=os.fstat(prefix.fileno())
  version=":".join(str(x) for x in (original_stat.st_dev,original_stat.st_ino,original_stat.st_size,original_stat.st_mtime_ns,original_stat.st_ctime_ns))
  if not stat.S_ISREG(original_stat.st_mode) or original_stat.st_nlink!=1 or version!=resume["version"]:
   raise ValueError("partial identity or file kind changed")
  if original_stat.st_size!=resume["bytes"] or not 0<resume["bytes"]<spec["expected_bytes"]:
   raise ValueError("partial size differs")
  while True:
   b=prefix.read(1048576)
   if not b:break
   total+=len(b);f.write(b);sha.update(b);git.update(b)
  final_stat=os.fstat(prefix.fileno())
  if (final_stat.st_size,final_stat.st_mtime_ns,final_stat.st_ctime_ns)!=(original_stat.st_size,original_stat.st_mtime_ns,original_stat.st_ctime_ns):
   raise ValueError("partial changed during read")
  if total!=resume["bytes"] or sha.hexdigest()!=resume["sha256"]:
   raise ValueError("complete partial bytes differ")
  request_headers=dict(headers);request_headers["Range"]="bytes="+str(total)+"-"
  expected_range="bytes "+str(total)+"-"+str(spec["expected_bytes"]-1)+"/"+str(spec["expected_bytes"])
  with urllib.request.urlopen(urllib.request.Request(url,headers=request_headers),timeout=60) as response:
   if response.status!=206 or response.headers.get("Content-Range")!=expected_range:
    raise ValueError("server did not preserve the exact remaining byte range")
   if response.headers.get("Content-Length")!=str(spec["expected_bytes"]-total):
    raise ValueError("remaining response size differs")
   while True:
    b=response.read(1048576)
    if not b:break
    total+=len(b)
    if total>spec["expected_bytes"]:raise ValueError("download exceeds exact API length")
    f.write(b);sha.update(b);git.update(b)
  f.flush();os.fsync(f.fileno())
 if total!=spec["expected_bytes"] or sha.hexdigest()!=spec["expected_sha256"]:raise ValueError("whole ZIP API length or SHA256 differs")
 archive=root/"original.zip";partial.rename(archive);archive.chmod(0o600)
 for key,value in (tr.get("xattrs") or {}).items():
  if not isinstance(key,str) or not isinstance(value,str):raise ValueError("transfer attribute shape")
  os.setxattr(archive,key,value.encode())
  if os.getxattr(archive,key)!=value.encode():raise ValueError("transfer attribute readback")
 if tr.get("library_file_id"):
  value=str(tr["library_file_id"]).encode();os.setxattr(archive,"user.library-file-id",value)
  if os.getxattr(archive,"user.library-file-id")!=value:raise ValueError("Library identity readback")
 # Re-read the whole original ZIP independently before inspecting any member.
 sha2=hashlib.sha256();total2=0
 with archive.open("rb") as f:
  for b in iter(lambda:f.read(1048576),b""):sha2.update(b);total2+=len(b)
 if total2!=total or sha2.hexdigest()!=sha.hexdigest():raise ValueError("ZIP saved-byte readback differs")
 print(json.dumps({"phase":"whole_zip_verified","run_id":spec["run_id"],"bytes":total,"sha256":sha.hexdigest()},sort_keys=True),flush=True)
 rows=[];directories=[];seen=set();selected=[];expanded=0
 with zipfile.ZipFile(archive,"r") as z:
  for info in z.infolist():
   path=safe_name(info.filename)
   if info.filename in seen:raise ValueError("duplicate ZIP member")
   seen.add(info.filename)
   mode=(info.external_attr>>16)&65535
   if info.flag_bits&1:raise ValueError("encrypted ZIP member")
   if info.is_dir():
    if stat.S_IFMT(mode) not in (0,stat.S_IFDIR):raise ValueError("non-directory mode")
    directories.append(info.filename);continue
   if stat.S_IFMT(mode) not in (0,stat.S_IFREG):raise ValueError("non-regular ZIP member")
   expanded+=info.file_size
   if expanded>2147483648:raise ValueError("read-only recovery byte budget exceeded")
   keep=(info.file_size<=4194304 and (info.filename.endswith((".json",".stdout",".stderr",".o")) or path.name in ("stdout","stderr")))
   member_sha=hashlib.sha256();member_git=hashlib.sha1(b"blob "+str(info.file_size).encode()+b"\0");crc=0;n=0
   target=root/"selected"/path;f=None
   if keep:
    target.parent.mkdir(parents=True,mode=0o700,exist_ok=True);f=target.open("xb")
   try:
    with z.open(info,"r") as stream:
     while True:
      b=stream.read(65536)
      if not b:break
      n+=len(b);member_sha.update(b);member_git.update(b);crc=zlib.crc32(b,crc)
      if f:f.write(b)
    if f:f.flush();os.fsync(f.fileno())
   finally:
    if f:f.close()
   if n!=info.file_size or (crc&4294967295)!=info.CRC:raise ValueError("member length or CRC differs")
   row={"path":info.filename,"bytes":n,"sha256":member_sha.hexdigest(),"git_blob":member_git.hexdigest(),"zip_crc32":format(info.CRC,"08x"),"zip_external_mode":mode,"zip_compression":info.compress_type,"saved_selected_file":str(target) if keep else None}
   if keep:
    target.chmod(0o600)
    if ident_bytes(target.read_bytes())!={k:row[k] for k in ("bytes","sha256","git_blob")}:raise ValueError("selected member complete reread differs")
    selected.append(info.filename)
   rows.append(row)
 report={"schema":"heptakernel.existing-actions-zip-data-recovery.v1","status":"EXISTING_ZIP_COMPLETE_BYTE_READBACK_PASS","run_id":spec["run_id"],"job_id":spec["job_id"],"artifact_id":spec["artifact_id"],"file_id":spec["file_id"],"host":"ai395","root":str(root),"zip_path":str(archive),"zip":{"bytes":total,"sha256":sha.hexdigest(),"git_blob":git.hexdigest()},"API_size_and_SHA256_match":True,"complete_saved_zip_reread":True,"regular_member_count":len(rows),"regular_member_bytes":expanded,"directories":directories,"members":rows,"all_regular_members_read_to_EOF":True,"all_CRCs_verified":True,"selected_original_members_saved_and_reread":selected,"selected_file_mode":"0600; original outer ZIP mode retained in each member row","no_archive_code_executed":True,"new_model_or_reviewer_calls":0,"new_compiler_calls":0,"new_linker_calls":0,"new_subject_calls":0,"original_CI_conclusion":spec["original_CI_conclusion"],"elapsed_seconds":round(time.time()-started,6)}
 raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
 rid=write_bytes(root/"recovery-report.json",raw)
 print(json.dumps({"phase":"complete","status":report["status"],"run_id":spec["run_id"],"regular_members":len(rows),"regular_bytes":expanded,"selected_count":len(selected),"report":rid,"report_path":str(root/"recovery-report.json")},sort_keys=True),flush=True)
except BaseException as e:
 failure={"schema":"heptakernel.existing-actions-zip-data-recovery-failure.v1","status":"FAILED","run_id":spec.get("run_id"),"error_type":type(e).__name__,"errno":getattr(e,"errno",None),"http_status":getattr(e,"code",None),"error_text_excluded_to_avoid_signed_URL_exposure":True,"root":str(root),"new_original_candidate_executions":0}
 try:write_bytes(root/"failure.json",(json.dumps(failure,sort_keys=True,indent=2)+"\n").encode())
 except BaseException:pass
 print(json.dumps(failure,sort_keys=True),flush=True)
 sys.exit(1)
