import sys,json,pathlib,hashlib,base64,os,stat
spec=json.load(sys.stdin)
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def version(st):return ":".join(str(x) for x in (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns))
def original(row):
 fd=os.open(row["path"],os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,"rb") as stream:
  before=os.fstat(stream.fileno())
  if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or stat.S_IMODE(before.st_mode)!=0o600 or before.st_size>65536:raise ValueError("fixed original regular member shape")
  raw=stream.read(65537)
  if identity(raw)!=row["identity"] or version(os.fstat(stream.fileno()))!=version(before):raise ValueError("fixed original member identity or version")
 if version(os.stat(row["path"],follow_symlinks=False))!=version(before):raise ValueError("original pathname changed")
 return raw,version(before)
def save(path,raw):
 created=False
 try:
  with path.open("xb") as stream:
   created=True;stream.write(raw);stream.flush();os.fsync(stream.fileno())
  path.chmod(0o600)
  if path.read_bytes()!=raw or stat.S_IMODE(path.stat().st_mode)!=0o600:raise ValueError("own transport readback")
 except BaseException:
  if created:
   try:path.unlink()
   except BaseException:pass
  raise
if len(spec["files"])!=9 or len({row["name"] for row in spec["files"]})!=9:raise ValueError("exact nine original members")
output=pathlib.Path(spec["output"])
output.mkdir(mode=0o700)
rows=[]
for row in spec["files"]:
 raw,token=original(row)
 rows.append({"name":row["name"],"source_path":row["path"],"version":token,"mode":384,**identity(raw),"base64":base64.b64encode(raw).decode("ascii")})
for row,saved in zip(spec["files"],rows):
 raw,token=original(row)
 if token!=saved["version"] or base64.b64encode(raw).decode("ascii")!=saved["base64"]:raise ValueError("final original member changed")
packet={"schema":"heptakernel.existing-fold-original-object-small-data-transport.v1","status":"ORIGINAL_SMALL_MEMBERS_FULL_READBACK_PASS","members":rows,"original_bytes_modified":False,"original_JSON_reserialized":False,"new_compiler_calls":0,"new_model_or_reviewer_calls":0,"new_subject_entries":0}
raw=(json.dumps(packet,sort_keys=True,indent=2)+"\n").encode()
if len(raw)>65536:raise ValueError("small transport limit")
save(output/"original-small-members.json",raw)
print(json.dumps({"status":packet["status"],"transport":identity(raw),"path":str(output/"original-small-members.json"),"original_member_count":len(rows)},sort_keys=True),flush=True)
