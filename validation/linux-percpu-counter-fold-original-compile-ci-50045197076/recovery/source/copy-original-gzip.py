import sys,json,pathlib,hashlib,zipfile,os
s=json.load(sys.stdin)
source=pathlib.Path(s["zip_path"])
target=pathlib.Path(s["output_directory"])
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def zip_identity():
 size=source.stat().st_size
 digest=hashlib.sha256()
 git=hashlib.sha1(b"blob "+str(size).encode()+b"\0")
 count=0
 with source.open("rb") as f:
  for block in iter(lambda:f.read(1048576),b""):
   count+=len(block);digest.update(block);git.update(block)
 return {"bytes":count,"sha256":digest.hexdigest(),"git_blob":git.hexdigest()}
def save(path,data):
 with path.open("xb") as f:
  f.write(data);f.flush();os.fsync(f.fileno())
 path.chmod(0o600)
 if path.read_bytes()!=data:raise ValueError("original data copy differs")
 return identity(data)
if zip_identity()!=s["zip_identity"]:raise ValueError("original ZIP identity differs")
target.mkdir(mode=0o700)
with zipfile.ZipFile(source,"r") as z:
 info=z.getinfo("evidence.tar.gz")
 if info.is_dir() or info.file_size!=s["gzip_identity"]["bytes"] or info.file_size>134217728:raise ValueError("fixed original gzip length differs")
 data=z.read(info)
if identity(data)!=s["gzip_identity"]:raise ValueError("original gzip identity differs")
saved=save(target/"evidence.tar.gz",data)
if zip_identity()!=s["zip_identity"]:raise ValueError("original ZIP changed")
report={"schema":"heptakernel.existing-original-archive-data-copy.v1","status":"ORIGINAL_BYTES_COPY_READBACK_PASS","source_zip":s["zip_identity"],"original_member":"evidence.tar.gz","original_member_identity":saved,"destination":str(target/"evidence.tar.gz"),"mode":384,"archive_bytes_modified":False,"archive_decompressed":False,"artifact_code_executed":False,"new_model_calls":0,"new_compiler_calls":0,"new_subject_entries":0}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
rid=save(target/"copy-report.json",raw)
print(json.dumps({"status":report["status"],"original_gzip":saved,"report":rid,"report_path":str(target/"copy-report.json")},sort_keys=True),flush=True)
