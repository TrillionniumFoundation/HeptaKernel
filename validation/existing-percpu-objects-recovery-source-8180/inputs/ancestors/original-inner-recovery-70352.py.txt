import sys,json,pathlib,hashlib,gzip,tarfile,io,zipfile,os,stat
s=json.load(sys.stdin);root=pathlib.Path(s["root"]);out=root/"inner-archive-readback";out.mkdir(mode=0o700)
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def write(path,b):
 path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
 with path.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 path.chmod(0o600)
 if path.read_bytes()!=b:raise ValueError("saved raw byte mismatch")
 return identity(b)
def safe(name):
 if not name or name.startswith("/") or "\\" in name or ":" in name or any(x in ("",".","..") for x in name.split("/")):raise ValueError("unsafe tar name")
 return pathlib.PurePosixPath(name)
def equal(actual,expected,mode=None):
 for k in ("bytes","sha256","git_blob"):
  if actual[k]!=expected[k]:raise ValueError("archive identity mismatch for "+k)
 if mode is not None and mode!=expected["mode"]:raise ValueError("archive mode differs")
try:
 archive=root/"original.zip";h=hashlib.sha256();n=0
 with archive.open("rb") as f:
  for b in iter(lambda:f.read(1048576),b""):h.update(b);n+=len(b)
 if n!=s["zip_bytes"] or h.hexdigest()!=s["zip_sha256"]:raise ValueError("original ZIP changed")
 outer=json.loads((root/"recovery-report.json").read_bytes())
 outer_index={x["path"]:x for x in outer["members"]}
 with zipfile.ZipFile(archive) as z:
  manifest_raw=z.read("archive-manifest.json");manifest=json.loads(manifest_raw);compressed=z.read("evidence.tar.gz")
 checks=[];saved=[];gathered={}
 def inspect(label,data,man,outer_prefix):
  equal(identity(data),man["archive"])
  plain=gzip.decompress(data)
  if len(plain)>134217728:raise ValueError("original 128MiB archive bound exceeded")
  expected=man["members"];observed={};raws={};missing=[]
  with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as tar:
   for member in tar:
    path=safe(member.name)
    if not member.isfile() or member.issym() or member.islnk():raise ValueError("nonregular tar member")
    if member.name in observed or member.name not in expected:raise ValueError("unexpected or duplicate tar member")
    b=tar.extractfile(member).read(member.size+1)
    if len(b)!=member.size:raise ValueError("incomplete tar payload")
    ident=identity(b);equal(ident,expected[member.name],member.mode)
    observed[member.name]={**ident,"mode":member.mode}
    raw_outer=outer_index.get(outer_prefix+member.name)
    if raw_outer:
     equal(ident,raw_outer)
     if stat.S_IMODE(raw_outer["zip_external_mode"])!=member.mode:raise ValueError("outer ZIP mode differs from original tar")
    else:missing.append(member.name)
    need=(member.name=="report.json" or not raw_outer or (s["key"]=="anon" and member.name=="review/derived-union-trace.jsonl.gz"))
    if need:
     dest=out/label/path;write(dest,b);saved.append({"archive":label,"member":member.name,"path":str(dest),**ident,"original_mode":member.mode})
    raws[member.name]=b
  if set(observed)!=set(expected):raise ValueError("incomplete original archive inventory")
  checks.append({"label":label,"compressed":identity(data),"complete_gzip_CRC_ISIZE_verified":True,"decompressed":identity(plain),"regular_member_count":len(observed),"regular_member_bytes":sum(x["bytes"] for x in observed.values()),"members":observed,"outer_prefix":outer_prefix,"not_present_as_regular_outer_ZIP_member":missing,"all_member_bytes_and_modes_equal_original_manifest":True})
  return raws
 top=inspect("outer",compressed,manifest,"run/" if s["key"]=="anon" else "packet/")
 if s["key"] in ("policy","batch","fold"):
  for label,prefix in ((("sources","run/inputs/"),) if s["key"]=="fold" else ()) + (("objects","run/objects/"),("toolchains","run/toolchains/"),("source-model","run/evidence/source-model/")):
   inspect(label,top[label+"/evidence.tar.gz"],json.loads(top[label+"/archive-manifest.json"]),prefix)
 if s["key"]=="anon":
  raw=top["review/derived-union-trace.jsonl.gz"]
  sha=hashlib.sha256();length=0;lines=0;last=b""
  with gzip.GzipFile(fileobj=io.BytesIO(raw),mode="rb") as stream:
   for b in iter(lambda:stream.read(1048576),b""):
    length+=len(b);sha.update(b);lines+=b.count(b"\n");last=b[-1:]
  trace={"compressed":identity(raw),"decompressed_bytes":length,"decompressed_sha256":sha.hexdigest(),"complete_lines":lines,"ends_with_LF":last==b"\n","complete_gzip_CRC_ISIZE_verified":True,"numeric_or_HIA_execution":False}
 else:trace=None
 report={"schema":"heptakernel.existing-CI-inner-archive-data-readback.v1","status":"ORIGINAL_INNER_ARCHIVES_COMPLETE_BYTE_READBACK_PASS","key":s["key"],"original_CI_conclusion":s["original_CI_conclusion"],"zip":{"bytes":n,"sha256":h.hexdigest()},"archive_checks":checks,"saved_original_files":saved,"derived_trace_byte_only_readback":trace,"original_reports_reserialized":False,"new_model_or_reviewer_calls":0,"new_compiler_calls":0,"new_linker_calls":0,"new_subject_calls":0}
 raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode();rid=write(out/"report.json",raw)
 print(json.dumps({"status":report["status"],"key":s["key"],"archives":[{"label":c["label"],"members":c["regular_member_count"],"not_separate_in_ZIP":c["not_present_as_regular_outer_ZIP_member"]} for c in checks],"saved_files":len(saved),"report":rid,"report_path":str(out/"report.json"),"trace":trace},sort_keys=True),flush=True)
except BaseException as e:
 error={"schema":"heptakernel.existing-CI-inner-archive-data-failure.v1","status":"FAILED","key":s["key"],"error_type":type(e).__name__,"error":str(e),"new_original_candidate_executions":0}
 try:write(out/"failure.json",(json.dumps(error,sort_keys=True,indent=2)+"\n").encode())
 except BaseException:pass
 print(json.dumps(error,sort_keys=True),flush=True);sys.exit(1)
