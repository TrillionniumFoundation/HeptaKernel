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
 equal(identity(manifest_raw),s["outer_manifest"])
 equal(identity(compressed),s["archive"])
 checks=[];saved=[];gathered={};four_summary=None;binary_exports=[]
 def inspect(label,data,man,outer_prefix):
  equal(identity(data),man["archive"])
  with gzip.GzipFile(fileobj=io.BytesIO(data),mode="rb") as zipped:
   plain=zipped.read(134217729)
   if len(plain)>134217728 or zipped.read(1):raise ValueError("original 128MiB archive bound exceeded")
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
 if s["key"] in ("policy","batch"):
  for label,prefix in (("objects","run/objects/"),("toolchains","run/toolchains/"),("source-model","run/evidence/source-model/")):
   inspect(label,top[label+"/evidence.tar.gz"],json.loads(top[label+"/archive-manifest.json"]),prefix)
 if s["key"]=="four":
  equal(identity(top["report.json"]),s["parent_report"])
  parent=json.loads(top["report.json"])
  expected_groups=s["groups"]
  if sorted(parent["nested_data_archives"])!=sorted(expected_groups) or len(expected_groups)!=18:
   raise ValueError("exact eighteen original groups required")
  if len(top)!=37:raise ValueError("exact outer37 inventory required")
  combined={}
  for label in sorted(expected_groups):
   member_manifest=top[label+"/archive-manifest.json"]
   member_archive=top[label+"/evidence.tar.gz"]
   declared=parent["nested_data_archives"][label]
   equal(identity(member_manifest),declared["manifest"])
   equal(identity(member_archive),declared["archive"])
   group=inspect(label,member_archive,json.loads(member_manifest),"run/")
   records=checks[-1]["members"]
   if len(records)!=expected_groups[label] or len(records)>96:
    raise ValueError("original fixed group member count differs")
   if len(records)!=declared["regular_members"] or len(records)!=declared["fixed_complete_member_count"]:
    raise ValueError("original group report differs")
   if sum(x["bytes"] for x in records.values())!=declared["raw_payload_bytes"]:
    raise ValueError("original group payload bytes differ")
   if set(combined)&set(records):raise ValueError("duplicate canonical group path")
   combined.update(records)
   if label=="objects":
    for role,wanted in s["objects"].items():
     matches=[name for name,b in group.items() if name.endswith(".o") and identity(b)==wanted]
     if len(matches)!=1:raise ValueError("unique canonical original object required")
     name=matches[0];b=group[name]
     dest=out/"binary-exports"/(role+".o.gz")
     compressed_object=gzip.compress(b,mtime=0)
     transport_id=write(dest,compressed_object)
     binary_exports.append({"role":role,"original_member":name,"original":identity(b),"transport":transport_id,"transport_path":str(dest),"original_mode":records[name]["mode"],"derived_transport_only":True})
  if len(combined)!=986 or combined!=parent["artifacts_excluding_ci_report"]:
   raise ValueError("complete986 canonical original files differ")
  total=sum(x["bytes"] for x in combined.values())
  if total!=parent["canonical_raw_payload_bytes_excluding_parent"] or total+len(top["report.json"])>134217728:
   raise ValueError("original global128MiB raw payload bound differs")
  aliases=parent["same_complete_byte_and_mode_role_aliases"]
  if len(aliases)!=16 or parent["canonical_payload_files_including_parent"]!=987 or parent["complete_logical_role_files_including_parent"]!=1003:
   raise ValueError("original987/1003 roles differ")
  for alias,row in aliases.items():
   actual=combined[row["canonical_path"]]
   equal(actual,row["identity"])
   if actual["mode"]!=row["canonical_mode"]:raise ValueError("alias mode differs")
  four_summary={"groups":18,"outer_members":37,"complete_canonical_files_including_parent":987,"complete_logical_roles_including_parent":1003,"aliases":16,"raw_payload_bytes_excluding_parent":total,"raw_payload_bytes_including_parent":total+len(top["report.json"]),"all_nested_original_manifests_and_parent_inventory_equal":True,"original96_member_64MiB_member_128MiB_global_limits_changed":False,"inner_model_or_union_trace_gzip_inflated":False,"objects":binary_exports}
 if s["key"]=="anon":
  raw=top["review/derived-union-trace.jsonl.gz"]
  sha=hashlib.sha256();length=0;lines=0;last=b""
  with gzip.GzipFile(fileobj=io.BytesIO(raw),mode="rb") as stream:
   for b in iter(lambda:stream.read(1048576),b""):
    length+=len(b);sha.update(b);lines+=b.count(b"\n");last=b[-1:]
  trace={"compressed":identity(raw),"decompressed_bytes":length,"decompressed_sha256":sha.hexdigest(),"complete_lines":lines,"ends_with_LF":last==b"\n","complete_gzip_CRC_ISIZE_verified":True,"numeric_or_HIA_execution":False}
 else:trace=None
 report={"schema":"heptakernel.existing-CI-inner-archive-data-readback.v1","status":"ORIGINAL_INNER_ARCHIVES_COMPLETE_BYTE_READBACK_PASS","key":s["key"],"original_CI_conclusion":s["original_CI_conclusion"],"zip":{"bytes":n,"sha256":h.hexdigest()},"archive_checks":checks,"saved_original_files":saved,"derived_trace_byte_only_readback":trace,"original_reports_reserialized":False,"new_model_or_reviewer_calls":0,"new_compiler_calls":0,"new_linker_calls":0,"new_subject_calls":0}
 report["four_group_custody"]=four_summary
 raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode();rid=write(out/"report.json",raw)
 compressed_report=write(out/"report.json.gz",gzip.compress(raw,mtime=0))
 print(json.dumps({"compressed_data_report":compressed_report,"compressed_path":str(out/"report.json.gz"),"binary_exports":binary_exports},sort_keys=True),flush=True)
 print(json.dumps({"status":report["status"],"key":s["key"],"archives":[{"label":c["label"],"members":c["regular_member_count"],"not_separate_in_ZIP":c["not_present_as_regular_outer_ZIP_member"]} for c in checks],"saved_files":len(saved),"report":rid,"report_path":str(out/"report.json"),"trace":trace},sort_keys=True),flush=True)
except BaseException as e:
 error={"schema":"heptakernel.existing-CI-inner-archive-data-failure.v1","status":"FAILED","key":s["key"],"error_type":type(e).__name__,"error":str(e),"new_original_candidate_executions":0}
 try:write(out/"failure.json",(json.dumps(error,sort_keys=True,indent=2)+"\n").encode())
 except BaseException:pass
 print(json.dumps(error,sort_keys=True),flush=True);sys.exit(1)
