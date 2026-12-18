#!/usr/bin/env python3
import collections,gzip,hashlib,io,json,os,re,stat,tarfile,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
scope=json.loads((TASK/"scope.json").read_bytes())
CHUNK=1024*1024
report=dict(schema="heptakernel.brk-exact-make-original-evidence.v1",status="FAIL",
 started_ns=time.time_ns(),original_jobs=scope["original_jobs"],
 scope=dict(new_HIA_executions=0,new_native_compiles=0,new_native_executions=0,new_guest_boots=0,
            original_files_read_only=True,project_sources_excluded=True,execution77_excluded=True,
            make_or_strace_reexecuted=False,default_syscall12_qualified=False,full_linux_acceptance="HOLD"))
def save(path,value):
 Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def stable(st):
 return dict(device=st.st_dev,inode=st.st_ino,mode=st.st_mode,links=st.st_nlink,
             uid=st.st_uid,gid=st.st_gid,size=st.st_size,mtime_ns=st.st_mtime_ns,ctime_ns=st.st_ctime_ns)
def identity(path):
 path=Path(path);before=path.lstat()
 assert stat.S_ISREG(before.st_mode),str(path)
 fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
 sha=hashlib.sha256();git=hashlib.sha1(b"blob "+str(before.st_size).encode()+b"\0");count=0
 with os.fdopen(fd,"rb") as stream:
  assert stable(os.fstat(stream.fileno()))==stable(before)
  while True:
   raw=stream.read(CHUNK)
   if not raw:break
   sha.update(raw);git.update(raw);count+=len(raw)
  assert stable(os.fstat(stream.fileno()))==stable(before)
 assert stable(path.lstat())==stable(before) and count==before.st_size
 return dict(path=str(path),bytes=count,sha256=sha.hexdigest(),git_blob=git.hexdigest(),stat=stable(before))
def small_excerpt(line,number,offset):
 text=line.rstrip(b"\r\n").decode("utf-8","backslashreplace")
 return dict(line=number,byte_offset=offset,line_bytes=len(line),text=text[:480],truncated=len(text)>480)
def stream_trace(path):
 before=identity(path)
 assert {k:before[k] for k in ("path","bytes","sha256")}==scope["trace_expected"]
 assert before["bytes"]>1024*1024
 counts={name:dict(matching_lines=0,token_occurrences=0) for name in ("EROFS","SIGSEGV","execve")}
 first={name:[] for name in counts};last={name:collections.deque(maxlen=3) for name in counts}
 beginning=[];ending=collections.deque(maxlen=3);line_number=0;offset=0
 hash_stream=hashlib.sha256();git=hashlib.sha1(b"blob "+str(before["bytes"]).encode()+b"\0")
 deliveries=terminations=failed_eroFS=execve_calls=execveat_calls=0
 with Path(path).open("rb") as stream:
  for raw in stream:
   line_number+=1;hash_stream.update(raw);git.update(raw)
   excerpt=small_excerpt(raw,line_number,offset)
   if len(beginning)<3:beginning.append(excerpt)
   ending.append(excerpt)
   for name in counts:
    token=name.encode();number=raw.count(token)
    if number:
     counts[name]["matching_lines"]+=1;counts[name]["token_occurrences"]+=number
     if len(first[name])<3:first[name].append(excerpt)
     last[name].append(excerpt)
   deliveries+=int(b"--- SIGSEGV " in raw)
   terminations+=int(b"killed by SIGSEGV" in raw)
   failed_eroFS+=int(re.search(rb"=\s*-1\s+EROFS\b",raw) is not None)
   execve_calls+=len(re.findall(rb"\bexecve\(",raw))
   execveat_calls+=len(re.findall(rb"\bexecveat\(",raw))
   offset+=len(raw)
 assert offset==before["bytes"] and hash_stream.hexdigest()==before["sha256"] and git.hexdigest()==before["git_blob"]
 after=identity(path);assert after==before
 return dict(schema="heptakernel.make76-strace-stream-analysis.v1",status="PASS",
  source=before,source_after=after,source_hash_before_stream_after_equal=True,
  method="Binary line streaming with independent SHA256/Git-blob checks before and after; no command reexecution.",
  total_bytes=offset,total_lines=line_number,counts=counts,
  syscall_events=dict(EROFS_failed_syscall_lines=failed_eroFS,SIGSEGV_delivery_lines=deliveries,
                      SIGSEGV_termination_lines=terminations,execve_call_entries=execve_calls,execveat_call_entries=execveat_calls),
  counting_note="Token occurrences differ from signal events: one delivery line can contain SIGSEGV twice.",
  first_lines=beginning,last_lines=list(ending),
  per_token={name:dict(first=first[name],last=list(last[name])) for name in counts},
  scope=dict(new_HIA_executions=0,new_native_compiles=0,new_native_executions=0,new_guest_boots=0,trace_reexecuted=False))
def inventory():
 entries=[];excluded=[]
 A=Path(scope["exact_git"])
 assert A.is_dir() and not A.is_symlink()
 def add(path,label,recurse):
  st=path.lstat();kind=stat.S_IFMT(st.st_mode)
  row=dict(path=str(path),scope=label,stat=stable(st))
  if stat.S_ISREG(kind):
   row.update(type="file",**{k:v for k,v in identity(path).items() if k not in ("path","stat")})
   entries.append(row)
  elif stat.S_ISDIR(kind):
   row["type"]="directory";entries.append(row)
   if recurse:
    for child in sorted(path.iterdir(),key=lambda p:p.name):add(child,label,True)
  elif stat.S_ISLNK(kind):
   row.update(type="symlink",target=os.readlink(path));entries.append(row)
  else:raise AssertionError("unexpected special file "+str(path))
 for child in sorted(A.iterdir(),key=lambda p:p.name):
  if child.name in ("source","tmp","execution77") or child.name.startswith("output"):
   excluded.append(dict(path=str(child),reason="explicit root task exclusion"));continue
  st=child.lstat()
  if child.name=="execution74":
   assert stat.S_ISDIR(st.st_mode);add(child,"exact_git_execution74",True)
  elif stat.S_ISDIR(st.st_mode):
   excluded.append(dict(path=str(child),reason="only top-level original files plus execution74 are in scope"))
  else:add(child,"exact_git_top",False)
 for name in ("diagnosis75","diagnosis76"):
  path=Path(scope[name]);assert path.is_dir() and not path.is_symlink()
  add(path,name,True)
 entries.sort(key=lambda r:r["path"]);excluded.sort(key=lambda r:r["path"])
 assert len({row["path"] for row in entries})==len(entries)
 files=[row for row in entries if row["type"]=="file"]
 assert any(row["scope"]=="exact_git_top" and row["bytes"]==1013143 for row in files),"missing exact1,013,143-byte top-level source manifest"
 for row in entries:
  path=Path(row["path"])
  if path.is_relative_to(A):
   relative=path.relative_to(A)
   assert relative.parts[0] not in ("source","tmp","execution77")
   assert not relative.parts[0].startswith("output")
   assert len(relative.parts)==1 or relative.parts[0]=="execution74"
 return entries,excluded
def tarinfo(name,size):
 item=tarfile.TarInfo(name);item.size=size;item.mode=0o444;item.mtime=0
 item.uid=item.gid=0;item.uname=item.gname=""
 return item
try:
 diag=identity(scope["diagnosis76_report"]["path"])
 assert {k:diag[k] for k in ("path","bytes","sha256")}==scope["diagnosis76_report"]
 diag_json=json.loads(Path(diag["path"]).read_bytes());assert diag_json["status"]=="PASS"
 trace=stream_trace(scope["trace_expected"]["path"])
 save(TASK/"trace-analysis.json",trace)
 report["trace_analysis"]=identity(TASK/"trace-analysis.json")
 print(json.dumps(dict(phase="trace-analysis",status="PASS",source=scope["trace_expected"],
  total_lines=trace["total_lines"],counts=trace["counts"],syscall_events=trace["syscall_events"],
  first_lines=trace["first_lines"],last_lines=trace["last_lines"],
  analysis=report["trace_analysis"]),sort_keys=True),flush=True)
 entries,excluded=inventory()
 files=[row for row in entries if row["type"]=="file"]
 objects={}
 for row in files:
  key=row["sha256"];member="objects/"+key
  if key in objects:assert objects[key]["bytes"]==row["bytes"] and objects[key]["git_blob"]==row["git_blob"]
  else:objects[key]=dict(member=member,bytes=row["bytes"],git_blob=row["git_blob"],source=row["path"])
  row["archive_member"]=member
 index=dict(schema="heptakernel.brk-exact-make-original-archive-index.v1",
  selection=dict(exact_git_top_files=scope["exact_git"],recursive_scopes=[str(Path(scope["exact_git"])/"execution74"),scope["diagnosis75"],scope["diagnosis76"]],
                 explicit_exclusions=["source/","tmp/","output*/","execution77/"],symlinks="metadata preserved without following"),
  original_jobs=scope["original_jobs"],entries=entries,excluded=excluded,objects=objects,
  counts=dict(entries=len(entries),files=len(files),directories=sum(r["type"]=="directory" for r in entries),
              symlinks=sum(r["type"]=="symlink" for r in entries),unique_objects=len(objects),
              original_file_bytes=sum(r["bytes"] for r in files),unique_object_bytes=sum(r["bytes"] for r in objects.values())))
 index_raw=(json.dumps(index,indent=2,sort_keys=True)+"\n").encode()
 (TASK/"index.json").write_bytes(index_raw)
 archive=TASK/"original-evidence.tar.gz"
 with archive.open("xb") as raw_archive:
  with gzip.GzipFile(fileobj=raw_archive,mode="wb",filename="",mtime=0,compresslevel=6) as zipped:
   with tarfile.open(fileobj=zipped,mode="w",format=tarfile.PAX_FORMAT) as tar:
    tar.addfile(tarinfo("index.json",len(index_raw)),io.BytesIO(index_raw))
    for key,item in sorted(objects.items()):
     with Path(item["source"]).open("rb") as stream:tar.addfile(tarinfo(item["member"],item["bytes"]),stream)
 # Independent reopen: every uncompressed member is streamed and compared to original bytes.
 checked={};seen=set();member_count=0
 with archive.open("rb") as archive_again:
  with gzip.GzipFile(fileobj=archive_again,mode="rb") as unzipped:
   with tarfile.open(fileobj=unzipped,mode="r|") as tar:
    for member in tar:
     assert member.isfile() and member.name not in seen
     seen.add(member.name);member_count+=1
     stream=tar.extractfile(member);assert stream is not None
     if member.name=="index.json":
      assert member.size==len(index_raw) and stream.read()==index_raw
      continue
     assert member.name.startswith("objects/")
     key=member.name.removeprefix("objects/");item=objects[key]
     assert member.name==item["member"] and member.size==item["bytes"]
     digest=hashlib.sha256();git=hashlib.sha1(b"blob "+str(member.size).encode()+b"\0");count=0
     with Path(item["source"]).open("rb") as original:
      while True:
       chunk=stream.read(CHUNK)
       if not chunk:break
       assert chunk==original.read(len(chunk)),member.name
       digest.update(chunk);git.update(chunk);count+=len(chunk)
      assert original.read(1)==b""
     assert count==item["bytes"] and digest.hexdigest()==key and git.hexdigest()==item["git_blob"]
     checked[key]=dict(bytes=count,sha256=digest.hexdigest(),git_blob=git.hexdigest(),member=member.name)
 assert set(checked)==set(objects) and seen=={"index.json",*(item["member"] for item in objects.values())}
 after_entries,after_excluded=inventory()
 # archive_member is an output mapping, absent from a fresh inventory.
 assert [{k:v for k,v in row.items() if k!="archive_member"} for row in entries]==after_entries
 assert identity(scope["trace_expected"]["path"])==trace["source"]
 assert identity(scope["diagnosis76_report"]["path"])==diag
 check=dict(schema="heptakernel.brk-exact-make-original-archive-readback.v1",status="PASS",
  independent_reopen=True,all_members_regular_and_unique=True,verified_member_count=member_count,
  verified_object_count=len(checked),complete_original_files_unchanged=len(files),
  scope_selection_unchanged=True,original_trace_before_stream_after_archive_equal=True,
  exact_original_bytes_compared_per_unique_member=True,objects=checked,index=identity(TASK/"index.json"),
  archive=identity(archive),excluded_at_start=excluded,excluded_at_end=after_excluded)
 save(TASK/"archive-readback.json",check)
 report.update(status="PASS",counts=index["counts"],trace_counts=trace["counts"],trace_syscall_events=trace["syscall_events"],
  index=identity(TASK/"index.json"),archive=identity(archive),readback=identity(TASK/"archive-readback.json"),
  original_diagnosis76_report=diag,original_case_exit_codes=[dict(name=r["name"],exit_code=r["exit_code"]) for r in diag_json["cases"]],
  complete_input_paths=[row["path"] for row in entries],original_files_unchanged=True,
  source_manifest_1013143_paths=[row["path"] for row in files if row["scope"]=="exact_git_top" and row["bytes"]==1013143])
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc())
 raise
finally:
 report["ended_ns"]=time.time_ns()
 save(TASK/"report.json",report)
 print(json.dumps(dict(phase="archive-complete",status=report["status"],counts=report.get("counts"),
  archive=report.get("archive"),index=report.get("index"),readback=report.get("readback"),
  scope=report["scope"],report=identity(TASK/"report.json")),sort_keys=True),flush=True)
