#!/usr/bin/env python3
"""Read-only preservation of the five explicitly completed Make77 artifact roots."""
import collections,gzip,hashlib,io,json,os,stat,tarfile,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
scope=json.loads((TASK/"scope.json").read_bytes())
CHUNK=1024*1024
report=dict(schema="heptakernel.brk-current-git-make77-original-evidence.v1",status="FAIL",
 started_ns=time.time_ns(),original_job=scope["original_job"],
 source_commit=scope["source_commit"],source_tree=scope["source_tree"],
 scope=dict(new_HIA_executions=0,new_native_compiles=0,new_native_executions=0,
            new_guest_boots=0,new_Linux_executions=0,new_make_executions=0,
            original_files_read_only=True,project_sources_not_walked=True,
            future_linux_directory_not_walked=True,default_syscall12_qualified=False,
            full_linux_acceptance="HOLD"))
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
def inventory():
 entries=[]
 roots={label:Path(value) for label,value in scope["roots"].items()}
 assert set(roots)=={"native","host","guest","ci","execution77"}
 assert len(set(roots.values()))==5
 excluded=Path(scope["excluded_future_linux_directory"])
 def add(path,label):
  assert path==roots[label] or path.is_relative_to(roots[label])
  assert not path.is_relative_to(excluded) and path!=excluded
  st=path.lstat()
  row=dict(path=str(path),scope=label,stat=stable(st))
  if stat.S_ISREG(st.st_mode):
   row.update(type="file",**{k:v for k,v in identity(path).items() if k not in ("path","stat")})
   entries.append(row)
  elif stat.S_ISDIR(st.st_mode):
   row["type"]="directory";entries.append(row)
   for child in sorted(path.iterdir(),key=lambda p:p.name):add(child,label)
  elif stat.S_ISLNK(st.st_mode):
   row.update(type="symlink",target=os.readlink(path));entries.append(row)
  else:raise AssertionError("unexpected special file "+str(path))
 for label,path in sorted(roots.items()):
  assert stat.S_ISDIR(path.lstat().st_mode) and not path.is_symlink()
  add(path,label)
 entries.sort(key=lambda row:row["path"])
 assert len({row["path"] for row in entries})==len(entries)
 return entries
def bind_report(label,record):
 canonical=Path(scope["canonical_build_prefix"])
 logical=Path(record["path"])
 relative=logical.relative_to(canonical)
 assert relative==Path("brk-coordinator-"+label)/"report.json"
 actual=Path(scope["physical_output_prefix"])/relative
 assert actual==Path(scope["roots"][label])/"report.json"
 bound=identity(actual)
 for key in ("bytes","sha256"):assert bound[key]==record[key],(label,key)
 assert bound["git_blob"]==record["git_blob_sha1"],label
 return dict(original_recorded_identity=record,physical_identity=bound,
             canonical_to_physical_relative_path=str(relative),original_bytes_unchanged=True)
def tarinfo(name,size):
 item=tarfile.TarInfo(name);item.size=size;item.mode=0o444;item.mtime=0
 item.uid=item.gid=0;item.uname=item.gname=""
 return item
try:
 summary_id=identity(scope["summary"]["path"])
 for key in ("path","bytes","sha256","git_blob"):assert summary_id[key]==scope["summary"][key]
 summary_raw=Path(summary_id["path"]).read_bytes()
 original=json.loads(summary_raw)
 assert original["schema"]=="heptakernel.brk-current-git-make-qualification.v1"
 assert original["status"]=="CURRENT_GIT_BRK_MAKE_AND_SAVED_CI_PASS"
 assert original["source_commit"]==scope["source_commit"] and original["source_tree"]==scope["source_tree"]
 assert original["execution_attempt"]=="77_private_tmp" and original["private_tmp_mounted"] is True
 assert original["default_syscall_12_route"] is False and original["full_hia_rewrite_complete"] is False
 assert original["full_linux_acceptance"]=="HOLD"
 assert [entry["name"] for entry in original["commands"]]==["fresh-make","record-make"]
 assert [entry["exit_code"] for entry in original["commands"]]==[0,0]
 actual_counts=dict(native_graph_objects=original["new_native_graph_objects"],
  host_calls=original["actual_host_calls"],host_histories=original["actual_host_histories"],
  **original["actual_guest_counts"],
  **{key:original[key] for key in ("source_files_before","source_files_after","pinned_tools_before","pinned_tools_after")})
 assert actual_counts==scope["expected_counts"],actual_counts
 bindings={label:bind_report(label,original["reports"][label]) for label in ("native","host","guest","ci")}
 assert set(original["reports"])==set(bindings)
 command_log_bindings=[]
 for command in original["commands"]:
  for stream in ("stdout","stderr"):
   recorded=command[stream];path=Path(recorded["path"])
   assert path.parent==Path(scope["roots"]["execution77"])
   found=identity(path)
   for key in ("bytes","sha256"):assert found[key]==recorded[key]
   assert found["git_blob"]==recorded["git_blob_sha1"]
   command_log_bindings.append(dict(command=command["name"],stream=stream,identity=found))
 entries=inventory()
 files=[row for row in entries if row["type"]=="file"]
 by_path={row["path"]:row for row in files}
 assert summary_id["path"] in by_path
 for bound in bindings.values():assert bound["physical_identity"]["path"] in by_path
 objects={}
 for row in files:
  key=row["sha256"];member="objects/"+key
  if key in objects:assert objects[key]["bytes"]==row["bytes"] and objects[key]["git_blob"]==row["git_blob"]
  else:objects[key]=dict(member=member,bytes=row["bytes"],git_blob=row["git_blob"],source=row["path"])
  row["archive_member"]=member
 per_scope={}
 for label in scope["roots"]:
  selected=[row for row in entries if row["scope"]==label]
  selected_files=[row for row in selected if row["type"]=="file"]
  per_scope[label]=dict(entries=len(selected),files=len(selected_files),
                       bytes=sum(row["bytes"] for row in selected_files))
 index=dict(schema="heptakernel.brk-current-git-make77-original-archive-index.v1",
  source_commit=scope["source_commit"],source_tree=scope["source_tree"],original_job=scope["original_job"],
  selection=dict(exact_recursive_roots=scope["roots"],no_parent_directory_walk=True,
                 excluded_future_linux_directory=scope["excluded_future_linux_directory"],
                 symlinks="target and lstat metadata preserved without following"),
  original_summary=summary_id,original_report_bindings=bindings,
  entries=entries,objects=objects,
  counts=dict(entries=len(entries),files=len(files),directories=sum(row["type"]=="directory" for row in entries),
              symlinks=sum(row["type"]=="symlink" for row in entries),unique_objects=len(objects),
              original_file_bytes=sum(row["bytes"] for row in files),
              unique_object_bytes=sum(row["bytes"] for row in objects.values()),per_scope=per_scope))
 index_raw=(json.dumps(index,indent=2,sort_keys=True)+"\n").encode()
 (TASK/"index.json").write_bytes(index_raw)
 archive=TASK/"make77-original-evidence.tar.gz"
 with archive.open("xb") as raw_archive:
  with gzip.GzipFile(fileobj=raw_archive,mode="wb",filename="",mtime=0,compresslevel=6) as zipped:
   with tarfile.open(fileobj=zipped,mode="w",format=tarfile.PAX_FORMAT) as tar:
    tar.addfile(tarinfo("index.json",len(index_raw)),io.BytesIO(index_raw))
    for key,item in sorted(objects.items()):
     fd=os.open(item["source"],os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
     with os.fdopen(fd,"rb") as stream:tar.addfile(tarinfo(item["member"],item["bytes"]),stream)
 # A separate read stream reopens the finished compressed archive and compares every member.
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
     fd=os.open(item["source"],os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
     with os.fdopen(fd,"rb") as source:
      while True:
       chunk=stream.read(CHUNK)
       if not chunk:break
       assert chunk==source.read(len(chunk)),member.name
       digest.update(chunk);git.update(chunk);count+=len(chunk)
      assert source.read(1)==b""
     assert count==item["bytes"] and digest.hexdigest()==key and git.hexdigest()==item["git_blob"]
     checked[key]=dict(bytes=count,sha256=digest.hexdigest(),git_blob=git.hexdigest(),member=member.name)
 assert set(checked)==set(objects) and seen=={"index.json",*(item["member"] for item in objects.values())}
 after_entries=inventory()
 assert [{k:v for k,v in row.items() if k!="archive_member"} for row in entries]==after_entries
 assert identity(scope["summary"]["path"])==summary_id
 assert Path(summary_id["path"]).read_bytes()==summary_raw
 for label,bound in bindings.items():assert bind_report(label,original["reports"][label])==bound
 save(TASK/"object-readback.json",dict(schema="heptakernel.brk-current-git-make77-object-readback.v1",
                                     status="PASS",objects=checked))
 check=dict(schema="heptakernel.brk-current-git-make77-original-archive-readback.v1",status="PASS",
  independent_reopen=True,all_members_regular_and_unique=True,verified_member_count=member_count,
  verified_object_count=len(checked),complete_original_files_unchanged=len(files),
  exact_original_bytes_compared_per_unique_member=True,complete_lstat_metadata_unchanged=True,
  scope_selection_unchanged=True,no_parent_or_future_linux_walk=True,
  object_readback=identity(TASK/"object-readback.json"),index=identity(TASK/"index.json"),
  archive=identity(archive),exact_recursive_roots=scope["roots"],
  original_summary_unchanged=True,original_report_bindings_unchanged=True)
 save(TASK/"archive-readback.json",check)
 report.update(status="PASS",counts=index["counts"],original_execution_counts=actual_counts,
  index=identity(TASK/"index.json"),archive=identity(archive),readback=identity(TASK/"archive-readback.json"),
  object_readback=identity(TASK/"object-readback.json"),original_summary=summary_id,
  original_authoritative_terminal_blob=scope["original_terminal_blob"],
  original_report_bindings=bindings,command_log_bindings=command_log_bindings,
  original_files_unchanged=True,
  original_success_scope="Actual fresh native component graph, native host histories, four physical HIA guests, and saved CI recorder from exact Git source. No default syscall12 integration is claimed.",
  archive_qualification_scope="Only original-byte preservation; no compiler, Make, HIA, QEMU, Linux helper, repository verifier, or kernel execution occurred in this preservation job.")
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc())
 raise
finally:
 report["ended_ns"]=time.time_ns()
 save(TASK/"report.json",report)
 print(json.dumps(dict(phase="archive-complete",status=report["status"],counts=report.get("counts"),
  archive=report.get("archive"),index=report.get("index"),readback=report.get("readback"),
  object_readback=report.get("object_readback"),scope=report["scope"],
  report=identity(TASK/"report.json")),sort_keys=True),flush=True)
