#!/usr/bin/env python3
"""Preserve original completed Linux81 output without executing any test or verifier."""
import gzip,hashlib,io,json,os,stat,tarfile,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
scope=json.loads((TASK/"scope.json").read_bytes())
CHUNK=1024*1024
report=dict(schema="heptakernel.brk-current-git-linux81-original-evidence.v1",status="FAIL",
 started_ns=time.time_ns(),original_job=scope["original_job"],
 source_commit=scope["source_commit"],source_tree=scope["source_tree"],
 scope=dict(new_HIA_executions=0,new_native_compiles=0,new_native_executions=0,
            new_guest_boots=0,new_Linux_executions=0,new_make_executions=0,
            original_files_read_only=True,project_sources_not_walked=True,
            Make77_output_directories_not_walked=True,default_syscall12_qualified=False,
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
 assert set(roots)=={"campaign","execution81"} and len(set(roots.values()))==2
 excluded=[Path(value) for value in scope["excluded_output_roots"]]
 def add(path,label):
  assert path==roots[label] or path.is_relative_to(roots[label])
  assert all(path!=other and not path.is_relative_to(other) for other in excluded)
  st=path.lstat();row=dict(path=str(path),scope=label,stat=stable(st))
  if stat.S_ISREG(st.st_mode):
   row.update(type="file",**{key:value for key,value in identity(path).items() if key not in ("path","stat")})
   entries.append(row)
  elif stat.S_ISDIR(st.st_mode):
   row["type"]="directory";entries.append(row)
   for child in sorted(path.iterdir(),key=lambda item:item.name):add(child,label)
  elif stat.S_ISLNK(st.st_mode):
   row.update(type="symlink",target=os.readlink(path));entries.append(row)
  else:raise AssertionError("unexpected special file "+str(path))
 for label,path in sorted(roots.items()):
  assert stat.S_ISDIR(path.lstat().st_mode) and not path.is_symlink()
  add(path,label)
 entries.sort(key=lambda row:row["path"])
 assert len({row["path"] for row in entries})==len(entries)
 return entries
def bind_record(path,record):
 found=identity(path)
 for key in ("bytes","sha256"):assert found[key]==record[key],(str(path),key)
 assert found["git_blob"]==record["git_blob_sha1"],str(path)
 return found
def bind_campaign(record):
 assert record==scope["campaign_expected"]
 logical=Path(record["path"]);relative=logical.relative_to(Path(scope["canonical_build_prefix"]))
 assert relative==Path("brk-coordinator-linux81")/"report.json"
 actual=Path(scope["physical_output_prefix"])/relative
 assert actual==Path(scope["roots"]["campaign"])/"report.json"
 return dict(original_recorded_identity=record,physical_identity=bind_record(actual,record),
             canonical_to_physical_relative_path=str(relative),original_bytes_unchanged=True)
def tarinfo(name,size):
 item=tarfile.TarInfo(name);item.size=size;item.mode=0o444;item.mtime=0
 item.uid=item.gid=0;item.uname=item.gname=""
 return item
try:
 summary_id=identity(scope["summary"]["path"])
 for key in ("path","bytes","sha256","git_blob"):assert summary_id[key]==scope["summary"][key]
 summary_raw=Path(summary_id["path"]).read_bytes();original=json.loads(summary_raw)
 assert original["schema"]=="heptakernel.brk-current-git-linux-make-qualification.v1"
 assert original["status"]=="CURRENT_GIT_BRK_LINUX_MAKE_AND_SAVED_READBACK_PASS"
 assert original["source_commit"]==scope["source_commit"] and original["source_tree"]==scope["source_tree"]
 assert original["default_syscall_12_route"] is False and original["full_hia_rewrite_complete"] is False
 assert original["full_linux_acceptance"]=="HOLD" and original["new_HIA_guest_boots"]==0
 assert original["new_native_graph_built"] is False and original["private_tmp_mounted"] is True
 assert original["complete_original_saved_reader_passed"] is True
 assert original["existing_current_git_HIA_report_reused"] is True
 assert original["external_make_entry_git"]==scope["external_make_entry_git"]
 assert original["external_make_entry_source_commit"]==scope["external_make_entry_source_commit"]
 assert original["actual_counts"]==scope["expected_actual_counts"]
 assert {key:original[key] for key in scope["expected_input_counts"]}==scope["expected_input_counts"]
 assert original["scope"]["default_runtime_qualified"] is False
 assert original["scope"]["expected_results_in_guest_inputs"] is False
 assert original["scope"]["exact_resource_exhaustion_thresholds_claimed_equal"] is False
 assert original["original_inputs_before"]==original["original_inputs_after"]
 recorded_inputs=original["original_inputs_before"]
 assert recorded_inputs["make77"]==scope["make77_summary_expected"]
 assert recorded_inputs["reports"]==scope["make77_reports_expected"]
 assert [entry["name"] for entry in original["commands"]]==["fresh-linux-make","saved-linux-make"]
 assert [entry["exit_code"] for entry in original["commands"]]==[0,0]
 campaign=bind_campaign(original["campaign_report"])
 external_record=recorded_inputs["external_makefile"]
 assert external_record["path"]==str(Path(scope["roots"]["execution81"])/"brk_coordinator_linux.mk")
 assert external_record["git_blob_sha1"]==scope["external_make_entry_git"]
 external_make=bind_record(external_record["path"],external_record)
 command_log_bindings=[]
 for command in original["commands"]:
  for stream in ("stdout","stderr"):
   recorded=command[stream];path=Path(recorded["path"])
   assert path.parent==Path(scope["roots"]["execution81"])
   command_log_bindings.append(dict(command=command["name"],stream=stream,identity=bind_record(path,recorded)))
 entries=inventory();files=[row for row in entries if row["type"]=="file"]
 by_path={row["path"]:row for row in files}
 assert summary_id["path"] in by_path and campaign["physical_identity"]["path"] in by_path
 assert external_make["path"] in by_path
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
  per_scope[label]=dict(entries=len(selected),files=len(selected_files),bytes=sum(row["bytes"] for row in selected_files))
 index=dict(schema="heptakernel.brk-current-git-linux81-original-archive-index.v1",
  source_commit=scope["source_commit"],source_tree=scope["source_tree"],original_job=scope["original_job"],
  selection=dict(exact_recursive_roots=scope["roots"],no_parent_directory_walk=True,
                 excluded_output_roots=scope["excluded_output_roots"],
                 symlinks="target and lstat metadata preserved without following"),
  original_summary=summary_id,original_campaign_binding=campaign,
  Make77_relationship=dict(previous_evidence_commit=scope["previous_make77_evidence_commit"],
                          recorded_summary=recorded_inputs["make77"],recorded_reports=recorded_inputs["reports"],
                          relation="Exact identities are equal to the prior frozen Make77 record; the Make77 output trees are not included here."),
  entries=entries,objects=objects,
  counts=dict(entries=len(entries),files=len(files),directories=sum(row["type"]=="directory" for row in entries),
              symlinks=sum(row["type"]=="symlink" for row in entries),unique_objects=len(objects),
              original_file_bytes=sum(row["bytes"] for row in files),
              unique_object_bytes=sum(row["bytes"] for row in objects.values()),per_scope=per_scope))
 index_raw=(json.dumps(index,indent=2,sort_keys=True)+"\n").encode()
 (TASK/"index.json").write_bytes(index_raw)
 archive=TASK/"linux81-original-evidence.tar.gz"
 with archive.open("xb") as raw_archive:
  with gzip.GzipFile(fileobj=raw_archive,mode="wb",filename="",mtime=0,compresslevel=6) as zipped:
   with tarfile.open(fileobj=zipped,mode="w",format=tarfile.PAX_FORMAT) as tar:
    tar.addfile(tarinfo("index.json",len(index_raw)),io.BytesIO(index_raw))
    for key,item in sorted(objects.items()):
     fd=os.open(item["source"],os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
     with os.fdopen(fd,"rb") as source:tar.addfile(tarinfo(item["member"],item["bytes"]),source)
 checked={};seen=set();member_count=0
 with archive.open("rb") as archive_again:
  with gzip.GzipFile(fileobj=archive_again,mode="rb") as unzipped:
   with tarfile.open(fileobj=unzipped,mode="r|") as tar:
    for member in tar:
     assert member.isfile() and member.name not in seen
     seen.add(member.name);member_count+=1
     source=tar.extractfile(member);assert source is not None
     if member.name=="index.json":
      assert member.size==len(index_raw) and source.read()==index_raw
      continue
     assert member.name.startswith("objects/")
     key=member.name.removeprefix("objects/");item=objects[key]
     assert member.name==item["member"] and member.size==item["bytes"]
     digest=hashlib.sha256();git=hashlib.sha1(b"blob "+str(member.size).encode()+b"\0");count=0
     fd=os.open(item["source"],os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
     with os.fdopen(fd,"rb") as original_file:
      while True:
       chunk=source.read(CHUNK)
       if not chunk:break
       assert chunk==original_file.read(len(chunk)),member.name
       digest.update(chunk);git.update(chunk);count+=len(chunk)
      assert original_file.read(1)==b""
     assert count==item["bytes"] and digest.hexdigest()==key and git.hexdigest()==item["git_blob"]
     checked[key]=dict(bytes=count,sha256=digest.hexdigest(),git_blob=git.hexdigest(),member=member.name)
 assert set(checked)==set(objects) and seen=={"index.json",*(item["member"] for item in objects.values())}
 after_entries=inventory()
 assert [{key:value for key,value in row.items() if key!="archive_member"} for row in entries]==after_entries
 assert identity(scope["summary"]["path"])==summary_id and Path(summary_id["path"]).read_bytes()==summary_raw
 assert bind_campaign(original["campaign_report"])==campaign
 assert bind_record(external_record["path"],external_record)==external_make
 save(TASK/"object-readback.json",dict(schema="heptakernel.brk-current-git-linux81-object-readback.v1",status="PASS",objects=checked))
 check=dict(schema="heptakernel.brk-current-git-linux81-original-archive-readback.v1",status="PASS",
  independent_reopen=True,all_members_regular_and_unique=True,verified_member_count=member_count,
  verified_object_count=len(checked),complete_original_files_unchanged=len(files),
  exact_original_bytes_compared_per_unique_member=True,complete_lstat_metadata_unchanged=True,
  scope_selection_unchanged=True,no_parent_or_other_output_walk=True,
  object_readback=identity(TASK/"object-readback.json"),index=identity(TASK/"index.json"),
  archive=identity(archive),exact_recursive_roots=scope["roots"],
  original_summary_unchanged=True,original_campaign_binding_unchanged=True,external_make_entry_unchanged=True)
 save(TASK/"archive-readback.json",check)
 report.update(status="PASS",counts=index["counts"],original_execution_counts=original["actual_counts"],
  original_input_counts=scope["expected_input_counts"],original_resource_scope=original["scope"],
  index=identity(TASK/"index.json"),archive=identity(archive),readback=identity(TASK/"archive-readback.json"),
  object_readback=identity(TASK/"object-readback.json"),original_summary=summary_id,
  original_authoritative_terminal_blob=scope["original_terminal_blob"],
  original_campaign_binding=campaign,external_make_entry=external_make,command_log_bindings=command_log_bindings,
  recorded_Make77_relationship=index["Make77_relationship"],
  original_files_unchanged=True,saved_original_input_identities_before_after_equal=True,
  original_success_scope="The original Linux81 run executed two host observers and four pinned-Linux boots and reverified the four original Make77 HIA guests; it did not boot new HIA guests or rebuild native code.",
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
