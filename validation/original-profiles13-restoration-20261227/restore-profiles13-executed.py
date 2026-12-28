import collections,hashlib,json,os,pathlib,stat,tarfile
source=pathlib.Path("/home/qian-qi/heptakernel-279157f5dc56/compiler-migration-rog-r1/HeptaKernel_Qualified_Compilers13_20261221_279157.tar.xz")
output=pathlib.Path("/home/qian-qi/heptakernel-runtime101-qualified-20261227-r1")
roles={
 "HEPTA_COMPILER":("core","core-compiler"),
 "HEPTA_KERNEL_COMPILER_DIR":("kernel","kernel-compiler-dir"),
 "HEPTA_LINK_VIEWS_COMPILER_DIR":("views","views-compiler-dir"),
 "HEPTA_LINK_SUBVIEWS_COMPILER_DIR":("subviews","subviews-compiler-dir"),
 "HEPTA_LINK_DISJOINT_COMPILER_DIR":("disjoint","disjoint-compiler-dir"),
 "HEPTA_SYSCALL_CAPTURE_COMPILER_DIR":("capture","capture-compiler-dir"),
 "HEPTA_USER_FRAME_COMPILER_DIR":("user-frame","user-frame-compiler-dir"),
 "HEPTA_IRQ_USER_COMPILER_DIR":("irq","irq-compiler-dir"),
 "HEPTA_VM_VIEWS_COMPILER_DIR":("vm-views","vm-views-compiler-dir"),
 "HEPTA_USER_VIEWS_COMPILER_DIR":("user-views","user-views-compiler-dir"),
 "HEPTA_ANONCALL_COMPILER_DIR":("anoncall","anoncall-compiler-dir"),
 "HEPTA_BOOTCALL_COMPILER_DIR":("bootcall","bootcall-compiler-dir"),
 "HEPTA_TIMERCALL_COMPILER_DIR":("timercall","timercall-compiler-dir")}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 st=path.lstat();assert stat.S_ISREG(st.st_mode)
 raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(st.st_mode))
source_id=identity(source)
assert source_id["bytes"]==18824172 and source_id["sha256"]=="fc58a5ef1121a36c8f0a3ceacc1b63bc56719319257e637c578dc6261963fd9d"
assert not output.exists()
with tarfile.open(source,"r:xz") as t:
 members=t.getmembers();names=[m.name for m in members];assert len(names)==len(set(names))==14194
 manifest_member=t.getmember("manifest.json");manifest_raw=t.extractfile(manifest_member).read()
 pathmap_member=t.getmember("path-map.json");pathmap_raw=t.extractfile(pathmap_member).read()
 assert len(manifest_raw)==5983568 and sha(manifest_raw)=="3a17b1f20fc795ff5b8f161fae8310d3298e7608ee4a8c12801b7b90459b55bd"
 manifest=json.loads(manifest_raw);pathmap=json.loads(pathmap_raw)
 assert manifest["schema"]=="heptakernel.compiler-directory-manifest.v1"
 assert manifest["profile_count"]==13 and set(manifest["profiles"])==set(manifest["roots"])==set(pathmap["profiles"])==set(roles)
 assert manifest["payload_files"]==14192 and manifest["payload_bytes"]==320496320
 assert set(names)=={"manifest.json","path-map.json"}|set(manifest["files"])
 mapped={};counts=collections.Counter();sizes=collections.Counter()
 for member in members:
  if member.name in ("manifest.json","path-map.json"):continue
  assert member.isfile() and member.type in (tarfile.REGTYPE,tarfile.AREGTYPE)
  p=pathlib.PurePosixPath(member.name);assert not p.is_absolute() and ".." not in p.parts and str(p)==member.name
  row=manifest["files"][member.name];profile=row["profile"];assert profile in roles
  source_root=pathlib.PurePosixPath(manifest["roots"][profile])
  assert pathmap["profiles"][profile]["source_root"]==str(source_root)
  relative=pathlib.PurePosixPath(row["path"]).relative_to(source_root)
  assert relative.parts and ".." not in relative.parts and not relative.is_absolute()
  assert member.name=="payload"+row["path"]==pathmap["profiles"][profile]["archive_prefix"]+str(relative)
  assert member.size==row["bytes"] and member.mode==row["mode"] and 0<=member.mode<=0o777
  raw=t.extractfile(member).read();assert len(raw)==row["bytes"] and sha(raw)==row["sha256"],member.name
  name="profiles/"+roles[profile][0]+"/"+str(relative)
  assert name not in mapped;mapped[name]=dict(member=member.name,profile=profile,**{key:row[key] for key in ("bytes","sha256","mode")})
  counts[profile]+=1;sizes[profile]+=len(raw)
 assert len(mapped)==14192 and sum(sizes.values())==320496320
 assert all(dict(files=counts[name],bytes=sizes[name])==manifest["profiles"][name] for name in roles)
assert identity(source)==source_id
output.mkdir(mode=0o700)
report=dict(schema="heptakernel.runtime101-original-profiles13-restoration.v1",status="FAIL",
 source_archive=source_id,payload_files=14192,payload_bytes=320496320,
 original_qualification_closure=manifest["qualification_closure"],
 original_reports_unchanged=True,original_file_modes_preserved=True,original_locks_unchanged=True,
 qualification_validators_executed=False,compiler_invocations=0,subject_executions=0,guest_executions=0,
 default_runtime_installed=False,full_linux_acceptance="HOLD")
try:
 with tarfile.open(source,"r:xz") as t:
  for name,row in mapped.items():
   member=t.getmember(row["member"]);raw=t.extractfile(member).read()
   assert len(raw)==row["bytes"] and sha(raw)==row["sha256"] and member.mode==row["mode"]
   path=output/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
   with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as stream:
    stream.write(raw);stream.flush();os.fchmod(stream.fileno(),row["mode"])
 actual=set()
 for path in (output/"profiles").rglob("*"):
  st=path.lstat();assert stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)
  if stat.S_ISREG(st.st_mode):actual.add(str(path.relative_to(output)))
 assert actual==set(mapped)
 for name,expected in mapped.items():
  observed=identity(output/name);assert all(observed[key]==expected[key] for key in ("bytes","sha256","mode")),name
 for name,raw,mode in (("original-manifest.json",manifest_raw,manifest_member.mode),("original-path-map.json",pathmap_raw,pathmap_member.mode)):
  path=output/name
  with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as stream:
   stream.write(raw);stream.flush();os.fchmod(stream.fileno(),mode)
 profiles={}
 for env,(name,flag) in roles.items():
  directory=output/"profiles"/name
  suffix=pathlib.PurePosixPath(pathmap["profiles"][env]["source_argument"]).relative_to(pathlib.PurePosixPath(manifest["roots"][env]))
  argument=directory/pathlib.Path(str(suffix))
  assert argument.exists()
  profiles[name]=dict(source_profile=env,source_root=manifest["roots"][env],directory=str(directory),
   argument=str(argument),builder_flag="--"+flag,files=counts[env],bytes=sizes[env])
 report["profiles"]=profiles
 report["builder_arguments"]=[word for env,(name,flag) in roles.items() for word in ("--"+flag,profiles[name]["argument"])]
 report["original_manifest"]=identity(output/"original-manifest.json")
 report["original_path_map"]=identity(output/"original-path-map.json")
 assert identity(source)==source_id
 report["status"]="PASS"
except BaseException as error:
 report["error"]=repr(error);raise
finally:
 (output/"restoration-report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True),flush=True)
