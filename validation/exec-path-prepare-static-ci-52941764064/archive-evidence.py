import hashlib,io,json,lzma,pathlib,shutil,stat,tarfile
base=pathlib.Path("/home/qq/HeptaKernel-work-532aafcf-20261231");root=base/"ci18-success-52941764064"
source=root/"restored-original";out=root/"publication";out.mkdir(mode=0o700)
stage=root/"capsule";stage.mkdir(mode=0o700);(stage/"original").mkdir(mode=0o700);(stage/"reader").mkdir(mode=0o700)
def sha(b):return hashlib.sha256(b).hexdigest()
def write(p,v):p.write_text(json.dumps(v,sort_keys=True,indent=2)+"\n");p.chmod(0o600)
def copy(p,target):
 assert p.is_file() and not p.is_symlink();target.parent.mkdir(parents=True,exist_ok=True)
 shutil.copy2(p,target);assert p.read_bytes()==target.read_bytes() and stat.S_IMODE(p.stat().st_mode)==stat.S_IMODE(target.stat().st_mode)
index=json.loads((root/"original.tar.xz.index.json").read_bytes())
selected=json.loads((root/"selected-original-files.json").read_bytes())
bound=json.loads((root/"source-build-readback.json").read_bytes());assert bound["status"]=="COMPLETE_CI_SOURCE_BUILD_STACK_READBACK_PASS"
full=json.loads((root/"full-archive-readback.json").read_bytes());assert full["status"]=="FULL_BYTE_AND_MODE_RESTORE_PASS"
run=json.loads((root/"github-run.json").read_bytes())
assert run["id"]==52941764064 and run["conclusion"]=="success" and run["status"]=="completed"
assert run["head_sha"]==bound["source_commit"]=="0f5eaa98cfa12a531e08d68bbe8f8c657d50105d"
for name,row in index["files"].items():
 if row["kind"]=="directory":(stage/"original"/name).mkdir(parents=True,exist_ok=True)
for name,row in selected.items():
 p=source/name;b=p.read_bytes();assert len(b)==row["bytes"] and sha(b)==row["sha256"]
 copy(p,stage/"original"/name)
for name,row in index["files"].items():
 if row["kind"]=="directory":(stage/"original"/name).chmod(row["mode"])
metadata=["original.tar.xz.index.json","download-readback.json","github-run.json","github-job-steps.json",
 "full-archive-readback.json","full-archive-readback.stdout","full-archive-readback.stderr",
 "source-build-readback.json","source-build-readback.stdout","source-build-readback.stderr",
 "selected-original-files.json","source-omissions.json","git-readback.stdout","git-readback.stderr","reader-host-observations.json"]
for name in metadata:copy(root/name,stage/"reader"/name)
for name in ("read_ci18_archive_v1.py","read_ci18_git_v1.py","bind_ci18_sources_v1.py"):
 copy(base/name,stage/"reader"/name)
copy(pathlib.Path(__file__),stage/"reader"/"pack-ci18-evidence.py")
extra_omissions={}
for p in sorted((root/"git-readback").iterdir()):
 assert p.is_file()
 if p.name.startswith("publication-blob-") and p.name.endswith(".stdout"):
  b=p.read_bytes();extra_omissions[p.name]={"bytes":len(b),"sha256":sha(b),"reason":"Exact independently reread bytes are already in fixed publication commit 71ec5cb2954c443e840f3015292c5301bd12c2bb; all 26 file identities and argv are retained."}
 else:copy(p,stage/"reader"/"git-readback"/p.name)
write(stage/"reader"/"duplicate-publication-bytes.json",extra_omissions)
members={};payload_bytes=0
for p in sorted(stage.rglob("*")):
 assert not p.is_symlink();name=p.relative_to(stage).as_posix();mode=stat.S_IMODE(p.stat().st_mode)
 if p.is_dir():members[name]={"kind":"directory","mode":mode}
 else:
  assert p.is_file();b=p.read_bytes();members[name]={"kind":"file","mode":mode,"bytes":len(b),"sha256":sha(b)};payload_bytes+=len(b)
archive=out/"original-evidence.tar.xz"
with tarfile.open(archive,"w:xz",format=tarfile.PAX_FORMAT,preset=6) as tf:
 for name,row in members.items():
  p=stage/name;t=tarfile.TarInfo(name);t.mode=row["mode"];t.mtime=0;t.uid=t.gid=0;t.uname=t.gname=""
  if row["kind"]=="directory":t.type=tarfile.DIRTYPE;tf.addfile(t)
  else:
   b=p.read_bytes();t.size=len(b);tf.addfile(t,io.BytesIO(b))
raw=archive.read_bytes();decoder=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=268435456)
decoded=decoder.decompress(raw,max_length=536870913)
assert len(decoded)<=536870912 and decoder.eof and not decoder.unused_data and len(decoded)%512==0
seen=set()
with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as tf:
 for m in tf.getmembers():
  assert m.name in members and m.name not in seen and not m.linkname;seen.add(m.name);row=members[m.name]
  assert m.mode==row["mode"]
  if row["kind"]=="directory":assert m.isdir()
  else:
   assert m.isfile();b=tf.extractfile(m).read();assert len(b)==row["bytes"] and sha(b)==row["sha256"] and b==(stage/m.name).read_bytes()
 assert seen==set(members) and not any(decoded[tf.offset:])
parts=[]
for number,offset in enumerate(range(0,len(raw),196605)):
 b=raw[offset:offset+196605];name=f"original-evidence.tar.xz.part-{number:03d}"
 (out/name).write_bytes(b)
 parts.append(dict(path=name,offset=offset,bytes=len(b),sha256=sha(b),git_blob_sha1=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()))
result=dict(schema="heptakernel.successful-exec-prepare-ci-capsule.v1",source_commit=bound["source_commit"],
 archive_bytes=len(raw),archive_sha256=sha(raw),member_count=len(members),members=members,
 payload_bytes=payload_bytes,parts=parts,full_byte_and_mode_readback=True,complete_xz_stream_verified=True)
write(out/"original-evidence.index.json",result)
summary=dict(bound,archive_bytes=len(raw),archive_sha256=sha(raw),members=len(members),payload_bytes=payload_bytes,
 parts=len(parts),original_archive_bytes=index["bytes"],original_archive_sha256=index["sha256"],
 original_archive_members=index["members"],selected_original_members=len(selected)+sum(v["kind"]=="directory" for v in index["files"].values()),
 complete_compiler_payloads_and_actual_build_outputs_retained=True)
write(out/"summary.json",summary);copy(pathlib.Path(__file__),out/"archive-evidence.py")
print(json.dumps({k:v for k,v in summary.items() if k!="stack_reports"},sort_keys=True))
