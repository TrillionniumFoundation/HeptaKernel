import hashlib,io,json,os,stat,tarfile
from pathlib import Path
root=Path(os.environ["HIA_PRODUCTION_V3_CI_ROOT"]).resolve(strict=True)
suffix=os.environ.get("HIA_EVIDENCE_ARCHIVE_SUFFIX","")
assert suffix in ("", ".qualified-checkpoint")
archive_path=root.with_name(root.name+suffix+".tar.xz")
inventory={}
with archive_path.open("xb") as sink:
  with tarfile.open(fileobj=sink,mode="w:xz",format=tarfile.PAX_FORMAT) as archive:
    for path in sorted(root.rglob("*")):
      info=path.lstat()
      name=path.relative_to(root).as_posix()
      if stat.S_ISDIR(info.st_mode):
        member=tarfile.TarInfo(name);member.type=tarfile.DIRTYPE
        member.mode=stat.S_IMODE(info.st_mode);member.mtime=0
        archive.addfile(member)
        inventory[name]=dict(kind="directory",mode=member.mode)
        continue
      assert stat.S_ISREG(info.st_mode) and info.st_nlink==1,path
      raw=path.read_bytes()
      member=tarfile.TarInfo(name);member.size=len(raw)
      member.mode=stat.S_IMODE(info.st_mode);member.mtime=0
      archive.addfile(member,io.BytesIO(raw))
      inventory[name]=dict(kind="file",bytes=len(raw),mode=member.mode,sha256=hashlib.sha256(raw).hexdigest())
observed=set()
with tarfile.open(archive_path,"r:xz") as archive:
  for member in archive:
    assert member.name in inventory and member.name not in observed
    row=inventory[member.name]
    assert member.mode==row["mode"] and not member.issparse() and not member.linkname
    if row["kind"]=="directory":
      assert member.type==tarfile.DIRTYPE and (root/member.name).is_dir()
      assert stat.S_IMODE((root/member.name).stat().st_mode)==row["mode"]
      observed.add(member.name);continue
    assert member.type==tarfile.REGTYPE and member.size==row["bytes"]
    assert stat.S_IMODE((root/member.name).stat().st_mode)==row["mode"]
    raw=archive.extractfile(member).read(member.size+1)
    assert len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["sha256"]
    assert raw==(root/member.name).read_bytes()
    observed.add(member.name)
assert observed==set(inventory)
digest=hashlib.sha256()
with archive_path.open("rb") as stream:
  while chunk:=stream.read(1048576):digest.update(chunk)
result=dict(schema="heptakernel.production-entry-ci-archive.v3",status="ARCHIVE_READBACK_PASS",
  archive=archive_path.name,bytes=archive_path.stat().st_size,sha256=digest.hexdigest(),
  members=len(inventory),archive_phase="qualified-checkpoint" if suffix else "final",
  root_mode=stat.S_IMODE(root.stat().st_mode),files=inventory,
  note="Archive readback describes transport; build and execution step conclusions remain separate.")
archive_path.with_name(archive_path.name+".index.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print(json.dumps({key:value for key,value in result.items() if key!="files"},sort_keys=True))
