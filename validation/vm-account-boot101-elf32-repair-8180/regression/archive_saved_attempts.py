from pathlib import Path
import base64,gzip,hashlib,io,json,os,stat,sys,tarfile
root=Path("/tmp/heptakernel-8180-boot101-elf32-data-review-01")
pub=root/"publication";pub.mkdir(mode=0o700)
limit=128*1024*1024
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def files():
 return [p for p in sorted(root.rglob("*")) if p.is_file() and not p.is_relative_to(pub)]
selected=[p for p in files() if p.name!="original-artifact.zip"]
assert len(selected)<=96
rows={};payloads={}
for p in selected:
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_size<=64*1024*1024
 raw=p.read_bytes();assert len(raw)==s.st_size
 name=str(p.relative_to(root));payloads[name]=raw;rows[name]={**identity(raw),"mode":stat.S_IMODE(s.st_mode)}
buffer=io.BytesIO()
with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as tar:
 for name,raw in payloads.items():
  info=tarfile.TarInfo(name);info.size=len(raw);info.mode=rows[name]["mode"];info.mtime=0;info.uid=info.gid=0;info.uname=info.gname=""
  tar.addfile(info,io.BytesIO(raw))
uncompressed=buffer.getvalue();packed=gzip.compress(uncompressed,mtime=0)
assert gzip.decompress(packed)==uncompressed
with tarfile.open(fileobj=io.BytesIO(gzip.decompress(packed)),mode="r:") as tar:
 members=tar.getmembers();assert len(members)==len(rows)
 for member in members:
  assert member.isfile() and member.name in rows and member.mode==rows[member.name]["mode"]
  assert tar.extractfile(member).read()==payloads[member.name]
for name,raw in payloads.items():assert (root/name).read_bytes()==raw
archive=pub/"review-originals.tar.gz";transport=pub/"review-originals.tar.gz.b64"
encoded=base64.b64encode(packed)+b"\n"
python=Path(sys.executable).resolve();python_raw=python.read_bytes()
before=sum(p.stat().st_size for p in files())+len(python_raw)
assert before+len(packed)+len(encoded)+(1<<20)<=limit
for p,raw in ((archive,packed),(transport,encoded)):
 with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 os.chmod(p,0o600);assert p.read_bytes()==raw
manifest={"schema":"heptakernel.boot101-ELF32-regression-originals.v1","status":"COMPLETE_SAVED_DATA_ATTEMPTS_RETAINED",
 "members":rows,"member_count":len(rows),"uncompressed_TAR":identity(uncompressed),"archive":identity(packed),
 "canonical_base64":identity(encoded),"original_ZIP_excluded_here_but_retained_at":str(root/"original-artifact.zip"),
 "original_ZIP":identity((root/"original-artifact.zip").read_bytes()),"all_members_full_roundtrip":True,
 "all_attempts_physical_before_publication_plus_Python":before,
 "reservation_with_archive_and_base64_and_one_MiB_manifest":before+len(packed)+len(encoded)+(1<<20),
 "maximum_physical_bytes":limit,"source_and_subject_calls":0,
 "Python_after_only":{"path":str(python),"version":sys.version,**identity(python_raw)}}
mr=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode()
mp=pub/"archive-manifest.json"
with mp.open("xb") as f:f.write(mr);f.flush();os.fsync(f.fileno())
os.chmod(mp,0o600)
print(json.dumps({"archive":manifest["archive"],"TAR":manifest["uncompressed_TAR"],"transport":manifest["canonical_base64"],
 "members":len(rows),"manifest":identity(mr),"physical_all_task_plus_Python":before+len(packed)+len(encoded)+len(mr),
 "path":str(transport)}))
