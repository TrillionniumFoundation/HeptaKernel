from pathlib import Path
import hashlib, io, json, lzma, os, stat, tarfile
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
def read(p,limit=64*1024**2):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_size<=limit
 b=p.read_bytes();a=p.lstat();assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
 return b,stat.S_IMODE(a.st_mode)
def same(a,b):
 return all(a[k]==b[k] for k in ("bytes","sha256","git_blob"))
raw,_=read(Path("/tmp/heptakernel-hia-library-build-eight-actual-seal-8180-01/post-custody.json"))
assert ident(raw)["git_blob"]=="73e3890a9abf870a2c4ac87a0a687a135b8877fd";m=json.loads(raw)
xz,mode=read(Path(m["archive"]["path"]));assert same(ident(xz),m["archive"]) and mode==m["archive"]["mode"]
dec=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=64*1024**2)
tar=dec.decompress(xz,max_length=16*1024**2);assert dec.eof and not dec.unused_data and len(tar)%512==0
expected={x["name"]:x for x in m["archive_members"]};assert len(expected)==250
seen=set();files={};dirs=0;links=0;last=0
with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
 for inf in tf:
  assert inf.name in expected and inf.name not in seen and not inf.name.startswith("/") and ".." not in Path(inf.name).parts
  e=expected[inf.name];seen.add(inf.name);assert inf.mode==e["mode"]
  assert inf.uid==inf.gid==inf.mtime==0 and not inf.uname and not inf.gname
  p=Path(e["source_path"]);last=max(last,inf.offset_data+((inf.size+511)//512)*512)
  if inf.isdir():
   assert e["type"]=="directory" and inf.size==0 and stat.S_ISDIR(p.lstat().st_mode) and not p.is_symlink()
   assert stat.S_IMODE(p.lstat().st_mode)==e["mode"];dirs+=1
  elif inf.issym():
   assert e["type"]=="symlink" and inf.size==0 and p.is_symlink() and inf.linkname==e["link_target"]==os.readlink(p)
   assert stat.S_IMODE(p.lstat().st_mode)==e["mode"];links+=1
  else:
   assert inf.isfile() and e["type"]=="file" and inf.size==e["bytes"]
   b=tf.extractfile(inf).read();assert same(ident(b),e)
   live,lmode=read(p);assert b==live and lmode==e["mode"];files[inf.name]=b
assert len(seen)==250 and len(files)==179 and dirs==69 and links==2 and len(tar)-last>=1024 and not any(tar[last:])
report=json.loads(files["task/ordinary-output-01/report.json"])
assert report["status"]=="PASS" and report["compiler_calls"]==16
for comp in report["components"]:
 object_name="task/ordinary-output-01/objects/"+comp["id"]+".o";obj=files[object_name]
 assert same(ident(obj),comp["object"])
for cmd in report["commands"]:
 def member(path):return "task/"+str(Path(path).relative_to(Path("/tmp/heptakernel-hia-library-build-eight-8180-01")))
 assert cmd["exit_code"]==0 and files[member(cmd["stderr_path"])]==b""
 assert files[member(cmd["stdout_path"])]==files["task/ordinary-output-01/objects/"+cmd["component"]+".o"]
result={"schema":"heptakernel.library-eight-root-archive-review.v1","status":"COMPLETE_XZ_ALL250_MEMBERS_AND_ORIGINAL_STREAMS_PASS","archive":ident(xz),"tar":ident(tar),"members":250,"files":179,"directories":69,"symlinks":2,"symlink_targets_compared_as_data_never_followed_or_extracted":True,"payload_bytes":sum(map(len,files.values())),"all_archived_files_and_modes_equal_originals":True,"all16_stdout_equal_component_objects":True,"all16_stderr_empty":True,"all8_object_identities_equal_original_report":True,"archive_trailer_zero":True,"new_subject_calls":0}
print(json.dumps(result,sort_keys=True))
