from pathlib import Path
import hashlib, io, json, lzma, stat, tarfile
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
def read(p,limit=8*1024**2):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_size<=limit
 b=p.read_bytes();a=p.lstat();assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
 return b,stat.S_IMODE(a.st_mode)
def same(a,b):
 return all(a[k]==b[k] for k in ("bytes","sha256","git_blob"))
raw,_=read(Path("/tmp/heptakernel-int-sqrt-8180-recovered-native-seal-01/post-custody.json"))
assert ident(raw)["git_blob"]=="32c3e1256679ec63e84ce97a4a2ad4f0b9d99a8f"
m=json.loads(raw)
xz,mode=read(Path(m["native_delta_archive"]["path"]));assert same(ident(xz),m["native_delta_archive"]) and mode==m["native_delta_archive"]["mode"]
dec=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=64*1024**2)
tar=dec.decompress(xz,max_length=8*1024**2);assert dec.eof and not dec.unused_data and len(tar)%512==0
expected={x["name"]:x for x in m["native_delta_members"]};assert len(expected)==24
seen=set();files={};dirs=0;last=0
with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
 for inf in tf:
  assert inf.name in expected and inf.name not in seen and not inf.name.startswith("/") and ".." not in Path(inf.name).parts
  e=expected[inf.name];seen.add(inf.name);assert inf.mode==e["mode"]
  assert inf.uid==inf.gid==inf.mtime==0 and not inf.uname and not inf.gname
  last=max(last,inf.offset_data+((inf.size+511)//512)*512)
  if inf.isdir():
   assert e["type"]=="directory" and inf.size==0;dirs+=1
  else:
   assert inf.isfile() and e["type"]=="file" and inf.size==e["bytes"]
   b=tf.extractfile(inf).read();assert same(ident(b),e)
   live,lmode=read(Path(e["source_path"]));assert live==b and lmode==e["mode"]
   files[inf.name]=b
assert len(seen)==24 and len(files)==22 and dirs==2 and len(tar)-last>=1024 and not any(tar[last:])
assert same(ident(files["task/native-01/int-sqrt-native"]),m["original_native"])
assert same(ident(files["task/native-01/report.json"]),m["original_native_report"])
assert ident(files["task/native-01/native.stdout"])["git_blob"]=="614d198c7d5490b51aa4cd1a555b1bb9e29f6b05"
for name in ("gcc-build.stdout","gcc-build.stderr","native.stderr"):
 assert files["task/native-01/"+name]==b""
print(json.dumps({"schema":"heptakernel.sqrt-native-root-archive-review.v1","status":"COMPLETE_XZ_ALL_MEMBER_BYTES_MODES_AND_LIVE_ORIGINALS_PASS","archive":ident(xz),"tar":ident(tar),"members":len(seen),"files":len(files),"directories":dirs,"payload_bytes":sum(map(len,files.values())),"archive_trailer_zero":True,"complete_stdout_matches_frozen_git_identity":True,"all_three_other_streams_empty":True,"new_subject_calls":0},sort_keys=True))
