from pathlib import Path,PurePosixPath
import base64,gzip,hashlib,io,json,stat,tarfile
ROOT=Path("/tmp/heptakernel-8180-bitmap-empty-full-native-01")
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def stable(p):
 a=p.lstat();assert stat.S_ISREG(a.st_mode) and not p.is_symlink() and a.st_nlink==1
 b=p.read_bytes();z=p.lstat();assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
 return b,stat.S_IMODE(z.st_mode)
packed,_=stable(ROOT/"originals.tar.gz")
receipt_raw,_=stable(ROOT/"custody.json");receipt=json.loads(receipt_raw)
assert identity(packed)==receipt["archive"] and identity(packed)["git_blob"]=="7436a0b3b5a69a423f1da282667a1d11ca04babb"
assert identity(receipt_raw)["git_blob"]=="5e94faf8b08f65b321ba034d770158495dd27858"
raw=gzip.decompress(packed);assert identity(raw)==receipt["uncompressed_TAR"] and len(raw)<=64*1024**2
files={};total=0
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as a:
 for m in a:
  p=PurePosixPath(m.name)
  assert m.isfile() and m.name not in files and m.name in receipt["members"] and not p.is_absolute() and ".." not in p.parts and p.as_posix()==m.name
  assert m.uid==m.gid==m.mtime==0 and m.uname==m.gname=="" and m.size<=64*1024**2
  b=a.extractfile(m).read();ident=identity(b)
  assert {**ident,"mode":m.mode}==receipt["members"][m.name]
  original,mode=stable(ROOT/m.name);assert original==b and mode==m.mode
  try:
   content=b.decode("utf-8");encoding="utf-8"
  except UnicodeDecodeError:
   content=base64.b64encode(b).decode();encoding="base64"
  files[m.name]={**ident,"mode":mode,"encoding":encoding,"content":content};total+=len(b)
assert set(files)==set(receipt["members"]) and len(files)==98 and total==4733933
data=json.dumps({"archive":identity(packed),"tar":identity(raw),"receipt":identity(receipt_raw),"file_count":len(files),"file_bytes":total,"files":files},separators=(",",":")).encode()
p=Path("/tmp/heptakernel-8180-bitmap-empty-full-saved-review-01")
p.mkdir(mode=0o700)
out=p/"original-member-data.json"
with out.open("xb") as f:f.write(data)
out.chmod(0o600)
print(json.dumps({"path":str(out),"identity":identity(data),"page_bytes":262144}))
