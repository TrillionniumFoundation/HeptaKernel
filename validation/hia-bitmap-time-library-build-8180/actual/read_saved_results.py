import base64,hashlib,json,os,stat
from pathlib import Path
root=Path("/tmp/heptakernel-hia-bitmap-time-library-8180-01")
def read(path):
 s=path.lstat();assert stat.S_ISREG(s.st_mode) and s.st_size<=8*1024*1024
 b=path.read_bytes();t=path.lstat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_mtime_ns,s.st_ctime_ns,s.st_blocks)==(t.st_dev,t.st_ino,t.st_size,t.st_mode,t.st_mtime_ns,t.st_ctime_ns,t.st_blocks)
 assert len(b)==s.st_size
 d={"path":str(path),"relative_path":path.relative_to(root).as_posix(),"bytes":len(b),"mode":stat.S_IMODE(s.st_mode),"allocated_bytes":s.st_blocks*512,"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
 return b,d
fb,fr=read(root/"fixture-output-01/report.json")
bb,br=read(root/"ordinary-output-01/report.json")
build=json.loads(bb);objects=[];streams=[]
for c in build["components"]:
 ob,orr=read(Path(c["object"]["path"]));orr.update(id=c["id"],base64=base64.b64encode(ob).decode()+"\n");objects.append(orr)
 for label in ("compile-1","compile-2"):
  for suffix in ("stdout","stderr"):
   data,row=read(root/"ordinary-output-01"/c["id"]/(label+"."+suffix))
   assert data==ob if suffix=="stdout" else data==b""
   row.update(component=c["id"],label=label,stream=suffix,complete_bytes_checked=True)
   streams.append(row)
files=[]
for path in sorted(root.rglob("*")):
 s=path.lstat()
 if stat.S_ISDIR(s.st_mode):continue
 _,row=read(path);files.append(row)
print(json.dumps({"schema":"hia-bitmap-time-eight-actual-light-reader-v1","fixture_report_text":fb.decode(),"fixture_report":fr,"build_report_text":bb.decode(),"build_report":br,"objects":objects,"streams":streams,"current_files":files,"candidate_calls":0},sort_keys=True))
