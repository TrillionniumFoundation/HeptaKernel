from pathlib import Path
import base64,hashlib,json,stat
root=Path("/tmp/heptakernel-hia-library-dependencies-8180-01")
def read(path):
    path=Path(path);real=path.resolve(strict=True)
    if real!=path or not real.is_relative_to(root): raise SystemExit("bounded task path")
    a=path.lstat()
    if not stat.S_ISREG(a.st_mode) or a.st_size>1024**2: raise SystemExit("file bound")
    raw=path.read_bytes();b=path.lstat()
    fields=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if fields(a)!=fields(b): raise SystemExit("file changed")
    return raw,{"path":str(path),"relative_path":str(path.relative_to(root)),"bytes":len(raw),"mode":stat.S_IMODE(a.st_mode),"allocated_bytes":a.st_blocks*512,"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
fixture_raw,fixture_id=read(root/"fixture-output-01/report.json")
build_raw,build_id=read(root/"ordinary-output-01/report.json")
build=json.loads(build_raw);objects=[];streams=[]
for row in build["components"]:
    raw,rec=read(row["object"]["path"])
    objects.append({"id":row["id"],**rec,"base64":base64.b64encode(raw).decode()})
for call in build["commands"]:
    for stream in ("stdout","stderr"):
        raw,rec=read(call[stream+"_path"])
        if any(rec[k]!=call[stream][k] for k in ("bytes","sha256","git_blob")): raise SystemExit("saved stream identity")
        if stream=="stdout":
            obj=next(x for x in objects if x["id"]==call["component"])
            if raw!=base64.b64decode(obj["base64"]): raise SystemExit("full stdout/object differs")
        elif raw: raise SystemExit("nonempty stderr")
        streams.append({"component":call["component"],"label":call["label"],"stream":stream,**rec})
files=[]
for p in sorted(root.rglob("*")):
    if p.is_dir(): continue
    files.append(read(p)[1])
print(json.dumps({"schema":"heptakernel.hia-dependency-light-actual-read.v1","fixture_report_text":fixture_raw.decode(),"fixture_report":fixture_id,"build_report_text":build_raw.decode(),"build_report":build_id,"objects":objects,"streams":streams,"current_files":files,"candidate_calls_in_this_reader":0},sort_keys=True))
