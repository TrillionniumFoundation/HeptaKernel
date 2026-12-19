import json,hashlib,os,stat
from pathlib import Path
root=Path("/tmp/heptakernel-8180-f10-callee-family-bytes-l-01")
files={}
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
for name in ["data-01/begin.json","data-01/object-byte-relations.json","byte-relations-01.stdout","byte-relations-01.stderr"]:
 p=root/name;a=p.lstat();assert stat.S_ISREG(a.st_mode) and not stat.S_ISLNK(a.st_mode) and a.st_size<=8388608
 b=p.read_bytes();z=p.lstat()
 assert all(getattr(a,k)==getattr(z,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
 files[name]={"identity":identity(b),"mode":oct(stat.S_IMODE(z.st_mode))}
r=json.loads((root/"data-01/object-byte-relations.json").read_bytes())
out=(root/"byte-relations-01.stdout").read_bytes();summary=json.loads(out)
assert summary["report"]==files["data-01/object-byte-relations.json"]["identity"]
assert (root/"byte-relations-01.stderr").stat().st_size==0 and not os.path.lexists(root/"data-01/first-failure.json")
print(json.dumps({"files":files,"full_stdout":out.decode("ascii"),"stderr_bytes":0,"failure_absent":True,"schema":r["schema"],"status":r["status"],"totals":r["totals"],"whole_before":len(r["complete_whole_before"]),"whole_after":len(r["complete_whole_after"]),"all_37_whole_afterreads_equal":r["all_37_whole_afterreads_equal"],"first_failure":r["first_failure"],"elapsed_ns":r["elapsed_ns"],"report_keys":list(r)},sort_keys=True))
