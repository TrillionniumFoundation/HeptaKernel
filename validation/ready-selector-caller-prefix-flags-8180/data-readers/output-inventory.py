import hashlib,json,pathlib,stat
root=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-flags-k-01")
assert sorted(p.name for p in (root/"data-01").iterdir())==["flags-report.json"]
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
out={}
for role,name in (("report","data-01/flags-report.json"),("stdout","data-01.stdout"),("stderr","data-01.stderr")):
 p=root/name
 before=p.stat();raw=p.read_bytes();after=p.stat()
 assert stat.S_ISREG(before.st_mode)
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 out[role]=identity(raw)
 if role!="report":out[role]["text"]=raw.decode("ascii")
 if role=="report":
  report=json.loads(raw)
  out["summary"]={"status":report["status"],"counts":report["counts"],"prefixes":[{"prefix":x["prefix"],"reachable":x["reachable_instruction_count"],"unreachable":x["unreachable_instruction_offsets"],"consumers":x["consumer_sites"],"reads":x["consumer_flag_pairs"],"steps":x["data_flow_work_steps"],"failures":len(x["failures"])} for x in report["prefixes"]]}
assert out["stderr"]["bytes"]==0
terminal=json.loads(out["stdout"]["text"])
assert terminal["report"]==out["report"] and terminal["status"]==out["summary"]["status"] and terminal["exit_code"]==0
print(json.dumps(out,sort_keys=True))
