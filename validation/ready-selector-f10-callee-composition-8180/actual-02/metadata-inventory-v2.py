import hashlib,json,os,pathlib,stat
R=pathlib.Path("/tmp/heptakernel-8180-f10-callee-compose-l-03")
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
out={};docs={}
for rel in ("observation-01.stdout","observation-01.stderr","data-01/begin.json","data-01/composition-result.json","data-01/observer-report.json","data-01/first-failure.json"):
 p=R/rel
 try:s=p.lstat()
 except FileNotFoundError:out[rel]={"absent":True};continue
 assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=8388608
 b=p.read_bytes();t=p.lstat();assert all(getattr(t,k)==getattr(s,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
 out[rel]={**ident(b),"mode":oct(stat.S_IMODE(s.st_mode))}
 if rel.endswith(".json"):docs[rel]=json.loads(b)
 elif rel.endswith(".stdout") or rel.endswith(".stderr"):out[rel]["complete_text"]=b.decode("ascii")
rep=docs["data-01/observer-report.json"];comp=docs["data-01/composition-result.json"]
print(json.dumps({"schema":"heptakernel.f10-callee-new-original-output-inventory.v1","files":out,"observer_summary":{k:rep[k] for k in ("status","calls","all_51_whole_afterreads_equal","composition_summary","composition_result","first_failure")},"composition_keys":list(comp),"composition_lists":{k:len(v) for k,v in comp.items() if isinstance(v,list)},"old_method_or_observer_calls":0},sort_keys=True))
