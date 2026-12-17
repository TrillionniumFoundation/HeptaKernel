import hashlib,json,os,subprocess,sys,time
from pathlib import Path
root=Path("/workspace/scratch/8180d1087e74/percpu-native-work")
out=root/"local-native-parent-03"
out.mkdir(mode=0o700)
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def save(name,value):
 raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
 with (out/name).open("xb") as f: f.write(raw)
argv=[sys.executable,"-I","-S","-B",str(root/"run_local_once_03.py")]
start={"argv":argv,"cwd":str(root),"original_observer":identity((root/"run_local_once_03.py").read_bytes()),"started_UTC":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),"spawn_attempts":1,"retry":False}
save("start.json",start)
before=time.monotonic()
with (out/"stdout").open("xb") as stdout,(out/"stderr").open("xb") as stderr:
 p=subprocess.Popen(argv,cwd=root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,close_fds=True)
 p.wait()
result={**start,"pid":p.pid,"exit_code":p.returncode,"elapsed_seconds":time.monotonic()-before,"stdout":identity((out/"stdout").read_bytes()),"stderr":identity((out/"stderr").read_bytes())}
save("result.json",result)
print(json.dumps(result,sort_keys=True),flush=True)
print((out/"stdout").read_text(),flush=True)
raise SystemExit(p.returncode)
