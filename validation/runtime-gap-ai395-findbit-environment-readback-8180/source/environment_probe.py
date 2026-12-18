import hashlib,json,os,pathlib,platform,subprocess,sys
def identity(path):
 p=pathlib.Path(path).resolve(strict=True)
 b=p.read_bytes()
 return {"path":str(p),"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
result={"schema":"heptakernel.readonly-host-tool-discovery.v1","uid":os.geteuid(),"python":sys.version,"machine":platform.machine(),"tools":{},"gcc_queries":[],"subject_compiler_calls":0,"native_subject_entries":0}
for p in ["/usr/bin/python3.14","/usr/bin/gcc","/usr/bin/as","/usr/bin/ld","/usr/bin/objdump"]:
 try: result["tools"][p]=identity(p)
 except Exception as e: result["tools"][p]={"error":type(e).__name__,"message":str(e)}
for arg in ["-print-prog-name=cc1","-print-prog-name=collect2","-dumpfullversion"]:
 r=subprocess.run(["/usr/bin/gcc",arg],capture_output=True,timeout=5,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
 result["gcc_queries"].append({"argument":arg,"returncode":r.returncode,"stdout":r.stdout.decode(),"stderr":r.stderr.decode()})
 if arg.startswith("-print-prog-name") and r.returncode==0:
  result["tools"][r.stdout.decode().strip()]=identity(r.stdout.decode().strip())
print(json.dumps(result,sort_keys=True))
