import hashlib,json,os,stat
root="/tmp/heptakernel-8180-f11-tail-staging-01"
out={"kind":"new_f11_tail_preparation_saved_artifact_read","files":[],"new_tail_or_old_method_calls":0}
for name in ["preparation-report.json","preparation-01.stdout","preparation-01.stderr","preparation-failure.json"]:
 p=root+"/"+name
 if not os.path.lexists(p):
  out["files"].append({"name":name,"exists":False})
  continue
 st=os.lstat(p)
 assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=2097152
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,"rb") as f:b=f.read()
 assert len(b)==st.st_size
 out["files"].append({"name":name,"exists":True,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest(),"mode":format(stat.S_IMODE(st.st_mode),"04o"),"text":b.decode("ascii")})
out["tail_outputs_absent"]={p:not os.path.lexists(p) for p in ["/tmp/heptakernel-8180-f11-post-cas-tail-r-01/data-01","/tmp/heptakernel-8180-f11-post-cas-tail-r-01/tail-01.stdout","/tmp/heptakernel-8180-f11-post-cas-tail-r-01/tail-01.stderr"]}
print(json.dumps(out,sort_keys=True))
