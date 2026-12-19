import hashlib,json,os,stat
root="/tmp/heptakernel-8180-f11-post-cas-tail-r-01"
out={"kind":"new_f11_tail_original_output_read","new_method_calls":0,"files":[]}
for rel in ["tail-01.stdout","tail-01.stderr","data-01/post-cas-tail-report.json","data-01/failure.json"]:
 p=root+"/"+rel
 if not os.path.lexists(p):
  out["files"].append({"relative_path":rel,"exists":False})
  continue
 st=os.lstat(p)
 assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=2097152
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,"rb") as f: b=f.read()
 assert len(b)==st.st_size
 row={"relative_path":rel,"exists":True,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest(),"mode":format(stat.S_IMODE(st.st_mode),"04o")}
 if len(b)<=300000:row["complete_text"]=b.decode("ascii")
 out["files"].append(row)
out["output_directory_names"]=sorted(os.listdir(root+"/data-01"))
print(json.dumps(out,sort_keys=True))
