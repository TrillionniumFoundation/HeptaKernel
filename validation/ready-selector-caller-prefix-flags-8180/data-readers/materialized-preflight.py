import hashlib,json,os,pathlib,stat
root=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-flags-k-01")
specs=[("source","check_ready_caller_prefix_flags.py",37224,"237aac7e1d1a225922587bd060f49afe319254229069e1c91a3cebed3d013096","41b7c655912c0cc88f907cf143a74074ddc0520b"),("decoded_report","inputs/decoded-report.json",2384272,"7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378","9539d9afa5e2c395fa8d4f2f7863892bdcb3f520")]
result=[]
for role,name,n,s,g in specs:
 p=root/name
 os.chmod(p,0o600)
 before=p.stat(); raw=p.read_bytes(); after=p.stat()
 assert stat.S_ISREG(before.st_mode) and before.st_mode & 0o777 == 0o600
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 identity={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
 assert identity=={"bytes":n,"sha256":s,"git_blob":g}
 result.append({"role":role,"identity":identity,"mode":"0600"})
for name in ("data-01","data-01.stdout","data-01.stderr"):
 assert not (root/name).exists()
print(json.dumps({"status":"FROZEN_SOURCE_AND_FIXED_REPORT_MATERIALIZED","inputs":result,"checker_invocations":0,"target_invocations":0},sort_keys=True))
