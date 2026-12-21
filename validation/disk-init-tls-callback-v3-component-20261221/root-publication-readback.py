from pathlib import Path,PurePosixPath
import gzip,hashlib,json,os,stat,subprocess,sys,tarfile,time
os.umask(0o077)
B=Path("/home/qq/heptakernel-2a79-20261221")
W=B/"tls-default-callback-v3"; P=W/"publication-component-r1"; S=W/"source"; O=B/"tls-v3-root-publication-review-r1"
PREFIX="validation/disk-init-tls-callback-v3-component-20261221"
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
def check(r):
 b=Path(r["path"]).read_bytes();assert type(r["bytes"]) is int and len(b)==r["bytes"] and sha(b)==r["sha256"],r["path"];return b
def entry(p,name):
 b=p.read_bytes();return dict(path=PREFIX+"/"+name,local=str(p),mode="100644",type="blob",bytes=len(b),sha256=sha(b),sha=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
start=time.monotonic()
try:
 raw=(P/"upload-index.json").read_bytes();assert sha(raw)=="019bff9f9d67f1716fa2dac0e78034222f4a4aff8ce020204215f13da5cd108d"
 ix=json.loads(raw)["items"];assert len(ix)==len({r["repository_path"] for r in ix})==17
 for r in ix:
  b=check(r);assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==r["git_blob"]
 mr=(P/"manifest.json").read_bytes();assert sha(mr)=="0a470c1a1f785cc74258a57bda1f1f5767c42fd684a848bbb16292cca56cc686"
 assert gzip.decompress((P/"complete-capsule-manifest.json.gz").read_bytes())==mr
 m=json.loads(mr);members={r["archive"]:r for r in m["members"]}
 assert m["status"]=="PASS" and len(members)==len(m["members"])==3858
 assert sha((P/"tls-default-callback-v3-component.tar.xz").read_bytes())=="28c274a57f48cb190ed8825cc0929a8eb1fdf5ebfe0ca2ee1a07b20d903c0905"
 seen=set();total=0
 with tarfile.open(P/"tls-default-callback-v3-component.tar.xz","r:xz") as archive:
  for item in archive:
   n=PurePosixPath(item.name)
   assert item.isfile() and item.name not in seen and not n.is_absolute() and ".." not in n.parts and str(n)==item.name
   r=members[item.name];b=archive.extractfile(item).read()
   assert len(b)==item.size==r["bytes"] and sha(b)==r["sha256"] and item.mode==r["mode"]
   p=Path(r["path"]);assert p.read_bytes()==b and stat.S_IMODE(p.stat().st_mode)==r["mode"],str(p)
   seen.add(item.name);total+=len(b)
 assert seen==set(members) and total==80567728
 q=json.loads((P/"qualification.json").read_bytes());assert q["status"]=="PASS" and q["full_linux_acceptance"]=="HOLD"
 for k in ("actual_cpl3_qualification_completed","default_runtime_selected","production_runtime_qualified"):assert q[k] is False
 reports={}
 for role,filename in (("native","native-report.json.gz"),("ordinary","ordinary-host-report.json.gz"),("strict","strict-saved-types-report.json.gz")):
  raw=check(q["reports"][role]);assert gzip.decompress((P/filename).read_bytes())==raw;reports[role]=json.loads(raw)
 assert reports["native"]["status"]=="COMPILED" and reports["native"]["stack"]["required_stack_bytes"]==52624
 assert reports["ordinary"]["status"]==reports["strict"]["status"]=="PASS"
 assert q["ordinary"]==reports["ordinary"]["observations"]==reports["strict"]["strict_replay"]
 assert q["ordinary"]["calls"]==1155 and q["ordinary"]["accepted"]==337 and q["ordinary"]["refused"]==818
 assert q["ordinary"]["complete_backing_bytes"]==5784240 and q["ordinary"]["complete_guard_bytes"]==591360
 assert reports["strict"]["negative_controls_count"]==12 and len(reports["strict"]["negative_results"])==12
 assert all(r["refused"] is True for r in reports["strict"]["negative_results"])
 statuses=json.loads((O/"original-execution-statuses.json").read_bytes())
 for role,value in statuses.items():
  st=json.loads(value);assert st["state"]=="succeeded" and st["exit_code"]==0 and st["cancelled"] is st["timed_out"] is False
 decoder=B/"tls-legacy/binutils244/root/usr/bin/objdump"
 assert sha(decoder.read_bytes())=="96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f"
 command=[sys.executable,"-I","-S","-B",str(S/"tests/test_disk_init_tls_callback_v3_saved_types.py"),"--verify",str(W/"saved-types-r2/report.json")]
 (O/"saved-verifier-command.json").write_text(json.dumps(command,indent=2)+"\n")
 result=subprocess.run(command,cwd=S,capture_output=True,timeout=180)
 (O/"saved-verifier.stdout").write_bytes(result.stdout);(O/"saved-verifier.stderr").write_bytes(result.stderr)
 assert result.returncode==0,(result.returncode,result.stderr.decode(errors="replace")[-2000:])
 observed=json.loads(result.stdout);assert observed["status"]=="PASS" and observed["complete_records_replayed"]==1155 and observed["negative_controls"]==12 and observed["new_subject_calls"]==0
 for r in ix:check(r)
 for r in q["reports"].values():check(r)
 record=dict(schema="heptakernel.tls-v3-component-root-readback.v1",status="PASS",archive=ident(P/"tls-default-callback-v3-component.tar.xz"),manifest=ident(P/"manifest.json"),member_count=len(seen),original_bytes=total,all_original_modes_match=True,published_entries=len(ix),gzip_reports_match=True,source_binding_unchanged=True,original_saved_verifier_exit_code=result.returncode,complete_records_replayed=1155,negative_controls=12,actual_cpl3_qualification_completed=False,default_runtime_selected=False,new_subject_calls=0,new_guest_executions=0,full_linux_acceptance="HOLD",elapsed=time.monotonic()-start)
except BaseException as exc:
 (O/"report.json").write_text(json.dumps(dict(status="FAIL",error=repr(exc)),indent=2)+"\n");raise
(O/"report.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
names=[("verify.py","root-publication-readback.py"),("report.json","root-publication-readback.json"),("saved-verifier-command.json","root-saved-verifier-command.json"),("saved-verifier.stdout","root-saved-verifier.stdout"),("saved-verifier.stderr","root-saved-verifier.stderr"),("original-execution-statuses.json","original-execution-statuses.json")]
entries=[entry(O/a,b) for a,b in names]+[entry(P/"upload-index.json","publication-index.json")]
(O/"publication-index.json").write_text(json.dumps(dict(status="PASS",entries=entries),indent=2,sort_keys=True)+"\n")
print(json.dumps(dict(status="PASS",members=len(seen),original_bytes=total,records=1155)))
