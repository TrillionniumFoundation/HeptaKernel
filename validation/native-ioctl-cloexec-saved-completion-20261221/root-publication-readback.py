from pathlib import Path, PurePosixPath
import gzip,hashlib,json,os,tarfile,time
os.umask(0o077)
B=Path("/home/qq/heptakernel-2a79-20261221"); W=B/"cloexec-saved-completion"; P=W/"publication-capsule-r1"; O=B/"cloexec-root-publication-review-r1"
PREFIX="validation/native-ioctl-cloexec-saved-completion-20261221"
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
def check(r):
 b=Path(r["path"]).read_bytes();assert type(r["bytes"]) is int and len(b)==r["bytes"] and sha(b)==r["sha256"],r["path"];return b
def entry(p,name):
 b=p.read_bytes();return dict(path=PREFIX+"/"+name,local=str(p),mode="100644",type="blob",bytes=len(b),sha256=sha(b),sha=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
start=time.monotonic()
try:
 iraw=(P/"publication-index.json").read_bytes()
 assert sha(iraw)=="d73572feb422f5317ce624585b4005d015349c1099dfacfb860a35b64740976a"
 ix=json.loads(iraw);assert len(ix)==len({r["path"] for r in ix})==12
 for r in ix:
  b=Path(r["local"]).read_bytes();assert len(b)==r["bytes"] and sha(b)==r["sha256"]
  assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==r["git_blob_sha1"]
 members=json.loads((P/"artifact-members.json").read_bytes());seen=set();size=0
 with tarfile.open(P/"complete-saved-cloexec-evidence.tar.xz","r:xz") as tar:
  for m in tar:
   n=PurePosixPath(m.name);assert m.isfile() and m.name not in seen and not n.is_absolute() and ".." not in n.parts and str(n)==m.name
   r=members[m.name];b=tar.extractfile(m).read()
   assert type(r["bytes"]) is int and len(b)==m.size==r["bytes"] and sha(b)==r["sha256"]
   assert b==Path(r["source"]).read_bytes(),m.name
   seen.add(m.name);size+=len(b)
 assert seen==set(members) and len(seen)==232 and size==32461633
 assert sum(n.startswith("linux-reference-observations/") for n in seen)==37
 raw=(W/"completion-r1/report.json").read_bytes()
 assert len(raw)==4177807 and sha(raw)=="21f3224ca05862796f6894beb11f2b03f203fe93043ff6d60d5605c311855acc"
 assert gzip.decompress((P/"report.json.gz").read_bytes())==raw
 r=json.loads(raw)
 expected={"status":"PASS","source_inputs_count":579,"historical_completed_returns":344,"historical_guest_boots":8,"original_verify_inputs_calls":2,"new_guest_boots":0,"new_syscall_executions":0,"new_qmp_commands":0,"saved_evidence_qualified":True,"original_campaign_qualified":False,"original_make_target_exit_zero":False,"original_receipts_modified":False,"native_verifier_replaced":False,"native_source_paths_rewritten":False,"linux_reference_replayed_twice":True,"full_linux_acceptance":"HOLD"}
 for k,v in expected.items():assert type(r[k]) is type(v) and r[k]==v,k
 assert len(r["module_origins"])==237 and len(r["verifier_functions"])==168
 for v in r["module_origins"].values():check(v)
 for v in r["verifier_functions"]:check(v["source"])
 for k in ("artifact_manifest","replay_driver","transport_helpers","original_report","linux_reference_report"):check(r[k])
 for a,b in (("completion-source.py","complete_disk_init_ioctl_cloexec_evidence.py"),("transport-source.py","complete_disk_init_owned_path_evidence.py")):
  assert (W/"completion-r1"/a).read_bytes()==(W/"source/tools"/b).read_bytes()
 names={a+"-"+b for a in ("pc","q35") for b in "abcd"};pairs=0
 outputs={"cloexec-calls.json","expected-calls.json","expected-memory.json","linux-effect-comparisons.json","observations.json"}
 assert len(r["results"])==8 and {v["case"]["name"] for v in r["results"]}==names
 for v in r["results"]:
  n=v["case"]["name"];assert v["status"]=="PASS" and v["original_case_files_modified"] is False and set(v["replayed_outputs"])==outputs
  for f,pair in v["replayed_outputs"].items():
   assert pair["original"]["path"]==str(B/"acceptance101-r5/results/test-disk-init-ioctl-cloexec-runtime"/n/f)
   assert pair["replayed"]["path"]==str(W/"completion-r1"/n/f)
   assert check(pair["original"])==check(pair["replayed"]);pairs+=1
 assert pairs==40 and json.loads(check(r["original_report"]))["status"]=="FAIL"
 c=json.loads((W/"controls-r3/report.json").read_bytes())
 assert c["status"]=="PASS" and len(c["positive"])==8 and len(c["negative"])==38 and all(v["refused"] is True for v in c["negative"])
 for k in ("completion","driver","helper"):check(c[k])
 prior=B/"cloexec-root-original-review-r1/report.json";pb=prior.read_bytes()
 assert sha(pb)=="50bf0ce7220687e17acb46b07930544d186e96635c80236893427612dbe58bd4"
 assert json.loads(pb)["status"]=="PASS"
 result=dict(schema="heptakernel.cloexec-publication-root-readback.v1",status="PASS",publication_index=ident(P/"publication-index.json"),archive=ident(P/"complete-saved-cloexec-evidence.tar.xz"),complete_report=ident(W/"completion-r1/report.json"),original_capsule_readback=ident(prior),new_members=232,new_original_bytes=size,both_capsules_members=2172,both_capsules_original_bytes=size+165385647,published_entries=12,module_origins=237,original_function_sources=168,output_pairs=40,linux_reference_files=37,controls_positive=8,controls_refusals=38,gzip_exact=True,source_bindings_unchanged=True,original_report_status="FAIL",historical_returns=344,new_guest_boots=0,new_native_calls=0,new_syscall_executions=0,full_linux_acceptance="HOLD",elapsed=time.monotonic()-start)
except BaseException as exc:
 (O/"report.json").write_text(json.dumps(dict(status="FAIL",error=repr(exc)),indent=2)+"\n");raise
(O/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
entries=[entry(O/"verify.py","root-publication-readback.py"),entry(O/"report.json","root-publication-readback.json"),entry(P/"publication-index.json","publication-index.json"),entry(B/"cloexec-root-original-review-r1/root-upload-readback.json","root-original-upload-readback.json")]
(O/"publication-index.json").write_text(json.dumps(dict(status="PASS",entries=entries),indent=2,sort_keys=True)+"\n")
print(json.dumps(dict(status="PASS",members=232,original_bytes=size,output_pairs=pairs)))
