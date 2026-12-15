import gzip,hashlib,json,pathlib,subprocess,zipfile
base=pathlib.Path("/workspace/scratch/f5e805a347a4");source=base/"root-transfer/original-request-compile-b9be2405.zip";out=base/"HeptaKernel-draft/validation/default-task-domain-vm-request-compile-b9be2405-failure";static=pathlib.Path("/tmp/heptakernel-request-first-failure-static-original");static.mkdir(exist_ok=False)
def ident(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
z=zipfile.ZipFile(source);prefix="build/default-task-domain-vm-request-native/"
selected={"native-report.json":prefix+"report.json","standalone-stack.json":prefix+"standalone-stack.json","component-command.json":"build/default-task-domain-vm-request-commands/06-component.json","component.stderr":"build/default-task-domain-vm-request-commands/06-component.stderr","component.stdout":"build/default-task-domain-vm-request-commands/06-component.stdout"}
for name,original in selected.items():
 raw=z.read(original);(out/name).write_bytes(raw);assert (out/name).read_bytes()==raw
r=json.loads((out/"native-report.json").read_bytes());s=json.loads((out/"standalone-stack.json").read_bytes());assert r["status"]==s["status"]=="FAIL" and len(s["exports"])==11
lib=r["graph"]["linked"]["path"].split("/__w/HeptaKernel/HeptaKernel/",1)[1];raw=z.read(lib);assert hashlib.sha256(raw).hexdigest()==r["graph"]["linked"]["shared_sha256"];so=static/"original-request-graph.so";so.write_bytes(raw);so.chmod(0o444)
starts=[4096,4815,6244,7922,20409];prologues={}
for addr in starts:
 command=["/usr/bin/objdump","-d","--no-show-raw-insn","--start-address="+str(addr),"--stop-address="+str(addr+80),str(so)]
 p=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False);assert p.returncode==0 and not p.stderr
 prologues[str(addr)]={"command":command,"returncode":p.returncode,"stdout":p.stdout.decode()}
reference=json.loads(z.read(prefix+"state-reference/report.json"));mapref=json.loads(z.read(prefix+"map-reference/report.json"))
info={"schema":"heptakernel.request-original-stack-diagnostic.v1","status":"READ_ONLY_DIAGNOSTIC","subject_calls":0,"guest_entries":0,"library":ident(raw),"prologues":prologues,"completed_component_object_compiles":r["completed_object_compiles"],"reference_compile_gate_counts":{"state":[reference["component_empty_PATH_compiles"]+reference["reference_empty_PATH_compiles"],reference["original_native_gate_calls_with_subject_inputs"]],"map":[mapref["total_subject_object_compiles"],mapref["original_native_gate_calls_with_subject_inputs"]]},"combined_prelink":r["graph"]["prelink"],"object_hashes":{role:r[role]["object_sha256"] for role in ("caller","state","paging","owner","map")},"original_report_and_stack_remain_FAIL":True}
(out/"static-diagnostic.json").write_text(json.dumps(info,indent=2,sort_keys=True)+"\n")
inv=(base/"root-transfer/request-compile-first-artifact-inventory.json").read_bytes()
with (out/"complete-artifact-inventory.json.gz").open("wb") as f:
 with gzip.GzipFile(filename="",mode="wb",fileobj=f,mtime=0) as g:g.write(inv)
assert gzip.decompress((out/"complete-artifact-inventory.json.gz").read_bytes())==inv
parts=out/"parts";parts.mkdir();rows=[]
with source.open("rb") as stream:
 while True:
  data=stream.read(524288)
  if not data:break
  n=len(rows);p=parts/("original-artifact.part-%04d.bin"%n);p.write_bytes(data);assert p.read_bytes()==data;rows.append(dict(path=p.relative_to(out).as_posix(),index=n,**ident(data)))
with source.open("rb") as stream:
 for row in rows:assert stream.read(row["bytes"])==(out/row["path"]).read_bytes()
 assert stream.read(1)==b""
idx=dict(schema="heptakernel.request-original-artifact-parts.v1",artifact_id=16851278710,archive=ident(source.read_bytes()),parts=rows,part_count=len(rows),ordered_full_byte_reassembly_verified=True,original_zip_unmodified=True)
(parts/"index.json").write_text(json.dumps(idx,indent=2,sort_keys=True)+"\n")
files=[dict(path=p.relative_to(out).as_posix(),local_path=str(p),**ident(p.read_bytes())) for p in sorted(out.rglob("*")) if p.is_file()]
(base/"root-transfer/request-first-failure-delivery.json").write_text(json.dumps(dict(files=files,file_count=len(files),total_bytes=sum(x["bytes"] for x in files),archive=idx),indent=2,sort_keys=True)+"\n")
print(json.dumps({"files":len(files),"bytes":sum(x["bytes"] for x in files),"parts":len(rows),"diagnostic":{k:v for k,v in info.items() if k!="combined_prelink"}},indent=2))
