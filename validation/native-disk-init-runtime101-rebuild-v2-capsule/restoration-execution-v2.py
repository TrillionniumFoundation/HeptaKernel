from pathlib import Path
import hashlib,importlib.util,io,json,lzma,os,subprocess,sys,tarfile,time,traceback
base=Path("/home/qq/heptakernel-work-01986b2a9987/production-config-recovery-v1")
repo=base/"HeptaKernel";delivery=base/"production-runtime101-rebuild-v2-deduplicated-v1"
out=base/"production-runtime101-rebuild-v2-deduplicated-restoration-v2-control";out.mkdir(mode=0o700)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);result=importlib.util.module_from_spec(spec)
 spec.loader.exec_module(result);return result
reader=repo/"tools/restore_disk_init_runtime_capsule_v1.py"
reader_id=identity(reader);assert reader_id["sha256"]=="4053eb59dd78938a7e91f89f2cba13110897009fdc2b1e5509c3596ad2335362"
(out/"reader-source.py").write_bytes(reader.read_bytes())
old=module("retained_capsule_reader",delivery/"restorer-source.py")
new=module("current_capsule_reader",reader)
assert identity(delivery/"restorer-source.py")["sha256"]=="d3f45429bc95995376b4e80969217c055cd312ece39dec91e3981aa07280de0f"
controls=[]
assert str(old.relative_name("."))=="."
try:new.relative_name(".")
except AssertionError:controls.append(dict(case="dot-root-path",old_accepts=True,new_refuses=True))
else:raise AssertionError("dot root was not rejected")
class EmptyStream:
 def extractfile(self,member):return io.BytesIO(b"")
for label,kind,sparse in (("gnu-sparse-metadata",tarfile.GNUTYPE_SPARSE,None),
                         ("pax-sparse-regular-metadata",tarfile.REGTYPE,[])):
 member=tarfile.TarInfo("capsule.json");member.type=kind;member.size=0;member.sparse=sparse
 assert member.isfile()
 assert old.read_member(EmptyStream(),member,"capsule.json",1)==b""
 try:new.read_member(EmptyStream(),member,"capsule.json",1)
 except AssertionError:controls.append(dict(case=label,old_accepts=True,new_refuses=True))
 else:raise AssertionError(label)
empty=sha(b"")
fixture_identity=dict(path="synthetic-original",bytes=0,sha256=empty)
manifest=dict(schema="heptakernel.runtime101-fresh-build-capsule.v1",status="PACKAGED",
 archive=fixture_identity,runtime_report=fixture_identity,members=1,uncompressed_file_bytes=0,
 entries={"zero":dict(bytes=0,mode=0o600,sha256=empty)})
raw_manifest=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()
capsule=dict(schema=new.SCHEMA,
 source_manifest=dict(member="source-manifest.json",bytes=len(raw_manifest),sha256=sha(raw_manifest)),
 original_archive=fixture_identity,logical_members=1,logical_file_bytes=0,
 unique_payloads=1,unique_payload_bytes=0,blobs={empty:dict(bytes=0)},
 original_file_modes_preserved=True,original_report_bytes_and_absolute_paths_preserved=True)
raw_capsule=(json.dumps(capsule,sort_keys=True,indent=2)+"\n").encode()
bad=out/"gnu-sparse-payload.tar.xz"
with tarfile.open(bad,"w:xz",format=tarfile.GNU_FORMAT,preset=6) as archive:
 for name,raw in (("capsule.json",raw_capsule),("source-manifest.json",raw_manifest)):
  member=tarfile.TarInfo(name);member.size=len(raw);member.mode=0o600
  archive.addfile(member,io.BytesIO(raw))
 member=tarfile.TarInfo("blobs/"+empty);member.type=tarfile.GNUTYPE_SPARSE;member.size=0
 archive.addfile(member,io.BytesIO(b""))
with tarfile.open(bad,"r:xz") as archive:
 parsed=archive.getmembers()[-1]
 assert parsed.isfile() and parsed.type==tarfile.GNUTYPE_SPARSE and parsed.issparse()
bad_output=out/"gnu-sparse-output";bad_receipt=out/"gnu-sparse-receipt.json"
try:new.restore(bad,identity(bad)["sha256"],bad_output,bad_receipt)
except AssertionError:
 assert not bad_receipt.exists() and bad_output.is_dir() and not list(bad_output.iterdir())
 controls.append(dict(case="actual-gnu-sparse-payload-capsule",new_refuses=True,output_files=0,
  archive=identity(bad)))
else:raise AssertionError("GNU sparse payload was restored")
assert len(controls)==4
(out/"boundary-controls.json").write_text(json.dumps(dict(status="PASS",controls=controls,
 previous_reader=identity(delivery/"restorer-source.py"),reader=reader_id,
 new_hia_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0),sort_keys=True,indent=2)+"\n")
restored=base/"production-runtime101-rebuild-v2-deduplicated-restored-v2"
receipt=out/"restoration-report.json"
args=["/usr/bin/python3","-I","-S","-B",str(reader),
 "--archive",str(base/"production-runtime101-rebuild-v2-deduplicated-v1.tar.xz"),
 "--sha256","36c6a0a1e797fa7a3ef2d5036b24d83026885fc96145d2a5b14ca12fb20a17e8",
 "--output",str(restored),"--receipt",str(receipt)]
report=dict(schema="heptakernel.runtime101-lossless-restoration-qualification.v1",status="RUNNING",
 reader=reader_id,argv=args,boundary_controls=identity(out/"boundary-controls.json"),started_unix_ns=time.time_ns(),
 new_hia_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0)
try:
 with (out/"restore.stdout").open("wb") as stdout,(out/"restore.stderr").open("wb") as stderr:
  result=subprocess.run(args,cwd=repo,env=dict(os.environ,TMPDIR=str(base/"tmp"),PYTHONDONTWRITEBYTECODE="1"),
   stdout=stdout,stderr=stderr,timeout=180)
 report["exit_code"]=result.returncode
 assert result.returncode==0,(out/"restore.stderr").read_text()
 saved=json.loads(receipt.read_bytes())
 assert saved["status"]=="RESTORED" and saved["logical_members"]==22316 and saved["logical_file_bytes"]==732346614
 assert saved["reader"]==reader_id and identity(reader)==reader_id
 report.update(status="PASS",restoration_report=identity(receipt),restored=saved["restored"])
except BaseException as error:
 report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["finished_unix_ns"]=time.time_ns()
 report["stdout"]=identity(out/"restore.stdout");report["stderr"]=identity(out/"restore.stderr")
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 print(json.dumps(dict(status=report["status"],error=report.get("error"),report=identity(out/"report.json"),
  restoration_report=report.get("restoration_report"),boundary_controls=4),sort_keys=True),flush=True)
